//! Rust guest SDK for writing WASI 0.3 policy components for Plumbd.

pub mod bindings {
    wit_bindgen::generate!({
        path: "../../wit",
        world: "plumbd:policy/policy",
        generate_all,
        pub_export_macro: true,
        default_bindings_module: "plumbd_policy_sdk::bindings",
    });
}

pub use bindings::export as export_policy;
pub use bindings::exports::plumbd::policy::handler::Guest as PolicyHandler;
pub mod dns;
pub use dns::{dns_handler, resolver};
pub mod rules;
pub mod time;
pub use bindings::plumbd::policy::{engine, process, types};
pub use bindings::wasi::filesystem::{preopens, types as filesystem};
pub use bindings::wasi::http::{client as http_client, types as http_types};
pub use bindings::wasi::{clocks, sockets};
pub use bindings::{wit_future, wit_stream};
pub use types::{DnsClient, DnsHandler, EngineError, Outbound, Resolver};
pub use wit_bindgen::{self, spawn_local};

/// Build a `types::SocketHints` matching `plumbd_core::SocketHints::default()`
/// (`protect: true` to prevent Android VPN routing loops; a no-op elsewhere).
pub fn default_socket_hints() -> types::SocketHints {
    types::SocketHints {
        bind_interface: None,
        mark: None,
        protect: true,
    }
}

/// Build a `types::SystemOutboundConfig` with default socket hints.
/// System outbounds dial IP targets only; compose with [`types::Outbound::with_resolver`]
/// when domain resolution is needed.
pub fn default_system_outbound() -> types::SystemOutboundConfig {
    types::SystemOutboundConfig {
        hints: default_socket_hints(),
    }
}

/// Build a `types::SniffConfig` enabling all sniffers with the default timeout.
pub fn default_sniff_config() -> types::SniffConfig {
    types::SniffConfig {
        protocols: vec![
            types::SniffProtocol::Tls,
            types::SniffProtocol::Http,
            types::SniffProtocol::Quic,
            types::SniffProtocol::Http2,
            types::SniffProtocol::Dns,
            types::SniffProtocol::Stun,
            types::SniffProtocol::BitTorrent,
            types::SniffProtocol::Ssh,
        ],
        timeout_ms: None,
    }
}

/// Build [`types::Credentials`].
pub fn credentials(username: impl Into<String>, password: impl Into<String>) -> types::Credentials {
    types::Credentials {
        username: username.into(),
        password: password.into(),
    }
}

/// Evict cached upstream connection pools and DNS caches without disabling
/// future pooling (for example, on mobile network changes).
pub fn reset_pools() {
    engine::reset_pools();
}

macro_rules! clone_handle {
    ($($name:ident),*) => {
        $(impl Clone for types::$name {
            fn clone(&self) -> Self {
                self.duplicate()
            }
        })*
    };
}

clone_handle!(
    Inbound,
    Outbound,
    DnsClient,
    Resolver,
    SessionHandler,
    DnsHandler
);
mod address;
pub use address::*;
mod io;
pub use io::TcpStream;
mod network;
mod session;
pub use network::*;
pub use session::*;

/// Build an HTTP/1.1 `wasi:http/types@0.3.0.request` from method, scheme,
/// authority (`host:port`), path-and-query, and optional body bytes.
pub fn build_http_request(
    method: http_types::Method,
    scheme: http_types::Scheme,
    authority: &str,
    path_with_query: &str,
    body: Option<Vec<u8>>,
) -> Result<http_types::Request, http_types::ErrorCode> {
    let headers = http_types::Fields::new();
    let (contents_tx, contents_rx) = wit_stream::new::<u8>();
    let (trailers_tx, trailers_rx) = wit_future::new(|| Ok(None));

    if let Some(payload) = body {
        spawn_local(async move {
            let mut tx = contents_tx;
            let _ = tx.write_all(payload).await;
            drop(tx);
            let _ = trailers_tx.write(Ok(None)).await;
        });
    } else {
        drop(contents_tx);
        spawn_local(async move {
            let _ = trailers_tx.write(Ok(None)).await;
        });
    }

    let (req, _req_done) = http_types::Request::new(headers, Some(contents_rx), trailers_rx, None);
    req.set_method(&method)
        .map_err(|()| http_types::ErrorCode::HttpRequestMethodInvalid)?;
    req.set_scheme(Some(&scheme))
        .map_err(|()| http_types::ErrorCode::HttpRequestUriInvalid)?;
    req.set_authority(Some(authority))
        .map_err(|()| http_types::ErrorCode::HttpRequestUriInvalid)?;
    req.set_path_with_query(Some(path_with_query))
        .map_err(|()| http_types::ErrorCode::HttpRequestUriInvalid)?;
    Ok(req)
}

/// Read the full response body bytes and status code from a WASI 0.3 HTTP response.
pub async fn read_http_response(
    resp: http_types::Response,
) -> Result<(u16, Vec<u8>), http_types::ErrorCode> {
    let status = resp.get_status_code();
    let (_done_tx, done_rx) = wit_future::new(|| Ok(()));
    let (body_stream, trailers) = http_types::Response::consume_body(resp, done_rx);
    let body = body_stream.collect().await;
    let _ = trailers.await?;
    Ok((status, body))
}
