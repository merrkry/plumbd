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
pub use bindings::plumbd::policy::{engine, process, types};
pub use bindings::wasi::http::{client as http_client, types as http_types};
pub use bindings::{wit_future, wit_stream};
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

/// Build a `types::SystemOutboundConfig` with default socket hints and no
/// default DNS resolver (domain targets require either a resolver on the
/// outbound or a per-route `dns_resolver_id`).
pub fn default_system_outbound() -> types::SystemOutboundConfig {
    types::SystemOutboundConfig {
        hints: default_socket_hints(),
        dns_resolver_id: None,
    }
}

/// Build a `types::SniffConfig` enabling TLS, HTTP, and QUIC sniffing with the default timeout.
pub fn default_sniff_config() -> types::SniffConfig {
    types::SniffConfig {
        protocols: vec![
            types::SniffProtocol::Tls,
            types::SniffProtocol::Http,
            types::SniffProtocol::Quic,
        ],
        timeout_ms: None,
    }
}

/// Build an IP [`types::Endpoint`].
pub fn ip_endpoint(ip: impl Into<String>, port: u16) -> types::Endpoint {
    types::Endpoint {
        host: types::HostAddr::Ip(ip.into()),
        port,
    }
}

/// Build a domain [`types::Endpoint`].
pub fn domain_endpoint(host: impl Into<String>, port: u16) -> types::Endpoint {
    types::Endpoint {
        host: types::HostAddr::Domain(host.into()),
        port,
    }
}

/// Build [`types::Credentials`].
pub fn credentials(username: impl Into<String>, password: impl Into<String>) -> types::Credentials {
    types::Credentials {
        username: username.into(),
        password: password.into(),
    }
}

/// Build a [`types::RouteDecision::Forward`] keeping the session's original destination.
pub fn forward(outbound: types::OutboundTarget) -> types::RouteDecision {
    types::RouteDecision::Forward(types::ForwardTarget {
        outbound,
        destination: None,
        dns_resolver_id: None,
    })
}

/// Build a [`types::RouteDecision::Reject`].
pub fn reject() -> types::RouteDecision {
    types::RouteDecision::Reject
}

/// Evict cached upstream connection pools and DNS caches without disabling
/// future pooling (for example, on mobile network changes).
pub fn reset_pools() {
    engine::reset_pools();
}

/// Atomically replace `slot_id` with `next_outbound` and gracefully drain the
/// previously active outbound. Returns `(previous_outbound_id, drained_cleanly)`.
///
/// If `slot_id` already points to `next_outbound`, this is a no-op returning
/// `Ok((next_outbound, true))` without draining the active outbound. If slot
/// replacement succeeds and draining the previous outbound subsequently fails
/// (for example because another slot or outbound still depends on it), `slot_id`
/// remains switched to `next_outbound` when the error is returned.
pub async fn replace_and_drain_slot(
    slot_id: types::SlotId,
    next_outbound: types::OutboundId,
    drain_timeout_ms: Option<u64>,
) -> Result<(types::OutboundId, bool), types::EngineError> {
    let prev = engine::replace_slot(slot_id, next_outbound)?;
    if prev.raw == next_outbound.raw {
        return Ok((prev, true));
    }
    let drained =
        engine::drain_resource(types::ResourceId::Outbound(prev), drain_timeout_ms).await?;
    Ok((prev, drained))
}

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
