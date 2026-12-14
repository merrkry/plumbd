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
mod http;
pub use dns::{dns_handler, resolver};
pub use http::HttpRequest;
pub mod rules;
pub mod storage;
pub use storage::PersistentMap;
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

impl types::TableId {
    pub const LOCAL: Self = Self { raw: 255 };
    pub const MAIN: Self = Self { raw: 254 };

    pub const fn new(raw: u32) -> Self {
        Self { raw }
    }
}

impl types::IpStackBuilder {
    pub fn start(self, config: types::IpRouting) -> Result<types::IpStack, EngineError> {
        engine::start_ip_stack(self, config)
    }
}

clone_handle!(
    Inbound,
    IpStack,
    Outbound,
    DnsClient,
    Resolver,
    SessionHandler,
    DnsHandler
);
mod affinity;
pub use affinity::AffinityMap;
pub use engine::{UdpAffinity, UdpMapping, UdpTraffic};
mod address;
pub use address::*;
mod io;
pub use io::TcpStream;
mod network;
mod session;
pub use network::*;
pub use session::*;
