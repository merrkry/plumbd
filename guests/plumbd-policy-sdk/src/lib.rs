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

mod address;
mod affinity;
pub mod dns;
pub mod fake_ip;
mod http;
mod io;
mod ip;
mod network;
pub mod rules;
mod session;
mod socket;
pub mod storage;
pub mod time;

pub use address::*;
pub use affinity::AffinityMap;
pub use bindings::export as export_policy;
pub use bindings::exports::plumbd::policy::handler::Guest as PolicyHandler;
pub use bindings::plumbd::policy::{engine, process, types};
pub use bindings::wasi::filesystem::{preopens, types as filesystem};
pub use bindings::wasi::http::{client as http_client, types as http_types};
pub use bindings::wasi::{clocks, sockets};
pub use bindings::{wit_future, wit_stream};
pub use dns::{DnsQuery, dns_handler, resolver};
pub use engine::{
    HttpTarget, HttpTrust, UdpAffinity, UdpMapping, UdpTraffic, dial_statistics,
    dispatch_statistics, dns_statistics, lifecycle, lifecycle_events, metrics, resources,
    session_events, sessions,
};
pub use fake_ip::{FakeIp, FakeIpConfig};
pub use http::HttpRequest;
pub use io::TcpStream;
pub use ip::*;
pub use network::*;
pub use session::*;
pub use socket::*;
pub use storage::{Blob, BlobSlot, BucketChange, BucketError, PersistentMap, TypedBucket};
pub use types::{
    DialMetrics, DispatchMetrics, DnsClient, DnsHandler, DnsMetrics, EngineError, EnginePhase,
    InboundProtocols, IoErrorKind, IpTunnels, IpWorkerMetrics, LifecycleChange, LifecycleEvent,
    LifecycleSnapshot, LifecycleUpdate, LogLevel, LogValue, Outbound, OutboundProtocols, Resolver,
    ResourceCounts, ResourceInfo, ResourceKind, ResourceSnapshot, ResourceTier, SessionDecision,
    SessionEnd, SessionEvent, SessionMetrics, SessionSnapshot, SessionStage, SupportedProtocols,
    TcpOperation, TcpRelayError, TcpSide,
};

pub use wit_bindgen::{self, spawn_local};

/// Emit a named policy event with typed attributes.
#[macro_export]
macro_rules! log {
    ($level:expr, $event:expr, $message:expr $(, $key:ident = $value:expr)* $(,)?) => {{
        $crate::engine::log($level, $event, $message, &[$(
            $crate::types::LogField { name: stringify!($key).into(), value: $crate::LogValue::from($value) }
        ),*])
    }};
}

macro_rules! log_values {
    ($($ty:ty => $variant:ident),*) => {$(
        impl From<$ty> for LogValue {
            fn from(value: $ty) -> Self { Self::$variant(value.into()) }
        }
    )*};
}
log_values!(String => Text, &str => Text, bool => Flag, u64 => Unsigned, u32 => Unsigned, i64 => Signed, i32 => Signed, f64 => Real);

/// Build default socket hints (`protect: true` to prevent Android VPN routing
/// loops; a no-op elsewhere).
pub fn default_socket_hints() -> types::SocketHints {
    types::SocketHints {
        bind_interface: None,
        mark: None,
        protect: true,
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

/// Report the protocols and IP tunnels compiled into the running host build.
///
/// Reflects compile-time build support only. This is distinct from whether a
/// configuration can bind OS sockets or open devices at runtime, and distinct
/// from host policy permissions. Querying performs no I/O.
pub fn supported_protocols() -> SupportedProtocols {
    engine::supported_protocols()
}

/// Evict cached upstream connection pools and DNS caches without disabling
/// future pooling (for example, on mobile network changes).
pub fn reset_pools() {
    engine::reset_pools();
}

impl types::TableId {
    pub const LOCAL: Self = Self { raw: 255 };
    pub const MAIN: Self = Self { raw: 254 };

    pub const fn new(raw: u32) -> Self {
        Self { raw }
    }
}

macro_rules! clone_handle {
    ($($ty:path),* $(,)?) => {
        $(impl Clone for $ty {
            fn clone(&self) -> Self {
                self.duplicate()
            }
        })*
    };
}

clone_handle!(
    types::Inbound,
    types::IpStack,
    types::AttachedInterface,
    types::WireguardControl,
    types::TailscaleControl,
    types::Outbound,
    types::DnsClient,
    types::Resolver,
    types::SessionHandler,
    types::DnsHandler,
    engine::UdpAffinity,
);
