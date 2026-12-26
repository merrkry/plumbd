use plumbd_core::{Endpoint, SocketHints, TcpOperation, TcpSide, TransportProtocol};
#[cfg(feature = "anytls-outbound")]
use plumbd_engine::AnyTlsClientConfig;
#[cfg(any(
    feature = "http-inbound",
    feature = "http-outbound",
    feature = "socks5-inbound",
    feature = "socks5-outbound"
))]
use plumbd_engine::Credentials;
#[cfg(feature = "hysteria2-outbound")]
use plumbd_engine::Hysteria2ClientConfig;
#[cfg(feature = "hysteria2-inbound")]
use plumbd_engine::Hysteria2ServerConfig;
#[cfg(any(feature = "ss2022-inbound", feature = "ss2022-outbound"))]
use plumbd_engine::Ss2022Method;
#[cfg(feature = "anytls-inbound")]
use plumbd_engine::{AnyTlsServerConfig, PaddingScheme};
use plumbd_engine::{
    DnsClientSpec, DnsConfig, DnsUpstream, EngineError, EngineEvent, InboundId, InterfaceId,
    IpStackId, OutboundId, OutboundSpec, Protocol, SessionId, SessionInfo, SessionSnapshot,
    SniffConfig, SniffInfo, SniffProtocol, Transports,
};
#[cfg(feature = "ss2022-inbound")]
use plumbd_engine::{Ss2022ServerConfig, Ss2022User};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZeroU64,
    time::Duration,
};

use wasmtime::component::{Resource, ResourceTable};

mod generated {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "plumbd:policy/policy",
        imports: {
            "plumbd:policy/engine.[method]dial-request.cancelled": store | trappable,
            "plumbd:policy/engine.[method]lookup.cancelled": store | trappable,
            "plumbd:policy/engine.[method]dns-request.cancelled": store | trappable,
            "plumbd:policy/engine.[method]tcp-connection.info": trappable,
            "plumbd:policy/engine.[method]udp-connection.info": trappable,
            "plumbd:policy/engine.[method]dns-response.rcode": trappable,
            "plumbd:policy/engine.[method]incoming.affinity": trappable,
            "plumbd:policy/engine.[method]udp-affinity.id": trappable,
            "plumbd:policy/engine.[method]udp-affinity.duplicate": trappable,
            "plumbd:policy/engine.[method]udp-affinity.mapping": trappable,
            "plumbd:policy/engine.[method]udp-affinity.mappings": trappable,
            "plumbd:policy/engine.[method]udp-affinity.closed": store | trappable,
            "plumbd:policy/engine.[method]udp-mapping.outbound-id": trappable,
            "plumbd:policy/engine.[method]udp-mapping.traffic": trappable,
            "plumbd:policy/engine.[method]incoming.state": trappable,
            "plumbd:policy/engine.finish-dial": trappable,
            "plumbd:policy/engine.finish-dns": trappable,
            "plumbd:policy/engine.[method]server.transports": trappable,
            "plumbd:policy/engine.bind-tcp": store,
            "plumbd:policy/engine.bind-udp": store,
            "plumbd:policy/engine.bind-both": store,
            "plumbd:policy/engine.accept-tcp": store,
            "plumbd:policy/engine.recv-from": store,
            "plumbd:policy/engine.send-to": store,
            "plumbd:policy/engine.[method]tcp-socket.id": trappable,
            "plumbd:policy/engine.[method]tcp-socket.local-address": trappable,
            "plumbd:policy/engine.[method]tcp-listener.id": trappable,
            "plumbd:policy/engine.[method]tcp-listener.local-address": trappable,
            "plumbd:policy/engine.[method]udp-socket.id": trappable,
            "plumbd:policy/engine.[method]udp-socket.local-address": trappable,
            "plumbd:policy/engine.[method]tcp-udp-sockets.ids": trappable,
            "plumbd:policy/engine.[method]tcp-udp-sockets.local-address": trappable,
            "plumbd:policy/types.[method]attached-interface.id": trappable,
            "plumbd:policy/types.[method]attached-interface.duplicate": trappable,
            "plumbd:policy/types.[method]tailscale-control.duplicate": trappable,
            "plumbd:policy/types.[method]tailscale-control.network": trappable,
            "plumbd:policy/types.[method]tailscale-control.dns": trappable,
            "plumbd:policy/types.[method]tailscale-control.wait-network": store,
            "plumbd:policy/types.[method]tailscale-control.wait-dns": store,
            "plumbd:policy/types.[method]wireguard-control.duplicate": trappable,
            "plumbd:policy/types.[method]wireguard-control.peers": store,
            "plumbd:policy/types.[method]wireguard-control.update-endpoint": store,
            "plumbd:policy/engine.bind-datagrams": store,
            "plumbd:policy/engine.handle-dns": store,
            "plumbd:policy/engine.serve-stream": store,
            "plumbd:policy/engine.decide": store,
            "plumbd:policy/engine.prepare-tcp": store,
            "plumbd:policy/engine.prepare-udp": store,
            "plumbd:policy/engine.establish-tcp": store,
            "plumbd:policy/engine.establish-udp": store,
            "plumbd:policy/engine.into-tcp-io": store,
            "plumbd:policy/engine.into-udp-io": store,
            "plumbd:policy/engine.start-tls": store,
            "plumbd:policy/engine.[method]udp-io.send": store,
            "plumbd:policy/engine.[method]udp-io.recv": store,
            "plumbd:policy/engine.register-handler": store,
            "plumbd:policy/engine.register-dialer": store,
            "plumbd:policy/engine.register-resolver": store,
            "plumbd:policy/engine.register-dns-handler": store,
            "plumbd:policy/engine.lazy-tcp": store,
            "plumbd:policy/engine.lazy-udp": store,
            "plumbd:policy/engine.exchange-dns": store,
            "plumbd:policy/engine.[method]incoming.accept": store,
            "plumbd:policy/engine.[method]lookup.emit": store,
            "plumbd:policy/engine.[method]resolution.next": store,
            "plumbd:policy/engine.resolve-host": store,
            "plumbd:policy/types.[method]outbound.id": trappable,
            "plumbd:policy/types.[method]outbound.duplicate": trappable,
            "plumbd:policy/types.[method]outbound.drain": store | trappable,
            "plumbd:policy/types.[method]outbound.abort": store | trappable,
            "plumbd:policy/types.[method]inbound.id": trappable,
            "plumbd:policy/types.[method]inbound.duplicate": trappable,
            "plumbd:policy/types.[method]inbound.drain": store | trappable,
            "plumbd:policy/types.[method]inbound.abort": store | trappable,
            "plumbd:policy/types.[method]ip-stack.id": trappable,
            "plumbd:policy/types.[method]ip-stack.statistics": trappable,
            "plumbd:policy/types.[method]ip-stack.duplicate": trappable,
            "plumbd:policy/types.[method]ip-stack.drain": store | trappable,
            "plumbd:policy/types.[method]ip-stack.abort": store | trappable,
            "plumbd:policy/types.[method]ip-interface.name": trappable,
            "plumbd:policy/types.[method]dns-client.id": trappable,
            "plumbd:policy/types.[method]dns-client.duplicate": trappable,
            "plumbd:policy/types.[method]dns-client.drain": store | trappable,
            "plumbd:policy/types.[method]dns-client.abort": store | trappable,
            "plumbd:policy/types.[method]session-handler.id": trappable,
            "plumbd:policy/types.[method]session-handler.duplicate": trappable,
            "plumbd:policy/types.[method]session-handler.drain": store | trappable,
            "plumbd:policy/types.[method]session-handler.abort": store | trappable,
            "plumbd:policy/types.[method]dns-handler.id": trappable,
            "plumbd:policy/types.[method]dns-handler.duplicate": trappable,
            "plumbd:policy/types.[method]dns-handler.drain": store | trappable,
            "plumbd:policy/types.[method]dns-handler.abort": store | trappable,
            "plumbd:policy/types.[method]resolver.id": trappable,
            "plumbd:policy/types.[method]resolver.duplicate": trappable,
            "plumbd:policy/types.[method]resolver.drain": store | trappable,
            "plumbd:policy/types.[method]resolver.abort": store | trappable,
            "plumbd:policy/engine.[method]incoming.sniff": store,
            "plumbd:policy/engine.[method]incoming.cancelled": store | trappable,
            "plumbd:policy/engine.respond-batch": trappable,
            "plumbd:policy/engine.shutdown-requested": store,
            "plumbd:policy/engine.send-http": store | trappable,
            "plumbd:policy/engine.lifecycle-events": store | trappable,
            "plumbd:policy/engine.session-events": store | trappable,
            "plumbd:policy/engine.[method]tcp-io.read": store,
            "plumbd:policy/engine.[method]tcp-io.write": store,
            "plumbd:policy/engine.[method]tcp-io.shutdown": store,
            "plumbd:policy/process.spawn": store,
            "plumbd:policy/storage.[static]blob.read": store,
            "plumbd:policy/storage.[method]blob.size": trappable,
            "plumbd:policy/storage.[method]blob.stream": store | trappable,
            "plumbd:policy/storage.[method]blob-slot.get": store,
            "plumbd:policy/storage.[method]blob-slot.put": store,
            "plumbd:policy/storage.[method]blob-slot.remove": store,
            "plumbd:policy/storage.[method]bucket.scan": store,
            "plumbd:policy/storage.[method]bucket.commit": store,
            "plumbd:policy/rules.load-geosite": store,
            "plumbd:policy/rules.load-geoip": store,
            "plumbd:policy/rules.load-domains": store,
            "plumbd:policy/rules.load-ips": store,
            "plumbd:policy/rules.load-rules": store,
            "plumbd:policy/rules.[method]geosite.select": store,
            "plumbd:policy/rules.[method]geoip.select": store,
            "plumbd:policy/rules.[method]domain-set.matches": trappable,
            "plumbd:policy/rules.[method]ip-set.matches": trappable,
            "plumbd:policy/rules.[method]rule-set.matches-domain": trappable,
            "plumbd:policy/rules.[method]rule-set.matches-ip": trappable,
            "plumbd:policy/rules.[static]domain-set.union": store,
            "plumbd:policy/rules.[static]ip-set.union": store,
        },
        exports: {
            default: async | store,
        },
        with: {
            "plumbd:policy/engine.http-trust": crate::http_transport::HttpTrust,
            "plumbd:policy/engine.udp-affinity": plumbd_core::udp_mapping::UdpAffinity,
            "plumbd:policy/engine.udp-mapping": plumbd_core::udp_mapping::UdpMapping,
            "plumbd:policy/types.session-handler": plumbd_engine::Handler,
            "plumbd:policy/types.dns-handler": plumbd_engine::DnsHandler,
            "plumbd:policy/engine.tcp-connection": crate::network::StoredTcp,
            "plumbd:policy/engine.udp-connection": crate::network::StoredUdp,
            "plumbd:policy/engine.server": plumbd_engine::Server,
            "plumbd:policy/engine.tcp-socket": plumbd_engine::TcpSocket,
            "plumbd:policy/engine.tcp-listener": crate::socket::HostTcpListener,
            "plumbd:policy/engine.udp-socket": crate::socket::HostUdpSocket,
            "plumbd:policy/engine.tcp-udp-sockets": plumbd_engine::TcpUdpSockets,
            "plumbd:policy/engine.dial-request": crate::network::DialRequest,
            "plumbd:policy/engine.lookup": crate::network::Lookup,
            "plumbd:policy/engine.resolution": crate::network::Resolution,
            "plumbd:policy/engine.dns-request": crate::dns::DnsRequest,
            "plumbd:policy/engine.dns-query-handle": crate::dns::Query,
            "plumbd:policy/engine.dns-response": crate::dns::Response,
            "plumbd:policy/types.outbound": plumbd_engine::Outbound,
            "plumbd:policy/types.inbound": plumbd_engine::Inbound,
            "plumbd:policy/types.ip-interface": plumbd_engine::IpInterface,
            "plumbd:policy/types.attached-interface": plumbd_engine::Attached,
            "plumbd:policy/types.tailscale-control": crate::tailscale::Control,
            "plumbd:policy/types.wireguard": crate::wireguard::WireGuard,
            "plumbd:policy/types.wireguard-control": crate::wireguard::WireGuardControl,
            "plumbd:policy/types.ip-stack-builder": plumbd_engine::IpStackBuilder,
            "plumbd:policy/types.ip-stack": plumbd_engine::IpStack,
            "plumbd:policy/types.ip-routing": plumbd_engine::Routing,
            "plumbd:policy/types.dns-client": plumbd_engine::DnsClientHandle,
            "plumbd:policy/types.resolver": plumbd_engine::ResolverHandle,
            "wasi:http/types@0.3.0": wasmtime_wasi_http::p3::bindings::http::types,
            "wasi:http/client@0.3.0": wasmtime_wasi_http::p3::bindings::http::client,
            "plumbd:policy/engine.incoming": crate::dispatch::Request,
            "plumbd:policy/engine.tcp-io": crate::io::HostTcpIo,
            "plumbd:policy/engine.udp-io": crate::io::HostUdpIo,
            "plumbd:policy/process.child": crate::host_process::HostChild,
            "plumbd:policy/storage.blob": bytes::Bytes,
            "plumbd:policy/storage.blob-slot": crate::host_storage::BlobSlot,
            "plumbd:policy/storage.bucket": crate::host_storage::Bucket,
            "plumbd:policy/rules.geosite": plumbd_rules::GeoSite,
            "plumbd:policy/rules.geoip": plumbd_rules::GeoIp,
            "plumbd:policy/rules.domain-set": plumbd_rules::DomainSet,
            "plumbd:policy/rules.ip-set": plumbd_rules::IpSet,
            "plumbd:policy/rules.rule-set": plumbd_rules::RuleSet,
        },
    });
}

pub(crate) use generated::Policy as PolicyBindings;
pub(crate) use generated::plumbd::policy::{
    engine as wit_engine, process as wit_process, rules, storage, types,
};

fn nonzero_id(raw: u64, kind: &str) -> Result<NonZeroU64, types::EngineError> {
    NonZeroU64::new(raw)
        .ok_or_else(|| types::EngineError::InvalidConfig(format!("{kind} id must be non-zero")))
}

macro_rules! wit_id {
    ($($native:ty => $wit:ty),* $(,)?) => {
        $(
            impl From<$native> for $wit {
                fn from(id: $native) -> Self {
                    Self { raw: id.get() }
                }
            }
        )*
    };
}

wit_id!(
    plumbd_engine::SocketId => wit_engine::SocketId,
    plumbd_engine::DnsHandlerId => types::DnsHandlerId,
    plumbd_engine::HandlerId => types::SessionHandlerId,
    plumbd_engine::ResolverId => types::ResolverId,
    plumbd_engine::DnsClientId => types::DnsClientId,
    InboundId => types::InboundId,
    IpStackId => types::IpStackId,
    InterfaceId => types::InterfaceId,
    OutboundId => types::OutboundId,
    SessionId => types::SessionId,
);

pub(crate) fn interface_id_from_wit(
    id: types::InterfaceId,
) -> Result<InterfaceId, types::EngineError> {
    Ok(InterfaceId::from_raw(nonzero_id(id.raw, "interface")?))
}

fn origin_to_wit(origin: plumbd_engine::SessionOrigin) -> types::SessionOrigin {
    use plumbd_engine::SessionOrigin;
    match origin {
        SessionOrigin::Inbound(id) => types::SessionOrigin::Inbound(id.into()),
        SessionOrigin::Intercept { stack, interface } => {
            types::SessionOrigin::Intercept(types::InterceptOrigin {
                stack: stack.into(),
                link: interface.into(),
            })
        }
    }
}

pub(crate) fn session_id_from_wit(id: types::SessionId) -> Result<SessionId, types::EngineError> {
    Ok(SessionId::from_raw(nonzero_id(id.raw, "session")?))
}

#[cfg(not(all(
    feature = "http-inbound",
    feature = "http-outbound",
    feature = "socks5-inbound",
    feature = "socks5-outbound",
    feature = "ss2022-inbound",
    feature = "ss2022-outbound",
    feature = "vless-inbound",
    feature = "vless-outbound",
    feature = "anytls-inbound",
    feature = "anytls-outbound",
    feature = "hysteria2-inbound",
    feature = "hysteria2-outbound",
    feature = "wireguard",
    feature = "tailscale",
)))]
pub(crate) fn feature_disabled(label: &str, feature: &str) -> types::EngineError {
    types::EngineError::Other(format!("{label} requires the `{feature}` feature"))
}

pub(crate) fn borrow_handle<T: Clone + Send + 'static>(
    table: &ResourceTable,
    resource: &Resource<T>,
) -> Result<T, types::EngineError> {
    table
        .get(resource)
        .cloned()
        .map_err(|err| types::EngineError::Closed(err.to_string()))
}

impl types::EngineError {
    pub(crate) fn io(kind: types::IoErrorKind, message: String) -> Self {
        Self::Io(types::IoError { kind, message })
    }
}

// A single carrier failure can reach several DNS callers. Keep the guest
// error shareable without exposing its concrete type to the data plane.
type SharedError = std::sync::Arc<dyn std::error::Error + Send + Sync>;

impl From<types::EngineError> for std::io::Error {
    fn from(error: types::EngineError) -> Self {
        let inner: SharedError = std::sync::Arc::new(error);
        Self::other(inner)
    }
}

impl From<std::io::Error> for types::EngineError {
    fn from(error: std::io::Error) -> Self {
        if let Some(inner) = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<SharedError>())
            && let Some(inner) = inner.downcast_ref::<Self>()
        {
            return inner.clone();
        }
        Self::io(error.kind().into(), error.to_string())
    }
}

impl From<std::io::ErrorKind> for types::IoErrorKind {
    fn from(kind: std::io::ErrorKind) -> Self {
        use std::io::ErrorKind as K;
        use types::IoErrorKind as W;
        match kind {
            K::PermissionDenied => W::PermissionDenied,
            K::AddrInUse => W::AddrInUse,
            K::AddrNotAvailable => W::AddrNotAvailable,
            K::NetworkUnreachable => W::NetworkUnreachable,
            K::HostUnreachable => W::HostUnreachable,
            K::ConnectionRefused => W::ConnectionRefused,
            K::ConnectionReset => W::ConnectionReset,
            K::ConnectionAborted => W::ConnectionAborted,
            K::NotConnected => W::NotConnected,
            K::BrokenPipe => W::BrokenPipe,
            K::WriteZero => W::WriteZero,
            K::TimedOut => W::TimedOut,
            K::UnexpectedEof => W::UnexpectedEof,
            K::InvalidData => W::InvalidData,
            K::InvalidInput => W::InvalidInput,
            _ => W::Other,
        }
    }
}

pub(crate) fn map_engine_error(error: EngineError) -> types::EngineError {
    match error {
        EngineError::InvalidConfig(msg) => types::EngineError::InvalidConfig(msg),
        EngineError::NotAccepted => types::EngineError::NotAccepted,
        EngineError::Stopped | EngineError::Closed => types::EngineError::Closed(error.to_string()),
        EngineError::Core(plumbd_core::CoreError::Io(io)) => io.into(),
        EngineError::Core(plumbd_core::CoreError::Closed) => {
            types::EngineError::Closed(error.to_string())
        }
        EngineError::Core(plumbd_core::CoreError::Cancelled(cause)) => {
            let kind = match cause {
                plumbd_core::CancelCause::DeadlineExceeded => types::IoErrorKind::TimedOut,
                _ => types::IoErrorKind::Cancelled,
            };
            types::EngineError::io(kind, cause.to_string())
        }
        EngineError::Core(plumbd_core::CoreError::InvalidTarget(msg)) => {
            types::EngineError::InvalidConfig(msg)
        }
        EngineError::Core(plumbd_core::CoreError::UnsupportedTransport(_)) => {
            types::EngineError::InvalidConfig(error.to_string())
        }
        other => types::EngineError::Other(other.to_string()),
    }
}

pub(crate) fn protocol_to_wit(protocol: TransportProtocol) -> types::TransportProtocol {
    match protocol {
        TransportProtocol::Tcp => types::TransportProtocol::Tcp,
        TransportProtocol::Udp => types::TransportProtocol::Udp,
    }
}

pub(crate) fn ipv6_to_wit(ip: Ipv6Addr) -> (u64, u64) {
    let bits = ip.to_bits();
    ((bits >> 64) as u64, bits as u64)
}

pub(crate) fn ipv6_from_wit((hi, lo): (u64, u64)) -> Ipv6Addr {
    Ipv6Addr::from_bits((u128::from(hi) << 64) | u128::from(lo))
}

impl From<IpAddr> for types::IpAddress {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.to_bits()),
            IpAddr::V6(ip) => Self::V6(ipv6_to_wit(ip)),
        }
    }
}

impl From<types::IpAddress> for IpAddr {
    fn from(ip: types::IpAddress) -> Self {
        match ip {
            types::IpAddress::V4(bits) => Ipv4Addr::from_bits(bits).into(),
            types::IpAddress::V6(parts) => ipv6_from_wit(parts).into(),
        }
    }
}

impl From<SocketAddr> for types::SocketAddress {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(a) => Self::Ipv4((a.ip().to_bits(), a.port())),
            SocketAddr::V6(a) => Self::Ipv6(types::Ipv6SocketAddress {
                address: ipv6_to_wit(*a.ip()),
                port: a.port(),
                flow_info: a.flowinfo(),
                scope_id: a.scope_id(),
            }),
        }
    }
}

impl From<types::SocketAddress> for SocketAddr {
    fn from(addr: types::SocketAddress) -> Self {
        match addr {
            types::SocketAddress::Ipv4((ip, port)) => {
                Self::new(Ipv4Addr::from_bits(ip).into(), port)
            }
            types::SocketAddress::Ipv6(a) => Self::V6(SocketAddrV6::new(
                ipv6_from_wit(a.address),
                a.port,
                a.flow_info,
                a.scope_id,
            )),
        }
    }
}

pub(crate) fn endpoint_to_wit(endpoint: &Endpoint) -> types::Endpoint {
    match endpoint {
        Endpoint::Ip(addr) => types::Endpoint {
            host: types::HostAddr::Ip(addr.ip().into()),
            port: addr.port(),
        },
        Endpoint::Domain { host, port } => types::Endpoint {
            host: types::HostAddr::Domain(host.clone()),
            port: *port,
        },
    }
}

pub(crate) fn endpoint_from_wit(endpoint: types::Endpoint) -> Result<Endpoint, types::EngineError> {
    match endpoint.host {
        types::HostAddr::Ip(ip) => Ok(Endpoint::Ip(SocketAddr::new(ip.into(), endpoint.port))),
        types::HostAddr::Domain(host) => {
            if host.is_empty() {
                return Err(types::EngineError::InvalidConfig(
                    "domain host must not be empty".into(),
                ));
            }
            Ok(Endpoint::Domain {
                host,
                port: endpoint.port,
            })
        }
    }
}

pub(crate) fn socket_hints_from_wit(hints: types::SocketHints) -> SocketHints {
    SocketHints {
        interface: hints.bind_interface,
        mark: hints.mark,
        protect: hints.protect,
    }
}

#[cfg(any(
    feature = "http-inbound",
    feature = "http-outbound",
    feature = "socks5-inbound",
    feature = "socks5-outbound"
))]
fn credentials_from_wit(creds: types::Credentials) -> Credentials {
    Credentials {
        username: creds.username,
        password: creds.password,
    }
}

impl From<types::Transports> for Transports {
    fn from(value: types::Transports) -> Self {
        match value {
            types::Transports::Tcp => Self::Tcp,
            types::Transports::Udp => Self::Udp,
            types::Transports::Both => Self::Both,
        }
    }
}

impl From<Transports> for types::Transports {
    fn from(value: Transports) -> Self {
        match value {
            Transports::Tcp => Self::Tcp,
            Transports::Udp => Self::Udp,
            Transports::Both => Self::Both,
        }
    }
}

impl From<types::SniffProtocol> for SniffProtocol {
    fn from(value: types::SniffProtocol) -> Self {
        match value {
            types::SniffProtocol::Tls => Self::Tls,
            types::SniffProtocol::Http => Self::Http,
            types::SniffProtocol::Quic => Self::Quic,
            types::SniffProtocol::Http2 => Self::Http2,
            types::SniffProtocol::Dns => Self::Dns,
            types::SniffProtocol::Stun => Self::Stun,
            types::SniffProtocol::BitTorrent => Self::BitTorrent,
            types::SniffProtocol::Ssh => Self::Ssh,
        }
    }
}

impl From<SniffProtocol> for types::SniffProtocol {
    fn from(value: SniffProtocol) -> Self {
        match value {
            SniffProtocol::Tls => Self::Tls,
            SniffProtocol::Http => Self::Http,
            SniffProtocol::Quic => Self::Quic,
            SniffProtocol::Http2 => Self::Http2,
            SniffProtocol::Dns => Self::Dns,
            SniffProtocol::Stun => Self::Stun,
            SniffProtocol::BitTorrent => Self::BitTorrent,
            SniffProtocol::Ssh => Self::Ssh,
        }
    }
}

pub(crate) fn sniff_config_from_wit(cfg: types::SniffConfig) -> SniffConfig {
    let protocols = cfg.protocols.into_iter().map(Into::into).collect();
    let timeout = cfg
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or_else(|| SniffConfig::default().timeout);
    SniffConfig { protocols, timeout }
}

pub(crate) fn sniff_info_to_wit(info: &SniffInfo) -> types::SniffInfo {
    types::SniffInfo {
        protocol: info.protocol.into(),
        domain: info.domain.clone(),
    }
}

#[cfg(any(feature = "ss2022-inbound", feature = "ss2022-outbound"))]
fn ss2022_method_from_wit(method: types::Ss2022Method) -> Ss2022Method {
    match method {
        types::Ss2022Method::Aes128Gcm => Ss2022Method::Aes128Gcm,
        types::Ss2022Method::Aes256Gcm => Ss2022Method::Aes256Gcm,
        types::Ss2022Method::Chacha20Poly1305 => Ss2022Method::ChaCha20Poly1305,
    }
}

fn parse_ip_prefix(prefix: types::IpPrefix) -> Result<(IpAddr, u8), types::EngineError> {
    let address = prefix.address.parse::<IpAddr>().map_err(|error| {
        types::EngineError::InvalidConfig(format!(
            "invalid IP address '{}': {error}",
            prefix.address
        ))
    })?;
    let bits = if address.is_ipv4() { 32 } else { 128 };
    if prefix.prefix > bits {
        return Err(types::EngineError::InvalidConfig(format!(
            "IP prefix length {} exceeds {bits} for {address}",
            prefix.prefix
        )));
    }
    Ok((address, prefix.prefix))
}

pub(crate) fn prefix_from_wit(
    prefix: types::IpPrefix,
) -> Result<plumbd_engine::IpCidr, types::EngineError> {
    let (address, prefix_len) = parse_ip_prefix(prefix)?;
    Ok(plumbd_engine::IpCidr::new(address.into(), prefix_len))
}

pub(crate) fn tun_from_wit(
    tun: types::TunConfig,
) -> Result<plumbd_core::TunConfig, types::EngineError> {
    let addresses = tun
        .addresses
        .into_iter()
        .map(|addr| {
            let (address, prefix) = parse_ip_prefix(addr)?;
            Ok(plumbd_core::TunAddress { address, prefix })
        })
        .collect::<Result<Vec<_>, types::EngineError>>()?;
    Ok(plumbd_core::TunConfig {
        name: tun.name,
        mtu: tun.mtu,
        addresses,
        udp_idle_timeout: tun.udp_idle_timeout_ms.map(Duration::from_millis),
        congestion_control: match tun.congestion_control {
            Some(types::TunCongestionControl::None) => plumbd_core::TcpCongestionControl::None,
            None | Some(types::TunCongestionControl::Cubic) => {
                plumbd_core::TcpCongestionControl::Cubic
            }
        },
    })
}

#[cfg(any(feature = "vless-inbound", feature = "vless-outbound"))]
fn xhttp_config(cfg: types::XhttpConfig) -> plumbd_engine::XhttpConfig {
    use plumbd_engine::XhttpMode;
    plumbd_engine::XhttpConfig {
        host: cfg.host,
        path: cfg.path,
        mode: match cfg.mode {
            types::XhttpMode::Auto => XhttpMode::Auto,
            types::XhttpMode::PacketUp => XhttpMode::PacketUp,
            types::XhttpMode::StreamUp => XhttpMode::StreamUp,
            types::XhttpMode::StreamOne => XhttpMode::StreamOne,
        },
    }
}

pub(crate) fn protocol_from_wit(
    config: types::ProtocolConfig,
) -> Result<Protocol, types::EngineError> {
    match config {
        types::ProtocolConfig::Raw(raw) => {
            let destination = endpoint_from_wit(raw.destination)?;
            Ok(Protocol::Raw {
                destination,
                transports: raw.transports.into(),
                udp_idle_timeout: raw.udp_idle_timeout_ms.map(Duration::from_millis),
            })
        }
        #[cfg(feature = "http-inbound")]
        types::ProtocolConfig::Http(http) => Ok(Protocol::Http {
            credentials: http.credentials.map(credentials_from_wit),
        }),
        #[cfg(not(feature = "http-inbound"))]
        types::ProtocolConfig::Http(_) => Err(feature_disabled("HTTP inbound", "http-inbound")),
        #[cfg(feature = "socks5-inbound")]
        types::ProtocolConfig::Socks5(socks) => Ok(Protocol::Socks5 {
            credentials: socks.credentials.map(credentials_from_wit),
            udp_idle_timeout: socks.udp_idle_timeout_ms.map(Duration::from_millis),
        }),
        #[cfg(not(feature = "socks5-inbound"))]
        types::ProtocolConfig::Socks5(_) => {
            Err(feature_disabled("SOCKS5 inbound", "socks5-inbound"))
        }
        #[cfg(feature = "ss2022-inbound")]
        types::ProtocolConfig::Ss2022(ss) => {
            let mut cfg =
                Ss2022ServerConfig::single_user(ss2022_method_from_wit(ss.method), ss.password);
            cfg.users = ss
                .users
                .into_iter()
                .map(|u| Ss2022User {
                    name: u.name,
                    password: u.password,
                })
                .collect();
            if let Some(ms) = ss.udp_idle_timeout_ms {
                cfg.udp_idle_timeout = Duration::from_millis(ms);
            }
            Ok(Protocol::Shadowsocks2022 { config: cfg })
        }
        #[cfg(not(feature = "ss2022-inbound"))]
        types::ProtocolConfig::Ss2022(_) => Err(feature_disabled(
            "Shadowsocks 2022 inbound",
            "ss2022-inbound",
        )),
        #[cfg(feature = "vless-inbound")]
        types::ProtocolConfig::Vless(cfg) => Ok(Protocol::Vless {
            config: plumbd_engine::VlessServerConfig {
                id: cfg.id,
                decryption: cfg.decryption,
                tls: cfg.tls.map(|tls| plumbd_engine::VlessServerTls {
                    cert_pem: tls.cert_pem,
                    key_pem: tls.key_pem,
                }),
                xhttp: cfg.xhttp.map(xhttp_config),
            },
        }),
        #[cfg(not(feature = "vless-inbound"))]
        types::ProtocolConfig::Vless(_) => Err(feature_disabled("VLESS inbound", "vless-inbound")),
        #[cfg(feature = "anytls-inbound")]
        types::ProtocolConfig::Anytls(any) => {
            let mut cfg = AnyTlsServerConfig::new(any.password, any.cert_pem, any.key_pem);
            if let Some(scheme_str) = any.padding_scheme {
                cfg.padding_scheme =
                    PaddingScheme::parse(scheme_str.as_bytes()).map_err(|err| {
                        types::EngineError::InvalidConfig(format!(
                            "invalid AnyTLS padding scheme: {err}"
                        ))
                    })?;
            }
            Ok(Protocol::AnyTls { config: cfg })
        }
        #[cfg(not(feature = "anytls-inbound"))]
        types::ProtocolConfig::Anytls(_) => {
            Err(feature_disabled("AnyTLS inbound", "anytls-inbound"))
        }
        #[cfg(feature = "hysteria2-inbound")]
        types::ProtocolConfig::Hysteria2(hy2) => {
            let mut cfg = Hysteria2ServerConfig::new(hy2.password, hy2.cert_pem, hy2.key_pem);
            cfg.obfs_password = hy2.obfs_password;
            if let Some(ms) = hy2.udp_idle_timeout_ms {
                cfg.udp_idle_timeout = Duration::from_millis(ms);
            }
            Ok(Protocol::Hysteria2 { config: cfg })
        }
        #[cfg(not(feature = "hysteria2-inbound"))]
        types::ProtocolConfig::Hysteria2(_) => {
            Err(feature_disabled("Hysteria 2 inbound", "hysteria2-inbound"))
        }
    }
}

pub(crate) fn outbound_config_from_wit(
    _table: &ResourceTable,
    config: types::OutboundConfig,
) -> Result<OutboundSpec, types::EngineError> {
    match config {
        #[cfg(feature = "http-outbound")]
        types::OutboundConfig::Http(http) => Ok(OutboundSpec::Http {
            server: endpoint_from_wit(http.server)?,
            credentials: http.credentials.map(credentials_from_wit),
            carrier: borrow_handle(_table, &http.carrier)?,
        }),
        #[cfg(not(feature = "http-outbound"))]
        types::OutboundConfig::Http(_) => Err(feature_disabled("HTTP outbound", "http-outbound")),
        #[cfg(feature = "socks5-outbound")]
        types::OutboundConfig::Socks5(socks) => Ok(OutboundSpec::Socks5 {
            server: endpoint_from_wit(socks.server)?,
            credentials: socks.credentials.map(credentials_from_wit),
            carrier: borrow_handle(_table, &socks.carrier)?,
        }),
        #[cfg(not(feature = "socks5-outbound"))]
        types::OutboundConfig::Socks5(_) => {
            Err(feature_disabled("SOCKS5 outbound", "socks5-outbound"))
        }
        #[cfg(feature = "ss2022-outbound")]
        types::OutboundConfig::Ss2022(ss) => Ok(OutboundSpec::Shadowsocks2022 {
            server: endpoint_from_wit(ss.server)?,
            method: ss2022_method_from_wit(ss.method),
            password: ss.password,
            carrier: borrow_handle(_table, &ss.carrier)?,
        }),
        #[cfg(not(feature = "ss2022-outbound"))]
        types::OutboundConfig::Ss2022(_) => Err(feature_disabled(
            "Shadowsocks 2022 outbound",
            "ss2022-outbound",
        )),
        #[cfg(feature = "vless-outbound")]
        types::OutboundConfig::Vless(cfg) => Ok(OutboundSpec::Vless {
            config: plumbd_engine::VlessClientConfig {
                server: endpoint_from_wit(cfg.server)?,
                id: cfg.id,
                encryption: cfg.encryption,
                server_name: cfg.server_name,
                ca_pem: cfg.ca_pem,
                xhttp: cfg.xhttp.map(xhttp_config),
            },
            carrier: borrow_handle(_table, &cfg.carrier)?,
        }),
        #[cfg(not(feature = "vless-outbound"))]
        types::OutboundConfig::Vless(_) => {
            Err(feature_disabled("VLESS outbound", "vless-outbound"))
        }
        #[cfg(feature = "anytls-outbound")]
        types::OutboundConfig::Anytls(any) => {
            let mut cfg = AnyTlsClientConfig::new(endpoint_from_wit(any.server)?, any.password);
            cfg.server_name = any.server_name;
            cfg.ca_pem = any.ca_pem;
            if let Some(ms) = any.idle_session_timeout_ms {
                cfg.idle_session_timeout = Duration::from_millis(ms);
            }
            Ok(OutboundSpec::AnyTls {
                config: cfg,
                carrier: borrow_handle(_table, &any.carrier)?,
            })
        }
        #[cfg(not(feature = "anytls-outbound"))]
        types::OutboundConfig::Anytls(_) => {
            Err(feature_disabled("AnyTLS outbound", "anytls-outbound"))
        }
        #[cfg(feature = "hysteria2-outbound")]
        types::OutboundConfig::Hysteria2(hy2) => {
            let mut cfg = Hysteria2ClientConfig::new(endpoint_from_wit(hy2.server)?, hy2.password);
            cfg.server_name = hy2.server_name;
            cfg.ca_pem = hy2.ca_pem;
            cfg.obfs_password = hy2.obfs_password;
            if let Some(ms) = hy2.idle_session_timeout_ms {
                cfg.idle_session_timeout = Duration::from_millis(ms);
            }
            Ok(OutboundSpec::Hysteria2 {
                config: cfg,
                carrier: borrow_handle(_table, &hy2.carrier)?,
            })
        }
        #[cfg(not(feature = "hysteria2-outbound"))]
        types::OutboundConfig::Hysteria2(_) => Err(feature_disabled(
            "Hysteria 2 outbound",
            "hysteria2-outbound",
        )),
    }
}

pub(crate) fn dns_client_config_from_wit(
    table: &ResourceTable,
    config: types::DnsClientConfig,
) -> Result<DnsClientSpec, types::EngineError> {
    let upstream = match config.upstream {
        types::DnsUpstream::Udp(ep) => DnsUpstream::Udp {
            server: endpoint_from_wit(ep)?,
        },
        types::DnsUpstream::Tcp(ep) => DnsUpstream::Tcp {
            server: endpoint_from_wit(ep)?,
        },
        types::DnsUpstream::Dot(tls) => DnsUpstream::Dot {
            server: endpoint_from_wit(tls.server)?,
            server_name: tls.server_name,
            ca_pem: tls.ca_pem,
        },
        types::DnsUpstream::Doh(doh) => DnsUpstream::Doh {
            server: endpoint_from_wit(doh.server)?,
            path: doh.path,
            server_name: doh.server_name,
            ca_pem: doh.ca_pem,
        },
        types::DnsUpstream::Doq(tls) => DnsUpstream::Doq {
            server: endpoint_from_wit(tls.server)?,
            server_name: tls.server_name,
            ca_pem: tls.ca_pem,
        },
    };
    let mut dns_cfg = DnsConfig::new(upstream);
    if let Some(ms) = config.timeout_ms {
        dns_cfg.timeout = Duration::from_millis(ms);
    }
    if let Some(cap) = config.cache_capacity {
        dns_cfg.cache_capacity = cap;
    }
    let carrier = borrow_handle(table, &config.carrier)?;
    Ok(DnsClientSpec {
        config: dns_cfg,
        carrier,
    })
}

pub(crate) fn session_info_to_wit(info: &SessionInfo) -> types::SessionInfo {
    types::SessionInfo {
        id: info.id.into(),
        origin: info.origin.map(origin_to_wit),
        protocol: protocol_to_wit(info.protocol),
    }
}

impl From<plumbd_engine::EnginePhase> for types::EnginePhase {
    fn from(value: plumbd_engine::EnginePhase) -> Self {
        use plumbd_engine::EnginePhase;
        match value {
            EnginePhase::Running => Self::Running,
            EnginePhase::Draining => Self::Draining,
            EnginePhase::Aborting => Self::Aborting,
            EnginePhase::Stopped => Self::Stopped,
        }
    }
}

impl From<plumbd_engine::ResourceInfo> for types::ResourceInfo {
    fn from(value: plumbd_engine::ResourceInfo) -> Self {
        use plumbd_engine::{ResourceKind, ResourceTier};
        Self {
            id: value.id,
            kind: match value.kind {
                ResourceKind::Socket => types::ResourceKind::Socket,
                ResourceKind::Inbound => types::ResourceKind::Inbound,
                ResourceKind::IpStack => types::ResourceKind::IpStack,
                ResourceKind::Outbound => types::ResourceKind::Outbound,
                ResourceKind::DnsClient => types::ResourceKind::DnsClient,
                ResourceKind::Resolver => types::ResourceKind::Resolver,
                ResourceKind::Handler => types::ResourceKind::Handler,
                ResourceKind::DnsHandler => types::ResourceKind::DnsHandler,
            },
            tier: match value.tier {
                ResourceTier::EntryPoint => types::ResourceTier::EntryPoint,
                ResourceTier::Network => types::ResourceTier::Network,
                ResourceTier::Handler => types::ResourceTier::Handler,
                ResourceTier::Service => types::ResourceTier::Service,
            },
        }
    }
}

impl From<plumbd_engine::LifecycleEvent> for types::LifecycleEvent {
    fn from(event: plumbd_engine::LifecycleEvent) -> Self {
        use plumbd_engine::LifecycleChange;
        Self::Update(types::LifecycleUpdate {
            revision: event.revision,
            change: match event.change {
                LifecycleChange::Admitted(info) => types::LifecycleChange::Admitted(info.into()),
                LifecycleChange::Draining(info) => types::LifecycleChange::Draining(info.into()),
                LifecycleChange::Released(info) => types::LifecycleChange::Released(info.into()),
                LifecycleChange::PhaseChanged(phase) => {
                    types::LifecycleChange::PhaseChanged(phase.into())
                }
            },
        })
    }
}

impl From<plumbd_engine::SessionDecision> for types::SessionDecision {
    fn from(value: plumbd_engine::SessionDecision) -> Self {
        match value {
            plumbd_engine::SessionDecision::Relay => Self::Relay,
            plumbd_engine::SessionDecision::Reject => Self::Reject,
            plumbd_engine::SessionDecision::Drop => Self::Drop,
            plumbd_engine::SessionDecision::HijackDns => Self::HijackDns,
        }
    }
}

impl From<plumbd_engine::SessionStage> for types::SessionStage {
    fn from(value: plumbd_engine::SessionStage) -> Self {
        match value {
            plumbd_engine::SessionStage::Deciding => Self::Deciding,
            plumbd_engine::SessionStage::Establishing => Self::Establishing,
            plumbd_engine::SessionStage::Relaying => Self::Relaying,
            plumbd_engine::SessionStage::Rejecting => Self::Rejecting,
            plumbd_engine::SessionStage::Discarding => Self::Discarding,
            plumbd_engine::SessionStage::ServingDns => Self::ServingDns,
        }
    }
}

impl From<plumbd_engine::SessionEnd> for types::SessionEnd {
    fn from(value: plumbd_engine::SessionEnd) -> Self {
        match value {
            plumbd_engine::SessionEnd::Completed => Self::Completed,
            plumbd_engine::SessionEnd::Returned => Self::Returned,
            plumbd_engine::SessionEnd::Cancelled => Self::Cancelled,
            plumbd_engine::SessionEnd::Aborted => Self::Aborted,
            plumbd_engine::SessionEnd::Draining => Self::Draining,
            plumbd_engine::SessionEnd::TimedOut => Self::TimedOut,
            plumbd_engine::SessionEnd::Closed => Self::Closed,
            plumbd_engine::SessionEnd::PolicyError => Self::PolicyError,
            plumbd_engine::SessionEnd::InvalidConfig => Self::InvalidConfig,
            plumbd_engine::SessionEnd::IoError => Self::IoError,
            plumbd_engine::SessionEnd::TcpRelayError {
                side,
                operation,
                kind,
            } => Self::TcpRelayError(types::TcpRelayError {
                side: match side {
                    TcpSide::Client => types::TcpSide::Client,
                    TcpSide::Upstream => types::TcpSide::Upstream,
                    TcpSide::Unknown => types::TcpSide::Unknown,
                },
                operation: match operation {
                    TcpOperation::Accept => types::TcpOperation::Accept,
                    TcpOperation::Establish => types::TcpOperation::Establish,
                    TcpOperation::PollDirect => types::TcpOperation::PollDirect,
                    TcpOperation::Read => types::TcpOperation::Read,
                    TcpOperation::Write => types::TcpOperation::Write,
                    TcpOperation::Flush => types::TcpOperation::Flush,
                    TcpOperation::Shutdown => types::TcpOperation::Shutdown,
                    TcpOperation::Unknown => types::TcpOperation::Unknown,
                },
                kind: kind.into(),
            }),
            plumbd_engine::SessionEnd::Unsupported => Self::Unsupported,
        }
    }
}

pub(crate) fn session_snapshot_to_wit(snapshot: &SessionSnapshot) -> types::SessionSnapshot {
    types::SessionSnapshot {
        id: snapshot.id.into(),
        origin: snapshot.origin.map(origin_to_wit),
        outbound_id: snapshot.outbound.map(Into::into),
        protocol: protocol_to_wit(snapshot.protocol),
        source: snapshot.source.map(Into::into),
        destination: endpoint_to_wit(&snapshot.destination),
        target: snapshot.target.as_ref().map(endpoint_to_wit),
        stage: snapshot.stage.into(),
        decision: snapshot.decision.map(Into::into),
        decision_us: snapshot.decision_us,
        elapsed_us: snapshot.elapsed_us,
        end: snapshot.end.map(Into::into),
        tx_packets: snapshot.traffic.tx_packets,
        rx_packets: snapshot.traffic.rx_packets,
        tx_bytes: snapshot.traffic.tx_bytes,
        rx_bytes: snapshot.traffic.rx_bytes,
    }
}

impl From<EngineEvent> for types::SessionEvent {
    fn from(event: EngineEvent) -> Self {
        match &event {
            EngineEvent::SessionOpened(snap) => {
                types::SessionEvent::Opened(session_snapshot_to_wit(snap))
            }
            EngineEvent::SessionDecided(snap) => {
                types::SessionEvent::Decided(session_snapshot_to_wit(snap))
            }
            EngineEvent::SessionClosed(snap) => {
                types::SessionEvent::Closed(session_snapshot_to_wit(snap))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_session_id_is_rejected() {
        assert!(matches!(
            session_id_from_wit(types::SessionId { raw: 0 }),
            Err(types::EngineError::InvalidConfig(_))
        ));
    }

    #[test]
    fn endpoint_conversion_validates_inputs() {
        assert!(matches!(
            endpoint_from_wit(types::Endpoint {
                host: types::HostAddr::Domain(String::new()),
                port: 443,
            }),
            Err(types::EngineError::InvalidConfig(_))
        ));
        for address in ["127.0.0.1:53", "[2001:db8:1::1234]:443"] {
            let ep = Endpoint::Ip(address.parse().unwrap());
            assert_eq!(endpoint_from_wit(endpoint_to_wit(&ep)).unwrap(), ep);
        }
    }

    #[test]
    fn route_prefixes_are_validated_before_building_the_table() {
        for (address, bits) in [("192.0.2.1", 32), ("2001:db8::1", 128)] {
            let parse = |prefix| {
                prefix_from_wit(types::IpPrefix {
                    address: address.into(),
                    prefix,
                })
            };
            assert_eq!(parse(0).unwrap().prefix_len(), 0);
            assert_eq!(parse(bits).unwrap().prefix_len(), bits);
            assert!(matches!(
                parse(bits + 1),
                Err(types::EngineError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn tun_config_defaults_to_cubic_and_accepts_none() {
        let config = tun_from_wit(types::TunConfig {
            name: "tun0".into(),
            mtu: 1500,
            addresses: vec![types::IpPrefix {
                address: "198.18.0.1".into(),
                prefix: 24,
            }],
            udp_idle_timeout_ms: None,
            congestion_control: None,
        })
        .unwrap();
        assert_eq!(
            config.congestion_control,
            plumbd_core::TcpCongestionControl::Cubic
        );

        let config = tun_from_wit(types::TunConfig {
            name: "tun1".into(),
            mtu: 1500,
            addresses: vec![types::IpPrefix {
                address: "198.18.0.1".into(),
                prefix: 24,
            }],
            udp_idle_timeout_ms: Some(15_000),
            congestion_control: Some(types::TunCongestionControl::None),
        })
        .unwrap();
        assert_eq!(
            config.congestion_control,
            plumbd_core::TcpCongestionControl::None
        );
        assert_eq!(config.udp_idle_timeout, Some(Duration::from_secs(15)));

        assert!(matches!(
            tun_from_wit(types::TunConfig {
                name: "tun2".into(),
                mtu: 1500,
                addresses: vec![types::IpPrefix {
                    address: "198.18.0.1".into(),
                    prefix: 33,
                }],
                udp_idle_timeout_ms: None,
                congestion_control: None,
            }),
            Err(types::EngineError::InvalidConfig(_))
        ));
    }
}
