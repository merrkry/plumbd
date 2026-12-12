use plumbd_core::{Endpoint, SocketHints, TransportProtocol};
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
    DnsClientHandle, DnsClientSpec, DnsConfig, DnsUpstream, EngineError, EngineEvent, Forward,
    InboundId, OutboundId, OutboundSpec, Protocol, SessionId, SessionInfo, SessionSnapshot,
    SniffConfig, SniffInfo, SniffProtocol, Transports,
};
#[cfg(feature = "ss2022-inbound")]
use plumbd_engine::{Ss2022ServerConfig, Ss2022User};
use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    num::NonZeroU64,
    time::Duration,
};

use wasmtime::component::{Resource, ResourceTable};

mod generated {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "plumbd:policy/policy",
        imports: {
            "plumbd:policy/engine.create-inbound": store,
            "plumbd:policy/engine.resolve-host": store,
            "plumbd:policy/engine.exchange-dns": store,
            "plumbd:policy/types.[method]outbound.id": trappable,
            "plumbd:policy/types.[method]outbound.duplicate": trappable,
            "plumbd:policy/types.[method]outbound.drain": store | trappable,
            "plumbd:policy/types.[method]outbound.abort": store | trappable,
            "plumbd:policy/types.[method]inbound.id": trappable,
            "plumbd:policy/types.[method]inbound.duplicate": trappable,
            "plumbd:policy/types.[method]inbound.drain": store | trappable,
            "plumbd:policy/types.[method]inbound.abort": store | trappable,
            "plumbd:policy/types.[method]dns-client.duplicate": trappable,
            "plumbd:policy/types.[method]dns-client.drain": store | trappable,
            "plumbd:policy/types.[method]dns-client.abort": store | trappable,
            "plumbd:policy/types.[method]resolver.duplicate": trappable,
            "plumbd:policy/types.[method]resolver.drain": store | trappable,
            "plumbd:policy/types.[method]resolver.abort": store | trappable,
            "plumbd:policy/engine.[method]incoming.sniff": store,
            "plumbd:policy/engine.[method]incoming.cancelled": store | trappable,
            "plumbd:policy/engine.respond": trappable,
            "plumbd:policy/engine.shutdown-requested": store,
            "plumbd:policy/engine.send-http": store,
            "plumbd:policy/engine.connect-tcp": store,
            "plumbd:policy/engine.session-events": store | trappable,
            "plumbd:policy/engine.[method]tcp-connection.read": store,
            "plumbd:policy/engine.[method]tcp-connection.write": store,
            "plumbd:policy/engine.[method]tcp-connection.shutdown": store,
            "plumbd:policy/process.spawn": store,
            "plumbd:policy/rules.load-geosite": store,
            "plumbd:policy/rules.load-geoip": store,
            "plumbd:policy/rules.load-domains": store,
            "plumbd:policy/rules.load-ips": store,
            "plumbd:policy/rules.[method]geosite.select": store,
            "plumbd:policy/rules.[method]geoip.select": store,
            "plumbd:policy/rules.[method]domain-set.matches": trappable,
            "plumbd:policy/rules.[method]ip-set.matches": trappable,
            "plumbd:policy/rules.[static]domain-set.union": store,
            "plumbd:policy/rules.[static]ip-set.union": store,
        },
        exports: {
            default: async | store,
        },
        with: {
            "plumbd:policy/types.outbound": plumbd_engine::Outbound,
            "plumbd:policy/types.inbound": plumbd_engine::Inbound,
            "plumbd:policy/types.dns-client": plumbd_engine::DnsClientHandle,
            "plumbd:policy/types.resolver": plumbd_engine::ResolverHandle,
            "wasi:http/types@0.3.0": wasmtime_wasi_http::p3::bindings::http::types,
            "wasi:http/client@0.3.0": wasmtime_wasi_http::p3::bindings::http::client,
            "plumbd:policy/engine.incoming": crate::dispatch::Request,
            "plumbd:policy/engine.tcp-connection": crate::host_engine::HostTcpConnection,
            "plumbd:policy/process.child": crate::host_process::HostChild,
            "plumbd:policy/rules.geosite": plumbd_rules::GeoSite,
            "plumbd:policy/rules.geoip": plumbd_rules::GeoIp,
            "plumbd:policy/rules.domain-set": plumbd_rules::DomainSet,
            "plumbd:policy/rules.ip-set": plumbd_rules::IpSet,
        },
    });
}

pub(crate) use generated::Policy as PolicyBindings;
pub(crate) use generated::plumbd::policy::{
    engine as wit_engine, process as wit_process, rules, types,
};

fn nonzero_id(raw: u64, kind: &str) -> Result<NonZeroU64, types::EngineError> {
    NonZeroU64::new(raw)
        .ok_or_else(|| types::EngineError::InvalidConfig(format!("{kind} id must be non-zero")))
}

pub(crate) fn inbound_id_to_wit(id: InboundId) -> types::InboundId {
    types::InboundId { raw: id.get() }
}

pub(crate) fn outbound_id_to_wit(id: OutboundId) -> types::OutboundId {
    types::OutboundId { raw: id.get() }
}

pub(crate) fn session_id_to_wit(id: SessionId) -> types::SessionId {
    types::SessionId { raw: id.get() }
}

pub(crate) fn session_id_from_wit(id: types::SessionId) -> Result<SessionId, types::EngineError> {
    Ok(SessionId::from_raw(nonzero_id(id.raw, "session")?))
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

pub(crate) fn map_engine_error(error: EngineError) -> types::EngineError {
    match error {
        EngineError::InvalidConfig(msg) => types::EngineError::InvalidConfig(msg),
        EngineError::Stopped | EngineError::Closed => types::EngineError::Closed(error.to_string()),
        EngineError::Core(plumbd_core::CoreError::Io(io)) => types::EngineError::Io(io.to_string()),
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

fn format_ip(ip: IpAddr) -> String {
    let mut out = String::with_capacity(if ip.is_ipv4() { 15 } else { 39 });
    let _ = write!(out, "{ip}");
    out
}

fn format_socket_addr(addr: SocketAddr) -> String {
    let mut out = String::with_capacity(if addr.is_ipv4() { 21 } else { 48 });
    let _ = write!(out, "{addr}");
    out
}

pub(crate) fn endpoint_to_wit(endpoint: &Endpoint) -> types::Endpoint {
    match endpoint {
        Endpoint::Ip(addr) => types::Endpoint {
            host: types::HostAddr::Ip(format_ip(addr.ip())),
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
        types::HostAddr::Ip(ip) => {
            let parsed: IpAddr = ip.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!("invalid ip '{ip}': {err}"))
            })?;
            Ok(Endpoint::Ip(std::net::SocketAddr::new(
                parsed,
                endpoint.port,
            )))
        }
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

fn socket_hints_from_wit(hints: types::SocketHints) -> SocketHints {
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

pub(crate) fn sniff_config_from_wit(cfg: types::SniffConfig) -> SniffConfig {
    let protocols = cfg
        .protocols
        .into_iter()
        .map(|p| match p {
            types::SniffProtocol::Tls => SniffProtocol::Tls,
            types::SniffProtocol::Http => SniffProtocol::Http,
            types::SniffProtocol::Quic => SniffProtocol::Quic,
        })
        .collect();
    let timeout = cfg
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(SniffConfig::default().timeout);
    SniffConfig { protocols, timeout }
}

pub(crate) fn sniff_info_to_wit(info: &SniffInfo) -> types::SniffInfo {
    let protocol = match info.protocol {
        SniffProtocol::Tls => types::SniffProtocol::Tls,
        SniffProtocol::Http => types::SniffProtocol::Http,
        SniffProtocol::Quic => types::SniffProtocol::Quic,
    };
    types::SniffInfo {
        protocol,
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

pub(crate) enum Inbound {
    Session(std::net::SocketAddr, Protocol),
    Tun(plumbd_core::TunConfig),
    Dns {
        listen: std::net::SocketAddr,
        transports: Transports,
        client: DnsClientHandle,
    },
}

pub(crate) fn inbound_config_from_wit(
    table: &ResourceTable,
    config: types::InboundConfig,
) -> Result<Inbound, types::EngineError> {
    match config {
        types::InboundConfig::Direct(direct) => {
            let listen = direct.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid listen address '{}': {err}",
                    direct.listen
                ))
            })?;
            let destination = endpoint_from_wit(direct.destination)?;
            Ok(Inbound::Session(
                listen,
                Protocol::Direct {
                    destination,
                    transports: match direct.transports {
                        types::Transports::Tcp => Transports::Tcp,
                        types::Transports::Udp => Transports::Udp,
                        types::Transports::Both => Transports::Both,
                    },
                    udp_idle_timeout: direct.udp_idle_timeout_ms.map(Duration::from_millis),
                },
            ))
        }
        types::InboundConfig::Tun(tun) => {
            let mut addresses = Vec::with_capacity(tun.addresses.len());
            for addr in tun.addresses {
                let ip = addr.address.parse().map_err(|err| {
                    types::EngineError::InvalidConfig(format!(
                        "invalid TUN address '{}': {err}",
                        addr.address
                    ))
                })?;
                addresses.push(plumbd_core::TunAddress {
                    address: ip,
                    prefix: addr.prefix,
                });
            }
            Ok(Inbound::Tun(plumbd_core::TunConfig {
                name: tun.name,
                mtu: tun.mtu,
                addresses,
                udp_idle_timeout: tun.udp_idle_timeout_ms.map(Duration::from_millis),
                congestion_control: match tun.congestion_control {
                    Some(types::TunCongestionControl::None) => {
                        plumbd_core::TunCongestionControl::None
                    }
                    None | Some(types::TunCongestionControl::Cubic) => {
                        plumbd_core::TunCongestionControl::Cubic
                    }
                },
            }))
        }
        types::InboundConfig::Dns(dns) => {
            let listen = dns.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid DNS listen address '{}': {err}",
                    dns.listen
                ))
            })?;
            Ok(Inbound::Dns {
                listen,
                transports: match (dns.tcp, dns.udp) {
                    (true, true) => Transports::Both,
                    (true, false) => Transports::Tcp,
                    (false, true) => Transports::Udp,
                    (false, false) => {
                        return Err(types::EngineError::InvalidConfig(
                            "DNS requires TCP or UDP".into(),
                        ));
                    }
                },
                client: borrow_handle(table, &dns.client)?,
            })
        }
        #[cfg(feature = "http-inbound")]
        types::InboundConfig::Http(http) => {
            let listen = http.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid HTTP listen address '{}': {err}",
                    http.listen
                ))
            })?;
            Ok(Inbound::Session(
                listen,
                Protocol::Http {
                    credentials: http.credentials.map(credentials_from_wit),
                },
            ))
        }
        #[cfg(not(feature = "http-inbound"))]
        types::InboundConfig::Http(_) => Err(types::EngineError::Other(
            "HTTP inbound requires the `http-inbound` feature".into(),
        )),
        #[cfg(feature = "socks5-inbound")]
        types::InboundConfig::Socks5(socks) => {
            let listen = socks.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid SOCKS5 listen address '{}': {err}",
                    socks.listen
                ))
            })?;
            Ok(Inbound::Session(
                listen,
                Protocol::Socks5 {
                    credentials: socks.credentials.map(credentials_from_wit),
                    udp_idle_timeout: socks.udp_idle_timeout_ms.map(Duration::from_millis),
                },
            ))
        }
        #[cfg(not(feature = "socks5-inbound"))]
        types::InboundConfig::Socks5(_) => Err(types::EngineError::Other(
            "SOCKS5 inbound requires the `socks5-inbound` feature".into(),
        )),
        #[cfg(feature = "ss2022-inbound")]
        types::InboundConfig::Ss2022(ss) => {
            let listen = ss.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid Shadowsocks 2022 listen address '{}': {err}",
                    ss.listen
                ))
            })?;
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
            Ok(Inbound::Session(
                listen,
                Protocol::Shadowsocks2022 { config: cfg },
            ))
        }
        #[cfg(not(feature = "ss2022-inbound"))]
        types::InboundConfig::Ss2022(_) => Err(types::EngineError::Other(
            "Shadowsocks 2022 inbound requires the `ss2022-inbound` feature".into(),
        )),
        #[cfg(feature = "anytls-inbound")]
        types::InboundConfig::Anytls(any) => {
            let listen = any.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid AnyTLS listen address '{}': {err}",
                    any.listen
                ))
            })?;
            let mut cfg = AnyTlsServerConfig::new(any.password, any.cert_pem, any.key_pem);
            if let Some(scheme_str) = any.padding_scheme {
                cfg.padding_scheme =
                    PaddingScheme::parse(scheme_str.as_bytes()).map_err(|err| {
                        types::EngineError::InvalidConfig(format!(
                            "invalid AnyTLS padding scheme: {err}"
                        ))
                    })?;
            }
            Ok(Inbound::Session(listen, Protocol::AnyTls { config: cfg }))
        }
        #[cfg(not(feature = "anytls-inbound"))]
        types::InboundConfig::Anytls(_) => Err(types::EngineError::Other(
            "AnyTLS inbound requires the `anytls-inbound` feature".into(),
        )),
        #[cfg(feature = "hysteria2-inbound")]
        types::InboundConfig::Hysteria2(hy2) => {
            let listen = hy2.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid Hysteria 2 listen address '{}': {err}",
                    hy2.listen
                ))
            })?;
            let mut cfg = Hysteria2ServerConfig::new(hy2.password, hy2.cert_pem, hy2.key_pem);
            cfg.obfs_password = hy2.obfs_password;
            if let Some(ms) = hy2.udp_idle_timeout_ms {
                cfg.udp_idle_timeout = Duration::from_millis(ms);
            }
            Ok(Inbound::Session(
                listen,
                Protocol::Hysteria2 { config: cfg },
            ))
        }
        #[cfg(not(feature = "hysteria2-inbound"))]
        types::InboundConfig::Hysteria2(_) => Err(types::EngineError::Other(
            "Hysteria 2 inbound requires the `hysteria2-inbound` feature".into(),
        )),
    }
}

pub(crate) fn outbound_config_from_wit(
    table: &ResourceTable,
    config: types::OutboundConfig,
) -> Result<OutboundSpec, types::EngineError> {
    match config {
        types::OutboundConfig::System(sys) => Ok(OutboundSpec::System {
            hints: socket_hints_from_wit(sys.hints),
        }),
        types::OutboundConfig::Resolve(resolve) => Ok(OutboundSpec::Resolve {
            resolver: borrow_handle(table, &resolve.resolver)?,
            carrier: borrow_handle(table, &resolve.carrier)?,
        }),
        #[cfg(feature = "http-outbound")]
        types::OutboundConfig::Http(http) => Ok(OutboundSpec::Http {
            server: endpoint_from_wit(http.server)?,
            credentials: http.credentials.map(credentials_from_wit),
            carrier: borrow_handle(table, &http.carrier)?,
        }),
        #[cfg(not(feature = "http-outbound"))]
        types::OutboundConfig::Http(_) => Err(types::EngineError::Other(
            "HTTP outbound requires the `http-outbound` feature".into(),
        )),
        #[cfg(feature = "socks5-outbound")]
        types::OutboundConfig::Socks5(socks) => Ok(OutboundSpec::Socks5 {
            server: endpoint_from_wit(socks.server)?,
            credentials: socks.credentials.map(credentials_from_wit),
            carrier: borrow_handle(table, &socks.carrier)?,
        }),
        #[cfg(not(feature = "socks5-outbound"))]
        types::OutboundConfig::Socks5(_) => Err(types::EngineError::Other(
            "SOCKS5 outbound requires the `socks5-outbound` feature".into(),
        )),
        #[cfg(feature = "ss2022-outbound")]
        types::OutboundConfig::Ss2022(ss) => Ok(OutboundSpec::Shadowsocks2022 {
            server: endpoint_from_wit(ss.server)?,
            method: ss2022_method_from_wit(ss.method),
            password: ss.password,
            carrier: borrow_handle(table, &ss.carrier)?,
        }),
        #[cfg(not(feature = "ss2022-outbound"))]
        types::OutboundConfig::Ss2022(_) => Err(types::EngineError::Other(
            "Shadowsocks 2022 outbound requires the `ss2022-outbound` feature".into(),
        )),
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
                carrier: borrow_handle(table, &any.carrier)?,
            })
        }
        #[cfg(not(feature = "anytls-outbound"))]
        types::OutboundConfig::Anytls(_) => Err(types::EngineError::Other(
            "AnyTLS outbound requires the `anytls-outbound` feature".into(),
        )),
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
                carrier: borrow_handle(table, &hy2.carrier)?,
            })
        }
        #[cfg(not(feature = "hysteria2-outbound"))]
        types::OutboundConfig::Hysteria2(_) => Err(types::EngineError::Other(
            "Hysteria 2 outbound requires the `hysteria2-outbound` feature".into(),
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
        id: session_id_to_wit(info.id),
        inbound_id: info.inbound.map(inbound_id_to_wit),
        protocol: protocol_to_wit(info.protocol),
        source: format_socket_addr(info.source),
        destination: endpoint_to_wit(&info.destination),
    }
}

pub(crate) fn session_snapshot_to_wit(snapshot: &SessionSnapshot) -> types::SessionSnapshot {
    types::SessionSnapshot {
        id: session_id_to_wit(snapshot.id),
        inbound_id: snapshot.inbound.map(inbound_id_to_wit),
        outbound_id: snapshot.outbound.map(outbound_id_to_wit),
        protocol: protocol_to_wit(snapshot.protocol),
        source: format_socket_addr(snapshot.source),
        destination: endpoint_to_wit(&snapshot.destination),
        tx_bytes: snapshot.traffic.tx_bytes,
        rx_bytes: snapshot.traffic.rx_bytes,
    }
}

pub(crate) fn session_event_to_wit(event: &EngineEvent) -> types::SessionEvent {
    match event {
        EngineEvent::SessionOpened(snap) => {
            types::SessionEvent::Opened(session_snapshot_to_wit(snap))
        }
        EngineEvent::SessionClosed(snap) => {
            types::SessionEvent::Closed(session_snapshot_to_wit(snap))
        }
    }
}

pub(crate) fn route_decision_from_wit(
    table: &mut ResourceTable,
    decision: types::RouteDecision,
) -> Result<Option<Forward>, EngineError> {
    match decision {
        types::RouteDecision::Reject => Ok(None),
        types::RouteDecision::Forward(target) => {
            let outbound = table
                .delete(target.outbound)
                .map_err(|err| EngineError::Policy(format!("{err:?}")))?;
            let destination = target
                .destination
                .map(endpoint_from_wit)
                .transpose()
                .map_err(|err| EngineError::Policy(format!("{err:?}")))?;
            Ok(Some(Forward {
                outbound,
                destination,
            }))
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
    fn endpoint_and_route_decision_conversions_validate_inputs() {
        assert!(matches!(
            endpoint_from_wit(types::Endpoint {
                host: types::HostAddr::Domain(String::new()),
                port: 443,
            }),
            Err(types::EngineError::InvalidConfig(_))
        ));
        assert!(matches!(
            endpoint_from_wit(types::Endpoint {
                host: types::HostAddr::Ip("not-an-ip".into()),
                port: 443,
            }),
            Err(types::EngineError::InvalidConfig(_))
        ));

        let engine =
            plumbd_engine::Engine::new(std::sync::Arc::new(plumbd_core::DefaultPlatformHost));
        let handle = engine
            .create_outbound(OutboundSpec::System {
                hints: SocketHints::default(),
            })
            .unwrap();
        let id = handle.id();
        let mut table = ResourceTable::new();
        let resource = table.push(handle).unwrap();
        let decision = route_decision_from_wit(
            &mut table,
            types::RouteDecision::Forward(types::ForwardTarget {
                outbound: resource,
                destination: Some(types::Endpoint {
                    host: types::HostAddr::Domain("example.com".into()),
                    port: 443,
                }),
            }),
        )
        .unwrap();
        match decision {
            Some(Forward {
                outbound,
                destination,
            }) => {
                assert_eq!(outbound.id(), id);
                assert_eq!(
                    destination,
                    Some(Endpoint::Domain {
                        host: "example.com".into(),
                        port: 443,
                    })
                );
            }
            None => panic!("expected forward decision"),
        }
    }

    #[test]
    fn tun_inbound_config_defaults_to_cubic_and_accepts_none() {
        let default_spec = inbound_config_from_wit(
            &ResourceTable::new(),
            types::InboundConfig::Tun(types::TunInboundConfig {
                name: "tun0".into(),
                mtu: 1500,
                addresses: vec![types::TunAddress {
                    address: "198.18.0.1".into(),
                    prefix: 24,
                }],
                udp_idle_timeout_ms: None,
                congestion_control: None,
            }),
        )
        .unwrap();
        let Inbound::Tun(config) = default_spec else {
            panic!("expected Tun inbound spec");
        };
        assert_eq!(
            config.congestion_control,
            plumbd_core::TunCongestionControl::Cubic
        );

        let none_spec = inbound_config_from_wit(
            &ResourceTable::new(),
            types::InboundConfig::Tun(types::TunInboundConfig {
                name: "tun1".into(),
                mtu: 1500,
                addresses: vec![types::TunAddress {
                    address: "198.18.0.1".into(),
                    prefix: 24,
                }],
                udp_idle_timeout_ms: Some(15_000),
                congestion_control: Some(types::TunCongestionControl::None),
            }),
        )
        .unwrap();
        let Inbound::Tun(config) = none_spec else {
            panic!("expected Tun inbound spec");
        };
        assert_eq!(
            config.congestion_control,
            plumbd_core::TunCongestionControl::None
        );
        assert_eq!(config.udp_idle_timeout, Some(Duration::from_secs(15)));
    }
}
