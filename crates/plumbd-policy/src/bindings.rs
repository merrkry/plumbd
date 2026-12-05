use plumbd_core::{Endpoint, SocketHints, TransportProtocol};
use plumbd_engine::{
    AnyTlsClientConfig, Credentials, DnsConfig, DnsResolverId, DnsResolverSpec, DnsUpstream,
    EngineError, EngineEvent, Hysteria2ClientConfig, InboundSpec, OutboundId, OutboundSpec,
    OutboundTarget, RouteDecision, SessionInfo, SessionSnapshot, SlotId, SniffConfig, SniffInfo,
    SniffProtocol, Ss2022Method,
};
#[cfg(feature = "server")]
use plumbd_engine::{
    AnyTlsServerConfig, Hysteria2ServerConfig, PaddingScheme, Ss2022ServerConfig, Ss2022User,
};
use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    num::NonZeroU64,
    time::Duration,
};

mod generated {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "plumbd:policy/policy",
        imports: {
            "plumbd:policy/engine.create-inbound": store,
            "plumbd:policy/engine.resolve-host": store,
            "plumbd:policy/engine.exchange-dns": store,
            "plumbd:policy/engine.drain-resource": store,
            "plumbd:policy/engine.abort-resource": store,
            "plumbd:policy/engine.send-http": store,
            "plumbd:policy/engine.connect-tcp": store,
            "plumbd:policy/engine.session-events": store | trappable,
            "plumbd:policy/engine.[method]tcp-connection.read": store,
            "plumbd:policy/engine.[method]tcp-connection.write": store,
            "plumbd:policy/engine.[method]tcp-connection.shutdown": store,
            "plumbd:policy/process.spawn": store,
        },
        exports: {
            default: async | store,
        },
        with: {
            "wasi:http/types@0.3.0": wasmtime_wasi_http::p3::bindings::http::types,
            "wasi:http/client@0.3.0": wasmtime_wasi_http::p3::bindings::http::client,
            "plumbd:policy/engine.tcp-connection": crate::host_engine::HostTcpConnection,
            "plumbd:policy/process.child": crate::host_process::HostChild,
        },
    });
}

pub(crate) use generated::Policy as PolicyBindings;
pub(crate) use generated::plumbd::policy::{engine as wit_engine, process as wit_process, types};

pub(crate) fn nonzero_id(raw: u64, kind: &str) -> Result<NonZeroU64, types::EngineError> {
    NonZeroU64::new(raw)
        .ok_or_else(|| types::EngineError::InvalidConfig(format!("{kind} id must be non-zero")))
}

pub(crate) fn map_engine_error(error: EngineError) -> types::EngineError {
    match error {
        EngineError::InvalidConfig(msg) => types::EngineError::InvalidConfig(msg),
        EngineError::NotFound(msg) => types::EngineError::NotFound(msg),
        EngineError::Stopped | EngineError::Closed => types::EngineError::Closed(error.to_string()),
        EngineError::Core(plumbd_core::CoreError::Io(io)) => types::EngineError::Io(io.to_string()),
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

pub(crate) fn outbound_target_from_wit(
    target: types::OutboundTarget,
) -> Result<OutboundTarget, types::EngineError> {
    match target {
        types::OutboundTarget::Direct(raw) => Ok(OutboundTarget::Direct(OutboundId::from_raw(
            nonzero_id(raw, "outbound")?,
        ))),
        types::OutboundTarget::Slot(raw) => Ok(OutboundTarget::Slot(SlotId::from_raw(nonzero_id(
            raw, "slot",
        )?))),
    }
}

fn socket_hints_from_wit(hints: types::SocketHints) -> SocketHints {
    SocketHints {
        interface: hints.bind_interface,
        mark: hints.mark,
        protect: hints.protect,
    }
}

fn credentials_from_wit(creds: types::Credentials) -> Credentials {
    Credentials {
        username: creds.username,
        password: creds.password,
    }
}

fn sniff_config_from_wit(cfg: types::SniffConfig) -> SniffConfig {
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

fn sniff_info_to_wit(info: &SniffInfo) -> types::SniffInfo {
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

fn ss2022_method_from_wit(method: types::Ss2022Method) -> Ss2022Method {
    match method {
        types::Ss2022Method::Aes128Gcm => Ss2022Method::Aes128Gcm,
        types::Ss2022Method::Aes256Gcm => Ss2022Method::Aes256Gcm,
        types::Ss2022Method::Chacha20Poly1305 => Ss2022Method::ChaCha20Poly1305,
    }
}

pub(crate) fn inbound_config_from_wit(
    config: types::InboundConfig,
) -> Result<InboundSpec, types::EngineError> {
    match config {
        types::InboundConfig::Direct(direct) => {
            let listen = direct.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid listen address '{}': {err}",
                    direct.listen
                ))
            })?;
            let destination = endpoint_from_wit(direct.destination)?;
            Ok(InboundSpec::Direct {
                listen,
                destination,
                udp: direct.udp,
                udp_idle_timeout: direct.udp_idle_timeout_ms.map(Duration::from_millis),
                sniff: direct.sniff.map(sniff_config_from_wit),
            })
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
            Ok(InboundSpec::Tun {
                config: plumbd_core::TunConfig {
                    name: tun.name,
                    mtu: tun.mtu,
                    addresses,
                    udp_idle_timeout: tun.udp_idle_timeout_ms.map(Duration::from_millis),
                },
                sniff: tun.sniff.map(sniff_config_from_wit),
            })
        }
        #[cfg(feature = "server")]
        types::InboundConfig::Http(http) => {
            let listen = http.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid HTTP listen address '{}': {err}",
                    http.listen
                ))
            })?;
            Ok(InboundSpec::Http {
                listen,
                credentials: http.credentials.map(credentials_from_wit),
                sniff: http.sniff.map(sniff_config_from_wit),
            })
        }
        #[cfg(feature = "server")]
        types::InboundConfig::Socks5(socks) => {
            let listen = socks.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid SOCKS5 listen address '{}': {err}",
                    socks.listen
                ))
            })?;
            Ok(InboundSpec::Socks5 {
                listen,
                credentials: socks.credentials.map(credentials_from_wit),
                udp_idle_timeout: socks.udp_idle_timeout_ms.map(Duration::from_millis),
                sniff: socks.sniff.map(sniff_config_from_wit),
            })
        }
        #[cfg(feature = "server")]
        types::InboundConfig::Dns(dns) => {
            let listen = dns.listen.parse().map_err(|err| {
                types::EngineError::InvalidConfig(format!(
                    "invalid DNS listen address '{}': {err}",
                    dns.listen
                ))
            })?;
            let resolver = DnsResolverId::from_raw(nonzero_id(dns.resolver_id, "dns resolver")?);
            Ok(InboundSpec::Dns {
                listen,
                udp: dns.udp,
                tcp: dns.tcp,
                resolver,
            })
        }
        #[cfg(feature = "server")]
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
            Ok(InboundSpec::Shadowsocks2022 {
                listen,
                config: cfg,
                sniff: ss.sniff.map(sniff_config_from_wit),
            })
        }
        #[cfg(feature = "server")]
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
            Ok(InboundSpec::AnyTls {
                listen,
                config: cfg,
                sniff: any.sniff.map(sniff_config_from_wit),
            })
        }
        #[cfg(feature = "server")]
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
            Ok(InboundSpec::Hysteria2 {
                listen,
                config: cfg,
                sniff: hy2.sniff.map(sniff_config_from_wit),
            })
        }
        #[cfg(not(feature = "server"))]
        types::InboundConfig::Http(_)
        | types::InboundConfig::Socks5(_)
        | types::InboundConfig::Dns(_)
        | types::InboundConfig::Ss2022(_)
        | types::InboundConfig::Anytls(_)
        | types::InboundConfig::Hysteria2(_) => Err(types::EngineError::Other(
            "server inbounds require the `server` feature".into(),
        )),
    }
}

pub(crate) fn outbound_config_from_wit(
    config: types::OutboundConfig,
) -> Result<OutboundSpec, types::EngineError> {
    match config {
        types::OutboundConfig::System(sys) => {
            let dns = sys
                .dns_resolver_id
                .map(|id| nonzero_id(id, "dns resolver").map(DnsResolverId::from_raw))
                .transpose()?;
            Ok(OutboundSpec::System {
                hints: socket_hints_from_wit(sys.hints),
                dns,
            })
        }
        types::OutboundConfig::Http(http) => Ok(OutboundSpec::Http {
            server: endpoint_from_wit(http.server)?,
            credentials: http.credentials.map(credentials_from_wit),
            carrier: OutboundId::from_raw(nonzero_id(http.carrier_id, "carrier outbound")?),
        }),
        types::OutboundConfig::Socks5(socks) => Ok(OutboundSpec::Socks5 {
            server: endpoint_from_wit(socks.server)?,
            credentials: socks.credentials.map(credentials_from_wit),
            carrier: OutboundId::from_raw(nonzero_id(socks.carrier_id, "carrier outbound")?),
        }),
        types::OutboundConfig::Ss2022(ss) => Ok(OutboundSpec::Shadowsocks2022 {
            server: endpoint_from_wit(ss.server)?,
            method: ss2022_method_from_wit(ss.method),
            password: ss.password,
            carrier: OutboundId::from_raw(nonzero_id(ss.carrier_id, "carrier outbound")?),
        }),
        types::OutboundConfig::Anytls(any) => {
            let mut cfg = AnyTlsClientConfig::new(endpoint_from_wit(any.server)?, any.password);
            cfg.server_name = any.server_name;
            cfg.ca_pem = any.ca_pem;
            if let Some(ms) = any.idle_session_timeout_ms {
                cfg.idle_session_timeout = Duration::from_millis(ms);
            }
            Ok(OutboundSpec::AnyTls {
                config: cfg,
                carrier: OutboundId::from_raw(nonzero_id(any.carrier_id, "carrier outbound")?),
            })
        }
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
                carrier: OutboundId::from_raw(nonzero_id(hy2.carrier_id, "carrier outbound")?),
            })
        }
    }
}

pub(crate) fn dns_resolver_config_from_wit(
    config: types::DnsResolverConfig,
) -> Result<DnsResolverSpec, types::EngineError> {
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
    dns_cfg.socket_hints = socket_hints_from_wit(config.socket_hints);
    if let Some(ms) = config.timeout_ms {
        dns_cfg.timeout = Duration::from_millis(ms);
    }
    if let Some(cap) = config.cache_capacity {
        dns_cfg.cache_capacity = cap;
    }
    let carrier = config
        .carrier_id
        .map(|id| nonzero_id(id, "carrier outbound").map(OutboundId::from_raw))
        .transpose()?;
    Ok(DnsResolverSpec {
        config: dns_cfg,
        carrier,
    })
}

pub(crate) fn session_info_to_wit(info: &SessionInfo) -> types::SessionInfo {
    types::SessionInfo {
        id: info.id.get(),
        inbound_id: info.inbound.get(),
        protocol: protocol_to_wit(info.protocol),
        source: format_socket_addr(info.source),
        destination: endpoint_to_wit(&info.destination),
        sniffed: info.sniffed.as_ref().map(sniff_info_to_wit),
    }
}

pub(crate) fn session_snapshot_to_wit(snapshot: &SessionSnapshot) -> types::SessionSnapshot {
    types::SessionSnapshot {
        id: snapshot.id.get(),
        inbound_id: snapshot.inbound.get(),
        outbound_id: snapshot.outbound.map(OutboundId::get),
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
    decision: types::RouteDecision,
) -> Result<RouteDecision, EngineError> {
    match decision {
        types::RouteDecision::Reject => Ok(RouteDecision::Reject),
        types::RouteDecision::Forward(target) => {
            let outbound = outbound_target_from_wit(target.outbound)
                .map_err(|err| EngineError::Policy(format!("{err:?}")))?;
            let destination = target
                .destination
                .map(endpoint_from_wit)
                .transpose()
                .map_err(|err| EngineError::Policy(format!("{err:?}")))?;
            Ok(RouteDecision::Forward {
                outbound,
                destination,
            })
        }
    }
}
