use plumbd_core::{Endpoint, SocketHints, TransportProtocol};
use plumbd_engine::{
    Credentials, DnsConfig, DnsResolverId, DnsResolverSpec, DnsUpstream, EngineError, EngineEvent,
    InboundSpec, OutboundId, OutboundSpec, OutboundTarget, RouteDecision, SessionInfo,
    SessionSnapshot, SlotId, SniffConfig, SniffInfo, SniffProtocol,
};
use std::{net::IpAddr, num::NonZeroU64, time::Duration};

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

pub(crate) fn endpoint_to_wit(endpoint: &Endpoint) -> types::Endpoint {
    match endpoint {
        Endpoint::Ip(addr) => types::Endpoint {
            host: types::HostAddr::Ip(addr.ip().to_string()),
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
        #[cfg(not(feature = "server"))]
        types::InboundConfig::Http(_)
        | types::InboundConfig::Socks5(_)
        | types::InboundConfig::Dns(_) => Err(types::EngineError::Other(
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
        source: info.source.to_string(),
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
        source: snapshot.source.to_string(),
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
