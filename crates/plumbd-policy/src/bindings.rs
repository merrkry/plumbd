use plumbd_core::{Endpoint, SocketHints, TransportProtocol};
use plumbd_engine::{
    EngineError, EngineEvent, InboundSpec, OutboundId, OutboundSpec, OutboundTarget, RouteDecision,
    SessionInfo, SessionSnapshot, SlotId,
};
use std::{net::IpAddr, num::NonZeroU64, time::Duration};

mod generated {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "plumbd:policy/policy",
        imports: {
            "plumbd:policy/engine.create-inbound": store,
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
            Ok(InboundSpec::Tun(plumbd_core::TunConfig {
                name: tun.name,
                mtu: tun.mtu,
                addresses,
                udp_idle_timeout: tun.udp_idle_timeout_ms.map(Duration::from_millis),
            }))
        }
    }
}

pub(crate) fn outbound_config_from_wit(
    config: types::OutboundConfig,
) -> Result<OutboundSpec, types::EngineError> {
    match config {
        types::OutboundConfig::System(hints) => Ok(OutboundSpec::System {
            hints: SocketHints {
                interface: hints.bind_interface,
                mark: hints.mark,
                protect: hints.protect,
            },
        }),
    }
}

pub(crate) fn session_info_to_wit(info: &SessionInfo) -> types::SessionInfo {
    types::SessionInfo {
        id: info.id.get(),
        inbound_id: info.inbound.get(),
        protocol: protocol_to_wit(info.protocol),
        source: info.source.to_string(),
        destination: endpoint_to_wit(&info.destination),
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
