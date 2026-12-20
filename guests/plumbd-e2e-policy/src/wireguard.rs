//! WASI counterpart to the native fixture's isolated WireGuard paths.

use super::{parse_ip_prefixes, require_env};
use plumbd_policy_sdk::{
    EngineError, WireGuard, WireGuardConfig, WireGuardPeer, engine, relay_handler, system,
    types::{self, IpAction, IpOrigin, IpRule, TableId},
};
use std::net::{Ipv4Addr, SocketAddr};

type Result<T> = std::result::Result<T, EngineError>;

async fn link(mtu: u16, side: &str, id: u8) -> Result<WireGuard> {
    let public_key = require_env(&format!("WG_{side}_KEY"))?
        .split(',')
        .map(|byte| {
            byte.parse()
                .map_err(|_| EngineError::InvalidConfig("invalid test peer key".into()))
        })
        .collect::<Result<_>>()?;
    let endpoint: SocketAddr = require_env(&format!("WG_{side}_ENDPOINT"))?.parse()?;
    let socket = system()
        .bind_udp((Ipv4Addr::LOCALHOST, 18000 + u16::from(id)).into())
        .await?;
    engine::create_wireguard(
        &WireGuardConfig {
            name: side.into(),
            mtu,
            private_key: vec![id; 32],
            peers: vec![WireGuardPeer {
                public_key,
                preshared_key: None,
                allowed_ips: parse_ip_prefixes(if side == "REMOTE" {
                    "198.18.0.1/32,2001:db8::1/128"
                } else {
                    "192.0.2.2/32,fd00::2/128"
                })?,
                endpoint: Some(endpoint.into()),
                persistent_keepalive_secs: None,
            }],
        },
        socket,
    )
}

pub(super) async fn run(config: types::TunConfig, path: &str) -> Result<()> {
    let builder = engine::new_ip_stack()?;
    let remote = builder.attach(link(config.mtu, "REMOTE", 1).await?)?;
    let client = match path {
        "between" => builder.attach(link(config.mtu, "CLIENT", 2).await?)?.id(),
        "forward" | "proxy" => builder.attach(engine::create_tun(&config)?)?.id(),
        _ => {
            return Err(EngineError::InvalidConfig(format!(
                "unknown WireGuard path {path}"
            )));
        }
    };
    let routing = engine::new_ip_routing()?;
    for address in &config.addresses {
        routing.add_address(client, address)?;
    }
    for address in parse_ip_prefixes("198.18.0.2/30,2001:db8::2/126")? {
        routing.add_address(remote.id(), &address)?;
    }
    let stack = builder.start(routing)?;
    let routing = stack.routing()?;
    let local = IpRule {
        origin: IpOrigin::All,
        destination: None,
        action: IpAction::Lookup(TableId::LOCAL),
    };
    if path == "proxy" {
        let route = relay_handler(stack.outbound()?)?;
        routing.replace_rules(&[
            local,
            IpRule {
                origin: IpOrigin::Originated,
                destination: None,
                action: IpAction::Lookup(TableId::MAIN),
            },
            IpRule {
                origin: IpOrigin::From(client),
                destination: None,
                action: IpAction::Intercept(&route),
            },
        ])?;
    } else {
        routing.replace_rules(&[
            local,
            IpRule {
                origin: IpOrigin::All,
                destination: None,
                action: IpAction::Lookup(TableId::MAIN),
            },
        ])?;
    }
    stack.apply(routing)?;
    let listener = if path == "between" {
        let server = engine::create_server(
            &types::ProtocolConfig::Raw(types::RawInboundConfig {
                destination: "198.18.0.1:18888".parse()?,
                transports: types::Transports::Both,
                udp_idle_timeout_ms: None,
            }),
            &relay_handler(stack.outbound()?)?,
        )?;
        Some(stack.listen("192.0.2.1:18888".parse()?, &server).await?)
    } else {
        None
    };
    engine::log(
        types::LogLevel::Info,
        "wireguard_path_ready",
        "WireGuard path ready",
        &[],
    );
    engine::shutdown_requested().await;
    if let Some(listener) = listener {
        listener.drain(None).await;
    }
    stack.drain(None).await;
    Ok(())
}
