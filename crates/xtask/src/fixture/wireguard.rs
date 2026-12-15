//! Native counterpart to the E2E policy's isolated WireGuard paths.

use anyhow::{Context, Result, ensure};
use plumbd_core::{Endpoint, TunConfig};
use plumbd_engine::{
    Engine, Forward, IpCidr, Protocol, Routing, Rule, Server, TableId, Transports, WireGuard,
    WireGuardConfig, WireGuardPeer,
};
use plumbd_host::{Lifetime, hold_until_shutdown};
use std::{env, net::Ipv4Addr};

fn cidr(prefix: &str) -> Result<IpCidr> {
    let prefix = super::parse_tun_address(prefix).map_err(anyhow::Error::msg)?;
    Ok(IpCidr::new(prefix.address.into(), prefix.prefix))
}

async fn link(engine: &Engine, mtu: u16, side: &str, id: u8) -> Result<WireGuard> {
    let public_key = env::var(format!("WG_{side}_KEY"))?
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<u8>, _>>()?
        .try_into()
        .ok()
        .context("invalid test peer key")?;
    let socket = engine
        .system()
        .bind_udp((Ipv4Addr::LOCALHOST, 18000 + u16::from(id)).into())
        .await?;
    Ok(engine.create_wireguard(
        WireGuardConfig {
            name: side.into(),
            mtu,
            private_key: [id; 32],
            peers: vec![WireGuardPeer {
                public_key,
                preshared_key: None,
                allowed_ips: if side == "REMOTE" {
                    vec![cidr("198.18.0.1/32")?, cidr("2001:db8::1/128")?]
                } else {
                    vec![cidr("192.0.2.2/32")?, cidr("fd00::2/128")?]
                },
                endpoint: Some(env::var(format!("WG_{side}_ENDPOINT"))?.parse()?),
                persistent_keepalive_secs: None,
            }],
        },
        socket,
    )?)
}

pub(super) async fn start(engine: &Engine, config: TunConfig, path: &str) -> Result<Lifetime> {
    ensure!(
        crate::netns::in_isolated_netns()?,
        "WireGuard fixture requires an isolated namespace"
    );
    let mut builder = engine.ip_stack();
    let remote = builder.attach(link(engine, config.mtu, "REMOTE", 1).await?)?;
    let addresses = config.addresses.clone();
    let client = match path {
        "between" => builder
            .attach(link(engine, config.mtu, "CLIENT", 2).await?)?
            .id(),
        "forward" | "proxy" => builder.attach(engine.create_tun(config)?)?.id(),
        _ => anyhow::bail!("unknown WireGuard path {path}"),
    };
    let mut routing = Routing::default();
    for address in addresses {
        routing
            .add_address(client, IpCidr::new(address.address.into(), address.prefix))
            .map_err(anyhow::Error::msg)?;
    }
    for prefix in ["198.18.0.2/30", "2001:db8::2/126"] {
        routing
            .add_address(remote.id(), cidr(prefix)?)
            .map_err(anyhow::Error::msg)?;
    }
    let stack = builder.start(routing)?;
    let mut routing = stack.routing()?;
    let local = Rule::all().lookup(TableId::LOCAL);
    if path == "proxy" {
        routing.replace_rules([
            local,
            Rule::originated().lookup(TableId::MAIN),
            Rule::from(client).intercept(Forward::new(stack.outbound()?)),
        ]);
    } else {
        routing.replace_rules([local, Rule::all().lookup(TableId::MAIN)]);
    }
    stack.apply(routing)?;
    let listener = if path == "between" {
        let server = Server::new(
            Protocol::Direct {
                destination: Endpoint::Ip("198.18.0.1:18888".parse()?),
                transports: Transports::Both,
                udp_idle_timeout: None,
            },
            Forward::new(stack.outbound()?),
        )?;
        Some(stack.listen("192.0.2.1:18888".parse()?, server).await?)
    } else {
        None
    };
    tracing::info!("WireGuard path ready");
    Ok(hold_until_shutdown((stack, listener)))
}
