//! Interoperability with Linux WireGuard peers in an isolated network namespace.

pub(crate) mod paths;

use super::start_echo_server;
use crate::netns::{
    TunArtifacts, build_e2e_artifacts, in_isolated_netns, run_cmd, run_in_isolated_netns,
};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use plumbd_core::{Context, DefaultPlatformHost, Endpoint, ShutdownOutcome, TransportProtocol};
use plumbd_engine::{
    Engine, EngineEvent, Forward, IpCidr, Routing, Rule, SessionOrigin, TableId, WireGuardConfig,
    WireGuardPeer,
};
use std::{
    io::Write as _,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use x25519_dalek::{PublicKey, StaticSecret};

pub(super) fn run(root: &Path, wg: &Path, release: bool) -> Result<()> {
    if !in_isolated_netns()? {
        build_e2e_artifacts(root, release)?;
        let path = wg.to_str().context("non-UTF-8 wg path")?;
        let mut args = vec![
            "interop",
            "--suite",
            "wireguard",
            "--require-all",
            "--wg",
            path,
        ];
        if release {
            args.push("--release");
        }
        return run_in_isolated_netns(
            args,
            &[
                "sh",
                "-c",
                "ip link add probe0 type wireguard && ip tuntap add mode tun dev probe1",
            ],
        );
    }
    run_cmd("ip", &["link", "set", "lo", "up"])?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(20), exercise(wg))
                .await
                .context("Linux WireGuard interop timed out")?
        })?;
    eprintln!("xtask interop: WireGuard TCP, UDP, roaming and endpoint updates passed");
    paths::verify(&TunArtifacts::resolve(root, release)?, wg)
}

fn inner(subnet: u8, host: u8) -> SocketAddr {
    ([10, 112, subnet, host], 0).into()
}

fn port(wg: &Path, name: &str) -> Result<u16> {
    let output = Command::new(wg)
        .args(["show", name, "listen-port"])
        .output()?;
    ensure!(output.status.success(), "wg show {name} failed");
    Ok(std::str::from_utf8(&output.stdout)?.trim().parse()?)
}

fn move_peer(wg: &Path, name: &str) -> Result<SocketAddr> {
    // Choose a free port in this namespace while the old one is still bound.
    let addr = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    ensure!(
        Command::new(wg)
            .args(["set", name, "listen-port", &addr.port().to_string()])
            .status()?
            .success()
    );
    ensure!(port(wg, name)? == addr.port());
    Ok(addr)
}

fn install_peer(
    wg: &Path,
    name: &str,
    allowed_ips: &str,
    server_key: &PublicKey,
    server: SocketAddr,
) -> Result<PublicKey> {
    let key = StaticSecret::random();
    run_cmd("ip", &["link", "add", name, "type", "wireguard"])?;
    let mut setup = Command::new(wg)
        .args([
            "set",
            name,
            "private-key",
            "/dev/stdin",
            "listen-port",
            "0",
            "peer",
            &STANDARD.encode(server_key.as_bytes()),
            "endpoint",
            &server.to_string(),
            "allowed-ips",
            allowed_ips,
        ])
        .stdin(Stdio::piped())
        .spawn()?;
    writeln!(
        setup.stdin.take().context("wg stdin")?,
        "{}",
        STANDARD.encode(key.as_bytes())
    )?;
    ensure!(setup.wait()?.success(), "wg set {name} failed");
    Ok(PublicKey::from(&key))
}

fn linux_peer(
    wg: &Path,
    name: &str,
    subnet: u8,
    server_key: &PublicKey,
    server: SocketAddr,
) -> Result<WireGuardPeer> {
    let key = install_peer(
        wg,
        name,
        &format!("10.112.{subnet}.0/24"),
        server_key,
        server,
    )?;
    let address = inner(subnet, 2).ip();
    run_cmd(
        "ip",
        &["address", "add", &format!("{address}/24"), "dev", name],
    )?;
    run_cmd("ip", &["link", "set", name, "up"])?;
    Ok(WireGuardPeer {
        public_key: key.to_bytes(),
        preshared_key: None,
        allowed_ips: vec![IpCidr::new(address.into(), 32)],
        endpoint: Some((Ipv4Addr::LOCALHOST, port(wg, name)?).into()),
        persistent_keepalive_secs: None,
    })
}

async fn exercise(wg: &Path) -> Result<()> {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let udp = engine
        .system()
        .bind_udp((Ipv4Addr::LOCALHOST, 0).into())
        .await?;
    let key = StaticSecret::random();
    let public = PublicKey::from(&key);
    let a = linux_peer(wg, "peer-a", 1, &public, udp.local_addr())?;
    let mut b = linux_peer(wg, "peer-b", 2, &public, udp.local_addr())?;
    // Force endpoint discovery on the second peer's first inbound handshake.
    let key_b = b.public_key;
    let original_b = b.endpoint.take();
    let interface = engine.create_wireguard(
        WireGuardConfig {
            name: "wg".into(),
            mtu: 1420,
            private_key: key.to_bytes(),
            peers: vec![a, b],
        },
        udp,
    )?;
    let mut builder = engine.ip_stack();
    let link = builder.attach(interface)?;
    let mut routing = Routing::default();
    for subnet in [1, 2] {
        routing
            .add_address(&link, IpCidr::new(inner(subnet, 1).ip().into(), 24))
            .map_err(anyhow::Error::msg)?;
    }
    let (echo_port, stop, echo) = start_echo_server().await?;
    let proxy = SocketAddr::new(inner(1, 100).ip(), 4242);
    let handler = Forward {
        outbound: engine.system().outbound()?,
        destination: Some(Endpoint::Ip((Ipv4Addr::LOCALHOST, echo_port).into())),
    };
    routing.replace_rules([
        Rule::all().lookup(TableId::LOCAL),
        Rule::originated().lookup(TableId::MAIN),
        Rule::from(&link).intercept(handler),
    ]);
    let stack = builder.start(routing)?;
    let outbound = stack.outbound()?;
    let mut events = engine.subscribe_events();
    let (ctx, _cancel) = Context::root();

    // Keep an active dial in each direction while the other side opens a
    // fresh session. Only traffic sent to the proxy should reach the handler.
    let server = TcpListener::bind(inner(1, 2)).await?;
    let mut local = outbound
        .dial_tcp(&ctx, &Endpoint::Ip(server.local_addr()?))
        .await?
        .into_datapath(&ctx)
        .await?;
    let (mut peer, source) = server.accept().await?;
    ensure!(source.ip() == inner(1, 1).ip());
    let mut client = TcpStream::connect(proxy).await?;
    let mut data = [0; 32];
    client.read_exact(&mut data[..6]).await?;
    ensure!(&data[..6] == b"ready\n");
    peer.write_all(b"reply").await?;
    local.read_exact(&mut data[..5]).await?;
    ensure!(&data[..5] == b"reply");
    client.write_all(b"proxy").await?;
    client.read_exact(&mut data[..5]).await?;
    ensure!(&data[..5] == b"proxy");

    let datagrams = UdpSocket::bind(inner(1, 2)).await?;
    let mut flow = outbound
        .dial_udp(&ctx, &Endpoint::Ip(datagrams.local_addr()?))
        .await?
        .into_datapath(&ctx)
        .await?;
    flow.send(Bytes::from_static(b"dial")).await?;
    let (n, to) = datagrams.recv_from(&mut data).await?;
    ensure!(&data[..n] == b"dial" && to.ip() == inner(1, 1).ip());
    datagrams.send_to(b"echo", proxy).await?;
    let (n, from) = datagrams.recv_from(&mut data).await?;
    ensure!(&data[..n] == b"echo" && from == proxy);
    datagrams.send_to(b"reply", to).await?;
    ensure!(flow.recv().await.as_deref() == Some(b"reply".as_slice()));

    // B starts its own handshake while A's two connections are active.
    let second = UdpSocket::bind(inner(2, 2)).await?;
    let passive = stack.bind_udp(inner(2, 1)).await?;
    second.send_to(b"before", passive.local_addr()).await?;
    let (n, sender) = passive.recv_from(&mut data).await?;
    ensure!(sender == second.local_addr()? && &data[..n] == b"before");
    let moved_a = move_peer(wg, "peer-a")?;
    datagrams.send_to(b"moved", to).await?;
    passive.send_to(b"unchanged", sender).await?;
    ensure!(flow.recv().await.as_deref() == Some(b"moved".as_slice()));
    let (n, from) = second.recv_from(&mut data).await?;
    ensure!(from == passive.local_addr() && &data[..n] == b"unchanged");
    flow.send(Bytes::from_static(b"after")).await?;
    let (n, from) = datagrams.recv_from(&mut data).await?;
    ensure!(from == to && &data[..n] == b"after");

    // A roamed through authenticated traffic. Move B explicitly before it
    // sends from its new port and keep A's existing connection in use.
    let peers = link.peers().await?;
    ensure!(peers.len() == 2 && peers[0].endpoint == Some(moved_a));
    ensure!(peers[1].public_key == key_b && peers[1].endpoint == original_b);
    let moved_b = move_peer(wg, "peer-b")?;
    link.update_endpoint(key_b, moved_b).await?;
    let updated = link.peers().await?;
    ensure!(updated.len() == 2 && updated[0].endpoint == Some(moved_a));
    ensure!(updated[1].endpoint == Some(moved_b) && updated[1].time_since_last_handshake.is_some());
    passive.send_to(b"explicit", sender).await?;
    let (n, from) = second.recv_from(&mut data).await?;
    ensure!(from == passive.local_addr() && &data[..n] == b"explicit");
    local.write_all(b"still open").await?;
    peer.read_exact(&mut data[..10]).await?;
    ensure!(&data[..10] == b"still open");

    let origin = SessionOrigin::Intercept {
        stack: stack.id(),
        interface: link.id(),
    };
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let EngineEvent::SessionOpened(session) = event
            && session.origin.is_some()
        {
            ensure!(session.origin == Some(origin) && session.destination == Endpoint::Ip(proxy));
            seen.push((session.protocol, session.source));
        }
    }
    ensure!(
        seen == [
            (TransportProtocol::Tcp, Some(client.local_addr()?)),
            (TransportProtocol::Udp, Some(datagrams.local_addr()?)),
        ],
        "unexpected sessions {seen:?}"
    );

    drop((flow, client, datagrams, second, passive));
    local.shutdown().await?;
    peer.shutdown().await?;
    ensure!(local.read(&mut data).await? == 0);
    ensure!(peer.read(&mut data).await? == 0);
    drop((local, peer));
    ensure!(engine.drain(None).await == ShutdownOutcome::Drained);
    let _ = stop.send(());
    echo.await?;
    Ok(())
}
