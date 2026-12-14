#![cfg(feature = "wireguard")]
#![expect(clippy::unwrap_used, reason = "wireguard test setup and assertions")]

use plumbd_core::{
    Context, CoreError, DefaultPlatformHost, PlatformHost, ShutdownOutcome, SocketHints,
};
use plumbd_engine::{
    Attachable, Attached, Engine, EngineError, IpCidr, IpInterface, IpStack, Routing, UdpSocket,
    WireGuard, WireGuardConfig, WireGuardControl, WireGuardPeer,
};
use plumbd_ip::memory;
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

fn engine() -> Engine {
    Engine::new(Arc::new(DefaultPlatformHost))
}

fn config(id: u8, endpoint: Option<SocketAddr>) -> WireGuardConfig {
    let peer = 3 - id;
    WireGuardConfig {
        name: "wg".into(),
        mtu: 1420,
        private_key: [id; 32],
        peers: vec![WireGuardPeer {
            public_key: PublicKey::from(&StaticSecret::from([peer; 32])).to_bytes(),
            preshared_key: Some([42; 32]),
            allowed_ips: vec![IpCidr::new(inner(peer).ip().into(), 32)],
            endpoint,
            persistent_keepalive_secs: None,
        }],
    }
}

fn inner(id: u8) -> SocketAddr {
    ([10, 0, 0, id], 0).into()
}

fn outer(id: u8) -> SocketAddr {
    ([192, 0, 2, id], 0).into()
}

fn host() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn start(engine: &Engine, interface: impl Attachable, addr: SocketAddr) -> IpStack {
    let mut builder = engine.ip_stack();
    let link = builder.attach(interface).unwrap();
    let mut routing = Routing::default();
    routing
        .add_address(&link, IpCidr::new(addr.ip().into(), 24))
        .unwrap();
    builder.start(routing).unwrap()
}

fn tunnel(engine: &Engine, socket: UdpSocket, id: u8, endpoint: Option<SocketAddr>) -> IpStack {
    let wg = engine
        .create_wireguard(config(id, endpoint), socket)
        .unwrap();
    start(engine, wg, inner(id))
}

async fn exchange(engine: &Engine, a: UdpSocket, b: UdpSocket) {
    let endpoint = b.local_addr();
    let cfg = config(1, None);
    let key = cfg.peers[0].public_key;
    let mut builder = engine.ip_stack();
    let link: Attached<WireGuard> = builder
        .attach(engine.create_wireguard(cfg, a).unwrap())
        .unwrap();
    let mut routing = Routing::default();
    routing
        .add_address(&link, IpCidr::new(inner(1).ip().into(), 24))
        .unwrap();
    assert!(matches!(link.peers().await, Err(CoreError::Closed)));
    let left = builder.start(routing).unwrap();
    let control: WireGuardControl = link.as_ref().clone();
    assert!(link.peers().await.unwrap()[0].endpoint.is_none());
    drop(link);

    let right = tunnel(engine, b, 2, None);
    // Neither side has an endpoint until a separate task supplies one.
    let control = tokio::spawn(async move {
        control.update_endpoint(key, endpoint).await.unwrap();
        control
    })
    .await
    .unwrap();
    let left_udp = left.bind_udp(inner(1)).await.unwrap();
    let right_udp = right.bind_udp(inner(2)).await.unwrap();
    // The first datagram must survive the handshake. Exercise IP fragmentation
    // above the tunnel, then use the learned outer address for a new TCP flow.
    let payload = vec![19; 3000];
    left_udp
        .send_to(&payload, right_udp.local_addr())
        .await
        .unwrap();
    let mut buf = vec![0; payload.len()];
    let (n, from) = right_udp.recv_from(&mut buf).await.unwrap();
    assert_eq!(from, left_udp.local_addr());
    assert_eq!(&buf[..n], payload);
    right_udp.send_to(b"reply", from).await.unwrap();
    assert_eq!(
        left_udp.recv_from(&mut buf).await.unwrap(),
        (5, right_udp.local_addr())
    );
    assert_eq!(&buf[..5], b"reply");
    let peers = control.peers().await.unwrap();
    let [peer] = peers.as_slice() else {
        panic!("expected one peer")
    };
    assert_eq!(peer.public_key, key);
    assert_eq!(peer.endpoint, Some(endpoint));
    assert!(peer.time_since_last_handshake.is_some());
    assert!(peer.tx_bytes > 0 && peer.rx_bytes > 0);

    let listener = left.bind_tcp(inner(1)).await.unwrap().listen().unwrap();
    let mut conn = right
        .bind_tcp(inner(2))
        .await
        .unwrap()
        .prepare_connect(listener.local_addr())
        .unwrap();
    let (ctx, _cancel) = Context::root();
    let (established, accepted) = tokio::join!(conn.establish(&ctx), listener.accept());
    established.unwrap();
    let mut incoming = accepted.unwrap();
    assert_eq!(incoming.peer.unwrap().ip(), inner(2).ip());
    let mut stream = conn.into_datapath(&ctx).await.unwrap();
    stream.write_all(b"request").await.unwrap();
    incoming.stream.read_exact(&mut buf[..7]).await.unwrap();
    assert_eq!(&buf[..7], b"request");
    incoming.stream.write_all(b"ok").await.unwrap();
    incoming.stream.shutdown().await.unwrap();
    stream.shutdown().await.unwrap();
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"ok");
    assert_eq!(incoming.stream.read(&mut buf).await.unwrap(), 0);
    drop((incoming, stream));
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
    assert!(matches!(control.peers().await, Err(CoreError::Closed)));
}

#[tokio::test]
async fn controls_are_scoped_to_one_attachment_and_cannot_keep_it_alive() {
    let engine = engine();
    let initial = SocketAddr::new(outer(1).ip(), 10001);
    let updated = SocketAddr::new(outer(2).ip(), 10002);
    let key = config(1, None).peers[0].public_key;
    let mut builder = engine.ip_stack();
    let mut attach = async |name: &str| {
        let socket = engine.system().bind_udp(host()).await.unwrap();
        let config = WireGuardConfig {
            name: name.into(),
            ..config(1, Some(initial))
        };
        builder
            .attach(engine.create_wireguard(config, socket).unwrap())
            .unwrap()
    };
    let a = attach("a").await;
    let b = attach("b").await;
    let stack = builder.start(Routing::default()).unwrap();
    assert_ne!(a.id(), b.id());
    let a_copy = a.clone();
    assert!(a_copy.outbound().is_ok());
    a.update_endpoint(key, updated).await.unwrap();
    assert!(matches!(
        a.update_endpoint([0; 32], initial).await,
        Err(CoreError::InvalidTarget(_))
    ));
    for bad in [
        host(),
        "[::1]:1000".parse().unwrap(),
        "224.0.0.1:1000".parse().unwrap(),
    ] {
        assert!(matches!(
            a.update_endpoint(key, bad).await,
            Err(CoreError::InvalidTarget(_))
        ));
    }
    assert_eq!(a.peers().await.unwrap()[0].endpoint, Some(updated));
    assert_eq!(b.peers().await.unwrap()[0].endpoint, Some(initial));
    drop(stack);
    assert!(matches!(a_copy.outbound(), Err(EngineError::Closed)));
    assert!(matches!(
        a.update_endpoint(key, initial).await,
        Err(CoreError::Closed)
    ));
    assert!(matches!(b.peers().await, Err(CoreError::Closed)));
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
}

#[tokio::test]
async fn wireguard_over_system_udp() {
    let engine = engine();
    let a = engine.system().bind_udp(host()).await.unwrap();
    let b = engine.system().bind_udp(host()).await.unwrap();
    let ports = [a.local_addr(), b.local_addr()];
    exchange(&engine, a, b).await;
    for port in ports {
        std::net::UdpSocket::bind(port).unwrap();
    }
}

#[tokio::test]
async fn wireguard_over_userspace_udp() {
    let engine = engine();
    let (a, b) = memory::pair(32);
    let client = start(&engine, IpInterface::new("client", 1500, vec![a]), outer(1));
    let server = start(&engine, IpInterface::new("server", 1500, vec![b]), outer(2));
    let a = client.bind_udp(outer(1)).await.unwrap();
    let b = server.bind_udp(outer(2)).await.unwrap();
    exchange(&engine, a, b).await;
}

#[tokio::test]
async fn dropping_the_underlay_revokes_an_active_tunnel() {
    let engine = engine();
    let (a, _b) = memory::pair(8);
    let stack = start(&engine, IpInterface::new("net", 1500, vec![a]), outer(1));
    let udp = stack.bind_udp(outer(1)).await.unwrap();
    let wg = tunnel(&engine, udp, 1, None);
    let inner = wg.bind_udp(inner(1)).await.unwrap();
    drop(stack);
    assert!(inner.recv_from(&mut [0; 1]).await.is_err());
    // The worker closes the inner port before the engine sees its exit.
    while wg.is_admitting() {
        tokio::task::yield_now().await;
    }
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn an_unstarted_interface_cannot_pin_the_udp_port() {
    let engine = engine();
    let udp = engine.system().bind_udp(host()).await.unwrap();
    let port = udp.local_addr();
    let wg = engine.create_wireguard(config(1, None), udp).unwrap();
    let mut builder = engine.ip_stack();
    let link = builder.attach(wg).unwrap();
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    std::net::UdpSocket::bind(port).unwrap();
    assert!(builder.start(Routing::default()).is_err());
    assert!(matches!(link.peers().await, Err(CoreError::Closed)));
}

#[tokio::test]
async fn rejects_another_engines_socket_or_stack_at_startup() {
    let owner = engine();
    let other = engine();
    let udp = owner.system().bind_udp(host()).await.unwrap();
    let address = udp.local_addr();
    assert!(matches!(
        other.create_wireguard(config(1, None), udp),
        Err(EngineError::InvalidConfig(_))
    ));
    let udp = owner.system().bind_udp(address).await.unwrap();
    let wg = owner.create_wireguard(config(1, None), udp).unwrap();
    let mut builder = other.ip_stack();
    builder.attach(wg).unwrap();
    assert!(builder.start(Routing::default()).is_err());
    std::net::UdpSocket::bind(address).unwrap();
    assert_eq!(owner.resource_count(), 0);
    assert_eq!(other.resource_count(), 0);
}

#[tokio::test]
async fn abort_releases_the_outer_socket_with_a_live_stack_handle() {
    let engine = engine();
    let udp = engine.system().bind_udp(host()).await.unwrap();
    let addr = udp.local_addr();
    let sink = tokio::net::UdpSocket::bind(host()).await.unwrap();
    let stack = tunnel(&engine, udp, 1, Some(sink.local_addr().unwrap()));
    let socket = stack.bind_udp(inner(1)).await.unwrap();
    socket
        .send_to(b"ping", ([10, 0, 0, 2], 4242).into())
        .await
        .unwrap();
    let (_, from) = sink.recv_from(&mut [0; 512]).await.unwrap();
    assert_eq!(from, addr);
    engine.abort().await;
    assert!(!stack.is_admitting());
    std::net::UdpSocket::bind(addr).unwrap();
}

#[tokio::test]
async fn startup_reuses_socket_configuration_and_rolls_back_all_ports_on_failure() {
    #[derive(Default)]
    struct Platform(parking_lot::Mutex<Vec<SocketAddr>>);

    impl PlatformHost for Platform {
        fn configure_socket(
            &self,
            socket: &socket2::Socket,
            hints: &SocketHints,
        ) -> plumbd_core::Result<()> {
            assert!(hints.protect);
            let mut configured = self.0.lock();
            configured.push(socket.local_addr()?.as_socket().unwrap());
            if configured.len() == 2 {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            Ok(())
        }
    }

    let platform = Arc::new(Platform::default());
    let engine = Engine::new(platform.clone());
    let a = engine.system().bind_udp(host()).await.unwrap();
    let b = engine.system().bind_udp(host()).await.unwrap();
    let addresses = [a.local_addr(), b.local_addr()];
    a.send_to(b"configured", b.local_addr()).await.unwrap();

    let mut builder = engine.ip_stack();
    let mut links = Vec::new();
    for (name, socket) in [("first", a), ("second", b)] {
        let mut cfg = config(1, None);
        cfg.name = name.into();
        let wg = engine.create_wireguard(cfg, socket).unwrap();
        links.push(builder.attach(wg).unwrap());
    }
    assert_eq!(*platform.0.lock(), [addresses[0]]);
    assert!(builder.start(Routing::default()).is_err());
    assert_eq!(*platform.0.lock(), addresses);
    for (link, addr) in links.iter().zip(addresses) {
        assert!(matches!(link.peers().await, Err(CoreError::Closed)));
        std::net::UdpSocket::bind(addr).unwrap();
    }
    assert_eq!(engine.resource_count(), 0);
}

// In one turn of the executor, queue the first packet and start shutdown.
// The final IP read must reach the outer socket before the port closes.
#[tokio::test]
async fn drain_dispatches_the_final_datagram() {
    let engine = engine();
    let socket = engine.system().bind_udp(host()).await.unwrap();
    let outer = socket.local_addr();
    let sink = std::net::UdpSocket::bind(host()).unwrap();
    sink.set_nonblocking(true).unwrap();
    let wg = engine
        .create_wireguard(config(1, Some(sink.local_addr().unwrap())), socket)
        .unwrap();
    let stack = start(&engine, IpInterface::from(wg), inner(1));
    let udp = stack.bind_udp(inner(1)).await.unwrap();
    let mut dst = inner(2);
    dst.set_port(4242);
    udp.send_to(b"ping", dst).await.unwrap();
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);

    let mut buf = [0; 512];
    let (n, from) = sink.recv_from(&mut buf).unwrap();
    assert_eq!((n, from), (148, outer));
    assert_eq!(buf[..4], [1, 0, 0, 0]); // handshake initiation
}
