#![expect(clippy::unwrap_used, reason = "socket test setup and assertions")]

use plumbd_core::{ConnState, Context, CoreError, DefaultPlatformHost, ShutdownOutcome};
use plumbd_engine::{
    Engine, EngineError, IpCidr, IpInterface, IpStack, Routing, Rule, TcpSocket, UdpSocket,
};
use plumbd_ip::memory;
use std::{net::SocketAddr, sync::Arc, task::Waker};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn stack(engine: &Engine, queue: memory::Interface, local: SocketAddr) -> IpStack {
    let mut builder = engine.ip_stack();
    let link = builder
        .attach(IpInterface::new("test", 1500, vec![queue]))
        .unwrap();
    let mut routing = Routing::default();
    routing
        .add_address(&link, IpCidr::new(local.ip().into(), 24))
        .unwrap();
    builder.start(routing).unwrap()
}

async fn tcp_exchange(client: TcpSocket, server: TcpSocket) {
    let (ctx, _cancel) = Context::root();
    let source = client.local_addr();
    let destination = server.local_addr();
    // The destination isn't listening yet. Opening early would be refused.
    let mut conn = client.prepare_connect(destination).unwrap();
    assert_eq!(conn.state(), ConnState::Lazy);
    assert_eq!(conn.meta().remote_addr, Some(destination));
    let listener = server.listen().unwrap();
    assert_eq!(listener.local_addr(), destination);
    let (opened, accepted) = tokio::join!(conn.establish(&ctx), listener.accept());
    opened.unwrap();
    let mut input = accepted.unwrap();
    assert_eq!(input.local, Some(destination));
    assert_eq!(input.peer, Some(source));
    drop(listener);
    let mut stream = conn.into_datapath(&ctx).await.unwrap();
    stream.write_u8(17).await.unwrap();
    assert_eq!(input.stream.read_u8().await.unwrap(), 17);
    input.stream.write_u8(23).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 23);
}

async fn udp_exchange(socket: UdpSocket, first: UdpSocket, second: UdpSocket) {
    let local = socket.local_addr();
    let mut buf = [0; 16];
    for peer in [first, second] {
        let remote = peer.local_addr();
        // Each peer sends first, without a prior outbound mapping.
        peer.send_to(b"request", local).await.unwrap();
        assert_eq!(socket.recv_from(&mut buf).await.unwrap(), (7, remote));
        assert_eq!(&buf[..7], b"request");
        assert_eq!(socket.send_to(&[], remote).await.unwrap(), 0);
        assert_eq!(peer.recv_from(&mut buf).await.unwrap(), (0, local));
    }
}

#[tokio::test]
async fn host_sockets_keep_their_endpoints_for_both_directions() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let system = engine.system();
    let local = loopback();
    tcp_exchange(
        system.bind_tcp(local).await.unwrap(),
        system.bind_tcp(local).await.unwrap(),
    )
    .await;
    udp_exchange(
        system.bind_udp(local).await.unwrap(),
        system.bind_udp(local).await.unwrap(),
        system.bind_udp(local).await.unwrap(),
    )
    .await;
    assert_eq!(engine.resource_count(), 0);
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
}

#[tokio::test]
async fn userspace_sockets_keep_their_endpoints_for_both_directions() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (a, b) = memory::pair(16);
    let left = ([192, 0, 2, 1], 0).into();
    let right = ([192, 0, 2, 2], 0).into();
    let client = stack(&engine, a, left);
    let server = stack(&engine, b, right);
    tcp_exchange(
        client.bind_tcp(left).await.unwrap(),
        server.bind_tcp(right).await.unwrap(),
    )
    .await;
    udp_exchange(
        client.bind_udp(left).await.unwrap(),
        server.bind_udp(right).await.unwrap(),
        server.bind_udp(right).await.unwrap(),
    )
    .await;
    engine.abort().await;
}

#[tokio::test]
async fn prepared_connect_uses_the_route_at_establishment() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (mut wire, iface) = memory::pair(16);
    let local = ([192, 0, 2, 1], 0).into();
    let stack = stack(&engine, iface, local);
    let tcp = stack.bind_tcp(local).await.unwrap();
    let source = tcp.local_addr();
    let mut conn = tcp.prepare_connect(([192, 0, 2, 2], 80).into()).unwrap();
    assert!(stack.bind_tcp(source).await.is_err());

    let mut routing = stack.routing().unwrap();
    routing.replace_rules([Rule::originated()]);
    stack.apply(routing).unwrap();
    let (ctx, _cancel) = Context::root();
    let result = tokio::select! {
        result = conn.establish(&ctx) => result,
        _ = wire.0.recv() => panic!("sent a SYN after the route was removed"),
    };
    assert!(matches!(result,
        Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NetworkUnreachable));
    assert_eq!(conn.state(), ConnState::Closed);
    drop(stack.bind_tcp(source).await.unwrap());
    engine.abort().await;
}

#[tokio::test]
async fn dropping_a_prepared_connection_releases_its_port() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let system = engine.system();
    let tcp = system.bind_tcp(loopback()).await.unwrap();
    let local = tcp.local_addr();
    let conn = tcp.prepare_connect(([127, 0, 0, 1], 80).into()).unwrap();
    assert!(system.bind_tcp(local).await.is_err());
    drop(conn);
    let tcp = system.bind_tcp(local).await.unwrap();
    assert!(tcp.prepare_connect(([0u16; 8], 80).into()).is_err());
    drop(system.bind_tcp(local).await.unwrap());
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    assert!(matches!(
        system.bind_tcp(local).await,
        Err(EngineError::Stopped)
    ));
}

#[tokio::test]
async fn pending_io_does_not_hold_ports_during_shutdown() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let system = engine.system();
    let tcp = system.bind_tcp(loopback()).await.unwrap();
    let addr = tcp.local_addr();
    let udp = system.bind_udp(loopback()).await.unwrap();
    let udp_addr = udp.local_addr();
    let listener = tcp.listen().unwrap();
    let mut buf = [0; 8];
    let mut receive = std::pin::pin!(udp.recv_from(&mut buf));
    let mut accept = std::pin::pin!(listener.accept());
    let mut cx = std::task::Context::from_waker(Waker::noop());
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert!(accept.as_mut().poll(&mut cx).is_pending());
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    // Rebind before either pending future runs again.
    let _tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
    let _udp = tokio::net::UdpSocket::bind(udp_addr).await.unwrap();
    assert!(matches!(receive.await, Err(EngineError::Closed)));
    assert!(matches!(accept.await, Err(EngineError::Closed)));
}

#[tokio::test]
async fn abort_releases_an_unpolled_connection_and_unused_reservations() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let system = engine.system();
    let pair = system.bind_both(loopback()).await.unwrap();
    let peer = pair.local_addr();
    let client = system.bind_tcp(loopback()).await.unwrap();
    let source = client.local_addr();
    let conn = client.prepare_connect(peer).unwrap();
    assert!(system.bind_tcp(source).await.is_err());
    assert!(system.bind_tcp(peer).await.is_err());
    assert!(system.bind_udp(peer).await.is_err());
    engine.abort().await;
    assert_eq!(conn.state(), ConnState::Closed);
    assert!(pair.into_inbound().is_err());
    let _tcp = tokio::net::TcpListener::bind(peer).await.unwrap();
    let _udp = tokio::net::UdpSocket::bind(peer).await.unwrap();
    let _client = tokio::net::TcpListener::bind(source).await.unwrap();
}

#[tokio::test]
async fn bound_sockets_do_not_keep_an_ip_stack_alive() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (mut wire, iface) = memory::pair(16);
    let local = ([192, 0, 2, 1], 0).into();
    let stack = stack(&engine, iface, local);
    let tcp = stack.bind_tcp(local).await.unwrap();
    let udp = stack.bind_udp(local).await.unwrap();
    let listener = stack.bind_tcp(local).await.unwrap().listen().unwrap();
    drop(stack);
    assert!(wire.0.recv().await.is_none());
    assert!(matches!(listener.accept().await, Err(EngineError::Closed)));
    assert!(matches!(tcp.listen(), Err(EngineError::Closed)));
    assert!(matches!(udp.into_inbound(), Err(EngineError::Closed)));
}
