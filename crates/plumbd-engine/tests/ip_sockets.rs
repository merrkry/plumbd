#![cfg(all(feature = "socks5-inbound", feature = "socks5-outbound"))]
#![expect(clippy::unwrap_used, reason = "integration test setup and assertions")]

use bytes::Bytes;
use plumbd_core::{Context, DefaultPlatformHost, Endpoint, ShutdownOutcome, TcpDialer, UdpDialer};
use plumbd_engine::{
    Engine, Forward, IpCidr, Protocol, Routing, Server, SessionOrigin, Transports,
};
use plumbd_ip::{IpInterface, IpStack, memory};
use plumbd_proto::socks5::Socks5Connector;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn socks5_connect_and_udp_associate_over_virtual_links() {
    for (client, proxy) in [("192.0.2.1", "192.0.2.2"), ("2001:db8::1", "2001:db8::2")] {
        exercise(client.parse().unwrap(), proxy.parse().unwrap()).await;
    }
}

async fn exercise(client: IpAddr, proxy: IpAddr) {
    let (ctx, cancel) = Context::root();
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (a, b) = memory::pair(32);
    // Keep the peer link open until its own cancellation is observed.
    let _peer_link = b.1.clone();
    let prefix = |ip: IpAddr| IpCidr::new(ip.into(), if ip.is_ipv4() { 24 } else { 64 });
    let link = IpInterface::new("client", 1280, vec![a]);
    let mut routing = plumbd_ip::Routing::default();
    routing.add_address(link.id(), prefix(client)).unwrap();
    let peer = IpStack::new(vec![link]).unwrap();
    peer.router().apply(&routing).unwrap();
    let local = peer.sockets();
    let client_task = tokio::spawn(peer.start(ctx.clone(), ctx.clone()).unwrap());

    let mut builder = engine.ip_stack();
    let link = builder
        .attach(IpInterface::new("proxy", 1280, vec![b]))
        .unwrap();
    let mut routing = Routing::default();
    routing.add_address(&link, prefix(proxy)).unwrap();
    let stack = builder.start(routing).unwrap();
    let outbound = stack.outbound().unwrap();
    drop(link);

    // Put both echo services on the client stack. The proxy must dial back
    // across the same link, with no system socket or resolver available.
    let target = SocketAddr::new(client, 5555);
    let mut echo = local.bind_tcp(target).unwrap().listen().unwrap();
    let udp = local.bind_udp(target).unwrap();
    let direct = Server::new(
        Protocol::Direct {
            destination: Endpoint::Ip(target),
            transports: Transports::Both,
            udp_idle_timeout: None,
        },
        Forward::new(outbound.clone()),
    )
    .unwrap();
    let other = stack
        .listen(SocketAddr::new(proxy, 0), direct)
        .await
        .unwrap();
    let other_addr = other.local_addr().unwrap();
    assert_ne!(other_addr.port(), 0);
    let server = Server::new(
        Protocol::Socks5 {
            credentials: None,
            udp_idle_timeout: None,
        },
        Forward::new(outbound),
    )
    .unwrap();
    let listener = stack
        .listen(SocketAddr::new(proxy, 1080), server)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let carrier = local.routed_dialer();
    let connector = Socks5Connector::new(addr, None, carrier.clone(), carrier.clone());
    let echo = async {
        let mut input = echo.accept().await.unwrap();
        assert_eq!(input.peer.unwrap().ip(), proxy);
        let mut buf = [0; 4096];
        for _ in 0..2 {
            input.stream.read_exact(&mut buf[..4]).await.unwrap();
            input.stream.write_all(&buf[..4]).await.unwrap();
        }
        assert_eq!(input.stream.read(&mut buf).await.unwrap(), 0);
        input.stream.shutdown().await.unwrap();
    };
    let datagrams = async {
        let mut buf = [0; 4096];
        for _ in 0..2 {
            let (size, from) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(from.ip(), proxy);
            udp.send_to(&buf[..size], from).await.unwrap();
        }
    };
    let request = async {
        let mut stream = connector
            .dial_tcp(&ctx, &target)
            .await
            .unwrap()
            .into_datapath(&ctx)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        let sessions = engine.sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            sessions[0].origin,
            Some(SessionOrigin::Inbound(listener.id()))
        );
        assert_eq!(sessions[0].source.unwrap().ip(), client);

        // Close an active UDP listener, then use both halves of the existing
        // TCP relay and accept a fresh SOCKS5 control connection.
        let mut direct = carrier
            .dial_udp(&ctx, &other_addr)
            .await
            .unwrap()
            .into_datapath(&ctx)
            .await
            .unwrap();
        direct.send(Bytes::from_static(b"direct")).await.unwrap();
        assert_eq!(direct.recv().await.unwrap(), b"direct"[..]);
        assert_eq!(other.drain(None).await, ShutdownOutcome::Drained);
        stream.write_all(b"pong").await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        let mut flow = connector
            .dial_udp(&ctx, &target)
            .await
            .unwrap()
            .into_datapath(&ctx)
            .await
            .unwrap();
        let data = Bytes::from(vec![42; 3000]);
        flow.send(data.clone()).await.unwrap();
        assert_eq!(flow.recv().await.unwrap(), data);
    };
    tokio::join!(echo, datagrams, request);
    engine.abort().await;
    cancel.cancel();
    client_task.await.unwrap().unwrap();
}
