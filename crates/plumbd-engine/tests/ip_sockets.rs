#![cfg(all(feature = "socks5-inbound", feature = "socks5-outbound"))]
#![expect(clippy::unwrap_used, reason = "integration test setup and assertions")]

use bytes::Bytes;
use plumbd_core::{Context, DefaultPlatformHost, TcpDialer, UdpDialer};
use plumbd_engine::{Engine, Forward, OutboundSpec, Protocol, Server};
use plumbd_ip::{Action, IpInterface, IpStack, Route, memory};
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
    let start = |ip: IpAddr, queue| {
        let mut link = IpInterface::new("link", 1280, vec![queue]);
        let id = link.id();
        link.add_address(plumbd_ip::IpCidr::new(
            ip.into(),
            if ip.is_ipv4() { 32 } else { 128 },
        ))
        .unwrap();
        let stack = IpStack::new(vec![link]).unwrap();
        stack
            .router()
            .replace(vec![Route::all(Action::Local)])
            .unwrap();
        let sockets = stack.sockets();
        let task = tokio::spawn(stack.run(ctx.clone(), ctx.clone()));
        (sockets, id, task)
    };
    let (local, client_id, client_task) = start(client, a);
    let (remote, proxy_id, proxy_task) = start(proxy, b);

    // Put both echo services on the client stack. The proxy must dial back
    // across the same link, with no system socket or resolver available.
    let target = SocketAddr::new(client, 5555);
    let mut echo = local.listen_tcp(target).unwrap();
    let udp = local.bind_udp(target).unwrap();
    let mut listener = remote.listen_tcp(SocketAddr::new(proxy, 1080)).unwrap();
    let outbound = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(remote.dialer(proxy_id).unwrap()),
        })
        .unwrap();
    let server = Server::new(
        Protocol::Socks5 {
            credentials: None,
            udp_idle_timeout: None,
        },
        Forward::new(outbound),
    )
    .unwrap();
    let carrier = local.dialer(client_id).unwrap();
    let connector = Socks5Connector::new(listener.local_addr(), None, carrier.clone(), carrier);
    let serve = async {
        for _ in 0..2 {
            let input = listener.accept().await.unwrap();
            assert_eq!(input.peer.unwrap().ip(), client);
            engine.serve_stream(&ctx, &server, input).await.unwrap();
        }
    };
    let echo = async {
        let mut input = echo.accept().await.unwrap();
        assert_eq!(input.peer.unwrap().ip(), proxy);
        let mut buf = [0; 4096];
        input.stream.read_exact(&mut buf[..4]).await.unwrap();
        input.stream.write_all(&buf[..4]).await.unwrap();
        let (size, from) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(from.ip(), proxy);
        udp.send_to(&buf[..size], from).await.unwrap();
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
        drop(stream);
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
    tokio::join!(serve, echo, request);
    engine.abort().await;
    cancel.cancel();
    client_task.await.unwrap().unwrap();
    proxy_task.await.unwrap().unwrap();
}
