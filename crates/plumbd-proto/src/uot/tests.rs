use super::*;
use plumbd_core::{
    ConnMeta, Graceful, InboundHandler, IncomingTcp, ShutdownOutcome, UdpFlow, UdpFlowSender,
    queue, udp_mapping::UdpScope,
};
use tokio::{
    io::{DuplexStream, duplex},
    sync::mpsc,
};

struct Carrier(mpsc::UnboundedSender<(DomainEndpoint, DuplexStream)>);

impl TcpDialer<DomainEndpoint> for Carrier {
    fn dial_tcp<'a>(
        &'a self,
        _: &'a Context,
        target: &'a DomainEndpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        Box::pin(async move {
            let (client, server) = duplex(1024);
            self.0.send((target.clone(), server)).unwrap();
            Ok(TcpConn::established(Box::pin(client), ConnMeta::default()))
        })
    }
}

async fn expect_bytes(peer: &mut DuplexStream, expected: &[u8]) {
    let mut actual = vec![0; expected.len()];
    peer.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn connected_handler_can_finish_before_its_last_replies_are_written() {
    struct Once;

    impl InboundHandler for Once {
        fn handle_tcp(&self, _: &Context, _: IncomingTcp) -> BoxFuture<'static, ()> {
            unreachable!()
        }

        fn handle_udp(
            &self,
            _: &Context,
            _: Option<SocketAddr>,
            _: Endpoint,
            mut flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async move {
                assert_eq!(flow.recv().await.unwrap(), b"q"[..]);
                flow.send(Bytes::from_static(b"one")).await.unwrap();
                flow.send(Bytes::from_static(b"two")).await.unwrap();
            })
        }
    }

    for abort in [false, true] {
        let (ctx, cancel) = Context::root();
        let (mut peer, stream) = duplex(3);
        peer.write_all(b"\0\x01q").await.unwrap();
        let serve = serve_length_prefixed(
            &ctx,
            None,
            Box::pin(stream),
            Arc::new(Once),
            Endpoint::domain("dns.test", 53),
        );
        let receive = async {
            expect_bytes(&mut peer, b"\0\x03o").await;
            if abort {
                cancel.cancel();
            }
            let mut tail = Vec::new();
            peer.read_to_end(&mut tail).await.unwrap();
            if abort {
                assert!(tail.is_empty());
            } else {
                assert_eq!(tail, b"ne\0\x03two");
            }
        };
        tokio::join!(serve, receive);
    }
}

#[tokio::test]
async fn connected_drains_a_partial_write_and_queued_replies_with_a_retained_sender() {
    struct Finish(mpsc::UnboundedSender<(Context, UdpFlowSender)>);

    impl InboundHandler for Finish {
        fn handle_tcp(&self, _: &Context, _: IncomingTcp) -> BoxFuture<'static, ()> {
            unreachable!()
        }

        fn handle_udp(
            &self,
            ctx: &Context,
            _: Option<SocketAddr>,
            _: Endpoint,
            flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            let finished = self.0.clone();
            let child = ctx.clone();
            Box::pin(async move {
                let (tx, mut rx) = flow.split();
                tx.send(Bytes::from_static(b"first")).await.unwrap();
                tx.send(Bytes::from_static(b"next")).await.unwrap();
                assert_eq!(rx.recv().await.unwrap(), b"q"[..]);
                tx.send(Bytes::from_static(b"last")).await.unwrap();
                finished.send((child, tx)).unwrap();
            })
        }
    }

    let ctx = Context::background();
    let (mut peer, stream) = duplex(3);
    let (tx, mut retained) = mpsc::unbounded_channel();
    let serve = serve_length_prefixed(
        &ctx,
        None,
        Box::pin(stream),
        Arc::new(Finish(tx)),
        Endpoint::domain("dns.test", 53),
    );
    let receive = async {
        // Even after reading the header the first frame cannot fit in the pipe.
        expect_bytes(&mut peer, b"\0\x05").await;
        peer.write_all(b"\0\x01q").await.unwrap();
        let (child, sender) = retained.recv().await.unwrap();
        assert_eq!(sender.try_send(Bytes::new()), Err(queue::Error::Closed));
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"first\0\x04next\0\x04last");
        assert!(child.is_cancelled());
    };
    tokio::join!(serve, receive);
}

#[tokio::test]
async fn sing_private_preserves_tcp_and_uses_connected_frames() {
    let (ctx, _cancel) = Context::root();
    let (tx, mut opened) = mpsc::unbounded_channel();
    let client = Carrier(tx).with_uot(SingUotV2);
    let target = DomainEndpoint::new("dns.test", 53);
    let _tcp = client.dial_tcp(&ctx, &target).await.unwrap();
    assert_eq!(opened.try_recv().unwrap().0, target);

    let conn = client.dial_udp(&ctx, &target).await.unwrap();
    assert!(opened.try_recv().is_err());
    let mut flow = conn.into_datapath(&ctx).await.unwrap();
    let (dest, mut peer) = opened.try_recv().unwrap();
    assert_eq!(dest, DomainEndpoint::new("sp.v2.udp-over-tcp.arpa", 0));
    expect_bytes(&mut peer, b"\x01\x03\x08dns.test\x00\x35").await;
    for data in [
        Bytes::new(),
        Bytes::from(vec![0; 65536]),
        Bytes::from_static(b"q"),
    ] {
        flow.send(data).await.unwrap();
    }
    expect_bytes(&mut peer, b"\0\0\0\x01q").await;
    peer.write_all(b"\0\0\0\x01r").await.unwrap();
    assert_eq!(flow.recv().await.unwrap(), Bytes::new());
    assert_eq!(flow.recv().await.unwrap(), b"r"[..]);
}

#[tokio::test]
async fn sing_shared_distinguishes_preamble_and_packet_addresses() {
    let (ctx, _cancel) = Context::root();
    let (tx, mut opened) = mpsc::unbounded_channel();
    let client = Carrier(tx).with_uot(SingUotV2);
    let scope = UdpScope::default();
    let addr: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let dest = Endpoint::Ip(addr);
    let (alternate, mut replies) = mpsc::unbounded_channel();
    let (mut inbound, _claim) = scope.bind_association(
        7,
        &dest,
        UdpFlow::pair(1024).0,
        move |source, payload, _| {
            alternate.send((source, payload)).unwrap();
        },
    );
    let mut flow = client
        .dial_udp(&ctx, &addr)
        .await
        .unwrap()
        .into_relay(&ctx, &dest, &mut inbound)
        .await
        .unwrap();
    let (_, mut peer) = opened.try_recv().unwrap();
    expect_bytes(&mut peer, &[0, 1, 192, 0, 2, 1, 0, 53]).await;
    flow.send(Bytes::from_static(b"q")).await.unwrap();
    expect_bytes(&mut peer, &[0, 192, 0, 2, 1, 0, 53, 0, 1, b'q']).await;
    peer.write_all(&[0, 192, 0, 2, 2, 0, 54, 0, 1, b'a'])
        .await
        .unwrap();
    peer.write_all(&[0, 192, 0, 2, 1, 0, 53, 0, 1, b'r'])
        .await
        .unwrap();
    assert_eq!(flow.recv().await.unwrap(), b"r"[..]);
    let (source, payload) = replies.try_recv().unwrap();
    assert_eq!(source, "192.0.2.2:54".parse::<SocketAddr>().unwrap());
    assert_eq!(payload, b"a"[..]);
}

#[tokio::test]
async fn xudp_first_sender_sets_default_and_end_retires_all_routes() {
    let (ctx, _cancel) = Context::root();
    let (tx, mut opened) = mpsc::unbounded_channel();
    let client = Carrier(tx).with_uot(Xudp);
    let scope = UdpScope::default();
    let open = async |addr: SocketAddr| {
        let dest = Endpoint::Ip(addr);
        let (mut inbound, claim) =
            scope.bind_association(7, &dest, UdpFlow::pair(1024).0, |_, _, _| unreachable!());
        let affinity = inbound.affinity().unwrap();
        let conn = client
            .clone()
            .dial_udp(&ctx, &addr)
            .await
            .unwrap()
            .with_resource_id(42);
        let flow = conn.into_relay(&ctx, &dest, &mut inbound).await.unwrap();
        (claim, flow, affinity.mapping(42).unwrap())
    };
    let (_a, mut a, mapping) = open("192.0.2.1:53".parse().unwrap()).await;
    let (_b, mut b, _) = open("192.0.2.2:443".parse().unwrap()).await;
    let (dest, mut peer) = opened.try_recv().unwrap();
    assert_eq!(dest, DomainEndpoint::new("v1.mux.cool", 666));
    assert!(opened.try_recv().is_err());

    // Dropping an invalid datagram must not advance New to Keep.
    b.send(Bytes::from(vec![0; 8193])).await.unwrap();
    b.send(Bytes::from_static(b"b")).await.unwrap();
    expect_bytes(&mut peer, &[0, 20, 0, 0, 1, 1, 2, 1, 187, 1, 192, 0, 2, 2]).await;
    assert_ne!(peer.read_u64().await.unwrap(), 0);
    expect_bytes(&mut peer, &[0, 1, b'b']).await;
    a.send(Bytes::from_static(b"aa")).await.unwrap();
    a.send(Bytes::new()).await.unwrap();
    a.send(Bytes::from_static(b"cc")).await.unwrap();
    for data in [b"aa", b"cc"] {
        expect_bytes(
            &mut peer,
            &[0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 192, 0, 2, 1, 0, 2],
        )
        .await;
        expect_bytes(&mut peer, data).await;
    }
    peer.write_all(&[0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 192, 0, 2, 1, 0, 1, b'A'])
        .await
        .unwrap();
    peer.write_all(&[0, 4, 0, 0, 2, 1, 0, 1, b'B'])
        .await
        .unwrap();
    assert_eq!(a.recv().await.unwrap(), b"A"[..]);
    assert_eq!(b.recv().await.unwrap(), b"B"[..]);
    let traffic = mapping.traffic();
    assert_eq!((traffic.tx_packets, traffic.tx_bytes), (3, 5));
    // End the association partway through a frame larger than the pipe.
    // The mapping only counts payloads flushed to the carrier.
    b.send(Bytes::from(vec![0; 8192])).await.unwrap();
    expect_bytes(
        &mut peer,
        &[0, 12, 0, 0, 2, 1, 2, 1, 187, 1, 192, 0, 2, 2, 32, 0],
    )
    .await;
    peer.write_all(&[0, 4, 0, 0, 3, 0]).await.unwrap();
    assert!(a.recv().await.is_none());
    assert!(b.recv().await.is_none());
    assert_eq!(mapping.traffic(), traffic);
}

struct Echo;

impl InboundHandler for Echo {
    fn handle_tcp(&self, _: &Context, _: IncomingTcp) -> BoxFuture<'static, ()> {
        unreachable!()
    }

    fn handle_udp(
        &self,
        _: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        mut flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        assert_eq!(source, Some("127.0.0.1:123".parse().unwrap()));
        assert_eq!(destination, Endpoint::Ip("192.0.2.1:1234".parse().unwrap()));
        assert!(flow.affinity().is_some());
        Box::pin(async move {
            while let Some(payload) = flow.recv().await {
                flow.send(payload).await.unwrap();
            }
        })
    }
}

#[tokio::test]
async fn xray_single_xudp_new_then_addressless_keep() {
    let (ctx, _cancel) = Context::root();
    let (mut peer, stream) = duplex(1024);
    let request = IncomingTcp::accepted(
        Some("127.0.0.1:123".parse().unwrap()),
        Endpoint::domain("v1.mux.cool", 666),
        Box::pin(stream),
    );
    let server = XudpServer::new(&Graceful::new(&ctx))
        .wrap(Arc::new(Echo))
        .handle_tcp(&ctx, request);
    let client = async {
        // Xray-core 26.11.9 Single XUDP request, without the carrier header.
        peer.write_all(&[0, 12, 0, 0, 1, 1, 2, 4, 210, 1, 192, 0, 2, 1, 0, 5])
            .await
            .unwrap();
        peer.write_all(b"first").await.unwrap();
        expect_bytes(
            &mut peer,
            &[0, 12, 0, 0, 2, 1, 2, 4, 210, 1, 192, 0, 2, 1, 0, 5],
        )
        .await;
        expect_bytes(&mut peer, b"first").await;
        peer.write_all(&[0, 4, 0, 0, 2, 1, 0, 6]).await.unwrap();
        peer.write_all(b"second").await.unwrap();
        expect_bytes(
            &mut peer,
            &[0, 12, 0, 0, 2, 1, 2, 4, 210, 1, 192, 0, 2, 1, 0, 6],
        )
        .await;
        expect_bytes(&mut peer, b"second").await;
        peer.write_all(&[0, 4, 0, 0, 3, 0]).await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    };
    tokio::join!(server, client);
}

#[tokio::test]
async fn global_id_survives_redial_after_the_last_route_closes() {
    let (ctx, _cancel) = Context::root();
    let (tx, mut opened) = mpsc::unbounded_channel();
    let client = Carrier(tx.clone()).with_uot(Xudp);
    let other = Carrier(tx).with_uot(Xudp);
    let scope = UdpScope::default();
    let mut redial = async |client: &WithUot<Carrier, Xudp>,
                            scope: &UdpScope,
                            source,
                            resource,
                            addr: SocketAddr| {
        let target = Endpoint::Ip(addr);
        let (mut inbound, claim) = scope.bind_association(
            source,
            &target,
            UdpFlow::pair(1024).0,
            |_, _, _| unreachable!(),
        );
        let affinity = inbound.affinity().unwrap();
        let mut flow = client
            .dial_udp(&ctx, &addr)
            .await
            .unwrap()
            .with_resource_id(resource)
            .into_relay(&ctx, &target, &mut inbound)
            .await
            .unwrap();
        let (_, mut wire) = opened.try_recv().unwrap();
        flow.send(Bytes::from_static(b"q")).await.unwrap();
        let len = usize::from(wire.read_u16().await.unwrap());
        let mut metadata = vec![0; len];
        wire.read_exact(&mut metadata).await.unwrap();
        assert_eq!(&metadata[..5], &[0, 0, 1, 1, 2]);
        assert_eq!(len, if addr.is_ipv4() { 20 } else { 32 });
        let id = u64::from_be_bytes(metadata[len - 8..].try_into().unwrap());
        assert_ne!(id, 0);
        expect_bytes(&mut wire, b"\0\x01q").await;
        drop(wire);
        assert!(flow.recv().await.is_none());
        drop((claim, flow));
        affinity.closed().await;
        id
    };
    let a = "192.0.2.1:53".parse().unwrap();
    let b = "192.0.2.2:443".parse().unwrap();
    let v6 = "[2001:db8::1]:53".parse().unwrap();
    let id = redial(&client, &scope, 1, 7, a).await;
    assert_eq!(redial(&client.clone(), &scope, 1, 7, b).await, id);
    assert_ne!(redial(&client, &scope, 1, 7, v6).await, id);
    assert_ne!(redial(&client, &scope, 2, 7, a).await, id);
    assert_ne!(redial(&client, &scope, 1, 8, a).await, id);
    assert_ne!(redial(&client, &UdpScope::default(), 1, 7, a).await, id);
    assert_ne!(redial(&other, &scope, 1, 7, a).await, id);

    // A private dial has no inbound identity to transfer.
    let mut flow = client
        .dial_udp(&ctx, &a)
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    let (_, mut wire) = opened.try_recv().unwrap();
    flow.send(Bytes::from_static(b"q")).await.unwrap();
    expect_bytes(
        &mut wire,
        &[0, 12, 0, 0, 1, 1, 2, 0, 53, 1, 192, 0, 2, 1, 0, 1, b'q'],
    )
    .await;
}

struct Probe(mpsc::UnboundedSender<plumbd_core::udp_mapping::UdpAffinity>);

impl InboundHandler for Probe {
    fn handle_tcp(&self, _: &Context, _: IncomingTcp) -> BoxFuture<'static, ()> {
        unreachable!()
    }

    fn handle_udp(
        &self,
        _: &Context,
        _: Option<SocketAddr>,
        _: Endpoint,
        mut flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        self.0.send(flow.affinity().unwrap()).unwrap();
        Box::pin(async move {
            let mut count = 0u8;
            while let Some(payload) = flow.recv().await {
                count += 1;
                flow.send(Bytes::from(vec![payload[0], count]))
                    .await
                    .unwrap();
            }
        })
    }
}

fn connect(server: &XudpServer, handler: &Arc<Probe>) -> DuplexStream {
    let (peer, stream) = duplex(1024);
    let server = server.clone();
    let handler = handler.clone();
    tokio::spawn(async move {
        let (ctx, _cancel) = Context::root();
        server.serve(&ctx, None, Box::pin(stream), handler).await;
    });
    peer
}

async fn write_new_header(peer: &mut DuplexStream, id: u64) {
    peer.write_all(&[0, 20, 0, 0, 1, 1, 2, 0, 53, 1, 192, 0, 2, 1])
        .await
        .unwrap();
    peer.write_u64(id).await.unwrap();
}

async fn new_packet(peer: &mut DuplexStream, id: u64, payload: u8, count: u8) {
    write_new_header(peer, id).await;
    peer.write_all(&[0, 1, payload]).await.unwrap();
    expect_bytes(
        peer,
        &[
            0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 192, 0, 2, 1, 0, 2, payload, count,
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn drain_skips_retention_and_finishes_live_and_queued_streams() {
    let (owner, _) = Context::root();
    let graceful = Graceful::new(&owner);
    let server = XudpServer::new(&graceful);
    let (tx, mut flows) = mpsc::unbounded_channel();
    let handler = Arc::new(Probe(tx));
    let mut live = connect(&server, &handler);
    new_packet(&mut live, 1, b'a', 1).await;
    let active = flows.try_recv().unwrap();
    let mut detach = async |id| {
        let mut peer = connect(&server, &handler);
        new_packet(&mut peer, id, b'b', 1).await;
        peer.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        flows.try_recv().unwrap()
    };
    let idle = detach(2).await;
    let replacing = detach(3).await;

    // Queue a complete New before the detached worker can run again.
    let (mut peer, stream) = duplex(1024);
    write_new_header(&mut peer, 3).await;
    peer.write_all(&[0, 1, b'c']).await.unwrap();
    let queued = server.serve(graceful.work(), None, Box::pin(stream), handler);
    tokio::pin!(queued);
    assert!(queued.as_mut().now_or_never().is_none());
    let start = tokio::time::Instant::now();
    graceful.begin_drain();
    idle.closed().await;
    assert!(
        start.elapsed().is_zero(),
        "idle session held drain for {:?}",
        start.elapsed()
    );
    assert!(!active.is_closed());
    assert!(!replacing.is_closed());

    live.write_all(&[0, 4, 0, 0, 2, 1, 0, 1, b'd'])
        .await
        .unwrap();
    for (stream, payload) in [(&mut live, b'd'), (&mut peer, b'c')] {
        expect_bytes(
            stream,
            &[
                0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 192, 0, 2, 1, 0, 2, payload, 2,
            ],
        )
        .await;
        stream.shutdown().await.unwrap();
    }
    queued.await;
    assert_eq!(graceful.drain(None).await, ShutdownOutcome::Drained);
    assert!(active.is_closed() && replacing.is_closed());
    assert!(start.elapsed().is_zero());
}

#[tokio::test(start_paused = true)]
async fn replacement_keeps_routes_and_only_the_current_stream_can_detach() {
    use futures_util::FutureExt;

    let (owner, cancel) = Context::root();
    let server = XudpServer::new(&Graceful::new(&owner));
    let (tx, mut flows) = mpsc::unbounded_channel();
    let handler = Arc::new(Probe(tx));
    let mut first = connect(&server, &handler);
    new_packet(&mut first, 42, b'a', 1).await;
    let affinity = flows.try_recv().unwrap();

    // A truncated New cannot displace the live stream.
    let mut broken = connect(&server, &handler);
    write_new_header(&mut broken, 42).await;
    broken.write_all(&[0, 2, b'q']).await.unwrap();
    broken.shutdown().await.unwrap();
    assert_eq!(broken.read(&mut [0]).await.unwrap(), 0);

    // Poll once with a complete datagram, then drop the caller before the
    // worker can take the queued replacement.
    let (mut abandoned, stream) = duplex(1024);
    write_new_header(&mut abandoned, 42).await;
    abandoned.write_all(&[0, 1, b'q']).await.unwrap();
    let pending = server.serve(&owner, None, Box::pin(stream), handler.clone());
    assert!(pending.now_or_never().is_none());
    assert_eq!(abandoned.read(&mut [0]).await.unwrap(), 0);
    first
        .write_all(&[0, 4, 0, 0, 2, 1, 0, 1, b'b'])
        .await
        .unwrap();
    expect_bytes(
        &mut first,
        &[0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 192, 0, 2, 1, 0, 2, b'b', 2],
    )
    .await;

    let mut second = connect(&server, &handler);
    new_packet(&mut second, 42, b'c', 3).await;
    assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    assert!(!affinity.is_closed());
    second.shutdown().await.unwrap();
    assert_eq!(second.read(&mut [0]).await.unwrap(), 0);

    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    let mut third = connect(&server, &handler);
    new_packet(&mut third, 42, b'd', 4).await;
    assert!(flows.try_recv().is_err());
    third.write_all(&[0, 4, 0, 0, 3, 0]).await.unwrap();
    assert_eq!(third.read(&mut [0]).await.unwrap(), 0);
    let detached = tokio::time::Instant::now();
    affinity.closed().await;
    assert_eq!(detached.elapsed(), std::time::Duration::from_secs(60));

    let mut after = connect(&server, &handler);
    new_packet(&mut after, 42, b'e', 1).await;
    let current = flows.try_recv().unwrap();
    assert_ne!(current.id(), affinity.id());
    cancel.cancel();
    current.closed().await;
    assert_eq!(after.read(&mut [0]).await.unwrap(), 0);
    owner.wait().await;
}

#[tokio::test]
async fn zero_id_and_distinct_authentication_scopes_never_share_routes() {
    let (owner, cancel) = Context::root();
    let graceful = Graceful::new(&owner);
    let one = XudpServer::new(&graceful);
    let two = XudpServer::new(&graceful);
    let (tx, mut flows) = mpsc::unbounded_channel();
    let handler = Arc::new(Probe(tx));
    let mut first = connect(&one, &handler);
    let mut second = connect(&two, &handler);
    new_packet(&mut first, 42, b'a', 1).await;
    new_packet(&mut second, 42, b'b', 1).await;
    assert_ne!(
        flows.try_recv().unwrap().id(),
        flows.try_recv().unwrap().id()
    );
    for _ in 0..2 {
        let mut private = connect(&one, &handler);
        new_packet(&mut private, 0, b'c', 1).await;
        let affinity = flows.try_recv().unwrap();
        drop(private);
        affinity.closed().await;
    }
    cancel.cancel();
    owner.wait().await;
}
