use super::*;
use crate::IpSockets;
use plumbd_core::UdpDialer;
use std::io::ErrorKind;

fn stack(local: SocketAddr, queues: Vec<memory::Interface>) -> IpStack {
    let link = IpInterface::new("link", 1280, queues);
    let mut routing = Routing::default();
    routing
        .add_address(link.id(), host_address(local.ip()))
        .unwrap();
    routing.replace_table(crate::TableId::MAIN, defaults(link.id()));
    let stack = IpStack::new(vec![link]).unwrap();
    stack.router().apply(&routing).unwrap();
    stack
}

fn run(stack: IpStack) -> (IpSockets, Running) {
    (stack.sockets(), Running::start(stack))
}

#[tokio::test(start_paused = true)]
async fn direct_tcp_replays_a_prefix_and_streams_across_receive_windows() -> std::io::Result<()> {
    let flow = test_flow(false, 443, 8080);
    let (a, b) = memory::pair(8);
    // Both stacks own a device. Keep the link up until both have drained
    // so the first stack to exit cannot signal device EOF to the other.
    let link = (a.1.clone(), b.1.clone());
    let (client, left) = run(stack(flow.source, vec![a]));
    let (server, right) = run(stack(flow.destination, vec![b]));
    let dialer = client.routed_dialer();
    let mut listener = server.bind_tcp(flow.destination)?.listen()?;
    let (mut source, mut first) =
        tokio::try_join!(dialer.connect(flow.destination), listener.accept())?;
    let (mut sink, second) = tokio::try_join!(dialer.connect(flow.destination), listener.accept())?;

    source.write_all(b"prefix and tail").await?;
    let mut sniffed = [0; 6];
    first.stream.read_exact(&mut sniffed).await?;
    let counters = plumbd_core::TrafficCounters::new();
    let relay = first
        .stream
        .as_mut()
        .take_over(
            &mut Bytes::copy_from_slice(&sniffed),
            &mut Some(second.stream),
            &counters,
        )
        .unwrap();
    let payload: Vec<u8> = (0..=255).cycle().take(512 * 1024 + 7).collect();
    let send = async {
        source.write_all(&payload).await?;
        source.shutdown().await?;
        let mut reply = Vec::new();
        source.read_to_end(&mut reply).await?;
        assert_eq!(reply, b"ack");
        Ok(())
    };
    let receive = async {
        let mut data = Vec::new();
        sink.read_to_end(&mut data).await?;
        assert_eq!(data.strip_prefix(b"prefix and tail"), Some(&payload[..]));
        sink.write_all(b"ack").await?;
        sink.shutdown().await
    };
    tokio::try_join!(
        async { relay.await.map_err(std::io::Error::other) },
        send,
        receive
    )?;
    let stats = counters.snapshot();
    assert_eq!(
        stats.tx_bytes,
        (b"prefix and tail".len() + payload.len()) as u64
    );
    assert_eq!(stats.rx_bytes, 3);
    drop((source, sink, listener));
    tokio::join!(left.drain(), right.drain());
    drop(link);
    Ok(())
}

#[test]
fn ports_are_scoped_by_stack_address_and_transport() {
    let flow = test_flow(false, 8080, 0);
    let (_peer, a) = memory::pair(1);
    let (_peer, b) = memory::pair(1);
    let first = stack(flow.destination, vec![a]);
    let second = stack(flow.destination, vec![b]);
    let sockets = first.sockets();
    let tcp = sockets.bind_tcp(flow.destination).unwrap();
    let addr = tcp.local_addr();
    assert!(addr.port() >= 49152);
    assert_eq!(
        sockets.bind_tcp(addr).err().unwrap().kind(),
        ErrorKind::AddrInUse
    );
    let udp = sockets.bind_udp(addr).unwrap();
    assert_eq!(
        sockets.bind_udp(addr).err().unwrap().kind(),
        ErrorKind::AddrInUse
    );
    let _other = second.sockets().bind_tcp(addr).unwrap();
    assert_eq!(
        sockets.bind_udp(flow.source).err().unwrap().kind(),
        ErrorKind::AddrNotAvailable
    );
    assert!(
        sockets
            .dialer(second.router().interfaces().next().unwrap())
            .is_err()
    );
    assert!(
        sockets
            .dialer(first.router().interfaces().next().unwrap())
            .unwrap()
            .with_source(flow.source.ip())
            .is_err()
    );
    drop((udp, tcp));
    let _udp = sockets.bind_udp(addr).unwrap();
    let _tcp = sockets.bind_tcp(addr).unwrap();
    drop(first);
    assert!(sockets.bind_tcp(flow.destination).is_err());
}

#[tokio::test]
async fn assigning_an_address_enables_local_delivery_and_socket_binding() {
    let flow = test_flow(false, 443, 8080);
    let ((_wire, input), queue) = memory::pair(8);
    let link = IpInterface::new("unnumbered", 1280, vec![queue]);
    let id = link.id();
    let (sockets, running) = run(IpStack::new(vec![link]).unwrap());
    let dialer = sockets.dialer(id).unwrap();
    let local = flow.destination;
    assert_eq!(
        sockets.bind_tcp(local).err().unwrap().kind(),
        ErrorKind::AddrNotAvailable
    );
    assert!(dialer.clone().with_source(local.ip()).is_err());
    let address = crate::IpCidr::new(local.ip().into(), 24);
    let mut routing = Routing::default();
    routing.add_address(id, address).unwrap();
    assert!(routing.add_address(id, address).is_err());
    running.router.apply(&routing).unwrap();
    dialer.with_source(local.ip()).unwrap();
    let _listener = sockets.bind_tcp(local).unwrap().listen().unwrap();
    let udp = sockets.bind_udp(local).unwrap();
    for frame in udp::Encoder::new(1280, 1)
        .encode(flow.source, local, b"local")
        .unwrap()
    {
        input.send(frame).await.unwrap();
    }
    let mut buf = [0; 5];
    assert_eq!(udp.recv_from(&mut buf).await.unwrap(), (5, flow.source));
    assert_eq!(&buf, b"local");
    routing.remove_address(id, address);
    running.router.apply(&routing).unwrap();
    assert_eq!(
        sockets
            .bind_udp(SocketAddr::new(local.ip(), 0))
            .err()
            .unwrap()
            .kind(),
        ErrorKind::AddrNotAvailable
    );
    running.drain().await;
}

#[tokio::test(start_paused = true)]
async fn active_open_selects_source_and_dispatches_replies_across_queues() {
    let (inputs, mut wire, queues) = memory_queues(3);
    let link = IpInterface::new("uplink", 1280, queues);
    let peer = test_flow(false, 443, 0).source;
    let source = test_flow(false, 443, 0).destination.ip();
    let id = link.id();
    let mut routing = Routing::default();
    for ip in [
        "2001:db8::1".parse().unwrap(),
        "192.0.2.9".parse().unwrap(),
        source,
    ] {
        routing.add_address(id, host_address(ip)).unwrap();
    }
    let (sockets, running) = run(IpStack::new(vec![link]).unwrap());
    running.router.apply(&routing).unwrap();
    let dialer = sockets.dialer(id).unwrap().with_source(source).unwrap();
    let open = tokio::spawn(async move { dialer.connect(peer).await });
    let (syn, repr) = parse_tcp_frame(&wire.recv().await.unwrap());
    assert_eq!(syn.destination, peer);
    assert_eq!(syn.source.ip(), source);
    assert!(syn.source.port() >= 49152);
    assert_eq!(repr.control, TcpControl::Syn);
    assert!(sockets.bind_tcp(syn.source).is_err());
    let reply = FlowKey {
        source: peer,
        destination: syn.source,
    };
    inputs[0]
        .send(build_tcp_segment(
            reply,
            9,
            Some(repr.seq_number.0.wrapping_add(1)),
            TcpControl::Rst,
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(
        open.await.unwrap().err().unwrap().kind(),
        ErrorKind::ConnectionRefused
    );
    let _rebound = sockets.bind_tcp(syn.source).unwrap();
    running.drain().await;
}

#[tokio::test(start_paused = true)]
async fn cancelling_or_timing_out_a_syn_releases_the_port() {
    let flow = test_flow(true, 443, 0);
    let ((mut wire, _input), queue) = memory::pair(128);
    let (sockets, running) = run(stack(flow.destination, vec![queue]));
    let dialer = sockets
        .dialer(running.router.interfaces().next().unwrap())
        .unwrap();
    let attempt = dialer.clone();
    let open = tokio::spawn(async move { attempt.connect(flow.source).await });
    let (syn, _) = parse_tcp_frame(&wire.recv().await.unwrap());
    open.abort();
    assert!(open.await.is_err());
    let (_, reset) = parse_tcp_frame(&wire.recv().await.unwrap());
    assert_eq!(reset.control, TcpControl::Rst);
    let _rebound = sockets.bind_tcp(syn.source).unwrap();
    let open = tokio::spawn(async move { dialer.connect(flow.source).await });
    let (syn, _) = parse_tcp_frame(&wire.recv().await.unwrap());
    assert_eq!(
        open.await.unwrap().err().unwrap().kind(),
        ErrorKind::TimedOut
    );
    let _rebound = sockets.bind_tcp(syn.source).unwrap();
    running.drain().await;
}

#[tokio::test]
async fn addressed_udp_keeps_one_local_port_across_peers() {
    let flow = test_flow(false, 53, 0);
    let ((mut wire, input), queue) = memory::pair(8);
    let (sockets, running) = run(stack(flow.destination, vec![queue]));
    let socket = sockets.bind_udp(flow.destination).unwrap();
    let local = socket.local_addr().unwrap();
    let peers = [flow.source, "192.0.2.3:5353".parse().unwrap()];
    let mut decoder = Decoder::default();
    for peer in peers {
        socket.send_to(b"request", peer).await.unwrap();
        let frame = wire.recv().await.unwrap();
        let packet = decoder.decode(&frame, Instant::now()).unwrap();
        let (sent, data) = packet.udp().unwrap();
        assert_eq!(sent.source, local);
        assert_eq!(sent.destination, peer);
        assert_eq!(data, b"request");
    }

    let encoder = udp::Encoder::new(1280, 1);
    for peer in peers.into_iter().rev() {
        for frame in encoder.encode(peer, local, b"reply").unwrap() {
            input.send(frame).await.unwrap();
        }
        let mut buf = [0; 8];
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, peer);
        assert_eq!(&buf[..n], b"reply");
    }
    running.drain().await;
}

#[tokio::test]
async fn udp_batch_sends_only_a_valid_prefix_to_one_peer() {
    for ipv6 in [false, true] {
        let flow = test_flow(ipv6, 53, 5300);
        let ((mut wire, _input), queue) = memory::pair(8);
        let (sockets, running) = run(stack(flow.destination, vec![queue]));
        let socket = sockets.bind_udp(flow.destination).unwrap();
        let a = flow.source;
        let b = SocketAddr::new(a.ip(), 5353);
        let oversized = vec![0; udp::max_payload(b) + 1];
        let packets: &[(&[u8], SocketAddr)] = &[
            (b"", a),
            (b"one", a),
            (b"two", b),
            (b"three", b),
            (&oversized, b),
            (b"four", a),
        ];
        let mut gso = true;
        let mut send = async |batch: &[(&[u8], SocketAddr)]| {
            std::future::poll_fn(|cx| socket.poll_send_batch(cx, batch, &mut gso)).await
        };
        assert_eq!(send(&[]).await.unwrap(), 0);
        assert_eq!(send(packets).await.unwrap(), 2);
        assert_eq!(send(&packets[2..]).await.unwrap(), 2);
        assert_eq!(
            send(&packets[4..]).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(send(&packets[5..]).await.unwrap(), 1);

        let mut decoder = Decoder::default();
        for &(expected, peer) in packets[..4].iter().chain(&packets[5..]) {
            let frame = wire.recv().await.unwrap();
            let packet = decoder.decode(&frame, Instant::now()).unwrap();
            let (sent, payload) = packet.udp().unwrap();
            assert_eq!(sent.source, flow.destination);
            assert_eq!(sent.destination, peer);
            assert_eq!(payload, expected);
        }
        running.drain().await;
    }
}

#[test]
fn udp_batch_budget_allows_one_maximum_datagram() {
    for ipv6 in [false, true] {
        let flow = test_flow(ipv6, 53, 5300);
        let (_wire, queue) = memory::pair(1);
        let stack = stack(flow.destination, vec![queue]);
        let socket = stack.sockets().bind_udp(flow.destination).unwrap();
        let maximum = vec![0; udp::max_payload(flow.source)];
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut gso = true;
        let mut send = |data: &[u8]| {
            let batch = [(data, flow.source); 3];
            socket.poll_send_batch(&mut cx, &batch, &mut gso)
        };
        assert!(matches!(send(&maximum), std::task::Poll::Ready(Ok(1))));
        assert!(matches!(
            send(&maximum[..8192]),
            std::task::Poll::Ready(Ok(2))
        ));
    }
}

#[tokio::test]
async fn udp_batch_uses_remaining_space_for_its_first_packet() {
    let flow = test_flow(false, 53, 5300);
    let (_wire, queue) = memory::pair(1);
    let stack = stack(flow.destination, vec![queue]);
    let socket = stack.sockets().bind_udp(flow.destination).unwrap();
    // Leave room for a small datagram, but not another large one.
    let large = vec![0; 16 * 1024];
    loop {
        if let Err(error) = socket.try_send_to(&large, flow.source) {
            assert_eq!(error.kind(), ErrorKind::WouldBlock);
            break;
        }
    }
    let batch = [
        (b"small".as_slice(), flow.source),
        (&large[..], flow.source),
    ];
    let mut gso = true;
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        socket.poll_send_batch(&mut cx, &batch, &mut gso),
        std::task::Poll::Ready(Ok(1))
    ));
    let remaining = std::future::poll_fn(|cx| socket.poll_send_batch(cx, &batch[1..], &mut gso));
    tokio::pin!(remaining);
    assert!(remaining.as_mut().poll(&mut cx).is_pending());
    drop(stack);
    assert_eq!(remaining.await.unwrap_err().kind(), ErrorKind::NotConnected);
}

#[tokio::test]
async fn connected_udp_filters_peers_and_preserves_empty_payloads() {
    let flow = test_flow(false, 53, 0);
    let ((mut wire, input), queue) = memory::pair(8);
    let (sockets, running) = run(stack(flow.destination, vec![queue]));
    let (ctx, _) = Context::root();
    let mut socket = sockets
        .dialer(running.router.interfaces().next().unwrap())
        .unwrap()
        .dial_udp(&ctx, &flow.source)
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    socket.send(Bytes::new()).await.unwrap();
    let raw = wire.recv().await.unwrap();
    let mut decoder = Decoder::default();
    let packet = decoder.decode(&raw, Instant::now()).unwrap();
    let (sent, payload) = packet.udp().unwrap();
    assert!(payload.is_empty());
    assert_eq!(sent.source.ip(), flow.destination.ip());
    assert_eq!(sent.destination, flow.source);
    let encoder = udp::Encoder::new(1280, 1);
    for (port, data) in [(54, &b"wrong"[..]), (53, &b""[..]), (53, &b"ok"[..])] {
        let peer = SocketAddr::new(flow.source.ip(), port);
        for packet in encoder.encode(peer, sent.source, data).unwrap() {
            input.send(packet).await.unwrap();
        }
    }
    assert_eq!(socket.recv().await.unwrap(), Bytes::new());
    assert_eq!(socket.recv().await.unwrap(), b"ok"[..]);
    running.drain().await;
    assert!(socket.recv().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn bound_port_rejects_syn_until_listen() {
    let flow = test_flow(false, 42000, 8080);
    let ((mut wire, input), queue) = memory::pair(8);
    let (sockets, running) = run(stack(flow.destination, vec![queue]));
    let socket = sockets.bind_tcp(flow.destination).unwrap();
    let syn = || build_tcp_segment(flow, 99, None, TcpControl::Syn, &[]);
    input.send(syn()).await.unwrap();
    assert_eq!(recv_tcp(&mut wire).await.1.control, TcpControl::Rst);
    let listener = socket.listen().unwrap();
    assert_eq!(listener.local_addr(), flow.destination);
    input.send(syn()).await.unwrap();
    let (_, reply) = recv_tcp(&mut wire).await;
    assert_eq!(reply.control, TcpControl::Syn);
    assert_eq!(reply.ack_number, Some(TcpSeqNumber(100)));
    drop(listener);
    running.drain().await;
}

#[tokio::test]
async fn drain_closes_listeners_and_udp_without_waiting_for_socket_handles() {
    let flow = test_flow(false, 443, 0);
    let (_peer, queue) = memory::pair(8);
    let (sockets, running) = run(stack(flow.destination, vec![queue]));
    let mut listener = sockets
        .bind_tcp(flow.destination)
        .unwrap()
        .listen()
        .unwrap();
    let udp = sockets.bind_udp(flow.destination).unwrap();
    running.drain().await;
    assert!(listener.accept().await.is_err());
    assert!(udp.recv_from(&mut [0; 16]).await.is_err());
    assert!(udp.send_to(b"late", flow.source).await.is_err());
    assert!(sockets.bind_udp(flow.destination).is_err());
}

#[tokio::test]
async fn udp_backpressure_recovers_and_shutdown_wakes_the_sender() {
    let flow = test_flow(false, 53, 5300);
    for abort in [false, true] {
        let ((mut wire, _input), queue) = memory::pair(1);
        let stack = stack(flow.destination, vec![queue]);
        let socket = stack.sockets().bind_udp(flow.destination).unwrap();
        let data = [1; 1200];
        let mut queued = 0;
        // Fill a stopped stack's output before a transmitter can consume it.
        loop {
            match socket.try_send_to(&data, flow.source) {
                Ok(n) => {
                    assert_eq!(n, data.len());
                    queued += 1;
                }
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::WouldBlock);
                    break;
                }
            }
        }
        let send = socket.send_to(&data, flow.source);
        tokio::pin!(send);
        let (waker, woken) = wake_probe();
        assert!(
            send.as_mut()
                .poll(&mut std::task::Context::from_waker(&waker))
                .is_pending()
        );
        if abort {
            drop(stack);
            assert!(woken());
            assert_eq!(send.await.unwrap_err().kind(), ErrorKind::NotConnected);
        } else {
            let (_, running) = run(stack);
            let consume = async {
                for _ in 0..=queued {
                    let bytes = wire.recv().await.unwrap();
                    let mut decoder = Decoder::default();
                    let packet = decoder.decode(&bytes, Instant::now()).unwrap();
                    assert_eq!(packet.udp().unwrap().1, data);
                }
            };
            let (result, _) = tokio::join!(send, consume);
            assert_eq!(result.unwrap(), data.len());
            running.drain().await;
        }
    }
}

#[tokio::test]
async fn draining_discards_established_connections_waiting_in_the_accept_queue() {
    let flow = test_flow(false, 1234, 1080);
    let ((mut wire, input), queue) = memory::pair(16);
    let (sockets, running) = run(stack(flow.destination, vec![queue]));
    let mut listener = sockets
        .bind_tcp(flow.destination)
        .unwrap()
        .listen()
        .unwrap();
    input
        .send(build_tcp_segment(flow, 10, None, TcpControl::Syn, &[]))
        .await
        .unwrap();
    let (_, synack) = parse_tcp_frame(&wire.recv().await.unwrap());
    assert_eq!(synack.control, TcpControl::Syn);
    let ack = Some(synack.seq_number.0.wrapping_add(1));
    input
        .send(build_tcp_segment(
            flow,
            11,
            ack,
            TcpControl::None,
            b"queued",
        ))
        .await
        .unwrap();
    let (_, reply) = parse_tcp_frame(&wire.recv().await.unwrap());
    assert_eq!(reply.ack_number, Some(TcpSeqNumber(17)));
    running.drain().await;
    assert!(listener.accept().await.is_err());
}

#[tokio::test]
async fn abort_wakes_an_active_open_and_an_idle_listener() {
    let flow = test_flow(false, 443, 9000);
    let ((mut wire, _input), queue) = memory::pair(16);
    let (sockets, running) = run(stack(flow.destination, vec![queue]));
    let mut listener = sockets
        .bind_tcp(flow.destination)
        .unwrap()
        .listen()
        .unwrap();
    let dialer = sockets
        .dialer(running.router.interfaces().next().unwrap())
        .unwrap();
    let open = tokio::spawn(async move { dialer.connect(flow.source).await });
    let (_, syn) = parse_tcp_frame(&wire.recv().await.unwrap());
    assert_eq!(syn.control, TcpControl::Syn);
    let (waker, woken) = wake_probe();
    let mut accept = std::pin::pin!(listener.accept());
    assert!(
        accept
            .as_mut()
            .poll(&mut std::task::Context::from_waker(&waker))
            .is_pending()
    );
    running.scope.abort().await;
    running.task.await.unwrap().unwrap();
    assert!(open.await.unwrap().is_err());
    assert!(woken());
    assert!(
        accept
            .await
            .is_err_and(|e| e.kind() == ErrorKind::NotConnected)
    );
}

#[tokio::test]
async fn local_ports_span_interfaces_but_outbound_uses_the_selected_link() {
    let flow = test_flow(true, 53, 5300);
    let ((_wire, input), left) = memory::pair(8);
    let ((mut output, _sender), right) = memory::pair(8);
    let left = IpInterface::new("left", 1280, vec![left]);
    let mut routing = Routing::default();
    routing
        .add_address(left.id(), host_address("192.0.2.1".parse().unwrap()))
        .unwrap();
    let right = IpInterface::new("right", 1280, vec![right]);
    for ip in ["192.0.2.2".parse().unwrap(), flow.destination.ip()] {
        routing.add_address(right.id(), host_address(ip)).unwrap();
    }
    let (left_id, right_id) = (left.id(), right.id());
    let (sockets, running) = run(IpStack::new(vec![left, right]).unwrap());
    running.router.apply(&routing).unwrap();
    let socket = sockets.bind_udp(flow.destination).unwrap();
    let encoder = udp::Encoder::new(1280, 1);
    for packet in encoder
        .encode(flow.source, flow.destination, b"left")
        .unwrap()
    {
        input.send(packet).await.unwrap();
    }
    let mut data = [0; 16];
    let (n, from) = socket.recv_from(&mut data).await.unwrap();
    assert_eq!(&data[..n], b"left");
    assert_eq!(from, flow.source);
    let left = sockets.dialer(left_id).unwrap();
    assert_eq!(
        left.connect(from).await.err().unwrap().kind(),
        ErrorKind::AddrNotAvailable
    );
    let (ctx, _) = Context::root();
    let mut outbound = sockets
        .dialer(right_id)
        .unwrap()
        .dial_udp(&ctx, &from)
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    outbound.send(Bytes::from_static(b"right")).await.unwrap();
    let packet = output.recv().await.unwrap();
    let mut decoder = Decoder::default();
    let packet = decoder.decode(&packet, Instant::now()).unwrap();
    let (sent, payload) = packet.udp().unwrap();
    assert_eq!(sent.source.ip(), flow.destination.ip());
    assert_eq!(sent.destination, from);
    assert_eq!(payload, b"right");
    running.drain().await;
}

fn defaults(id: crate::InterfaceId) -> crate::RouteTable {
    let mut routes = crate::RouteTable::new();
    routes.add(crate::Route::default_v4(id));
    routes.add(crate::Route::default_v6(id));
    routes
}

#[tokio::test]
async fn udp_routes_each_destination_and_keeps_source_across_replacement() {
    for ipv6 in [false, true] {
        let flow = test_flow(ipv6, 53, 5300);
        let other = if ipv6 {
            "[2001:db8:1::1]:53"
        } else {
            "203.0.113.1:53"
        }
        .parse::<SocketAddr>()
        .unwrap();
        let ((mut first, _a), a) = memory::pair(16);
        let ((mut second, _b), b) = memory::pair(16);
        let a = IpInterface::new("a", 1500, vec![a]);
        let b = IpInterface::new("b", 1280, vec![b]);
        let (left, right) = (a.id(), b.id());
        let (sockets, running) = run(IpStack::new(vec![a, b]).unwrap());
        let mut routing = Routing::default();
        routing
            .add_address(left, host_address(flow.destination.ip()))
            .unwrap();
        let mut routes = defaults(left);
        routes.add(crate::Route::new(host_address(other.ip()), right));
        routing.replace_table(crate::TableId::MAIN, routes);
        running.router.apply(&routing).unwrap();
        let udp = sockets.bind_udp(flow.destination).unwrap();
        let (ctx, _cancel) = Context::root();
        let open = async |dialer: crate::IpDialer| {
            dialer
                .dial_udp(&ctx, &flow.source)
                .await
                .unwrap()
                .into_datapath(&ctx)
                .await
                .unwrap()
        };
        let mut connected = open(sockets.routed_dialer()).await;
        let mut pinned = open(sockets.dialer(left).unwrap()).await;
        let mut decoder = Decoder::default();
        let mut receive = async |wire: &mut memory::Receiver, peer, tag| {
            let frame = wire.recv().await.unwrap();
            let packet = decoder.decode(&frame, Instant::now()).unwrap();
            let (sent, data) = packet.udp().unwrap();
            assert_eq!(sent.source.ip(), flow.destination.ip());
            assert_eq!(sent.destination, peer);
            assert_eq!(data, &[tag]);
            sent.source
        };
        udp.send_to(&[1], flow.source).await.unwrap();
        assert_eq!(receive(&mut first, flow.source, 1).await, flow.destination);
        udp.send_to(&[2], other).await.unwrap();
        assert_eq!(receive(&mut second, other, 2).await, flow.destination);
        connected.send(Bytes::from_static(&[3])).await.unwrap();
        let local = receive(&mut first, flow.source, 3).await;
        routing.replace_table(crate::TableId::MAIN, defaults(right));
        running.router.apply(&routing).unwrap();
        connected.send(Bytes::from_static(&[4])).await.unwrap();
        assert_eq!(receive(&mut second, flow.source, 4).await, local);
        pinned.send(Bytes::from_static(&[5])).await.unwrap();
        receive(&mut first, flow.source, 5).await;
        routing.replace_table(crate::TableId::MAIN, crate::RouteTable::new());
        running.router.apply(&routing).unwrap();
        assert_eq!(
            udp.try_send_to(&[6], other).unwrap_err().kind(),
            ErrorKind::NetworkUnreachable
        );
        running.drain().await;
    }
}

#[tokio::test(start_paused = true)]
async fn local_tcp_reorders_across_interfaces_and_retransmits_on_the_new_route() {
    use crate::{RpFilter, TableId};
    for ipv6 in [false, true] {
        let flow = test_flow(ipv6, 443, 0);
        let (left, mut first, a) = memory_queues(2);
        let (right, mut second, b) = memory_queues(3);
        let a = IpInterface::new("a", 1500, a);
        let b = IpInterface::new("b", 1280, b);
        let (a_id, b_id) = (a.id(), b.id());
        let (sockets, running) = run(IpStack::new(vec![a, b]).unwrap());
        let mut routing = Routing::default();
        routing
            .add_address(a_id, host_address(flow.destination.ip()))
            .unwrap();
        routing.replace_table(TableId::MAIN, defaults(a_id));
        routing.set_rp_filter(b_id, RpFilter::Loose);
        running.router.apply(&routing).unwrap();
        let dial = sockets.routed_dialer();
        let open = tokio::spawn(async move { dial.connect(flow.source).await });
        let (syn, repr) = recv_tcp(&mut first).await;
        let reply = FlowKey {
            source: syn.destination,
            destination: syn.source,
        };
        let ack = Some(repr.seq_number.0.wrapping_add(1));
        right[2]
            .send(build_tcp_segment(reply, 40, ack, TcpControl::Syn, &[]))
            .await
            .unwrap();
        let mut stream = open.await.unwrap().unwrap();
        let (tuple, accepted) = recv_tcp(&mut first).await;
        assert_eq!(tuple, syn);
        assert_eq!(accepted.ack_number, Some(TcpSeqNumber(41)));

        // The out-of-order segment elicits a duplicate ACK on the original egress.
        right[0]
            .send(build_tcp_segment(reply, 42, ack, TcpControl::None, b"y"))
            .await
            .unwrap();
        assert_eq!(
            recv_tcp(&mut first).await.1.ack_number,
            Some(TcpSeqNumber(41))
        );
        left[1]
            .send(build_tcp_segment(reply, 41, ack, TcpControl::None, b"x"))
            .await
            .unwrap();
        let mut buf = [0; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"xy");

        // Lose the first transmission, then change path before the RTO.
        stream.write_all(b"lost").await.unwrap();
        let lost = loop {
            let (tuple, packet) = recv_tcp(&mut first).await;
            assert_eq!(tuple, syn);
            if !packet.payload.is_empty() {
                break packet;
            }
        };
        assert_eq!(lost.payload, b"lost");
        routing.replace_table(TableId::MAIN, defaults(b_id));
        running.router.apply(&routing).unwrap();
        let (tuple, retry) = recv_tcp(&mut second).await;
        assert_eq!(tuple, syn);
        assert_eq!(retry.seq_number, lost.seq_number);
        assert_eq!(retry.payload, b"lost");
        let ack = Some(retry.seq_number.0.wrapping_add(4));
        right[1]
            .send(build_tcp_segment(reply, 43, ack, TcpControl::None, b"z"))
            .await
            .unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'z');
        stream.write_all(&[7; 1440]).await.unwrap();
        let mut data = Vec::new();
        while data.len() < 1440 {
            let frame = second.recv().await.unwrap();
            assert!(frame.len() <= 1280);
            let (tuple, repr) = parse_tcp_frame(&frame);
            assert_eq!(tuple, syn);
            if !repr.payload.is_empty() {
                let seq = retry.seq_number.0.wrapping_add(4 + data.len() as i32);
                assert_eq!(repr.seq_number, TcpSeqNumber(seq));
                data.extend_from_slice(&repr.payload);
                let ack = Some(seq.wrapping_add(repr.payload.len() as i32));
                right[2]
                    .send(build_tcp_segment(reply, 44, ack, TcpControl::None, &[]))
                    .await
                    .unwrap();
            }
        }
        assert_eq!(data.len(), 1440);
        assert!(data.iter().all(|&b| b == 7));

        // Cross two full read batches and leave one segment with no later wakeup.
        let ack = Some(retry.seq_number.0.wrapping_add(4 + 1440));
        let burst = std::array::from_fn::<_, 65, _>(|i| i as u8);
        for &byte in &burst {
            right[1]
                .send(build_tcp_segment(
                    reply,
                    44 + i32::from(byte),
                    ack,
                    TcpControl::None,
                    &[byte],
                ))
                .await
                .unwrap();
        }
        let mut received = [0; 65];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, burst);
        running.scope.abort().await;
        running.task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn rerouting_wakes_udp_blocked_on_a_full_egress() {
    let flow = test_flow(false, 53, 5300);
    let (_peer_a, a) = memory::pair(1);
    let (_peer_b, b) = memory::pair(1);
    let a = IpInterface::new("a", 1500, vec![a]);
    let b = IpInterface::new("b", 1280, vec![b]);
    let (first, second) = (a.id(), b.id());
    let stack = IpStack::new(vec![a, b]).unwrap();
    let mut routing = Routing::default();
    routing
        .add_address(first, host_address(flow.destination.ip()))
        .unwrap();
    routing.replace_table(crate::TableId::MAIN, defaults(first));
    stack.router().apply(&routing).unwrap();
    let udp = stack.sockets().bind_udp(flow.destination).unwrap();
    let data = [1; 1200];
    while udp.try_send_to(&data, flow.source).is_ok() {}
    let send = udp.send_to(&data, flow.source);
    tokio::pin!(send);
    // Publish the replacement on the first pending poll. No transmitter runs,
    // so the only possible wake comes from the route change.
    let mut switched = false;
    let sent = std::future::poll_fn(|cx| {
        let result = send.as_mut().poll(cx);
        if !switched {
            assert!(result.is_pending());
            switched = true;
            routing.replace_table(crate::TableId::MAIN, defaults(second));
            stack.router().apply(&routing).unwrap();
        }
        result
    })
    .await;
    assert_eq!(sent.unwrap(), data.len());
}

#[tokio::test(start_paused = true)]
async fn passive_socket_survives_route_loss_and_uses_another_link_during_drain() {
    let flow = test_flow(false, 42000, 8080);
    let ((mut first, left), a) = memory::pair(16);
    let ((mut second, right), b) = memory::pair(16);
    let a = IpInterface::new("a", 1500, vec![a]);
    let b = IpInterface::new("b", 1280, vec![b]);
    let (a_id, b_id) = (a.id(), b.id());
    let mut routing = Routing::default();
    routing
        .add_address(a_id, host_address(flow.destination.ip()))
        .unwrap();
    routing.replace_table(crate::TableId::MAIN, defaults(a_id));
    let (sockets, running) = run(IpStack::new(vec![a, b]).unwrap());
    running.router.apply(&routing).unwrap();
    let mut listener = sockets
        .bind_tcp(flow.destination)
        .unwrap()
        .listen()
        .unwrap();
    left.send(build_tcp_segment(flow, 99, None, TcpControl::Syn, &[]))
        .await
        .unwrap();
    let (tuple, syn_ack) = recv_tcp(&mut first).await;
    let ack = Some(syn_ack.seq_number.0.wrapping_add(1));
    left.send(build_tcp_segment(flow, 100, ack, TcpControl::None, &[]))
        .await
        .unwrap();
    let mut accepted = listener.accept().await.unwrap();
    // Consume the window update sent when the handshake completes.
    assert_eq!(
        recv_tcp(&mut first).await.1.ack_number,
        Some(TcpSeqNumber(100))
    );

    routing.replace_table(crate::TableId::MAIN, crate::RouteTable::new());
    running.router.apply(&routing).unwrap();
    assert_eq!(
        sockets
            .routed_dialer()
            .connect(flow.source)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::NetworkUnreachable
    );
    // Filling the hole makes the receiver ACK immediately, with no route.
    left.send(build_tcp_segment(flow, 101, ack, TcpControl::None, b"b"))
        .await
        .unwrap();
    left.send(build_tcp_segment(flow, 100, ack, TcpControl::None, b"a"))
        .await
        .unwrap();
    let mut data = [0; 2];
    accepted.stream.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"ab");

    running.scope.begin_drain();
    assert!(listener.accept().await.is_err());
    routing.replace_table(crate::TableId::MAIN, defaults(b_id));
    running.router.apply(&routing).unwrap();
    accepted.stream.write_all(b"reply").await.unwrap();
    let reply = loop {
        let (sent, packet) = recv_tcp(&mut second).await;
        assert_eq!(sent, tuple);
        if !packet.payload.is_empty() {
            break packet;
        }
    };
    assert_eq!(reply.payload, b"reply");
    assert_eq!(reply.ack_number, Some(TcpSeqNumber(102)));
    let ack = Some(reply.seq_number.0.wrapping_add(5));
    right
        .send(build_tcp_segment(flow, 102, ack, TcpControl::Fin, &[]))
        .await
        .unwrap();
    assert_eq!(accepted.stream.read(&mut data).await.unwrap(), 0);
    accepted.stream.shutdown().await.unwrap();
    loop {
        let (_, packet) = recv_tcp(&mut second).await;
        if packet.control == TcpControl::Fin {
            right
                .send(build_tcp_segment(
                    flow,
                    103,
                    Some(packet.seq_number.0.wrapping_add(1)),
                    TcpControl::None,
                    &[],
                ))
                .await
                .unwrap();
            break;
        }
    }
    running.drain().await;
    assert!(first.recv().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn pinned_tcp_accepts_an_asymmetric_reply_and_keeps_its_egress() {
    let flow = test_flow(true, 443, 0);
    let ((mut first, _left), a) = memory::pair(16);
    let ((_second, right), b) = memory::pair(16);
    let a = IpInterface::new("a", 1500, vec![a]);
    let b = IpInterface::new("b", 1280, vec![b]);
    let (a_id, b_id) = (a.id(), b.id());
    let mut routing = Routing::default();
    routing
        .add_address(a_id, host_address(flow.destination.ip()))
        .unwrap();
    routing.replace_table(crate::TableId::MAIN, defaults(b_id));
    routing.set_rp_filter(b_id, crate::RpFilter::Strict);
    let (sockets, running) = run(IpStack::new(vec![a, b]).unwrap());
    running.router.apply(&routing).unwrap();
    let dialer = sockets.dialer(a_id).unwrap();
    let open = tokio::spawn(async move { dialer.connect(flow.source).await });
    let (tuple, syn) = recv_tcp(&mut first).await;
    let reply = FlowKey {
        source: tuple.destination,
        destination: tuple.source,
    };
    let ack = Some(syn.seq_number.0.wrapping_add(1));
    right
        .send(build_tcp_segment(reply, 9, ack, TcpControl::Syn, &[]))
        .await
        .unwrap();
    let mut stream = open.await.unwrap().unwrap();
    assert_eq!(
        recv_tcp(&mut first).await.1.ack_number,
        Some(TcpSeqNumber(10))
    );
    routing.replace_table(crate::TableId::MAIN, crate::RouteTable::new());
    running.router.apply(&routing).unwrap();
    stream.write_all(b"pinned").await.unwrap();
    let (sent, packet) = recv_tcp(&mut first).await;
    assert_eq!(sent, tuple);
    assert_eq!(packet.payload, b"pinned");
    running.scope.abort().await;
    running.task.await.unwrap().unwrap();
}
