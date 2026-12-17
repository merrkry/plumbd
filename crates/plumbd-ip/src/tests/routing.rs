use super::*;
use crate::{
    Handler, InterfaceId, IpCidr, IpMeta, Route, RouteTable, Rule, TableId, transmit::Transmit,
};
use plumbd_core::queue;

fn link(name: &str) -> (memory::Interface, IpInterface) {
    let (peer, device) = memory::pair(32);
    (peer, IpInterface::new(name, 1280, vec![device]))
}

fn forward(paths: &[(InterfaceId, InterfaceId)]) -> Routing<Handler> {
    let mut config = Routing::default();
    let mut rules = Vec::new();
    for (number, &(input, output)) in paths.iter().enumerate() {
        let table = TableId::new(number as u32);
        let mut routes = RouteTable::new();
        routes.add(Route::default_v4(output));
        routes.add(Route::default_v6(output));
        config.replace_table(table, routes);
        rules.push(Rule::from(input).lookup(table));
    }
    config.replace_rules(rules);
    config
}

fn start(stack: IpStack, routing: Routing<Handler>) -> Running {
    stack.router().apply(&routing).unwrap();
    Running::start(stack)
}

fn opaque(flow: FlowKey, hops: u8, size: usize) -> Bytes {
    let ip = IpRepr::new(
        flow.source.ip().into(),
        flow.destination.ip().into(),
        if flow.source.is_ipv6() {
            IpProtocol::Icmpv6
        } else {
            IpProtocol::Icmp
        },
        size,
        hops,
    );
    let mut packet = vec![0x42; ip.buffer_len()];
    ip.emit(&mut packet, &ChecksumCapabilities::default());
    packet.into()
}

#[test]
fn assigned_addresses_create_local_and_connected_routes_without_enabling_transit() {
    use crate::stack::Decision;
    let (_peer_a, a) = link("a");
    let (_peer_b, b) = link("b");
    let (a_id, b_id) = (a.id(), b.id());
    let stack = IpStack::new(vec![a, b]).unwrap();
    let router = stack.router();
    for ipv6 in [false, true] {
        let source = test_flow(ipv6, 0, 0).source.ip().into();
        let local = test_flow(ipv6, 0, 0).destination.ip();
        let peer: std::net::IpAddr = if ipv6 { "2001:db8::8" } else { "198.51.100.8" }
            .parse()
            .unwrap();
        let prefix = IpCidr::new(local.into(), if ipv6 { 64 } else { 24 });
        let mut config = Routing::default();
        config.add_address(b_id, prefix).unwrap();
        router.apply(&config).unwrap();
        assert!(matches!(
            router.ingress(0, source, local.into()),
            Decision::Local
        ));
        assert!(matches!(
            router.ingress(0, source, peer.into()),
            Decision::Drop
        ));
        assert_eq!(router.select(None, peer, None).unwrap(), (1, local));

        let mut explicit = RouteTable::new();
        explicit.add(Route::new(prefix, a_id));
        config.replace_table(TableId::MAIN, explicit);
        config.replace_rules([
            Rule::all().lookup(TableId::LOCAL),
            Rule::all().lookup(TableId::MAIN),
        ]);
        router.apply(&config).unwrap();
        assert!(matches!(
            router.ingress(1, source, peer.into()),
            Decision::Forward(0)
        ));
        config.replace_table(TableId::MAIN, RouteTable::new());
        router.apply(&config).unwrap();
        assert!(matches!(
            router.ingress(0, source, peer.into()),
            Decision::Forward(1)
        ));

        config.remove_address(b_id, prefix);
        router.apply(&config).unwrap();
        assert!(matches!(
            router.ingress(0, source, local.into()),
            Decision::Drop
        ));
        assert_eq!(
            router.select(None, peer, None).unwrap_err().kind(),
            std::io::ErrorKind::NetworkUnreachable
        );
    }
}

#[test]
fn ordered_lookups_use_longest_prefix_within_each_table_and_separate_family_defaults() {
    use crate::stack::Decision;
    let (_peer_a, a) = link("a");
    let (_peer_b, b) = link("b");
    let (a_id, b_id) = (a.id(), b.id());
    let stack = IpStack::new(vec![a, b]).unwrap();
    let router = stack.router();
    let source = test_flow(false, 0, 0).source.ip().into();
    let mut config = Routing::default();
    let local = test_flow(false, 0, 0).destination.ip();
    let v6 = test_flow(true, 0, 0).destination.ip();
    let remote = test_flow(false, 0, 0).source.ip();
    config.add_address(a_id, host_address(local)).unwrap();
    config.add_address(b_id, host_address(v6)).unwrap();
    let mut main = RouteTable::new();
    main.add(Route::default_v4(a_id));
    main.add(Route::default_v6(b_id));
    config.replace_table(TableId::MAIN, main);
    let custom = TableId::new(100);
    let subnet = IpCidr::new(local.into(), 24);
    let mut routes = RouteTable::new();
    routes.add(Route::new(IpCidr::new(local.into(), 16), a_id));
    routes.add(Route::new(subnet, b_id));
    config.replace_table(custom, routes);
    config.replace_rules([
        Rule::from(a_id).to(subnet).lookup(custom),
        Rule::all().lookup(TableId::LOCAL),
        Rule::all().lookup(TableId::new(101)),
        Rule::all().lookup(custom),
        Rule::all().lookup(TableId::MAIN),
    ]);
    router.apply(&config).unwrap();
    // A successful lookup takes precedence even over a later host route.
    assert!(matches!(
        router.ingress(0, source, local.into()),
        Decision::Forward(1)
    ));
    assert!(matches!(
        router.ingress(1, source, local.into()),
        Decision::Local
    ));
    assert!(matches!(
        router.ingress(0, source, v6.into()),
        Decision::Local
    ));
    assert_eq!(router.select(None, remote, None).unwrap(), (0, local));
    let remote_v6 = test_flow(true, 0, 0).source.ip();
    assert_eq!(router.select(None, remote_v6, None).unwrap(), (1, v6));
    assert!(matches!(
        router.ingress(0, source, remote.into()),
        Decision::Forward(0)
    ));
    assert!(matches!(
        router.ingress(0, source, remote_v6.into()),
        Decision::Forward(1)
    ));

    config.replace_table(TableId::LOCAL, RouteTable::new());
    assert!(router.apply(&config).is_err());
    assert!(matches!(
        router.ingress(1, source, local.into()),
        Decision::Local
    ));
}

#[tokio::test]
async fn transit_preserves_fragments_and_switches_egress_on_the_next_packet() {
    for ipv6 in [false, true] {
        let ((mut replies, input), a) = link("a");
        let ((mut first, reverse), b) = link("b");
        let ((mut second, _other), c) = link("c");
        let (a_id, b_id, c_id) = (a.id(), b.id(), c.id());
        let stack = IpStack::new(vec![a, b, c]).unwrap();
        let running = start(stack, forward(&[(a_id, b_id), (b_id, a_id)]));
        let flow = test_flow(ipv6, 1000, 2000);
        // A failed update must not publish the valid first rule either.
        assert!(
            running
                .router
                .apply(&forward(&[(a_id, c_id), (b_id, link("missing").1.id())]))
                .is_err()
        );
        input.send(opaque(flow, 1, 16)).await.unwrap();
        input.send(opaque(flow, 32, 1280)).await.unwrap();
        input.send(opaque(flow, 32, 20)).await.unwrap();
        assert_eq!(first.recv().await.unwrap(), opaque(flow, 31, 20));
        let reply = FlowKey {
            source: flow.destination,
            destination: flow.source,
        };
        reverse.send(opaque(reply, 64, 16)).await.unwrap();
        assert_eq!(replies.recv().await.unwrap(), opaque(reply, 63, 16));

        running.router.apply(&forward(&[(a_id, c_id)])).unwrap();
        input.send(opaque(flow, 32, 20)).await.unwrap();
        assert_eq!(second.recv().await.unwrap(), opaque(flow, 31, 20));
        let fragments = udp::Encoder::new(1280, 1)
            .encode(flow.source, flow.destination, &[7; 3000])
            .unwrap();
        let mut decoder = Decoder::default();
        for fragment in fragments.iter().rev() {
            input.send(fragment.clone()).await.unwrap();
            let received = second.recv().await.unwrap();
            let original = IpMeta::parse(fragment).unwrap();
            let meta = IpMeta::parse(&received).unwrap();
            assert!(meta.is_fragment());
            assert_eq!(meta.ip.hop_limit() + 1, original.ip.hop_limit());
            assert_eq!(
                &received[meta.payload_offset()..],
                &fragment[original.payload_offset()..]
            );
            let packet = decoder.decode(&received, Instant::now());
            if fragment == &fragments[0] {
                assert_eq!(packet.unwrap().udp().unwrap(), (flow, &[7; 3000][..]));
            } else {
                assert!(packet.is_none());
            }
        }
        running.drain().await;
    }
}

#[tokio::test]
async fn local_delivery_uses_stack_addresses_and_isolates_overlapping_stacks() {
    let flow = test_flow(false, 42000, 8080);
    let mut stacks = Vec::new();
    for _ in 0..2 {
        let (peer, a) = link("a");
        let (other, b) = link("b");
        let mut routing = Routing::default();
        routing
            .add_address(b.id(), host_address(flow.destination.ip()))
            .unwrap();
        let b_id = b.id();
        let mut stack = IpStack::new(vec![a, b]).unwrap();
        let (tx, rx) = queue::channel(4096, |frame: &Received| frame.allocation_size);
        stack.deliver_local_to(tx);
        routing.replace_rules([Rule::from(b_id), Rule::all().lookup(TableId::LOCAL)]);
        stacks.push((start(stack, routing), peer, other, rx));
    }
    for (i, (_, (_, input), (_, other), _)) in stacks.iter().enumerate() {
        let mut remote = flow;
        remote.destination.set_ip("198.51.100.2".parse().unwrap());
        other.send(opaque(flow, 30, 8)).await.unwrap();
        input.send(opaque(remote, 31, 8)).await.unwrap();
        input.send(opaque(flow, 32 + i as u8, 8)).await.unwrap();
    }
    for (i, (running, _peer, _other, mut local)) in stacks.into_iter().enumerate() {
        assert_eq!(
            local.recv().await.unwrap().into_bytes(),
            opaque(flow, 32 + i as u8, 8)
        );
        running.drain().await;
        assert!(local.recv().await.is_none());
    }
}

#[tokio::test]
async fn intercepted_tcp_keeps_its_handler_and_return_link_across_replacement() {
    for ipv6 in [false, true] {
        let ((mut replies, input), a) = link("a");
        let ((mut transit, _other), b) = link("b");
        let (a_id, b_id) = (a.id(), b.id());
        let flow = test_flow(ipv6, 48000, 443);
        let handler = EchoHandler::new();
        let rule = Rule::from(a_id)
            .to(host_address(flow.destination.ip()))
            .intercept(handler.clone() as Handler);
        let mut routing = Routing::default();
        routing.replace_rules([rule]);
        let running = start(IpStack::new(vec![a, b]).unwrap(), routing);
        input
            .send(build_tcp_segment(flow, 10, None, TcpControl::Syn, &[]))
            .await
            .unwrap();
        let (_, synack) = recv_tcp(&mut replies).await;
        assert_eq!(synack.control, TcpControl::Syn);
        // Even a half-open connection has committed to interception.
        running.router.apply(&forward(&[(a_id, b_id)])).unwrap();
        let seq = synack.seq_number.0 + 1;
        input
            .send(build_tcp_segment(
                flow,
                11,
                Some(seq),
                TcpControl::None,
                b"first",
            ))
            .await
            .unwrap();
        loop {
            let (_, packet) = recv_tcp(&mut replies).await;
            if !packet.payload.is_empty() {
                assert_eq!(packet.payload, b"first");
                break;
            }
        }
        // A single receive queue orders each rejected RST before a forwarded
        // marker. Its arrival lets us safely replace the rules again.
        let mut marker = flow;
        marker.destination.set_ip(
            if ipv6 { "2001:db8:1::1" } else { "203.0.113.1" }
                .parse()
                .unwrap(),
        );
        marker.source.set_ip(
            if ipv6 { "2001:db8:1::2" } else { "203.0.113.2" }
                .parse()
                .unwrap(),
        );
        for strict in [true, false] {
            let mut rules = forward(&[(a_id, b_id)]);
            let forward_rule = rules.rules()[0].clone();
            if strict {
                rules.set_rp_filter(a_id, crate::RpFilter::Strict);
                let mut back = RouteTable::new();
                back.add(Route::new(host_address(marker.source.ip()), a_id));
                rules.replace_table(TableId::MAIN, back);
                rules.replace_rules([forward_rule, Rule::originated().lookup(TableId::MAIN)]);
            } else {
                rules.replace_rules([
                    Rule::from(a_id).to(host_address(flow.destination.ip())),
                    forward_rule,
                ]);
            }
            running.router.apply(&rules).unwrap();
            input
                .send(build_tcp_segment(
                    flow,
                    16,
                    Some(seq.wrapping_add(5)),
                    TcpControl::Rst,
                    &[],
                ))
                .await
                .unwrap();
            input.send(opaque(marker, 10, 4)).await.unwrap();
            assert_eq!(transit.recv().await.unwrap(), opaque(marker, 9, 4));
        }
        running.router.apply(&forward(&[(a_id, b_id)])).unwrap();
        let next = test_flow(ipv6, 48001, 443);
        input
            .send(build_tcp_segment(next, 20, None, TcpControl::Syn, &[]))
            .await
            .unwrap();
        assert_eq!(recv_tcp(&mut transit).await.0, next);
        running.router.apply(&Routing::default()).unwrap();
        input
            .send(build_tcp_segment(
                flow,
                16,
                Some(seq + 5),
                TcpControl::None,
                b"next",
            ))
            .await
            .unwrap();
        loop {
            let (_, packet) = recv_tcp(&mut replies).await;
            if !packet.payload.is_empty() {
                assert_eq!(packet.payload, b"next");
                break;
            }
        }
        assert_eq!(handler.tcp_active.load(Ordering::SeqCst), 1);
        running.scope.abort().await;
        running.task.await.unwrap().unwrap();
        assert_eq!(handler.tcp_active.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn forwarding_restores_tcp_and_udp_segments_before_applying_the_mtu() {
    for ipv6 in [false, true] {
        let flow = test_flow(ipv6, 1234, 5678);
        for tcp in [true, false] {
            let payload = vec![0x55; 2100];
            let bytes = if tcp {
                build_tcp_segment(flow, 123, Some(99), TcpControl::Psh, &payload)
            } else {
                udp::Encoder::new(4096, 1)
                    .encode(flow.source, flow.destination, &payload)
                    .unwrap()
                    .remove(0)
            };
            let mut frame = Received::new(bytes.clone(), bytes.len());
            frame.ip = IpMeta::parse(&bytes);
            frame.checksum_verified = true;
            if tcp {
                frame.tcp_segment_size = std::num::NonZeroU16::new(1000)
            } else {
                frame.udp_segment_size = std::num::NonZeroU16::new(1000)
            }
            // Three independently allocated segments fit in this queue together.
            let (tx, mut rx) = queue::channel(4096, Transmit::size);
            assert!(crate::forward::segments(
                frame,
                std::num::NonZeroU16::new(1000).unwrap(),
                1280,
                &tx,
                &plumbd_core::pool::Pool::default()
            ));
            for (index, chunk) in payload.chunks(1000).enumerate() {
                let Transmit::Forwarded { packet: bytes, .. } = rx.try_recv().unwrap() else {
                    panic!("expected IP packet")
                };
                let packet = Decoder::default()
                    .decode(bytes.as_slice(), Instant::now())
                    .unwrap();
                if tcp {
                    let (key, repr) = packet.tcp().unwrap();
                    assert_eq!(key, flow);
                    assert_eq!(repr.seq_number, TcpSeqNumber(123 + 1000 * index as i32));
                    assert_eq!(repr.payload, chunk);
                    assert_eq!(repr.control == TcpControl::Psh, index == 2);
                } else {
                    assert_eq!(packet.udp().unwrap(), (flow, chunk));
                }
            }
        }
    }
}

#[tokio::test]
async fn reordered_fragments_follow_the_live_udp_flow_but_not_other_ports() {
    for ipv6 in [false, true] {
        let (inputs, mut replies, queues) = memory_queues(2);
        let a = IpInterface::new("a", 1280, queues);
        let ((mut transit, _other), b) = link("b");
        let (a_id, b_id) = (a.id(), b.id());
        let flow = test_flow(ipv6, 47000, 53);
        let handler = EchoHandler::new();
        let running = start(
            IpStack::new(vec![a, b]).unwrap(),
            Routing::intercept_all(handler.clone() as Handler),
        );
        let encoder = udp::Encoder::new(1280, 1);
        let first = encoder
            .encode(flow.source, flow.destination, b"hello")
            .unwrap()
            .remove(0);
        inputs[0].send(first).await.unwrap();
        let response = replies.recv().await.unwrap();
        assert_eq!(
            Decoder::default()
                .decode(&response, Instant::now())
                .unwrap()
                .udp()
                .unwrap()
                .1,
            b"hello"
        );
        running.router.apply(&forward(&[(a_id, b_id)])).unwrap();

        for (port, output) in [(47000, &mut replies), (47001, &mut transit)] {
            let flow = test_flow(ipv6, port, 53);
            let payload = vec![port as u8; 3000];
            let fragments = encoder
                .encode(flow.source, flow.destination, &payload)
                .unwrap();
            for (index, fragment) in fragments.into_iter().rev().enumerate() {
                inputs[index % 2].send(fragment).await.unwrap();
            }
            let mut decoder = Decoder::default();
            loop {
                let raw = output.recv().await.unwrap();
                if let Some(packet) = decoder.decode(&raw, Instant::now()) {
                    let (key, data) = packet.udp().unwrap();
                    assert_eq!(data, payload);
                    if port == 47000 {
                        assert_eq!(key.source, flow.destination);
                        assert_eq!(key.destination, flow.source);
                    } else {
                        assert_eq!(key, flow);
                    }
                    break;
                }
            }
        }
        assert_eq!(handler.udp_active.load(Ordering::SeqCst), 1);
        running.drain().await;
    }
}

#[tokio::test]
async fn local_tcp_rejects_closed_ports_only_for_owned_addresses() {
    let ((mut replies, input), a) = link("a");
    let (_other, b) = link("b");
    let flow = test_flow(false, 44000, 80);
    let mut routing = Routing::default();
    let mut routes = RouteTable::new();
    routes.add(Route::default_v4(a.id()));
    routing.replace_table(TableId::MAIN, routes);
    routing
        .add_address(b.id(), host_address(flow.destination.ip()))
        .unwrap();
    let running = start(IpStack::new(vec![a, b]).unwrap(), routing);
    let mut remote = flow;
    remote.destination.set_ip("198.51.100.10".parse().unwrap());
    for destination in [remote, flow] {
        input
            .send(build_tcp_segment(
                destination,
                20,
                None,
                TcpControl::Syn,
                &[],
            ))
            .await
            .unwrap();
    }
    let (key, packet) = recv_tcp(&mut replies).await;
    assert_eq!(key.source, flow.destination);
    assert_eq!(packet.control, TcpControl::Rst);
    running.drain().await;
}

#[test]
fn full_egress_drops_a_packet_and_recovers_when_capacity_returns() {
    let mut buffer = Vec::with_capacity(8192);
    buffer.extend_from_slice(&opaque(test_flow(false, 1000, 2000), 2, 1180));
    let allocation_size = buffer.capacity();
    let bytes = Bytes::from(buffer);
    let frame = || {
        // The shared input must be copied to update the IP header.
        let mut frame = Received::new(bytes.clone(), allocation_size);
        frame.ip = IpMeta::parse(&bytes);
        frame
    };
    let (tx, mut rx) = queue::channel(4096, Transmit::size);
    let mut batch = crate::forward::Batch::default();
    for _ in 0..4 {
        assert!(batch.push(0, frame(), 1280));
    }
    assert_eq!(batch.flush(&tx), (3, 1, false));
    assert_eq!(batch.target(), None);
    assert_eq!(rx.try_recv().unwrap().size(), bytes.len());
    assert!(batch.push(1, frame(), 1280));
    assert_eq!(batch.target(), Some(1));
    assert_eq!(batch.flush(&tx), (1, 0, false));
}

#[test]
fn forwarding_a_unique_slice_accounts_for_its_backing_buffer() {
    use crate::PacketData;
    use bytes::{Buf, BytesMut};

    let packet = opaque(test_flow(false, 1000, 2000), 2, 1180);
    for frozen in [false, true] {
        let mut buffer = BytesMut::zeroed(4096);
        buffer.advance(4096 - packet.len());
        buffer.copy_from_slice(&packet);
        let ptr = buffer.as_ptr();
        let data = if frozen {
            PacketData::Bytes(buffer.freeze())
        } else {
            PacketData::Mutable(buffer.into())
        };
        let mut frame = Received::from_data(data, 4096);
        frame.ip = IpMeta::parse(frame.as_slice());
        let (tx, mut rx) = queue::channel(4096, Transmit::size);
        let mut batch = crate::forward::Batch::default();
        assert!(batch.push(0, frame, 1280));
        assert_eq!(batch.flush(&tx), (1, 0, false));
        let forwarded = rx.try_recv().unwrap();
        assert_eq!(forwarded.size(), 4096);
        let Transmit::Forwarded {
            packet: PacketData::Mutable(buf),
            ..
        } = forwarded
        else {
            panic!("expected a writable packet")
        };
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf[8], packet[8] - 1);
    }
}

#[test]
fn reverse_path_validation_follows_originated_rules_without_selecting_a_source() {
    use crate::{RpFilter, stack::Decision};
    let (_wire_a, a) = link("a");
    let (_wire_b, b) = link("b");
    let (a_id, b_id) = (a.id(), b.id());
    let stack = IpStack::new(vec![a, b]).unwrap();
    let router = stack.router();
    for ipv6 in [false, true] {
        let flow = test_flow(ipv6, 0, 0);
        let incoming =
            |index| router.ingress(index, flow.source.ip().into(), flow.destination.ip().into());
        let mut config = Routing::default();
        config
            .add_address(a_id, host_address(flow.destination.ip()))
            .unwrap();
        assert_eq!(config.rp_filter(b_id), RpFilter::Disabled);
        router.apply(&config).unwrap();
        assert!(matches!(incoming(1), Decision::Local));
        config.set_rp_filter(b_id, RpFilter::Loose);
        router.apply(&config).unwrap();
        assert!(matches!(incoming(1), Decision::Reject));
        assert!(matches!(incoming(0), Decision::Local));

        let mut routes = RouteTable::new();
        let prefix = host_address(flow.source.ip());
        routes.add(Route::new(prefix, a_id));
        config.replace_table(TableId::MAIN, routes);
        router.apply(&config).unwrap();
        assert!(matches!(incoming(1), Decision::Local));
        config.set_rp_filter(b_id, RpFilter::Strict);
        router.apply(&config).unwrap();
        assert!(matches!(incoming(1), Decision::Reject));

        let mut via_b = RouteTable::new();
        via_b.add(Route::new(prefix, b_id));
        let table = TableId::new(1);
        config.replace_table(table, via_b);
        config.replace_rules([
            Rule::all().lookup(TableId::LOCAL),
            Rule::originated().lookup(TableId::new(2)),
            Rule::originated().lookup(table),
            Rule::originated().lookup(TableId::MAIN),
        ]);
        router.apply(&config).unwrap();
        assert!(matches!(incoming(1), Decision::Local));
        assert_eq!(
            router
                .select(None, flow.source.ip(), Some(flow.destination.ip()))
                .unwrap(),
            (1, flow.destination.ip())
        );
        let mut invalid = config.clone();
        invalid.set_rp_filter(link("foreign").1.id(), RpFilter::Loose);
        assert!(router.apply(&invalid).is_err());
        assert!(matches!(incoming(1), Decision::Local));
        config.replace_rules([
            Rule::originated(),
            Rule::all().lookup(TableId::LOCAL),
            Rule::all().lookup(table),
        ]);
        router.apply(&config).unwrap();
        assert!(matches!(incoming(1), Decision::Reject));
    }
}
