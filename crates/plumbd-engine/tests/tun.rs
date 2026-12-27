#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert setup and packet parsing"
)]

mod common;
#[path = "tun/ice.rs"]
mod ice;

use bytes::Bytes;
use common::{single_link_stack, spawn_tcp_echo, spawn_udp_echo};

use plumbd_core::{
    ConnState, Context, DefaultPlatformHost, Endpoint, IncomingTcp, ResolveStream, Resolver,
    ShutdownOutcome, UdpFlow,
};
#[cfg(unix)]
use plumbd_core::{PlatformHost, TunAddress, TunConfig};
use plumbd_engine::{
    Engine, EngineError, Handlers, IpCidr, IpInterface, IpStack, Outbound, OutboundSpec, Outcome,
    Relay, Route, RouteTable, Routing, Rule, Server, SessionOrigin, TableId, Transports,
};
use plumbd_ip::memory;
use plumbd_netstack::{
    phy::ChecksumCapabilities,
    wire::{
        IpAddress, IpProtocol, IpRepr, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
        TcpSeqNumber, UdpPacket,
    },
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

fn encode_ipv4_tcp(
    src: SocketAddr,
    dst: SocketAddr,
    seq: i32,
    ack: Option<i32>,
    control: TcpControl,
    payload: &[u8],
) -> Bytes {
    let repr = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq),
        ack_number: ack.map(TcpSeqNumber),
        window_len: 65535,
        window_scale: (control == TcpControl::Syn).then_some(0),
        max_seg_size: (control == TcpControl::Syn).then_some(1400),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ip = IpRepr::new(
        src.ip().into(),
        dst.ip().into(),
        IpProtocol::Tcp,
        repr.buffer_len(),
        64,
    );
    let mut buf = vec![0u8; ip.buffer_len()];
    let (ip_buf, tcp_buf) = buf.split_at_mut(ip.header_len());
    ip.emit(ip_buf, &ChecksumCapabilities::default());
    let mut tcp = TcpPacket::new_unchecked(tcp_buf);
    repr.emit(
        &mut tcp,
        &ip.src_addr(),
        &ip.dst_addr(),
        &ChecksumCapabilities::default(),
    );
    Bytes::from(buf)
}

fn decode_ipv4_tcp(raw: &[u8]) -> (TcpRepr<'static>, Vec<u8>) {
    let ip = Ipv4Packet::new_checked(raw).unwrap();
    let src = IpAddress::Ipv4(ip.src_addr());
    let dst = IpAddress::Ipv4(ip.dst_addr());
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    let repr = TcpRepr::parse(&tcp, &src, &dst, &ChecksumCapabilities::default()).unwrap();
    let payload = repr.payload.to_vec();
    let owned = TcpRepr {
        payload: &[],
        ..repr
    };
    (owned, payload)
}

fn encode_ipv4_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (SocketAddr::V4(s), SocketAddr::V4(d)) = (src, dst) else {
        panic!("expected IPv4 addresses");
    };
    let udp_len = 8 + payload.len();
    let mut buf = vec![0u8; 20 + udp_len];
    let ip = Ipv4Repr {
        src_addr: *s.ip(),
        dst_addr: *d.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    ip.emit(
        &mut Ipv4Packet::new_unchecked(&mut buf[..20]),
        &ChecksumCapabilities::default(),
    );
    let mut udp = UdpPacket::new_unchecked(&mut buf[20..]);
    udp.set_src_port(s.port());
    udp.set_dst_port(d.port());
    udp.set_len(udp_len as u16);
    udp.payload_mut().copy_from_slice(payload);
    udp.fill_checksum(&IpAddress::Ipv4(*s.ip()), &IpAddress::Ipv4(*d.ip()));
    buf
}

fn decode_ipv4_udp(raw: &[u8]) -> (SocketAddr, SocketAddr, Vec<u8>) {
    let ip = Ipv4Packet::new_checked(raw).unwrap();
    let src_ip = ip.src_addr();
    let dst_ip = ip.dst_addr();
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert!(udp.verify_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip)));
    (
        SocketAddr::new(src_ip.into(), udp.src_port()),
        SocketAddr::new(dst_ip.into(), udp.dst_port()),
        udp.payload().to_vec(),
    )
}

#[tokio::test]
async fn attached_interface_only_dials_while_its_stack_is_running() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let mut builder = engine.ip_stack();
    let (mut peer, device) = memory::pair(8);
    let link = builder
        .attach(IpInterface::new("uplink", 1500, vec![device]))
        .unwrap();
    assert!(matches!(link.outbound(), Err(EngineError::Closed)));

    let mut invalid = engine.ip_stack();
    let (mut other_peer, other_device) = memory::pair(8);
    let other = invalid
        .attach(IpInterface::new("uplink", 1500, vec![other_device]))
        .unwrap();
    let mut routing = Routing::default();
    let address = IpCidr::new(IpAddress::Ipv4([192, 0, 2, 1].into()), 24);
    routing.add_address(&link, address).unwrap();
    assert!(matches!(
        invalid.start(routing.clone()),
        Err(EngineError::InvalidConfig(_))
    ));
    assert!(other_peer.0.recv().await.is_none());
    assert!(matches!(other.outbound(), Err(EngineError::Closed)));

    let stack = builder.start(routing).unwrap();
    let routed = stack.outbound().unwrap();
    let direct = link.outbound().unwrap();
    let listener = stack
        .bind_both("192.0.2.1:0".parse().unwrap())
        .unwrap()
        .into_inbound()
        .unwrap();
    let ctx = plumbd_core::Context::background();
    let target: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let mut config = stack.routing().unwrap();
    config.replace_rules([Rule::originated(), Rule::all().lookup(TableId::LOCAL)]);
    stack.apply(config).unwrap();
    let mut denied = routed.dial_udp(&ctx, &Endpoint::Ip(target)).await.unwrap();
    assert!(matches!(denied.establish(&ctx).await,
        Err(plumbd_core::CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NetworkUnreachable));
    drop(denied);
    let mut flow = direct
        .dial_udp(&ctx, &Endpoint::Ip(target))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    flow.send(Bytes::from_static(b"forced")).await.unwrap();
    let (from, to, data) = decode_ipv4_udp(&peer.0.recv().await.unwrap());
    assert_eq!(from.ip(), std::net::Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(to, target);
    assert_eq!(data, b"forced");
    drop(flow);

    // A handler stored in the stack can safely capture its own outbound.
    stack
        .apply(Routing::intercept_all(Relay::new(routed)))
        .unwrap();
    let statistics = stack.statistics().clone();
    let last = stack.clone();
    drop(stack);
    assert!(direct.is_admitting());
    drop(last);
    assert!(!listener.is_admitting());
    assert!(!direct.is_admitting());
    assert!(matches!(
        direct.dial_tcp(&ctx, &Endpoint::Ip(target)).await,
        Err(EngineError::Closed)
    ));
    assert!(matches!(link.outbound(), Err(EngineError::Closed)));
    assert!(peer.0.recv().await.is_none());
    assert_eq!(statistics.snapshot()[0].interface, link.id());
    assert_eq!(engine.resource_count(), 0);
}

fn local_stack(
    engine: &Engine,
) -> (
    plumbd_engine::IpStack,
    plumbd_engine::Attached,
    memory::Interface,
) {
    let (peer, device) = memory::pair(8);
    let (stack, link) = single_link_stack(
        engine,
        IpInterface::new("link", 1500, vec![device]),
        "192.0.2.1:0".parse().unwrap(),
    );
    (stack, link, peer)
}

#[tokio::test]
async fn draining_a_listener_keeps_stack_outbounds_available() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (stack, link, mut peer) = local_stack(&engine);
    let routed = stack.outbound().unwrap();
    let direct = link.outbound().unwrap();
    let listener = stack
        .bind_both("192.0.2.1:0".parse().unwrap())
        .unwrap()
        .into_inbound()
        .unwrap();
    listener.drain(None).await;
    assert!(!listener.is_admitting());
    assert!(routed.is_admitting());
    assert!(direct.is_admitting());
    let ctx = plumbd_core::Context::background();
    let target: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let mut flow = routed
        .dial_udp(&ctx, &Endpoint::Ip(target))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    flow.send(Bytes::from_static(b"shutdown")).await.unwrap();
    assert_eq!(
        decode_ipv4_udp(&peer.0.recv().await.unwrap()).2,
        b"shutdown"
    );
    drop(flow);
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    assert!(!direct.is_admitting());
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn engine_drain_allows_an_admitted_connection_to_use_the_stack() {
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let (stack, _, mut peer) = local_stack(&engine);
    let out = stack.outbound().unwrap();
    let ctx = plumbd_core::Context::background();
    let target = Endpoint::Ip("192.0.2.2:53".parse().unwrap());
    let conn = out.dial_udp(&ctx, &target).await.unwrap();
    let owner = conn.lease_ctx().unwrap().clone();
    let (other, _, mut other_peer) = local_stack(&engine);
    let fallback = other.outbound().unwrap();
    let draining = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain(None).await }
    });
    out.pool_invalidated().await;
    assert!(matches!(
        out.dial_udp(&ctx, &target).await,
        Err(EngineError::Closed)
    ));
    let mut flow = conn.into_datapath(&ctx).await.unwrap();
    flow.send(Bytes::from_static(b"admitted")).await.unwrap();
    assert_eq!(
        decode_ipv4_udp(&peer.0.recv().await.unwrap()).2,
        b"admitted"
    );
    // An admitted call can still select a network created after the call began.
    let mut retry = fallback
        .dial_udp(&owner, &target)
        .await
        .unwrap()
        .into_datapath(&owner)
        .await
        .unwrap();
    retry.send(Bytes::from_static(b"retry")).await.unwrap();
    assert_eq!(
        decode_ipv4_udp(&other_peer.0.recv().await.unwrap()).2,
        b"retry"
    );
    drop((retry, flow));
    assert_eq!(draining.await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
}

fn resolving_stack(engine: &Engine) -> (IpStack, Outbound, memory::Interface) {
    struct Peer;
    impl Resolver for Peer {
        fn resolve(&self, _: &Context, host: &str) -> ResolveStream {
            assert_eq!(host, "peer.test");
            ResolveStream::from_ips(vec![[192, 0, 2, 2].into()])
        }
    }

    let (stack, _, peer) = local_stack(engine);
    let outbound = engine
        .create_outbound(OutboundSpec::Resolve {
            resolver: engine.create_resolver(Arc::new(Peer)).unwrap(),
            carrier: stack.outbound().unwrap(),
        })
        .unwrap();
    (stack, outbound, peer)
}

#[tokio::test]
async fn engine_drain_preserves_lazy_tcp_returned_by_a_handler() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (_stack, outbound, link) = resolving_stack(&engine);
    let peer = Engine::new(Arc::new(DefaultPlatformHost));
    let remote = ([192, 0, 2, 2], 443).into();
    let (server, _) = single_link_stack(&peer, IpInterface::new("peer", 1500, vec![link]), remote);
    let listener = server.bind_tcp(remote).unwrap().listen().unwrap();
    let ctx = Context::background();
    let (_client, stream) = tokio::io::duplex(128);
    let mut incoming =
        IncomingTcp::accepted(None, Endpoint::domain("peer.test", 443), Box::pin(stream));
    let handler = engine
        .create_handler(Handlers::Tcp(Arc::new(Relay::new(outbound.clone()))))
        .unwrap();
    let Outcome::Relay(conn) = engine
        .handle_tcp(&ctx, handler, &mut incoming)
        .await
        .unwrap()
    else {
        panic!("expected a relay");
    };
    let (outcome, ()) = tokio::join!(engine.drain(None), async {
        outbound.pool_invalidated().await;
        assert_eq!(conn.state(), ConnState::Lazy);
        let mut stream = conn.into_datapath(&ctx).await.unwrap();
        stream.write_all(b"tcp").await.unwrap();
        let mut accepted = listener.accept().await.unwrap();
        let mut buf = [0; 3];
        accepted.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"tcp");
    });
    assert_eq!(outcome, ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
    peer.abort().await;
}

#[tokio::test]
async fn engine_drain_preserves_lazy_udp_returned_by_a_handler() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (_stack, outbound, mut peer) = resolving_stack(&engine);
    let ctx = Context::background();
    let (mut incoming, _other) = UdpFlow::pair(4096);
    let relay = Relay::new(outbound.clone());
    let target = Endpoint::domain("peer.test", 53);
    let Outcome::Relay(conn) = engine
        .handle_udp(&ctx, relay, None, target, &mut incoming)
        .await
        .unwrap()
    else {
        panic!("expected a relay");
    };
    let (outcome, ()) = tokio::join!(engine.drain(None), async {
        outbound.pool_invalidated().await;
        assert_eq!(conn.state(), ConnState::Lazy);
        let mut flow = conn.into_datapath(&ctx).await.unwrap();
        flow.send(Bytes::from_static(b"udp")).await.unwrap();
        let (_, target, payload) = decode_ipv4_udp(&peer.0.recv().await.unwrap());
        assert_eq!(target, ([192, 0, 2, 2], 53).into());
        assert_eq!(payload, b"udp");
    });
    assert_eq!(outcome, ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn engine_drain_keeps_the_stack_running_for_a_prepared_socket() {
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let (stack, _, (mut packets, replies)) = local_stack(&engine);
    let out = stack.outbound().unwrap();
    let local = "192.0.2.1:41234".parse().unwrap();
    let remote = "192.0.2.2:443".parse().unwrap();
    let socket = stack.bind_tcp(local).unwrap();
    let mut conn = socket.prepare_connect(remote).unwrap();
    let draining = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain(None).await }
    });
    out.pool_invalidated().await;
    assert!(!out.is_admitting());

    // Delivery of the peer's refusal proves the prepared socket could still
    // use the network after admission closed.
    let ctx = plumbd_core::Context::background();
    let mut open = std::pin::pin!(conn.establish(&ctx));
    let packet = tokio::select! {
        packet = packets.recv() => packet.unwrap(),
        result = &mut open => panic!("connect finished before the SYN was sent: {result:?}"),
    };
    let (syn, _) = decode_ipv4_tcp(&packet);
    assert_eq!(syn.control, TcpControl::Syn);
    assert_eq!(syn.src_port, local.port());
    replies
        .send(encode_ipv4_tcp(
            remote,
            local,
            9,
            Some(syn.seq_number.0.wrapping_add(1)),
            TcpControl::Rst,
            &[],
        ))
        .await
        .unwrap();
    assert!(matches!(open.await, Err(plumbd_core::CoreError::Io(error))
        if error.kind() == std::io::ErrorKind::ConnectionRefused));
    assert_eq!(draining.await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn losing_the_interface_closes_stack_services() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (stack, link, peer) = local_stack(&engine);
    let out = link.outbound().unwrap();
    let listener = stack
        .bind_both("192.0.2.1:0".parse().unwrap())
        .unwrap()
        .into_inbound()
        .unwrap();
    let closed = out.pool_invalidated();
    drop(peer);
    closed.await;
    assert!(!listener.is_admitting());
    assert!(matches!(stack.outbound(), Err(EngineError::Closed)));
    assert!(matches!(link.outbound(), Err(EngineError::Closed)));
    stack.drain(None).await;
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn partial_bind_failure_releases_only_the_new_reservation() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (stack, _, _peer) = local_stack(&engine);
    let addr = "192.0.2.1:53".parse().unwrap();
    let udp = stack.bind_udp(addr).unwrap();
    assert!(matches!(stack.bind_both(addr),
        Err(EngineError::Core(plumbd_core::CoreError::Io(error))) if error.kind() == std::io::ErrorKind::AddrInUse));
    let tcp = stack.bind_tcp(addr).unwrap();
    assert!(stack.bind_udp(addr).is_err());
    drop(tcp);
    assert_eq!(udp.local_addr(), addr);
    drop(udp);
    let both = stack.bind_both(addr).unwrap();
    stack.drain(None).await;
    assert!(matches!(both.into_inbound(), Err(EngineError::Closed)));
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn stack_abort_revokes_prepared_connections_and_serving_inputs() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (stack, link, _peer) = local_stack(&engine);
    let ctx = plumbd_core::Context::background();
    let out = stack.outbound().unwrap();
    let target = Endpoint::Ip("192.0.2.2:80".parse().unwrap());
    let mut conn = out.dial_udp(&ctx, &target).await.unwrap();
    let listener = stack
        .bind_both("192.0.2.1:0".parse().unwrap())
        .unwrap()
        .into_inbound()
        .unwrap();
    let server = Server::new(
        plumbd_engine::Protocol::Raw {
            destination: target,
            transports: Transports::Both,
            udp_idle_timeout: None,
        },
        Relay::new(out.clone()),
    )
    .unwrap();
    listener.serve(server).unwrap();
    stack.abort().await;
    assert!(!out.is_admitting());
    assert!(!listener.is_admitting());
    assert!(matches!(stack.outbound(), Err(EngineError::Closed)));
    assert!(matches!(link.outbound(), Err(EngineError::Closed)));
    assert!(matches!(
        conn.establish(&ctx).await,
        Err(plumbd_core::CoreError::Cancelled(_))
    ));
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn forwarding_survives_foreign_routes_and_shutdown_of_an_overlapping_stack() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let ((_left_rx, input), left) = memory::pair(8);
    let ((mut output, _right_tx), right) = memory::pair(8);
    let mut builder = engine.ip_stack();
    let left = builder
        .attach(IpInterface::new("left", 1500, vec![left]))
        .unwrap();
    let right = builder
        .attach(IpInterface::new("right", 1500, vec![right]))
        .unwrap();
    let table = |output| {
        let mut table = RouteTable::new();
        table.add(Route::new(
            IpCidr::new(IpAddress::Ipv4([203, 0, 113, 0].into()), 24),
            output,
        ));
        table
    };
    let address = IpCidr::new(IpAddress::Ipv4([192, 0, 2, 1].into()), 24);
    let mut config = Routing::default();
    config.add_address(&left, address).unwrap();
    config.replace_table(TableId::MAIN, table(&right));
    config.replace_rules([Rule::from(&left).lookup(TableId::MAIN)]);
    let mut other = engine.ip_stack();
    let (_peer, device) = memory::pair(8);
    let foreign = other
        .attach(IpInterface::new("left", 1500, vec![device]))
        .unwrap();
    let other = other.start(Routing::default()).unwrap();
    let mut overlapping = other.routing().unwrap();
    overlapping.add_address(&foreign, address).unwrap();
    other.apply(overlapping.clone()).unwrap();
    let stack = builder.start(config).unwrap();
    assert_ne!(stack.id(), other.id());
    assert_eq!(engine.ip_statistics().len(), 2);
    assert!(stack.apply(overlapping).is_err());
    let mut invalid = stack.routing().unwrap();
    invalid.remove_address(&left, address);
    invalid.replace_table(TableId::MAIN, table(&foreign));
    assert!(matches!(
        stack.apply(invalid),
        Err(plumbd_engine::EngineError::InvalidConfig(_))
    ));
    let mut invalid = stack.routing().unwrap();
    assert_eq!(invalid.addresses(), &[(left.id(), address)]);
    invalid.replace_rules([Rule::from(&foreign).lookup(TableId::MAIN)]);
    assert!(stack.apply(invalid).is_err());
    other.abort().await;
    assert!(matches!(
        other.routing(),
        Err(plumbd_engine::EngineError::Closed)
    ));
    let src = "192.0.2.1:5000".parse().unwrap();
    let dst = "203.0.113.1:53".parse().unwrap();
    input
        .send(encode_ipv4_udp(src, "198.51.100.1:53".parse().unwrap(), b"unmatched").into())
        .await
        .unwrap();
    input
        .send(encode_ipv4_udp(src, dst, b"transit").into())
        .await
        .unwrap();
    let packet = output.recv().await.unwrap();
    assert_eq!(decode_ipv4_udp(&packet), (src, dst, b"transit".to_vec()));
    assert!(engine.sessions().is_empty());
    assert_eq!(engine.metrics(), Default::default());
    let live = stack.statistics().snapshot();
    assert_eq!(live.len(), 2);
    assert_eq!((live[0].interface, live[0].queue), (left.id(), 0));
    assert_eq!(live[0].received_packets, 2);
    assert_eq!(live[0].received_bytes, 2 * (20 + 8) + 9 + 7);
    assert_eq!(live[0].forwarded_packets, 1);
    assert_eq!(live[0].processed_packets, 0);
    assert_eq!(live[1].interface, right.id());
    assert_eq!(live[1].received_packets, 0);
    assert_eq!(other.statistics().snapshot()[0].received_packets, 0);
    let views = engine.ip_statistics();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].0, stack.id());
    assert_eq!(views[0].1.snapshot(), live);
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    assert!(engine.ip_statistics().is_empty());
    assert_eq!(views[0].1.snapshot(), live);
    assert_eq!(stack.statistics().snapshot(), live);
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn wildcard_interception_preserves_ingress_and_live_counters_across_route_changes() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo(b"").await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo(b"tun:").await;

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let actual_out = engine.system().outbound().unwrap();
    let forward = |addr| {
        Arc::new(Relay {
            outbound: actual_out.clone(),
            destination: Some(Endpoint::Ip(addr)),
        })
    };
    let handlers = plumbd_engine::Handlers::Both {
        tcp: forward(tcp_echo_addr),
        udp: forward(udp_echo_addr),
    };
    let ((mut out_rx, in_tx), device) = memory::pair(256);
    let mut builder = engine.ip_stack();
    let ((_unused_rx, _unused_tx), other) = memory::pair(8);
    builder
        .attach(IpInterface::new("other", 1500, vec![other]))
        .unwrap();
    let mut link = IpInterface::new("memtun0", 1500, vec![device]);
    link.udp_idle_timeout = Duration::from_secs(30);
    let interface = builder.attach(link).unwrap();
    let stack = builder
        .start(Routing::intercept_all(Relay {
            outbound: actual_out.clone(),
            destination: Some(Endpoint::Ip(tcp_echo_addr)),
        }))
        .unwrap();

    // 1. TCP session over TUN -> SystemOutbound (takes zero-hop `take_over` path!).
    let client_tcp: SocketAddr = "198.18.0.2:41000".parse().unwrap();
    let remote_tcp: SocketAddr = "203.0.113.10:443".parse().unwrap();
    in_tx
        .send(encode_ipv4_tcp(
            client_tcp,
            remote_tcp,
            500,
            None,
            TcpControl::Syn,
            &[],
        ))
        .await
        .unwrap();
    let (synack, _) = decode_ipv4_tcp(&out_rx.recv().await.unwrap());
    assert_eq!(synack.control, TcpControl::Syn);
    let mut server_seq = synack.seq_number.0 + 1;

    in_tx
        .send(encode_ipv4_tcp(
            client_tcp,
            remote_tcp,
            501,
            Some(server_seq),
            TcpControl::None,
            b"zero-hop-tcp!",
        ))
        .await
        .unwrap();

    let mut received = Vec::new();
    while received.len() < 13 {
        let raw = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let (seg, data) = decode_ipv4_tcp(&raw);
        if !data.is_empty() {
            received.extend_from_slice(&data);
            server_seq = seg.seq_number.0 + data.len() as i32;
        }
    }
    assert_eq!(&received, b"zero-hop-tcp!");

    // Live TrafficCounters must reflect the zero-hop take_over transfer.
    let snaps = engine.sessions();
    assert_eq!(snaps.len(), 1);
    assert_eq!(
        snaps[0].origin,
        Some(SessionOrigin::Intercept {
            stack: stack.id(),
            interface: interface.id()
        })
    );
    assert_eq!(snaps[0].traffic.tx_bytes, 13);
    assert_eq!(snaps[0].traffic.rx_bytes, 13);

    // Change the destination for new UDP flows while the TCP relay is active.
    stack.apply(Routing::intercept_all(handlers)).unwrap();
    assert_eq!(engine.sessions()[0].id, snaps[0].id);
    let client_udp: SocketAddr = "198.18.0.2:42000".parse().unwrap();
    let remote_udp: SocketAddr = "203.0.113.20:53".parse().unwrap();
    in_tx
        .send(Bytes::from(encode_ipv4_udp(
            client_udp, remote_udp, b"dns?",
        )))
        .await
        .unwrap();
    let (reply_src, reply_dst, udp_data) = loop {
        let raw = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = Ipv4Packet::new_checked(&raw).unwrap();
        if ip.next_header() == IpProtocol::Udp {
            break decode_ipv4_udp(&raw);
        }
    };
    assert_eq!(reply_src, remote_udp);
    assert_eq!(reply_dst, client_udp);
    assert_eq!(&udp_data, b"tun:dns?");
    let udp = engine.dials().snapshot(plumbd_core::TransportProtocol::Udp);
    assert_eq!((udp.prepared, udp.established), (1, 1));
    let traffic = engine.metrics().traffic;
    assert_eq!((traffic.tx_bytes, traffic.rx_bytes), (13 + 4, 13 + 8));
    let worker = stack.statistics().snapshot()[1];
    assert_eq!(worker.received_packets, 3);
    assert_eq!(worker.forwarded_packets, 0);
    assert!(worker.received_bytes > traffic.tx_bytes);

    // Cleanly close TCP via FIN and verify full graceful drain.
    let mut events = engine.subscribe_events();
    in_tx
        .send(encode_ipv4_tcp(
            client_tcp,
            remote_tcp,
            514,
            Some(server_seq),
            TcpControl::Fin,
            &[],
        ))
        .await
        .unwrap();
    loop {
        let raw = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = Ipv4Packet::new_checked(&raw).unwrap();
        if ip.next_header() == IpProtocol::Tcp {
            let (seg, _) = decode_ipv4_tcp(&raw);
            if seg.control == TcpControl::Fin {
                in_tx
                    .send(encode_ipv4_tcp(
                        client_tcp,
                        remote_tcp,
                        515,
                        Some(seg.seq_number.0 + 1),
                        TcpControl::None,
                        &[],
                    ))
                    .await
                    .unwrap();
                break;
            }
        }
    }

    let plumbd_engine::EngineEvent::SessionClosed(closed) = events.recv().await.unwrap() else {
        panic!()
    };
    assert_eq!(closed.id, snaps[0].id);
    assert_eq!(closed.end, Some(plumbd_engine::SessionEnd::Completed));
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(engine.resource_count(), 0);
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn udp_mapping_follows_client_and_outbound_across_destination_changes() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let system = || engine.system().outbound().unwrap();
    let ((mut output, input), device) = memory::pair(16);
    let tun = IpInterface::new("udp0", 1500, vec![device]);
    let mut builder = engine.ip_stack();
    builder.attach(tun).unwrap();
    let original = system();
    let stack = builder
        .start(Routing::intercept_all(Relay::new(original.clone())))
        .unwrap();
    let client = "192.0.2.1:43000".parse().unwrap();
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let send = async |peer: &UdpSocket| {
        let target = peer.local_addr().unwrap();
        input
            .send(encode_ipv4_udp(client, target, b"request").into())
            .await
            .unwrap();
        let mut buf = [0; 32];
        let (n, mapped) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"request");
        mapped
    };
    let mapped = send(&a).await;
    assert_eq!(send(&b).await, mapped);
    for peer in [&c, &b, &a] {
        peer.send_to(b"reply", mapped).await.unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(3), output.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_ipv4_udp(&packet),
            (peer.local_addr().unwrap(), client, b"reply".to_vec())
        );
    }
    // A replacement System outbound has its own routing and socket hints.
    stack
        .apply(Routing::intercept_all(Relay::new(system())))
        .unwrap();
    assert_ne!(send(&c).await, mapped);
    let session = engine
        .sessions()
        .into_iter()
        .find(|s| s.destination == Endpoint::Ip(a.local_addr().unwrap()))
        .unwrap();
    let mut events = engine.subscribe_events();
    assert!(engine.close_session(session.id));
    assert!(
        matches!(events.recv().await.unwrap(), plumbd_engine::EngineEvent::SessionClosed(s) if s.id == session.id)
    );
    assert_eq!(send(&b).await, mapped);
    b.send_to(b"survived", mapped).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(3), output.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_ipv4_udp(&packet),
        (b.local_addr().unwrap(), client, b"survived".to_vec())
    );
    let last = engine
        .sessions()
        .into_iter()
        .find(|s| s.destination == Endpoint::Ip(b.local_addr().unwrap()))
        .unwrap();
    assert!(engine.close_session(last.id));
    assert!(
        matches!(events.recv().await.unwrap(), plumbd_engine::EngineEvent::SessionClosed(s) if s.id == last.id)
    );

    // C is claimed by the replacement outbound. Only D can arrive through
    // the original socket, even though it has no destination sessions left.
    let d = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.send_to(b"wrong route", mapped).await.unwrap();
    d.send_to(b"unsolicited", mapped).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(3), output.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_ipv4_udp(&packet),
        (d.local_addr().unwrap(), client, b"unsolicited".to_vec())
    );
    assert_eq!(engine.sessions().len(), 1);
    original.abort().await;
    let _released = UdpSocket::bind(mapped).await.unwrap();
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
}

#[tokio::test]
async fn udp_replies_keep_original_addresses_across_overrides_and_route_changes() {
    // Two aliases share one peer. A second client uses the same source
    // port but takes a different route to the first alias.
    check_udp_routes(&[
        (0, 0, 0),
        (0, 1, 1),
        (0, 2, 0),
        (1, 0, 1),
        (0, 0, 1),
        (0, 1, 0),
    ])
    .await;
}

proptest::proptest! {
    #[test]
    fn interleaved_udp_destination_overrides(
        routes in proptest::collection::vec((0..2usize, 0..3usize, 0..2usize), 1..=16),
    ) {
        tokio::runtime::Builder::new_current_thread().enable_all().build()?
            .block_on(check_udp_routes(&routes));
    }
}

// Each step selects a client, an original destination and a new policy target.
async fn check_udp_routes(routes: &[(usize, usize, usize)]) {
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let outbound = engine.system().outbound().unwrap();
    let ((mut output, input), device) = memory::pair(16);
    let tun = IpInterface::new("udp0", 1500, vec![device]);
    let mut builder = engine.ip_stack();
    builder.attach(tun).unwrap();
    let stack = builder.start(Routing::default()).unwrap();
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let clients = ["192.0.2.1:43000", "192.0.2.2:43000"].map(|s| s.parse().unwrap());
    let targets =
        ["198.18.0.1:3478", "198.18.0.1:3479", "198.18.0.2:3478"].map(|s| s.parse().unwrap());

    let mut active = [[None; 3]; 2];
    let mut pending = Vec::new();
    for (tag, &(client, target, selected)) in routes.iter().enumerate() {
        let source = clients[client];
        let destination = targets[target];
        // New policy applies to new flows. Live flows keep their first route.
        let expected = *active[client][target].get_or_insert(&peers[selected]);
        stack
            .apply(Routing::intercept_all(Relay {
                outbound: outbound.clone(),
                destination: Some(Endpoint::Ip(peers[selected].local_addr().unwrap())),
            }))
            .unwrap();
        let payload = tag.to_be_bytes();
        input
            .send(encode_ipv4_udp(source, destination, &payload).into())
            .await
            .unwrap();
        let mut buf = [0; 32];
        let (n, mapped) =
            tokio::time::timeout(Duration::from_secs(3), expected.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], &payload);
        pending.push((expected, mapped, payload, source, destination));
    }

    for (peer, mapped, payload, source, destination) in pending.into_iter().rev() {
        peer.send_to(&payload, mapped).await.unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(3), output.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_ipv4_udp(&raw),
            (destination, source, payload.to_vec())
        );
    }
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
}

#[cfg(unix)]
#[tokio::test]
async fn external_tun_fd_survives_engine_restart() {
    use rustix::{
        io::{read, write},
        net::{AddressFamily, SocketFlags, SocketType, socketpair},
    };
    use std::os::fd::{AsRawFd, OwnedFd};

    let (tun_fd, peer_fd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let tun_fd = Arc::new(tun_fd);
    let original_raw_fd = tun_fd.as_raw_fd();

    struct ExternalTunPlatform {
        fd: Arc<OwnedFd>,
    }

    impl PlatformHost for ExternalTunPlatform {
        fn external_tun_fd(
            &self,
            _config: &TunConfig,
        ) -> plumbd_core::Result<Option<Arc<OwnedFd>>> {
            Ok(Some(self.fd.clone()))
        }
    }

    fn attach(engine: &Engine, target: SocketAddr) -> plumbd_engine::IpStack {
        let outbound = engine.system().outbound().unwrap();
        let forward = Relay {
            outbound,
            destination: Some(Endpoint::Ip(target)),
        };
        let tun = engine
            .create_tun(TunConfig {
                name: "android-tun0".into(),
                mtu: 1500,
                addresses: vec![TunAddress {
                    address: "198.18.0.1".parse().unwrap(),
                    prefix: 24,
                }],
                udp_idle_timeout: Some(Duration::from_secs(30)),
                congestion_control: plumbd_core::TcpCongestionControl::Cubic,
            })
            .unwrap();
        assert_eq!(tun.name(), "android-tun0");
        let mut builder = engine.ip_stack();
        let tun = builder.attach(tun).unwrap();
        // The host address is available for explicit assignment in the userspace stack.
        let mut routing = Routing::intercept_all(forward);
        routing
            .add_address(
                &tun,
                IpCidr::new(IpAddress::Ipv4([198, 18, 0, 1].into()), 24),
            )
            .unwrap();
        builder.start(routing).unwrap()
    }

    let (echo1_addr, echo1_task) = spawn_udp_echo(b"gen1:").await;
    let (echo2_addr, echo2_task) = spawn_udp_echo(b"gen2:").await;

    let platform: Arc<dyn PlatformHost> = Arc::new(ExternalTunPlatform { fd: tun_fd.clone() });
    let first = Engine::new(platform.clone());
    let stack = attach(&first, echo1_addr);

    let src: SocketAddr = "198.18.0.2:55001".parse().unwrap();
    let dst: SocketAddr = "203.0.113.55:9999".parse().unwrap();
    let pkt1 = encode_ipv4_udp(src, dst, b"first");
    write(&peer_fd, &pkt1).unwrap();

    let mut reply_buf = vec![0u8; 2048];
    let n = tokio::task::spawn_blocking({
        let peer_fd = peer_fd.try_clone().unwrap();
        move || {
            let n = read(&peer_fd, &mut reply_buf).unwrap();
            reply_buf.truncate(n);
            reply_buf
        }
    })
    .await
    .unwrap();
    let (r_src, r_dst, r_data) = decode_ipv4_udp(&n);
    assert_eq!(r_src, dst);
    assert_eq!(r_dst, src);
    assert_eq!(&r_data, b"gen1:first");

    assert_eq!(first.drain(None).await, ShutdownOutcome::Drained);
    drop((stack, first));
    let second = Engine::new(platform.clone());
    let stack = attach(&second, echo2_addr);
    assert_eq!(tun_fd.as_raw_fd(), original_raw_fd);

    let pkt2 = encode_ipv4_udp(src, dst, b"second");
    write(&peer_fd, &pkt2).unwrap();
    let mut reply_buf2 = vec![0u8; 2048];
    let n2 = tokio::task::spawn_blocking({
        let peer_fd = peer_fd.try_clone().unwrap();
        move || {
            let n = read(&peer_fd, &mut reply_buf2).unwrap();
            reply_buf2.truncate(n);
            reply_buf2
        }
    })
    .await
    .unwrap();
    let (_, _, r_data2) = decode_ipv4_udp(&n2);
    assert_eq!(&r_data2, b"gen2:second");

    assert_eq!(second.drain(None).await, ShutdownOutcome::Drained);
    drop((stack, second));
    assert_eq!(Arc::strong_count(&tun_fd), 2);
    drop(platform);
    assert_eq!(Arc::strong_count(&tun_fd), 1);

    echo1_task.abort();
    echo2_task.abort();
}

#[tokio::test]
async fn tun_relay_reports_upstream_reset_and_local_aborts_and_emits_rst() {
    use plumbd_core::{TcpOperation, TcpSide};
    use plumbd_engine::{EngineEvent, SessionEnd};
    #[derive(Debug)]
    enum Stop {
        Upstream,
        Outbound,
        Engine,
    }
    for stop in [Stop::Upstream, Stop::Outbound, Stop::Engine] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
        let outbound = engine.system().outbound().unwrap();
        let forward = Relay {
            outbound: outbound.clone(),
            destination: Some(Endpoint::Ip(target_addr)),
        };

        let ((mut out_rx, in_tx), device) = memory::pair(64);
        let mut builder = engine.ip_stack();
        let mut link = IpInterface::new("abort-tun", 1500, vec![device]);
        link.udp_idle_timeout = Duration::from_secs(30);
        builder.attach(link).unwrap();
        let _stack = builder.start(Routing::intercept_all(forward)).unwrap();

        let client: SocketAddr = "198.18.0.2:44000".parse().unwrap();
        let remote: SocketAddr = "203.0.113.40:80".parse().unwrap();

        // Handshake and exchange first partial chunk.
        in_tx
            .send(encode_ipv4_tcp(
                client,
                remote,
                100,
                None,
                TcpControl::Syn,
                &[],
            ))
            .await
            .unwrap();
        let (synack, _) = decode_ipv4_tcp(&out_rx.recv().await.unwrap());
        assert_eq!(synack.control, TcpControl::Syn);
        let mut server_seq = synack.seq_number.0 + 1;

        in_tx
            .send(encode_ipv4_tcp(
                client,
                remote,
                101,
                Some(server_seq),
                TcpControl::None,
                b"ping",
            ))
            .await
            .unwrap();
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        sock.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        sock.write_all(b"part").await.unwrap();

        // Wait until partial response arrives at the TUN client.
        loop {
            let raw = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let (seg, data) = decode_ipv4_tcp(&raw);
            if !data.is_empty() {
                assert_eq!(&data, b"part");
                server_seq = seg.seq_number.0 + data.len() as i32;
                break;
            }
        }
        // ACK partial data so client is purely waiting for more bytes (not sending).
        in_tx
            .send(encode_ipv4_tcp(
                client,
                remote,
                105,
                Some(server_seq),
                TcpControl::None,
                &[],
            ))
            .await
            .unwrap();

        let mut events = engine.subscribe_events();
        let expected = match stop {
            Stop::Upstream => {
                sock.set_zero_linger().unwrap();
                drop(sock);
                SessionEnd::TcpRelayError {
                    side: TcpSide::Upstream,
                    operation: TcpOperation::Read,
                    kind: std::io::ErrorKind::ConnectionReset,
                }
            }
            Stop::Outbound => {
                outbound.abort().await;
                SessionEnd::Aborted
            }
            Stop::Engine => {
                engine.abort().await;
                SessionEnd::Aborted
            }
        };

        // Client MUST observe RST and MUST NEVER observe a clean FIN.
        let mut saw_rst = false;
        while let Ok(Some(raw)) = tokio::time::timeout(Duration::from_secs(2), out_rx.recv()).await
        {
            let (seg, _) = decode_ipv4_tcp(&raw);
            assert_ne!(
                seg.control,
                TcpControl::Fin,
                "aborted TUN stream sent clean FIN instead of RST (stop={stop:?})"
            );
            if seg.control == TcpControl::Rst {
                saw_rst = true;
                break;
            }
        }
        assert!(
            saw_rst,
            "aborted TUN stream did not emit RST (stop={stop:?})"
        );

        let EngineEvent::SessionClosed(closed) = events.recv().await.unwrap() else {
            panic!()
        };
        assert_eq!(closed.end, Some(expected), "{stop:?}");
        assert_eq!(closed.target, Some(Endpoint::Ip(target_addr)));
        assert_eq!(closed.outbound, Some(outbound.id()));
        assert_eq!((closed.traffic.tx_bytes, closed.traffic.rx_bytes), (4, 4));
        engine.abort().await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn external_tun_fd_permission_denied_maps_to_core_io_error() {
    use plumbd_core::CoreError;
    use plumbd_engine::EngineError;
    use std::{io, os::fd::OwnedFd};

    struct DeniedTunPlatform;
    impl PlatformHost for DeniedTunPlatform {
        fn external_tun_fd(
            &self,
            _config: &TunConfig,
        ) -> plumbd_core::Result<Option<Arc<OwnedFd>>> {
            Err(CoreError::Io(io::Error::from(
                io::ErrorKind::PermissionDenied,
            )))
        }
    }

    let engine = Engine::new(Arc::new(DeniedTunPlatform));
    let err = engine
        .create_tun(TunConfig {
            name: "denied-tun".into(),
            mtu: 1500,
            addresses: vec![TunAddress {
                address: "198.18.0.1".parse().unwrap(),
                prefix: 24,
            }],
            udp_idle_timeout: None,
            congestion_control: plumbd_core::TcpCongestionControl::Cubic,
        })
        .err()
        .unwrap();
    assert!(
        matches!(err, EngineError::Core(CoreError::Io(ref io_err)) if io_err.kind() == io::ErrorKind::PermissionDenied),
        "expected CoreError::Io(PermissionDenied), got {err:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn external_tun_fd_unpollable_descriptor_fails_creation_without_leaking_resource() {
    use plumbd_core::CoreError;
    use plumbd_engine::EngineError;
    use std::os::fd::OwnedFd;

    struct UnpollableFdPlatform;
    impl PlatformHost for UnpollableFdPlatform {
        fn external_tun_fd(
            &self,
            _config: &TunConfig,
        ) -> plumbd_core::Result<Option<Arc<OwnedFd>>> {
            // `/dev/null` accepts `fcntl(O_NONBLOCK)` on Linux but rejects `epoll_ctl`.
            let file = std::fs::File::open("/dev/null").map_err(CoreError::Io)?;
            Ok(Some(Arc::new(OwnedFd::from(file))))
        }
    }

    let engine = Engine::new(Arc::new(UnpollableFdPlatform));
    let err = engine
        .create_tun(TunConfig {
            name: "bad-fd-tun".into(),
            mtu: 1500,
            addresses: vec![TunAddress {
                address: "198.18.0.1".parse().unwrap(),
                prefix: 24,
            }],
            udp_idle_timeout: None,
            congestion_control: plumbd_core::TcpCongestionControl::Cubic,
        })
        .err()
        .unwrap();
    assert!(
        matches!(err, EngineError::Core(CoreError::Io(_))),
        "expected CoreError::Io from eager AsyncFd registration, got {err:?}"
    );
    assert_eq!(engine.resource_count(), 0);
}
