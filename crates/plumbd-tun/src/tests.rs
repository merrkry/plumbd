use crate::{
    PacketReceive, PacketSend, ReceiveBuffer, Received, TunContext,
    fragments::Routes,
    packet::{self, Decoder, FlowKey, RouteKey},
    reassembly::Limits,
    run, udp,
};
use bytes::Bytes;
use plumbd_core::{BoxFuture, BoxStream, CancelCause, Context, Endpoint, Graceful, UdpFlow};
use plumbd_netstack::{
    phy::ChecksumCapabilities,
    wire::{
        IpProtocol, IpRepr, Ipv4Address, Ipv4Packet, Ipv4Repr, Ipv6Address, Ipv6Repr, TcpControl,
        TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
    },
};
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::Instant,
};

struct ChannelRx(mpsc::Receiver<Bytes>);
impl PacketReceive for ChannelRx {
    fn poll_frame(
        &mut self,
        cx: &mut TaskContext<'_>,
        _: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>> {
        match self.0.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => {
                let len = bytes.len();
                Poll::Ready(Ok(Received::new(bytes, len)))
            }
            Poll::Ready(None) => Poll::Pending,
            Poll::Pending => Poll::Pending,
        }
    }
}

struct ChannelTx(mpsc::UnboundedSender<Bytes>);
impl PacketSend for ChannelTx {
    fn poll_send(&mut self, _: &mut TaskContext<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let _ = self.0.send(Bytes::copy_from_slice(bytes));
        Poll::Ready(Ok(bytes.len()))
    }
}

type MemoryQueues = (
    Vec<mpsc::Sender<Bytes>>,
    mpsc::UnboundedReceiver<Bytes>,
    Vec<(ChannelRx, ChannelTx)>,
);

fn memory_queues(count: usize) -> MemoryQueues {
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let mut in_txs = Vec::with_capacity(count);
    let mut queues = Vec::with_capacity(count);
    for _ in 0..count {
        let (in_tx, in_rx) = mpsc::channel(256);
        in_txs.push(in_tx);
        queues.push((ChannelRx(in_rx), ChannelTx(out_tx.clone())));
    }
    (in_txs, out_rx, queues)
}

fn test_flow(ipv6: bool, src_port: u16, dst_port: u16) -> FlowKey {
    if ipv6 {
        FlowKey {
            source: SocketAddr::new(
                Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).into(),
                src_port,
            ),
            destination: SocketAddr::new(
                Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
                dst_port,
            ),
        }
    } else {
        FlowKey {
            source: SocketAddr::new(Ipv4Address::new(192, 0, 2, 2).into(), src_port),
            destination: SocketAddr::new(Ipv4Address::new(198, 51, 100, 1).into(), dst_port),
        }
    }
}

fn build_tcp_segment(
    flow: FlowKey,
    seq: i32,
    ack: Option<i32>,
    control: TcpControl,
    payload: &[u8],
) -> Bytes {
    let repr = TcpRepr {
        src_port: flow.source.port(),
        dst_port: flow.destination.port(),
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
        flow.source.ip().into(),
        flow.destination.ip().into(),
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

fn parse_tcp_frame(raw: &[u8]) -> (FlowKey, TcpRepr<'static>) {
    let mut decoder = Decoder::default();
    let packet = decoder.decode(raw, Instant::now()).unwrap().into_owned();
    let (flow, repr) = packet.tcp().unwrap();
    let payload: &'static [u8] = Box::leak(repr.payload.to_vec().into_boxed_slice());
    let owned = TcpRepr { payload, ..repr };
    (flow, owned)
}

struct EchoHandler {
    tcp_active: Arc<AtomicUsize>,
    udp_active: Arc<AtomicUsize>,
}

impl EchoHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tcp_active: Arc::new(AtomicUsize::new(0)),
            udp_active: Arc::new(AtomicUsize::new(0)),
        })
    }
}

impl plumbd_core::InboundHandler for EchoHandler {
    fn handle_tcp(
        &self,
        ctx: &Context,
        _cancel: Option<plumbd_core::CancelHandle>,
        _source: SocketAddr,
        _destination: Endpoint,
        mut stream: BoxStream,
    ) -> BoxFuture<'static, ()> {
        let active = self.tcp_active.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            active.fetch_add(1, Ordering::SeqCst);
            let _ = ctx
                .run(async {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            active.fetch_sub(1, Ordering::SeqCst);
        })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        _cancel: Option<plumbd_core::CancelHandle>,
        _source: SocketAddr,
        _destination: Endpoint,
        mut flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        let active = self.udp_active.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            active.fetch_add(1, Ordering::SeqCst);
            let _ = ctx
                .run(async {
                    while let Some(payload) = flow.recv().await {
                        if flow.send(payload).await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            active.fetch_sub(1, Ordering::SeqCst);
        })
    }
}

async fn recv_tcp(rx: &mut mpsc::UnboundedReceiver<Bytes>) -> (FlowKey, TcpRepr<'static>) {
    let raw = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for TCP packet")
        .expect("TUN output channel closed");
    parse_tcp_frame(&raw)
}

#[tokio::test]
async fn tcp_ipv4_and_ipv6_echo_half_close_rst_and_time_wait_reuse() {
    for ipv6 in [false, true] {
        let (root, _root_cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let handler = EchoHandler::new();
        let (in_txs, mut out_rx, queues) = memory_queues(2);

        let runner = tokio::spawn(run(
            queues,
            1500,
            TunContext {
                admission: graceful.admission().clone(),
                work: graceful.work().clone(),
                handler: handler.clone(),
                udp_idle_timeout: Duration::from_secs(30),
                congestion_control: plumbd_core::TunCongestionControl::Cubic,
            },
        ));

        let flow = test_flow(ipv6, 40000, 8080);

        // Non-SYN for unknown flow gets an RST.
        in_txs[0]
            .send(build_tcp_segment(flow, 10, Some(1), TcpControl::None, &[]))
            .await
            .unwrap();
        let (_, rst) = recv_tcp(&mut out_rx).await;
        assert_eq!(rst.control, TcpControl::Rst);

        // Round 1: handshake -> echo -> FIN -> TIME_WAIT.
        let mut client_seq = 1000i32;
        in_txs[0]
            .send(build_tcp_segment(
                flow,
                client_seq,
                None,
                TcpControl::Syn,
                &[],
            ))
            .await
            .unwrap();
        let (_, synack) = recv_tcp(&mut out_rx).await;
        assert_eq!(synack.control, TcpControl::Syn);
        assert_eq!(synack.ack_number, Some(TcpSeqNumber(client_seq + 1)));
        let mut server_seq = synack.seq_number.0 + 1;
        client_seq += 1;

        // Send ACK on the other queue to exercise cross-queue forwarding.
        in_txs[1]
            .send(build_tcp_segment(
                flow,
                client_seq,
                Some(server_seq),
                TcpControl::None,
                b"hello-tun",
            ))
            .await
            .unwrap();

        let mut echoed = Vec::new();
        while echoed.len() < 9 {
            let (_, seg) = recv_tcp(&mut out_rx).await;
            if !seg.payload.is_empty() {
                echoed.extend_from_slice(seg.payload);
                server_seq = seg.seq_number.0 + seg.payload.len() as i32;
            }
        }
        assert_eq!(&echoed, b"hello-tun");
        client_seq += 9;

        // Client sends FIN; echo handler sees EOF and shuts down -> server sends FIN.
        in_txs[0]
            .send(build_tcp_segment(
                flow,
                client_seq,
                Some(server_seq),
                TcpControl::Fin,
                &[],
            ))
            .await
            .unwrap();
        client_seq += 1;

        let mut saw_fin = false;
        while !saw_fin {
            let (_, seg) = recv_tcp(&mut out_rx).await;
            if seg.control == TcpControl::Fin {
                server_seq = seg.seq_number.0 + 1;
                saw_fin = true;
            }
        }
        // ACK server's FIN -> server finishes passive close (`LastAck -> Closed`).
        in_txs[0]
            .send(build_tcp_segment(
                flow,
                client_seq,
                Some(server_seq),
                TcpControl::None,
                &[],
            ))
            .await
            .unwrap();

        // Rapid 4-tuple reuse on the same queue immediately after closing ACK.
        let reuse_seq = client_seq + 5000;
        in_txs[0]
            .send(build_tcp_segment(
                flow,
                reuse_seq,
                None,
                TcpControl::Syn,
                &[],
            ))
            .await
            .unwrap();
        let (_, synack2) = recv_tcp(&mut out_rx).await;
        assert_eq!(synack2.control, TcpControl::Syn);
        assert_eq!(synack2.ack_number, Some(TcpSeqNumber(reuse_seq + 1)));

        graceful
            .drain_with(Some(Duration::from_secs(2)), true, |_| {})
            .await;
        runner.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn tcp_active_close_enters_time_wait_and_allows_new_syn_reuse() {
    struct ImmediateCloseHandler;
    impl plumbd_core::InboundHandler for ImmediateCloseHandler {
        fn handle_tcp(
            &self,
            _ctx: &Context,
            _cancel: Option<plumbd_core::CancelHandle>,
            _source: SocketAddr,
            _destination: Endpoint,
            mut stream: BoxStream,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async move {
                let _ = stream.write_all(b"bye").await;
                let _ = stream.shutdown().await;
                let mut drain = [0u8; 64];
                while let Ok(n) = stream.read(&mut drain).await {
                    if n == 0 {
                        break;
                    }
                }
            })
        }

        fn handle_udp(
            &self,
            _ctx: &Context,
            _cancel: Option<plumbd_core::CancelHandle>,
            _source: SocketAddr,
            _destination: Endpoint,
            _flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    let (root, _root_cancel) = Context::root();
    let graceful = Graceful::new(&root);
    let (in_txs, mut out_rx, queues) = memory_queues(1);
    let runner = tokio::spawn(run(
        queues,
        1500,
        TunContext {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(ImmediateCloseHandler),
            udp_idle_timeout: Duration::from_secs(30),
            congestion_control: plumbd_core::TunCongestionControl::Cubic,
        },
    ));

    let flow = test_flow(false, 44444, 443);
    let mut client_seq = 10_000i32;

    // Handshake.
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_seq,
            None,
            TcpControl::Syn,
            &[],
        ))
        .await
        .unwrap();
    let (_, synack) = recv_tcp(&mut out_rx).await;
    assert_eq!(synack.control, TcpControl::Syn);
    client_seq += 1;
    let mut server_seq = synack.seq_number.0 + 1;
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_seq,
            Some(server_seq),
            TcpControl::None,
            &[],
        ))
        .await
        .unwrap();

    // Server sends "bye" and actively sends FIN (`FinWait1` -> `TimeWait`).
    let mut body = Vec::new();
    let mut saw_fin = false;
    while !saw_fin {
        let (_, seg) = recv_tcp(&mut out_rx).await;
        if !seg.payload.is_empty() {
            body.extend_from_slice(seg.payload);
            server_seq = seg.seq_number.0 + seg.payload.len() as i32;
        }
        if seg.control == TcpControl::Fin {
            server_seq = seg.seq_number.0 + seg.payload.len() as i32 + 1;
            saw_fin = true;
        }
    }
    assert_eq!(&body, b"bye");

    // Client ACKs server FIN and sends its own FIN -> server transitions to `TimeWait`.
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_seq,
            Some(server_seq),
            TcpControl::Fin,
            &[],
        ))
        .await
        .unwrap();
    let (_, final_ack) = recv_tcp(&mut out_rx).await;
    assert_eq!(final_ack.ack_number, Some(TcpSeqNumber(client_seq + 1)));

    // Immediately send a fresh SYN on the exact same 4-tuple while in `TimeWait`.
    let new_seq = client_seq + 50_000;
    in_txs[0]
        .send(build_tcp_segment(flow, new_seq, None, TcpControl::Syn, &[]))
        .await
        .unwrap();
    let (_, synack2) = recv_tcp(&mut out_rx).await;
    assert_eq!(synack2.control, TcpControl::Syn);
    assert_eq!(synack2.ack_number, Some(TcpSeqNumber(new_seq + 1)));

    graceful
        .drain_with(Some(Duration::from_secs(2)), true, |_| {})
        .await;
    runner.await.unwrap().unwrap();
}

#[tokio::test]
async fn udp_ipv4_and_ipv6_fragmented_echo_across_queues_and_prompt_drain() {
    for ipv6 in [false, true] {
        let (root, _root_cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let handler = EchoHandler::new();
        let (in_txs, mut out_rx, queues) = memory_queues(2);

        let runner = tokio::spawn(run(
            queues,
            1280,
            TunContext {
                admission: graceful.admission().clone(),
                work: graceful.work().clone(),
                handler: handler.clone(),
                udp_idle_timeout: Duration::from_secs(60),
                congestion_control: plumbd_core::TunCongestionControl::Cubic,
            },
        ));

        let flow = test_flow(ipv6, 51000, 5353);
        let payload: Vec<u8> = (0..2600).map(|i| (i % 251) as u8).collect();
        let encoder = udp::Encoder::new(1280);
        let frags = encoder
            .encode(flow.source, flow.destination, &payload)
            .unwrap();
        assert!(frags.len() >= 2, "payload must fragment at MTU 1280");

        // Deliver fragments out of order across both queues.
        for (idx, frag) in frags.into_iter().rev().enumerate() {
            in_txs[idx % 2].send(frag).await.unwrap();
        }

        let mut decoder = Decoder::default();
        let reply = loop {
            let raw = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .expect("timed out waiting for UDP reply")
                .expect("TUN output channel closed");
            if let Some(pkt) = decoder.decode(&raw, Instant::now()) {
                let (reply_flow, data) = pkt.udp().unwrap();
                assert_eq!(reply_flow.source, flow.destination);
                assert_eq!(reply_flow.destination, flow.source);
                break data.to_vec();
            }
        };
        assert_eq!(reply, payload);
        assert_eq!(handler.udp_active.load(Ordering::SeqCst), 1);

        // Graceful drain closes active connectionless UDP flows promptly without
        // waiting for the 60s idle timeout.
        let outcome = graceful
            .drain_with(Some(Duration::from_secs(2)), false, |_| {})
            .await;
        assert_eq!(outcome, plumbd_core::ShutdownOutcome::Drained);
        runner.await.unwrap().unwrap();
        assert_eq!(handler.udp_active.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn udp_flow_expires_on_idle_timeout_with_virtual_time() {
    let (root, _root_cancel) = Context::root();
    let graceful = Graceful::new(&root);
    let handler = EchoHandler::new();
    let (in_txs, mut out_rx, queues) = memory_queues(1);

    let runner = tokio::spawn(run(
        queues,
        1500,
        TunContext {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: handler.clone(),
            udp_idle_timeout: Duration::from_secs(10),
            congestion_control: plumbd_core::TunCongestionControl::Cubic,
        },
    ));

    let flow = test_flow(false, 42000, 53);
    let encoder = udp::Encoder::new(1500);
    let pkt = encoder
        .encode(flow.source, flow.destination, b"ping")
        .unwrap();
    in_txs[0].send(pkt[0].clone()).await.unwrap();

    let raw = out_rx.recv().await.unwrap();
    let mut decoder = Decoder::default();
    let decoded = decoder.decode(&raw, Instant::now()).unwrap();
    assert_eq!(decoded.udp().unwrap().1, b"ping");
    assert_eq!(handler.udp_active.load(Ordering::SeqCst), 1);

    // Advance 9s and send another packet to refresh activity.
    tokio::time::advance(Duration::from_secs(9)).await;
    tokio::task::yield_now().await;
    assert_eq!(handler.udp_active.load(Ordering::SeqCst), 1);

    let pkt2 = encoder
        .encode(flow.source, flow.destination, b"pong")
        .unwrap();
    in_txs[0].send(pkt2[0].clone()).await.unwrap();
    let _ = out_rx.recv().await.unwrap();

    // Advance past the refreshed 10s deadline; UDP session must expire cleanly.
    tokio::time::advance(Duration::from_secs(11)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.udp_active.load(Ordering::SeqCst), 0);

    graceful
        .drain_with(Some(Duration::from_secs(1)), false, |_| {})
        .await;
    runner.await.unwrap().unwrap();
}

#[test]
fn overlapping_ipv6_fragments_are_rejected_per_rfc_5722() {
    let limits = Limits::default();
    let routes = Routes::new(1, limits.clone());
    let mut decoder = Decoder::new(limits);
    let flow = test_flow(true, 50000, 443);
    let encoder = udp::Encoder::new(1280);
    let frags = encoder
        .encode(flow.source, flow.destination, &[0xab; 2500])
        .unwrap();
    assert!(frags.len() >= 2);
    let now = Instant::now();

    let deliver = |raw: Bytes| {
        let parsed = packet::parse(&raw).unwrap();
        let RouteKey::Fragment(key) = parsed.route().unwrap() else {
            panic!("expected fragment");
        };
        let owner = parsed.first_route().map(|_| 0);
        let len = raw.len();
        routes.route(
            0,
            key,
            owner,
            parsed.is_supported_transport(),
            Received::new(raw, len),
            now,
        )
    };

    // Feed first fragment.
    let first = deliver(frags[0].clone()).unwrap();
    let binding = first.binding.clone();
    assert!(
        decoder
            .decode_fragment(&first.frame.bytes, now, &binding)
            .is_none()
    );
    routes.settle(&binding, &decoder, now);

    // Feed an overlapping copy of the first fragment (violates RFC 5722).
    let overlap = deliver(frags[0].clone()).unwrap();
    assert!(
        decoder
            .decode_fragment(&overlap.frame.bytes, now, &overlap.binding)
            .is_none()
    );
    routes.settle(&overlap.binding, &decoder, now);
    assert!(binding.is_rejected());

    // Subsequent fragments with the same IPv6 fragment ID are dropped at routing.
    for frag in &frags[1..] {
        assert!(deliver(frag.clone()).is_none());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_virtio_offload_normalizes_tcp_and_udp_gso_and_rejects_malformed() {
    use crate::platform::offload;
    use tun_rs::{
        VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
    };

    // Valid IPv4 TCP GSO frame with zeroed IP total_len (kernel sets 0 for GSO > 64K or partial).
    let flow = test_flow(false, 12345, 443);
    let tcp_seg = build_tcp_segment(flow, 1, Some(1), TcpControl::None, &[0x42; 3000]);
    let mut frame = vec![0u8; VIRTIO_NET_HDR_LEN + tcp_seg.len()];
    VirtioNetHdr {
        flags: 1,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1460,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode(&mut frame[..VIRTIO_NET_HDR_LEN])
    .unwrap();
    frame[VIRTIO_NET_HDR_LEN..].copy_from_slice(&tcp_seg);
    Ipv4Packet::new_unchecked(&mut frame[VIRTIO_NET_HDR_LEN..]).set_total_len(0);

    let meta = offload::normalize(&mut frame).unwrap();
    assert!(meta.checksum_verified);
    assert!(meta.udp_segment_size.is_none());
    let ip = Ipv4Packet::new_checked(&frame[VIRTIO_NET_HDR_LEN..]).unwrap();
    assert_eq!(usize::from(ip.total_len()), tcp_seg.len());

    // Valid IPv4 UDP L4 GSO frame.
    let udp_payload = vec![0x77; 2000];
    let mut udp_pkt = vec![0u8; 28 + udp_payload.len()];
    let ip_repr = Ipv4Repr {
        src_addr: Ipv4Address::new(192, 0, 2, 2),
        dst_addr: Ipv4Address::new(198, 51, 100, 1),
        next_header: IpProtocol::Udp,
        payload_len: 8 + udp_payload.len(),
        hop_limit: 64,
    };
    ip_repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut udp_pkt[..20]),
        &ChecksumCapabilities::default(),
    );
    let mut udp_hdr = UdpPacket::new_unchecked(&mut udp_pkt[20..]);
    udp_hdr.set_src_port(12345);
    udp_hdr.set_dst_port(53);
    udp_hdr.set_len(0);
    udp_pkt[28..].copy_from_slice(&udp_payload);

    let mut udp_frame = vec![0u8; VIRTIO_NET_HDR_LEN + udp_pkt.len()];
    VirtioNetHdr {
        flags: 1,
        gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: 28,
        gso_size: 1000,
        csum_start: 20,
        csum_offset: 6,
    }
    .encode(&mut udp_frame[..VIRTIO_NET_HDR_LEN])
    .unwrap();
    udp_frame[VIRTIO_NET_HDR_LEN..].copy_from_slice(&udp_pkt);
    let meta = offload::normalize(&mut udp_frame).unwrap();
    assert!(meta.checksum_verified);
    assert_eq!(meta.udp_segment_size.unwrap().get(), 1000);

    // Mismatched GSO type (TCP GSO on UDP packet) must be rejected.
    VirtioNetHdr {
        flags: 1,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 28,
        gso_size: 1000,
        csum_start: 20,
        csum_offset: 6,
    }
    .encode(&mut udp_frame[..VIRTIO_NET_HDR_LEN])
    .unwrap();
    assert!(offload::normalize(&mut udp_frame).is_err());

    // Ensure IPv6 repr helper compiles cleanly.
    let _ = Ipv6Repr {
        src_addr: Ipv6Address::LOCALHOST,
        dst_addr: Ipv6Address::LOCALHOST,
        next_header: IpProtocol::Udp,
        payload_len: 8,
        hop_limit: 64,
    };
    let _ = CancelCause::Cancelled;
}

#[tokio::test]
async fn tcp_out_of_order_fin_before_data_across_queues_completes_without_retransmit() {
    let (root, _root_cancel) = Context::root();
    let graceful = Graceful::new(&root);
    let handler = EchoHandler::new();
    let (in_txs, mut out_rx, queues) = memory_queues(2);

    let runner = tokio::spawn(run(
        queues,
        1500,
        TunContext {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: handler.clone(),
            udp_idle_timeout: Duration::from_secs(30),
            congestion_control: plumbd_core::TunCongestionControl::Cubic,
        },
    ));

    let flow = test_flow(false, 45678, 80);
    let client_isn = 2000i32;

    // 1. Handshake SYN on queue 0.
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_isn,
            None,
            TcpControl::Syn,
            &[],
        ))
        .await
        .unwrap();
    let (_, synack) = recv_tcp(&mut out_rx).await;
    assert_eq!(synack.control, TcpControl::Syn);
    let mut server_seq = synack.seq_number.0 + 1;

    // 2. Deliver the FIN (seq = isn + 1 + 10) BEFORE the 10-byte data segment
    // (simulating FIN arriving directly on the owner queue while PSH took a forwarding hop).
    in_txs[1]
        .send(build_tcp_segment(
            flow,
            client_isn + 1 + 10,
            Some(server_seq),
            TcpControl::Fin,
            &[],
        ))
        .await
        .unwrap();
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_isn + 1,
            Some(server_seq),
            TcpControl::None,
            b"0123456789",
        ))
        .await
        .unwrap();

    // Expect echoed data AND server FIN without ever retransmitting the client's FIN.
    let mut echoed = Vec::new();
    let mut saw_fin_ack = false;
    let mut saw_server_fin = false;
    while echoed.len() < 10 || !saw_fin_ack || !saw_server_fin {
        let (_, seg) = recv_tcp(&mut out_rx).await;
        if seg.ack_number == Some(TcpSeqNumber(client_isn + 1 + 10 + 1)) {
            saw_fin_ack = true;
        }
        if !seg.payload.is_empty() {
            echoed.extend_from_slice(seg.payload);
            server_seq = seg.seq_number.0 + seg.payload.len() as i32;
        }
        if seg.control == TcpControl::Fin {
            server_seq = seg.seq_number.0 + seg.payload.len() as i32 + 1;
            saw_server_fin = true;
        }
    }
    assert_eq!(&echoed, b"0123456789");

    // ACK server FIN and verify clean drain.
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_isn + 1 + 10 + 1,
            Some(server_seq),
            TcpControl::None,
            &[],
        ))
        .await
        .unwrap();
    graceful
        .drain_with(Some(Duration::from_secs(2)), true, |_| {})
        .await;
    runner.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_handler_scope_cancels_when_handler_returns() {
    struct CaptureScopeHandler {
        captured: tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<Context>>>,
    }
    impl plumbd_core::InboundHandler for CaptureScopeHandler {
        fn handle_tcp(
            &self,
            ctx: &Context,
            _cancel: Option<plumbd_core::CancelHandle>,
            _source: SocketAddr,
            _destination: Endpoint,
            _stream: BoxStream,
        ) -> BoxFuture<'static, ()> {
            let ctx = ctx.clone();
            let tx = self.captured.try_lock().ok().and_then(|mut g| g.take());
            Box::pin(async move {
                if let Some(tx) = tx {
                    let _ = tx.send(ctx);
                }
            })
        }

        fn handle_udp(
            &self,
            _ctx: &Context,
            _cancel: Option<plumbd_core::CancelHandle>,
            _source: SocketAddr,
            _destination: Endpoint,
            _flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    let (root, _root_cancel) = Context::root();
    let graceful = Graceful::new(&root);
    let (in_txs, mut out_rx, queues) = memory_queues(1);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let runner = tokio::spawn(run(
        queues,
        1500,
        TunContext {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(CaptureScopeHandler {
                captured: tokio::sync::Mutex::new(Some(tx)),
            }),
            udp_idle_timeout: crate::DEFAULT_UDP_IDLE_TIMEOUT,
            congestion_control: plumbd_core::TunCongestionControl::Cubic,
        },
    ));

    let flow = FlowKey {
        source: "192.0.2.2:41000".parse().unwrap(),
        destination: "198.51.100.1:8080".parse().unwrap(),
    };
    let client_isn = 9000;
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_isn,
            None,
            TcpControl::Syn,
            &[],
        ))
        .await
        .unwrap();
    let (_, synack) = recv_tcp(&mut out_rx).await;
    let server_seq = synack.seq_number.0 + 1;
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_isn + 1,
            Some(server_seq),
            TcpControl::None,
            &[],
        ))
        .await
        .unwrap();

    let handler_ctx = rx.await.unwrap();
    let cause = tokio::time::timeout(Duration::from_secs(2), handler_ctx.cancelled())
        .await
        .expect("handler scope must cancel when handle_tcp returns");
    assert_eq!(cause, plumbd_core::CancelCause::Cancelled);
    assert!(!graceful.work().is_cancelled());

    graceful
        .drain_with(Some(Duration::from_secs(2)), true, |_| {})
        .await;
    runner.await.unwrap().unwrap();
}

#[tokio::test]
async fn prefix_stream_over_tun_tcp_preserves_direct_take_over() {
    use plumbd_core::{TrafficCounters, prefix_stream};
    use std::sync::atomic::AtomicBool;
    use tokio::net::{TcpListener, TcpStream};

    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut conn, _) = backend.accept().await.unwrap();
        let mut received = vec![0u8; 16];
        conn.read_exact(&mut received).await.unwrap();
        conn.write_all(&received).await.unwrap();
        conn.shutdown().await.unwrap();
        received
    });

    let took_over = Arc::new(AtomicBool::new(false));
    struct PrefixTakeOverHandler {
        backend: SocketAddr,
        took_over: Arc<AtomicBool>,
    }
    impl plumbd_core::InboundHandler for PrefixTakeOverHandler {
        fn handle_tcp(
            &self,
            ctx: &Context,
            _cancel: Option<plumbd_core::CancelHandle>,
            _source: SocketAddr,
            _destination: Endpoint,
            mut stream: BoxStream,
        ) -> BoxFuture<'static, ()> {
            let backend = self.backend;
            let took_over = self.took_over.clone();
            let ctx = ctx.clone();
            Box::pin(async move {
                // Simulate lossless TCP sniffing by reading the opening bytes and replaying them.
                let mut sniff_buf = [0u8; 6];
                stream.read_exact(&mut sniff_buf).await.unwrap();
                let mut replayed = prefix_stream(Bytes::copy_from_slice(&sniff_buf), stream);

                let outbound: BoxStream = Box::pin(TcpStream::connect(backend).await.unwrap());
                let counters = TrafficCounters::new();
                let mut prefix = Bytes::new();
                let mut peer = Some(outbound);
                let fut = replayed
                    .as_mut()
                    .take_over(&mut prefix, &mut peer, &counters);
                assert!(
                    fut.is_some(),
                    "PrefixStream wrapping TUN Stream must accept direct take_over"
                );
                took_over.store(true, Ordering::SeqCst);
                let _ = ctx.run(fut.unwrap()).await;
            })
        }

        fn handle_udp(
            &self,
            _ctx: &Context,
            _cancel: Option<plumbd_core::CancelHandle>,
            _source: SocketAddr,
            _destination: Endpoint,
            _flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    let (root, _root_cancel) = Context::root();
    let graceful = Graceful::new(&root);
    let (in_txs, mut out_rx, queues) = memory_queues(1);
    let runner = tokio::spawn(run(
        queues,
        1500,
        TunContext {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(PrefixTakeOverHandler {
                backend: backend_addr,
                took_over: took_over.clone(),
            }),
            udp_idle_timeout: crate::DEFAULT_UDP_IDLE_TIMEOUT,
            congestion_control: plumbd_core::TunCongestionControl::None,
        },
    ));

    let flow = FlowKey {
        source: "192.0.2.2:42000".parse().unwrap(),
        destination: "198.51.100.1:443".parse().unwrap(),
    };
    let client_isn = 12_000;
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_isn,
            None,
            TcpControl::Syn,
            &[],
        ))
        .await
        .unwrap();
    let (_, synack) = recv_tcp(&mut out_rx).await;
    let server_seq = synack.seq_number.0 + 1;
    in_txs[0]
        .send(build_tcp_segment(
            flow,
            client_isn + 1,
            Some(server_seq),
            TcpControl::None,
            b"PREFIX_AND_TAIL!",
        ))
        .await
        .unwrap();

    let received = tokio::time::timeout(Duration::from_secs(3), backend_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"PREFIX_AND_TAIL!");
    assert!(took_over.load(Ordering::SeqCst));

    // Read echoed bytes back from TUN to ensure bidirectional direct relay works.
    let mut echoed = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while echoed.len() < 16 {
        let (_, seg) = tokio::time::timeout_at(deadline, recv_tcp(&mut out_rx))
            .await
            .unwrap();
        echoed.extend_from_slice(seg.payload);
    }
    assert_eq!(&echoed[..16], b"PREFIX_AND_TAIL!");

    graceful
        .drain_with(Some(Duration::from_secs(2)), true, |_| {})
        .await;
    runner.await.unwrap().unwrap();
}
