mod backpressure;
mod routing;
mod sockets;
mod udp_lifecycle;

use crate::{
    IpInterface, IpStack, Received, Routing,
    fragments::Routes,
    memory,
    packet::{self, Decoder, FlowKey, RouteKey},
    reassembly::Limits,
    udp,
};
use bytes::Bytes;
use plumbd_core::{BoxFuture, BoxStream, CancelCause, Context, Endpoint, Graceful, UdpFlow};
use plumbd_netstack::{
    phy::ChecksumCapabilities,
    wire::{
        IpProtocol, IpRepr, Ipv4Address, Ipv6Address, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    },
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

pub(crate) fn wake_probe() -> (std::task::Waker, impl Fn() -> bool) {
    #[derive(Default)]
    struct Flag(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let flag = Arc::new(Flag::default());
    (flag.clone().into(), move || {
        flag.0.swap(false, Ordering::Relaxed)
    })
}

struct Running {
    router: crate::Router,
    scope: Graceful,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Running {
    fn start(stack: IpStack) -> Self {
        let (root, _cancel) = Context::root();
        let scope = Graceful::new(&root);
        let router = stack.router();

        let task = tokio::spawn(
            stack
                .start(scope.admission().clone(), scope.work().clone())
                .unwrap(),
        );
        Self {
            router,
            scope,
            task,
        }
    }

    async fn drain(self) {
        assert_eq!(
            self.scope.drain(None).await,
            plumbd_core::ShutdownOutcome::Drained
        );
        self.task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn abandoning_startup_cancels_work_started_by_an_interface() {
    for fail_start in [true, false] {
        let (parent, _cancel) = Context::root();
        let (tx, started) = tokio::sync::oneshot::channel();
        let first = IpInterface::open("first", 1280, move |_, work| {
            let task = work.spawn(std::future::pending::<()>()).unwrap();
            tx.send((work.clone(), task)).unwrap();
            Ok(memory::pair(1).0)
        });
        let mut interfaces = vec![first];
        if fail_start {
            interfaces.push(IpInterface::open("second", 1280, |_, _| {
                Err::<memory::Interface, _>(std::io::ErrorKind::AddrInUse.into())
            }));
        }
        let stack = IpStack::new(interfaces).unwrap();
        let startup = stack.start(parent.clone(), parent.clone());
        if fail_start {
            assert!(startup.is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse));
        } else {
            drop(startup.unwrap());
        }
        let (work, task) = started.await.unwrap();
        assert!(work.is_cancelled(), "fail_start={fail_start}");
        assert!(!parent.is_cancelled());
        assert_eq!(task.await.unwrap(), Err(CancelCause::Cancelled));
        parent.wait().await;
    }
}

#[tokio::test]
async fn dropping_the_stack_keeps_queue_io_tracked_until_release() {
    use std::{io, task::Poll};
    use tokio::sync::{Notify, oneshot};

    struct Writer(Arc<Notify>);
    impl crate::PacketSend for Writer {
        fn poll_send(
            &mut self,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }

        fn poll_flush(&mut self, _: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
            self.0.notify_one();
            Poll::Ready(Ok(()))
        }
    }

    for (start_tx, dedicated) in [(false, false), (true, false), (true, true)] {
        let (work, _cancel) = Context::root();
        let (input, reader) = memory::channel(1);
        let writer = Arc::new(Notify::new());
        let queue = (reader, Writer(writer.clone()));
        let link = if dedicated {
            IpInterface::dedicated("link".into(), 1280, vec![move || Ok(queue)])
        } else {
            IpInterface::new("link", 1280, vec![queue])
        };
        let stack = IpStack::new(vec![link]).unwrap();
        let mut run = Box::pin(stack.start(work.clone(), work.clone()).unwrap());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(run.as_mut().poll(&mut cx).is_pending());
        if start_tx {
            writer.notified().await;
        }
        let weak = Arc::downgrade(&writer);
        drop(writer);
        drop(run);

        // JoinSet aborts its tasks on drop. Check at the instant work reaches
        // zero, before the runtime can run any more pending destructors.
        let (tx, idle) = oneshot::channel();
        work.after_idle(move || {
            let reader_gone = input
                .try_send(Bytes::new())
                .is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
            tx.send((reader_gone, weak.upgrade().is_none())).unwrap();
        });
        assert_eq!(
            idle.await.unwrap(),
            (true, true),
            "start_tx={start_tx} dedicated={dedicated}"
        );
    }
}

// Feed individual receive queues while observing all replies on one link.
fn memory_queues(
    count: usize,
) -> (
    Vec<memory::Sender>,
    memory::Receiver,
    Vec<memory::Interface>,
) {
    let (out_tx, out_rx) = memory::channel(256);
    let (inputs, queues) = (0..count)
        .map(|_| {
            let (tx, rx) = memory::channel(256);
            (tx, (rx, out_tx.clone()))
        })
        .unzip();
    (inputs, out_rx, queues)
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

struct ParsedTcp {
    control: TcpControl,
    seq_number: TcpSeqNumber,
    ack_number: Option<TcpSeqNumber>,
    payload: Vec<u8>,
}

fn parse_tcp_frame(raw: &[u8]) -> (FlowKey, ParsedTcp) {
    let mut decoder = Decoder::default();
    let packet = decoder.decode(raw, Instant::now()).unwrap().into_owned();
    let (flow, repr) = packet.tcp().unwrap();
    (
        flow,
        ParsedTcp {
            control: repr.control,
            seq_number: repr.seq_number,
            ack_number: repr.ack_number,
            payload: repr.payload.to_vec(),
        },
    )
}

#[test]
fn socket_frames_follow_the_tcp_view_threshold_without_tcp_options() {
    let mut buffer = crate::ReceiveBuffer::default();
    let mut shares = |raw: &[u8]| {
        buffer.prepare(raw.len()).copy_from_slice(raw);
        let mut data = crate::PacketData::Owned(buffer.publish(0..raw.len()));
        let pointer = data.as_slice().as_ptr();
        let meta = crate::IpMeta::parse(raw).unwrap();
        data.prepare_for_socket(&meta);
        assert_eq!(data.as_slice(), raw);
        assert_eq!(data.as_slice().as_ptr(), pointer);
        data.as_bytes().is_some()
    };

    for ipv6 in [false, true] {
        let flow = test_flow(ipv6, 51000, 443);
        // Without TCP options the upper bound is the exact payload length.
        for len in 0..=64 {
            let frame = build_tcp_segment(flow, 10, Some(1), TcpControl::None, &[7; 64][..len]);
            let payload = &frame[frame.len() - len..];
            let retained = crate::storage::tcp_view(Some(&frame), payload).is_some();
            assert_eq!(shares(&frame), retained, "ipv6={ipv6}, payload={len}");
        }

        // Padding counts toward retained bytes but cannot carry TCP data.
        let frame = build_tcp_segment(flow, 10, Some(1), TcpControl::None, &[7; 32]);
        let mut padded = frame.to_vec();
        padded.resize(256, 0);
        assert!(shares(&frame));
        assert!(!shares(&padded));

        let frames = udp::Encoder::new(1500, 1)
            .encode(flow.source, flow.destination, &[])
            .unwrap();
        assert!(shares(&frames[0]));
    }
}

struct Active(Arc<AtomicUsize>);

impl Active {
    fn enter(count: Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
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
        request: plumbd_core::IncomingTcp,
    ) -> BoxFuture<'static, ()> {
        let active = self.tcp_active.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            let mut stream = request.into_datapath(&ctx).await.unwrap();
            let _active = Active::enter(active);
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
        })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        _source: Option<SocketAddr>,
        _destination: Endpoint,
        mut flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        let active = self.udp_active.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            let _active = Active::enter(active);
            let _ = ctx
                .run(async {
                    while let Some(payload) = flow.recv().await {
                        if flow.send(payload).await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        })
    }
}

async fn recv_tcp(rx: &mut memory::Receiver) -> (FlowKey, ParsedTcp) {
    let raw = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for TCP packet")
        .expect("IP output channel closed");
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
            EchoConfig {
                admission: graceful.admission().clone(),
                work: graceful.work().clone(),
                handler: handler.clone(),
                udp_idle_timeout: Duration::from_secs(30),
                congestion_control: plumbd_core::TcpCongestionControl::Cubic,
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
        let payload = b"hello-ip";
        in_txs[1]
            .send(build_tcp_segment(
                flow,
                client_seq,
                Some(server_seq),
                TcpControl::None,
                payload,
            ))
            .await
            .unwrap();

        let mut echoed = Vec::new();
        while echoed.len() < payload.len() {
            let (_, seg) = recv_tcp(&mut out_rx).await;
            if !seg.payload.is_empty() {
                echoed.extend_from_slice(&seg.payload);
                server_seq = seg.seq_number.0 + seg.payload.len() as i32;
            }
        }
        assert_eq!(&echoed, payload);
        client_seq += payload.len() as i32;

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

        graceful.abort().await;
        runner.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn tcp_active_close_enters_time_wait_and_allows_new_syn_reuse() {
    active_close(false).await;
}

#[tokio::test(start_paused = true)]
async fn tcp_drain_acknowledges_payload_on_the_final_fin() {
    active_close(true).await;
}

async fn active_close(drain: bool) {
    struct ImmediateCloseHandler;
    impl plumbd_core::InboundHandler for ImmediateCloseHandler {
        fn handle_tcp(
            &self,
            ctx: &Context,
            request: plumbd_core::IncomingTcp,
        ) -> BoxFuture<'static, ()> {
            let ctx = ctx.clone();
            Box::pin(async move {
                let mut stream = request.into_datapath(&ctx).await.unwrap();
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
            _source: Option<SocketAddr>,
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
        EchoConfig {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(ImmediateCloseHandler),
            udp_idle_timeout: Duration::from_secs(30),
            congestion_control: plumbd_core::TcpCongestionControl::Cubic,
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
            body.extend_from_slice(&seg.payload);
            server_seq = seg.seq_number.0 + seg.payload.len() as i32;
        }
        if seg.control == TcpControl::Fin {
            server_seq = seg.seq_number.0 + seg.payload.len() as i32 + 1;
            saw_fin = true;
        }
    }
    assert_eq!(&body, b"bye");

    if drain {
        graceful.begin_drain();
        in_txs[0]
            .send(build_tcp_segment(
                flow,
                client_seq,
                Some(server_seq),
                TcpControl::Fin,
                b"last",
            ))
            .await
            .unwrap();
        runner.await.unwrap().unwrap();
        let (_, ack) = parse_tcp_frame(&out_rx.recv().await.expect("final ACK"));
        assert_eq!(ack.ack_number, Some(TcpSeqNumber(client_seq + 5)));
        return;
    }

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

    graceful.abort().await;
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
            EchoConfig {
                admission: graceful.admission().clone(),
                work: graceful.work().clone(),
                handler: handler.clone(),
                udp_idle_timeout: Duration::from_secs(60),
                congestion_control: plumbd_core::TcpCongestionControl::Cubic,
            },
        ));

        let flow = test_flow(ipv6, 51000, 5353);
        let payload: Vec<u8> = (0..2600).map(|i| (i % 251) as u8).collect();
        let encoder = udp::Encoder::new(1280, 1);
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
                .expect("IP output channel closed");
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
        let outcome = graceful.drain(Some(Duration::from_secs(2))).await;
        assert_eq!(outcome, plumbd_core::ShutdownOutcome::Drained);
        runner.await.unwrap().unwrap();
        assert_eq!(handler.udp_active.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn overlapping_ipv6_fragments_are_rejected_per_rfc_5722() {
    let limits = Limits::default();
    let routes = Routes::new(1, limits.clone());
    let mut decoder = Decoder::new(limits);
    let flow = test_flow(true, 50000, 443);
    let encoder = udp::Encoder::new(1280, 1);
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
        let owner = parsed.first_route().map(|flow| (0, flow));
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
            .decode_fragment(first.frame.as_slice(), now, &binding)
            .is_none()
    );
    routes.settle(&binding, &decoder, now);

    // Feed an overlapping copy of the first fragment (violates RFC 5722).
    let overlap = deliver(frags[0].clone()).unwrap();
    assert!(
        decoder
            .decode_fragment(overlap.frame.as_slice(), now, &overlap.binding)
            .is_none()
    );
    routes.settle(&overlap.binding, &decoder, now);
    assert!(binding.is_rejected());

    // Subsequent fragments with the same IPv6 fragment ID are dropped at routing.
    for frag in &frags[1..] {
        assert!(deliver(frag.clone()).is_none());
    }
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
        EchoConfig {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: handler.clone(),
            udp_idle_timeout: Duration::from_secs(30),
            congestion_control: plumbd_core::TcpCongestionControl::Cubic,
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
            echoed.extend_from_slice(&seg.payload);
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
    graceful.abort().await;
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
            _stream: plumbd_core::IncomingTcp,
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
            _source: Option<SocketAddr>,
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
        EchoConfig {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(CaptureScopeHandler {
                captured: tokio::sync::Mutex::new(Some(tx)),
            }),
            udp_idle_timeout: crate::DEFAULT_UDP_IDLE_TIMEOUT,
            congestion_control: plumbd_core::TcpCongestionControl::Cubic,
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
    assert_eq!(cause, CancelCause::Cancelled);
    assert!(!graceful.work().is_cancelled());

    graceful.abort().await;
    runner.await.unwrap().unwrap();
}

#[tokio::test]
async fn prefix_stream_over_ip_tcp_preserves_direct_take_over() {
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
            request: plumbd_core::IncomingTcp,
        ) -> BoxFuture<'static, ()> {
            let backend = self.backend;
            let took_over = self.took_over.clone();
            let ctx = ctx.clone();
            Box::pin(async move {
                let mut stream = request.into_datapath(&ctx).await.unwrap();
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
                    "PrefixStream wrapping IP Stream must accept direct take_over"
                );
                took_over.store(true, Ordering::SeqCst);
                let _ = ctx.run(fut.unwrap()).await;
            })
        }

        fn handle_udp(
            &self,
            _ctx: &Context,
            _source: Option<SocketAddr>,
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
        EchoConfig {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(PrefixTakeOverHandler {
                backend: backend_addr,
                took_over: took_over.clone(),
            }),
            udp_idle_timeout: crate::DEFAULT_UDP_IDLE_TIMEOUT,
            congestion_control: plumbd_core::TcpCongestionControl::None,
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

    // Read echoed bytes back from IP to ensure bidirectional direct relay works.
    let mut echoed = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while echoed.len() < 16 {
        let (_, seg) = tokio::time::timeout_at(deadline, recv_tcp(&mut out_rx))
            .await
            .unwrap();
        echoed.extend_from_slice(&seg.payload);
    }
    assert_eq!(&echoed[..16], b"PREFIX_AND_TAIL!");

    graceful.abort().await;
    runner.await.unwrap().unwrap();
}

struct EchoConfig {
    admission: Context,
    work: Context,
    handler: crate::Handler,
    udp_idle_timeout: Duration,
    congestion_control: plumbd_core::TcpCongestionControl,
}

async fn run(queues: Vec<memory::Interface>, mtu: u16, context: EchoConfig) -> std::io::Result<()> {
    let mut link = IpInterface::new("memory", mtu, queues);
    link.udp_idle_timeout = context.udp_idle_timeout;
    link.congestion_control = context.congestion_control;
    let stack = IpStack::new(vec![link]).unwrap();
    stack
        .router()
        .apply(&Routing::intercept_all(context.handler))
        .unwrap();
    stack.start(context.admission, context.work)?.await
}

fn host_address(ip: std::net::IpAddr) -> crate::IpCidr {
    crate::IpCidr::new(ip.into(), if ip.is_ipv4() { 32 } else { 128 })
}
