use super::*;
use plumbd_core::{InboundHandler, PacketIo, TrafficCounters, relay_udp_flow};
use std::{
    collections::{BTreeMap, BTreeSet},
    task::{Context as TaskContext, Poll},
};
use tokio::sync::mpsc;

struct SendGate {
    open: std::sync::atomic::AtomicBool,
    waker: parking_lot::Mutex<Option<std::task::Waker>>,
    parked: tokio::sync::Notify,
}

impl SendGate {
    fn new(open: bool) -> Arc<Self> {
        Arc::new(Self {
            open: std::sync::atomic::AtomicBool::new(open),
            waker: parking_lot::Mutex::new(None),
            parked: tokio::sync::Notify::new(),
        })
    }

    async fn wait_parked(&self) {
        loop {
            let notified = self.parked.notified();
            if self.waker.lock().is_some() {
                return;
            }
            notified.await;
        }
    }

    fn set_open(&self, open: bool) {
        self.open.store(open, Ordering::Release);
        if open && let Some(waker) = self.waker.lock().take() {
            waker.wake();
        }
    }
}

struct GatedMemorySend {
    inner: memory::Sender,
    gate: Arc<SendGate>,
}

impl crate::PacketSend for GatedMemorySend {
    fn poll_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if !self.gate.open.load(Ordering::Acquire) {
            *self.gate.waker.lock() = Some(cx.waker().clone());
            self.gate.parked.notify_waiters();
            if !self.gate.open.load(Ordering::Acquire) {
                return std::task::Poll::Pending;
            }
        }
        self.inner.poll_send(cx, bytes)
    }
}

// Supply batches on demand. Acknowledging each poll lets the test fill the
// output queue in a known order without depending on executor scheduling.
struct Peer {
    batches: mpsc::UnboundedSender<Vec<Bytes>>,
    polled: mpsc::UnboundedReceiver<()>,
    requests: mpsc::UnboundedReceiver<()>,
}

impl Peer {
    async fn reply(&mut self, packets: Vec<Bytes>) {
        self.batches.send(packets).unwrap();
        self.polled.recv().await.unwrap();
    }
}

struct Replies {
    batches: mpsc::UnboundedReceiver<Vec<Bytes>>,
    polled: mpsc::UnboundedSender<()>,
    requests: mpsc::UnboundedSender<()>,
}

impl PacketIo for Replies {
    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<std::io::Result<usize>> {
        let Some(mut batch) = std::task::ready!(self.batches.poll_recv(cx)) else {
            return Poll::Ready(Ok(0));
        };
        let count = batch.len();
        out.append(&mut batch);
        self.polled.send(()).unwrap();
        Poll::Ready(Ok(count))
    }

    fn poll_send(
        &mut self,
        _: &mut TaskContext<'_>,
        packets: &[Bytes],
    ) -> Poll<std::io::Result<usize>> {
        for _ in packets {
            self.requests.send(()).unwrap();
        }
        Poll::Ready(Ok(packets.len()))
    }
}

struct Handler {
    peers: mpsc::UnboundedSender<Peer>,
    closed: mpsc::UnboundedSender<std::io::ErrorKind>,
}

impl InboundHandler for Handler {
    fn handle_tcp(
        &self,
        ctx: &Context,
        incoming: plumbd_core::IncomingTcp,
    ) -> BoxFuture<'static, ()> {
        let ctx = ctx.clone();
        let closed = self.closed.clone();
        Box::pin(async move {
            let mut stream = incoming.into_datapath(&ctx).await.unwrap();
            if let Err(error) = stream.read(&mut [0; 16]).await {
                let _ = closed.send(error.kind());
            }
        })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        _: Option<SocketAddr>,
        _: Endpoint,
        inbound: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        // The worker can still drain queued ingress during cancellation.
        if ctx.is_cancelled() {
            return Box::pin(async {});
        }
        let ctx = ctx.clone();
        let (send, batches) = mpsc::unbounded_channel();
        let (polled, polls) = mpsc::unbounded_channel();
        let (requests, sent) = mpsc::unbounded_channel();
        self.peers
            .send(Peer {
                batches: send,
                polled: polls,
                requests: sent,
            })
            .unwrap();
        let outbound = UdpFlow::from_packet_io(
            &ctx,
            Replies {
                batches,
                polled,
                requests,
            },
        )
        .unwrap();
        Box::pin(async move {
            let _ = relay_udp_flow(&ctx, inbound, outbound, &TrafficCounters::new()).await;
        })
    }
}

struct Network {
    gate: Arc<SendGate>,
    rx: memory::Receiver,
    tx: memory::Sender,
    peers: mpsc::UnboundedReceiver<Peer>,
    closed: mpsc::UnboundedReceiver<std::io::ErrorKind>,
    dialer: crate::IpDialer,
    cancel: plumbd_core::CancelHandle,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Network {
    fn start(capacity: usize) -> Self {
        let ((dev_rx, dev_tx), (rx, tx)) = memory::pair(capacity);
        let gate = SendGate::new(true);
        let send = GatedMemorySend {
            inner: dev_tx,
            gate: gate.clone(),
        };
        let link = IpInterface::new("backpressure", 9000, vec![(dev_rx, send)]);
        let id = link.id();
        let stack = IpStack::new(vec![link]).unwrap();
        let (peer_tx, peers) = mpsc::unbounded_channel();
        let (close_tx, closed) = mpsc::unbounded_channel();
        let handler: crate::Handler = Arc::new(Handler {
            peers: peer_tx,
            closed: close_tx,
        });
        let mut routing = Routing::<crate::Handler>::default();
        routing
            .add_address(id, host_address("192.0.2.4".parse().unwrap()))
            .unwrap();
        let mut table = crate::RouteTable::new();
        table.add(crate::Route::default_v4(id));
        routing.replace_table(crate::TableId::MAIN, table);
        routing.replace_rules([
            crate::Rule::originated().lookup(crate::TableId::MAIN),
            crate::Rule::from(id).intercept(handler),
        ]);
        stack.router().apply(&routing).unwrap();
        let dialer = stack.sockets().routed_dialer();
        let (ctx, cancel) = Context::root();
        let task = tokio::spawn(stack.start(ctx.clone(), ctx).unwrap());
        Self {
            gate,
            rx,
            tx,
            peers,
            closed,
            dialer,
            cancel,
            task,
        }
    }

    async fn stop(self) {
        self.cancel.cancel();
        drop(self.rx);
        let _ = self.task.await.unwrap();
    }

    async fn udp(&mut self, port: u16) -> Peer {
        self.tx.send(request(port)).await.unwrap();
        let mut peer = self.peers.recv().await.unwrap();
        peer.requests.recv().await.unwrap();
        peer
    }

    async fn handshake(&mut self, flow: FlowKey) -> i32 {
        self.tx
            .send(build_tcp_segment(flow, 100, None, TcpControl::Syn, &[]))
            .await
            .unwrap();
        let (_, synack) = recv_tcp(&mut self.rx).await;
        assert_eq!(synack.control, TcpControl::Syn);
        let seq = synack.seq_number.0.wrapping_add(1);
        self.tx
            .send(build_tcp_segment(
                flow,
                101,
                Some(seq),
                TcpControl::None,
                &[],
            ))
            .await
            .unwrap();
        let (_, ack) = recv_tcp(&mut self.rx).await;
        assert_eq!(ack.control, TcpControl::None);
        assert_eq!(ack.ack_number, Some(TcpSeqNumber(101)));
        seq
    }

    async fn park_output(&self, peer: &mut Peer) {
        self.gate.set_open(false);
        peer.reply(vec![Bytes::from_static(&[0; 64])]).await;
        self.gate.wait_parked().await;
    }

    async fn saturate(&self, peer: &mut Peer) {
        self.park_output(peer).await;
        // Step down to single-byte datagrams so no TCP segment fits.
        let mut batch = vec![Bytes::from_static(&[0; 65_000]); 15];
        batch.push(Bytes::from_static(&[0; 60_000]));
        batch.extend(vec![Bytes::from_static(&[0; 1_000]); 10]);
        batch.extend(vec![Bytes::from_static(&[0; 1]); 25]);
        peer.reply(batch).await;
    }
}

fn request(port: u16) -> Bytes {
    let flow = test_flow(false, port, 3478);
    udp::Encoder::new(9000, 1)
        .encode(flow.source, flow.destination, &[1])
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

fn first_fragment_port(pkt: &[u8]) -> Option<u16> {
    let offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    (offset == 0).then(|| u16::from_be_bytes([pkt[22], pkt[23]]))
}

#[tokio::test]
async fn small_hot_udp_flow_does_not_starve_large_blocked_udp_flow() {
    const HOT_PACKETS: usize = 20_000;
    // Keep waking the hot flow with requests, then repeat without new requests.
    for cutoff in [19_000, 512] {
        let mut net = Network::start(1);
        let mut hot = net.udp(42000).await;
        let mut cold = net.udp(42001).await;
        for _ in 0..HOT_PACKETS {
            hot.batches
                .send(vec![Bytes::from_static(&[0; 128])])
                .unwrap();
        }
        let packet = request(42000);
        let mut seen = 0;
        loop {
            let pkt = net.rx.recv().await.unwrap();
            if first_fragment_port(&pkt) == Some(42001) {
                break;
            }
            seen += 1;
            assert!(
                seen < HOT_PACKETS,
                "large UDP reply starved with cutoff {cutoff}"
            );
            if seen < cutoff {
                net.tx.send(packet.clone()).await.unwrap();
                hot.requests.recv().await.unwrap();
            }
            if seen == 512 {
                cold.reply(vec![Bytes::from_static(&[0; 60_000])]).await;
            }
        }
        net.stop().await;
    }
}

#[tokio::test]
async fn draining_more_than_32_blocked_udp_flows_delivers_every_flow() {
    let ports = 42000..42056;
    let mut net = Network::start(128);
    net.gate.set_open(false);
    let mut peers = Vec::new();
    for port in ports.clone() {
        peers.push(net.udp(port).await);
    }
    // More than 7 MiB of replies compete for 1 MiB of queue space.
    for peer in &mut peers {
        peer.batches
            .send(vec![Bytes::from_static(&[0; 8120]); 16])
            .unwrap();
    }
    for peer in &mut peers {
        peer.polled.recv().await.unwrap();
    }
    net.gate.set_open(true);
    let mut counts = BTreeMap::<u16, usize>::new();
    for _ in 0..ports.len() * 16 {
        let pkt = net.rx.recv().await.unwrap();
        *counts
            .entry(first_fragment_port(&pkt).unwrap())
            .or_default() += 1;
    }
    assert_eq!(counts, ports.map(|port| (port, 16)).collect());
    net.stop().await;
}

#[tokio::test]
async fn intercepted_tcp_immediate_ack_respects_blocked_head() {
    let mut net = Network::start(256);
    let flow = test_flow(false, 42010, 443);
    let seq = net.handshake(flow).await;
    let mut filler = net.udp(42000).await;
    let mut large = net.udp(42001).await;
    let mut small = net.udp(42002).await;
    net.park_output(&mut filler).await;
    // Leave 32 KiB free, enough for TCP ACKs and small replies.
    let mut batch = vec![Bytes::from_static(&[0; 65_488]); 15];
    batch.push(Bytes::from_static(&[0; 32_720]));
    filler.reply(batch).await;
    large.reply(vec![Bytes::from_static(&[0; 60_000])]).await;
    for _ in 0..4 {
        small.reply(vec![Bytes::from_static(&[0; 128])]).await;
    }
    // An out-of-window segment requests an immediate ACK. The UDP marker
    // confirms it was handled before output reopened.
    net.tx
        .send(build_tcp_segment(
            flow,
            90,
            Some(seq),
            TcpControl::None,
            b"retransmit",
        ))
        .await
        .unwrap();
    net.tx.send(request(42002)).await.unwrap();
    small.requests.recv().await.unwrap();
    net.gate.set_open(true);
    let mut saw_large = false;
    loop {
        let pkt = net.rx.recv().await.unwrap();
        if pkt[9] == 6 {
            let (flow, seg) = parse_tcp_frame(&pkt);
            assert_eq!(flow.destination.port(), 42010);
            assert!(saw_large, "TCP ACK bypassed the protected UDP head");
            assert_eq!(seg.ack_number, Some(TcpSeqNumber(101)));
            break;
        }
        saw_large |= first_fragment_port(&pkt) == Some(42001);
    }
    net.stop().await;
}

#[tokio::test(start_paused = true)]
async fn deferred_tcp_keepalive_and_blocked_handshake_still_expire() {
    let mut net = Network::start(512);
    let flow = test_flow(false, 42020, 443);
    let seq = net.handshake(flow).await;
    let mut filler = net.udp(42021).await;
    net.saturate(&mut filler).await;
    let dial = net.dialer.connect("192.0.2.9:443".parse().unwrap());
    // Paused time advances to the handshake and inactivity deadlines.
    let start = Instant::now();
    let error = dial.await.err().expect("blocked dial must time out");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(
        net.closed.recv().await,
        Some(std::io::ErrorKind::ConnectionReset)
    );
    assert_eq!(start.elapsed(), Duration::from_secs(120));

    net.gate.set_open(true);
    net.tx
        .send(build_tcp_segment(
            flow,
            101,
            Some(seq),
            TcpControl::None,
            b"late",
        ))
        .await
        .unwrap();
    // Neither the failed dial's SYN nor a stale keepalive may precede the RST.
    loop {
        let pkt = net.rx.recv().await.unwrap();
        if pkt[9] == 6 {
            let (flow, seg) = parse_tcp_frame(&pkt);
            assert_eq!(flow.destination.port(), 42020);
            assert_eq!(seg.control, TcpControl::Rst);
            break;
        }
    }
    net.stop().await;
}

#[tokio::test]
async fn draining_more_than_32_blocked_tcp_flows_delivers_every_syn_ack() {
    let mut net = Network::start(512);
    let mut filler = net.udp(43998).await;
    net.saturate(&mut filler).await;
    let ports = 43000..43040;
    for port in ports.clone() {
        let flow = test_flow(false, port, 443);
        net.tx
            .send(build_tcp_segment(flow, 100, None, TcpControl::Syn, &[]))
            .await
            .unwrap();
    }
    // Confirm the worker processed every SYN before restoring capacity.
    net.tx.send(request(43998)).await.unwrap();
    filler.requests.recv().await.unwrap();
    net.gate.set_open(true);
    let mut synacks = BTreeSet::new();
    while synacks.len() < ports.len() {
        let pkt = net.rx.recv().await.unwrap();
        if pkt[9] == 6 {
            let (flow, seg) = parse_tcp_frame(&pkt);
            assert_eq!(seg.control, TcpControl::Syn);
            assert!(synacks.insert(flow.destination.port()));
        }
    }
    assert_eq!(synacks, ports.collect());
    net.stop().await;
}
