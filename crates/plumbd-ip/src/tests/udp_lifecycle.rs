//! Exercise the same IP traffic with worker handoff and queued relay.
//! The peer can withhold replies, send independently or disconnect.

use super::*;
use plumbd_core::{
    InboundHandler, PacketIo, ShutdownOutcome, TrafficCounters, UdpFlowReceiver, UdpFlowSender,
    queue, relay_udp_flow,
};
use proptest::prelude::*;
use std::{
    io,
    task::{Context as TaskContext, Poll},
};
use tokio::sync::mpsc;

struct PeerIo(UdpFlowSender, UdpFlowReceiver);

impl PacketIo for PeerIo {
    fn poll_send(&mut self, _: &mut TaskContext<'_>, packets: &[Bytes]) -> Poll<io::Result<usize>> {
        // The driver observes each request before submitting the next one.
        self.0.try_send(packets[0].clone()).unwrap();
        Poll::Ready(Ok(1))
    }

    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        self.1.poll_recv(cx).map(|packet| {
            let count = usize::from(packet.is_some());
            out.extend(packet);
            Ok(count)
        })
    }
}

struct Handler {
    direct: bool,
    opened: mpsc::UnboundedSender<(FlowKey, Context, UdpFlow)>,
}

impl InboundHandler for Handler {
    fn handle_tcp(&self, _: &Context, _: plumbd_core::IncomingTcp) -> BoxFuture<'static, ()> {
        unreachable!()
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        inbound: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        let Endpoint::Ip(destination) = destination else {
            unreachable!()
        };
        let key = FlowKey {
            source: source.unwrap(),
            destination,
        };
        let (transport, peer) = UdpFlow::pair(queue::INITIAL_BYTES);
        let outbound = if self.direct {
            let (tx, rx) = transport.split();
            UdpFlow::from_packet_io(ctx, PeerIo(tx, rx)).unwrap()
        } else {
            transport
        };
        self.opened.send((key, ctx.clone(), peer)).unwrap();
        let ctx = ctx.clone();
        Box::pin(async move {
            let _ = relay_udp_flow(&ctx, inbound, outbound, &TrafficCounters::new()).await;
        })
    }
}

#[tokio::test(start_paused = true)]
async fn udp_flushes_a_final_reply_and_expires_a_handler_waiting_for_input() {
    struct Reader(mpsc::UnboundedSender<Context>);
    impl InboundHandler for Reader {
        fn handle_tcp(&self, _: &Context, _: plumbd_core::IncomingTcp) -> BoxFuture<'static, ()> {
            unreachable!()
        }

        fn handle_udp(
            &self,
            ctx: &Context,
            _: Option<SocketAddr>,
            _: Endpoint,
            mut flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            let opened = self.0.clone();
            let ctx = ctx.clone();
            Box::pin(async move {
                let packet = flow.recv().await.unwrap();
                flow.send(packet.clone()).await.unwrap();
                opened.send(ctx).unwrap();
                if packet == b"first"[..] {
                    let _ = flow.recv().await;
                }
            })
        }
    }

    let ((mut output, input), queue) = memory::pair(1);
    let (opened, mut sessions) = mpsc::unbounded_channel();
    let stack = IpStack::new(vec![IpInterface::new("memory", 1500, vec![queue])]).unwrap();
    let handler: crate::Handler = Arc::new(Reader(opened));
    stack
        .router()
        .apply(&Routing::intercept_all(handler))
        .unwrap();
    let running = Running::start(stack);
    let encoder = udp::Encoder::new(1500, 1);
    let mut decoder = Decoder::default();
    let mut exchange = async |port, payload: &[u8]| {
        let flow = test_flow(false, port, 3478);
        let frame = encoder
            .encode(flow.source, flow.destination, payload)
            .unwrap();
        input.send(frame[0].clone()).await.unwrap();
        sessions.recv().await.unwrap()
    };
    let finished = exchange(42001, b"last").await;
    assert_eq!(finished.cancelled().await, CancelCause::Cancelled);
    let ctx = exchange(42000, b"first").await;
    for expected in [b"last".as_slice(), b"first"] {
        let raw = output.recv().await.unwrap();
        let packet = decoder.decode(&raw, Instant::now()).unwrap();
        assert_eq!(packet.udp().unwrap().1, expected);
    }
    assert_eq!(ctx.cancelled().await, CancelCause::DeadlineExceeded);
    assert_eq!(ctx.active_work(), 0);
    running.drain().await;
}

#[tokio::test]
async fn paired_interfaces_reassemble_both_ways_and_report_peer_shutdown() {
    let (root, _cancel) = Context::root();
    let local = Graceful::new(&root);
    let remote = Graceful::new(&root);
    let context = |scope: &Graceful, handler: Arc<dyn InboundHandler>| EchoConfig {
        admission: scope.admission().clone(),
        work: scope.work().clone(),
        handler,
        udp_idle_timeout: crate::DEFAULT_UDP_IDLE_TIMEOUT,
        congestion_control: Default::default(),
    };
    let (client, server) = memory::pair(1);
    let key = test_flow(true, 42000, 3478);
    // Both workers accept incoming traffic. Seed the first datagram before
    // giving the transmit queue to the client worker.
    let seed = udp::Encoder::new(1280, 1)
        .encode(key.source, key.destination, b"start")
        .unwrap();
    client.1.send(seed[0].clone()).await.unwrap();

    let (opened, mut sessions) = mpsc::unbounded_channel();
    let handler = Arc::new(Handler {
        direct: true,
        opened,
    });
    let client_task = tokio::spawn(run(vec![client], 1280, context(&local, handler)));
    let server_task = tokio::spawn(run(
        vec![server],
        1280,
        context(&remote, EchoHandler::new()),
    ));
    let (reply, _, mut peer) = sessions.recv().await.unwrap();
    assert_eq!(reply.source, key.destination);
    assert_eq!(reply.destination, key.source);
    assert_eq!(peer.recv().await.unwrap(), b"start"[..]);

    // A one-packet queue forces both transmitters to wait for the other worker.
    let payload = Bytes::from(vec![0xa5; 3000]);
    peer.send(payload.clone()).await.unwrap();
    assert_eq!(peer.recv().await, Some(payload));
    assert_eq!(local.drain(None).await, ShutdownOutcome::Drained);
    client_task.await.unwrap().unwrap();
    let error = server_task.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(!root.is_cancelled());
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Send(usize),
    Reply(usize),
    Disconnect(usize),
    Elapse(u64),
}

struct Live {
    ctx: Context,
    peer: UdpFlow,
    expires: Instant,
}

async fn replay(actions: &[Action], ipv6: bool, direct: bool, idle: Duration) {
    let (root, _cancel) = Context::root();
    let graceful = Graceful::new(&root);
    let (inputs, mut output, queues) = memory_queues(2);
    let (opened, mut sessions) = mpsc::unbounded_channel();
    let runner = tokio::spawn(run(
        queues,
        1500,
        EchoConfig {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(Handler { direct, opened }),
            udp_idle_timeout: idle,
            congestion_control: plumbd_core::TcpCongestionControl::Cubic,
        },
    ));
    let keys = [
        test_flow(ipv6, 42000, 3478),
        test_flow(ipv6, 42000, 3479),
        test_flow(ipv6, 42001, 3478),
    ];
    let encoder = udp::Encoder::new(1500, 1);
    let mut decoder = Decoder::default();
    let mut live: [Option<Live>; 3] = [None, None, None];
    let mut retired: [Option<UdpFlow>; 3] = [None, None, None];
    let mut now = Instant::now();

    for (seq, &action) in actions.iter().enumerate() {
        let tag = Bytes::copy_from_slice(&seq.to_be_bytes());
        match action {
            Action::Send(i) => {
                let key = keys[i];
                let frames = encoder.encode(key.source, key.destination, &tag).unwrap();
                inputs[seq % 2].send(frames[0].clone()).await.unwrap();
                if live[i].is_none() {
                    let (opened, ctx, peer) = sessions.recv().await.unwrap();
                    assert_eq!(opened, key);
                    live[i] = Some(Live {
                        ctx,
                        peer,
                        expires: now + idle,
                    });
                }
                let session = live[i].as_mut().unwrap();
                assert_eq!(session.peer.recv().await, Some(tag));
                session.expires = now + idle;
                if let Some(mut old) = retired[i].take() {
                    assert!(old.send(Bytes::from_static(b"late")).await.is_err());
                }
            }
            Action::Reply(i) => {
                let Some(session) = &mut live[i] else {
                    continue;
                };
                session.peer.send(tag.clone()).await.unwrap();
                let raw = output.recv().await.unwrap();
                let packet = decoder.decode(&raw, now).unwrap();
                let (flow, payload) = packet.udp().unwrap();
                assert_eq!(
                    (flow.source, flow.destination),
                    (keys[i].destination, keys[i].source)
                );
                assert_eq!(payload, tag);
                session.expires = now + idle;
            }
            Action::Disconnect(i) => {
                if let Some(session) = live[i].take() {
                    drop(session.peer);
                    assert_ne!(session.ctx.cancelled().await, CancelCause::DeadlineExceeded);
                }
            }
            Action::Elapse(seconds) => {
                let elapsed = Duration::from_secs(seconds);
                now += elapsed;
                tokio::time::advance(elapsed).await;
                for (i, slot) in live.iter_mut().enumerate() {
                    if let Some(session) = slot.take_if(|s| s.expires <= now) {
                        assert_eq!(session.ctx.cancelled().await, CancelCause::DeadlineExceeded);
                        retired[i] = Some(session.peer);
                    }
                }
            }
        }
        // Paused Tokio jumps to the next timer if all tasks are waiting.
        // A late cancellation must not pass by advancing past the model clock.
        assert_eq!(Instant::now(), now, "{action:?}");
        for session in live.iter().flatten() {
            assert_eq!(session.ctx.cause(), None, "{action:?}");
        }
    }
    assert_eq!(graceful.drain(None).await, ShutdownOutcome::Drained);
    runner.await.unwrap().unwrap();
    assert_eq!(Instant::now(), now);
}

#[tokio::test(start_paused = true)]
async fn outbound_and_inbound_activity_refresh_only_the_active_flow() {
    use Action::*;
    // RFC 4787 REQ-6 requires outbound refresh for NATs. The IP worker also refreshes
    // on delivered replies. Cross the original deadline after each refresh.
    let idle = crate::DEFAULT_UDP_IDLE_TIMEOUT;
    let seconds = idle.as_secs();
    let actions = [
        Send(0),
        Send(1),
        Send(2),
        Elapse(seconds - 1),
        Send(0),
        Reply(1),
        Elapse(1),
        Send(2),
        Reply(2),
        Elapse(seconds - 2),
        Reply(0),
        Send(1),
        Elapse(1),
        Reply(1),
        Disconnect(0),
        Send(0),
        Reply(0),
        Elapse(seconds),
        Send(0),
        Reply(0),
    ];
    for direct in [true, false] {
        replay(&actions, false, direct, idle).await;
    }
}

proptest! {
    #[test]
    fn interleaved_udp_lifetimes(
        ipv6 in any::<bool>(),
        direct in any::<bool>(),
        actions in prop::collection::vec(prop_oneof![
            4 => (0..3usize).prop_map(Action::Send),
            3 => (0..3usize).prop_map(Action::Reply),
            1 => (0..3usize).prop_map(Action::Disconnect),
            2 => (1..=12u64).prop_map(Action::Elapse),
        ], 1..=40),
    ) {
        tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build()?
            .block_on(replay(&actions, ipv6, direct, Duration::from_secs(10)));
    }
}
