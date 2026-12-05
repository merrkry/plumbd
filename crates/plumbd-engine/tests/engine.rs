#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert expected results with unwrap"
)]

use parking_lot::Mutex;
use plumbd_core::{
    BoxFuture, BoxStream, Connector, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome,
    SocketHints,
};
use plumbd_engine::{
    Engine, EngineError, EngineEvent, EnginePhase, InboundAddress, InboundSpec, OutboundSpec,
    OutboundTarget, Policy, ResourceId, RouteDecision, SessionInfo,
};
use std::{
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
};

struct FixedPolicy {
    decision: Mutex<Option<RouteDecision>>,
}

impl FixedPolicy {
    fn new(decision: Option<RouteDecision>) -> Arc<Self> {
        Arc::new(Self {
            decision: Mutex::new(decision),
        })
    }

    fn set(&self, decision: RouteDecision) {
        *self.decision.lock() = Some(decision);
    }
}

impl Policy for FixedPolicy {
    fn route<'a>(
        &'a self,
        _ctx: &'a Context,
        _info: SessionInfo,
    ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
        let decision = self
            .decision
            .lock()
            .clone()
            .unwrap_or(RouteDecision::Reject);
        Box::pin(async move { Ok(decision) })
    }
}

async fn spawn_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_udp_echo(prefix: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let mut reply = Vec::with_capacity(prefix.len() + n);
            reply.extend_from_slice(prefix);
            reply.extend_from_slice(&buf[..n]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn tcp_forward_tracks_sessions_events_and_active_close() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let policy = FixedPolicy::new(None);
    let engine = Engine::new(policy.clone(), Arc::new(DefaultPlatformHost));

    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    policy.set(RouteDecision::Forward {
        outbound: OutboundTarget::Direct(out_id),
        destination: None,
    });

    let (_in_id, addr) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip(echo_addr),
            udp: false,
            udp_idle_timeout: None,
            sniff: None,
        })
        .await
        .unwrap();
    let InboundAddress::Socket(listen_addr) = addr else {
        panic!("expected socket inbound address, got {addr:?}");
    };

    let mut events = engine.subscribe_events();
    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    client.write_all(b"plumbd-tcp").await.unwrap();
    let mut resp = [0u8; 10];
    client.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"plumbd-tcp");

    let opened = match events.recv().await.unwrap() {
        EngineEvent::SessionOpened(snap) => snap,
        other => panic!("expected SessionOpened, got {other:?}"),
    };
    let active = engine.sessions();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, opened.id);
    assert_eq!(active[0].outbound, Some(out_id));
    assert_eq!(active[0].traffic.tx_bytes, 10);
    assert_eq!(active[0].traffic.rx_bytes, 10);

    assert!(engine.close_session(opened.id));
    let mut eof_buf = [0u8; 4];
    assert_eq!(client.read(&mut eof_buf).await.unwrap(), 0);

    let closed = match events.recv().await.unwrap() {
        EngineEvent::SessionClosed(snap) => snap,
        other => panic!("expected SessionClosed, got {other:?}"),
    };
    assert_eq!(closed.id, opened.id);
    assert!(engine.sessions().is_empty());

    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(engine.phase(), EnginePhase::Stopped);
    assert_eq!(engine.resource_count(), 0);
    echo_task.abort();
}

#[tokio::test]
async fn udp_forward_supports_target_override_and_prompt_drain() {
    let (default_addr, default_task) = spawn_udp_echo(b"default:").await;
    let override_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let override_addr = override_sock.local_addr().unwrap();

    let policy = FixedPolicy::new(None);
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));
    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    policy.set(RouteDecision::Forward {
        outbound: OutboundTarget::Direct(out_id),
        destination: Some(Endpoint::Ip(override_addr)),
    });

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip(default_addr),
            udp: true,
            // Use default 60s idle timeout: connectionless UDP drain must close
            // active peer associations promptly instead of waiting out the timer.
            udp_idle_timeout: None,
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket inbound address");
    };

    // Forward multiple pipelined requests and verify replies arrive from the
    // rewritten destination.
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"req-1", listen_addr).await.unwrap();
    client.send_to(b"req-2", listen_addr).await.unwrap();

    let mut req_buf = [0u8; 64];
    for expected in [b"req-1".as_slice(), b"req-2".as_slice()] {
        let (n, relay_peer) = override_sock.recv_from(&mut req_buf).await.unwrap();
        assert_eq!(&req_buf[..n], expected);
        let mut reply = b"rewritten:".to_vec();
        reply.extend_from_slice(&req_buf[..n]);
        override_sock.send_to(&reply, relay_peer).await.unwrap();
    }

    let mut resp_buf = [0u8; 64];
    for expected in [b"rewritten:req-1".as_slice(), b"rewritten:req-2".as_slice()] {
        let (rn, from) = client.recv_from(&mut resp_buf).await.unwrap();
        assert_eq!(from, listen_addr);
        assert_eq!(&resp_buf[..rn], expected);
    }

    // Drain closes connectionless UDP promptly without waiting 60s.
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        engine.drain(Some(Duration::from_secs(5))),
    )
    .await
    .expect("connectionless UDP drain must finish promptly");
    assert_eq!(outcome, ShutdownOutcome::Drained);
    assert!(engine.sessions().is_empty());
    assert_eq!(engine.resource_count(), 0);
    default_task.abort();
}

struct CountingConnector {
    inner: Arc<dyn Connector>,
    hits: Arc<AtomicUsize>,
}

impl Connector for CountingConnector {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        self.inner.connect_tcp(ctx, target)
    }
}

#[tokio::test]
async fn make_before_break_slot_replacement_drains_old_outbound_cleanly() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let policy = FixedPolicy::new(None);
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));

    let base_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    let base_conn = engine.outbound_connector(base_out).unwrap();

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let out_a = engine
        .create_outbound(OutboundSpec::Custom {
            connector: Arc::new(CountingConnector {
                inner: base_conn.clone(),
                hits: hits_a.clone(),
            }),
            uses: vec![base_out],
        })
        .unwrap();

    assert!(matches!(
        engine
            .drain_resource(ResourceId::from(base_out), None)
            .await,
        Err(EngineError::HasDependents(1))
    ));

    let slot = engine.create_outbound_slot(out_a).unwrap();
    policy.set(RouteDecision::Forward {
        outbound: OutboundTarget::Slot(slot),
        destination: None,
    });

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip(echo_addr),
            udp: false,
            udp_idle_timeout: None,
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket inbound address");
    };

    let mut s1 = TcpStream::connect(listen_addr).await.unwrap();
    s1.write_all(b"one").await.unwrap();
    let mut buf = [0u8; 3];
    s1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"one");
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);

    let out_b = engine
        .create_outbound(OutboundSpec::Custom {
            connector: Arc::new(CountingConnector {
                inner: base_conn,
                hits: hits_b.clone(),
            }),
            uses: vec![base_out],
        })
        .unwrap();
    let prev = engine.replace_outbound_slot(slot, out_b).unwrap();
    assert_eq!(prev, out_a);

    let drain_a = tokio::spawn({
        let engine = engine.clone();
        async move {
            engine
                .drain_resource(ResourceId::from(out_a), Some(Duration::from_secs(5)))
                .await
                .unwrap()
        }
    });

    let mut s2 = TcpStream::connect(listen_addr).await.unwrap();
    s2.write_all(b"two").await.unwrap();
    s2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"two");
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);
    assert!(!drain_a.is_finished());

    s1.write_all(b"end").await.unwrap();
    s1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"end");
    drop(s1);
    assert_eq!(drain_a.await.unwrap(), ShutdownOutcome::Drained);

    drop(s2);
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    echo_task.abort();
}

struct BlockingRoutePolicy {
    entered: Mutex<Option<oneshot::Sender<()>>>,
    release: Mutex<Option<oneshot::Receiver<()>>>,
    outbound: OnceLock<OutboundTarget>,
}

impl Policy for BlockingRoutePolicy {
    fn route<'a>(
        &'a self,
        ctx: &'a Context,
        _info: SessionInfo,
    ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
        let entered = self.entered.lock().take();
        let release = self.release.lock().take();
        let outbound = self.outbound.get().copied();
        Box::pin(async move {
            if let Some(tx) = entered {
                let _ = tx.send(());
            }
            if let Some(rx) = release {
                let _ = ctx.run(rx).await;
            }
            Ok(
                outbound.map_or(RouteDecision::Reject, |outbound| RouteDecision::Forward {
                    outbound,
                    destination: None,
                }),
            )
        })
    }
}

#[tokio::test]
async fn stalled_route_is_visible_cancellable_and_escalates_on_concurrent_abort() {
    let (entered_tx, entered_rx) = oneshot::channel();
    let (_release_tx, release_rx) = oneshot::channel();
    let policy = Arc::new(BlockingRoutePolicy {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
        outbound: OnceLock::new(),
    });
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));
    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    let _ = policy.outbound.set(OutboundTarget::Direct(out_id));

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
            udp: false,
            udp_idle_timeout: None,
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket inbound address");
    };

    let _client = TcpStream::connect(listen_addr).await.unwrap();
    entered_rx.await.unwrap();

    // Even while policy routing is stalled, the session is visible and has `outbound: None`.
    let sessions = engine.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].outbound, None);

    // Concurrent drain + abort must both settle as Aborted and release all resources.
    let drain_task = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain(Some(Duration::from_secs(30))).await }
    });
    tokio::task::yield_now().await;
    engine.abort().await;

    assert_eq!(drain_task.await.unwrap(), ShutdownOutcome::Aborted);
    assert_eq!(engine.phase(), EnginePhase::Stopped);
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn bound_connector_rejects_after_abort_and_drop_can_inspect_engine() {
    struct InspectOnDropConnector {
        engine: Arc<OnceLock<Arc<Engine>>>,
    }
    impl Drop for InspectOnDropConnector {
        fn drop(&mut self) {
            if let Some(engine) = self.engine.get() {
                let _ = engine.resource_count();
            }
        }
    }
    impl Connector for InspectOnDropConnector {
        fn connect_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _target: &'a Endpoint,
        ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
            Box::pin(std::future::pending())
        }
    }

    let policy = FixedPolicy::new(None);
    let engine = Arc::new(Engine::new(policy, Arc::new(DefaultPlatformHost)));
    let cell = Arc::new(OnceLock::new());
    let _ = cell.set(engine.clone());

    let out_id = engine
        .create_outbound(OutboundSpec::Custom {
            connector: Arc::new(InspectOnDropConnector { engine: cell }),
            uses: Vec::new(),
        })
        .unwrap();
    let bound = engine.outbound_connector(out_id).unwrap();

    // Start a pending dial, then abort the outbound; abort must not stall or deadlock on Drop.
    let (dial_ctx, _dial_cancel) = Context::root();
    let dial_task = tokio::spawn({
        let bound = bound.clone();
        async move {
            bound
                .connect_tcp(&dial_ctx, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
                .await
        }
    });
    tokio::task::yield_now().await;

    engine
        .abort_resource(ResourceId::from(out_id))
        .await
        .unwrap();
    assert!(dial_task.await.unwrap().is_err());

    // Subsequent dials through the previously obtained connector fail immediately.
    let (ctx2, _c2) = Context::root();
    assert!(
        bound
            .connect_tcp(&ctx2, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn carrier_udp_composition_drop_order_no_leak_and_abort_with_held_rx() {
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo(b"echo:").await;
    let drop_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    struct OrderWrapper {
        label: &'static str,
        inner: Arc<dyn Connector>,
        drop_order: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Drop for OrderWrapper {
        fn drop(&mut self) {
            self.drop_order.lock().push(self.label);
        }
    }
    impl Connector for OrderWrapper {
        fn connect_tcp<'a>(
            &'a self,
            ctx: &'a Context,
            target: &'a Endpoint,
        ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
            self.inner.connect_tcp(ctx, target)
        }
        fn connect_udp_flow<'a>(
            &'a self,
            ctx: &'a Context,
            target: &'a Endpoint,
        ) -> BoxFuture<'a, plumbd_core::Result<plumbd_core::UdpFlow>> {
            self.inner.connect_udp_flow(ctx, target)
        }
    }

    let policy = FixedPolicy::new(None);
    let engine = Arc::new(Engine::new(policy, Arc::new(DefaultPlatformHost)));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    let carrier_id = engine
        .create_outbound(OutboundSpec::Custom {
            connector: Arc::new(OrderWrapper {
                label: "carrier",
                inner: engine.outbound_connector(sys_out).unwrap(),
                drop_order: drop_order.clone(),
            }),
            uses: vec![sys_out],
        })
        .unwrap();
    let dep_id = engine
        .create_outbound(OutboundSpec::Custom {
            connector: Arc::new(OrderWrapper {
                label: "dependent",
                inner: engine.outbound_connector(carrier_id).unwrap(),
                drop_order: drop_order.clone(),
            }),
            uses: vec![carrier_id],
        })
        .unwrap();

    // Composed UDP flow works across carrier + dependent without cancelling inner lifetime.
    let dep_bound = engine.outbound_connector(dep_id).unwrap();
    let (ctx, _cancel) = Context::root();
    let flow = dep_bound
        .connect_udp_flow(&ctx, &Endpoint::Ip(udp_echo_addr))
        .await
        .unwrap();
    let (tx, mut rx) = flow.split();
    tx.send(bytes::Bytes::from_static(b"hi")).await.unwrap();
    assert_eq!(
        rx.recv().await.unwrap(),
        bytes::Bytes::from_static(b"echo:hi")
    );
    drop(tx);

    // Even while `rx` is still held, draining with a tight timeout aborts and completes cleanly.
    let outcome = engine.drain(Some(Duration::from_millis(30))).await;
    assert_eq!(outcome, ShutdownOutcome::Aborted);
    assert_eq!(engine.resource_count(), 0);
    drop(rx);

    // Dependent MUST drop strictly before carrier.
    let weak_engine = Arc::downgrade(&engine);
    drop(dep_bound);
    drop(engine);
    assert!(
        weak_engine.upgrade().is_none(),
        "engine reference cycle leaked"
    );
    assert_eq!(*drop_order.lock(), vec!["dependent", "carrier"]);
    udp_echo_task.abort();
}

#[tokio::test]
async fn abort_hook_can_inspect_engine_and_dropped_drain_still_releases_carrier() {
    struct HookConnector {
        engine: Arc<OnceLock<Arc<Engine>>>,
        hook_registered: Mutex<Option<oneshot::Sender<()>>>,
    }
    impl Connector for HookConnector {
        fn connect_tcp<'a>(
            &'a self,
            ctx: &'a Context,
            _target: &'a Endpoint,
        ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
            let engine = self.engine.clone();
            let tx = self.hook_registered.lock().take();
            Box::pin(async move {
                let _guard = ctx.after_cancel(move |_| {
                    if let Some(eng) = engine.get() {
                        let _ = eng.resource_count();
                    }
                });
                if let Some(tx) = tx {
                    let _ = tx.send(());
                }
                ctx.cancelled().await;
                Err(plumbd_core::CoreError::Closed)
            })
        }
    }

    let policy = FixedPolicy::new(None);
    let engine = Arc::new(Engine::new(policy, Arc::new(DefaultPlatformHost)));
    let cell = Arc::new(OnceLock::new());
    let _ = cell.set(engine.clone());
    let (hook_tx, hook_rx) = oneshot::channel();

    let carrier = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    let dep = engine
        .create_outbound(OutboundSpec::Custom {
            connector: Arc::new(HookConnector {
                engine: cell,
                hook_registered: Mutex::new(Some(hook_tx)),
            }),
            uses: vec![carrier],
        })
        .unwrap();

    let dep_conn = engine.outbound_connector(dep).unwrap();
    let (dial_ctx, _c) = Context::root();
    let dial_task = tokio::spawn(async move {
        dep_conn
            .connect_tcp(&dial_ctx, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
            .await
    });
    hook_rx.await.unwrap();

    // Start draining `dep`, then drop the caller future; graph teardown must still complete.
    let drain_fut = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain_resource(ResourceId::from(dep), None).await }
    });
    tokio::task::yield_now().await;
    drain_fut.abort();
    let _ = drain_fut.await;

    // Escalate via abort_resource: hook calling `engine.resource_count()` must NOT deadlock.
    engine.abort_resource(ResourceId::from(dep)).await.unwrap();
    assert!(dial_task.await.unwrap().is_err());

    // Carrier now has 0 dependents and drains cleanly.
    assert_eq!(
        engine
            .drain_resource(ResourceId::from(carrier), None)
            .await
            .unwrap(),
        ShutdownOutcome::Drained
    );
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn later_drain_deadline_tightens_earlier_unbounded_drain() {
    let (entered_tx, entered_rx) = oneshot::channel();
    let (_release_tx, release_rx) = oneshot::channel();
    let policy = Arc::new(BlockingRoutePolicy {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
        outbound: OnceLock::new(),
    });
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));
    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    let _ = policy.outbound.set(OutboundTarget::Direct(out_id));

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
            udp: false,
            udp_idle_timeout: None,
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket inbound address");
    };

    let _client = TcpStream::connect(listen_addr).await.unwrap();
    entered_rx.await.unwrap();

    // Start an unbounded drain first, then impose a 50ms deadline from a second caller.
    let unbounded = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain(None).await }
    });
    tokio::task::yield_now().await;

    let bounded_outcome = engine.drain(Some(Duration::from_millis(50))).await;
    assert_eq!(bounded_outcome, ShutdownOutcome::Aborted);
    assert_eq!(unbounded.await.unwrap(), ShutdownOutcome::Aborted);
}

#[tokio::test]
async fn direct_inbound_rejects_zero_udp_idle_timeout_and_clamps_large_timeout() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..n], peer).await.unwrap();
    });

    let policy = FixedPolicy::new(None);
    let engine = Engine::new(policy.clone(), Arc::new(DefaultPlatformHost));
    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    policy.set(RouteDecision::Forward {
        outbound: OutboundTarget::Direct(out_id),
        destination: None,
    });

    let zero_err = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip(echo_addr),
            udp: true,
            udp_idle_timeout: Some(Duration::ZERO),
            sniff: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(zero_err, EngineError::InvalidConfig(_)));

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip(echo_addr),
            udp: true,
            udp_idle_timeout: Some(Duration::MAX),
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket inbound address");
    };

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"ping", listen_addr).await.unwrap();
    let mut buf = [0u8; 32];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ping");

    echo_task.await.unwrap();
    engine.abort().await;
}
