#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert expected results with unwrap"
)]

use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, BoxFuture, ConnState, Context, CoreError, DefaultPlatformHost, Endpoint,
    ShutdownOutcome, SocketHints, TcpConn, TcpDialer, UdpConn, UdpDialer,
};
use plumbd_engine::{
    Engine, EngineError, EngineEvent, EnginePhase, Forward, InboundAddress, InboundSpec,
    OutboundSpec, OutboundTarget, ResourceId,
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
    let engine = Engine::new(Arc::new(DefaultPlatformHost));

    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let forward = Forward {
        outbound: OutboundTarget::Direct(out_id),
        destination: None,
    };

    let (_in_id, addr) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(echo_addr),
                udp: false,
                udp_idle_timeout: None,
            },
            forward,
        )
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

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let forward = Forward {
        outbound: OutboundTarget::Direct(out_id),
        destination: Some(Endpoint::Ip(override_addr)),
    };

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(default_addr),
                udp: true,
                // Use default 60s idle timeout: connectionless UDP drain must close
                // active peer associations promptly instead of waiting out the timer.
                udp_idle_timeout: None,
            },
            forward,
        )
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

struct CountingDialer {
    inner: Arc<dyn AnyDialer>,
    hits: Arc<AtomicUsize>,
}

impl TcpDialer<SocketAddr> for CountingDialer {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { self.inner.dial_tcp(ctx, &Endpoint::Ip(addr)).await })
    }
}

impl AnyDialer for CountingDialer {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }
}

#[tokio::test]
async fn make_before_break_slot_replacement_drains_old_outbound_cleanly() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));

    let base_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let base_dialer = engine.outbound_dialer(base_out).unwrap();

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let out_a = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(CountingDialer {
                inner: base_dialer.clone(),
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
    let forward = Forward {
        outbound: OutboundTarget::Slot(slot),
        destination: None,
    };

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(echo_addr),
                udp: false,
                udp_idle_timeout: None,
            },
            forward,
        )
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
            dialer: Arc::new(CountingDialer {
                inner: base_dialer,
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
}

impl plumbd_engine::TcpHandler for BlockingRoutePolicy {
    fn handle_tcp<'a>(
        &'a self,
        session: plumbd_engine::TcpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<plumbd_engine::Outcome<TcpConn>>> {
        let entered = self.entered.lock().take();
        let release = self.release.lock().take();
        Box::pin(async move {
            if let Some(tx) = entered {
                let _ = tx.send(());
            }
            if let Some(rx) = release {
                let _ = session.ctx.run(rx).await;
            }
            Ok(plumbd_engine::Outcome::Reject)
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
    });
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
                udp: false,
                udp_idle_timeout: None,
            },
            plumbd_engine::Handlers::tcp(policy),
        )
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
async fn bound_dialer_rejects_after_abort_and_drop_can_inspect_engine() {
    struct InspectOnDropDialer {
        engine: Arc<OnceLock<Arc<Engine>>>,
    }
    impl Drop for InspectOnDropDialer {
        fn drop(&mut self) {
            if let Some(engine) = self.engine.get() {
                let _ = engine.resource_count();
            }
        }
    }
    impl TcpDialer<SocketAddr> for InspectOnDropDialer {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(std::future::pending())
        }
    }
    impl AnyDialer for InspectOnDropDialer {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }
    }

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let cell = Arc::new(OnceLock::new());
    let _ = cell.set(engine.clone());

    let out_id = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(InspectOnDropDialer { engine: cell }),
            uses: Vec::new(),
        })
        .unwrap();
    let bound = engine.outbound_dialer(out_id).unwrap();

    // Start a pending dial, then abort the outbound; abort must not stall or deadlock on Drop.
    let (dial_ctx, _dial_cancel) = Context::root();
    let dial_task = tokio::spawn({
        let bound = bound.clone();
        async move {
            bound
                .dial_tcp(&dial_ctx, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
                .await
        }
    });
    tokio::task::yield_now().await;

    engine
        .abort_resource(ResourceId::from(out_id))
        .await
        .unwrap();
    assert!(dial_task.await.unwrap().is_err());

    // Subsequent dials through the previously obtained dialer fail immediately.
    let (ctx2, _c2) = Context::root();
    assert!(
        bound
            .dial_tcp(&ctx2, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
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
        inner: Arc<dyn AnyDialer>,
        drop_order: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Drop for OrderWrapper {
        fn drop(&mut self) {
            self.drop_order.lock().push(self.label);
        }
    }
    impl TcpDialer<SocketAddr> for OrderWrapper {
        fn dial_tcp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move { self.inner.dial_tcp(ctx, &Endpoint::Ip(addr)).await })
        }
    }
    impl UdpDialer<SocketAddr> for OrderWrapper {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move { self.inner.dial_udp(ctx, &Endpoint::Ip(addr)).await })
        }
    }
    impl AnyDialer for OrderWrapper {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }
        fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
            Some(self)
        }
    }

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let carrier_id = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(OrderWrapper {
                label: "carrier",
                inner: engine.outbound_dialer(sys_out).unwrap(),
                drop_order: drop_order.clone(),
            }),
            uses: vec![sys_out],
        })
        .unwrap();
    let dep_id = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(OrderWrapper {
                label: "dependent",
                inner: engine.outbound_dialer(carrier_id).unwrap(),
                drop_order: drop_order.clone(),
            }),
            uses: vec![carrier_id],
        })
        .unwrap();

    // Composed UDP flow works across carrier + dependent without cancelling inner lifetime.
    let dep_bound = engine.outbound_dialer(dep_id).unwrap();
    let (ctx, _cancel) = Context::root();
    let conn = dep_bound
        .dial_udp(&ctx, &Endpoint::Ip(udp_echo_addr))
        .await
        .unwrap();
    assert_eq!(conn.state(), ConnState::Lazy);
    let flow = conn.into_datapath(&ctx).await.unwrap();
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
    struct HookDialer {
        engine: Arc<OnceLock<Arc<Engine>>>,
        hook_registered: Mutex<Option<oneshot::Sender<()>>>,
    }
    impl TcpDialer<SocketAddr> for HookDialer {
        fn dial_tcp<'a>(
            &'a self,
            ctx: &'a Context,
            _addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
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
                Err(CoreError::Closed)
            })
        }
    }
    impl AnyDialer for HookDialer {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }
    }

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let cell = Arc::new(OnceLock::new());
    let _ = cell.set(engine.clone());
    let (hook_tx, hook_rx) = oneshot::channel();

    let carrier = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let dep = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(HookDialer {
                engine: cell,
                hook_registered: Mutex::new(Some(hook_tx)),
            }),
            uses: vec![carrier],
        })
        .unwrap();

    let dep_dialer = engine.outbound_dialer(dep).unwrap();
    let (dial_ctx, _c) = Context::root();
    let dial_task = tokio::spawn(async move {
        dep_dialer
            .dial_tcp(&dial_ctx, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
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
    });
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
                udp: false,
                udp_idle_timeout: None,
            },
            plumbd_engine::Handlers::tcp(policy),
        )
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

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let out_id = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let forward = Forward {
        outbound: OutboundTarget::Direct(out_id),
        destination: None,
    };

    let zero_err = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(echo_addr),
                udp: true,
                udp_idle_timeout: Some(Duration::ZERO),
            },
            forward.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(zero_err, EngineError::InvalidConfig(_)));

    let (_in_id, InboundAddress::Socket(listen_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(echo_addr),
                udp: true,
                udp_idle_timeout: Some(Duration::MAX),
            },
            forward,
        )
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

#[tokio::test]
async fn lazy_conn_explicit_establish_io_and_capability_errors() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo(b"u:").await;

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let (ctx, _cancel) = Context::root();

    // 1. Lazy TCP handle: stays Lazy until explicit `establish`, populates remote_addr,
    // and supports Tier-3 `into_io`.
    let mut tcp_conn = engine
        .dial_tcp_via(
            &ctx,
            OutboundTarget::Direct(sys_out),
            &Endpoint::Ip(tcp_echo_addr),
        )
        .await
        .unwrap();
    assert_eq!(tcp_conn.state(), ConnState::Lazy);
    assert_eq!(tcp_conn.resource_id(), Some(sys_out.get()));
    tcp_conn.establish(&ctx).await.unwrap();
    assert_eq!(tcp_conn.state(), ConnState::Established);
    assert_eq!(tcp_conn.remote_addr(), Some(tcp_echo_addr));
    let mut tcp_io = tcp_conn.into_io(&ctx).await.unwrap();
    tcp_io.write_all(b"lazy-io").await.unwrap();
    let mut resp = [0u8; 7];
    tcp_io.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"lazy-io");
    drop(tcp_io);

    // 2. Lazy UDP handle: stays Lazy until explicit `establish`, then supports `into_io`.
    let mut udp_conn = engine
        .dial_udp_via(
            &ctx,
            OutboundTarget::Direct(sys_out),
            &Endpoint::Ip(udp_echo_addr),
        )
        .await
        .unwrap();
    assert_eq!(udp_conn.state(), ConnState::Lazy);
    udp_conn.establish(&ctx).await.unwrap();
    assert_eq!(udp_conn.state(), ConnState::Established);
    let mut udp_io = udp_conn.into_io(&ctx).await.unwrap();
    udp_io.send(bytes::Bytes::from_static(b"hi")).await.unwrap();
    assert_eq!(
        udp_io.recv().await.unwrap(),
        bytes::Bytes::from_static(b"u:hi")
    );
    drop(udp_io);

    // 3. Domain target on bare System outbound fails with `CoreError::InvalidTarget`.
    let domain_err = engine
        .dial_tcp_via(
            &ctx,
            OutboundTarget::Direct(sys_out),
            &Endpoint::domain("example.invalid", 80),
        )
        .await
        .err()
        .unwrap();
    assert!(
        matches!(domain_err, EngineError::Core(CoreError::InvalidTarget(_))),
        "expected InvalidTarget, got {domain_err:?}"
    );

    // 4. TCP-only custom outbound rejects UDP with `CoreError::UnsupportedTransport`.
    let tcp_only = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(CountingDialer {
                inner: engine.outbound_dialer(sys_out).unwrap(),
                hits: Arc::new(AtomicUsize::new(0)),
            }),
            uses: vec![sys_out],
        })
        .unwrap();
    let udp_err = engine
        .dial_udp_via(
            &ctx,
            OutboundTarget::Direct(tcp_only),
            &Endpoint::Ip(udp_echo_addr),
        )
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            udp_err,
            EngineError::Core(CoreError::UnsupportedTransport("udp"))
        ),
        "expected UnsupportedTransport(\"udp\"), got {udp_err:?}"
    );

    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn abort_and_cancellation_release_work_across_held_handles_chains_and_resolvers() {
    use plumbd_engine::{DnsConfig, DnsResolverSpec, DnsUpstream};

    let engine = Engine::new(Arc::new(DefaultPlatformHost));

    // 1. Aborting an outbound completes promptly while a closed lazy handle is still held.
    let sys_lazy = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let (caller, cancel) = Context::root();
    let lazy_conn = engine
        .dial_tcp_via(
            &caller,
            OutboundTarget::Direct(sys_lazy),
            &Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
        )
        .await
        .unwrap();
    cancel.cancel();
    caller.wait().await;
    assert_eq!(lazy_conn.state(), ConnState::Lazy);
    tokio::time::timeout(
        Duration::from_millis(200),
        engine.abort_resource(ResourceId::from(sys_lazy)),
    )
    .await
    .expect("abort must not block on held closed lazy handle")
    .unwrap();
    assert_eq!(lazy_conn.state(), ConnState::Closed);
    drop(lazy_conn);
    let (caller, _c) = Context::root();

    // 2. Aborting an outbound completes promptly while a revoked TcpIo handle is still held.
    let sys_io = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut io = engine
        .dial_tcp_via(&caller, OutboundTarget::Direct(sys_io), &Endpoint::Ip(addr))
        .await
        .unwrap()
        .into_io(&caller)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    tokio::time::timeout(
        Duration::from_millis(200),
        engine.abort_resource(ResourceId::from(sys_io)),
    )
    .await
    .expect("abort must not block on held revoked TcpIo")
    .unwrap();
    assert!(io.write_all(b"closed").await.is_err());
    assert_eq!(peer.read(&mut [0u8; 1]).await.unwrap(), 0);
    drop(io);

    // 3. Cancelled dial caller fails or never establishes even under a fresh context.
    let sys_live = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let (cancelled_caller, cancel_handle) = Context::root();
    cancel_handle.cancel();
    let (fresh_ctx, _fc) = Context::root();
    let dial_res = engine
        .dial_tcp_via(
            &cancelled_caller,
            OutboundTarget::Direct(sys_live),
            &Endpoint::Ip(addr),
        )
        .await;
    if let Ok(mut conn) = dial_res {
        assert!(conn.establish(&fresh_ctx).await.is_err());
    }

    // 4. Selective abort of chained `Resolve -> System` UDP revokes packets without aborting System.
    let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = Endpoint::Ip(udp_peer.local_addr().unwrap());
    let resolver = engine
        .create_dns_resolver(DnsResolverSpec {
            config: DnsConfig::new(DnsUpstream::Udp {
                server: udp_target.clone(),
            }),
            carrier: sys_live,
        })
        .unwrap();
    let resolved = engine
        .create_outbound(OutboundSpec::Resolve {
            resolver,
            carrier: sys_live,
        })
        .unwrap();
    let (tx, _rx) = engine
        .dial_udp_via(&caller, OutboundTarget::Direct(resolved), &udp_target)
        .await
        .unwrap()
        .into_io(&caller)
        .await
        .unwrap()
        .split();
    tokio::time::timeout(
        Duration::from_millis(200),
        engine.abort_resource(ResourceId::from(resolved)),
    )
    .await
    .expect("selective abort of chained Resolve outbound must complete promptly")
    .unwrap();
    assert!(
        tx.send(bytes::Bytes::from_static(b"after abort"))
            .await
            .is_err()
    );
    let mut buf = [0u8; 32];
    assert!(
        tokio::time::timeout(Duration::from_millis(80), udp_peer.recv(&mut buf))
            .await
            .is_err()
    );

    // 5. Dropping a ResolveStream cancels unanswered upstream queries and releases caller work.
    let bound_resolver = engine.resolver(resolver).unwrap();
    let (resolve_caller, _rc) = Context::root();
    let stream = bound_resolver.resolve(&resolve_caller, "pending.test");
    let mut dns_buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(2), udp_peer.recv_from(&mut dns_buf))
        .await
        .unwrap()
        .unwrap();
    drop(stream);
    tokio::time::timeout(Duration::from_millis(200), resolve_caller.wait())
        .await
        .expect("dropping ResolveStream must cancel in-flight DNS queries promptly");

    // 6. Pending custom dial future drops strictly before `abort_resource` completes.
    struct PendingDialer {
        started: Mutex<Option<oneshot::Sender<()>>>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }
    impl TcpDialer<SocketAddr> for PendingDialer {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            let started = self.started.lock().take();
            let dropped = self.dropped.clone();
            Box::pin(async move {
                struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _flag = DropFlag(dropped);
                if let Some(tx) = started {
                    let _ = tx.send(());
                }
                std::future::pending::<plumbd_core::Result<TcpConn>>().await
            })
        }
    }
    impl AnyDialer for PendingDialer {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }
    }

    let (started_tx, started_rx) = oneshot::channel();
    let dial_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pending_out = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(PendingDialer {
                started: Mutex::new(Some(started_tx)),
                dropped: dial_dropped.clone(),
            }),
            uses: Vec::new(),
        })
        .unwrap();
    let dialer = engine.outbound_dialer(pending_out).unwrap();
    let dial_task = tokio::spawn({
        let caller = caller.clone();
        async move {
            dialer
                .dial_tcp(&caller, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
                .await
        }
    });
    started_rx.await.unwrap();
    engine
        .abort_resource(ResourceId::from(pending_out))
        .await
        .unwrap();
    assert!(
        dial_dropped.load(Ordering::SeqCst),
        "abort returned before the in-flight dial future was dropped"
    );
    assert!(dial_task.await.unwrap().is_err());

    // 7. Outbound abort ends a backpressured TCP relay even when the client has
    // half-closed its write side and stopped reading while reply bytes are buffered.
    let bp_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let bp_sys = bp_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let forward = Forward {
        outbound: OutboundTarget::Direct(bp_sys),
        destination: None,
    };

    // Upstream sends a large burst to fill client socket buffers and create backpressure.
    let burst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let burst_addr = burst_listener.local_addr().unwrap();
    let (relay_active_tx, relay_active_rx) = oneshot::channel();
    let burst_task = tokio::spawn(async move {
        if let Ok((mut peer, _)) = burst_listener.accept().await {
            let chunk = vec![0xABu8; 64 * 1024];
            let _ = peer.write_all(&chunk).await;
            let _ = relay_active_tx.send(());
            for _ in 0..64 {
                if peer.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = peer.read(&mut [0u8; 1]).await;
        }
    });
    let (_, InboundAddress::Socket(in_addr)) = bp_engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(burst_addr),
                udp: false,
                udp_idle_timeout: None,
            },
            forward,
        )
        .await
        .unwrap()
    else {
        panic!("expected socket");
    };
    let mut client = TcpStream::connect(in_addr).await.unwrap();
    // Half-close client write side and stop reading to park the relay under backpressure.
    client.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), relay_active_rx)
        .await
        .expect("upstream did not accept and start relaying in time")
        .unwrap();
    bp_engine
        .abort_resource(ResourceId::from(bp_sys))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !bp_engine.sessions().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("backpressured TCP relay must end promptly after outbound abort");
    drop(client);
    burst_task.abort();
    assert_eq!(
        bp_engine.drain(Some(Duration::from_secs(2))).await,
        ShutdownOutcome::Drained
    );

    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
}

#[tokio::test]
async fn registered_handler_can_save_an_established_peer_for_a_later_session() {
    use plumbd_engine::{Handlers, Outcome, TcpHandler, TcpSession};

    struct Pool {
        outbound: OutboundTarget,
        saved: Mutex<Option<TcpConn>>,
    }
    impl TcpHandler for Pool {
        fn handle_tcp<'a>(
            &'a self,
            session: TcpSession<'a>,
        ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<TcpConn>>> {
            Box::pin(async move {
                if let Some(conn) = self.saved.lock().take() {
                    return Ok(Outcome::Relay(conn));
                }
                let mut conn = session
                    .dial(self.outbound, &session.info.destination)
                    .await?;
                conn.establish(session.ctx).await?;
                *self.saved.lock() = Some(conn);
                Ok(Outcome::Reject)
            })
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let sys = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let handler = engine
        .create_handler(
            Handlers::tcp(Arc::new(Pool {
                outbound: OutboundTarget::Direct(sys),
                saved: Mutex::default(),
            })),
            vec![sys.into()],
        )
        .unwrap();
    let (_, InboundAddress::Socket(addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(listener.local_addr().unwrap()),
                udp: false,
                udp_idle_timeout: None,
            },
            handler,
        )
        .await
        .unwrap()
    else {
        panic!("expected direct socket")
    };
    let mut first = TcpStream::connect(addr).await.unwrap();
    let (mut saved, _) = listener.accept().await.unwrap();
    assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
    saved.write_all(b"saved").await.unwrap();
    saved.shutdown().await.unwrap();

    let mut second = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0; 5];
    second.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"saved");
    drop(second);
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
}
