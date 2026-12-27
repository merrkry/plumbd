#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert expected results with unwrap"
)]

mod common;

use common::{CountingDialer, spawn_tcp_echo, spawn_udp_echo};
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, BoxFuture, ConnState, Context, CoreError, DefaultPlatformHost, Endpoint,
    PlatformHost, Resolver, ShutdownOutcome, SocketHints, TcpConn, TcpDialer, TransportProtocol,
    UdpConn, UdpDialer,
};
use plumbd_engine::{
    Engine, EngineError, EngineEvent, EnginePhase, Handlers, LifecycleChange, Outbound,
    OutboundSpec, Protocol, Relay, ResourceInfo, ResourceKind, ResourceTier, Server, Transports,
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

#[tokio::test]
async fn tcp_forward_tracks_sessions_events_and_active_close() {
    let (echo_addr, echo_task) = spawn_tcp_echo(b"").await;
    let engine = Engine::new(Arc::new(DefaultPlatformHost));

    let outbound = engine.system().outbound().unwrap();
    let forward = Relay {
        outbound: outbound.clone(),
        destination: None,
    };

    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(echo_addr),
            transports: Transports::Tcp,
            udp_idle_timeout: None,
        },
        forward,
    )
    .unwrap();
    let inbound = engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let listen_addr = inbound.local_addr().unwrap();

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
    assert_eq!(
        opened.origin,
        Some(plumbd_engine::SessionOrigin::Inbound(inbound.id()))
    );
    assert_eq!(engine.inbound_address(inbound.id()), Some(listen_addr));
    let active = engine.sessions();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, opened.id);
    assert_eq!(active[0].outbound, Some(outbound.id()));
    assert_eq!(active[0].traffic.tx_bytes, 10);
    assert_eq!(active[0].traffic.rx_bytes, 10);

    let EngineEvent::SessionDecided(decided) = events.recv().await.unwrap() else {
        panic!()
    };
    assert_eq!(decided.outbound, Some(outbound.id()));
    assert_eq!(decided.target, Some(Endpoint::Ip(echo_addr)));
    let live = engine.metrics();
    assert_eq!((live.active, live.relay), (1, 1));
    assert_eq!(live.traffic.tx_bytes, 10);
    assert!(engine.close_session(opened.id));
    let mut eof_buf = [0u8; 4];
    assert_eq!(client.read(&mut eof_buf).await.unwrap(), 0);

    let closed = match events.recv().await.unwrap() {
        EngineEvent::SessionClosed(snap) => snap,
        other => panic!("expected SessionClosed, got {other:?}"),
    };
    assert_eq!(closed.id, opened.id);
    assert_eq!(closed.end, Some(plumbd_engine::SessionEnd::Aborted));
    let total = engine.metrics();
    assert_eq!((total.active, total.closed, total.cancelled), (0, 1, 1));
    assert_eq!(total.traffic, closed.traffic);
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
async fn server_requires_handlers_for_each_enabled_transport() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let outbound = engine.system().outbound().unwrap();
    let forward = Arc::new(Relay::new(outbound));
    let direct = |transports| Protocol::Raw {
        destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
        transports,
        udp_idle_timeout: None,
    };
    let tcp = Handlers::Tcp(forward.clone());
    let udp = Handlers::Udp(forward);
    for (transports, handlers) in [
        (Transports::Tcp, udp.clone()),
        (Transports::Udp, tcp.clone()),
        (Transports::Both, tcp.clone()),
        (Transports::Both, udp),
    ] {
        let result = Server::new(direct(transports), handlers);
        assert!(matches!(result, Err(EngineError::InvalidConfig(_))));
    }

    let handler = engine.create_handler(tcp).unwrap();
    handler.abort().await;
    assert!(matches!(
        Server::new(direct(Transports::Tcp), handler),
        Err(EngineError::Closed)
    ));
    engine.abort().await;
}

#[tokio::test]
async fn udp_only_forward_supports_target_override_and_prompt_drain() {
    let (default_addr, default_task) = spawn_udp_echo(b"default:").await;
    let override_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let override_addr = override_sock.local_addr().unwrap();

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let outbound = engine.system().outbound().unwrap();
    let forward = Relay {
        outbound,
        destination: Some(Endpoint::Ip(override_addr)),
    };

    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(default_addr),
            transports: Transports::Udp,
            // Use default 60s idle timeout: connectionless UDP drain must close
            // active peer associations promptly instead of waiting out the timer.
            udp_idle_timeout: None,
        },
        engine
            .create_handler(Handlers::Udp(Arc::new(forward)))
            .unwrap(),
    )
    .unwrap();
    let inbound = engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let listen_addr = inbound.local_addr().unwrap();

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

    let sessions = engine.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].destination, Endpoint::Ip(default_addr));
    assert_eq!(sessions[0].target, Some(Endpoint::Ip(override_addr)));
    assert_eq!(sessions[0].stage, plumbd_engine::SessionStage::Relaying);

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
    let traffic = engine.metrics().traffic;
    assert_eq!((traffic.tx_packets, traffic.rx_packets), (2, 2));
    assert_eq!((traffic.tx_bytes, traffic.rx_bytes), (10, 30));
    default_task.abort();
}

#[tokio::test]
async fn make_before_break_replacement_drains_old_outbound_cleanly() {
    let (echo_addr, echo_task) = spawn_tcp_echo(b"").await;
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));

    let base_out = engine.system().outbound().unwrap();
    let base_dialer = base_out.dialer().unwrap();

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let out_a = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(CountingDialer::tcp_only(
                base_dialer.clone(),
                hits_a.clone(),
            )),
        })
        .unwrap();

    struct Select(Mutex<Outbound>);
    impl plumbd_engine::TcpHandler for Select {
        fn handle_tcp<'a>(
            &'a self,
            session: plumbd_engine::TcpSession<'a>,
        ) -> BoxFuture<'a, plumbd_engine::Result<plumbd_engine::Outcome<TcpConn>>> {
            let selected = self.0.lock().clone();
            Box::pin(async move {
                Ok(plumbd_engine::Outcome::Relay(
                    session.dial(&selected, &session.info.destination).await?,
                ))
            })
        }
    }
    let current = Arc::new(Select(Mutex::new(out_a)));
    let forward = Handlers::Tcp(current.clone());

    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(echo_addr),
            transports: Transports::Tcp,
            udp_idle_timeout: None,
        },
        forward,
    )
    .unwrap();
    let inbound = engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let listen_addr = inbound.local_addr().unwrap();

    let mut s1 = TcpStream::connect(listen_addr).await.unwrap();
    s1.write_all(b"one").await.unwrap();
    let mut buf = [0u8; 3];
    s1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"one");
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);

    let out_b = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(CountingDialer::tcp_only(base_dialer, hits_b.clone())),
        })
        .unwrap();
    let previous = std::mem::replace(&mut *current.0.lock(), out_b);
    let drain_a = tokio::spawn(async move { previous.drain(Some(Duration::from_secs(5))).await });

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

    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
            transports: Transports::Tcp,
            udp_idle_timeout: None,
        },
        Handlers::Tcp(policy),
    )
    .unwrap();
    let inbound = engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let listen_addr = inbound.local_addr().unwrap();

    let _client = TcpStream::connect(listen_addr).await.unwrap();
    entered_rx.await.unwrap();

    // Even while policy routing is stalled, the session is visible and has `outbound: None`.
    let sessions = engine.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].outbound, None);

    let mut lifecycle = engine.subscribe_lifecycle();
    let info = ResourceInfo {
        id: inbound.id().get(),
        kind: ResourceKind::Inbound,
        tier: ResourceTier::EntryPoint,
    };
    // Concurrent drain + abort must both settle as Aborted and release all resources.
    let mut phases = engine.phase_subscribe();
    let drain_task = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain(Some(Duration::from_secs(30))).await }
    });
    phases
        .wait_for(|p| *p == EnginePhase::Draining)
        .await
        .unwrap();
    assert_eq!(
        lifecycle.recv().await.unwrap().change,
        LifecycleChange::PhaseChanged(EnginePhase::Draining)
    );
    assert_eq!(
        lifecycle.recv().await.unwrap().change,
        LifecycleChange::Draining(info)
    );
    let snapshot = engine.lifecycle();
    let [pending] = snapshot.resources.as_slice() else {
        panic!("{snapshot:?}")
    };
    assert_eq!(pending.info, info);
    assert!(pending.draining && pending.active_work > 0);
    engine.abort().await;
    for change in [
        LifecycleChange::PhaseChanged(EnginePhase::Aborting),
        LifecycleChange::Released(info),
        LifecycleChange::PhaseChanged(EnginePhase::Stopped),
    ] {
        assert_eq!(lifecycle.try_recv().unwrap().change, change);
    }
    assert!(lifecycle.is_empty());

    assert_eq!(drain_task.await.unwrap(), ShutdownOutcome::Aborted);
    assert_eq!(engine.phase(), EnginePhase::Stopped);
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn bound_dialer_rejects_after_abort_and_drop_can_inspect_engine() {
    struct InspectOnDropDialer {
        engine: Arc<OnceLock<Arc<Engine>>>,
        entered: Mutex<Option<oneshot::Sender<()>>>,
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
            if let Some(tx) = self.entered.lock().take() {
                let _ = tx.send(());
            }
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
    let (entered_tx, entered_rx) = oneshot::channel();

    let outbound = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(InspectOnDropDialer {
                engine: cell,
                entered: Mutex::new(Some(entered_tx)),
            }),
        })
        .unwrap();
    let bound = outbound.dialer().unwrap();

    // Start a pending dial, then abort the outbound; abort must not stall or deadlock on Drop.
    let dial_ctx = Context::background();
    let dial_task = tokio::spawn({
        let bound = bound.clone();
        async move {
            bound
                .dial_tcp(&dial_ctx, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
                .await
        }
    });
    entered_rx.await.unwrap();

    outbound.abort().await;
    assert!(dial_task.await.unwrap().is_err());

    // Subsequent dials through the previously obtained dialer fail immediately.
    let ctx2 = Context::background();
    assert!(
        bound
            .dial_tcp(&ctx2, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn carrier_udp_composition_no_leak_and_abort_with_held_rx() {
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
    let sys_out = engine.system().outbound().unwrap();
    let carrier = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(OrderWrapper {
                label: "carrier",
                inner: sys_out.dialer().unwrap(),
                drop_order: drop_order.clone(),
            }),
        })
        .unwrap();
    let dependent = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(OrderWrapper {
                label: "dependent",
                inner: carrier.dialer().unwrap(),
                drop_order: drop_order.clone(),
            }),
        })
        .unwrap();

    // Composed UDP flow works across carrier + dependent without cancelling inner lifetime.
    let dep_bound = dependent.dialer().unwrap();
    let ctx = Context::background();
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

    // Shutdown releases both connectors even with the public handles retained.
    let weak_engine = Arc::downgrade(&engine);
    drop(dep_bound);
    drop(engine);
    assert!(
        weak_engine.upgrade().is_none(),
        "engine reference cycle leaked"
    );
    drop_order.lock().sort_unstable();
    assert_eq!(*drop_order.lock(), vec!["carrier", "dependent"]);
    udp_echo_task.abort();
}

#[tokio::test]
async fn abort_hook_can_inspect_engine_and_dropped_drain_still_releases_carrier() {
    struct HookDialer {
        _carrier: Outbound,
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

    let carrier = engine.system().outbound().unwrap();
    let dep = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(HookDialer {
                _carrier: carrier.clone(),
                engine: cell,
                hook_registered: Mutex::new(Some(hook_tx)),
            }),
        })
        .unwrap();

    let dep_dialer = dep.dialer().unwrap();
    let dial_ctx = Context::background();
    let dial_task = tokio::spawn(async move {
        dep_dialer
            .dial_tcp(&dial_ctx, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
            .await
    });
    hook_rx.await.unwrap();

    // Start draining `dep`, then drop the caller future; teardown must still complete.
    let invalidated = dep.pool_invalidated();
    let drain_fut = tokio::spawn({
        let dep = dep.clone();
        async move { dep.drain(None).await }
    });
    invalidated.await;
    drain_fut.abort();
    let _ = drain_fut.await;

    // Escalate via abort: hook calling `engine.resource_count()` must NOT deadlock.
    dep.abort().await;
    assert!(dial_task.await.unwrap().is_err());

    // The carrier is still usable until explicitly drained.
    assert_eq!(carrier.drain(None).await, ShutdownOutcome::Drained);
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

    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
            transports: Transports::Tcp,
            udp_idle_timeout: None,
        },
        Handlers::Tcp(policy),
    )
    .unwrap();
    let inbound = engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let listen_addr = inbound.local_addr().unwrap();

    let _client = TcpStream::connect(listen_addr).await.unwrap();
    entered_rx.await.unwrap();

    // The first poll closes entry points even before the shutdown task runs.
    let mut unbounded = std::pin::pin!(engine.drain(None));
    tokio::select! {
        biased;
        result = &mut unbounded => panic!("stalled route drained early: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(engine.phase(), EnginePhase::Draining);
    assert!(!inbound.is_admitting());

    let bounded_outcome = engine.drain(Some(Duration::ZERO)).await;
    assert_eq!(bounded_outcome, ShutdownOutcome::Aborted);
    assert_eq!(unbounded.await, ShutdownOutcome::Aborted);
}

#[tokio::test]
async fn engine_drop_does_not_deadlock_while_holding_phase_borrow() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let outbound = engine.system().outbound().unwrap();
    let mut phases = engine.phase_subscribe();
    let guard = phases.borrow();
    assert_eq!(*guard, EnginePhase::Running);
    drop(engine);
    drop(guard);
    assert!(phases.changed().await.is_err());

    let ctx = Context::background();
    let err = outbound
        .dial_tcp(&ctx, &Endpoint::Ip("127.0.0.1:1".parse().unwrap()))
        .await
        .err()
        .expect("dropped engine must cancel root and close outbound");
    assert!(matches!(
        err,
        EngineError::Closed
            | EngineError::Core(
                CoreError::Closed | CoreError::Cancelled(plumbd_core::CancelCause::Aborted)
            )
    ));
}

fn current_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn another_runtime_can_complete_an_abandoned_engine_shutdown() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let resolver = engine.create_resolver(Arc::new(LocalResolver)).unwrap();
    let caller = Context::background();
    let mut stream = current_thread_runtime().block_on(async {
        let stream = resolver.resolve(&caller, "echo.test");
        tokio::select! {
            biased;
            result = engine.drain(None) => panic!("retained stream drained early: {result:?}"),
            () = std::future::ready(()) => {}
        }
        stream
    });
    current_thread_runtime().block_on(async {
        engine.abort().await;
        assert!(stream.next().await.is_none());
    });
    assert_eq!(engine.phase(), EnginePhase::Stopped);
    assert_eq!(engine.resource_count(), 0);
    assert_eq!(caller.active_work(), 0);
}

#[test]
fn a_surviving_waiter_aborts_when_the_runtime_drops_a_running_drain() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let outbound = engine.system().outbound().unwrap();
    let mut drain = std::pin::pin!(engine.drain(None));
    let retained = current_thread_runtime().block_on(async {
        let target = Endpoint::Ip("127.0.0.1:9".parse().unwrap());
        let retained = outbound
            .dial_tcp(&Context::background(), &target)
            .await
            .unwrap();
        let invalidated = outbound.pool_invalidated();
        tokio::select! {
            outcome = &mut drain => panic!("lazy dial drained early: {outcome:?}"),
            () = invalidated => {}
        }
        retained
    });
    assert_eq!(retained.state(), ConnState::Lazy);
    assert_eq!(
        current_thread_runtime().block_on(drain),
        ShutdownOutcome::Aborted
    );
    assert_eq!(retained.state(), ConnState::Closed);
    assert_eq!(
        current_thread_runtime().block_on(engine.drain(None)),
        ShutdownOutcome::Aborted
    );
    assert_eq!(engine.resource_count(), 0);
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
    let outbound = engine.system().outbound().unwrap();
    let forward = Relay {
        outbound,
        destination: None,
    };

    let zero = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(echo_addr),
            transports: Transports::Both,
            udp_idle_timeout: Some(Duration::ZERO),
        },
        forward.clone(),
    );
    assert!(matches!(zero, Err(EngineError::InvalidConfig(_))));

    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(echo_addr),
            transports: Transports::Both,
            udp_idle_timeout: Some(Duration::MAX),
        },
        forward,
    )
    .unwrap();
    let inbound = engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let listen_addr = inbound.local_addr().unwrap();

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
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo(b"").await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo(b"u:").await;

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let sys_out = engine.system().outbound().unwrap();
    let ctx = Context::background();

    // 1. Lazy TCP handle: stays Lazy until explicit `establish`, populates remote_addr,
    // and supports Tier-3 `into_io`.
    let mut tcp_conn = sys_out
        .dial_tcp(&ctx, &Endpoint::Ip(tcp_echo_addr))
        .await
        .unwrap();
    assert_eq!(tcp_conn.state(), ConnState::Lazy);
    assert_eq!(tcp_conn.resource_id(), Some(sys_out.id().get()));
    let tcp = || engine.dials().snapshot(TransportProtocol::Tcp);
    assert_eq!(
        tcp(),
        plumbd_engine::DialMetrics {
            prepared: 1,
            ..Default::default()
        }
    );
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
    let mut udp_conn = sys_out
        .dial_udp(&ctx, &Endpoint::Ip(udp_echo_addr))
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
    let udp = engine.dials().snapshot(TransportProtocol::Udp);
    assert_eq!((udp.prepared, udp.started, udp.established), (1, 1, 1));
    assert_eq!(engine.metrics().opened, 0);

    // 3. Domain target on bare System outbound fails with `CoreError::InvalidTarget`.
    let domain_err = sys_out
        .dial_tcp(&ctx, &Endpoint::domain("example.invalid", 80))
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
            dialer: Arc::new(CountingDialer::tcp_only(
                sys_out.dialer().unwrap(),
                Arc::new(AtomicUsize::new(0)),
            )),
        })
        .unwrap();
    let udp_err = tcp_only
        .dial_udp(&ctx, &Endpoint::Ip(udp_echo_addr))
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
    let done = tcp();
    assert_eq!(
        (done.prepared, done.started, done.established, done.failed),
        (1, 1, 1, 0)
    );
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn abort_and_cancellation_release_work_across_held_handles_chains_and_resolvers() {
    use plumbd_engine::{DnsClientSpec, DnsConfig, DnsUpstream};

    let engine = Engine::new(Arc::new(DefaultPlatformHost));

    // 1. The lazy handle stays alive through abort.
    let sys_lazy = engine.system().outbound().unwrap();
    let (caller, cancel) = Context::root();
    let lazy_conn = sys_lazy
        .dial_tcp(&caller, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
        .await
        .unwrap();
    cancel.cancel();
    caller.wait().await;
    assert_eq!(lazy_conn.state(), ConnState::Lazy);
    sys_lazy.abort().await;
    assert_eq!(lazy_conn.state(), ConnState::Closed);
    drop(lazy_conn);
    let caller = Context::background();

    // 2. The established I/O handle stays alive through abort.
    let sys_io = engine.system().outbound().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut io = sys_io
        .dial_tcp(&caller, &Endpoint::Ip(addr))
        .await
        .unwrap()
        .into_io(&caller)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    sys_io.abort().await;
    assert!(io.write_all(b"closed").await.is_err());
    assert_eq!(peer.read(&mut [0u8; 1]).await.unwrap(), 0);
    drop(io);

    // 3. A cancelled caller cannot acquire a connection.
    let sys_live = engine.system().outbound().unwrap();
    let (cancelled_caller, cancel_handle) = Context::root();
    cancel_handle.cancel();
    let dial_res = sys_live
        .dial_tcp(&cancelled_caller, &Endpoint::Ip(addr))
        .await;
    assert!(matches!(
        dial_res,
        Err(EngineError::Core(CoreError::Cancelled(
            plumbd_core::CancelCause::Cancelled
        )))
    ));

    // 4. Selective abort of chained `Resolve -> System` UDP revokes packets without aborting System.
    let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = Endpoint::Ip(udp_peer.local_addr().unwrap());
    let client = engine
        .create_dns_client(DnsClientSpec {
            config: DnsConfig::new(DnsUpstream::Udp {
                server: udp_target.clone(),
            }),
            carrier: sys_live.clone(),
        })
        .unwrap();
    let resolver = engine.create_resolver(Arc::new(client.clone())).unwrap();
    let resolved = engine
        .create_outbound(OutboundSpec::Resolve {
            resolver: resolver.clone(),
            carrier: sys_live,
        })
        .unwrap();
    let (tx, _rx) = resolved
        .dial_udp(&caller, &udp_target)
        .await
        .unwrap()
        .into_io(&caller)
        .await
        .unwrap()
        .split();
    resolved.abort().await;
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

    // 5. Dropping a ResolveStream releases the caller and resolver. The DNS
    // client still owns the unanswered query until its drain is aborted.
    let resolve_caller = Context::background();
    let stream = resolver.resolve(&resolve_caller, "pending.test");
    let mut dns_buf = [0u8; 512];
    let (dns_len, _) =
        tokio::time::timeout(Duration::from_secs(2), udp_peer.recv_from(&mut dns_buf))
            .await
            .unwrap()
            .unwrap();
    let dns_query = &dns_buf[..dns_len];
    assert_ne!(dns_query, b"after abort");
    assert!(
        dns_query
            .windows(b"\x07pending\x04test\0".len())
            .any(|window| window == b"\x07pending\x04test\0"),
        "expected upstream DNS query for pending.test, got {dns_query:?}"
    );
    drop(stream);
    resolve_caller.wait().await;
    assert_eq!(resolver.drain(None).await, ShutdownOutcome::Drained);
    assert_eq!(
        client.drain(Some(Duration::ZERO)).await,
        ShutdownOutcome::Aborted
    );

    // 6. Pending custom dial future drops strictly before `abort` completes.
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
        })
        .unwrap();
    let dialer = pending_out.dialer().unwrap();
    let dial_task = tokio::spawn({
        let caller = caller.clone();
        async move {
            dialer
                .dial_tcp(&caller, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
                .await
        }
    });
    started_rx.await.unwrap();
    pending_out.abort().await;
    assert!(
        dial_dropped.load(Ordering::SeqCst),
        "abort returned before the in-flight dial future was dropped"
    );
    assert!(dial_task.await.unwrap().is_err());

    // 7. Outbound abort ends a backpressured TCP relay even when the client has
    // half-closed its write side and stopped reading while reply bytes are buffered.
    let bp_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let bp_sys = bp_engine.system().outbound().unwrap();
    let forward = Relay {
        outbound: bp_sys.clone(),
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
    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(burst_addr),
            transports: Transports::Tcp,
            udp_idle_timeout: None,
        },
        forward,
    )
    .unwrap();
    let in_inbound = bp_engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let in_addr = in_inbound.local_addr().unwrap();
    let mut events = bp_engine.subscribe_events();
    let mut client = TcpStream::connect(in_addr).await.unwrap();
    // Half-close client write side and stop reading to park the relay under backpressure.
    client.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), relay_active_rx)
        .await
        .expect("upstream did not accept and start relaying in time")
        .unwrap();
    assert!(matches!(
        events.recv().await.unwrap(),
        EngineEvent::SessionOpened(_)
    ));
    assert!(matches!(
        events.recv().await.unwrap(),
        EngineEvent::SessionDecided(_)
    ));
    bp_sys.abort().await;
    assert!(matches!(
        events.recv().await.unwrap(),
        EngineEvent::SessionClosed(_)
    ));
    assert!(bp_engine.sessions().is_empty());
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
    use plumbd_engine::{Outcome, TcpHandler, TcpSession};

    struct Pool {
        outbound: Outbound,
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
                    .dial(&self.outbound, &session.info.destination)
                    .await?;
                conn.establish(session.ctx).await?;
                *self.saved.lock() = Some(conn);
                Ok(Outcome::Reject)
            })
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let sys = engine.system().outbound().unwrap();
    let handler = engine
        .create_handler(Handlers::Tcp(Arc::new(Pool {
            outbound: sys,
            saved: Mutex::default(),
        })))
        .unwrap();
    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(listener.local_addr().unwrap()),
            transports: Transports::Tcp,
            udp_idle_timeout: None,
        },
        handler.clone(),
    )
    .unwrap();
    let inbound = engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let addr = inbound.local_addr().unwrap();
    let mut first = TcpStream::connect(addr).await.unwrap();
    let (mut saved, _) = listener.accept().await.unwrap();
    assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
    let dials = engine.dials().snapshot(TransportProtocol::Tcp);
    assert_eq!(dials.established, 1);
    assert_eq!(engine.metrics().reject, 1);
    saved.write_all(b"saved").await.unwrap();

    let mut second = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0; 5];
    second.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"saved");
    assert_eq!(engine.dials().snapshot(TransportProtocol::Tcp), dials);
    // The returned connection no longer belongs to the handler.
    assert_eq!(handler.drain(None).await, ShutdownOutcome::Drained);
    saved.write_all(b"again").await.unwrap();
    saved.shutdown().await.unwrap();
    second.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"again");
    let mut third = TcpStream::connect(addr).await.unwrap();
    assert_eq!(third.read(&mut buf).await.unwrap(), 0);
    drop(second);
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
}

struct LocalResolver;

impl Resolver for LocalResolver {
    fn resolve(&self, ctx: &Context, host: &str) -> plumbd_core::ResolveStream {
        assert_eq!(host, "echo.test");
        let (tx, stream) = plumbd_core::ResolveStream::channel(1);
        // Keep the stream open. The dialer must use the first address
        // without waiting for the resolver to finish.
        let stream = stream.with_drop_guard(tx.clone());
        ctx.spawn(async move {
            tx.send_addresses(vec![std::net::Ipv4Addr::LOCALHOST.into()])
                .await;
        })
        .unwrap();
        stream
    }
}

#[tokio::test]
async fn abort_revokes_work_on_the_first_poll_even_if_the_waiter_leaves() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let outbound = engine.system().outbound().unwrap();
    let ctx = Context::background();
    let target = Endpoint::Ip("127.0.0.1:9".parse().unwrap());
    let retained = outbound.dial_tcp(&ctx, &target).await.unwrap();
    assert_eq!(retained.state(), ConnState::Lazy);
    tokio::select! {
        biased;
        () = engine.abort() => {}
        () = std::future::ready(()) => {}
    }
    assert_eq!(retained.state(), ConnState::Closed);
    assert!(matches!(
        outbound.dial_tcp(&ctx, &target).await,
        Err(EngineError::Closed)
    ));
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Aborted);
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn abort_releases_the_dependencies_of_unopened_connections() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let outbound = engine
        .create_outbound(OutboundSpec::Resolve {
            resolver: engine.create_resolver(Arc::new(LocalResolver)).unwrap(),
            carrier: engine.system().outbound().unwrap(),
        })
        .unwrap();
    let ctx = Context::background();
    let target = Endpoint::domain("echo.test", 443);
    let tcp = outbound.dial_tcp(&ctx, &target).await.unwrap();
    let udp = outbound.dial_udp(&ctx, &target).await.unwrap();
    assert_eq!(tcp.state(), ConnState::Lazy);
    assert_eq!(udp.state(), ConnState::Lazy);
    outbound.abort().await;
    assert_eq!(engine.resource_count(), 0);
    assert_eq!(tcp.state(), ConnState::Closed);
    assert_eq!(udp.state(), ConnState::Closed);
}

#[tokio::test]
async fn last_owner_releases_captures_after_a_lazy_connection_finishes() {
    let (echo, task) = spawn_tcp_echo(b"").await;
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let ctx = Context::background();
    let resolver = engine.create_resolver(Arc::new(LocalResolver)).unwrap();
    let carrier = engine.system().outbound().unwrap();
    let outbound = engine
        .create_outbound(OutboundSpec::Resolve { resolver, carrier })
        .unwrap();
    let mut changes = engine.subscribe_lifecycle();
    let info = ResourceInfo {
        id: outbound.id().get(),
        kind: ResourceKind::Outbound,
        tier: ResourceTier::Service,
    };
    let selected = outbound.clone();
    drop(outbound);
    assert!(changes.is_empty());
    let mut conn = selected
        .dial_tcp(&ctx, &Endpoint::domain("echo.test", echo.port()))
        .await
        .unwrap();
    std::thread::spawn(move || drop(selected)).join().unwrap();
    assert_eq!(
        changes.try_recv().unwrap().change,
        LifecycleChange::Draining(info)
    );
    let snapshot = engine.lifecycle();
    assert!(
        snapshot
            .resources
            .iter()
            .any(|r| r.info == info && r.draining && r.active_work > 0)
    );
    assert_eq!(conn.state(), ConnState::Lazy);
    conn.establish(&ctx).await.unwrap();
    let mut io = conn.into_io(&ctx).await.unwrap();
    io.write_all(b"ok").await.unwrap();
    let mut buf = [0; 2];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");
    drop(io);
    assert_eq!(
        changes.try_recv().unwrap().change,
        LifecycleChange::Released(info)
    );
    assert_eq!(engine.resource_count(), 0);
    task.abort();
}

#[tokio::test]
async fn engine_drain_preserves_lazy_carrier_calls_but_rejects_new_dials() {
    let (echo, task) = spawn_tcp_echo(b"").await;
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let ctx = Context::background();
    let carrier = engine.system().outbound().unwrap();
    let resolver = engine.create_resolver(Arc::new(LocalResolver)).unwrap();
    let outbound = engine
        .create_outbound(OutboundSpec::Resolve {
            resolver,
            carrier: carrier.clone(),
        })
        .unwrap();
    let target = Endpoint::domain("echo.test", echo.port());
    let mut conn = outbound.dial_tcp(&ctx, &target).await.unwrap();
    let mut lifecycle = engine.subscribe_lifecycle();
    let carrier_closed = carrier.pool_invalidated();
    let outbound_closed = outbound.pool_invalidated();
    let drain = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain(None).await }
    });
    tokio::join!(carrier_closed, outbound_closed);
    let mut draining = Vec::new();
    for _ in 0..4 {
        match lifecycle.recv().await.unwrap().change {
            LifecycleChange::Draining(info) => draining.push(info.id),
            LifecycleChange::PhaseChanged(EnginePhase::Draining) => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(draining.contains(&outbound.id().get()));
    assert!(draining.contains(&carrier.id().get()));
    let snapshot = engine.lifecycle();
    assert!(snapshot.resources.iter().all(|r| r.draining));
    assert!(
        snapshot
            .resources
            .iter()
            .any(|r| r.info.id == outbound.id().get() && r.active_work > 0)
    );
    assert!(matches!(
        outbound.dial_tcp(&ctx, &target).await,
        Err(EngineError::Closed)
    ));
    conn.establish(&ctx).await.unwrap();
    drop(conn);
    assert_eq!(drain.await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
    task.abort();
}

#[tokio::test]
async fn abort_revokes_a_resolver_stream_even_if_the_sender_stays_open() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let resolver = engine.create_resolver(Arc::new(LocalResolver)).unwrap();
    let ctx = Context::background();
    let mut stream = resolver.resolve(&ctx, "echo.test");
    assert!(matches!(
        stream.next().await,
        Some(plumbd_core::ResolveEvent::Addresses(_))
    ));
    resolver.abort().await;
    tokio::select! {
        biased;
        event = stream.next() => assert!(event.is_none()),
        () = std::future::ready(()) => panic!("aborted resolution still waits for the sender"),
    }
    ctx.wait().await;
}

#[tokio::test]
async fn engine_drain_releases_idle_carrier_leases_in_custom_pools() {
    #[derive(Clone)]
    struct CachedDialer {
        idle: Arc<Mutex<Option<TcpConn>>>,
    }

    impl plumbd_core::ConnectionPool for CachedDialer {
        fn begin_drain(&self) {
            self.idle.lock().take();
        }

        fn reset_pools(&self) {
            self.idle.lock().take();
        }
    }

    impl AnyDialer for CachedDialer {
        fn connection_pool(&self) -> Option<Arc<dyn plumbd_core::ConnectionPool>> {
            Some(Arc::new(self.clone()))
        }

        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }
    }

    impl TcpDialer<SocketAddr> for CachedDialer {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _target: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async { self.idle.lock().take().ok_or(CoreError::Closed) })
        }
    }

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let mut builder = engine.ip_stack();
    let (_peer, device) = plumbd_ip::memory::pair(8);
    builder
        .attach(plumbd_engine::IpInterface::new("link", 1500, vec![device]))
        .unwrap();
    let stack = builder.start(Default::default()).unwrap();
    let ctx = Context::background();
    let mut pools = Vec::new();
    for carrier in [
        engine.system().outbound().unwrap(),
        stack.outbound().unwrap(),
    ] {
        let idle = carrier
            .dial_tcp(&ctx, &Endpoint::Ip("127.0.0.1:9".parse().unwrap()))
            .await
            .unwrap();
        let idle = Arc::new(Mutex::new(Some(idle)));
        let outbound = engine
            .create_outbound(OutboundSpec::Custom {
                dialer: Arc::new(CachedDialer { idle: idle.clone() }),
            })
            .unwrap();
        pools.push((outbound, idle));
    }
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
    assert!(pools.iter().all(|(_, idle)| idle.lock().is_none()));
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test]
async fn udp_replacement_keeps_the_existing_peer_and_routes_a_new_one() {
    let (first, first_task) = spawn_udp_echo(b"first:").await;
    let (second, second_task) = spawn_udp_echo(b"second:").await;
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let outbound = engine.system().outbound().unwrap();
    let server = |destination| {
        Server::new(
            Protocol::Raw {
                destination: Endpoint::Ip(destination),
                transports: Transports::Udp,
                udp_idle_timeout: None,
            },
            Relay::new(outbound.clone()),
        )
        .unwrap()
    };
    let udp = engine
        .system()
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let addr = udp.local_addr();
    let inbound = udp.into_inbound().unwrap();
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    async fn exchange(socket: &UdpSocket, addr: SocketAddr, expected: &[u8]) {
        socket.send_to(b"ping", addr).await.unwrap();
        let mut buf = [0; 32];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, addr);
        assert_eq!(&buf[..n], expected);
    }
    inbound.serve(server(first)).unwrap();
    exchange(&a, addr, b"first:ping").await;
    inbound.serve(server(second)).unwrap();
    exchange(&b, addr, b"second:ping").await;
    exchange(&a, addr, b"first:ping").await;
    inbound.drain(None).await;
    assert!(engine.sessions().is_empty());
    let _rebound = UdpSocket::bind(addr).await.unwrap();
    first_task.abort();
    second_task.abort();
}

struct TrackingPlatformHost {
    inner: DefaultPlatformHost,
    protected_sockets: AtomicUsize,
}

impl PlatformHost for TrackingPlatformHost {
    fn configure_socket(
        &self,
        socket: &socket2::Socket,
        hints: &SocketHints,
    ) -> plumbd_core::Result<()> {
        if hints.protect {
            self.protected_sockets.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.configure_socket(socket, hints)
    }
}

#[tokio::test]
async fn bound_sockets_request_protection_only_on_first_outbound_use() {
    let platform = Arc::new(TrackingPlatformHost {
        inner: DefaultPlatformHost,
        protected_sockets: AtomicUsize::new(0),
    });
    let engine = Engine::new(platform.clone());
    let system = engine.system();
    let local = "127.0.0.1:0".parse().unwrap();
    let listener = system.bind_tcp(local).unwrap().listen().unwrap();
    let mut events = engine.subscribe_lifecycle();
    let socket = system.bind_tcp(local).unwrap();
    let mut info = ResourceInfo {
        id: socket.id().get(),
        kind: ResourceKind::Socket,
        tier: ResourceTier::EntryPoint,
    };
    assert_eq!(
        events.try_recv().unwrap().change,
        LifecycleChange::Admitted(info)
    );
    let mut conn = socket.prepare_connect(listener.local_addr()).unwrap();
    info.tier = ResourceTier::Service;
    assert_eq!(
        events.try_recv().unwrap().change,
        LifecycleChange::Draining(info)
    );
    assert!(
        engine
            .lifecycle()
            .resources
            .iter()
            .any(|r| r.info == info && r.draining && r.active_work > 0)
    );
    let udp = system.bind_udp(local).unwrap();
    let receiver = system.bind_udp(local).unwrap();
    assert_eq!(platform.protected_sockets.load(Ordering::SeqCst), 0);

    let ctx = Context::background();
    conn.establish(&ctx).await.unwrap();
    let _accepted = listener.accept().await.unwrap();
    assert_eq!(platform.protected_sockets.load(Ordering::SeqCst), 1);
    for i in [1, 2] {
        udp.send_to(&[i], receiver.local_addr()).await.unwrap();
        let mut buf = [0];
        assert_eq!(
            receiver.recv_from(&mut buf).await.unwrap(),
            (1, udp.local_addr())
        );
        assert_eq!(buf, [i]);
        assert_eq!(platform.protected_sockets.load(Ordering::SeqCst), 2);
    }
    engine.abort().await;
}

#[tokio::test]
async fn lifecycle_lag_reconciles_without_replaying_stale_registrations() {
    use tokio::sync::broadcast::error::TryRecvError;
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let sessions = engine.subscribe_events();
    let mut slow = engine.subscribe_lifecycle();
    let mut fast = engine.subscribe_lifecycle();
    for _ in 0..300 {
        let handle = engine.system().outbound().unwrap();
        let info = ResourceInfo {
            id: handle.id().get(),
            kind: ResourceKind::Outbound,
            tier: ResourceTier::Service,
        };
        drop(handle);
        for change in [
            LifecycleChange::Admitted(info),
            LifecycleChange::Draining(info),
            LifecycleChange::Released(info),
        ] {
            assert_eq!(fast.try_recv().unwrap().change, change);
        }
    }
    let live = engine.system().outbound().unwrap();
    let Err(TryRecvError::Lagged(skipped)) = slow.try_recv() else {
        panic!("expected overflow")
    };
    let snapshot = engine.lifecycle();
    assert_eq!(snapshot.events_skipped, skipped);
    assert_eq!(snapshot.resources.len(), 1);
    let info = snapshot.resources[0].info;
    assert_eq!(info.id, live.id().get());
    assert!(!snapshot.resources[0].draining);
    assert!(sessions.is_empty());
    assert_eq!(engine.metrics().events_skipped, 0);
    while !slow.is_empty() {
        assert!(slow.try_recv().unwrap().revision <= snapshot.revision);
    }
    live.abort().await;
    assert_eq!(slow.try_recv().unwrap().revision, snapshot.revision + 1);
    assert_eq!(
        slow.try_recv().unwrap().change,
        LifecycleChange::Released(info)
    );
    assert!(engine.lifecycle().resources.is_empty());
}

#[tokio::test]
async fn dropping_engine_closes_lifecycle_with_retained_handles() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let mut events = engine.subscribe_lifecycle();
    let handle = engine.system().outbound().unwrap();
    drop(engine);
    let LifecycleChange::Admitted(info) = events.try_recv().unwrap().change else {
        panic!()
    };
    assert_eq!(info.id, handle.id().get());
    assert_eq!(
        events.try_recv().unwrap().change,
        LifecycleChange::Draining(info)
    );
    assert_eq!(
        events.try_recv().unwrap().change,
        LifecycleChange::Released(info)
    );
    assert_eq!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Closed)
    );
}
