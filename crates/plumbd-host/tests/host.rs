#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert expected results with unwrap"
)]

use plumbd_core::{
    CancelCause, DefaultPlatformHost, Endpoint, PlatformHost, ShutdownOutcome, SocketHints,
};
use plumbd_engine::{EnginePhase, Forward, Protocol, Server, Transports};
use plumbd_host::{EngineLauncher, HostConfig, HostError, HostRuntime, SetupFuture, ShutdownHook};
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
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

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
    let engine = plumbd_engine::Engine::new(platform.clone());
    let system = engine.system();
    let local = "127.0.0.1:0".parse().unwrap();
    let listener = system.bind_tcp(local).await.unwrap().listen().unwrap();
    let mut conn = system
        .bind_tcp(local)
        .await
        .unwrap()
        .prepare_connect(listener.local_addr())
        .unwrap();
    let udp = system.bind_udp(local).await.unwrap();
    let receiver = system.bind_udp(local).await.unwrap();
    assert_eq!(platform.protected_sockets.load(Ordering::SeqCst), 0);

    let (ctx, _cancel) = plumbd_core::Context::root();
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

struct TestLauncher {
    target: SocketAddr,
    bound: Arc<OnceLock<SocketAddr>>,
    shutdown_count: Arc<AtomicUsize>,
}

impl TestLauncher {
    fn new(
        target: SocketAddr,
        bound: Arc<OnceLock<SocketAddr>>,
        shutdown_count: Arc<AtomicUsize>,
    ) -> Arc<Self> {
        Arc::new(Self {
            target,
            bound,
            shutdown_count,
        })
    }
}

impl EngineLauncher for TestLauncher {
    fn setup(&self, _ctx: plumbd_core::Context, engine: Arc<plumbd_engine::Engine>) -> SetupFuture {
        let target = self.target;
        let bound = self.bound.clone();
        let shutdown_count = self.shutdown_count.clone();
        Box::pin(async move {
            let outbound = engine.system().outbound()?;

            let server = Server::new(
                Protocol::Direct {
                    destination: Endpoint::Ip(target),
                    transports: Transports::Tcp,
                    udp_idle_timeout: None,
                },
                Forward::new(outbound),
            )?;
            let inbound = engine
                .system()
                .listen("127.0.0.1:0".parse().unwrap(), server)
                .await?;
            let addr = inbound.local_addr()?;
            let _ = bound.set(addr);

            let hook: ShutdownHook = Box::new(move |_hook_ctx| {
                Box::pin(async move {
                    drop(inbound);
                    shutdown_count.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            });
            Ok(plumbd_host::Lifetime::Native(hook))
        })
    }
}

async fn spawn_tagged_echo(tag: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let mut out = Vec::from(tag);
                    out.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&out).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn host_serial_restart_preserves_platform_host_and_drains_old_engine() {
    let (target_a, task_a) = spawn_tagged_echo(b"v1:").await;
    let (target_b, task_b) = spawn_tagged_echo(b"v2:").await;

    let platform = Arc::new(TrackingPlatformHost {
        inner: DefaultPlatformHost,
        protected_sockets: AtomicUsize::new(0),
    });
    let host = HostRuntime::new(
        platform.clone(),
        HostConfig {
            shutdown_timeout: Duration::from_secs(5),
        },
    );

    let shutdown_count = Arc::new(AtomicUsize::new(0));
    let bound_a = Arc::new(OnceLock::new());
    let launcher_a = TestLauncher::new(target_a, bound_a.clone(), shutdown_count.clone());

    let _engine_a = host.start(launcher_a).await.unwrap();
    let mut s1 = TcpStream::connect(*bound_a.get().unwrap()).await.unwrap();
    s1.write_all(b"hi").await.unwrap();
    s1.shutdown().await.unwrap();
    let mut resp = Vec::new();
    s1.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"v1:hi");
    drop(s1);
    assert_eq!(platform.protected_sockets.load(Ordering::SeqCst), 1);

    let bound_b = Arc::new(OnceLock::new());
    let launcher_b = TestLauncher::new(target_b, bound_b.clone(), shutdown_count.clone());
    let (prev_outcome, _engine_b) = host.restart(launcher_b).await.unwrap();
    assert_eq!(prev_outcome, Some(ShutdownOutcome::Drained));
    assert_eq!(shutdown_count.load(Ordering::SeqCst), 1);

    let mut s2 = TcpStream::connect(*bound_b.get().unwrap()).await.unwrap();
    s2.write_all(b"hi").await.unwrap();
    s2.shutdown().await.unwrap();
    let mut resp2 = Vec::new();
    s2.read_to_end(&mut resp2).await.unwrap();
    assert_eq!(resp2, b"v2:hi");
    drop(s2);
    assert_eq!(platform.protected_sockets.load(Ordering::SeqCst), 2);

    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(shutdown_count.load(Ordering::SeqCst), 2);

    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn cancelled_stop_preserves_single_engine_invariant_and_panicking_hook_recovers() {
    let host = Arc::new(HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_secs(5),
        },
    ));

    let (hook_entered_tx, hook_entered_rx) = oneshot::channel();
    let (hook_release_tx, hook_release_rx) = oneshot::channel();

    struct HookLauncher {
        host: Arc<HostRuntime>,
        entered: std::sync::Mutex<Option<oneshot::Sender<()>>>,
        release: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
        panic_in_hook: bool,
    }
    impl EngineLauncher for HookLauncher {
        fn setup(
            &self,
            _ctx: plumbd_core::Context,
            _engine: Arc<plumbd_engine::Engine>,
        ) -> SetupFuture {
            let host = self.host.clone();
            let entered = self.entered.lock().unwrap().take();
            let release = self.release.lock().unwrap().take();
            let panic_in_hook = self.panic_in_hook;
            Box::pin(async move {
                let hook: ShutdownHook = Box::new(move |_hook_ctx| {
                    Box::pin(async move {
                        assert!(host.active_engine().is_some());
                        if let Some(tx) = entered {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release {
                            let _ = rx.await;
                        }
                        if panic_in_hook {
                            panic!("shutdown hook exploded");
                        }
                        Ok(())
                    })
                });
                Ok(plumbd_host::Lifetime::Native(hook))
            })
        }
    }

    let launcher1 = Arc::new(HookLauncher {
        host: host.clone(),
        entered: std::sync::Mutex::new(Some(hook_entered_tx)),
        release: std::sync::Mutex::new(Some(hook_release_rx)),
        panic_in_hook: false,
    });
    let engine1 = host.start(launcher1).await.unwrap();

    let stop_fut = tokio::spawn({
        let host = host.clone();
        async move { host.stop().await }
    });
    hook_entered_rx.await.unwrap();
    stop_fut.abort();
    let _ = stop_fut.await;

    let launcher2 = Arc::new(HookLauncher {
        host: host.clone(),
        entered: std::sync::Mutex::new(None),
        release: std::sync::Mutex::new(None),
        panic_in_hook: true,
    });
    assert!(matches!(
        host.start(launcher2.clone()).await,
        Err(HostError::AlreadyRunning)
    ));

    hook_release_tx.send(()).unwrap();
    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(engine1.engine.phase(), EnginePhase::Stopped);

    // A panicking shutdown hook must return Err(Shutdown), abort the engine, and reset to Idle.
    let engine2 = host.start(launcher2).await.unwrap();
    assert!(matches!(host.stop().await, Err(HostError::Shutdown(_))));
    assert_eq!(engine2.engine.phase(), EnginePhase::Stopped);

    let launcher3 = Arc::new(HookLauncher {
        host: host.clone(),
        entered: std::sync::Mutex::new(None),
        release: std::sync::Mutex::new(None),
        panic_in_hook: false,
    });
    let _engine3 = host.start(launcher3).await.unwrap();
    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
}

#[tokio::test]
async fn cancelled_start_releases_bound_listener_before_returning_to_idle() {
    let host = Arc::new(HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_millis(50),
        },
    ));

    let (bound_tx, bound_rx) = oneshot::channel();
    struct Bound {
        addr: SocketAddr,
        pending: plumbd_core::WorkGuard,
        phase: tokio::sync::watch::Receiver<EnginePhase>,
    }
    struct PartialLauncher {
        listen: SocketAddr,
        bound_tx: std::sync::Mutex<Option<oneshot::Sender<Bound>>>,
        stall_after_bind: bool,
    }
    impl EngineLauncher for PartialLauncher {
        fn setup(
            &self,
            ctx: plumbd_core::Context,
            engine: Arc<plumbd_engine::Engine>,
        ) -> SetupFuture {
            let listen = self.listen;
            let bound_tx = self.bound_tx.lock().unwrap().take();
            let stall = self.stall_after_bind;
            Box::pin(async move {
                let system = engine.system().outbound()?;
                let server = Server::new(
                    Protocol::Direct {
                        destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
                        transports: Transports::Tcp,
                        udp_idle_timeout: None,
                    },
                    Forward::new(system),
                )?;
                let inbound = engine.system().listen(listen, server).await?;
                let addr = inbound.local_addr()?;
                if let Some(tx) = bound_tx {
                    let _ = tx.send(Bound {
                        addr,
                        pending: ctx.track().unwrap(),
                        phase: engine.phase_subscribe(),
                    });
                }
                if stall {
                    std::future::pending::<()>().await;
                }
                Ok(plumbd_host::hold_until_shutdown(inbound))
            })
        }
    }

    let partial = Arc::new(PartialLauncher {
        listen: "127.0.0.1:0".parse().unwrap(),
        bound_tx: std::sync::Mutex::new(Some(bound_tx)),
        stall_after_bind: true,
    });
    let start_task = tokio::spawn({
        let host = host.clone();
        async move { host.start(partial).await }
    });
    // Model a blocking operation that outlives the aborted setup task.
    let Bound {
        addr: bound_addr,
        pending,
        mut phase,
    } = bound_rx.await.unwrap();
    start_task.abort();
    let _ = start_task.await;

    phase
        .wait_for(|p| *p == EnginePhase::Stopped)
        .await
        .unwrap();
    tokio::select! {
        biased;
        () = host.wait_idle() => panic!("host became idle with startup work outstanding"),
        () = std::future::ready(()) => {}
    }
    drop(pending);
    host.wait_idle().await;
    let replacement = Arc::new(PartialLauncher {
        listen: bound_addr,
        bound_tx: std::sync::Mutex::new(None),
        stall_after_bind: false,
    });
    let _instance = host.start(replacement).await.unwrap();
    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
}

#[tokio::test]
async fn panicking_launcher_setup_resets_host_to_idle() {
    let host = HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_secs(5),
        },
    );

    struct PanickingLauncher;
    impl EngineLauncher for PanickingLauncher {
        fn setup(
            &self,
            _ctx: plumbd_core::Context,
            _engine: Arc<plumbd_engine::Engine>,
        ) -> SetupFuture {
            Box::pin(async move {
                panic!("setup boom");
            })
        }
    }

    assert!(matches!(
        host.start(Arc::new(PanickingLauncher)).await,
        Err(HostError::Startup(_))
    ));

    // Host must recover to Idle so a subsequent healthy launcher starts cleanly.
    let (target, task) = spawn_tagged_echo(b"ok:").await;
    let bound = Arc::new(OnceLock::new());
    let shutdown_count = Arc::new(AtomicUsize::new(0));
    let _instance = host
        .start(TestLauncher::new(target, bound, shutdown_count))
        .await
        .unwrap();
    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    task.abort();
}

#[tokio::test]
async fn cancelled_start_runs_completed_setup_hook_and_timed_out_hook_joins_before_idle() {
    use std::sync::atomic::AtomicBool;

    // 1. Setup completes with a shutdown hook right as startup is cancelled:
    //    the host must still execute the hook before returning to Idle.
    let host = Arc::new(HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_secs(5),
        },
    ));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let hook_ran = Arc::new(AtomicBool::new(false));
    let setup_returned = Arc::new(AtomicBool::new(false));

    struct RaceCancelLauncher {
        entered: std::sync::Mutex<Option<oneshot::Sender<()>>>,
        release: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
        setup_returned: Arc<AtomicBool>,
        hook_ran: Arc<AtomicBool>,
    }
    impl EngineLauncher for RaceCancelLauncher {
        fn setup(
            &self,
            _ctx: plumbd_core::Context,
            _engine: Arc<plumbd_engine::Engine>,
        ) -> SetupFuture {
            let entered = self.entered.lock().unwrap().take();
            let release = self.release.lock().unwrap().take();
            let setup_returned = self.setup_returned.clone();
            let hook_ran = self.hook_ran.clone();
            Box::pin(async move {
                if let Some(tx) = entered {
                    let _ = tx.send(());
                }
                if let Some(rx) = release {
                    let _ = rx.await;
                }
                let hook: ShutdownHook = Box::new(move |_hook_ctx| {
                    Box::pin(async move {
                        hook_ran.store(true, Ordering::SeqCst);
                        Ok(())
                    })
                });
                setup_returned.store(true, Ordering::SeqCst);
                Ok(plumbd_host::Lifetime::Native(hook))
            })
        }
    }

    let start_task = tokio::spawn({
        let host = host.clone();
        let launcher = Arc::new(RaceCancelLauncher {
            entered: std::sync::Mutex::new(Some(entered_tx)),
            release: std::sync::Mutex::new(Some(release_rx)),
            setup_returned: setup_returned.clone(),
            hook_ran: hook_ran.clone(),
        });
        async move { host.start(launcher).await }
    });
    entered_rx.await.unwrap();
    // Queue setup completion right before aborting start_task so setup_task
    // can return the hook while dropping start_task cancels its context.
    release_tx.send(()).unwrap();
    start_task.abort();
    let _ = start_task.await;
    host.wait_idle().await;
    if host.active_engine().is_some() {
        assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    }
    if setup_returned.load(Ordering::SeqCst) {
        assert!(
            hook_ran.load(Ordering::SeqCst),
            "completed setup hook must run even when startup is cancelled"
        );
    }

    // 2. A shutdown hook that exceeds shutdown_timeout must be aborted AND joined
    //    (its owned resources dropped) before stop() returns and Idle is published.
    let short_host = HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_millis(20),
        },
    );
    let hook_dropped = Arc::new(AtomicBool::new(false));
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    struct HangingHookLauncher {
        dropped: Arc<AtomicBool>,
    }
    impl EngineLauncher for HangingHookLauncher {
        fn setup(
            &self,
            _ctx: plumbd_core::Context,
            _engine: Arc<plumbd_engine::Engine>,
        ) -> SetupFuture {
            let dropped = self.dropped.clone();
            Box::pin(async move {
                let hook: ShutdownHook = Box::new(move |_hook_ctx| {
                    Box::pin(async move {
                        let _guard = DropFlag(dropped);
                        std::future::pending::<()>().await;
                        Ok(())
                    })
                });
                Ok(plumbd_host::Lifetime::Native(hook))
            })
        }
    }

    let _instance = short_host
        .start(Arc::new(HangingHookLauncher {
            dropped: hook_dropped.clone(),
        }))
        .await
        .unwrap();
    assert_eq!(short_host.stop().await.unwrap(), ShutdownOutcome::Aborted);
    assert!(
        hook_dropped.load(Ordering::SeqCst),
        "aborted shutdown hook must be joined and dropped before stop returns"
    );

    // 3. A cooperative shutdown hook receives CancelCause::Aborted on its Context
    //    when shutdown_timeout expires and finishes joining its background task
    //    before stop() returns and Idle is published.
    let bg_joined = Arc::new(AtomicBool::new(false));
    struct CooperativeHookLauncher {
        bg_joined: Arc<AtomicBool>,
    }
    impl EngineLauncher for CooperativeHookLauncher {
        fn setup(
            &self,
            _ctx: plumbd_core::Context,
            _engine: Arc<plumbd_engine::Engine>,
        ) -> SetupFuture {
            let bg_joined = self.bg_joined.clone();
            Box::pin(async move {
                let (cancel_bg_tx, cancel_bg_rx) = oneshot::channel();
                let bg_done = bg_joined.clone();
                let bg = tokio::spawn(async move {
                    let _ = cancel_bg_rx.await;
                    bg_done.store(true, Ordering::SeqCst);
                });
                let hook: ShutdownHook = Box::new(move |hook_ctx| {
                    Box::pin(async move {
                        hook_ctx.cancelled().await;
                        assert_eq!(hook_ctx.cause(), Some(CancelCause::Aborted));
                        let _ = cancel_bg_tx.send(());
                        let _ = bg.await;
                        Ok(())
                    })
                });
                Ok(plumbd_host::Lifetime::Native(hook))
            })
        }
    }

    let _instance = short_host
        .start(Arc::new(CooperativeHookLauncher {
            bg_joined: bg_joined.clone(),
        }))
        .await
        .unwrap();
    assert_eq!(short_host.stop().await.unwrap(), ShutdownOutcome::Aborted);
    assert!(
        bg_joined.load(Ordering::SeqCst),
        "cooperative hook must finish tearing down background work before Idle"
    );

    // 4. Calling `HostRuntime::abort` while a graceful `stop()` is blocked in a
    //    shutdown hook escalates immediately without waiting for `shutdown_timeout`.
    let long_host = Arc::new(HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_secs(30),
        },
    ));
    let (hook_started_tx, hook_started_rx) = oneshot::channel();
    let escalated = Arc::new(AtomicBool::new(false));
    struct EscalateLauncher {
        started: std::sync::Mutex<Option<oneshot::Sender<()>>>,
        escalated: Arc<AtomicBool>,
    }
    impl EngineLauncher for EscalateLauncher {
        fn setup(
            &self,
            _ctx: plumbd_core::Context,
            _engine: Arc<plumbd_engine::Engine>,
        ) -> SetupFuture {
            let started = self.started.lock().unwrap().take();
            let escalated = self.escalated.clone();
            Box::pin(async move {
                let hook: ShutdownHook = Box::new(move |hook_ctx| {
                    Box::pin(async move {
                        if let Some(tx) = started {
                            let _ = tx.send(());
                        }
                        hook_ctx.cancelled().await;
                        escalated.store(true, Ordering::SeqCst);
                        Ok(())
                    })
                });
                Ok(plumbd_host::Lifetime::Native(hook))
            })
        }
    }

    let _instance = long_host
        .start(Arc::new(EscalateLauncher {
            started: std::sync::Mutex::new(Some(hook_started_tx)),
            escalated: escalated.clone(),
        }))
        .await
        .unwrap();
    let stop_task = tokio::spawn({
        let host = long_host.clone();
        async move { host.stop().await }
    });
    hook_started_rx.await.unwrap();
    let abort_outcome = tokio::time::timeout(Duration::from_secs(2), long_host.abort())
        .await
        .expect("host.abort() must escalate immediately without waiting for 30s timeout")
        .unwrap();
    assert_eq!(abort_outcome, ShutdownOutcome::Aborted);
    assert_eq!(stop_task.await.unwrap().unwrap(), ShutdownOutcome::Aborted);
    assert!(escalated.load(Ordering::SeqCst));

    // 5. An external engine abort must run and cancel the hook without a host stop.
    let (post_abort_started_tx, post_abort_started_rx) = oneshot::channel();
    let post_abort_escalated = Arc::new(AtomicBool::new(false));
    let instance = long_host
        .start(Arc::new(EscalateLauncher {
            started: std::sync::Mutex::new(Some(post_abort_started_tx)),
            escalated: post_abort_escalated.clone(),
        }))
        .await
        .unwrap();
    instance.engine.abort().await;
    post_abort_started_rx.await.unwrap();
    assert_eq!(instance.wait().await.unwrap(), ShutdownOutcome::Aborted);
    assert!(long_host.active_engine().is_none());
    assert!(post_abort_escalated.load(Ordering::SeqCst));
}
