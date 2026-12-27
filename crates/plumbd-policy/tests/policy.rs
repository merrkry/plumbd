#![cfg(feature = "cranelift")]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests assert expected results with unwrap/expect"
)]

mod common;

use common::{read_http_request_head_and_body, spawn_tagged_echo, write_http_response};
use plumbd_core::{Context, DefaultPlatformHost, ShutdownOutcome};
use plumbd_engine::EnginePhase;
use plumbd_policy::{
    PolicyError, PolicyInstanceConfig, PolicyRuntime, PolicyRuntimeConfig, PolicySession,
    PolicySource, PrecompiledComponent, PreopenedDir,
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Barrier, Mutex, mpsc, oneshot},
};

const STOP_TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

fn test_policy_wasm() -> Vec<u8> {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let status = Command::new("cargo")
            .args([
                "build",
                "--manifest-path",
                "guests/Cargo.toml",
                "--target",
                "wasm32-wasip3",
                "--locked",
                "-p",
                "plumbd-test-policy",
            ])
            .current_dir(root)
            .status()
            .expect("failed to invoke cargo for wasm32-wasip3 guest");
        assert!(status.success(), "building plumbd-test-policy failed");
        let wasm_path: PathBuf =
            root.join("guests/target/wasm32-wasip3/debug/plumbd_test_policy.wasm");
        std::fs::read(&wasm_path).expect("read compiled plumbd_test_policy.wasm")
    })
    .clone()
}

fn shared_runtime() -> &'static PolicyRuntime {
    static RUNTIME: OnceLock<PolicyRuntime> = OnceLock::new();
    RUNTIME.get_or_init(|| PolicyRuntime::new(PolicyRuntimeConfig::default()).unwrap())
}

fn no_direct_network_runtime() -> &'static PolicyRuntime {
    static RUNTIME: OnceLock<PolicyRuntime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        PolicyRuntime::new(PolicyRuntimeConfig {
            allow_direct_network: false,
            ..Default::default()
        })
        .unwrap()
    })
}

async fn precompiled_component() -> PrecompiledComponent {
    tokio::task::spawn_blocking(|| {
        static COMPONENT: OnceLock<PrecompiledComponent> = OnceLock::new();
        COMPONENT
            .get_or_init(|| shared_runtime().precompile(&test_policy_wasm()).unwrap())
            .clone()
    })
    .await
    .unwrap()
}

async fn start_policy(env: Vec<(String, String)>) -> PolicySession {
    start_policy_with(
        Arc::new(DefaultPlatformHost),
        PolicyInstanceConfig {
            env,
            ..Default::default()
        },
    )
    .await
}

async fn start_policy_with(
    platform: Arc<dyn plumbd_core::PlatformHost>,
    config: PolicyInstanceConfig,
) -> PolicySession {
    let component = precompiled_component().await;
    shared_runtime()
        .start(
            Context::background(),
            platform,
            PolicySource::Precompiled(component),
            config,
        )
        .await
        .unwrap()
}

/// Spawns a tiny HTTP/1.1 server capturing every `(path, body)` request and
/// returning `ok:<path>` with 200 OK.
async fn spawn_control_http_server() -> (
    SocketAddr,
    mpsc::UnboundedReceiver<(String, Vec<u8>)>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let (_method, path, body) = read_http_request_head_and_body(&mut stream).await;
                let resp = format!("ok:{path}");
                let _ = tx.send((path, body));
                write_http_response(&mut stream, resp.as_bytes()).await;
            });
        }
    });
    (addr, rx, handle)
}

#[tokio::test(flavor = "current_thread")]
async fn wasi_policy_http_interception_tcp_connect_forwarding_and_events() {
    let (target_addr, target_task) = spawn_tagged_echo(b"wasi:").await;
    let (tcp_echo_addr, tcp_echo_task) = spawn_tagged_echo(b"").await;
    let (http_addr, mut http_rx, http_task) = spawn_control_http_server().await;

    let runtime = PolicyRuntime::new(PolicyRuntimeConfig::default()).unwrap();

    let instance = runtime
        .start(
            Context::background(),
            Arc::new(DefaultPlatformHost),
            PolicySource::Bytes(test_policy_wasm()),
            PolicyInstanceConfig {
                env: vec![
                    ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
                    ("PLUMBD_TARGET".into(), target_addr.to_string()),
                    ("PLUMBD_HTTP_AUTHORITY".into(), http_addr.to_string()),
                    ("PLUMBD_REPORT_AUTHORITY".into(), http_addr.to_string()),
                    ("PLUMBD_TCP_ECHO".into(), tcp_echo_addr.to_string()),
                    ("PLUMBD_WATCH_EVENTS".into(), "1".into()),
                ],
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Collect the HTTP requests made during setup:
    // - `/should-fail` must NEVER reach the server (blocked with ConfigurationError).
    // - `/via-default` and `/via-explicit` must arrive.
    // - `/inbound` carries the bound ephemeral inbound address.
    let mut seen_default = false;
    let mut seen_explicit = false;
    let mut listen_addr: Option<SocketAddr> = None;
    for _ in 0..3 {
        let (path, body) = tokio::time::timeout(Duration::from_secs(5), http_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            path, "/should-fail",
            "wasi:http request without default outbound must never reach network"
        );
        match path.as_str() {
            "/via-default" => seen_default = true,
            "/via-explicit" => seen_explicit = true,
            "/inbound" => {
                listen_addr = Some(String::from_utf8(body).unwrap().parse().unwrap());
            }
            other => panic!("unexpected setup HTTP path: {other}"),
        }
    }
    assert!(seen_default && seen_explicit);
    let listen_addr = listen_addr.expect("policy did not report listen address");

    // Relay a TCP session through the WASI policy inbound -> outbound.
    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    client.write_all(b"hello").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"wasi:hello");
    drop(client);

    let mut paths = Vec::new();
    for _ in 0..3 {
        let (path, _) = tokio::time::timeout(Duration::from_secs(5), http_rx.recv())
            .await
            .unwrap()
            .unwrap();
        paths.push(path);
    }
    let id = paths[0].strip_prefix("/event/opened/").unwrap();
    assert_eq!(paths[1], format!("/event/decided/{id}/1/1"));
    assert_eq!(paths[2], format!("/event/closed/{id}"));
    let stats = instance.dispatch_statistics();
    assert_eq!(
        (stats.started, stats.queued, stats.delivered, stats.replies),
        (1, 1, 1, 1)
    );
    assert_eq!(
        (stats.batches, stats.largest_batch, stats.cancelled),
        (1, 1, 0)
    );
    let metrics = instance.engine().metrics();
    assert_eq!(
        (metrics.traffic.tx_bytes, metrics.traffic.rx_bytes),
        (5, 10)
    );

    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    target_task.abort();
    tcp_echo_task.abort();
    http_task.abort();
}

#[tokio::test]
async fn wasi_policy_switches_outbound_only_after_upstream_reset() {
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = primary.local_addr().unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (report, mut reports, task) = spawn_control_http_server().await;
    let instance = start_policy(vec![
        ("PLUMBD_TARGET".into(), target.to_string()),
        (
            "PLUMBD_BACKUP_HTTP".into(),
            backup.local_addr().unwrap().to_string(),
        ),
        ("PLUMBD_REPORT_AUTHORITY".into(), report.to_string()),
        ("PLUMBD_WATCH_EVENTS".into(), "1".into()),
    ])
    .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        let (path, body) = reports.recv().await.unwrap();
        assert_eq!(path, "/inbound");
        let listen: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();
        // Wait for the guest to process each close before opening the next session.
        let mut closed = async |reason: &str| {
            for event in ["opened", "decided"] {
                let (path, _) = reports.recv().await.unwrap();
                assert!(path.starts_with(&format!("/event/{event}/")), "{path}");
            }
            assert_eq!(
                reports.recv().await.unwrap().0,
                format!("/event/closed/{reason}")
            );
        };
        for reset_client in [true, false] {
            let mut client = TcpStream::connect(listen).await.unwrap();
            client.write_u8(42).await.unwrap();
            let (mut peer, _) = tokio::select! {
                result = primary.accept() => result.unwrap(),
                _ = backup.accept() => panic!("backup selected before upstream reset"),
            };
            assert_eq!(peer.read_u8().await.unwrap(), 42);
            if reset_client {
                client.set_zero_linger().unwrap();
                drop(client);
                closed("client-reset/1/0").await;
            } else {
                peer.set_zero_linger().unwrap();
                drop(peer);
                closed("upstream-reset/1/0").await;
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            }
        }

        let mut client = TcpStream::connect(listen).await.unwrap();
        let (mut proxy, _) = tokio::select! {
            result = backup.accept() => result.unwrap(),
            _ = primary.accept() => panic!("primary reused after upstream reset"),
        };
        let (method, authority, _) = read_http_request_head_and_body(&mut proxy).await;
        assert_eq!(
            (method.as_str(), authority),
            ("CONNECT", target.to_string())
        );
        proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        client.write_u8(7).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(proxy.read_u8().await.unwrap(), 7);
        proxy.write_u8(8).await.unwrap();
        proxy.shutdown().await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 8);
        closed("completed/1/1").await;
    })
    .await
    .unwrap();
    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    task.abort();
}

#[tokio::test]
async fn wasi_policy_executes_concurrent_async_routes() {
    let (target_addr, target_task) = spawn_tagged_echo(b"conc:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;

    // Barrier HTTP server: holds the first `/route-barrier/*` request until a
    // second concurrent request arrives simultaneously.
    let barrier = Arc::new(Barrier::new(2));
    let barrier_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let barrier_addr = barrier_listener.local_addr().unwrap();
    let barrier_task = tokio::spawn({
        let barrier = barrier.clone();
        async move {
            while let Ok((mut stream, _)) = barrier_listener.accept().await {
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    let (_method, _path, _body) =
                        read_http_request_head_and_body(&mut stream).await;
                    barrier.wait().await;
                    write_http_response(&mut stream, b"go").await;
                });
            }
        }
    });

    let instance = start_policy(vec![
        ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
        ("PLUMBD_TARGET".into(), target_addr.to_string()),
        ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
        (
            "PLUMBD_CONCURRENT_HTTP_AUTHORITY".into(),
            barrier_addr.to_string(),
        ),
    ])
    .await;
    let (path, body) = report_rx.recv().await.unwrap();
    assert_eq!(path, "/inbound");
    let listen_addr: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();

    // Open two connections concurrently; neither can complete routing unless both
    // guest route handlers execute concurrently inside WASI 0.3.
    let call_one = |msg: &'static [u8]| async move {
        let mut s = TcpStream::connect(listen_addr).await.unwrap();
        s.write_all(msg).await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        out
    };

    let (r1, r2) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(call_one(b"one"), call_one(b"two"))
    })
    .await
    .expect("concurrent WASI 0.3 route handlers must not serialize or deadlock");

    assert_eq!(r1, b"conc:one");
    assert_eq!(r2, b"conc:two");

    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    target_task.abort();
    report_task.abort();
    barrier_task.abort();
}

#[tokio::test]
async fn wasi_policy_outbound_replacement_and_serial_restart_with_precompiled() {
    // Target 1 holds its first connection open until explicitly released, proving
    // make-before-break replacement drains old outbound while active traffic finishes.
    let (hold_entered_tx, hold_entered_rx) = oneshot::channel::<()>();
    let (hold_release_tx, hold_release_rx) = oneshot::channel::<()>();
    let hold_entered = Arc::new(Mutex::new(Some(hold_entered_tx)));
    let hold_release = Arc::new(Mutex::new(Some(hold_release_rx)));

    let target1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target1_addr = target1_listener.local_addr().unwrap();
    let target1_task = tokio::spawn({
        let hold_entered = hold_entered.clone();
        let hold_release = hold_release.clone();
        async move {
            while let Ok((mut stream, _)) = target1_listener.accept().await {
                let entered = hold_entered.lock().await.take();
                let release = hold_release.lock().await.take();
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = stream.read(&mut buf).await.unwrap();
                    if let Some(tx) = entered {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release {
                        let _ = rx.await;
                    }
                    let mut out = b"t1:".to_vec();
                    out.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&out).await;
                    let _ = stream.shutdown().await;
                });
            }
        }
    });

    let (target2_addr, target2_task) = spawn_tagged_echo(b"t2:").await;
    let (target3_addr, target3_task) = spawn_tagged_echo(b"t3:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;

    let precompiled = precompiled_component().await;

    let instance = start_policy(vec![
        ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
        ("PLUMBD_TARGET".into(), target1_addr.to_string()),
        ("PLUMBD_TARGET_2".into(), target2_addr.to_string()),
        ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
        ("PLUMBD_SWAP_ON_SECOND_ROUTE".into(), "1".into()),
    ])
    .await;
    let (_, body) = report_rx.recv().await.unwrap();
    let listen1: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();

    // Connection 1 stays open on outbound 1 -> target 1.
    let mut c1 = TcpStream::connect(listen1).await.unwrap();
    c1.write_all(b"first").await.unwrap();
    c1.shutdown().await.unwrap();
    hold_entered_rx.await.unwrap();

    // Connection 2 triggers outbound replacement in the guest; the drain waits
    // for connection 1 to finish before resolving, then routes connection 2 to target 2.
    let c2_task = tokio::spawn(async move {
        let mut c2 = TcpStream::connect(listen1).await.unwrap();
        c2.write_all(b"second").await.unwrap();
        c2.shutdown().await.unwrap();
        let mut resp = Vec::new();
        c2.read_to_end(&mut resp).await.unwrap();
        resp
    });

    // Release connection 1 so outbound 1 drains cleanly.
    hold_release_tx.send(()).unwrap();
    let mut resp1 = Vec::new();
    c1.read_to_end(&mut resp1).await.unwrap();
    assert_eq!(resp1, b"t1:first");
    drop(c1);

    let resp2 = tokio::time::timeout(Duration::from_secs(5), c2_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp2, b"t2:second");

    // Serial restart switching to a precompiled `.cwasm` component pointing at target 3.
    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    let instance = shared_runtime()
        .start(
            Context::background(),
            Arc::new(DefaultPlatformHost),
            PolicySource::Precompiled(precompiled),
            PolicyInstanceConfig {
                env: vec![
                    ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
                    ("PLUMBD_TARGET".into(), target3_addr.to_string()),
                    ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
                ],
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (_, body2) = report_rx.recv().await.unwrap();
    let listen2: SocketAddr = String::from_utf8(body2).unwrap().parse().unwrap();
    let mut c3 = TcpStream::connect(listen2).await.unwrap();
    c3.write_all(b"third").await.unwrap();
    c3.shutdown().await.unwrap();
    let mut resp3 = Vec::new();
    c3.read_to_end(&mut resp3).await.unwrap();
    assert_eq!(resp3, b"t3:third");

    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    target1_task.abort();
    target2_task.abort();
    target3_task.abort();
    report_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn wasi_policy_subprocess_io_redirection_and_unsupported_fallback() {
    // 1. Subprocess enabled: stdin -> stdout + stderr + exit status verified inside the guest.
    // 2. Dropping `child` handle must NOT kill the running subprocess.
    // 3. Subprocess disabled: guest receives `ProcessError::Unsupported`.
    for (mode, allow_subprocess) in [
        ("echo", true),
        ("drop_child", true),
        ("expect_unsupported", false),
    ] {
        let instance = start_policy_with(
            Arc::new(DefaultPlatformHost),
            PolicyInstanceConfig {
                env: vec![("PLUMBD_SUBPROCESS_MODE".into(), mode.into())],
                allow_subprocess: Some(allow_subprocess),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(
            instance.stop(STOP_TIMEOUT).await.unwrap(),
            ShutdownOutcome::Drained
        );
    }
}

#[tokio::test]
async fn wasi_policy_graceful_stop_finishes_in_flight_route() {
    let (target_addr, target_task) = spawn_tagged_echo(b"drained:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;

    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let gate_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_addr = gate_listener.local_addr().unwrap();
    let gate_task = tokio::spawn(async move {
        let (mut stream, _) = gate_listener.accept().await.unwrap();
        let _ = read_http_request_head_and_body(&mut stream).await;
        entered_tx.send(()).unwrap();
        release_rx.await.unwrap();
        write_http_response(&mut stream, b"ok").await;
    });

    let instance = start_policy(vec![
        ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
        ("PLUMBD_TARGET".into(), target_addr.to_string()),
        ("PLUMBD_SHUTDOWN_AUTHORITY".into(), report_addr.to_string()),
        ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
        (
            "PLUMBD_CONCURRENT_HTTP_AUTHORITY".into(),
            gate_addr.to_string(),
        ),
    ])
    .await;
    let (_, body) = report_rx.recv().await.unwrap();
    let listen_addr: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();

    // Start client session and wait until the guest handler is parked inside the HTTP gate.
    let client_task = tokio::spawn(async move {
        let mut s = TcpStream::connect(listen_addr).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        s.shutdown().await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        resp
    });
    entered_rx.await.unwrap();

    // Begin graceful stop while the route decision is still in flight.
    let stop_task = tokio::spawn(async move { instance.stop(STOP_TIMEOUT).await });
    assert_eq!(report_rx.recv().await.unwrap().0, "/shutdown");

    // Release the HTTP gate; the already-accepted session must complete routing
    // and receive its full response before stop() finishes with Drained.
    release_tx.send(()).unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), client_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp, b"drained:hi");
    assert_eq!(stop_task.await.unwrap().unwrap(), ShutdownOutcome::Drained);

    target_task.abort();
    report_task.abort();
    gate_task.abort();
}

#[tokio::test]
async fn wasi_policy_route_trap_aborts_engine_and_retains_exit_error() {
    let (target_addr, target_task) = spawn_tagged_echo(b"x:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;

    let instance = start_policy(vec![
        ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
        ("PLUMBD_TARGET".into(), target_addr.to_string()),
        ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
        ("PLUMBD_PANIC_IN_ROUTE".into(), "1".into()),
    ])
    .await;
    let (_, body) = report_rx.recv().await.unwrap();
    let listen_addr: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();

    // Trigger guest trap on the first connection.
    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    let _ = client.write_all(b"boom").await;
    let mut buf = Vec::new();
    let _ = client.read_to_end(&mut buf).await;
    assert!(buf.is_empty());

    let exit = tokio::time::timeout(Duration::from_secs(5), instance.wait())
        .await
        .unwrap();
    assert!(matches!(exit, Err(PolicyError::Execution(_))));
    assert_eq!(instance.engine().phase(), EnginePhase::Stopped);

    target_task.abort();
    report_task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn wasi_policy_spinning_guest_is_cancelled_via_epoch_interruption() {
    let runtime = PolicyRuntime::new(PolicyRuntimeConfig::default()).unwrap();
    let component = precompiled_component().await;

    let instance = runtime
        .start(
            Context::background(),
            Arc::new(DefaultPlatformHost),
            PolicySource::Precompiled(component),
            PolicyInstanceConfig {
                env: vec![("PLUMBD_SPIN".into(), "1".into())],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // The session keeps the epoch ticker alive.
    drop(runtime);
    tokio::select! {
        biased;
        result = instance.stop(Some(Duration::from_millis(100))) => {
            panic!("stop must wait for the guest to exit, got {result:?}");
        }
        () = std::future::ready(()) => {}
    }
    let result = tokio::time::timeout(Duration::from_secs(5), instance.wait())
        .await
        .expect("dropping the stop waiter must not remove the host deadline")
        .unwrap();
    assert_eq!(result, ShutdownOutcome::Aborted);
}

#[cfg(unix)]
mod tun_support {
    use plumbd_core::{CoreError, PlatformHost, TunConfig};
    use std::{io, os::fd::OwnedFd, sync::Arc};

    fn rfc1071_checksum(chunks: &[&[u8]]) -> u16 {
        let mut sum = 0u32;
        for chunk in chunks {
            let (pairs, rem) = chunk.as_chunks::<2>();
            for &pair in pairs {
                sum += u32::from(u16::from_be_bytes(pair));
            }
            if let [odd] = rem {
                sum += u32::from(*odd) << 8;
            }
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    pub(super) fn build_ipv4_udp(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let ip_csum = rfc1071_checksum(&[&pkt[..20]]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src_ip);
        pseudo[4..8].copy_from_slice(&dst_ip);
        pseudo[9] = 17;
        pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
        let udp_csum = rfc1071_checksum(&[&pseudo, &pkt[20..]]);
        pkt[26..28].copy_from_slice(&if udp_csum == 0 { 0xffff } else { udp_csum }.to_be_bytes());
        pkt
    }

    pub(super) struct ExternalTunPlatform(pub Option<Arc<OwnedFd>>);
    impl PlatformHost for ExternalTunPlatform {
        fn external_tun_fd(
            &self,
            _config: &TunConfig,
        ) -> plumbd_core::Result<Option<Arc<OwnedFd>>> {
            match &self.0 {
                Some(fd) => Ok(Some(fd.clone())),
                None => Err(CoreError::Io(io::Error::from(
                    io::ErrorKind::PermissionDenied,
                ))),
            }
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn guest_udp_affinity_coordinates_first_routes_and_survives_zero_sessions() {
    use std::os::unix::net::UnixDatagram;
    use tokio::net::UdpSocket;
    use tun_support::{ExternalTunPlatform, build_ipv4_udp};
    let split = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tun, peer) = UnixDatagram::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
    let platform = Arc::new(ExternalTunPlatform(Some(Arc::new(tun.into()))));
    let instance = start_policy_with(
        platform,
        PolicyInstanceConfig {
            env: vec![
                ("PLUMBD_TUN_NAME".into(), "affinity0".into()),
                (
                    "PLUMBD_AFFINITY_SPLIT_PORT".into(),
                    split.local_addr().unwrap().port().to_string(),
                ),
            ],
            ..Default::default()
        },
    )
    .await;

    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let send = async |destination: &UdpSocket| {
        let packet = build_ipv4_udp(
            [198, 18, 0, 2],
            45001,
            [127, 0, 0, 1],
            destination.local_addr().unwrap().port(),
            b"x",
        );
        peer.send(&packet).await.unwrap();
    };
    let receive = async |socket: &UdpSocket| {
        let mut buf = [0; 8];
        let (n, mapped) = tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)) => result.unwrap().unwrap(),
            status = instance.wait() => panic!("guest exited before forwarding UDP {status:?}"),
        };
        assert_eq!(&buf[..n], b"x");
        mapped
    };
    // The guest holds both decisions until both routes have selected an outbound.
    send(&a).await;
    send(&b).await;
    let mapped = receive(&a).await;
    assert_eq!(receive(&b).await, mapped);
    let reply = async |socket: &UdpSocket, endpoint: std::net::SocketAddr, tag: &[u8]| {
        socket.send_to(tag, endpoint).await.unwrap();
        let mut reply = [0; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), peer.recv(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[12..16], &[127, 0, 0, 1]);
        assert_eq!(
            &reply[20..22],
            &socket.local_addr().unwrap().port().to_be_bytes()
        );
        assert_eq!(&reply[28..n], tag);
    };
    reply(&a, mapped, b"aa").await;
    reply(&b, mapped, b"bb").await;
    let mut events = instance.engine().subscribe_events();
    let sessions = instance.engine().sessions();
    assert_eq!(sessions.len(), 2);
    for session in sessions {
        assert!(instance.engine().close_session(session.id));
        assert!(
            matches!(events.recv().await.unwrap(), plumbd_engine::EngineEvent::SessionClosed(s) if s.id == session.id)
        );
    }
    assert!(instance.engine().sessions().is_empty());
    send(&c).await;
    assert_eq!(receive(&c).await, mapped);
    send(&split).await;
    let separate = receive(&split).await;
    assert_ne!(mapped, separate);
    reply(&split, separate, b"split").await;
    let d = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    send(&d).await;
    assert_eq!(receive(&d).await, mapped);
    reply(&d, mapped, b"sticky").await;
    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
}

#[cfg(all(unix, feature = "socks5-inbound", feature = "socks5-outbound"))]
#[tokio::test]
async fn wasi_socks5_connect_and_udp_associate_between_userspace_stacks() {
    stack_guest(tun_pair(), "PLUMBD_STACK_SOCKS5", "1").await;
}

#[cfg(all(
    unix,
    feature = "wireguard",
    feature = "socks5-inbound",
    feature = "socks5-outbound"
))]
#[tokio::test]
async fn wasi_wireguard_runs_a_proxy_over_userspace_udp() {
    stack_guest(tun_pair(), "PLUMBD_WIREGUARD", "proxy").await;
}

#[cfg(all(target_os = "linux", feature = "wireguard"))]
#[tokio::test]
async fn wasi_wireguard_recovers_after_a_peer_dns_change() {
    stack_guest(Arc::new(DefaultPlatformHost), "PLUMBD_WIREGUARD", "dns").await;
}

#[cfg(feature = "wireguard")]
#[tokio::test]
async fn wasi_wireguard_releases_the_socket_on_invalid_config_and_failed_start() {
    stack_guest(Arc::new(DefaultPlatformHost), "PLUMBD_WIREGUARD", "invalid").await;
}

#[cfg(not(feature = "wireguard"))]
#[tokio::test]
async fn wasi_wireguard_disabled_releases_the_socket() {
    stack_guest(
        Arc::new(DefaultPlatformHost),
        "PLUMBD_WIREGUARD",
        "disabled",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn fake_ip_routes_intercepted_tcp_and_udp_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = no_direct_network_runtime();
    let component = precompiled_component().await;
    for phase in ["issue", "restore"] {
        let platform = tun_pair();
        let instance = runtime
            .start(
                Context::background(),
                platform,
                PolicySource::Precompiled(component.clone()),
                PolicyInstanceConfig {
                    env: vec![("PLUMBD_FAKE_IP".into(), phase.into())],
                    storage: Some(dir.path().join("state")),
                    inherit_stdio: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(30), instance.wait())
            .await
            .expect("Fake IP policy timed out")
            .unwrap();
        assert_eq!(outcome, ShutdownOutcome::Drained);
        assert_eq!(instance.engine().resource_count(), 0);
    }
}

#[cfg(unix)]
fn tun_pair() -> Arc<dyn plumbd_core::PlatformHost> {
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};

    struct Link {
        client: Arc<OwnedFd>,
        proxy: Arc<OwnedFd>,
    }

    impl plumbd_core::PlatformHost for Link {
        fn external_tun_fd(
            &self,
            config: &plumbd_core::TunConfig,
        ) -> plumbd_core::Result<Option<Arc<OwnedFd>>> {
            let fd = match config.name.as_str() {
                "client" => &self.client,
                "proxy" => &self.proxy,
                name => panic!("unexpected interface {name}"),
            };
            Ok(Some(fd.clone()))
        }
    }

    let (client, proxy) = UnixDatagram::pair().unwrap();
    Arc::new(Link {
        client: Arc::new(client.into()),
        proxy: Arc::new(proxy.into()),
    })
}

async fn stack_guest(platform: Arc<dyn plumbd_core::PlatformHost>, name: &str, value: &str) {
    let component = precompiled_component().await;
    let instance = no_direct_network_runtime()
        .start(
            Context::background(),
            platform,
            PolicySource::Precompiled(component),
            PolicyInstanceConfig {
                env: vec![(name.into(), value.into())],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(30), instance.wait())
        .await
        .expect("stack policy timed out")
        .unwrap();
    assert_eq!(outcome, ShutdownOutcome::Drained);
    assert_eq!(instance.engine().resource_count(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn wasi_policy_attaches_tun_to_ip_stack_and_maps_platform_and_config_errors() {
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
    use tokio::net::UdpSocket;
    use tun_support::{ExternalTunPlatform, build_ipv4_udp};

    // 1. Happy path: Wasm policy attaches an external TUN fd to a stack and intercepts UDP.
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    let udp_echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let mut reply = b"wasm-tun:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_echo.send_to(&reply, peer).await;
        }
    });

    let (tun_sock, peer_sock) = UnixDatagram::pair().unwrap();
    let tun_fd = Arc::new(OwnedFd::from(tun_sock));
    let platform = Arc::new(ExternalTunPlatform(Some(tun_fd.clone())));
    let instance = start_policy_with(
        platform,
        PolicyInstanceConfig {
            env: vec![
                ("PLUMBD_TUN_NAME".into(), "wasm-tun0".into()),
                ("PLUMBD_TUN_ADDR".into(), "198.18.0.1/24".into()),
                ("PLUMBD_TARGET".into(), udp_echo_addr.to_string()),
            ],
            ..Default::default()
        },
    )
    .await;

    let pkt = build_ipv4_udp([198, 18, 0, 2], 45001, [203, 0, 113, 9], 5353, b"hello");
    peer_sock.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer_sock).unwrap();
    peer.send(&pkt).await.unwrap();
    let mut buf = [0; 2048];
    let len = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(5), peer.recv(&mut buf)) => result.unwrap().unwrap(),
        status = instance.wait() => panic!("guest exited before the TUN reply {status:?}"),
    };
    let reply = &buf[..len];
    assert_eq!(&reply[12..16], &[203, 0, 113, 9]);
    assert_eq!(&reply[16..20], &[198, 18, 0, 2]);
    assert_eq!(&reply[28..], b"wasm-tun:hello");
    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    udp_echo_task.abort();

    // 2. Platform PermissionDenied surfaces to the Wasm policy as EngineError::Io.
    let platform = Arc::new(ExternalTunPlatform(None));
    let instance = start_policy_with(
        platform,
        PolicyInstanceConfig {
            env: vec![
                ("PLUMBD_TUN_NAME".into(), "denied-tun0".into()),
                ("PLUMBD_TUN_EXPECT_ERROR".into(), "io".into()),
            ],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(instance.wait().await.unwrap(), ShutdownOutcome::Drained);

    // 3. Invalid TUN address surfaces to the Wasm policy as EngineError::InvalidConfig.
    let platform = Arc::new(ExternalTunPlatform(Some(tun_fd)));
    let instance = start_policy_with(
        platform,
        PolicyInstanceConfig {
            env: vec![
                ("PLUMBD_TUN_NAME".into(), "bad-tun0".into()),
                ("PLUMBD_TUN_ADDR".into(), "not-an-ip/24".into()),
                ("PLUMBD_TUN_EXPECT_ERROR".into(), "invalid-config".into()),
            ],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(instance.wait().await.unwrap(), ShutdownOutcome::Drained);
}

#[cfg(feature = "http-inbound")]
#[tokio::test]
async fn wasi_policy_http_inbound_rule_sets_sniff_and_dns_resolver() {
    use hickory_proto::{
        op::Message,
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, NS, TXT},
        },
        serialize::binary::{BinDecodable, BinEncodable},
    };
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    // Provide a multipart TXT response and count the resolver's A queries.
    let dns_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    let a_queries = Arc::new(AtomicUsize::new(0));
    let a_queries_srv = a_queries.clone();
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
            if let Ok(req) = Message::from_bytes(&buf[..n])
                && let Some(q) = req.queries.first()
            {
                let mut reply = Message::response(req.metadata.id, req.metadata.op_code);
                reply.metadata.recursion_desired = req.metadata.recursion_desired;
                reply.metadata.recursion_available = true;
                reply.add_query(q.clone());
                if q.query_type() == RecordType::TXT {
                    let ns = Name::from_ascii("ns.wasm.local.").unwrap();
                    reply.add_answer(Record::from_rdata(
                        q.name().clone(),
                        45,
                        RData::TXT(
                            TXT::try_new([b"one".as_slice(), b"\x00\xff"].into_iter()).unwrap(),
                        ),
                    ));
                    reply.add_authority(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::NS(NS(ns.clone())),
                    ));
                    reply.add_additional(Record::from_rdata(
                        ns,
                        30,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                if q.query_type() == RecordType::A {
                    a_queries_srv.fetch_add(1, Ordering::AcqRel);
                    reply.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                if let Ok(bytes) = reply.to_bytes() {
                    let _ = dns_sock.send_to(&bytes, peer).await;
                }
            }
        }
    });

    let (target_addr, target_task) = spawn_tagged_echo(b"WASM-SNIFF:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;

    let rules_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        rules_dir.path().join("adguard.srs"),
        include_bytes!("../../plumbd-rules/tests/data/adguard.srs"),
    )
    .unwrap();
    std::fs::write(
        rules_dir.path().join("mixed.srs"),
        include_bytes!("../../plumbd-rules/tests/data/mixed.srs"),
    )
    .unwrap();
    // TEST contains 203.0.113.0/24.
    std::fs::write(
        rules_dir.path().join("geoip.dat"),
        b"\x0a\x10\x0a\x04TEST\x12\x08\x0a\x04\xcb\0\x71\0\x10\x18",
    )
    .unwrap();
    let rules_server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rules_addr = rules_server.local_addr().unwrap();
    let serve_rules = tokio::spawn(async move {
        let data = [
            &b"\x0a\x12\x0a\x03ONE\x12\x0b\x08\x03\x12\x07a.local"[..],
            b"\x0a\x18\x0a\x03TWO\x12\x11\x08\x03\x12\x0dsniffed.local",
        ]
        .concat();
        for path in ["/geosite.dat", "/truncated"] {
            let (mut stream, _) = rules_server.accept().await.unwrap();
            let (_, actual, _) = read_http_request_head_and_body(&mut stream).await;
            assert_eq!(actual, path);
            if path == "/geosite.dat" {
                write_http_response(&mut stream, &data).await;
            } else {
                // A download can end on a valid protobuf boundary but still fail.
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    data.len() + 1
                );
                stream.write_all(header.as_bytes()).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        }
    });

    let instance = start_policy_with(
        Arc::new(DefaultPlatformHost),
        PolicyInstanceConfig {
            env: vec![
                ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
                ("PLUMBD_TARGET".into(), target_addr.to_string()),
                ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
                ("PLUMBD_UPSTREAM_DNS".into(), dns_addr.to_string()),
                ("PLUMBD_INBOUND_KIND".into(), "http".into()),
                ("PLUMBD_RULES_AUTHORITY".into(), rules_addr.to_string()),
            ],
            preopened_dirs: vec![PreopenedDir::read_only(rules_dir.path(), "/rules")],
            ..Default::default()
        },
    )
    .await;
    let body = tokio::select! {
        result = instance.wait() => panic!("policy exited while loading rules: {result:?}"),
        report = report_rx.recv() => report.unwrap().1,
    };
    serve_rules.await.unwrap();
    drop(rules_dir);
    let proxy_addr: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();
    assert_eq!(
        a_queries.load(Ordering::Acquire),
        2,
        "expected 2 upstream A queries (first lookup and post-reset_pools lookup); cached lookup must not reach upstream"
    );

    // Acceptance precedes sniffing. Withhold the payload and cancel the
    // session while the guest is still borrowing the incoming connection.
    let mut pending = TcpStream::connect(proxy_addr).await.unwrap();
    pending
        .write_all(b"CONNECT 203.0.113.10:80 HTTP/1.1\r\nHost: 203.0.113.10:80\r\n\r\n")
        .await
        .unwrap();
    let mut accepted = [0; 39];
    pending.read_exact(&mut accepted).await.unwrap();
    assert_eq!(&accepted, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let sessions = instance.engine().sessions();
    assert_eq!(sessions.len(), 1);
    assert!(instance.engine().close_session(sessions[0].id));
    assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);

    for (ip, domain, accepted) in [
        ("203.0.113.10", "sniffed.local", true),
        ("203.0.113.10", "a.local", true),
        ("203.0.113.10", "other.local", false),
        ("203.0.114.10", "sniffed.local", false),
    ] {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let connect = format!("CONNECT {ip}:80 HTTP/1.1\r\nHost: {ip}:80\r\n\r\n");
        client.write_all(connect.as_bytes()).await.unwrap();
        let mut connect_resp = [0u8; 128];
        let n = client.read(&mut connect_resp).await.unwrap();
        assert!(
            std::str::from_utf8(&connect_resp[..n])
                .unwrap()
                .contains("200")
        );
        let request = format!("GET / HTTP/1.1\r\nHost: {domain}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        if accepted {
            let expected = format!("WASM-SNIFF:{request}");
            let mut echoed = vec![0u8; expected.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, expected.as_bytes());
        } else {
            let mut byte = [0];
            assert_eq!(
                client.read(&mut byte).await.unwrap_or(0),
                0,
                "{ip} {domain}"
            );
        }
    }

    // A prior-knowledge HTTP/2 request with a literal :authority of sniffed.local.
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(b"CONNECT 203.0.113.10:80 HTTP/1.1\r\nHost: 203.0.113.10:80\r\n\r\n")
        .await
        .unwrap();
    client.read_exact(&mut accepted).await.unwrap();
    assert_eq!(&accepted, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
        \x00\x00\x00\x04\x00\x00\x00\x00\x00\
        \x00\x00\x12\x01\x05\x00\x00\x00\x01\x82\x86\x84\x01\x0dsniffed.local";
    client.write_all(request).await.unwrap();
    let expected = [b"WASM-SNIFF:".as_slice(), request].concat();
    let mut echoed = vec![0; expected.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, expected);
    drop(client);

    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    dns_task.abort();
    target_task.abort();
    report_task.abort();
}

#[cfg(all(feature = "ss2022-inbound", feature = "ss2022-outbound"))]
#[tokio::test]
async fn wasi_policy_shadowsocks2022_inbound_and_outbound_round_trip() {
    let (target_addr, target_task) = spawn_tagged_echo(b"SS2022:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;
    // 16-byte AES-128-GCM key (base64 of 16x 0x33).
    let psk = "MzMzMzMzMzMzMzMzMzMzMw==";
    let instance = start_policy(vec![
        ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
        ("PLUMBD_TARGET".into(), target_addr.to_string()),
        ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
        ("PLUMBD_SS2022_LOOPBACK_PSK".into(), psk.into()),
    ])
    .await;
    let (_, body) = report_rx.recv().await.unwrap();
    let listen_addr: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();

    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    client.write_all(b"wasm-ss2022-ok").await.unwrap();
    client.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"SS2022:wasm-ss2022-ok");

    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    target_task.abort();
    report_task.abort();
}

#[tokio::test]
async fn wasi_policy_route_burst_exceeding_queue_capacity_completes_all() {
    let (target_addr, target_task) = spawn_tagged_echo(b"BURST:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;
    let instance = start_policy(vec![
        ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
        ("PLUMBD_TARGET".into(), target_addr.to_string()),
        ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
    ])
    .await;
    let (_, body) = report_rx.recv().await.unwrap();
    let listen_addr: SocketAddr = String::from_utf8(body).unwrap().parse().unwrap();

    // More than two full request queues, with a final partial batch.
    const BURST: usize = 257;
    let barrier = Arc::new(Barrier::new(BURST));
    let mut joins = Vec::with_capacity(BURST);
    for idx in 0..BURST {
        let barrier = barrier.clone();
        joins.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut client = TcpStream::connect(listen_addr).await.unwrap();
            let payload = format!("msg-{idx}");
            client.write_all(payload.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, format!("BURST:{payload}").as_bytes());
        }));
    }
    for j in joins {
        j.await.unwrap();
    }

    let stats = instance.dispatch_statistics();
    assert_eq!(stats.started, BURST as u64);
    assert_eq!(stats.queued, stats.started);
    assert_eq!(stats.delivered, stats.queued);
    assert_eq!(stats.replies, stats.delivered);
    assert_eq!(stats.cancelled, 0);
    assert!((1..=stats.delivered).contains(&stats.batches));
    assert!((1..=32).contains(&stats.largest_batch));
    assert!(stats.batches * stats.largest_batch >= stats.delivered);

    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    target_task.abort();
    report_task.abort();
}

#[tokio::test]
async fn concurrent_policies_have_independent_listeners_and_readonly_preopens() {
    let (target_addr, target_task) = spawn_tagged_echo(b"SHARED:").await;
    let (report_addr, mut report_rx, report_task) = spawn_control_http_server().await;

    let tmp_dir = tempfile::tempdir().unwrap();
    std::fs::write(tmp_dir.path().join("check.txt"), "readonly-ok\n").unwrap();

    let start = || {
        start_policy_with(
            Arc::new(DefaultPlatformHost),
            PolicyInstanceConfig {
                env: vec![
                    ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
                    ("PLUMBD_TARGET".into(), target_addr.to_string()),
                    ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
                    ("PLUMBD_EXPECT_RO_FILE".into(), "/ro/check.txt".into()),
                ],
                preopened_dirs: vec![PreopenedDir::read_only(tmp_dir.path(), "/ro")],
                ..Default::default()
            },
        )
    };

    let (session_a, session_b) = tokio::join!(start(), start());

    let (_, body_1) = report_rx.recv().await.unwrap();
    let (_, body_2) = report_rx.recv().await.unwrap();
    let addr_1: SocketAddr = String::from_utf8(body_1).unwrap().parse().unwrap();
    let addr_2: SocketAddr = String::from_utf8(body_2).unwrap().parse().unwrap();
    assert_ne!(addr_1, addr_2);

    for (addr, payload) in [
        (addr_1, b"from-a".as_slice()),
        (addr_2, b"from-b".as_slice()),
    ] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.unwrap();
        let mut expected = b"SHARED:".to_vec();
        expected.extend_from_slice(payload);
        assert_eq!(echoed, expected);
    }

    let (stop_a, stop_b) = tokio::join!(session_a.stop(STOP_TIMEOUT), session_b.stop(STOP_TIMEOUT));
    assert_eq!(stop_a.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(stop_b.unwrap(), ShutdownOutcome::Drained);

    target_task.abort();
    report_task.abort();
}

#[tokio::test]
async fn nested_callbacks_during_setup_and_shutdown() {
    let (addr, mut reports, server) = spawn_control_http_server().await;
    let instance = start_policy(vec![("PLUMBD_CALLBACK_TARGET".into(), addr.to_string())]).await;
    let call = async {
        for path in ["/nested", "/setup"] {
            assert_eq!(reports.recv().await.unwrap().0, path);
        }
        let (first, second) =
            tokio::join!(instance.stop(STOP_TIMEOUT), instance.stop(STOP_TIMEOUT));
        assert_eq!(first.unwrap(), ShutdownOutcome::Drained);
        assert_eq!(second.unwrap(), ShutdownOutcome::Drained);
        for path in ["/nested", "/shutdown"] {
            assert_eq!(reports.recv().await.unwrap().0, path);
        }
    };
    tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .unwrap();
    server.abort();
}

#[cfg(feature = "http-outbound")]
#[tokio::test]
async fn cancelled_routes_release_pending_imports_and_keep_transferred_connections() {
    let (addr, mut reports, server) = spawn_control_http_server().await;
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let instance = start_policy(vec![
        (
            "PLUMBD_PENDING_TARGET".into(),
            peer.local_addr().unwrap().to_string(),
        ),
        ("PLUMBD_REPORT_AUTHORITY".into(), addr.to_string()),
    ])
    .await;
    let probe = async {
        let listen = String::from_utf8(reports.recv().await.unwrap().1).unwrap();
        let mut saved = None;
        for (operation, cached) in [
            ("CONNECT", false),
            ("GET", false),
            ("resolve", false),
            ("exchange", false),
            ("resolve", true),
            ("exchange", true),
        ] {
            let _client = TcpStream::connect(&listen).await.unwrap();
            if operation == "CONNECT" {
                let (mut socket, _) = peer.accept().await.unwrap();
                let mut marker = [0; 5];
                socket.read_exact(&mut marker).await.unwrap();
                assert_eq!(&marker, b"saved");
                saved = Some(socket);
            }
            let route_lifetime = if cached {
                Some(peer.accept().await.unwrap().0)
            } else {
                None
            };
            let (mut socket, _) = peer.accept().await.unwrap();
            let mut replies = Vec::new();
            match operation {
                "CONNECT" | "GET" => assert_eq!(
                    read_http_request_head_and_body(&mut socket).await.0,
                    operation
                ),
                _ => {
                    let queries = if operation == "resolve" { 2 } else { 1 };
                    for _ in 0..queries {
                        let len = socket.read_u16().await.unwrap();
                        let mut query = vec![0; len.into()];
                        socket.read_exact(&mut query).await.unwrap();
                        assert!(query.windows(7).any(|w| w == b"pending"));
                        if cached {
                            // Echo the question as an empty NOERROR response.
                            query[2] |= 0x80;
                            replies.extend(len.to_be_bytes());
                            replies.extend(query);
                        }
                    }
                }
            }
            let sessions = instance.engine().sessions();
            assert_eq!(sessions.len(), 1);
            assert!(instance.engine().close_session(sessions[0].id));
            if let Some(mut route) = route_lifetime {
                // The guest must release the route before DNS has answered.
                // Its last client handle starts a drain that finishes on reply.
                assert_eq!(route.read(&mut [0]).await.unwrap(), 0);
                socket.write_all(&replies).await.unwrap();
            }
            assert_eq!(
                socket.read(&mut [0]).await.unwrap(),
                0,
                "{operation} still running (cached={cached})"
            );
        }
        let mut saved = saved.unwrap();
        saved.write_all(b"x").await.unwrap();
        assert_eq!(saved.read_u8().await.unwrap(), b'x');
    };
    tokio::select! {
        r = instance.wait() => panic!("program stopped early: {r:?}"),
        r = tokio::time::timeout(Duration::from_secs(10), probe) => r.unwrap(),
    }
    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    server.abort();
}

#[tokio::test]
async fn immediate_exit_and_setup_failure_survive_restart_and_external_stop() {
    let start = |name: &str, value: &str| start_policy(vec![(name.into(), value.into())]);
    let first = start("PLUMBD_EXIT", "1").await;
    assert_eq!(first.wait().await.unwrap(), ShutdownOutcome::Drained);
    let failed = start("PLUMBD_TARGET", "invalid").await;
    let err = failed.wait().await.unwrap_err();
    assert!(matches!(&err, PolicyError::Execution(message) if message.contains("invalid")));
    let (addr, mut reports, server) = spawn_control_http_server().await;
    let live = start("PLUMBD_REPORT_AUTHORITY", &addr.to_string()).await;
    let listen = String::from_utf8(reports.recv().await.unwrap().1).unwrap();
    assert_eq!(first.abort().await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(
        failed.wait().await.unwrap_err().to_string(),
        err.to_string()
    );
    assert_eq!(live.engine().phase(), EnginePhase::Running);
    live.engine().abort().await;
    assert_eq!(live.wait().await.unwrap(), ShutdownOutcome::Aborted);
    let _rebound = TcpListener::bind(listen).await.unwrap();
    server.abort();
}

#[cfg(feature = "http-outbound")]
#[tokio::test]
async fn typed_lazy_guest_race_closes_losing_handshake_before_shutdown() {
    let gate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let winner = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = winner.local_addr().unwrap();
    let instance = start_policy(vec![
        (
            "PLUMBD_RACE_GATE".into(),
            gate.local_addr().unwrap().to_string(),
        ),
        ("PLUMBD_TARGET".into(), target.to_string()),
    ])
    .await;
    let probe = async {
        let mut loser = None;
        let mut release = None;
        for _ in 0..2 {
            let (mut socket, _) = gate.accept().await.unwrap();
            let (method, path, _) = read_http_request_head_and_body(&mut socket).await;
            match method.as_str() {
                "GET" => {
                    assert_eq!(path, "/release-v4");
                    release = Some(socket);
                }
                "CONNECT" => {
                    assert_eq!(path, format!("[::1]:{}", target.port()));
                    loser = Some(socket);
                }
                _ => panic!("unexpected request {method} {path}"),
            }
        }
        write_http_response(&mut release.unwrap(), b"ok").await;
        let (mut connected, _) = winner.accept().await.unwrap();
        assert_eq!(connected.read_u8().await.unwrap(), 42);
        assert_eq!(loser.unwrap().read(&mut [0]).await.unwrap(), 0);
        connected.write_u8(42).await.unwrap();
    };
    tokio::select! {
        result=instance.wait()=>panic!("guest exited during race: {result:?}"),
        result=tokio::time::timeout(Duration::from_secs(15),probe)=>result.unwrap(),
    }
    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
}

#[tokio::test]
async fn typed_guest_dns_interception_and_standalone_share_policy() {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, RecordType},
        serialize::binary::{BinDecodable, BinEncodable},
    };
    fn query(id: u16, name: &str, kind: RecordType) -> Vec<u8> {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        msg.edns = Some(Default::default());
        msg.to_bytes().unwrap()
    }
    let (report, mut addresses, task) = spawn_control_http_server().await;
    let instance = start_policy(vec![("PLUMBD_DNS_REPORT".into(), report.to_string())]).await;
    let probe = async {
        for _ in 0..2 {
            let (path, _) = addresses.recv().await.unwrap();
            let addr = path[1..].parse::<SocketAddr>().unwrap();
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(addr).await.unwrap();
            for (kind, ip) in [
                (RecordType::A, "192.0.2.3"),
                (RecordType::AAAA, "2001:db8::3"),
            ] {
                socket.send(&query(10, "local.test.", kind)).await.unwrap();
                let mut buf = [0; 512];
                let n = socket.recv(&mut buf).await.unwrap();
                let msg = Message::from_bytes(&buf[..n]).unwrap();
                assert_eq!(msg.metadata.id, 10);
                assert!(msg.edns.is_some());
                assert_eq!(msg.answers.len(), 1);
                assert_eq!(msg.answers[0].ttl, 23);
                assert_eq!(
                    msg.answers[0].data,
                    RData::from(ip.parse::<std::net::IpAddr>().unwrap())
                );
            }
            let mut socket = TcpStream::connect(addr).await.unwrap();
            for (id, name) in [
                (11, "drop.test."),
                (12, "upstream.test."),
                (13, "absent.test."),
            ] {
                let wire = query(id, name, RecordType::A);
                socket
                    .write_u16(wire.len().try_into().unwrap())
                    .await
                    .unwrap();
                socket.write_all(&wire).await.unwrap();
            }
            socket.shutdown().await.unwrap();
            let mut ids = Vec::new();
            for _ in 0..2 {
                let size = socket.read_u16().await.unwrap();
                let mut wire = vec![0; size.into()];
                socket.read_exact(&mut wire).await.unwrap();
                let msg = Message::from_bytes(&wire).unwrap();
                ids.push(msg.metadata.id);
                assert!(msg.edns.is_some());
                match msg.metadata.id {
                    12 => {
                        assert_eq!(msg.answers[0].ttl, 37);
                        assert_eq!(msg.answers[0].data.to_string(), "origin.test.");
                    }
                    13 => assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain),
                    id => panic!("unexpected answer to {id}"),
                }
            }
            ids.sort_unstable();
            assert_eq!(ids, [12, 13]);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        }
    };
    tokio::select! {
        result=instance.wait()=>panic!("guest exited during DNS test: {result:?}"),
        result=tokio::time::timeout(Duration::from_secs(15),probe)=>result.unwrap(),
    }
    assert_eq!(
        instance.stop(STOP_TIMEOUT).await.unwrap(),
        ShutdownOutcome::Drained
    );
    task.abort();
}

#[tokio::test]
async fn guest_uses_bound_sockets_before_transferring_ownership() {
    run_network_example("PLUMBD_SOCKET_IO").await;
}

#[tokio::test]
async fn typed_handler_retains_sniffed_input_across_cancellation_and_error() {
    run_network_example("PLUMBD_BORROW_INPUT").await;
}

#[tokio::test]
async fn typed_resolution_distinguishes_partial_failures_and_empty_results() {
    run_network_example("PLUMBD_RESOLUTION").await;
}

#[tokio::test]
async fn typed_outbound_with_resolver_is_lazy_and_preserves_ip_dials() {
    run_network_example("PLUMBD_WITH_RESOLVER").await;
}

async fn run_network_example(example: &str) {
    let instance = start_policy(vec![(example.into(), "1".into())]).await;
    let result = tokio::time::timeout(Duration::from_secs(15), instance.wait())
        .await
        .unwrap();
    assert_eq!(result.unwrap(), ShutdownOutcome::Drained);
}

#[tokio::test]
async fn direct_network_permissions_are_independent_of_outbounds() {
    let (tcp, echo) = spawn_tagged_echo(b"").await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = socket.local_addr().unwrap();
    let reply = tokio::spawn(async move {
        let mut buf = [0; 16];
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        socket.send_to(b"pong", peer).await.unwrap();
    });
    let runtime = no_direct_network_runtime();
    let component = precompiled_component().await;
    for permission in [None, Some(true)] {
        let mut env = vec![("PLUMBD_DIRECT_TCP".into(), tcp.to_string())];
        if permission == Some(true) {
            env.push(("PLUMBD_DIRECT_UDP".into(), udp.to_string()));
        }
        let instance = runtime
            .start(
                Context::background(),
                Arc::new(DefaultPlatformHost),
                PolicySource::Precompiled(component.clone()),
                PolicyInstanceConfig {
                    env,
                    allow_direct_network: permission,
                    inherit_stdio: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(15), instance.wait())
            .await
            .unwrap();
        assert_eq!(result.unwrap(), ShutdownOutcome::Drained);
    }
    reply.await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn outbound_io_preserves_datagrams_and_upgrades_tcp_to_tls() {
    let identity = rcgen::generate_simple_self_signed(vec!["server.test".into()]).unwrap();
    let ca = identity.cert.pem();
    let server = plumbd_proto::tls::server_config(
        ca.as_bytes(),
        identity.signing_key.serialize_pem().as_bytes(),
        vec![b"echo".to_vec()],
    )
    .unwrap();
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let env = vec![
        (
            "PLUMBD_TLS_TARGET".into(),
            listener.local_addr().unwrap().to_string(),
        ),
        ("PLUMBD_TLS_CA".into(), ca),
        (
            "PLUMBD_UDP_TARGET".into(),
            udp.local_addr().unwrap().to_string(),
        ),
    ];
    let peer = tokio::spawn(async move {
        let mut packet = [0; 16];
        let (n, addr) = udp.recv_from(&mut packet).await.unwrap();
        assert_eq!(&packet[..n], b"ping");
        udp.send_to(b"pong", addr).await.unwrap();
        for valid in [false, true] {
            let (mut client, _) = listener.accept().await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'S');
            client.write_all(b"Y").await.unwrap();
            let handshake = accept.accept(client).await;
            if !valid {
                assert!(handshake.is_err());
                continue;
            }
            let mut tls = handshake.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("server.test"));
            let mut data = Vec::new();
            tls.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, vec![42; 32769]);
            tls.write_all(b"ok").await.unwrap();
            tls.shutdown().await.unwrap();
        }
    });
    let instance = start_policy_with(
        Arc::new(DefaultPlatformHost),
        PolicyInstanceConfig {
            env,
            allow_direct_network: Some(false),
            inherit_stdio: true,
            ..Default::default()
        },
    )
    .await;
    let result = tokio::time::timeout(Duration::from_secs(15), instance.wait())
        .await
        .unwrap();
    assert_eq!(result.unwrap(), ShutdownOutcome::Drained);
    peer.await.unwrap();
}

async fn https_policy(
    protocols: Vec<Vec<u8>>,
) -> (PolicySession, TcpListener, tokio_rustls::TlsAcceptor) {
    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let ca = identity.cert.pem();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut env = vec![
        (
            "PLUMBD_HTTP_CLIENT".into(),
            listener.local_addr().unwrap().to_string(),
        ),
        ("PLUMBD_TLS_CA".into(), ca.clone()),
    ];
    if protocols.iter().any(|p| p == b"h2") {
        env.push(("PLUMBD_HTTP2".into(), "1".into()));
    }
    let config = plumbd_proto::tls::server_config(
        ca.as_bytes(),
        identity.signing_key.serialize_pem().as_bytes(),
        protocols,
    )
    .unwrap();
    let session = start_policy_with(
        Arc::new(DefaultPlatformHost),
        PolicyInstanceConfig {
            env,
            inherit_stdio: true,
            allow_direct_network: Some(false),
            ..Default::default()
        },
    )
    .await;
    (
        session,
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(config)),
    )
}

#[tokio::test]
async fn http_client_reuses_https_with_and_without_http11_alpn() {
    for protocols in [vec![b"http/1.1".to_vec()], vec![]] {
        let (instance, listener, acceptor) = https_policy(protocols.clone()).await;
        let server = async {
            let mut socket = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert_eq!(
                socket.get_ref().1.alpn_protocol(),
                protocols.first().map(Vec::as_slice)
            );
            for path in ["/default", "/explicit"] {
                assert_eq!(read_http_request_head_and_body(&mut socket).await.1, path);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
            // Leave keep-alive open until the client's drain closes the socket.
            assert_eq!(socket.get_mut().0.read(&mut [0]).await.unwrap(), 0);
        };
        let (_, outcome) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(server, instance.wait())
        })
        .await
        .unwrap();
        assert_eq!(outcome.unwrap(), ShutdownOutcome::Drained);
    }
}

#[tokio::test]
async fn http_client_multiplexes_h2_and_retires_connections_on_reset_and_drain() {
    use bytes::Bytes;
    let (instance, listener, acceptor) =
        https_policy(vec![b"h2".to_vec(), b"http/1.1".to_vec()]).await;
    let authority = listener.local_addr().unwrap().to_string();
    let accept = async || {
        let tls = acceptor
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        h2::server::handshake(tls).await.unwrap()
    };
    let server = async {
        let mut first = accept().await;
        // Hold both responses until both entry points have opened streams on this socket.
        let a = first.accept().await.unwrap().unwrap();
        let b = first.accept().await.unwrap().unwrap();
        let mut active = None;
        for (request, mut reply) in [a, b] {
            assert_eq!(request.uri().scheme_str(), Some("https"));
            assert_eq!(request.uri().authority().unwrap().as_str(), authority);
            assert!(!request.headers().contains_key(http::header::HOST));
            let mut body = reply.send_response(http::Response::new(()), false).unwrap();
            match request.uri().path_and_query().unwrap().as_str() {
                "/active" => active = Some(body),
                "/explicit?q=1" => body.send_data(Bytes::from_static(b"ok"), true).unwrap(),
                path => panic!("unexpected path {path}"),
            }
        }
        let mut active = active.unwrap();
        let (early, mut reply) = first.accept().await.unwrap().unwrap();
        assert_eq!(early.uri().path(), "/early");
        reply.send_response(http::Response::new(()), true).unwrap();
        let read_upload = async |mut upload: h2::RecvStream| {
            let mut data = Vec::new();
            while let Some(chunk) = upload.data().await {
                data.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(data, b"after headers");
        };
        let ((), next) = tokio::join!(read_upload(early.into_body()), first.accept());
        let (upload, mut reply) = next.unwrap().unwrap();
        assert_eq!(upload.uri().path(), "/upload");
        let mut response = reply.send_response(http::Response::new(()), false).unwrap();
        let remaining = async {
            read_upload(upload.into_body()).await;
            response
                .send_data(Bytes::from_static(b"received"), true)
                .unwrap();
            for _ in 0..2 {
                let tcp = listener.accept().await.unwrap().0;
                assert!(acceptor.accept(tcp).await.is_err());
            }
            for path in ["/separate", "/other", "/fresh"] {
                let mut conn = accept().await;
                let (request, mut reply) = conn.accept().await.unwrap().unwrap();
                assert_eq!(request.uri().path(), path);
                reply
                    .send_response(http::Response::new(()), false)
                    .unwrap()
                    .send_data(Bytes::from_static(b"ok"), true)
                    .unwrap();
                if path == "/fresh" {
                    // The original exchange remains usable across the network change.
                    active.send_data(Bytes::from_static(b"done"), true).unwrap();
                }
                // Dropping the trust handle or draining the outbound closes the idle socket.
                assert!(conn.accept().await.is_none());
            }
        };
        let (_, closed) = tokio::join!(remaining, first.accept());
        assert!(closed.is_none());
    };
    let (_, outcome) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(server, instance.wait())
    })
    .await
    .unwrap();
    assert_eq!(outcome.unwrap(), ShutdownOutcome::Drained);
}

#[tokio::test]
async fn http_client_reuses_only_idle_connections_on_the_same_outbound() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap();
    let instance = start_policy_with(
        Arc::new(DefaultPlatformHost),
        PolicyInstanceConfig {
            env: vec![("PLUMBD_HTTP_CLIENT".into(), authority.to_string())],
            inherit_stdio: true,
            allow_direct_network: Some(false),
            ..Default::default()
        },
    )
    .await;
    let server = async {
        let (mut first, _) = listener.accept().await.unwrap();
        let (method, path, body) = read_http_request_head_and_body(&mut first).await;
        assert_eq!(method, "POST");
        assert_eq!(path, "/upload");
        assert_eq!(body, b"hello world");
        first.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nstream\r\n2\r\ned\r\n0\r\n\r\n").await.unwrap();
        assert_eq!(read_http_request_head_and_body(&mut first).await.1, "/same");
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nsame")
            .await
            .unwrap();

        let (mut other, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_http_request_head_and_body(&mut other).await.1,
            "/other"
        );
        other
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        // Drain of the other outbound and the subsequent network reset each
        // close the appropriate idle connection.
        assert_eq!(other.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);

        let (mut last, _) = listener.accept().await.unwrap();
        assert_eq!(read_http_request_head_and_body(&mut last).await.1, "/limit");
        last.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nlong\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        let (mut truncated, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_http_request_head_and_body(&mut truncated).await.1,
            "/truncated"
        );
        truncated
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nshort")
            .await
            .unwrap();
        truncated.shutdown().await.unwrap();
    };
    let (_, outcome) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(server, instance.wait())
    })
    .await
    .unwrap();
    assert_eq!(outcome.unwrap(), ShutdownOutcome::Drained);
}

#[tokio::test]
async fn persistent_map_restores_only_committed_changes_across_policy_instances() {
    storage_guest(
        "PLUMBD_PERSISTENT_MAP",
        &["denied", "write", "update", "check"],
    )
    .await;
}

#[tokio::test]
async fn typed_bucket_storage_scans_commits_validates_and_retries_across_restarts() {
    storage_guest(
        "PLUMBD_TYPED_BUCKET",
        &["denied", "write", "update", "check"],
    )
    .await;
}

#[cfg(feature = "tailscale")]
#[tokio::test]
async fn wasi_tailscale_identity_survives_restart_and_rejects_corruption() {
    storage_guest("PLUMBD_TAILSCALE", &["create", "restore"]).await;
}

async fn storage_guest(name: &str, phases: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    for &phase in phases {
        let instance = start_policy_with(
            Arc::new(DefaultPlatformHost),
            PolicyInstanceConfig {
                env: vec![(name.into(), phase.into())],
                storage: (phase != "denied").then(|| path.clone()),
                inherit_stdio: true,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(instance.wait().await.unwrap(), ShutdownOutcome::Drained);
    }
}

#[tokio::test]
async fn remote_rules_survive_failed_updates_and_restart() {
    async fn get(listener: &TcpListener, path: &str) -> (TcpStream, http::HeaderMap) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut lines = BufReader::new(&mut stream).lines();
        assert_eq!(
            lines.next_line().await.unwrap().unwrap(),
            format!("GET {path} HTTP/1.1")
        );
        let mut headers = http::HeaderMap::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.trim().parse().unwrap(),
            );
        }
        (stream, headers)
    }

    let dir = tempfile::tempdir().unwrap();
    let _ = precompiled_component().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/rules?format=dat#ignored",
        listener.local_addr().unwrap()
    );
    let serve = async move {
        let first = b"\x0a\x12\x0a\x03ONE\x12\x0b\x08\x03\x12\x07a.local";
        let wrong = b"\x0a\x12\x0a\x03TWO\x12\x0b\x08\x03\x12\x07z.local";
        let next = b"\x0a\x12\x0a\x03ONE\x12\x0b\x08\x03\x12\x07b.local";
        for (validator, status, tag, body) in [
            (None, "200 OK", "v1", &first[..]),
            (Some("v1"), "200 OK", "wrong", wrong),
            (Some("v1"), "200 OK", "large", next),
            (Some("v1"), "401 Unauthorized", "denied", b""),
            (Some("v1"), "304 Not Modified", "same", b""),
        ] {
            let (mut stream, headers) = get(&listener, "/rules?format=dat&key=a+%26%2B%3F").await;
            assert_eq!(headers["x-feed"], "test");
            assert_eq!(headers["authorization"], "Basic dXNlcjpwOmFzcw==");
            assert_eq!(
                headers
                    .get("if-none-match")
                    .map(|v| v.to_str().unwrap().to_owned()),
                validator.map(|v| format!("\"{v}\""))
            );
            let head = format!(
                "HTTP/1.1 {status}\r\nETag: \"{tag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        }

        // Two checks of a redirecting URL. Credentials stay on the original
        // origin, and the new validator belongs only to the download URL.
        let cdn = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/file", cdn.local_addr().unwrap());
        let modified = "Wed, 21 Oct 2015 07:28:00 GMT";
        for first_download in [true, false] {
            let (mut stream, headers) = get(&listener, "/rules?format=dat&key=a+%26%2B%3F").await;
            if first_download {
                assert_eq!(headers["if-none-match"], r#""same""#);
            } else {
                assert!(!headers.contains_key("if-modified-since"));
            }
            let redirect = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(redirect.as_bytes()).await.unwrap();
            let (mut download, headers) = get(&cdn, "/file").await;
            assert!(!headers.contains_key("authorization"));
            assert!(!headers.contains_key("x-feed"));
            assert!(!headers.contains_key("if-none-match"));
            if first_download {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nLast-Modified: {modified}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    next.len()
                );
                download.write_all(head.as_bytes()).await.unwrap();
                download.write_all(next).await.unwrap();
            } else {
                assert_eq!(headers["if-modified-since"], modified);
                download
                    .write_all(b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        }
    };
    let run = async {
        for phase in ["write", "update", "offline"] {
            let instance = start_policy_with(
                Arc::new(DefaultPlatformHost),
                PolicyInstanceConfig {
                    env: vec![
                        ("PLUMBD_RULE_URL".into(), url.clone()),
                        ("PLUMBD_RULE_PHASE".into(), phase.into()),
                    ],
                    storage: Some(dir.path().join("state")),
                    inherit_stdio: true,
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(instance.wait().await.unwrap(), ShutdownOutcome::Drained);
        }
    };
    tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(run, serve) })
        .await
        .unwrap();
}

#[tokio::test]
async fn wasi_tailscale_node_shutdown_is_local_to_the_interface() {
    let scenario = if cfg!(feature = "tailscale") {
        "stop"
    } else {
        "disabled"
    };
    stack_guest(Arc::new(DefaultPlatformHost), "PLUMBD_TAILSCALE", scenario).await;
}

#[tokio::test]
async fn wasi_policy_discovers_supported_protocols_and_relays_traffic() {
    let expected = [
        (cfg!(feature = "http-inbound"), "http-inbound"),
        (cfg!(feature = "socks5-inbound"), "socks5-inbound"),
        (cfg!(feature = "ss2022-inbound"), "ss2022-inbound"),
        (cfg!(feature = "vless-inbound"), "vless-inbound"),
        (cfg!(feature = "anytls-inbound"), "anytls-inbound"),
        (cfg!(feature = "hysteria2-inbound"), "hysteria2-inbound"),
        (cfg!(feature = "http-outbound"), "http-outbound"),
        (cfg!(feature = "socks5-outbound"), "socks5-outbound"),
        (cfg!(feature = "ss2022-outbound"), "ss2022-outbound"),
        (cfg!(feature = "vless-outbound"), "vless-outbound"),
        (cfg!(feature = "anytls-outbound"), "anytls-outbound"),
        (cfg!(feature = "hysteria2-outbound"), "hysteria2-outbound"),
        (cfg!(feature = "wireguard"), "wireguard"),
        (cfg!(feature = "tailscale"), "tailscale"),
    ]
    .into_iter()
    .filter_map(|(enabled, name)| enabled.then_some(name))
    .collect::<Vec<_>>()
    .join(",");
    let (target_addr, echo_task) = spawn_tagged_echo(b"cap:").await;
    let component = precompiled_component().await;
    let instance = no_direct_network_runtime()
        .start(
            Context::background(),
            Arc::new(DefaultPlatformHost),
            PolicySource::Precompiled(component),
            PolicyInstanceConfig {
                env: vec![
                    ("PLUMBD_SUPPORTED_PROTOCOLS".into(), target_addr.to_string()),
                    ("PLUMBD_EXPECT_PROTOCOLS".into(), expected),
                ],
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let outcome = tokio::time::timeout(Duration::from_secs(15), instance.wait())
        .await
        .expect("supported_protocols guest timed out")
        .unwrap();
    assert_eq!(outcome, ShutdownOutcome::Drained);
    assert_eq!(instance.engine().resource_count(), 0);
    echo_task.abort();
}

#[tokio::test]
async fn wasi_lifecycle_recovers_after_lag_and_observes_native_drain() {
    for expected in [ShutdownOutcome::Drained, ShutdownOutcome::Aborted] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let session = start_policy(vec![(
            "PLUMBD_LIFECYCLE".into(),
            listener.local_addr().unwrap().to_string(),
        )])
        .await;
        let probe = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 1);
            // Keep native work outstanding until the guest closes its connection.
            let lease = session
                .engine()
                .system()
                .bind_tcp("127.0.0.1:0".parse().unwrap())
                .unwrap()
                .prepare_connect(listener.local_addr().unwrap())
                .unwrap();
            let (outcome, ()) = tokio::join!(session.engine().drain(None), async {
                assert_eq!(stream.read_u8().await.unwrap(), 2);
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                if expected == ShutdownOutcome::Aborted {
                    let stop = session.stop(Some(Duration::ZERO)).await.unwrap();
                    assert_eq!(stop, expected);
                    assert_eq!(lease.state(), plumbd_core::conn::ConnState::Closed);
                }
                drop(lease);
            });
            assert_eq!(outcome, expected);
        };
        tokio::time::timeout(Duration::from_secs(10), probe)
            .await
            .unwrap();
        assert_eq!(session.wait().await.unwrap(), expected);
    }
}
