#![cfg(unix)]

use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines},
    net::{TcpListener, TcpStream},
    process::{ChildStderr, Command},
    time::Instant,
};

// Allow for debug-mode Wasmtime compilation on shared CI runners.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);

#[test]
fn licenses_are_available_without_starting_a_policy() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .env("RUST_LOG", "invalid=level")
        .arg("--licenses")
        .output()
        .unwrap();
    assert!(output.status.success());
    let licenses = String::from_utf8(output.stdout).unwrap();
    for notice in [
        "MIT License",
        "smoltcp",
        "Tailscale Inc",
        "Additional Notices for Moka",
        "Mozilla Public License Version 2.0",
        "https://crates.io/api/v1/crates/gotatun-noise/",
    ] {
        assert!(licenses.contains(notice), "missing {notice}");
    }
}

#[test]
fn invalid_options_fail_before_startup() {
    for args in [
        &[][..],
        &["--licenses", "policy.wasm"],
        &["--env", "=value", "policy.wasm"],
        &["--preopen", "dir:/dir:write", "policy.wasm"],
        &["--shutdown-timeout", "soon", "policy.wasm"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_plumbd"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

async fn wait_for_event(
    lines: &mut Lines<BufReader<ChildStderr>>,
    event: &str,
    timeout: Duration,
) -> serde_json::Value {
    let deadline = Instant::now() + timeout;
    let mut captured = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                if let Ok(mut entry) = serde_json::from_str::<serde_json::Value>(&line)
                    && entry["fields"]["event"] == event
                {
                    return entry["fields"].take();
                }
                captured.push(line);
            }
            Ok(Ok(None)) => {
                panic!(
                    "CLI stderr closed before emitting {event}; captured:\n{}",
                    captured.join("\n")
                );
            }
            Ok(Err(err)) => {
                panic!(
                    "failed reading CLI stderr while waiting for {event}: {err}; captured:\n{}",
                    captured.join("\n")
                );
            }
            Err(_) => {
                panic!(
                    "timed out after {timeout:?} waiting for {event}; captured:\n{}",
                    captured.join("\n")
                );
            }
        }
    }
}

#[expect(clippy::unwrap_used, reason = "build the integration test policy")]
fn policy() -> &'static Path {
    static POLICY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    POLICY.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let wasm_path = root.join("guests/target/wasm32-wasip3/debug/plumbd_test_policy.wasm");
        let status = std::process::Command::new("cargo")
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
            .unwrap();
        assert!(status.success(), "building plumbd-test-policy failed");

        wasm_path
    })
}

#[tokio::test]
async fn policy_receives_arguments_and_exits_without_a_signal() {
    let output = tokio::time::timeout(
        STARTUP_TIMEOUT,
        Command::new(env!("CARGO_BIN_EXE_plumbd"))
            .kill_on_drop(true)
            .args(["--env", "PLUMBD_PRINT_ARGS=1"])
            .arg(policy())
            .args(["--", "--help", "two words", "--env", "X=Y"])
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let actual = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        actual.lines().collect::<Vec<_>>(),
        [
            policy().to_str().unwrap(),
            "--help",
            "two words",
            "--env",
            "X=Y"
        ]
    );
}

#[tokio::test]
async fn policy_failure_exits_with_an_error() {
    let output = tokio::time::timeout(
        STARTUP_TIMEOUT,
        Command::new(env!("CARGO_BIN_EXE_plumbd"))
            .kill_on_drop(true)
            .args(["--env", "PLUMBD_TARGET=invalid"])
            .arg(policy())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid"));
}

#[tokio::test]
async fn policy_forwards_tcp_and_shuts_down_cleanly_on_sigterm() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf).await
                && n > 0
            {
                let _ = stream.write_all(&buf[..n]).await;
            }
            let _ = stream.shutdown().await;
        }
    });

    let mut command = Command::new(env!("CARGO_BIN_EXE_plumbd"));
    #[cfg(all(target_os = "linux", feature = "bench"))]
    let snapshot = {
        use std::os::{fd::OwnedFd, unix::net::UnixStream};
        let (parent, child) = UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        command
            .args(["--bench-observer", "events"])
            .stdin(Stdio::from(OwnedFd::from(child)));
        move || {
            use std::io::{BufRead, Write};
            (&parent).write_all(b"?").unwrap();
            let mut line = String::new();
            std::io::BufReader::new(&parent)
                .read_line(&mut line)
                .unwrap();
            serde_json::from_str::<serde_json::Value>(&line).unwrap()
        }
    };
    let mut child = command
        .args([
            "--log-format",
            "json",
            "--shutdown-timeout",
            "15s",
            "--env",
            &format!("PLUMBD_TARGET={echo_addr}"),
        ])
        .arg(policy())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();

    let listening = wait_for_event(&mut lines, "inbound_listening", STARTUP_TIMEOUT).await;
    let ready = wait_for_event(&mut lines, "test_policy_ready", STARTUP_TIMEOUT).await;
    assert_eq!(ready["attributes"]["has_stack"], false);
    assert!(ready["attributes"]["handlers"].as_u64().unwrap() >= 1);
    let listen_addr = listening["address"].as_str().unwrap();
    #[cfg(all(target_os = "linux", feature = "bench"))]
    assert_eq!(snapshot()["counters"]["dispatch_started"], 0);
    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    client.write_all(b"hello-wasi-cli").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"hello-wasi-cli");
    drop(client);

    #[cfg(all(target_os = "linux", feature = "bench"))]
    {
        let sample = snapshot();
        let counts = &sample["counters"];
        for key in [
            "opened",
            "relay",
            "dispatch_started",
            "dispatch_delivered",
            "dispatch_replies",
            "dispatch_batches",
            "tcp_established",
        ] {
            assert_eq!(counts[key], 1, "{key}: {sample}");
        }
        assert_eq!(counts["tx_bytes"], resp.len());
        assert_eq!(counts["rx_bytes"], resp.len());
        assert_eq!(sample["gauges"]["largest_batch"], 1);
    }

    let pid = child.id().unwrap();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await
        .unwrap();
    assert!(kill_status.success());

    wait_for_event(&mut lines, "engine_stopped", Duration::from_secs(15)).await;
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    echo_task.abort();
}

#[tokio::test]
async fn separate_listeners_report_readiness_and_stalled_drain() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .env("RUST_LOG", "warn,plumbd::service=info")
        .args([
            "--log-format",
            "json",
            "--shutdown-timeout",
            "1s",
            "--env",
            "PLUMBD_SS2022_LOOPBACK_PSK=MzMzMzMzMzMzMzMzMzMzMw==",
            "--env",
            &format!("PLUMBD_TARGET={}", target.local_addr().unwrap()),
        ])
        .arg(policy())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let proxy = wait_for_event(&mut lines, "inbound_listening", STARTUP_TIMEOUT).await;
    let entry = wait_for_event(&mut lines, "inbound_listening", STARTUP_TIMEOUT).await;
    assert_ne!(proxy["inbound_id"], entry["inbound_id"]);
    assert_ne!(proxy["address"], entry["address"]);
    // The second listener forwards through the first. Hold the relay open.
    let (_client, _server) = tokio::time::timeout(Duration::from_secs(10), async {
        let mut client = TcpStream::connect(entry["address"].as_str().unwrap())
            .await
            .unwrap();
        client.write_all(b"x").await.unwrap();
        let (mut server, _) = target.accept().await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'x');
        (client, server)
    })
    .await
    .unwrap();
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().unwrap().to_string()])
            .status()
            .await
            .unwrap()
            .success()
    );
    let timeout = Duration::from_secs(10);
    loop {
        let pending = wait_for_event(&mut lines, "shutdown_pending_work", timeout).await;
        if pending["resource_id"] == entry["inbound_id"] {
            assert_eq!(pending["kind"], "Inbound");
            assert_eq!(pending["draining"], true);
            assert!(pending["active_work"].as_u64().unwrap() > 0);
            break;
        }
    }
    assert_eq!(
        tokio::time::timeout(timeout, child.wait())
            .await
            .unwrap()
            .unwrap()
            .code(),
        Some(1)
    );
}
