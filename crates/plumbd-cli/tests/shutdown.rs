#![cfg(unix)]

use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines},
    net::{TcpListener, TcpStream},
    process::{ChildStderr, Command},
    time::Instant,
};

async fn wait_for_event(
    lines: &mut Lines<BufReader<ChildStderr>>,
    event: &str,
    timeout: Duration,
    mut on_line: impl FnMut(&str),
) {
    let deadline = Instant::now() + timeout;
    let needle = format!("\"event\":\"{event}\"");
    let mut captured = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                on_line(&line);
                if line.contains(&needle) {
                    return;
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

#[tokio::test]
async fn cli_direct_emits_lifecycle_events_and_shuts_down_on_sigterm() {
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

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .args([
            "--log-format",
            "json",
            "direct",
            "--listen",
            "127.0.0.1:0",
            "--target",
            &echo_addr.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();

    let mut listen_addr = None;
    wait_for_event(
        &mut lines,
        "inbound_listening",
        Duration::from_secs(15),
        |line| {
            if line.contains("\"event\":\"inbound_listening\"")
                && let Some(start) = line.find("Socket(")
            {
                let rest = &line[start + 7..];
                if let Some(end) = rest.find(')') {
                    listen_addr = Some(rest[..end].to_string());
                }
            }
        },
    )
    .await;
    let listen_addr = listen_addr.expect("CLI did not log listening address");

    let mut client = TcpStream::connect(&listen_addr).await.unwrap();
    client.write_all(b"hello-cli").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"hello-cli");

    // Send SIGTERM cleanly to the child process.
    let pid = child.id().unwrap();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await
        .unwrap();
    assert!(kill_status.success());

    wait_for_event(
        &mut lines,
        "engine_stopped",
        Duration::from_secs(15),
        |_| {},
    )
    .await;
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    echo_task.abort();
}

#[tokio::test]
async fn cli_run_loads_wasi_policy_and_shuts_down_cleanly_on_sigterm() {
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

    // Reserve an ephemeral loopback address for the WASI policy inbound.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .args([
            "--log-format",
            "json",
            "run",
            "--policy",
            wasm_path.to_str().unwrap(),
            "--env",
            &format!("PLUMBD_LISTEN={listen_addr}"),
            "--env",
            &format!("PLUMBD_TARGET={echo_addr}"),
            "--no-subprocess",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();

    // Debug-mode Wasmtime Cranelift JIT compilation of the guest component can
    // take >15s on loaded CI runners; allow a generous startup budget.
    wait_for_event(
        &mut lines,
        "inbound_listening",
        Duration::from_secs(60),
        |_| {},
    )
    .await;

    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    client.write_all(b"hello-wasi-cli").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"hello-wasi-cli");
    drop(client);

    let pid = child.id().unwrap();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await
        .unwrap();
    assert!(kill_status.success());

    wait_for_event(
        &mut lines,
        "engine_stopped",
        Duration::from_secs(15),
        |_| {},
    )
    .await;
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    echo_task.abort();
}
