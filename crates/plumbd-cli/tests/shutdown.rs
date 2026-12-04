#[cfg(unix)]
#[tokio::test]
async fn cli_direct_emits_lifecycle_events_and_shuts_down_on_sigterm() {
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::process::Command;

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
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();

    let mut listen_addr = None;
    let mut saw_ready = false;
    while let Ok(Some(line)) = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
        .await
        .unwrap()
    {
        if line.contains("\"event\":\"inbound_listening\"")
            && let Some(start) = line.find("Socket(")
        {
            let rest = &line[start + 7..];
            if let Some(end) = rest.find(')') {
                listen_addr = Some(rest[..end].to_string());
            }
        }
        if line.contains("\"event\":\"engine_ready\"") {
            saw_ready = true;
            break;
        }
    }
    assert!(saw_ready, "CLI never emitted engine_ready");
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

    let mut saw_stopped = false;
    while let Ok(Some(line)) = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
        .await
        .unwrap()
    {
        if line.contains("\"event\":\"engine_stopped\"") {
            saw_stopped = true;
            break;
        }
    }
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    assert!(saw_stopped, "CLI did not emit engine_stopped");
    echo_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn cli_run_loads_wasi_policy_and_shuts_down_cleanly_on_sigterm() {
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::process::Command;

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
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();

    let mut saw_ready = false;
    while let Ok(Some(line)) = tokio::time::timeout(Duration::from_secs(15), lines.next_line())
        .await
        .unwrap()
    {
        if line.contains("\"event\":\"engine_ready\"") {
            saw_ready = true;
            break;
        }
    }
    assert!(saw_ready, "CLI run never emitted engine_ready");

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

    let mut saw_stopped = false;
    while let Ok(Some(line)) = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
        .await
        .unwrap()
    {
        if line.contains("\"event\":\"engine_stopped\"") {
            saw_stopped = true;
            break;
        }
    }
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    assert!(saw_stopped, "CLI did not emit engine_stopped");
    echo_task.abort();
}
