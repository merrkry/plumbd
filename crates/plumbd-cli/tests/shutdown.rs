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
