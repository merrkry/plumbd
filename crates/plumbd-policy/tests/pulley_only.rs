#![cfg(all(feature = "pulley", not(feature = "cranelift")))]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test asserts expected results with unwrap/expect"
)]

use plumbd_core::{DefaultPlatformHost, ShutdownOutcome};
use plumbd_host::{HostConfig, HostRuntime};
use plumbd_policy::{
    CompilerBackend, PolicyError, PolicyInstanceConfig, PolicyRuntime, PolicyRuntimeConfig,
    PolicySource, PrecompiledComponent,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

async fn spawn_echo(tag: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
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

async fn spawn_ready_server() -> (
    SocketAddr,
    mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let mut content_len = 0usize;
                let mut chunked = false;
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).await.unwrap();
                    let trimmed = hdr.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("transfer-encoding")
                            && v.to_ascii_lowercase().contains("chunked")
                        {
                            chunked = true;
                        }
                    }
                }
                let mut body = Vec::new();
                if chunked {
                    loop {
                        let mut size_line = String::new();
                        reader.read_line(&mut size_line).await.unwrap();
                        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
                        if size == 0 {
                            let mut trailer = String::new();
                            let _ = reader.read_line(&mut trailer).await;
                            break;
                        }
                        let mut chunk = vec![0u8; size];
                        reader.read_exact(&mut chunk).await.unwrap();
                        body.extend_from_slice(&chunk);
                        let mut crlf = [0u8; 2];
                        reader.read_exact(&mut crlf).await.unwrap();
                    }
                } else if content_len > 0 {
                    body.resize(content_len, 0);
                    reader.read_exact(&mut body).await.unwrap();
                }
                let _ = tx.send(String::from_utf8(body).unwrap());
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, rx, handle)
}

#[tokio::test]
async fn pulley_only_build_executes_precompiled_artifact_under_auto_and_pulley() {
    let cwasm_path = std::env::var("PLUMBD_PULLEY_CWASM")
        .expect("PLUMBD_PULLEY_CWASM must point to a Pulley-precompiled .cwasm file");
    let cwasm_bytes = std::fs::read(&cwasm_path).expect("read precompiled Pulley .cwasm");
    // SAFETY: produced by `PolicyRuntime::precompile` with `CompilerBackend::Pulley`
    // in the immediately preceding xtask step.
    let precompiled = unsafe { PrecompiledComponent::from_bytes(cwasm_bytes) };

    let (target_addr, target_task) = spawn_echo(b"pulley-only:").await;
    let (report_addr, mut report_rx, report_task) = spawn_ready_server().await;

    for backend in [CompilerBackend::Auto, CompilerBackend::Pulley] {
        let runtime = PolicyRuntime::new(PolicyRuntimeConfig {
            backend,
            allow_subprocess: false,
        })
        .unwrap();

        // Raw .wasm compilation must fail cleanly without `cranelift`.
        assert!(matches!(
            runtime.precompile(b""),
            Err(PolicyError::BackendUnavailable(_))
        ));

        let host = HostRuntime::new(
            Arc::new(DefaultPlatformHost),
            HostConfig {
                shutdown_timeout: Duration::from_secs(5),
            },
        );
        let launcher = runtime.launcher(
            PolicySource::Precompiled(precompiled.clone()),
            PolicyInstanceConfig {
                env: vec![
                    ("PLUMBD_LISTEN".into(), "127.0.0.1:0".into()),
                    ("PLUMBD_TARGET".into(), target_addr.to_string()),
                    ("PLUMBD_REPORT_AUTHORITY".into(), report_addr.to_string()),
                    ("PLUMBD_SUBPROCESS_MODE".into(), "expect_unsupported".into()),
                ],
                ..Default::default()
            },
        );

        let _engine = host.start(launcher).await.unwrap();
        let listen_addr: SocketAddr = report_rx.recv().await.unwrap().parse().unwrap();

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pulley-only:ping");

        assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    }

    target_task.abort();
    report_task.abort();
}
