#![cfg(all(feature = "pulley", not(feature = "cranelift")))]
#![expect(
    clippy::unwrap_used,
    reason = "integration test helpers assert expected results with unwrap"
)]

mod common;

use common::{read_http_request_head_and_body, spawn_tagged_echo, write_http_response};
use plumbd_core::{Context, DefaultPlatformHost, ShutdownOutcome};
use plumbd_engine::Engine;
use plumbd_policy::{
    CompilerBackend, PolicyError, PolicyInstanceConfig, PolicyRuntime, PolicyRuntimeConfig,
    PolicySource, PrecompiledComponent,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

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
                let (_method, _path, body) = read_http_request_head_and_body(&mut stream).await;
                let _ = tx.send(String::from_utf8(body).unwrap());
                write_http_response(&mut stream, b"ok").await;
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

    let (target_addr, target_task) = spawn_tagged_echo(b"pulley-only:").await;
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

        let prepared = runtime.prepare_policy(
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
        let engine = Arc::new(Engine::new(
            prepared.policy(),
            Arc::new(DefaultPlatformHost),
        ));
        let (startup_ctx, _startup_cancel) = Context::root();
        let session = prepared.start(startup_ctx, engine.clone()).await.unwrap();
        let listen_addr: SocketAddr = report_rx.recv().await.unwrap().parse().unwrap();

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pulley-only:ping");

        assert!(
            engine
                .drain_entry_points(Some(Duration::from_secs(5)))
                .await
        );
        let (stop_ctx, _stop_cancel) = Context::root();
        session.stop(stop_ctx).await.unwrap();
        assert_eq!(
            engine.drain(Some(Duration::from_secs(5))).await,
            ShutdownOutcome::Drained
        );
    }

    target_task.abort();
    report_task.abort();
}
