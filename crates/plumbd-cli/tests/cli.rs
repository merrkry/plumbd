#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test setup and assertions")]

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use plumbd_logging::otlp::proto::{
    AGGREGATION_TEMPORALITY_CUMULATIVE, AnyValue, ExportLogsServiceRequest,
    ExportMetricsServiceRequest, ExportTraceServiceRequest, KeyValue, any_value, metric,
    number_data_point,
};
use prost::Message;
use std::{
    net::SocketAddr,
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines},
    net::{TcpListener, TcpStream},
    process::{ChildStderr, Command},
    sync::{Notify, oneshot},
    task::JoinHandle,
    time::Instant,
};

// Allow for debug-mode Wasmtime compilation on shared CI runners.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);

const FORBIDDEN_METRIC_KEYS: [&str; 6] = [
    "session_id",
    "source",
    "destination",
    "endpoint",
    "address",
    "target",
];

#[derive(Clone)]
struct CapturedOtlpRequest {
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

struct MockOtlpCollector {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedOtlpRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for MockOtlpCollector {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct StallGate {
    release: Arc<Notify>,
    first_hit: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl StallGate {
    fn new(release: Arc<Notify>, first_hit: Option<oneshot::Sender<()>>) -> Self {
        Self {
            release,
            first_hit: Arc::new(Mutex::new(first_hit)),
        }
    }
}

impl MockOtlpCollector {
    async fn start(stall: Option<StallGate>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_task = requests.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let requests = requests_task.clone();
                let stall = stall.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let requests = requests.clone();
                        let stall = stall.clone();
                        async move {
                            let path = req.uri().path().to_owned();
                            let headers = req.headers().clone();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            requests.lock().unwrap().push(CapturedOtlpRequest {
                                path,
                                headers,
                                body,
                            });
                            if let Some(gate) = stall {
                                if let Some(tx) = gate.first_hit.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                gate.release.notified().await;
                            }
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        Self {
            addr,
            requests,
            task,
        }
    }

    fn snapshot(&self) -> Vec<CapturedOtlpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

fn find_attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a any_value::Value> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| v.value.as_ref())
}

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
        &["--licenses", "--otlp-endpoint", "http://127.0.0.1:4318"],
        &["--env", "=value", "policy.wasm"],
        &["--preopen", "dir:/dir:write", "policy.wasm"],
        &["--shutdown-timeout", "soon", "policy.wasm"],
        &["--otlp-signals", "logs", "policy.wasm"],
        &["--otlp-endpoint", "ftp://127.0.0.1:4318", "policy.wasm"],
        &[
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-trace-sample-rate",
            "2.0",
            "policy.wasm",
        ],
        &[
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-metrics-interval",
            "0s",
            "policy.wasm",
        ],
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

async fn send_sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await
        .unwrap();
    assert!(status.success());
}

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

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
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
    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    client.write_all(b"hello-wasi-cli").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"hello-wasi-cli");
    drop(client);

    send_sigterm(child.id().unwrap()).await;

    wait_for_event(&mut lines, "engine_stopped", Duration::from_secs(15)).await;
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    echo_task.abort();
}

#[tokio::test]
async fn otlp_exports_logs_metrics_and_sampled_traces_for_policy_session() {
    let collector = MockOtlpCollector::start(None).await;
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
        .env("RUST_LOG", "info")
        .args([
            "--log-format",
            "json",
            "--shutdown-timeout",
            "15s",
            "--otlp-endpoint",
            &format!("http://{}/custom", collector.addr),
            "--otlp-signals",
            "logs,metrics,traces",
            "--otlp-log-filter",
            "info",
            "--otlp-trace-filter",
            "debug",
            "--otlp-trace-sample-rate",
            "1.0",
            "--otlp-metrics-interval",
            "200ms",
            "--otlp-shutdown-timeout",
            "5s",
            "--otlp-header",
            "x-test-auth=secret-header",
            "--otlp-service-name",
            "plumbd-cli-test",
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
    let _ready = wait_for_event(&mut lines, "test_policy_ready", STARTUP_TIMEOUT).await;
    let listen_addr = listening["address"].as_str().unwrap();

    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    client.write_all(b"hello-otlp-cli").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"hello-otlp-cli");
    drop(client);

    send_sigterm(child.id().unwrap()).await;
    wait_for_event(&mut lines, "engine_stopped", Duration::from_secs(15)).await;
    let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    echo_task.abort();

    let captured = collector.snapshot();
    assert!(!captured.is_empty(), "expected OTLP payloads");

    let mut logs = Vec::new();
    let mut metrics = Vec::new();
    let mut spans = Vec::new();

    for req in &captured {
        assert_eq!(
            req.headers
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/x-protobuf")
        );
        assert_eq!(
            req.headers.get("x-test-auth").and_then(|v| v.to_str().ok()),
            Some("secret-header")
        );
        match req.path.as_str() {
            "/custom/v1/logs" => {
                let decoded = ExportLogsServiceRequest::decode(req.body.as_ref()).unwrap();
                for rl in decoded.resource_logs {
                    let res = rl.resource.unwrap();
                    assert_eq!(
                        find_attr(&res.attributes, "service.name"),
                        Some(&any_value::Value::StringValue("plumbd-cli-test".to_owned()))
                    );
                    for sl in rl.scope_logs {
                        logs.extend(sl.log_records);
                    }
                }
            }
            "/custom/v1/metrics" => {
                let decoded = ExportMetricsServiceRequest::decode(req.body.as_ref()).unwrap();
                for rm in decoded.resource_metrics {
                    for sm in rm.scope_metrics {
                        metrics.extend(sm.metrics);
                    }
                }
            }
            "/custom/v1/traces" => {
                let decoded = ExportTraceServiceRequest::decode(req.body.as_ref()).unwrap();
                for rs in decoded.resource_spans {
                    for ss in rs.scope_spans {
                        spans.extend(ss.spans);
                    }
                }
            }
            other => panic!("unexpected OTLP path: {other}"),
        }
    }

    // Verify typed guest attributes on plumbd::policy log record.
    let ready_log = logs
        .iter()
        .find(|r| r.event_name == "test_policy_ready")
        .expect("missing test_policy_ready log record");
    assert_eq!(
        find_attr(&ready_log.attributes, "policy.has_stack"),
        Some(&any_value::Value::BoolValue(false))
    );
    let Some(any_value::Value::IntValue(handlers)) =
        find_attr(&ready_log.attributes, "policy.handlers")
    else {
        panic!("expected typed IntValue for policy.handlers: {ready_log:?}");
    };
    assert!(*handlers >= 1);
    assert!(logs.iter().any(|r| r.event_name == "inbound_listening"));
    assert!(logs.iter().any(|r| r.event_name == "engine_stopping"));
    assert!(logs.iter().any(|r| r.event_name == "engine_stopped"));

    // Verify sampled session span.
    let session_span = spans
        .iter()
        .find(|s| s.name == "session")
        .expect("missing session trace span");
    assert_eq!(session_span.trace_id.len(), 16);
    assert_eq!(session_span.span_id.len(), 8);
    assert!(session_span.end_time_unix_nano >= session_span.start_time_unix_nano);
    assert_eq!(
        find_attr(&session_span.attributes, "protocol"),
        Some(&any_value::Value::StringValue("tcp".to_owned()))
    );

    // Verify cumulative session, traffic, resource, dispatch, and exporter metrics,
    // and ensure zero high-cardinality labels appear on any metric data point.
    assert!(!metrics.is_empty(), "expected OTLP metrics");
    let max_metric_int = |name: &str, filter_attr: Option<(&str, &str)>| -> Option<i64> {
        let mut best = None;
        for m in metrics.iter().filter(|m| m.name == name) {
            let points = match &m.data {
                Some(metric::Data::Sum(sum)) => {
                    assert_eq!(
                        sum.aggregation_temporality,
                        AGGREGATION_TEMPORALITY_CUMULATIVE
                    );
                    assert!(sum.is_monotonic);
                    &sum.data_points
                }
                Some(metric::Data::Gauge(g)) => &g.data_points,
                None => continue,
            };
            for dp in points {
                if let Some((k, v)) = filter_attr
                    && find_attr(&dp.attributes, k)
                        != Some(&any_value::Value::StringValue(v.to_owned()))
                {
                    continue;
                }
                if let Some(number_data_point::Value::AsInt(val)) = dp.value {
                    best = Some(best.map_or(val, |cur: i64| cur.max(val)));
                }
            }
        }
        best
    };

    for m in &metrics {
        let points = match &m.data {
            Some(metric::Data::Sum(sum)) => &sum.data_points,
            Some(metric::Data::Gauge(g)) => &g.data_points,
            None => continue,
        };
        for dp in points {
            for kv in &dp.attributes {
                assert!(
                    !FORBIDDEN_METRIC_KEYS
                        .iter()
                        .any(|bad| kv.key.eq_ignore_ascii_case(bad)),
                    "high-cardinality label '{}' found on metric '{}'",
                    kv.key,
                    m.name
                );
            }
        }
    }

    assert!(max_metric_int("plumbd.sessions.opened", None).unwrap() >= 1);
    assert!(max_metric_int("plumbd.sessions.closed", None).unwrap() >= 1);
    assert!(max_metric_int("plumbd.sessions.decisions", Some(("decision", "relay"))).unwrap() >= 1);
    assert!(
        max_metric_int("plumbd.sessions.outcomes", Some(("outcome", "completed"))).unwrap() >= 1
    );
    assert!(
        max_metric_int("plumbd.sessions.traffic.bytes", Some(("direction", "tx"))).unwrap() >= 14
    );
    assert!(
        max_metric_int("plumbd.sessions.traffic.bytes", Some(("direction", "rx"))).unwrap() >= 14
    );
    assert!(max_metric_int("plumbd.policy.dispatch.replies", None).unwrap() >= 1);
    assert!(max_metric_int("plumbd.policy.dispatch.largest_batch", None).unwrap() >= 1);
    assert!(max_metric_int("plumbd.resources", Some(("tier", "handler"))).is_some());
    assert!(max_metric_int("plumbd.otlp.dropped", Some(("signal", "logs"))).is_some());
    assert!(max_metric_int("plumbd.otlp.export.failures", Some(("signal", "logs"))).is_some());
}

#[tokio::test]
async fn otlp_independent_filters_and_zero_sampling_rate() {
    let collector = MockOtlpCollector::start(None).await;
    let output = tokio::time::timeout(
        STARTUP_TIMEOUT,
        Command::new(env!("CARGO_BIN_EXE_plumbd"))
            .kill_on_drop(true)
            .env("RUST_LOG", "warn")
            .args([
                "--log-format",
                "json",
                "--otlp-endpoint",
                &format!("http://{}", collector.addr),
                "--otlp-signals",
                "logs,traces",
                "--otlp-log-filter",
                "info",
                "--otlp-trace-filter",
                "debug",
                "--otlp-trace-sample-rate",
                "0.0",
                "--otlp-shutdown-timeout",
                "5s",
                "--env",
                "PLUMBD_EXIT=1",
            ])
            .arg(policy())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(output.status.success(), "{:?}", output);
    // Stderr is filtered to warn so info engine_stopped must not appear on stderr.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("engine_stopped"), "stderr={stderr}");

    let captured = collector.snapshot();
    let mut logs = Vec::new();
    let mut spans = Vec::new();
    for req in &captured {
        if req.path == "/v1/logs" {
            let decoded = ExportLogsServiceRequest::decode(req.body.as_ref()).unwrap();
            for rl in decoded.resource_logs {
                for sl in rl.scope_logs {
                    logs.extend(sl.log_records);
                }
            }
        } else if req.path == "/v1/traces" {
            let decoded = ExportTraceServiceRequest::decode(req.body.as_ref()).unwrap();
            for rs in decoded.resource_spans {
                for ss in rs.scope_spans {
                    spans.extend(ss.spans);
                }
            }
        }
    }
    assert!(logs.iter().any(|r| r.event_name == "engine_stopped"));
    assert!(spans.is_empty(), "sample_rate=0.0 must export no spans");
}

#[tokio::test]
async fn otlp_unavailable_collector_shuts_down_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener);

    let output = tokio::time::timeout(
        STARTUP_TIMEOUT,
        Command::new(env!("CARGO_BIN_EXE_plumbd"))
            .kill_on_drop(true)
            .args([
                "--log-format",
                "json",
                "--otlp-endpoint",
                &format!("http://{closed_addr}"),
                "--otlp-shutdown-timeout",
                "2s",
                "--env",
                "PLUMBD_EXIT=1",
            ])
            .arg(policy())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("otlp_export_failed"), "stderr={stderr}");
}

#[tokio::test]
async fn otlp_slow_collector_honors_shutdown_timeout() {
    let release = Arc::new(Notify::new());
    let collector = MockOtlpCollector::start(Some(StallGate::new(release.clone(), None))).await;

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .args([
            "--log-format",
            "json",
            "--otlp-endpoint",
            &format!("http://{}", collector.addr),
            "--otlp-shutdown-timeout",
            "300ms",
            "--env",
            "PLUMBD_TARGET=127.0.0.1:9",
        ])
        .arg(policy())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();
    let _ready = wait_for_event(&mut lines, "test_policy_ready", STARTUP_TIMEOUT).await;

    let shutdown_start = Instant::now();
    send_sigterm(child.id().unwrap()).await;
    wait_for_event(&mut lines, "otlp_flush_timeout", Duration::from_secs(5)).await;
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(5),
        "graceful shutdown exceeded OTLP timeout bound: {:?}",
        shutdown_start.elapsed()
    );
    release.notify_waiters();
}

#[tokio::test]
async fn second_sigterm_aborts_promptly_without_waiting_for_stalled_collector() {
    let release = Arc::new(Notify::new());
    let (first_hit_tx, first_hit_rx) = oneshot::channel();
    let collector =
        MockOtlpCollector::start(Some(StallGate::new(release.clone(), Some(first_hit_tx)))).await;

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .args([
            "--log-format",
            "json",
            "--shutdown-timeout",
            "30s",
            "--otlp-endpoint",
            &format!("http://{}", collector.addr),
            "--otlp-shutdown-timeout",
            "30s",
            "--env",
            "PLUMBD_TARGET=127.0.0.1:9",
        ])
        .arg(policy())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();
    let _ready = wait_for_event(&mut lines, "test_policy_ready", STARTUP_TIMEOUT).await;

    let pid = child.id().unwrap();
    send_sigterm(pid).await;
    wait_for_event(&mut lines, "engine_stopped", Duration::from_secs(10)).await;
    // Wait until the stalled collector has received the flush request so we
    // deterministically send the second SIGTERM while OTLP flush is blocked.
    tokio::time::timeout(Duration::from_secs(5), first_hit_rx)
        .await
        .unwrap()
        .unwrap();

    let abort_start = Instant::now();
    send_sigterm(pid).await;
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !status.success(),
        "second SIGTERM should report aborted exit"
    );
    assert!(
        abort_start.elapsed() < Duration::from_secs(3),
        "second SIGTERM waited for stalled collector: {:?}",
        abort_start.elapsed()
    );
    release.notify_waiters();
}

#[tokio::test]
async fn second_sigterm_during_drain_skips_stalled_otlp_flush() {
    let release_collector = Arc::new(Notify::new());
    let collector =
        MockOtlpCollector::start(Some(StallGate::new(release_collector.clone(), None))).await;

    // Stall the policy's shutdown callback until released so the second SIGTERM arrives during drain.
    let shutdown_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shutdown_addr = shutdown_listener.local_addr().unwrap();
    let (drain_hit_tx, drain_hit_rx) = oneshot::channel();
    let release_drain = Arc::new(Notify::new());
    let release_drain_task = release_drain.clone();
    let drain_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = shutdown_listener.accept().await {
            let _ = drain_hit_tx.send(());
            release_drain_task.notified().await;
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .args([
            "--log-format",
            "json",
            "--shutdown-timeout",
            "30s",
            "--otlp-endpoint",
            &format!("http://{}", collector.addr),
            "--otlp-shutdown-timeout",
            "30s",
            "--env",
            &format!("PLUMBD_SHUTDOWN_AUTHORITY={shutdown_addr}"),
        ])
        .arg(policy())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();
    let _ready = wait_for_event(&mut lines, "test_policy_ready", STARTUP_TIMEOUT).await;

    let pid = child.id().unwrap();
    send_sigterm(pid).await;
    wait_for_event(&mut lines, "engine_stopping", Duration::from_secs(10)).await;
    tokio::time::timeout(Duration::from_secs(10), drain_hit_rx)
        .await
        .unwrap()
        .unwrap();

    let abort_start = Instant::now();
    send_sigterm(pid).await;
    wait_for_event(&mut lines, "engine_aborting", Duration::from_secs(5)).await;
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !status.success(),
        "second SIGTERM should report aborted exit"
    );
    assert!(
        abort_start.elapsed() < Duration::from_secs(3),
        "second SIGTERM waited for stalled collector: {:?}",
        abort_start.elapsed()
    );
    release_drain.notify_waiters();
    release_collector.notify_waiters();
    drain_task.abort();
}

struct TempFifo {
    path: std::path::PathBuf,
}

impl TempFifo {
    async fn create(label: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "plumbd-cli-test-{label}-{}-{id}.wasm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let status = Command::new("mkfifo").arg(&path).status().await.unwrap();
        assert!(status.success(), "mkfifo failed for {}", path.display());
        Self { path }
    }

    async fn open_writer(&self) -> std::fs::File {
        let path = self.path.clone();
        tokio::time::timeout(
            Duration::from_secs(15),
            tokio::task::spawn_blocking(move || std::fs::OpenOptions::new().write(true).open(path)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    }
}

impl Drop for TempFifo {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[tokio::test]
async fn sigterm_during_startup_flushes_queued_otlp_telemetry() {
    let collector = MockOtlpCollector::start(None).await;
    let fifo = TempFifo::create("startup-flush").await;

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .args([
            "--log-format",
            "json",
            "--otlp-endpoint",
            &format!("http://{}", collector.addr),
            "--otlp-signals",
            "logs,metrics",
            "--otlp-shutdown-timeout",
            "5s",
        ])
        .arg(&fifo.path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();

    // Opening the write end returns once plumbd opens the FIFO inside `PolicyRuntime::start`.
    let _writer = fifo.open_writer().await;

    send_sigterm(child.id().unwrap()).await;
    let stopped = wait_for_event(&mut lines, "engine_stopped", Duration::from_secs(10)).await;
    assert_eq!(stopped["message"], "stopped during startup");

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "CLI exited with {status}");

    let captured = collector.snapshot();
    let mut logs = Vec::new();
    let mut saw_metrics = false;
    for req in &captured {
        match req.path.as_str() {
            "/v1/logs" => {
                let decoded = ExportLogsServiceRequest::decode(req.body.as_ref()).unwrap();
                for rl in decoded.resource_logs {
                    for sl in rl.scope_logs {
                        logs.extend(sl.log_records);
                    }
                }
            }
            "/v1/metrics" => {
                saw_metrics = true;
            }
            other => panic!("unexpected OTLP path: {other}"),
        }
    }

    assert!(
        logs.iter().any(|r| {
            r.event_name == "engine_stopped"
                && r.body == Some(AnyValue::string("stopped during startup"))
        }),
        "expected startup engine_stopped log in flushed OTLP batch, got {logs:?}"
    );
    assert!(saw_metrics, "expected final metrics scrape on startup stop");
}

#[tokio::test]
async fn second_sigterm_during_startup_flush_aborts_promptly() {
    let release = Arc::new(Notify::new());
    let (first_hit_tx, first_hit_rx) = oneshot::channel();
    let collector =
        MockOtlpCollector::start(Some(StallGate::new(release.clone(), Some(first_hit_tx)))).await;
    let fifo = TempFifo::create("startup-abort").await;

    let mut child = Command::new(env!("CARGO_BIN_EXE_plumbd"))
        .args([
            "--log-format",
            "json",
            "--otlp-endpoint",
            &format!("http://{}", collector.addr),
            "--otlp-signals",
            "logs",
            "--otlp-shutdown-timeout",
            "30s",
        ])
        .arg(&fifo.path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();

    let _writer = fifo.open_writer().await;

    let pid = child.id().unwrap();
    send_sigterm(pid).await;
    wait_for_event(&mut lines, "engine_stopped", Duration::from_secs(10)).await;
    tokio::time::timeout(Duration::from_secs(5), first_hit_rx)
        .await
        .unwrap()
        .unwrap();

    let abort_start = Instant::now();
    send_sigterm(pid).await;
    wait_for_event(&mut lines, "otlp_flush_aborted", Duration::from_secs(5)).await;
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !status.success(),
        "second SIGTERM during startup OTLP flush should report aborted exit"
    );
    assert!(
        abort_start.elapsed() < Duration::from_secs(3),
        "second SIGTERM waited for stalled collector: {:?}",
        abort_start.elapsed()
    );
    release.notify_waiters();
}
