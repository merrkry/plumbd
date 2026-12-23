#![expect(clippy::unwrap_used, reason = "integration test setup and assertions")]

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use plumbd_logging::{
    MetricAttr, MetricFamily, MetricKind, MetricPoint, MetricsSource, OtlpConfig, OtlpEndpoint,
    OtlpHeader, OtlpSignals, build_subscriber_with_otlp,
    otlp::{
        proto::{
            AGGREGATION_TEMPORALITY_CUMULATIVE, AnyValue, ExportLogsPartialSuccess,
            ExportLogsServiceRequest, ExportLogsServiceResponse, ExportMetricsPartialSuccess,
            ExportMetricsServiceRequest, ExportMetricsServiceResponse, ExportTracePartialSuccess,
            ExportTraceServiceRequest, ExportTraceServiceResponse, Gauge, InstrumentationScope,
            KeyValue, LogRecord, Metric, NumberDataPoint, Resource, ResourceLogs, ResourceMetrics,
            ResourceSpans, SEVERITY_NUMBER_ERROR, SEVERITY_NUMBER_INFO, SPAN_KIND_INTERNAL,
            STATUS_CODE_ERROR, ScopeLogs, ScopeMetrics, ScopeSpans, Span, SpanEvent, SpanStatus,
            Sum, TRACE_FLAG_SAMPLED, any_value, metric, number_data_point,
        },
        redact::REDACTED_VALUE,
    },
};
use prost::{
    Message,
    encoding::{WireType, decode_key, skip_field},
};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Notify, oneshot},
    task::JoinHandle,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::ring,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tracing_subscriber::EnvFilter;

#[derive(Clone)]
struct CapturedRequest {
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

struct MockCollector {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for MockCollector {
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

type ResponseFactory = Arc<dyn Fn(&str) -> (StatusCode, Bytes) + Send + Sync>;

impl MockCollector {
    async fn start_http(stall: Option<StallGate>) -> Self {
        Self::start_http_with_responder(stall, Arc::new(|_| (StatusCode::OK, Bytes::new()))).await
    }

    async fn start_http_with_responder(
        stall: Option<StallGate>,
        responder: ResponseFactory,
    ) -> Self {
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
                let responder = responder.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let requests = requests.clone();
                        let stall = stall.clone();
                        let responder = responder.clone();
                        async move {
                            let path = req.uri().path().to_owned();
                            let headers = req.headers().clone();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let (status, resp_body) = responder(&path);
                            requests.lock().push(CapturedRequest {
                                path,
                                headers,
                                body,
                            });
                            if let Some(gate) = stall {
                                if let Some(tx) = gate.first_hit.lock().take() {
                                    let _ = tx.send(());
                                }
                                gate.release.notified().await;
                            }
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(resp_body))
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

    async fn start_https() -> (Self, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_pem = cert.signing_key.serialize_pem().into_bytes();

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();

        #[expect(
            deprecated,
            reason = "ring provider matches workspace TLS configuration"
        )]
        let provider = Arc::new(ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_task = requests.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let requests = requests_task.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |req: Request<Incoming>| {
                        let requests = requests.clone();
                        async move {
                            let path = req.uri().path().to_owned();
                            let headers = req.headers().clone();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            requests.lock().push(CapturedRequest {
                                path,
                                headers,
                                body,
                            });
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(tls_stream), service)
                        .await;
                });
            }
        });

        (
            Self {
                addr,
                requests,
                task,
            },
            cert_pem,
        )
    }

    fn snapshot(&self) -> Vec<CapturedRequest> {
        self.requests.lock().clone()
    }
}

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().clone()).unwrap()
    }
}

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(self.0.clone())
    }
}

struct StaticMetrics;

impl MetricsSource for StaticMetrics {
    fn collect(&self, out: &mut Vec<MetricFamily>) {
        const RELAY: [MetricAttr; 1] = [MetricAttr::new("decision", "relay")];
        out.push(MetricFamily {
            name: "plumbd.test.counter",
            description: "Cumulative test counter",
            unit: "{item}",
            kind: MetricKind::Counter,
            points: vec![MetricPoint::with_attrs(&RELAY, 7)],
        });
        out.push(MetricFamily {
            name: "plumbd.test.gauge",
            description: "Point-in-time test gauge",
            unit: "{item}",
            kind: MetricKind::Gauge,
            points: vec![MetricPoint::new(3)],
        });
    }
}

fn wire_tags(bytes: &[u8]) -> HashMap<u32, Vec<WireType>> {
    let mut cursor = bytes;
    let mut tags: HashMap<u32, Vec<WireType>> = HashMap::new();
    let ctx = prost::encoding::DecodeContext::default();
    while !cursor.is_empty() {
        let (tag, wire_type) = decode_key(&mut cursor).unwrap();
        tags.entry(tag).or_default().push(wire_type);
        skip_field(wire_type, tag, &mut cursor, ctx.clone()).unwrap();
    }
    tags
}

fn find_attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a any_value::Value> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| v.value.as_ref())
}

#[test]
fn protobuf_wire_tags_match_opentelemetry_spec() {
    // LogRecord wire tags and types against opentelemetry/proto/logs/v1/logs.proto.
    let log = LogRecord {
        time_unix_nano: 1_700_000_000_000_000_001,
        severity_number: SEVERITY_NUMBER_INFO,
        severity_text: "INFO".to_owned(),
        body: Some(AnyValue::string("hello")),
        attributes: vec![KeyValue::new("k", AnyValue::int(5))],
        dropped_attributes_count: 1,
        flags: TRACE_FLAG_SAMPLED,
        trace_id: vec![1; 16],
        span_id: vec![2; 8],
        observed_time_unix_nano: 1_700_000_000_000_000_002,
        event_name: "demo".to_owned(),
    };
    let log_tags = wire_tags(&log.encode_to_vec());
    assert_eq!(log_tags[&1], vec![WireType::SixtyFourBit]);
    assert_eq!(log_tags[&2], vec![WireType::Varint]);
    assert_eq!(log_tags[&3], vec![WireType::LengthDelimited]);
    assert_eq!(log_tags[&5], vec![WireType::LengthDelimited]);
    assert_eq!(log_tags[&6], vec![WireType::LengthDelimited]);
    assert_eq!(log_tags[&7], vec![WireType::Varint]);
    assert_eq!(log_tags[&8], vec![WireType::ThirtyTwoBit]);
    assert_eq!(log_tags[&9], vec![WireType::LengthDelimited]);
    assert_eq!(log_tags[&10], vec![WireType::LengthDelimited]);
    assert_eq!(log_tags[&11], vec![WireType::SixtyFourBit]);
    assert_eq!(log_tags[&12], vec![WireType::LengthDelimited]);

    // NumberDataPoint wire tags against opentelemetry/proto/metrics/v1/metrics.proto.
    let int_dp = NumberDataPoint {
        start_time_unix_nano: 100,
        time_unix_nano: 200,
        value: Some(number_data_point::Value::AsInt(42)),
        attributes: vec![KeyValue::new("decision", AnyValue::string("relay"))],
        flags: 1,
    };
    let dp_tags = wire_tags(&int_dp.encode_to_vec());
    assert_eq!(dp_tags[&2], vec![WireType::SixtyFourBit]);
    assert_eq!(dp_tags[&3], vec![WireType::SixtyFourBit]);
    assert_eq!(dp_tags[&6], vec![WireType::SixtyFourBit]);
    assert_eq!(dp_tags[&7], vec![WireType::LengthDelimited]);
    assert_eq!(dp_tags[&8], vec![WireType::Varint]);

    let double_dp = NumberDataPoint {
        start_time_unix_nano: 0,
        time_unix_nano: 200,
        value: Some(number_data_point::Value::AsDouble(1.5)),
        attributes: Vec::new(),
        flags: 0,
    };
    assert_eq!(
        wire_tags(&double_dp.encode_to_vec())[&4],
        vec![WireType::SixtyFourBit]
    );

    // Metric Sum (=7) and Gauge (=5) tags.
    let sum_metric = Metric {
        name: "m.sum".to_owned(),
        description: "desc".to_owned(),
        unit: "1".to_owned(),
        data: Some(metric::Data::Sum(Sum {
            data_points: vec![int_dp.clone()],
            aggregation_temporality: AGGREGATION_TEMPORALITY_CUMULATIVE,
            is_monotonic: true,
        })),
    };
    let sum_metric_tags = wire_tags(&sum_metric.encode_to_vec());
    assert_eq!(sum_metric_tags[&1], vec![WireType::LengthDelimited]);
    assert_eq!(sum_metric_tags[&2], vec![WireType::LengthDelimited]);
    assert_eq!(sum_metric_tags[&3], vec![WireType::LengthDelimited]);
    assert_eq!(sum_metric_tags[&7], vec![WireType::LengthDelimited]);

    let gauge_metric = Metric {
        name: "m.gauge".to_owned(),
        description: String::new(),
        unit: String::new(),
        data: Some(metric::Data::Gauge(Gauge {
            data_points: vec![int_dp],
        })),
    };
    assert_eq!(
        wire_tags(&gauge_metric.encode_to_vec())[&5],
        vec![WireType::LengthDelimited]
    );

    // Span and SpanStatus wire tags against opentelemetry/proto/trace/v1/trace.proto.
    let span = Span {
        trace_id: vec![1; 16],
        span_id: vec![2; 8],
        trace_state: "a=b".to_owned(),
        parent_span_id: vec![3; 8],
        name: "session".to_owned(),
        kind: SPAN_KIND_INTERNAL,
        start_time_unix_nano: 10,
        end_time_unix_nano: 20,
        attributes: vec![KeyValue::new("protocol", AnyValue::string("tcp"))],
        dropped_attributes_count: 1,
        events: vec![SpanEvent {
            time_unix_nano: 15,
            name: "err".to_owned(),
            attributes: Vec::new(),
            dropped_attributes_count: 0,
        }],
        dropped_events_count: 1,
        dropped_links_count: 1,
        status: Some(SpanStatus {
            message: "boom".to_owned(),
            code: STATUS_CODE_ERROR,
        }),
        flags: TRACE_FLAG_SAMPLED,
    };
    let span_tags = wire_tags(&span.encode_to_vec());
    assert_eq!(span_tags[&1], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&2], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&3], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&4], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&5], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&6], vec![WireType::Varint]);
    assert_eq!(span_tags[&7], vec![WireType::SixtyFourBit]);
    assert_eq!(span_tags[&8], vec![WireType::SixtyFourBit]);
    assert_eq!(span_tags[&9], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&10], vec![WireType::Varint]);
    assert_eq!(span_tags[&11], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&12], vec![WireType::Varint]);
    assert_eq!(span_tags[&14], vec![WireType::Varint]);
    assert_eq!(span_tags[&15], vec![WireType::LengthDelimited]);
    assert_eq!(span_tags[&16], vec![WireType::ThirtyTwoBit]);

    // Envelope roundtrip check.
    let logs_req = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource::default()),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope::default()),
                log_records: vec![log],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };
    assert_eq!(
        ExportLogsServiceRequest::decode(logs_req.encode_to_vec().as_slice()).unwrap(),
        logs_req
    );
    let metrics_req = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource::default()),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(InstrumentationScope::default()),
                metrics: vec![sum_metric, gauge_metric],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };
    assert_eq!(
        ExportMetricsServiceRequest::decode(metrics_req.encode_to_vec().as_slice()).unwrap(),
        metrics_req
    );
    let trace_req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource::default()),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope::default()),
                spans: vec![span],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };
    assert_eq!(
        ExportTraceServiceRequest::decode(trace_req.encode_to_vec().as_slice()).unwrap(),
        trace_req
    );

    // Export*ServiceResponse and partial_success wire tags against
    // opentelemetry/proto/collector/{logs,metrics,trace}/v1/*_service.proto.
    let logs_ps = ExportLogsPartialSuccess {
        rejected_log_records: 3,
        error_message: "bad logs".to_owned(),
    };
    let logs_ps_tags = wire_tags(&logs_ps.encode_to_vec());
    assert_eq!(logs_ps_tags[&1], vec![WireType::Varint]);
    assert_eq!(logs_ps_tags[&2], vec![WireType::LengthDelimited]);
    let logs_resp = ExportLogsServiceResponse {
        partial_success: Some(logs_ps),
    };
    let logs_resp_bytes = logs_resp.encode_to_vec();
    assert_eq!(
        wire_tags(&logs_resp_bytes)[&1],
        vec![WireType::LengthDelimited]
    );
    assert_eq!(
        ExportLogsServiceResponse::decode(logs_resp_bytes.as_slice()).unwrap(),
        logs_resp
    );

    let metrics_ps = ExportMetricsPartialSuccess {
        rejected_data_points: 5,
        error_message: "bad metrics".to_owned(),
    };
    let metrics_ps_tags = wire_tags(&metrics_ps.encode_to_vec());
    assert_eq!(metrics_ps_tags[&1], vec![WireType::Varint]);
    assert_eq!(metrics_ps_tags[&2], vec![WireType::LengthDelimited]);
    let metrics_resp = ExportMetricsServiceResponse {
        partial_success: Some(metrics_ps),
    };
    let metrics_resp_bytes = metrics_resp.encode_to_vec();
    assert_eq!(
        wire_tags(&metrics_resp_bytes)[&1],
        vec![WireType::LengthDelimited]
    );
    assert_eq!(
        ExportMetricsServiceResponse::decode(metrics_resp_bytes.as_slice()).unwrap(),
        metrics_resp
    );

    let trace_ps = ExportTracePartialSuccess {
        rejected_spans: 2,
        error_message: "bad spans".to_owned(),
    };
    let trace_ps_tags = wire_tags(&trace_ps.encode_to_vec());
    assert_eq!(trace_ps_tags[&1], vec![WireType::Varint]);
    assert_eq!(trace_ps_tags[&2], vec![WireType::LengthDelimited]);
    let trace_resp = ExportTraceServiceResponse {
        partial_success: Some(trace_ps),
    };
    let trace_resp_bytes = trace_resp.encode_to_vec();
    assert_eq!(
        wire_tags(&trace_resp_bytes)[&1],
        vec![WireType::LengthDelimited]
    );
    assert_eq!(
        ExportTraceServiceResponse::decode(trace_resp_bytes.as_slice()).unwrap(),
        trace_resp
    );
}

#[test]
fn endpoint_and_header_validation_rejects_malformed_inputs() {
    let ipv6 = OtlpEndpoint::parse("http://[::1]:4318/otlp/").unwrap();
    assert_eq!(ipv6.host(), "::1");
    assert_eq!(ipv6.port(), 4318);
    assert_eq!(ipv6.signal_path("/v1/logs"), "/otlp/v1/logs");

    let https_default = OtlpEndpoint::parse("https://otel.example.com").unwrap();
    assert_eq!(https_default.port(), 443);
    assert_eq!(https_default.signal_path("/v1/metrics"), "/v1/metrics");

    for bad in [
        "",
        "ftp://127.0.0.1:4318",
        "http://",
        "http://user:pass@127.0.0.1:4318",
        "http://127.0.0.1:0",
        "http://127.0.0.1:4318?foo=bar",
        "http://127.0.0.1:4318#frag",
        "http://::1:4318",
        "http://[::1",
    ] {
        assert!(
            OtlpEndpoint::parse(bad).is_err(),
            "expected error for {bad}"
        );
    }

    assert!(OtlpHeader::parse("x-api-key=secret").is_ok());
    for bad in [
        "missing-equals",
        "=value",
        "host=override",
        "Content-Type=application/json",
        "content-length=10",
    ] {
        assert!(OtlpHeader::parse(bad).is_err(), "expected error for {bad}");
    }

    assert_eq!(
        OtlpSignals::parse("logs,traces").unwrap(),
        OtlpSignals {
            logs: true,
            metrics: false,
            traces: true
        }
    );
    assert!(OtlpSignals::parse("").is_err());
    assert!(OtlpSignals::parse("logs,bogus").is_err());
}

#[tokio::test]
async fn exports_all_signals_typed_guest_attributes_headers_and_excludes_internal_targets() {
    let collector = MockCollector::start_http(None).await;
    let endpoint = OtlpEndpoint::parse(&format!("http://{}/ingest/", collector.addr)).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.service_name = "plumbd-unit".to_owned();
    cfg.log_filter = "info".to_owned();
    cfg.trace_filter = "debug".to_owned();
    cfg.trace_sample_rate = 1.0;
    cfg.metrics_interval = Duration::from_secs(60);
    cfg.headers = vec![OtlpHeader::parse("x-api-token=secret-123").unwrap()];

    let stderr = SharedBuffer::default();
    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("info"),
        stderr,
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    guard.set_metrics_source(Arc::new(StaticMetrics));

    tracing::subscriber::with_default(subscriber, || {
        let outer = tracing::debug_span!("outer_op", kind = "proxy");
        let _outer_enter = outer.enter();
        let inner = tracing::debug_span!("inner_op", attempts = 2u64);
        let _inner_enter = inner.enter();

        let guest_attrs = serde_json::json!({
            "text": "hello",
            "count": 42u64,
            "delta": -7i64,
            "ratio": 0.25f64,
            "enabled": true,
        });
        tracing::event!(
            target: "plumbd::policy",
            tracing::Level::INFO,
            event = "guest_ready",
            message = "Policy initialized",
            attributes = %guest_attrs
        );
        tracing::error!(event = "inner_failure", "operation failed");

        // Recursive/internal targets must never be exported.
        tracing::warn!(target: "plumbd::otlp", "internal exporter warning");
        tracing::info!(target: "hyper::client", "hyper noise");
        tracing::info!(target: "rustls::conn", "rustls noise");
        tracing::info!(target: "h2::codec", "h2 noise");
    });

    assert!(guard.flush(Duration::from_secs(5)).await);
    let captured = collector.snapshot();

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
            req.headers.get("x-api-token").and_then(|v| v.to_str().ok()),
            Some("secret-123")
        );
        match req.path.as_str() {
            "/ingest/v1/logs" => {
                let decoded = ExportLogsServiceRequest::decode(req.body.as_ref()).unwrap();
                for rl in decoded.resource_logs {
                    let res = rl.resource.unwrap();
                    assert_eq!(
                        find_attr(&res.attributes, "service.name"),
                        Some(&any_value::Value::StringValue("plumbd-unit".to_owned()))
                    );
                    for sl in rl.scope_logs {
                        logs.extend(sl.log_records);
                    }
                }
            }
            "/ingest/v1/metrics" => {
                let decoded = ExportMetricsServiceRequest::decode(req.body.as_ref()).unwrap();
                for rm in decoded.resource_metrics {
                    for sm in rm.scope_metrics {
                        metrics.extend(sm.metrics);
                    }
                }
            }
            "/ingest/v1/traces" => {
                let decoded = ExportTraceServiceRequest::decode(req.body.as_ref()).unwrap();
                for rs in decoded.resource_spans {
                    for ss in rs.scope_spans {
                        spans.extend(ss.spans);
                    }
                }
            }
            other => panic!("unexpected path: {other}"),
        }
    }

    // Verify spans and parent-child correlation.
    assert_eq!(spans.len(), 2, "expected outer_op and inner_op spans");
    let outer_span = spans.iter().find(|s| s.name == "outer_op").unwrap();
    let inner_span = spans.iter().find(|s| s.name == "inner_op").unwrap();
    assert_eq!(outer_span.trace_id.len(), 16);
    assert_eq!(outer_span.span_id.len(), 8);
    assert!(outer_span.parent_span_id.is_empty());
    assert_eq!(inner_span.trace_id, outer_span.trace_id);
    assert_eq!(inner_span.parent_span_id, outer_span.span_id);
    assert!(inner_span.end_time_unix_nano >= inner_span.start_time_unix_nano);
    assert_eq!(
        inner_span.status.as_ref().map(|s| s.code),
        Some(STATUS_CODE_ERROR)
    );

    // Verify logs: only guest_ready and inner_failure (no internal targets).
    assert_eq!(logs.len(), 2, "internal targets must be excluded: {logs:?}");
    let policy_log = logs.iter().find(|r| r.event_name == "guest_ready").unwrap();
    assert_eq!(policy_log.severity_number, SEVERITY_NUMBER_INFO);
    assert_eq!(
        policy_log.body,
        Some(AnyValue::string("Policy initialized"))
    );
    assert_eq!(policy_log.trace_id, inner_span.trace_id);
    assert_eq!(policy_log.span_id, inner_span.span_id);
    assert_eq!(policy_log.flags, TRACE_FLAG_SAMPLED);
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.text"),
        Some(&any_value::Value::StringValue("hello".to_owned()))
    );
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.count"),
        Some(&any_value::Value::IntValue(42))
    );
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.delta"),
        Some(&any_value::Value::IntValue(-7))
    );
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.ratio"),
        Some(&any_value::Value::DoubleValue(0.25))
    );
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.enabled"),
        Some(&any_value::Value::BoolValue(true))
    );

    let err_log = logs
        .iter()
        .find(|r| r.event_name == "inner_failure")
        .unwrap();
    assert_eq!(err_log.severity_number, SEVERITY_NUMBER_ERROR);

    // Verify cumulative Sum, Gauge, and exporter health metrics.
    let counter = metrics
        .iter()
        .find(|m| m.name == "plumbd.test.counter")
        .unwrap();
    let Some(metric::Data::Sum(sum)) = &counter.data else {
        panic!("expected Sum for plumbd.test.counter");
    };
    assert_eq!(
        sum.aggregation_temporality,
        AGGREGATION_TEMPORALITY_CUMULATIVE
    );
    assert!(sum.is_monotonic);
    assert_eq!(sum.data_points.len(), 1);
    assert!(sum.data_points[0].start_time_unix_nano > 0);
    assert_eq!(
        sum.data_points[0].value,
        Some(number_data_point::Value::AsInt(7))
    );

    let gauge = metrics
        .iter()
        .find(|m| m.name == "plumbd.test.gauge")
        .unwrap();
    let Some(metric::Data::Gauge(g)) = &gauge.data else {
        panic!("expected Gauge for plumbd.test.gauge");
    };
    assert_eq!(g.data_points[0].start_time_unix_nano, 0);
    assert_eq!(
        g.data_points[0].value,
        Some(number_data_point::Value::AsInt(3))
    );
    assert!(metrics.iter().any(|m| m.name == "plumbd.otlp.dropped"));
    assert!(metrics.iter().any(|m| m.name == "plumbd.otlp.rejected"));
    assert!(
        metrics
            .iter()
            .any(|m| m.name == "plumbd.otlp.export.failures")
    );
}

#[tokio::test]
async fn exports_over_https_with_custom_ca() {
    let (collector, ca_pem) = MockCollector::start_https().await;
    let endpoint = OtlpEndpoint::parse(&format!("https://{}", collector.addr)).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: false,
    };
    cfg.extra_ca_pem = Some(ca_pem);

    let (subscriber, guard) = build_subscriber_with_otlp(
        false,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(event = "tls_ok", "exported over https");
    });

    assert!(guard.flush(Duration::from_secs(5)).await);
    let captured = collector.snapshot();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "/v1/logs");
    let decoded = ExportLogsServiceRequest::decode(captured[0].body.as_ref()).unwrap();
    assert_eq!(
        decoded.resource_logs[0].scope_logs[0].log_records[0].event_name,
        "tls_ok"
    );
}

#[tokio::test]
async fn redacts_sensitive_attributes_across_logs_spans_and_policy_events() {
    let collector = MockCollector::start_http(None).await;
    let endpoint = OtlpEndpoint::parse(&format!("http://{}", collector.addr)).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: true,
    };
    cfg.trace_sample_rate = 1.0;

    let (subscriber, guard) = build_subscriber_with_otlp(
        false,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::debug_span!(
            "sensitive_span",
            password = "raw-password",
            preshared_key = "raw-psk",
            safe = "visible"
        );
        let _enter = span.enter();
        tracing::info!(
            event = "host_secrets",
            api_secret = "s1",
            bearer_token = "t1",
            Authorization = "Bearer abc",
            cookie = "sid=123",
            credential = "cred",
            private_key = "pk",
            auth_key = "tskey",
            obfs_password = "obfs",
            normal_field = "keep-me",
            "host log"
        );
        let guest_attrs = serde_json::json!({
            "obfs-password": "guest-obfs",
            "wg.private_key": "guest-priv",
            "safe_num": 99
        });
        tracing::event!(
            target: "plumbd::policy",
            tracing::Level::INFO,
            event = "policy_secrets",
            message = "guest log",
            attributes = %guest_attrs
        );
    });

    assert!(guard.flush(Duration::from_secs(5)).await);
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

    let span = spans.iter().find(|s| s.name == "sensitive_span").unwrap();
    let redacted = Some(&any_value::Value::StringValue(REDACTED_VALUE.to_owned()));
    assert_eq!(find_attr(&span.attributes, "password"), redacted);
    assert_eq!(find_attr(&span.attributes, "preshared_key"), redacted);
    assert_eq!(
        find_attr(&span.attributes, "safe"),
        Some(&any_value::Value::StringValue("visible".to_owned()))
    );

    let host_log = logs
        .iter()
        .find(|r| r.event_name == "host_secrets")
        .unwrap();
    for key in [
        "api_secret",
        "bearer_token",
        "Authorization",
        "cookie",
        "credential",
        "private_key",
        "auth_key",
        "obfs_password",
    ] {
        assert_eq!(
            find_attr(&host_log.attributes, key),
            redacted,
            "key {key} must be redacted"
        );
    }
    assert_eq!(
        find_attr(&host_log.attributes, "normal_field"),
        Some(&any_value::Value::StringValue("keep-me".to_owned()))
    );

    let policy_log = logs
        .iter()
        .find(|r| r.event_name == "policy_secrets")
        .unwrap();
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.obfs-password"),
        redacted
    );
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.wg.private_key"),
        redacted
    );
    assert_eq!(
        find_attr(&policy_log.attributes, "policy.safe_num"),
        Some(&any_value::Value::IntValue(99))
    );
}

#[tokio::test]
async fn independent_filters_and_sampling_rate_zero_vs_one() {
    // Part A: stderr=warn, otlp_logs=info, otlp_traces=debug, sample_rate=0.0.
    let collector_zero = MockCollector::start_http(None).await;
    let endpoint = OtlpEndpoint::parse(&format!("http://{}", collector_zero.addr)).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: true,
    };
    cfg.log_filter = "info".to_owned();
    cfg.trace_filter = "debug".to_owned();
    cfg.trace_sample_rate = 0.0;

    let stderr = SharedBuffer::default();
    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("warn"),
        stderr.clone(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::debug_span!("unsampled_root");
        let _enter = span.enter();
        let child = tracing::debug_span!("unsampled_child");
        let _child_enter = child.enter();
        tracing::debug!(event = "debug_only", "debug message");
        tracing::info!(event = "info_only", "info message");
        tracing::warn!(event = "warn_both", "warn message");
    });

    assert!(guard.flush(Duration::from_secs(5)).await);
    let stderr_text = stderr.contents();
    assert!(!stderr_text.contains("debug_only"));
    assert!(!stderr_text.contains("info_only"));
    assert!(stderr_text.contains("warn_both"));

    let mut logs = Vec::new();
    let mut spans = Vec::new();
    for req in collector_zero.snapshot() {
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
    assert!(spans.is_empty(), "sample_rate=0.0 must export zero spans");
    let event_names: Vec<&str> = logs.iter().map(|r| r.event_name.as_str()).collect();
    assert_eq!(event_names, vec!["info_only", "warn_both"]);
    assert!(logs.iter().all(|r| r.trace_id.is_empty()));

    // Part B: sample_rate=1.0 exports parent-child spans and correlates logs.
    let collector_one = MockCollector::start_http(None).await;
    let endpoint = OtlpEndpoint::parse(&format!("http://{}", collector_one.addr)).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: true,
    };
    cfg.log_filter = "info".to_owned();
    cfg.trace_filter = "debug".to_owned();
    cfg.trace_sample_rate = 1.0;

    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("warn"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        let root = tracing::debug_span!("sampled_root");
        let _root = root.enter();
        let child = tracing::debug_span!("sampled_child");
        let _child = child.enter();
        tracing::info!(event = "correlated_info", "inside sampled child");
    });

    assert!(guard.flush(Duration::from_secs(5)).await);
    let mut logs_one = Vec::new();
    let mut spans_one = Vec::new();
    for req in collector_one.snapshot() {
        if req.path == "/v1/logs" {
            let decoded = ExportLogsServiceRequest::decode(req.body.as_ref()).unwrap();
            for rl in decoded.resource_logs {
                for sl in rl.scope_logs {
                    logs_one.extend(sl.log_records);
                }
            }
        } else if req.path == "/v1/traces" {
            let decoded = ExportTraceServiceRequest::decode(req.body.as_ref()).unwrap();
            for rs in decoded.resource_spans {
                for ss in rs.scope_spans {
                    spans_one.extend(ss.spans);
                }
            }
        }
    }
    let root = spans_one.iter().find(|s| s.name == "sampled_root").unwrap();
    let child = spans_one
        .iter()
        .find(|s| s.name == "sampled_child")
        .unwrap();
    assert_eq!(child.trace_id, root.trace_id);
    assert_eq!(child.parent_span_id, root.span_id);
    let correlated = logs_one
        .iter()
        .find(|r| r.event_name == "correlated_info")
        .unwrap();
    assert_eq!(correlated.trace_id, root.trace_id);
    assert_eq!(correlated.span_id, child.span_id);
}

#[tokio::test]
async fn unavailable_collector_records_failures_without_blocking() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener);

    let endpoint = OtlpEndpoint::parse(&format!("http://{closed_addr}")).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.trace_sample_rate = 1.0;
    cfg.request_timeout = Duration::from_secs(2);

    let (subscriber, guard) = build_subscriber_with_otlp(
        false,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::debug_span!("failing_span");
        let _enter = span.enter();
        tracing::info!(event = "failing_log", "collector is down");
    });

    assert!(guard.flush(Duration::from_secs(5)).await);
    let stats = guard.stats();
    assert!(stats.export_failures_logs >= 1, "{stats:?}");
    assert!(stats.export_failures_metrics >= 1, "{stats:?}");
    assert!(stats.export_failures_traces >= 1, "{stats:?}");
    assert_eq!(stats.dropped_logs, 0);
    assert_eq!(stats.dropped_spans, 0);
}

#[tokio::test]
async fn slow_collector_drops_queue_overflow_and_honors_flush_timeout() {
    let release = Arc::new(Notify::new());
    let (first_hit_tx, first_hit_rx) = oneshot::channel();
    let collector =
        MockCollector::start_http(Some(StallGate::new(release.clone(), Some(first_hit_tx)))).await;

    let endpoint = OtlpEndpoint::parse(&format!("http://{}", collector.addr)).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: false,
    };
    cfg.log_queue_capacity = 4;
    cfg.batch_flush_interval = Duration::from_millis(5);
    cfg.request_timeout = Duration::from_secs(30);

    let (subscriber, guard) = build_subscriber_with_otlp(
        false,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();

    let dispatch = tracing::Dispatch::new(subscriber);
    // Trigger one batch so the logs worker enters the stalled collector handler.
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::info!(event = "trigger_stall", "stalling worker");
    });
    tokio::time::timeout(Duration::from_secs(5), first_hit_rx)
        .await
        .unwrap()
        .unwrap();

    // Flood beyond queue capacity (4): hot path must never block and drops overflow.
    let emit_start = Instant::now();
    tracing::dispatcher::with_default(&dispatch, || {
        for idx in 0..32u64 {
            tracing::info!(event = "overflow", idx, "burst message");
        }
    });
    assert!(
        emit_start.elapsed() < Duration::from_secs(1),
        "hot path blocked on full queue"
    );
    assert!(
        guard.stats().dropped_logs >= 24,
        "expected dropped logs, got {:?}",
        guard.stats()
    );

    // Graceful flush must respect the short timeout rather than waiting 30s.
    let flush_start = Instant::now();
    let flushed = guard.flush(Duration::from_millis(150)).await;
    assert!(!flushed, "flush should time out against stalled collector");
    assert!(
        flush_start.elapsed() < Duration::from_secs(2),
        "flush exceeded shutdown timeout bound: {:?}",
        flush_start.elapsed()
    );

    guard.abort();
    release.notify_waiters();
}

#[tokio::test]
async fn partial_success_responses_record_rejections_without_retrying() {
    let logs_body = Bytes::from(
        ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 2,
                error_message: "2 logs dropped".to_owned(),
            }),
        }
        .encode_to_vec(),
    );
    let metrics_body = Bytes::from(
        ExportMetricsServiceResponse {
            partial_success: Some(ExportMetricsPartialSuccess {
                rejected_data_points: 3,
                error_message: "3 points dropped".to_owned(),
            }),
        }
        .encode_to_vec(),
    );
    let traces_body = Bytes::from(
        ExportTraceServiceResponse {
            partial_success: Some(ExportTracePartialSuccess {
                rejected_spans: 1,
                error_message: "1 span dropped".to_owned(),
            }),
        }
        .encode_to_vec(),
    );

    let collector = MockCollector::start_http_with_responder(
        None,
        Arc::new(move |path| match path {
            "/v1/logs" => (StatusCode::OK, logs_body.clone()),
            "/v1/metrics" => (StatusCode::OK, metrics_body.clone()),
            "/v1/traces" => (StatusCode::OK, traces_body.clone()),
            _ => (StatusCode::NOT_FOUND, Bytes::new()),
        }),
    )
    .await;

    let endpoint = OtlpEndpoint::parse(&format!("http://{}", collector.addr)).unwrap();
    let mut cfg = OtlpConfig::new(endpoint);
    cfg.trace_sample_rate = 1.0;
    cfg.metrics_interval = Duration::from_secs(60);

    let stderr = SharedBuffer::default();
    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("warn"),
        stderr.clone(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    guard.set_metrics_source(Arc::new(StaticMetrics));

    let dispatch = tracing::Dispatch::new(subscriber);
    tracing::dispatcher::with_default(&dispatch, || {
        let span = tracing::debug_span!("partial_span");
        let _enter = span.enter();
        tracing::info!(event = "partial_log", "log record");
    });

    // Install dispatch while flushing so worker warnings reach `stderr` (and never recurse to OTLP).
    let flushed = {
        let _default = tracing::dispatcher::set_default(&dispatch);
        guard.flush(Duration::from_secs(5)).await
    };
    assert!(flushed);

    let stats = guard.stats();
    assert_eq!(stats.rejected_logs, 2, "{stats:?}");
    assert_eq!(stats.rejected_data_points, 3, "{stats:?}");
    assert_eq!(stats.rejected_spans, 1, "{stats:?}");
    assert_eq!(stats.export_failures_logs, 1, "{stats:?}");
    assert_eq!(stats.export_failures_metrics, 1, "{stats:?}");
    assert_eq!(stats.export_failures_traces, 1, "{stats:?}");

    // Partially accepted batches must never be retried.
    let captured = collector.snapshot();
    assert_eq!(
        captured.iter().filter(|r| r.path == "/v1/logs").count(),
        1,
        "logs batch must not be retried on partial_success"
    );
    assert_eq!(
        captured.iter().filter(|r| r.path == "/v1/metrics").count(),
        1,
        "metrics batch must not be retried on partial_success"
    );
    assert_eq!(
        captured.iter().filter(|r| r.path == "/v1/traces").count(),
        1,
        "traces batch must not be retried on partial_success"
    );

    // Rate-limited warning must be emitted on `plumbd::otlp` (exactly once within 10s).
    let stderr_text = stderr.contents();
    let warning_lines: Vec<&str> = stderr_text
        .lines()
        .filter(|line| line.contains("otlp_export_partial_success"))
        .collect();
    assert_eq!(
        warning_lines.len(),
        1,
        "expected exactly one rate-limited partial_success warning, got stderr={stderr_text}"
    );
    assert!(warning_lines[0].contains("plumbd::otlp"));
}

#[tokio::test]
async fn partial_success_warning_only_empty_and_malformed_http_200_responses() {
    // 1. Warning-only partial_success (rejected == 0, non-empty error_message) counts as failure, no retry.
    let warn_only_body = Bytes::from(
        ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 0,
                error_message: "deprecated attribute".to_owned(),
            }),
        }
        .encode_to_vec(),
    );
    let warn_collector = MockCollector::start_http_with_responder(
        None,
        Arc::new(move |_| (StatusCode::OK, warn_only_body.clone())),
    )
    .await;
    let mut cfg =
        OtlpConfig::new(OtlpEndpoint::parse(&format!("http://{}", warn_collector.addr)).unwrap());
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: false,
    };
    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(event = "warn_only", "hello");
    });
    assert!(guard.flush(Duration::from_secs(5)).await);
    assert_eq!(guard.stats().rejected_logs, 0);
    assert_eq!(guard.stats().export_failures_logs, 1);
    assert_eq!(warn_collector.snapshot().len(), 1);

    // 2. Explicit empty partial_success (rejected == 0, empty error_message) is full success.
    let empty_ps_body = Bytes::from(
        ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess::default()),
        }
        .encode_to_vec(),
    );
    let ok_collector = MockCollector::start_http_with_responder(
        None,
        Arc::new(move |_| (StatusCode::OK, empty_ps_body.clone())),
    )
    .await;
    let mut cfg =
        OtlpConfig::new(OtlpEndpoint::parse(&format!("http://{}", ok_collector.addr)).unwrap());
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: false,
    };
    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(event = "empty_ps", "hello");
    });
    assert!(guard.flush(Duration::from_secs(5)).await);
    assert_eq!(guard.stats().rejected_logs, 0);
    assert_eq!(guard.stats().export_failures_logs, 0);
    assert_eq!(ok_collector.snapshot().len(), 1);

    // 3. Malformed protobuf on HTTP 200 records failure without retrying.
    let malformed_collector = MockCollector::start_http_with_responder(
        None,
        Arc::new(|_| (StatusCode::OK, Bytes::from_static(b"\xff\xff\xff\xff"))),
    )
    .await;
    let mut cfg = OtlpConfig::new(
        OtlpEndpoint::parse(&format!("http://{}", malformed_collector.addr)).unwrap(),
    );
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: false,
    };
    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(event = "malformed_resp", "hello");
    });
    assert!(guard.flush(Duration::from_secs(5)).await);
    assert_eq!(guard.stats().rejected_logs, 0);
    assert_eq!(guard.stats().export_failures_logs, 1);
    assert_eq!(malformed_collector.snapshot().len(), 1);

    // 4. Negative rejected count on HTTP 200 records failure without retrying.
    let neg_body = Bytes::from(
        ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: -1,
                error_message: "invalid negative count".to_owned(),
            }),
        }
        .encode_to_vec(),
    );
    let neg_collector = MockCollector::start_http_with_responder(
        None,
        Arc::new(move |_| (StatusCode::OK, neg_body.clone())),
    )
    .await;
    let mut cfg =
        OtlpConfig::new(OtlpEndpoint::parse(&format!("http://{}", neg_collector.addr)).unwrap());
    cfg.signals = OtlpSignals {
        logs: true,
        metrics: false,
        traces: false,
    };
    let (subscriber, guard) = build_subscriber_with_otlp(
        true,
        EnvFilter::new("off"),
        SharedBuffer::default(),
        false,
        cfg,
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(event = "negative_rejected", "hello");
    });
    assert!(guard.flush(Duration::from_secs(5)).await);
    assert_eq!(guard.stats().rejected_logs, 0);
    assert_eq!(guard.stats().export_failures_logs, 1);
    assert_eq!(neg_collector.snapshot().len(), 1);
}
