//! OTLP/HTTP protobuf telemetry export for logs, metrics, and sampled traces.

pub mod metrics;
pub mod proto;
pub mod redact;

mod layer;
mod transport;

pub use metrics::{MetricAttr, MetricFamily, MetricKind, MetricPoint, MetricsSource};
pub use transport::{OtlpEndpoint, OtlpHeader, Scheme};

use layer::{OtlpFilter, OtlpLayer, SharedOtlpFilter};
use metrics::build_metrics_request;
use parking_lot::{Mutex, RwLock};
use prost::Message;
use proto::{
    AnyValue, ExportLogsServiceRequest, ExportTraceServiceRequest, InstrumentationScope, KeyValue,
    LogRecord, Resource, ResourceLogs, ResourceSpans, ScopeLogs, ScopeSpans, Span,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, oneshot},
    task::AbortHandle,
    time::MissedTickBehavior,
};
use tracing::Subscriber;
use tracing_subscriber::{EnvFilter, Layer, registry::LookupSpan};
use transport::{ExportOutcome, OtlpTransport, validate_socket_options};

pub const DEFAULT_LOG_FILTER: &str = "info";
pub const DEFAULT_TRACE_FILTER: &str = "debug";
pub const DEFAULT_TRACE_SAMPLE_RATE: f64 = 0.1;
pub const DEFAULT_METRICS_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_SERVICE_NAME: &str = "plumbd";
pub const DEFAULT_LOG_QUEUE_CAPACITY: usize = 2048;
pub const DEFAULT_TRACE_QUEUE_CAPACITY: usize = 1024;
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(1);

const MAX_BATCH_SIZE: usize = 256;
const WARN_INTERVAL_MS: u64 = 10_000;
const NO_WARN_SENTINEL: u64 = u64::MAX;

/// Enabled OTLP signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtlpSignals {
    pub logs: bool,
    pub metrics: bool,
    pub traces: bool,
}

impl Default for OtlpSignals {
    fn default() -> Self {
        Self {
            logs: true,
            metrics: true,
            traces: true,
        }
    }
}

impl OtlpSignals {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut signals = Self {
            logs: false,
            metrics: false,
            traces: false,
        };
        for item in raw.split(',') {
            match item.trim() {
                "logs" => signals.logs = true,
                "metrics" => signals.metrics = true,
                "traces" => signals.traces = true,
                "" => return Err(format!("empty signal entry in '{raw}'")),
                other => {
                    return Err(format!(
                        "unknown OTLP signal '{other}' (expected comma-separated logs,metrics,traces)"
                    ));
                }
            }
        }
        if !signals.any() {
            return Err("at least one OTLP signal must be enabled".into());
        }
        Ok(signals)
    }

    pub const fn any(self) -> bool {
        self.logs || self.metrics || self.traces
    }
}

/// Configuration for exporting logs, metrics, and sampled traces over OTLP/HTTP protobuf.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    pub endpoint: OtlpEndpoint,
    pub signals: OtlpSignals,
    pub log_filter: String,
    pub trace_filter: String,
    pub trace_sample_rate: f64,
    pub metrics_interval: Duration,
    pub bind_interface: Option<String>,
    pub mark: Option<u32>,
    pub headers: Vec<OtlpHeader>,
    pub service_name: String,
    pub service_version: String,
    pub redact_sensitive: bool,
    pub log_queue_capacity: usize,
    pub trace_queue_capacity: usize,
    pub request_timeout: Duration,
    pub batch_flush_interval: Duration,
    pub extra_ca_pem: Option<Vec<u8>>,
}

impl OtlpConfig {
    pub fn new(endpoint: OtlpEndpoint) -> Self {
        Self {
            endpoint,
            signals: OtlpSignals::default(),
            log_filter: DEFAULT_LOG_FILTER.to_owned(),
            trace_filter: DEFAULT_TRACE_FILTER.to_owned(),
            trace_sample_rate: DEFAULT_TRACE_SAMPLE_RATE,
            metrics_interval: DEFAULT_METRICS_INTERVAL,
            bind_interface: None,
            mark: None,
            headers: Vec::new(),
            service_name: DEFAULT_SERVICE_NAME.to_owned(),
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            redact_sensitive: true,
            log_queue_capacity: DEFAULT_LOG_QUEUE_CAPACITY,
            trace_queue_capacity: DEFAULT_TRACE_QUEUE_CAPACITY,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            batch_flush_interval: DEFAULT_BATCH_FLUSH_INTERVAL,
            extra_ca_pem: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.signals.any() {
            return Err("at least one OTLP signal must be enabled".into());
        }
        if self.service_name.trim().is_empty() {
            return Err("OTLP service name must not be empty".into());
        }
        if !self.trace_sample_rate.is_finite() || !(0.0..=1.0).contains(&self.trace_sample_rate) {
            return Err(format!(
                "OTLP trace sample rate must be between 0.0 and 1.0, got {}",
                self.trace_sample_rate
            ));
        }
        if self.signals.metrics && self.metrics_interval.is_zero() {
            return Err("OTLP metrics interval must be greater than zero".into());
        }
        if self.signals.logs && self.log_queue_capacity == 0 {
            return Err("OTLP log queue capacity must be greater than zero".into());
        }
        if self.signals.traces && self.trace_queue_capacity == 0 {
            return Err("OTLP trace queue capacity must be greater than zero".into());
        }
        if self.request_timeout.is_zero() {
            return Err("OTLP request timeout must be greater than zero".into());
        }
        if self.signals.logs {
            validate_filter(&self.log_filter, "OTLP log filter")?;
        }
        if self.signals.traces {
            validate_filter(&self.trace_filter, "OTLP trace filter")?;
        }
        validate_socket_options(self.bind_interface.as_deref(), self.mark)?;
        Ok(())
    }
}

pub fn validate_filter(raw: &str, label: &str) -> Result<EnvFilter, String> {
    EnvFilter::try_new(raw).map_err(|err| format!("invalid {label} '{raw}': {err}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignalKind {
    Logs,
    Metrics,
    Traces,
}

impl SignalKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Logs => "logs",
            Self::Metrics => "metrics",
            Self::Traces => "traces",
        }
    }

    pub(crate) const fn path_suffix(self) -> &'static str {
        match self {
            Self::Logs => "/v1/logs",
            Self::Metrics => "/v1/metrics",
            Self::Traces => "/v1/traces",
        }
    }
}

/// Snapshot of exporter drop, rejection, and failure counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExporterStats {
    pub dropped_logs: u64,
    pub dropped_metrics: u64,
    pub dropped_spans: u64,
    pub rejected_logs: u64,
    pub rejected_data_points: u64,
    pub rejected_spans: u64,
    pub export_failures_logs: u64,
    pub export_failures_metrics: u64,
    pub export_failures_traces: u64,
}

pub(crate) struct ExporterHealth {
    created: Instant,
    dropped_logs: AtomicU64,
    dropped_metrics: AtomicU64,
    dropped_spans: AtomicU64,
    rejected_logs: AtomicU64,
    rejected_data_points: AtomicU64,
    rejected_spans: AtomicU64,
    export_failures_logs: AtomicU64,
    export_failures_metrics: AtomicU64,
    export_failures_traces: AtomicU64,
    last_drop_warn_ms: AtomicU64,
    last_failure_warn_ms: AtomicU64,
}

impl ExporterHealth {
    fn new() -> Self {
        Self {
            created: Instant::now(),
            dropped_logs: AtomicU64::new(0),
            dropped_metrics: AtomicU64::new(0),
            dropped_spans: AtomicU64::new(0),
            rejected_logs: AtomicU64::new(0),
            rejected_data_points: AtomicU64::new(0),
            rejected_spans: AtomicU64::new(0),
            export_failures_logs: AtomicU64::new(0),
            export_failures_metrics: AtomicU64::new(0),
            export_failures_traces: AtomicU64::new(0),
            last_drop_warn_ms: AtomicU64::new(NO_WARN_SENTINEL),
            last_failure_warn_ms: AtomicU64::new(NO_WARN_SENTINEL),
        }
    }

    pub(crate) fn record_drop(&self, signal: SignalKind) {
        let total = match signal {
            SignalKind::Logs => self.dropped_logs.fetch_add(1, Ordering::Relaxed) + 1,
            SignalKind::Metrics => self.dropped_metrics.fetch_add(1, Ordering::Relaxed) + 1,
            SignalKind::Traces => self.dropped_spans.fetch_add(1, Ordering::Relaxed) + 1,
        };
        if self.should_warn(&self.last_drop_warn_ms) {
            tracing::warn!(
                target: "plumbd::otlp",
                event = "otlp_queue_dropped",
                signal = signal.as_str(),
                total_dropped = total,
                "OTLP queue full; dropping telemetry items"
            );
        }
    }

    fn record_failure(&self, signal: SignalKind, error: &str) {
        let total = match signal {
            SignalKind::Logs => self.export_failures_logs.fetch_add(1, Ordering::Relaxed) + 1,
            SignalKind::Metrics => self.export_failures_metrics.fetch_add(1, Ordering::Relaxed) + 1,
            SignalKind::Traces => self.export_failures_traces.fetch_add(1, Ordering::Relaxed) + 1,
        };
        if self.should_warn(&self.last_failure_warn_ms) {
            tracing::warn!(
                target: "plumbd::otlp",
                event = "otlp_export_failed",
                signal = signal.as_str(),
                total_failures = total,
                error,
                "OTLP export failed"
            );
        }
    }

    fn record_partial_success(&self, signal: SignalKind, rejected: u64, error_message: &str) {
        let total_rejected = match signal {
            SignalKind::Logs => self
                .rejected_logs
                .fetch_add(rejected, Ordering::Relaxed)
                .saturating_add(rejected),
            SignalKind::Metrics => self
                .rejected_data_points
                .fetch_add(rejected, Ordering::Relaxed)
                .saturating_add(rejected),
            SignalKind::Traces => self
                .rejected_spans
                .fetch_add(rejected, Ordering::Relaxed)
                .saturating_add(rejected),
        };
        let total_failures = match signal {
            SignalKind::Logs => self.export_failures_logs.fetch_add(1, Ordering::Relaxed) + 1,
            SignalKind::Metrics => self.export_failures_metrics.fetch_add(1, Ordering::Relaxed) + 1,
            SignalKind::Traces => self.export_failures_traces.fetch_add(1, Ordering::Relaxed) + 1,
        };
        if self.should_warn(&self.last_failure_warn_ms) {
            tracing::warn!(
                target: "plumbd::otlp",
                event = "otlp_export_partial_success",
                signal = signal.as_str(),
                rejected,
                total_rejected,
                total_failures,
                error = error_message,
                "OTLP collector returned partial_success response"
            );
        }
    }

    fn should_warn(&self, slot: &AtomicU64) -> bool {
        let now_ms = self.created.elapsed().as_millis() as u64;
        let last = slot.load(Ordering::Relaxed);
        if last != NO_WARN_SENTINEL && now_ms.saturating_sub(last) < WARN_INTERVAL_MS {
            return false;
        }
        slot.compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    fn snapshot(&self) -> ExporterStats {
        ExporterStats {
            dropped_logs: self.dropped_logs.load(Ordering::Relaxed),
            dropped_metrics: self.dropped_metrics.load(Ordering::Relaxed),
            dropped_spans: self.dropped_spans.load(Ordering::Relaxed),
            rejected_logs: self.rejected_logs.load(Ordering::Relaxed),
            rejected_data_points: self.rejected_data_points.load(Ordering::Relaxed),
            rejected_spans: self.rejected_spans.load(Ordering::Relaxed),
            export_failures_logs: self.export_failures_logs.load(Ordering::Relaxed),
            export_failures_metrics: self.export_failures_metrics.load(Ordering::Relaxed),
            export_failures_traces: self.export_failures_traces.load(Ordering::Relaxed),
        }
    }

    fn append_metrics(&self, out: &mut Vec<MetricFamily>) {
        const LOGS_ATTR: [MetricAttr; 1] = [MetricAttr::new("signal", "logs")];
        const METRICS_ATTR: [MetricAttr; 1] = [MetricAttr::new("signal", "metrics")];
        const TRACES_ATTR: [MetricAttr; 1] = [MetricAttr::new("signal", "traces")];

        let stats = self.snapshot();
        out.push(MetricFamily {
            name: "plumbd.otlp.dropped",
            description: "Telemetry items dropped because the local OTLP queue was full",
            unit: "{item}",
            kind: MetricKind::Counter,
            points: vec![
                MetricPoint::with_attrs(&LOGS_ATTR, stats.dropped_logs),
                MetricPoint::with_attrs(&METRICS_ATTR, stats.dropped_metrics),
                MetricPoint::with_attrs(&TRACES_ATTR, stats.dropped_spans),
            ],
        });
        out.push(MetricFamily {
            name: "plumbd.otlp.rejected",
            description: "Telemetry items rejected by the OTLP collector in partial_success responses",
            unit: "{item}",
            kind: MetricKind::Counter,
            points: vec![
                MetricPoint::with_attrs(&LOGS_ATTR, stats.rejected_logs),
                MetricPoint::with_attrs(&METRICS_ATTR, stats.rejected_data_points),
                MetricPoint::with_attrs(&TRACES_ATTR, stats.rejected_spans),
            ],
        });
        out.push(MetricFamily {
            name: "plumbd.otlp.export.failures",
            description: "Failed OTLP export requests",
            unit: "{failure}",
            kind: MetricKind::Counter,
            points: vec![
                MetricPoint::with_attrs(&LOGS_ATTR, stats.export_failures_logs),
                MetricPoint::with_attrs(&METRICS_ATTR, stats.export_failures_metrics),
                MetricPoint::with_attrs(&TRACES_ATTR, stats.export_failures_traces),
            ],
        });
    }
}

/// Lifecycle handle for active OTLP background exporters.
///
/// Dropping the guard aborts any remaining background exporter tasks immediately.
pub struct OtlpGuard {
    metrics_source: Arc<RwLock<Option<Arc<dyn MetricsSource>>>>,
    flush_senders: Vec<mpsc::Sender<oneshot::Sender<()>>>,
    tasks: Mutex<Vec<AbortHandle>>,
    health: Arc<ExporterHealth>,
}

impl OtlpGuard {
    /// Inert guard used when OTLP export is disabled.
    pub fn disabled() -> Self {
        Self {
            metrics_source: Arc::new(RwLock::new(None)),
            flush_senders: Vec::new(),
            tasks: Mutex::new(Vec::new()),
            health: Arc::new(ExporterHealth::new()),
        }
    }

    /// Returns whether OTLP export workers were started.
    pub fn is_enabled(&self) -> bool {
        !self.flush_senders.is_empty()
    }

    /// Attach or replace the callback scraped for engine and policy metrics.
    pub fn set_metrics_source(&self, source: Arc<dyn MetricsSource>) {
        *self.metrics_source.write() = Some(source);
    }

    /// Clear any attached metrics source.
    pub fn clear_metrics_source(&self) {
        *self.metrics_source.write() = None;
    }

    /// Return current drop and export failure counters.
    pub fn stats(&self) -> ExporterStats {
        self.health.snapshot()
    }

    /// Scrape final metrics (when enabled) and flush queued OTLP signals within `timeout`.
    ///
    /// Returns `true` if all active exporters completed within `timeout`, or `false` if the
    /// deadline elapsed.
    pub async fn flush(&self, timeout: Duration) -> bool {
        if self.flush_senders.is_empty() {
            return true;
        }
        let flush_all = async {
            let mut waiters = Vec::with_capacity(self.flush_senders.len());
            for sender in &self.flush_senders {
                let (tx, rx) = oneshot::channel();
                if sender.send(tx).await.is_ok() {
                    waiters.push(rx);
                }
            }
            for rx in waiters {
                let _ = rx.await;
            }
        };
        tokio::time::timeout(timeout, flush_all).await.is_ok()
    }

    /// Immediately abort all background OTLP exporter tasks without waiting for pending I/O.
    pub fn abort(&self) {
        let handles = std::mem::take(&mut *self.tasks.lock());
        for handle in handles {
            handle.abort();
        }
    }
}

impl Drop for OtlpGuard {
    fn drop(&mut self) {
        self.abort();
    }
}

pub(crate) fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

pub(crate) type BoxedLayer<S> = Box<dyn Layer<S> + Send + Sync + 'static>;

pub(crate) fn start_otlp<S>(
    config: OtlpConfig,
    runtime: &Handle,
) -> Result<(Option<BoxedLayer<S>>, OtlpGuard), String>
where
    S: Subscriber + for<'a> LookupSpan<'a> + 'static,
{
    config.validate()?;

    let log_filter = if config.signals.logs {
        Some(validate_filter(&config.log_filter, "OTLP log filter")?)
    } else {
        None
    };
    let trace_filter = if config.signals.traces {
        Some(validate_filter(&config.trace_filter, "OTLP trace filter")?)
    } else {
        None
    };

    let base_transport = OtlpTransport::new(
        config.endpoint,
        config.headers,
        config.bind_interface,
        config.mark,
        config.request_timeout,
        &config.service_version,
        config.extra_ca_pem.as_deref(),
    )?;

    let resource = Resource {
        attributes: vec![
            KeyValue::new("service.name", AnyValue::string(config.service_name)),
            KeyValue::new(
                "service.version",
                AnyValue::string(config.service_version.clone()),
            ),
        ],
        dropped_attributes_count: 0,
    };
    let scope = InstrumentationScope {
        name: "plumbd".to_owned(),
        version: config.service_version,
        attributes: Vec::new(),
        dropped_attributes_count: 0,
    };

    let health = Arc::new(ExporterHealth::new());
    let metrics_source: Arc<RwLock<Option<Arc<dyn MetricsSource>>>> = Arc::new(RwLock::new(None));
    let mut flush_senders = Vec::new();
    let mut tasks = Vec::new();

    let logs_tx = if config.signals.logs {
        let (tx, rx) = mpsc::channel::<LogRecord>(config.log_queue_capacity);
        let (cmd_tx, cmd_rx) = mpsc::channel::<oneshot::Sender<()>>(8);
        let transport = base_transport.clone_disconnected();
        let resource = resource.clone();
        let scope = scope.clone();
        let health = health.clone();
        let queue_capacity = config.log_queue_capacity;
        let flush_interval = config.batch_flush_interval;
        let handle = runtime.spawn(async move {
            run_batch_worker(rx, cmd_rx, queue_capacity, flush_interval, move |records| {
                let transport = transport.clone();
                let resource = resource.clone();
                let scope = scope.clone();
                let health = health.clone();
                async move {
                    let req = ExportLogsServiceRequest {
                        resource_logs: vec![ResourceLogs {
                            resource: Some(resource),
                            scope_logs: vec![ScopeLogs {
                                scope: Some(scope),
                                log_records: records,
                                schema_url: String::new(),
                            }],
                            schema_url: String::new(),
                        }],
                    };
                    export_payload(&transport, &health, SignalKind::Logs, req.encode_to_vec())
                        .await;
                }
            })
            .await;
        });
        flush_senders.push(cmd_tx);
        tasks.push(handle.abort_handle());
        Some(tx)
    } else {
        None
    };

    let traces_tx = if config.signals.traces {
        let (tx, rx) = mpsc::channel::<Span>(config.trace_queue_capacity);
        let (cmd_tx, cmd_rx) = mpsc::channel::<oneshot::Sender<()>>(8);
        let transport = base_transport.clone_disconnected();
        let resource = resource.clone();
        let scope = scope.clone();
        let health = health.clone();
        let queue_capacity = config.trace_queue_capacity;
        let flush_interval = config.batch_flush_interval;
        let handle = runtime.spawn(async move {
            run_batch_worker(rx, cmd_rx, queue_capacity, flush_interval, move |spans| {
                let transport = transport.clone();
                let resource = resource.clone();
                let scope = scope.clone();
                let health = health.clone();
                async move {
                    let req = ExportTraceServiceRequest {
                        resource_spans: vec![ResourceSpans {
                            resource: Some(resource),
                            scope_spans: vec![ScopeSpans {
                                scope: Some(scope),
                                spans,
                                schema_url: String::new(),
                            }],
                            schema_url: String::new(),
                        }],
                    };
                    export_payload(&transport, &health, SignalKind::Traces, req.encode_to_vec())
                        .await;
                }
            })
            .await;
        });
        flush_senders.push(cmd_tx);
        tasks.push(handle.abort_handle());
        Some(tx)
    } else {
        None
    };

    if config.signals.metrics {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<oneshot::Sender<()>>(8);
        let transport = base_transport.clone_disconnected();
        let source_slot = metrics_source.clone();
        let health = health.clone();
        let start_time_unix_nano = now_unix_nanos();
        let period = config.metrics_interval;
        let handle = runtime.spawn(async move {
            let mut interval =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    cmd = cmd_rx.recv() => {
                        let Some(ack) = cmd else { break; };
                        scrape_and_export(
                            &transport,
                            &resource,
                            &scope,
                            start_time_unix_nano,
                            &source_slot,
                            &health,
                        )
                        .await;
                        let _ = ack.send(());
                    }
                    _ = interval.tick() => {
                        scrape_and_export(
                            &transport,
                            &resource,
                            &scope,
                            start_time_unix_nano,
                            &source_slot,
                            &health,
                        )
                        .await;
                    }
                }
            }
        });
        flush_senders.push(cmd_tx);
        tasks.push(handle.abort_handle());
    }

    let layer = if logs_tx.is_some() || traces_tx.is_some() {
        let filter = Arc::new(OtlpFilter::new(log_filter, trace_filter));
        let otlp_layer = OtlpLayer::new(
            filter.clone(),
            logs_tx,
            traces_tx,
            config.trace_sample_rate,
            config.redact_sensitive,
            health.clone(),
        );
        Some(otlp_layer.with_filter(SharedOtlpFilter(filter)).boxed())
    } else {
        None
    };

    let guard = OtlpGuard {
        metrics_source,
        flush_senders,
        tasks: Mutex::new(tasks),
        health,
    };

    Ok((layer, guard))
}

async fn scrape_and_export(
    transport: &OtlpTransport,
    resource: &Resource,
    scope: &InstrumentationScope,
    start_time_unix_nano: u64,
    source_slot: &RwLock<Option<Arc<dyn MetricsSource>>>,
    health: &ExporterHealth,
) {
    let mut families = Vec::new();
    let source = source_slot.read().clone();
    if let Some(source) = source {
        source.collect(&mut families);
    }
    health.append_metrics(&mut families);
    if families.is_empty() {
        return;
    }
    let req = build_metrics_request(
        resource,
        scope,
        start_time_unix_nano,
        now_unix_nanos(),
        families,
    );
    export_payload(transport, health, SignalKind::Metrics, req.encode_to_vec()).await;
}

async fn export_payload(
    transport: &OtlpTransport,
    health: &ExporterHealth,
    signal: SignalKind,
    body: Vec<u8>,
) {
    match transport.post_protobuf(signal, body).await {
        Ok(ExportOutcome::Success) => {}
        Ok(ExportOutcome::PartialSuccess {
            rejected,
            error_message,
        }) => {
            health.record_partial_success(signal, rejected, &error_message);
        }
        Err(err) => health.record_failure(signal, &err),
    }
}

async fn run_batch_worker<T, F, Fut>(
    mut rx: mpsc::Receiver<T>,
    mut cmd_rx: mpsc::Receiver<oneshot::Sender<()>>,
    queue_capacity: usize,
    batch_flush_interval: Duration,
    export: F,
) where
    F: Fn(Vec<T>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut batch = Vec::with_capacity(MAX_BATCH_SIZE.min(queue_capacity));
    loop {
        if batch.is_empty() {
            tokio::select! {
                biased;
                cmd = cmd_rx.recv() => {
                    let Some(ack) = cmd else { break; };
                    drain_and_export(&mut rx, &mut batch, queue_capacity, &export).await;
                    let _ = ack.send(());
                }
                item = rx.recv() => {
                    let Some(item) = item else { break; };
                    batch.push(item);
                    drain_up_to(&mut rx, &mut batch, MAX_BATCH_SIZE);
                    if batch.len() >= MAX_BATCH_SIZE {
                        export(std::mem::take(&mut batch)).await;
                    }
                }
            }
        } else {
            let timer = tokio::time::sleep(batch_flush_interval);
            tokio::pin!(timer);
            loop {
                tokio::select! {
                    biased;
                    cmd = cmd_rx.recv() => {
                        let Some(ack) = cmd else { return; };
                        drain_and_export(&mut rx, &mut batch, queue_capacity, &export).await;
                        let _ = ack.send(());
                        break;
                    }
                    () = &mut timer => {
                        export(std::mem::take(&mut batch)).await;
                        break;
                    }
                    item = rx.recv() => {
                        let Some(item) = item else {
                            if !batch.is_empty() {
                                export(std::mem::take(&mut batch)).await;
                            }
                            return;
                        };
                        batch.push(item);
                        drain_up_to(&mut rx, &mut batch, MAX_BATCH_SIZE);
                        if batch.len() >= MAX_BATCH_SIZE {
                            export(std::mem::take(&mut batch)).await;
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn drain_up_to<T>(rx: &mut mpsc::Receiver<T>, batch: &mut Vec<T>, limit: usize) {
    while batch.len() < limit {
        match rx.try_recv() {
            Ok(item) => batch.push(item),
            Err(_) => break,
        }
    }
}

async fn drain_and_export<T, F, Fut>(
    rx: &mut mpsc::Receiver<T>,
    batch: &mut Vec<T>,
    max_additional: usize,
    export: &F,
) where
    F: Fn(Vec<T>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut drained = 0usize;
    loop {
        while batch.len() < MAX_BATCH_SIZE && drained < max_additional {
            match rx.try_recv() {
                Ok(item) => {
                    batch.push(item);
                    drained += 1;
                }
                Err(_) => break,
            }
        }
        if batch.is_empty() {
            break;
        }
        export(std::mem::take(batch)).await;
        if drained >= max_additional {
            break;
        }
    }
}
