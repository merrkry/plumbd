//! Host stderr subscriber and optional OTLP/HTTP protobuf telemetry exporter.

pub mod otlp;

pub use otlp::{
    ExporterStats, MetricAttr, MetricFamily, MetricKind, MetricPoint, MetricsSource, OtlpConfig,
    OtlpEndpoint, OtlpGuard, OtlpHeader, OtlpSignals, validate_filter,
};

use std::{fmt, io::IsTerminal};
use tokio::runtime::Handle;
use tracing::{Event, Subscriber};
use tracing_subscriber::{
    EnvFilter, Layer,
    fmt::{
        FmtContext, FormatEvent, FormatFields, MakeWriter,
        format::{self, Writer},
    },
    layer::SubscriberExt,
    registry::LookupSpan,
    util::SubscriberInitExt,
};

/// Initialize host stderr logging only, with no OTLP layers or background tasks.
pub fn init_logging(json: bool) -> Result<(), String> {
    let filter = default_stderr_filter()?;
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);

    match json {
        false => subscriber
            .with_ansi(std::io::stderr().is_terminal())
            .try_init(),
        true => subscriber.json().event_format(PolicyJson).try_init(),
    }
    .map_err(|error| format!("initialize logging: {error}"))
}

/// Initialize host stderr logging with optional OTLP/HTTP protobuf export.
///
/// When `otlp` is `None`, zero OTLP layers or background tasks are created and an
/// inert [`OtlpGuard`] is returned.
pub fn init_logging_with_otlp(
    json: bool,
    otlp: Option<OtlpConfig>,
    runtime: &Handle,
) -> Result<OtlpGuard, String> {
    let Some(otlp_config) = otlp else {
        init_logging(json)?;
        return Ok(OtlpGuard::disabled());
    };
    let stderr_filter = default_stderr_filter()?;
    let (subscriber, guard) = build_subscriber_with_otlp(
        json,
        stderr_filter,
        std::io::stderr,
        std::io::stderr().is_terminal(),
        otlp_config,
        runtime,
    )?;
    subscriber
        .try_init()
        .map_err(|error| format!("initialize logging: {error}"))?;
    Ok(guard)
}

/// Build an isolated tracing subscriber combining stderr formatting and OTLP export.
///
/// Useful for tests that install scoped subscribers via `tracing::subscriber::with_default`.
pub fn build_subscriber_with_otlp<W>(
    json: bool,
    stderr_filter: EnvFilter,
    writer: W,
    ansi: bool,
    otlp: OtlpConfig,
    runtime: &Handle,
) -> Result<(impl Subscriber + Send + Sync + 'static, OtlpGuard), String>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let (otlp_layer, guard) = otlp::start_otlp::<tracing_subscriber::Registry>(otlp, runtime)?;
    let base = tracing_subscriber::registry().with(otlp_layer);
    let stderr_layer = if json {
        tracing_subscriber::fmt::layer()
            .json()
            .event_format(PolicyJson)
            .with_writer(writer)
            .with_filter(stderr_filter)
            .boxed()
    } else {
        tracing_subscriber::fmt::layer()
            .with_ansi(ansi)
            .with_writer(writer)
            .with_filter(stderr_filter)
            .boxed()
    };
    let subscriber = base.with(stderr_layer);
    Ok((subscriber, guard))
}

fn default_stderr_filter() -> Result<EnvFilter, String> {
    EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
        .from_env()
        .map_err(|error| format!("invalid RUST_LOG filter: {error}"))
}

struct PolicyJson;

impl<S, N> FormatEvent<S, N> for PolicyJson
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let json = format::format().json();
        if event.metadata().target() != "plumbd::policy" {
            return json.format_event(ctx, writer, event);
        }
        let mut line = String::new();
        json.format_event(ctx, Writer::new(&mut line), event)?;
        let mut record: serde_json::Value = serde_json::from_str(&line).map_err(|_| fmt::Error)?;
        if let Some(fields) = record["fields"]["attributes"].as_str() {
            record["fields"]["attributes"] =
                serde_json::from_str(fields).map_err(|_| fmt::Error)?;
        }
        writeln!(writer, "{record}")
    }
}
