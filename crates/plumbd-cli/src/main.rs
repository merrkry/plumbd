mod metrics;

use clap::{Parser, ValueEnum};
use metrics::PolicySessionMetrics;
use plumbd_core::{Context, DefaultPlatformHost, ShutdownOutcome};
use plumbd_logging::{
    OtlpConfig, OtlpEndpoint, OtlpGuard, OtlpHeader, OtlpSignals, otlp::DEFAULT_SHUTDOWN_TIMEOUT,
    validate_filter,
};
use plumbd_policy::{
    PolicyInstanceConfig, PolicyRuntime, PolicySession, PolicySource, PreopenedDir,
};
use std::{
    fmt,
    future::Future,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

#[derive(Parser)]
#[command(
    name = "plumbd",
    version,
    about = "Run a trusted WASI 0.3 policy component",
    override_usage = "plumbd [OPTIONS] <POLICY.wasm> [-- <ARG>...]\n       plumbd --licenses"
)]
struct Cli {
    /// Compiled policy component.
    #[arg(value_name = "POLICY.wasm", required_unless_present = "licenses")]
    policy: Option<PathBuf>,
    /// Arguments passed to the policy.
    #[arg(last = true, value_name = "ARG")]
    args: Vec<String>,
    /// Set a policy environment variable (repeatable).
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = parse_key_val)]
    envs: Vec<(String, String)>,
    /// Map a directory into the policy (repeatable, read-only by default).
    #[arg(long = "preopen", value_name = "HOST:GUEST[:ro|rw]", value_parser = parse_preopen)]
    preopens: Vec<PreopenedDir>,
    /// Use a dedicated directory for persistent policy maps and blobs.
    #[arg(long, value_name = "DIR")]
    storage: Option<PathBuf>,
    /// Grace period after SIGINT or SIGTERM. Use hours or smaller units (e.g. 1m30s or 0s).
    #[arg(long, default_value = "30s", value_parser = parse_timeout)]
    shutdown_timeout: Duration,
    /// Host log format on stderr. RUST_LOG controls filtering.
    #[arg(long, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    /// Export logs, metrics and sampled traces over OTLP/HTTP protobuf to this base URL.
    #[arg(long, value_name = "URL", value_parser = OtlpEndpoint::parse)]
    otlp_endpoint: Option<OtlpEndpoint>,
    /// Comma-separated OTLP signals to export (default: logs,metrics,traces).
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "SIGNALS",
        value_parser = OtlpSignals::parse
    )]
    otlp_signals: Option<OtlpSignals>,
    /// Filter directive for OTLP log export (default: info).
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "FILTER",
        value_parser = parse_otlp_log_filter
    )]
    otlp_log_filter: Option<String>,
    /// Filter directive for OTLP trace export (default: debug).
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "FILTER",
        value_parser = parse_otlp_trace_filter
    )]
    otlp_trace_filter: Option<String>,
    /// Head-based sampling rate for root spans in [0.0, 1.0] (default: 0.1).
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "RATE",
        value_parser = parse_sample_rate
    )]
    otlp_trace_sample_rate: Option<f64>,
    /// Interval between periodic OTLP metric scrapes (default: 15s).
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "DURATION",
        value_parser = parse_positive_timeout
    )]
    otlp_metrics_interval: Option<Duration>,
    /// Maximum time to flush OTLP signals during graceful shutdown (default: 5s).
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "DURATION",
        value_parser = parse_timeout
    )]
    otlp_shutdown_timeout: Option<Duration>,
    /// Bind OTLP exporter host sockets to this network interface name.
    #[cfg(unix)]
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "IFACE",
        value_parser = parse_bind_interface
    )]
    otlp_bind_interface: Option<String>,
    /// Set Linux SO_MARK on OTLP exporter host sockets (decimal or 0x-prefixed hex).
    #[cfg(target_os = "linux")]
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "MARK",
        value_parser = parse_mark
    )]
    otlp_mark: Option<u32>,
    /// Extra HTTP header sent on OTLP export requests (repeatable).
    #[arg(
        long = "otlp-header",
        requires = "otlp_endpoint",
        value_name = "KEY=VALUE",
        value_parser = OtlpHeader::parse
    )]
    otlp_headers: Vec<OtlpHeader>,
    /// Resource `service.name` reported in OTLP exports (default: plumbd).
    #[arg(
        long,
        requires = "otlp_endpoint",
        value_name = "NAME",
        value_parser = parse_service_name
    )]
    otlp_service_name: Option<String>,
    /// Print licenses, third-party notices and source locations.
    #[arg(long, exclusive = true)]
    licenses: bool,
}

impl Cli {
    fn take_otlp_config(&mut self) -> Option<OtlpConfig> {
        let endpoint = self.otlp_endpoint.take()?;
        let mut cfg = OtlpConfig::new(endpoint);
        cfg.service_version = env!("CARGO_PKG_VERSION").to_owned();
        if let Some(signals) = self.otlp_signals.take() {
            cfg.signals = signals;
        }
        if let Some(filter) = self.otlp_log_filter.take() {
            cfg.log_filter = filter;
        }
        if let Some(filter) = self.otlp_trace_filter.take() {
            cfg.trace_filter = filter;
        }
        if let Some(rate) = self.otlp_trace_sample_rate.take() {
            cfg.trace_sample_rate = rate;
        }
        if let Some(interval) = self.otlp_metrics_interval.take() {
            cfg.metrics_interval = interval;
        }
        #[cfg(unix)]
        {
            cfg.bind_interface = self.otlp_bind_interface.take();
        }
        #[cfg(target_os = "linux")]
        {
            cfg.mark = self.otlp_mark.take();
        }
        cfg.headers = std::mem::take(&mut self.otlp_headers);
        if let Some(name) = self.otlp_service_name.take() {
            cfg.service_name = name;
        }
        Some(cfg)
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

fn parse_timeout(raw: &str) -> Result<Duration, jiff::Error> {
    jiff::fmt::friendly::SpanParser::new().parse_unsigned_duration(raw)
}

fn parse_positive_timeout(raw: &str) -> Result<Duration, String> {
    let duration = parse_timeout(raw).map_err(|err| err.to_string())?;
    if duration.is_zero() {
        return Err("duration must be greater than zero".into());
    }
    Ok(duration)
}

fn parse_otlp_log_filter(raw: &str) -> Result<String, String> {
    validate_filter(raw, "OTLP log filter")?;
    Ok(raw.to_owned())
}

fn parse_otlp_trace_filter(raw: &str) -> Result<String, String> {
    validate_filter(raw, "OTLP trace filter")?;
    Ok(raw.to_owned())
}

fn parse_sample_rate(raw: &str) -> Result<f64, String> {
    let rate: f64 = raw
        .parse()
        .map_err(|_| format!("invalid sample rate '{raw}'"))?;
    if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
        return Err(format!(
            "sample rate must be between 0.0 and 1.0, got '{raw}'"
        ));
    }
    Ok(rate)
}

#[cfg(unix)]
fn parse_bind_interface(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("interface name must not be empty".into());
    }
    if raw.contains('\0') {
        return Err("interface name must not contain NUL bytes".into());
    }
    Ok(raw.to_owned())
}

#[cfg(target_os = "linux")]
fn parse_mark(raw: &str) -> Result<u32, String> {
    let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        raw.parse::<u32>()
    };
    parsed.map_err(|_| format!("invalid socket mark '{raw}' (expected u32 or 0x-prefixed hex)"))
}

fn parse_service_name(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("service name must not be empty".into());
    }
    Ok(raw.to_owned())
}

fn parse_key_val(raw: &str) -> Result<(String, String), String> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid KEY=VALUE entry: '{raw}'"))?;
    if key.is_empty() {
        return Err("environment variable name must not be empty".into());
    }
    Ok((key.to_owned(), value.to_owned()))
}

fn parse_preopen(raw: &str) -> Result<PreopenedDir, &'static str> {
    let mut fields = raw.split(':');
    let host = fields.next().filter(|s| !s.is_empty());
    let guest = fields.next().filter(|s| !s.is_empty());
    match (host, guest, fields.next(), fields.next()) {
        (Some(host), Some(guest), None | Some("ro"), None) => {
            Ok(PreopenedDir::read_only(host, guest))
        }
        (Some(host), Some(guest), Some("rw"), None) => Ok(PreopenedDir::read_write(host, guest)),
        _ => Err("expected HOST:GUEST[:ro|rw]"),
    }
}

/// Reusable OS shutdown signal listener supporting first-signal graceful
/// drain and second-signal immediate abort escalation.
struct ShutdownSignals {
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn install() -> Result<Self, String> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let sigint =
                signal(SignalKind::interrupt()).map_err(|e| format!("listen for SIGINT: {e}"))?;
            let sigterm =
                signal(SignalKind::terminate()).map_err(|e| format!("listen for SIGTERM: {e}"))?;
            Ok(Self { sigint, sigterm })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    async fn next(&mut self) {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.sigint.recv() => {}
                _ = self.sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

struct RunResult {
    exit: ExitCode,
    /// True once a second shutdown signal escalated to immediate abort,
    /// skipping the bounded OTLP shutdown flush even if policy cleanup
    /// happened to finish with `ShutdownOutcome::Drained`.
    immediate_abort: bool,
    /// Kept alive until final OTLP metric scrape finishes.
    _session: Option<Arc<PolicySession>>,
}

fn classify_shutdown_outcome(
    outcome: Result<ShutdownOutcome, impl fmt::Display>,
    second_signal: bool,
    session: Option<Arc<PolicySession>>,
) -> RunResult {
    let exit = match outcome {
        Ok(ShutdownOutcome::Drained) => {
            tracing::info!(event = "engine_stopped", "engine stopped");
            ExitCode::SUCCESS
        }
        Ok(ShutdownOutcome::Aborted) => {
            tracing::error!(
                event = "engine_failed",
                error = "shutdown aborted, remaining work was cancelled",
                "engine failed"
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            tracing::error!(event = "engine_failed", %error, "engine failed");
            ExitCode::FAILURE
        }
    };
    RunResult {
        exit,
        immediate_abort: second_signal,
        _session: session,
    }
}

async fn run(
    cli: Cli,
    policy: PathBuf,
    signals: &mut ShutdownSignals,
    otlp: &OtlpGuard,
) -> RunResult {
    let runtime = match PolicyRuntime::new(Default::default()) {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(event = "engine_failed", %error, "engine failed");
            return RunResult {
                exit: ExitCode::FAILURE,
                immediate_abort: false,
                _session: None,
            };
        }
    };
    let (startup, cancel) = Context::root();
    let config = PolicyInstanceConfig {
        args: std::iter::once(policy.to_string_lossy().into_owned())
            .chain(cli.args)
            .collect(),
        env: cli.envs,
        inherit_stdio: true,
        preopened_dirs: cli.preopens,
        storage: cli.storage,
        ..Default::default()
    };
    let start = runtime.start(
        startup,
        Arc::new(DefaultPlatformHost),
        PolicySource::File(policy),
        config,
    );
    tokio::pin!(start);
    let session = tokio::select! {
        biased;
        () = signals.next() => {
            cancel.cancel();
            if let Ok(session) = start.await
                && let Err(error) = session.abort().await
            {
                tracing::error!(event = "engine_failed", %error, "engine failed");
                return RunResult {
                    exit: ExitCode::FAILURE,
                    immediate_abort: false,
                    _session: None,
                };
            }
            tracing::info!(event = "engine_stopped", "stopped during startup");
            return RunResult {
                exit: ExitCode::SUCCESS,
                immediate_abort: false,
                _session: None,
            };
        }
        result = &mut start => match result {
            Ok(session) => Arc::new(session),
            Err(error) => {
                tracing::error!(event = "engine_failed", %error, "engine failed");
                return RunResult {
                    exit: ExitCode::FAILURE,
                    immediate_abort: false,
                    _session: None,
                };
            }
        },
    };

    if otlp.is_enabled() {
        otlp.set_metrics_source(Arc::new(PolicySessionMetrics::new(Arc::downgrade(
            &session,
        ))));
    }

    let mut second_signal = false;
    let outcome = tokio::select! {
        result = session.wait() => result,
        () = signals.next() => {
            tracing::info!(event = "engine_stopping", "engine stopping");
            let (deadline, _cancel) = Context::root().0.with_timeout(cli.shutdown_timeout);
            tokio::select! {
                biased;
                result = session.stop(deadline) => result,
                () = signals.next() => {
                    second_signal = true;
                    tracing::warn!(event = "engine_aborting", "received second shutdown signal");
                    session.abort().await
                }
            }
        }
    };

    classify_shutdown_outcome(outcome, second_signal, Some(session))
}

async fn finish_otlp_shutdown(
    result: RunResult,
    abort_signal: impl Future<Output = ()>,
    otlp: &OtlpGuard,
    otlp_shutdown_timeout: Duration,
) -> ExitCode {
    let RunResult {
        exit,
        immediate_abort,
        _session,
    } = result;

    if immediate_abort {
        otlp.abort();
        return exit;
    }

    if otlp.is_enabled() {
        let flushed = tokio::select! {
            biased;
            () = abort_signal => {
                tracing::warn!(
                    target: "plumbd::otlp",
                    event = "otlp_flush_aborted",
                    "received shutdown signal during OTLP flush; aborting export"
                );
                otlp.abort();
                return ExitCode::FAILURE;
            }
            flushed = otlp.flush(otlp_shutdown_timeout) => flushed,
        };
        if !flushed {
            tracing::warn!(
                target: "plumbd::otlp",
                event = "otlp_flush_timeout",
                timeout_ms = otlp_shutdown_timeout.as_millis() as u64,
                "OTLP shutdown flush timed out"
            );
        }
    }
    otlp.abort();
    exit
}

async fn run_and_flush(
    cli: Cli,
    policy: PathBuf,
    otlp: OtlpGuard,
    otlp_shutdown_timeout: Duration,
) -> ExitCode {
    let mut signals = match ShutdownSignals::install() {
        Ok(signals) => signals,
        Err(error) => {
            tracing::error!(event = "engine_failed", %error, "engine failed");
            let _ = otlp.flush(otlp_shutdown_timeout).await;
            otlp.abort();
            return ExitCode::FAILURE;
        }
    };

    let result = run(cli, policy, &mut signals, &otlp).await;
    finish_otlp_shutdown(result, signals.next(), &otlp, otlp_shutdown_timeout).await
}

const LICENSES: &str = concat!(
    "Plumbd\n\n",
    include_str!("../../../LICENSE"),
    "\n",
    include_str!("../../../NOTICE.md"),
    "\n",
    include_str!("../../plumbd-netstack/LICENSE"),
    "\n",
    include_str!(concat!(env!("OUT_DIR"), "/licenses.txt")),
);

fn main() -> ExitCode {
    let mut cli = Cli::parse();
    let Some(policy) = cli.policy.take() else {
        debug_assert!(cli.licenses);
        return match io::stdout().lock().write_all(LICENSES.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("write licenses: {e}");
                ExitCode::FAILURE
            }
        };
    };

    let json = matches!(cli.log_format, LogFormat::Json);
    let otlp_config = cli.take_otlp_config();
    let otlp_shutdown_timeout = cli
        .otlp_shutdown_timeout
        .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT);

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            if plumbd_logging::init_logging(json).is_ok() {
                tracing::error!(event = "engine_failed", %error, "failed to start tokio runtime");
            } else {
                eprintln!("failed to start tokio runtime: {error}");
            }
            return ExitCode::FAILURE;
        }
    };

    let otlp = match plumbd_logging::init_logging_with_otlp(json, otlp_config, runtime.handle()) {
        Ok(guard) => guard,
        Err(error) => {
            eprintln!("{error}");
            runtime.shutdown_background();
            return ExitCode::FAILURE;
        }
    };

    let exit = runtime.block_on(run_and_flush(cli, policy, otlp, otlp_shutdown_timeout));
    runtime.shutdown_background();
    exit
}

#[test]
fn shutdown_timeout_accepts_fixed_durations() {
    let parse = |arg: &str| {
        Cli::try_parse_from(["plumbd", arg, "policy.wasm"]).map(|cli| cli.shutdown_timeout)
    };
    assert_eq!(parse("--shutdown-timeout=0s").unwrap(), Duration::ZERO);
    assert_eq!(
        parse("--shutdown-timeout=1s250ms").unwrap(),
        Duration::from_millis(1250)
    );
    assert!(parse("--shutdown-timeout=-1s").is_err());
    assert!(parse("--shutdown-timeout=1d").is_err());
}

#[test]
fn otlp_options_require_endpoint_and_validate_inputs() {
    // Baseline without OTLP parses cleanly.
    let plain = Cli::try_parse_from(["plumbd", "policy.wasm"]).unwrap();
    assert!(plain.otlp_endpoint.is_none());

    // Supporting OTLP options fail without --otlp-endpoint.
    for args in [
        &["plumbd", "--otlp-signals", "logs", "policy.wasm"][..],
        &["plumbd", "--otlp-log-filter", "warn", "policy.wasm"],
        &["plumbd", "--otlp-trace-filter", "debug", "policy.wasm"],
        &["plumbd", "--otlp-trace-sample-rate", "0.5", "policy.wasm"],
        &["plumbd", "--otlp-metrics-interval", "10s", "policy.wasm"],
        &["plumbd", "--otlp-shutdown-timeout", "2s", "policy.wasm"],
        &["plumbd", "--otlp-header", "x-api-key=abc", "policy.wasm"],
        &["plumbd", "--otlp-service-name", "edge", "policy.wasm"],
    ] {
        assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
    }

    // Full valid OTLP configuration parses cleanly.
    let mut cli = Cli::try_parse_from([
        "plumbd",
        "--otlp-endpoint",
        "https://collector.example.com:4318/otlp/",
        "--otlp-signals",
        "logs,metrics,traces",
        "--otlp-log-filter",
        "warn",
        "--otlp-trace-filter",
        "info",
        "--otlp-trace-sample-rate",
        "0.25",
        "--otlp-metrics-interval",
        "5s",
        "--otlp-shutdown-timeout",
        "2s500ms",
        "--otlp-header",
        "Authorization=Bearer secret",
        "--otlp-header",
        "x-tenant=prod",
        "--otlp-service-name",
        "plumbd-edge",
        "policy.wasm",
    ])
    .unwrap();
    assert_eq!(cli.otlp_shutdown_timeout, Some(Duration::from_millis(2500)));
    let cfg = cli.take_otlp_config().unwrap();
    assert_eq!(cfg.service_name, "plumbd-edge");
    assert_eq!(cfg.log_filter, "warn");
    assert_eq!(cfg.trace_filter, "info");
    assert_eq!(cfg.trace_sample_rate, 0.25);
    assert_eq!(cfg.metrics_interval, Duration::from_secs(5));
    assert_eq!(cfg.headers.len(), 2);

    // Invalid OTLP option values fail.
    for args in [
        &[
            "plumbd",
            "--otlp-endpoint",
            "ftp://example.com",
            "policy.wasm",
        ][..],
        &[
            "plumbd",
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-signals",
            "unknown",
            "policy.wasm",
        ],
        &[
            "plumbd",
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-trace-sample-rate",
            "1.5",
            "policy.wasm",
        ],
        &[
            "plumbd",
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-trace-sample-rate",
            "-0.1",
            "policy.wasm",
        ],
        &[
            "plumbd",
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-metrics-interval",
            "0s",
            "policy.wasm",
        ],
        &[
            "plumbd",
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-header",
            "no-equals",
            "policy.wasm",
        ],
        &[
            "plumbd",
            "--otlp-endpoint",
            "http://127.0.0.1:4318",
            "--otlp-service-name",
            "  ",
            "policy.wasm",
        ],
    ] {
        assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use std::time::Instant;
    use tokio::{
        net::TcpListener,
        sync::{Notify, oneshot},
    };

    #[test]
    fn classify_shutdown_outcome_preserves_second_signal_escalation() {
        let drained_after_second =
            classify_shutdown_outcome(Ok::<_, &str>(ShutdownOutcome::Drained), true, None);
        assert_eq!(drained_after_second.exit, ExitCode::SUCCESS);
        assert!(drained_after_second.immediate_abort);

        let drained_normally =
            classify_shutdown_outcome(Ok::<_, &str>(ShutdownOutcome::Drained), false, None);
        assert_eq!(drained_normally.exit, ExitCode::SUCCESS);
        assert!(!drained_normally.immediate_abort);

        let aborted_after_second =
            classify_shutdown_outcome(Ok::<_, &str>(ShutdownOutcome::Aborted), true, None);
        assert_eq!(aborted_after_second.exit, ExitCode::FAILURE);
        assert!(aborted_after_second.immediate_abort);

        let aborted_by_timeout =
            classify_shutdown_outcome(Ok::<_, &str>(ShutdownOutcome::Aborted), false, None);
        assert_eq!(aborted_by_timeout.exit, ExitCode::FAILURE);
        assert!(!aborted_by_timeout.immediate_abort);

        let err_after_second = classify_shutdown_outcome(Err("boom"), true, None);
        assert_eq!(err_after_second.exit, ExitCode::FAILURE);
        assert!(err_after_second.immediate_abort);

        let err_normally = classify_shutdown_outcome(Err("boom"), false, None);
        assert_eq!(err_normally.exit, ExitCode::FAILURE);
        assert!(!err_normally.immediate_abort);
    }

    #[tokio::test]
    async fn second_signal_with_drained_outcome_skips_stalled_otlp_flush() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let release = Arc::new(Notify::new());
        let release_task = release.clone();
        let server = tokio::spawn(async move {
            let Ok((_stream, _)) = listener.accept().await else {
                return;
            };
            let _ = accepted_tx.send(());
            release_task.notified().await;
        });

        let endpoint = OtlpEndpoint::parse(&format!("http://{addr}")).unwrap();
        let mut cfg = OtlpConfig::new(endpoint);
        cfg.signals = OtlpSignals {
            logs: true,
            metrics: false,
            traces: false,
        };
        cfg.batch_flush_interval = Duration::from_millis(5);
        cfg.request_timeout = Duration::from_secs(30);

        let filter = validate_filter("off", "test").unwrap();
        let (subscriber, otlp) = plumbd_logging::build_subscriber_with_otlp(
            false,
            filter,
            std::io::sink,
            false,
            cfg,
            &tokio::runtime::Handle::current(),
        )
        .unwrap();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(event = "stalled_batch", "queued log");
        });
        tokio::time::timeout(Duration::from_secs(5), accepted_rx)
            .await
            .unwrap()
            .unwrap();

        let result = classify_shutdown_outcome(Ok::<_, &str>(ShutdownOutcome::Drained), true, None);
        assert!(result.immediate_abort);

        let started = Instant::now();
        let exit = finish_otlp_shutdown(
            result,
            std::future::pending::<()>(),
            &otlp,
            Duration::from_secs(30),
        )
        .await;
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "second_signal + Drained unexpectedly waited on stalled OTLP flush: {:?}",
            started.elapsed()
        );

        release.notify_waiters();
        let _ = server.await;
    }
}
