#[cfg(all(target_os = "linux", feature = "bench"))]
mod observer;

use clap::{Parser, ValueEnum};
use plumbd_core::{Context, DefaultPlatformHost, ShutdownOutcome};
use plumbd_policy::{PolicyInstanceConfig, PolicyRuntime, PolicySource, PreopenedDir};
use std::{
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
    #[cfg(all(target_os = "linux", feature = "bench"))]
    #[arg(long, hide = true)]
    bench_observer: Option<observer::Observer>,
    /// Print licenses, third-party notices and source locations.
    #[arg(long, exclusive = true)]
    licenses: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

fn parse_timeout(raw: &str) -> Result<Duration, jiff::Error> {
    jiff::fmt::friendly::SpanParser::new().parse_unsigned_duration(raw)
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

async fn run(cli: Cli, policy: PathBuf) -> Result<(), String> {
    let mut signals = ShutdownSignals::install()?;
    let runtime = PolicyRuntime::new(Default::default()).map_err(|e| e.to_string())?;
    let (startup, cancel) = Context::root();
    #[cfg(all(target_os = "linux", feature = "bench"))]
    let inherit_stdio = cli.bench_observer.is_none();
    #[cfg(not(all(target_os = "linux", feature = "bench")))]
    let inherit_stdio = true;
    let config = PolicyInstanceConfig {
        args: std::iter::once(policy.to_string_lossy().into_owned())
            .chain(cli.args)
            .collect(),
        env: cli.envs,
        inherit_stdio,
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
            if let Ok(session) = start.await {
                session.abort().await.map_err(|e| e.to_string())?;
            }
            tracing::info!(target: "plumbd::service", event = "engine_stopped", "stopped during startup");
            return Ok(());
        }
        result = &mut start => result.map_err(|e| e.to_string())?,
    };
    let wait = session.wait();
    #[cfg(all(target_os = "linux", feature = "bench"))]
    let wait = async {
        let observe = observer::serve(cli.bench_observer, session.engine(), |sample| {
            let d = session.dispatch_statistics();
            sample.gauges.largest_batch = Some(d.largest_batch);
            sample.counters.extend([
                ("dispatch_started".into(), d.started),
                ("dispatch_queued".into(), d.queued),
                ("dispatch_queue_full".into(), d.queue_full),
                ("dispatch_capacity_wait_us".into(), d.capacity_wait_us),
                ("dispatch_delivered".into(), d.delivered),
                ("dispatch_delivery_us".into(), d.delivery_us),
                ("dispatch_replies".into(), d.replies),
                ("dispatch_reply_us".into(), d.reply_us),
                ("dispatch_cancelled".into(), d.cancelled),
                ("dispatch_batches".into(), d.batches),
            ]);
        });
        tokio::select! {
            result = wait => result,
            result = observe => Err(plumbd_policy::PolicyError::Execution(format!("benchmark channel closed: {result:?}"))),
        }
    };
    let outcome = tokio::select! {
        result = wait => result,
        () = signals.next() => {
            tracing::info!(target: "plumbd::service", event = "engine_stopping", "engine stopping");
            let (deadline, _cancel) = Context::background().with_timeout(cli.shutdown_timeout);
            tokio::select! {
                biased;
                result = session.stop(deadline) => result,
                () = signals.next() => {
                    tracing::warn!(event = "engine_aborting", "received second shutdown signal");
                    session.abort().await
                }
            }
        }
    }
    .map_err(|e| e.to_string())?;
    if outcome == ShutdownOutcome::Aborted {
        return Err("shutdown aborted, remaining work was cancelled".into());
    }
    tracing::info!(target: "plumbd::service", event = "engine_stopped", "engine stopped");
    Ok(())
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
    if let Err(error) = plumbd_logging::init_logging(matches!(cli.log_format, LogFormat::Json)) {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            tracing::error!(event = "engine_failed", %error, "failed to start tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    let exit = match runtime.block_on(run(cli, policy)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(event = "engine_failed", %error, "engine failed");
            ExitCode::FAILURE
        }
    };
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
