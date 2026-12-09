use clap::{Parser, Subcommand, ValueEnum};
use plumbd_core::{
    BoxFuture, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome, SocketHints,
};
use plumbd_engine::{
    InboundSpec, OutboundSpec, OutboundTarget, Policy, RouteDecision, SessionInfo,
};
use plumbd_host::{EngineLauncher, HostConfig, HostError, HostRuntime, PreparedLaunch};
use plumbd_policy::{
    DirPerms, PolicyInstanceConfig, PolicyRuntime, PolicyRuntimeConfig, PolicySource, PreopenedDir,
};
use std::{
    io::IsTerminal,
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, OnceLock},
    time::Duration,
};

#[derive(Parser)]
#[command(name = "plumbd", version, about = "Programmable network proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Log output format on stderr; RUST_LOG controls filtering.
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Run a direct forwarding proxy until SIGINT or SIGTERM.
    Direct {
        /// Local socket address to bind (TCP, plus UDP with --udp).
        #[arg(long)]
        listen: SocketAddr,
        /// Destination socket address (`ip:port`).
        #[arg(long)]
        target: SocketAddr,
        /// Also forward UDP datagrams on the same listen address.
        #[arg(long, default_value_t = false)]
        udp: bool,
        /// Seconds to drain active work before forcing abort.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        shutdown_timeout: u64,
    },
    /// Run a WASI 0.3 policy component (`.wasm`) until SIGINT or SIGTERM.
    Run {
        /// Path to the compiled WASI 0.3 policy `.wasm` component.
        #[arg(long)]
        policy: PathBuf,
        /// Environment variables passed to the policy (`KEY=VALUE`).
        #[arg(long = "env", value_parser = parse_key_val)]
        envs: Vec<(String, String)>,
        /// Preopen a host directory into the policy (`HOST:GUEST[:ro|:rw]`, defaults to `ro`).
        #[arg(long = "preopen", value_parser = parse_preopen)]
        preopens: Vec<PreopenedDir>,
        /// Disable the optional subprocess capability for the policy.
        #[arg(long, default_value_t = false)]
        no_subprocess: bool,
        /// Seconds to drain active work before forcing abort.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        shutdown_timeout: u64,
    },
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

fn parse_preopen(raw: &str) -> Result<PreopenedDir, String> {
    let mut parts = raw.split(':');
    let host_path = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("invalid preopen spec '{raw}': expected HOST:GUEST[:ro|:rw]"))?;
    let guest_path = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("invalid preopen spec '{raw}': expected HOST:GUEST[:ro|:rw]"))?;
    let perms = match parts.next() {
        None | Some("ro") => DirPerms::ReadOnly,
        Some("rw") => DirPerms::ReadWrite,
        Some(other) => {
            return Err(format!(
                "invalid preopen mode '{other}' in '{raw}': expected 'ro' or 'rw'"
            ));
        }
    };
    if parts.next().is_some() {
        return Err(format!(
            "invalid preopen spec '{raw}': too many ':'-separated segments"
        ));
    }
    Ok(PreopenedDir {
        host_path: PathBuf::from(host_path),
        guest_path: guest_path.to_owned(),
        perms,
    })
}

struct StaticDirectPolicy {
    outbound: OnceLock<OutboundTarget>,
}

impl Policy for StaticDirectPolicy {
    fn route<'a>(
        &'a self,
        _ctx: &'a Context,
        _info: SessionInfo,
    ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
        let decision = match self.outbound.get().copied() {
            Some(outbound) => RouteDecision::forward(outbound),
            None => RouteDecision::Reject,
        };
        Box::pin(async move { Ok(decision) })
    }
}

struct DirectLauncher {
    listen: SocketAddr,
    target: SocketAddr,
    udp: bool,
}

impl EngineLauncher for DirectLauncher {
    fn prepare(&self) -> plumbd_host::Result<PreparedLaunch> {
        let policy = Arc::new(StaticDirectPolicy {
            outbound: OnceLock::new(),
        });
        let setup_policy = policy.clone();
        let listen = self.listen;
        let target = self.target;
        let udp = self.udp;
        Ok(PreparedLaunch {
            policy,
            setup: Box::new(move |_ctx, engine| {
                Box::pin(async move {
                    let outbound = engine.create_outbound(OutboundSpec::System {
                        hints: SocketHints::default(),
                        dns: None,
                    })?;
                    let _ = setup_policy.outbound.set(OutboundTarget::Direct(outbound));

                    let (_inbound_id, address) = engine
                        .create_inbound(InboundSpec::Direct {
                            listen,
                            destination: Endpoint::Ip(target),
                            udp,
                            udp_idle_timeout: None,
                        })
                        .await?;
                    tracing::info!(event = "inbound_listening", ?address, "inbound listening");
                    Ok(None)
                })
            }),
        })
    }
}

fn init_logging(format: LogFormat) -> Result<(), String> {
    let filter = tracing_subscriber::EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
        .from_env()
        .map_err(|error| format!("invalid RUST_LOG filter: {error}"))?;
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);

    match format {
        LogFormat::Text => subscriber
            .with_ansi(std::io::stderr().is_terminal())
            .try_init(),
        LogFormat::Json => subscriber.json().try_init(),
    }
    .map_err(|error| format!("initialize logging: {error}"))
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

async fn stop_with_escalation(
    host: &HostRuntime,
    signals: &mut ShutdownSignals,
) -> Result<ShutdownOutcome, String> {
    let stop_fut = host.stop();
    tokio::pin!(stop_fut);
    tokio::select! {
        biased;
        result = &mut stop_fut => result.map_err(|e| e.to_string()),
        () = signals.next() => {
            tracing::warn!(
                event = "engine_aborting",
                "received second shutdown signal; escalating to abort"
            );
            host.abort().await.map_err(|e| e.to_string())
        }
    }
}

async fn serve_launcher(
    launcher: Arc<dyn EngineLauncher>,
    shutdown_timeout: u64,
) -> Result<(), String> {
    let mut signals = ShutdownSignals::install()?;

    let host = HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_secs(shutdown_timeout),
        },
    );
    let engine = tokio::select! {
        biased;
        () = signals.next() => {
            tracing::info!(event = "engine_stopping", "engine stopping during startup");
            host.wait_idle().await;
            if host.active_engine().is_some() {
                let _ = stop_with_escalation(&host, &mut signals).await;
            }
            tracing::info!(event = "engine_stopped", "engine stopped");
            return Ok(());
        }
        started = host.start(launcher) => started.map_err(|e: HostError| e.to_string())?,
    };
    tracing::info!(
        event = "engine_ready",
        resources = engine.resource_count(),
        "engine ready"
    );

    let mut phase_rx = engine.phase_subscribe();
    let engine_stopped = async {
        let _ = phase_rx
            .wait_for(|phase| *phase == plumbd_engine::EnginePhase::Stopped)
            .await;
    };

    tokio::select! {
        biased;
        () = signals.next() => {
            tracing::info!(event = "engine_stopping", "engine stopping");
        }
        () = engine_stopped => {
            tracing::warn!(event = "engine_stopping", "engine stopped unexpectedly");
        }
    }

    let outcome = stop_with_escalation(&host, &mut signals).await?;
    if outcome == ShutdownOutcome::Aborted {
        return Err("shutdown aborted; remaining work was cancelled".into());
    }
    tracing::info!(event = "engine_stopped", "engine stopped");
    Ok(())
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Direct {
            listen,
            target,
            udp,
            shutdown_timeout,
        } => {
            let launcher: Arc<dyn EngineLauncher> = Arc::new(DirectLauncher {
                listen,
                target,
                udp,
            });
            serve_launcher(launcher, shutdown_timeout).await
        }
        Command::Run {
            policy,
            envs,
            preopens,
            no_subprocess,
            shutdown_timeout,
        } => {
            let mut runtime_cfg = PolicyRuntimeConfig::default();
            if no_subprocess {
                runtime_cfg.allow_subprocess = false;
            }
            let runtime = PolicyRuntime::new(runtime_cfg).map_err(|e| e.to_string())?;
            let launcher = runtime.launcher(
                PolicySource::File(policy),
                PolicyInstanceConfig {
                    env: envs,
                    inherit_stdio: true,
                    preopened_dirs: preopens,
                    ..Default::default()
                },
            );
            serve_launcher(launcher, shutdown_timeout).await
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(error) = init_logging(cli.log_format) {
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

    let exit = match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(event = "engine_failed", %error, "engine failed");
            ExitCode::FAILURE
        }
    };
    runtime.shutdown_background();
    exit
}
