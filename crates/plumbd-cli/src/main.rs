use clap::{Parser, Subcommand, ValueEnum};
use plumbd_core::{
    BoxFuture, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome, SocketHints,
};
use plumbd_engine::{
    Engine, InboundSpec, OutboundSpec, OutboundTarget, Policy, RouteDecision, SessionInfo,
};
use plumbd_host::{EngineLauncher, HostConfig, HostError, HostRuntime, ShutdownHook};
use std::{
    future::Future,
    io::IsTerminal,
    net::SocketAddr,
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
            Some(outbound) => RouteDecision::Forward {
                outbound,
                destination: None,
            },
            None => RouteDecision::Reject,
        };
        Box::pin(async move { Ok(decision) })
    }
}

struct DirectLauncher {
    policy: Arc<StaticDirectPolicy>,
    listen: SocketAddr,
    target: SocketAddr,
    udp: bool,
}

impl EngineLauncher for DirectLauncher {
    fn create_policy(&self) -> Arc<dyn Policy> {
        self.policy.clone()
    }

    fn setup<'a>(
        &'a self,
        _ctx: Context,
        engine: Arc<Engine>,
    ) -> BoxFuture<'a, plumbd_host::Result<Option<ShutdownHook>>> {
        Box::pin(async move {
            let outbound = engine.create_outbound(OutboundSpec::System {
                hints: SocketHints::default(),
            })?;
            let _ = self.policy.outbound.set(OutboundTarget::Direct(outbound));

            let (_inbound_id, address) = engine
                .create_inbound(InboundSpec::Direct {
                    listen: self.listen,
                    destination: Endpoint::Ip(self.target),
                    udp: self.udp,
                    udp_idle_timeout: None,
                })
                .await?;
            tracing::info!(event = "inbound_listening", ?address, "inbound listening");
            Ok(None)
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

/// Install OS signal handlers immediately, returning a future that resolves on
/// the first SIGINT/SIGTERM (Unix) or Ctrl-C (non-Unix).
fn install_shutdown_signal() -> Result<impl Future<Output = ()>, String> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint =
            signal(SignalKind::interrupt()).map_err(|e| format!("listen for SIGINT: {e}"))?;
        let mut sigterm =
            signal(SignalKind::terminate()).map_err(|e| format!("listen for SIGTERM: {e}"))?;
        Ok(async move {
            tokio::select! {
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
            }
        })
    }
    #[cfg(not(unix))]
    {
        Ok(async move {
            let _ = tokio::signal::ctrl_c().await;
        })
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Direct {
            listen,
            target,
            udp,
            shutdown_timeout,
        } => {
            let shutdown_signal = install_shutdown_signal()?;

            let host = HostRuntime::new(
                Arc::new(DefaultPlatformHost),
                HostConfig {
                    shutdown_timeout: Duration::from_secs(shutdown_timeout),
                },
            );
            let launcher = Arc::new(DirectLauncher {
                policy: Arc::new(StaticDirectPolicy {
                    outbound: OnceLock::new(),
                }),
                listen,
                target,
                udp,
            });
            let engine = host
                .start(launcher)
                .await
                .map_err(|e: HostError| e.to_string())?;
            tracing::info!(
                event = "engine_ready",
                resources = engine.resource_count(),
                "engine ready"
            );

            shutdown_signal.await;
            tracing::info!(event = "engine_stopping", "engine stopping");

            let outcome = host.stop().await.map_err(|e| e.to_string())?;
            if outcome == ShutdownOutcome::Aborted {
                return Err("shutdown deadline exceeded; remaining work was aborted".into());
            }
            tracing::info!(event = "engine_stopped", "engine stopped");
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(error) = init_logging(cli.log_format) {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }

    if let Err(error) = run(cli).await {
        tracing::error!(event = "engine_failed", %error, "engine failed");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
