//! Pure-Rust datapath fixtures for driving `plumbd-engine` and `plumbd-host`
//! directly without WASI. Used for fast non-E2E developer workflows, isolating
//! WASI policy overhead in benchmarks, and dogfooding the Rust engine API.

use anyhow::{Context as AnyhowContext, Result, bail};
use clap::Args;
use plumbd_core::{
    BoxFuture, DefaultPlatformHost, Endpoint, ShutdownOutcome, SocketHints, TunAddress, TunConfig,
};
use plumbd_engine::{
    Engine, Forward, Handlers, InboundAddress, InboundSpec, OutboundSpec, OutboundTarget, Outcome,
    TcpHandler, TcpSession, UdpHandler, UdpSession,
};
use plumbd_host::{EngineLauncher, HostConfig, HostRuntime, SetupFuture};
use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

#[derive(Debug, Args)]
pub struct TunFixtureArgs {
    /// TUN interface name.
    #[arg(long, default_value = "ptest0")]
    pub name: String,
    /// TUN interface IP address and prefix length (`IP/PREFIX`, repeatable).
    #[arg(long = "address", required = true, value_parser = parse_tun_address)]
    pub addresses: Vec<TunAddress>,
    /// TUN interface MTU.
    #[arg(long, default_value_t = 1500, value_parser = clap::value_parser!(u16).range(1280..=65535))]
    pub mtu: u16,
    /// Optional SOCKS5 proxy address (`ip:port`) to forward TUN traffic through.
    #[arg(long)]
    pub via_socks5: Option<SocketAddr>,
    /// Optional UDP flow idle timeout in seconds.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub udp_idle_timeout: Option<u64>,
    /// Seconds to drain active work before forcing abort.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
    pub shutdown_timeout: u64,
}

fn parse_tun_address(raw: &str) -> std::result::Result<TunAddress, String> {
    let (addr_str, prefix_str) = raw
        .split_once('/')
        .ok_or_else(|| format!("invalid IP/PREFIX address: '{raw}'"))?;
    let address: std::net::IpAddr = addr_str
        .parse()
        .map_err(|e| format!("invalid IP address '{addr_str}': {e}"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|e| format!("invalid prefix length '{prefix_str}': {e}"))?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(format!("prefix /{prefix} exceeds /{max_prefix}"));
    }
    Ok(TunAddress { address, prefix })
}

/// Minimal static forwarding policy for non-WASI Rust datapath fixtures.
pub struct StaticForwardPolicy {
    forward: Forward,
    routed_count: AtomicU64,
}

impl StaticForwardPolicy {
    pub fn routed_count(&self) -> u64 {
        self.routed_count.load(Ordering::Acquire)
    }
}

impl TcpHandler for StaticForwardPolicy {
    fn handle_tcp<'a>(
        &'a self,
        session: TcpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
        self.routed_count.fetch_add(1, Ordering::AcqRel);
        self.forward.handle_tcp(session)
    }
}

impl UdpHandler for StaticForwardPolicy {
    fn handle_udp<'a>(
        &'a self,
        session: UdpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::UdpConn>>> {
        self.routed_count.fetch_add(1, Ordering::AcqRel);
        self.forward.handle_udp(session)
    }
}

/// Start an in-process Rust `Engine` serving an unauthenticated SOCKS5 inbound
/// forwarded directly via `OutboundSpec::System` (zero WASI overhead).
pub async fn start_in_process_socks5(
    listen: SocketAddr,
) -> Result<(Arc<Engine>, SocketAddr, Arc<StaticForwardPolicy>)> {
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let system = engine.create_outbound(OutboundSpec::System {
        hints: SocketHints::default(),
    })?;
    let policy = Arc::new(StaticForwardPolicy {
        forward: Forward::new(OutboundTarget::Direct(system)),
        routed_count: AtomicU64::new(0),
    });
    let (_id, addr) = engine
        .create_inbound(
            InboundSpec::Socks5 {
                listen,
                credentials: None,
                udp_idle_timeout: None,
            },
            Handlers::both(policy.clone()),
        )
        .await?;
    let InboundAddress::Socket(bound) = addr else {
        bail!("unexpected non-socket SOCKS5 inbound address");
    };
    Ok((engine, bound, policy))
}

struct NativeTunLauncher {
    config: TunConfig,
    via_socks5: Option<SocketAddr>,
}

impl EngineLauncher for NativeTunLauncher {
    fn setup(&self, _ctx: plumbd_core::Context, engine: Arc<Engine>) -> SetupFuture {
        let config = self.config.clone();
        let via_socks5 = self.via_socks5;
        Box::pin(async move {
            let system = engine.create_outbound(OutboundSpec::System {
                hints: SocketHints::default(),
            })?;
            let outbound = match via_socks5 {
                Some(server) => engine.create_outbound(OutboundSpec::Socks5 {
                    server: Endpoint::Ip(server),
                    credentials: None,
                    carrier: system,
                })?,
                None => system,
            };

            let (_id, address) = engine
                .create_inbound(
                    InboundSpec::Tun { config },
                    Forward::new(OutboundTarget::Direct(outbound)),
                )
                .await?;
            tracing::info!(event = "inbound_listening", ?address, "inbound listening");
            Ok(None)
        })
    }
}

fn install_shutdown_signal() -> Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).context("listen for SIGINT")?;
        let mut sigterm = signal(SignalKind::terminate()).context("listen for SIGTERM")?;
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

/// Run the standalone native Rust TUN fixture, emitting the same JSON lifecycle
/// events (`engine_ready`, `engine_stopping`, `engine_stopped`) as `plumbd`.
pub fn run_tun_fixture(args: TunFixtureArgs) -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
        .from_env()
        .context("invalid RUST_LOG filter")?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .json()
        .try_init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build fixture tokio runtime")?;

    runtime.block_on(async move {
        let shutdown_signal = install_shutdown_signal()?;
        tokio::pin!(shutdown_signal);

        let launcher: Arc<dyn EngineLauncher> = Arc::new(NativeTunLauncher {
            config: TunConfig {
                name: args.name,
                mtu: args.mtu,
                addresses: args.addresses,
                udp_idle_timeout: args.udp_idle_timeout.map(Duration::from_secs),
                congestion_control: plumbd_core::TunCongestionControl::Cubic,
            },
            via_socks5: args.via_socks5,
        });

        let host = HostRuntime::new(
            Arc::new(DefaultPlatformHost),
            HostConfig {
                shutdown_timeout: Duration::from_secs(args.shutdown_timeout),
            },
        );
        let engine = tokio::select! {
            biased;
            () = &mut shutdown_signal => {
                tracing::info!(event = "engine_stopping", "fixture stopping during startup");
                host.wait_idle().await;
                if host.active_engine().is_some() {
                    let _ = host.stop().await;
                }
                tracing::info!(event = "engine_stopped", "fixture stopped");
                return Ok(());
            }
            started = host.start(launcher) => started.context("start native TUN fixture")?,
        };
        tracing::info!(
            event = "engine_ready",
            resources = engine.resource_count(),
            "fixture ready"
        );

        let mut phase_rx = engine.phase_subscribe();
        let engine_stopped = async {
            let _ = phase_rx
                .wait_for(|phase| *phase == plumbd_engine::EnginePhase::Stopped)
                .await;
        };

        tokio::select! {
            biased;
            () = &mut shutdown_signal => {
                tracing::info!(event = "engine_stopping", "fixture stopping");
            }
            () = engine_stopped => {
                tracing::warn!(event = "engine_stopping", "fixture stopped unexpectedly");
            }
        }

        let outcome = host.stop().await.context("stop native TUN fixture")?;
        if outcome == ShutdownOutcome::Aborted {
            bail!("shutdown deadline exceeded; remaining work was aborted");
        }
        tracing::info!(event = "engine_stopped", "fixture stopped");
        Ok(())
    })
}
