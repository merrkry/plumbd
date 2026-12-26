//! Pure-Rust datapath fixtures for driving `plumbd-engine`
//! directly without WASI. Used for fast non-E2E developer workflows, isolating
//! WASI policy overhead in benchmarks, and dogfooding the Rust engine API.

use anyhow::{Context, Result, bail};
use clap::Args;
use plumbd_core::{DefaultPlatformHost, Endpoint, ShutdownOutcome, TunAddress, TunConfig};
use plumbd_engine::{Engine, Inbound, IpStack, OutboundSpec, Relay};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

#[cfg(target_os = "linux")]
mod wireguard;

#[derive(Debug, Args)]
pub struct TunFixtureArgs {
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true)]
    pub bench_observer: Option<crate::observer::Observer>,
    /// TUN interface name.
    #[arg(long, default_value = "ptest0")]
    pub name: String,
    /// TUN interface IP address and prefix length (`IP/PREFIX`, repeatable).
    #[arg(long = "address", required = true, value_parser = parse_tun_address)]
    pub addresses: Vec<TunAddress>,
    /// TUN interface MTU.
    #[arg(long, default_value_t = 1500, value_parser = clap::value_parser!(u16).range(1280..=65535))]
    pub mtu: u16,
    /// Optional SOCKS5 proxy address (`ip:port`) to relay TUN traffic through.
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

fn start(engine: &Engine, args: TunFixtureArgs) -> Result<(IpStack, Option<Inbound>)> {
    let config = TunConfig {
        name: args.name,
        mtu: args.mtu,
        addresses: args.addresses,
        udp_idle_timeout: args.udp_idle_timeout.map(Duration::from_secs),
        congestion_control: plumbd_core::TcpCongestionControl::Cubic,
    };
    #[cfg(target_os = "linux")]
    if let Ok(path) = std::env::var("PLUMBD_TEST_WG_PATH") {
        return wireguard::start(engine, config, &path);
    }
    let system = engine.system().outbound()?;
    let outbound = match args.via_socks5 {
        Some(server) => engine.create_outbound(OutboundSpec::Socks5 {
            server: Endpoint::Ip(server),
            credentials: None,
            carrier: system,
        })?,
        None => system,
    };

    let tun = engine.create_tun(config)?;
    let address = tun.name().to_owned();
    let mut builder = engine.ip_stack();
    builder.attach(tun)?;
    let stack = builder.start(plumbd_engine::Routing::intercept_all(Relay::new(outbound)))?;
    tracing::info!(target: "plumbd::service", event = "ip_stack_started", stack_id = stack.id().get(), %address, "IP stack started");
    Ok((stack, None))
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
/// events (`ip_stack_started`, `engine_stopping`, `engine_stopped`) as `plumbd`.
pub fn run_tun_fixture(args: TunFixtureArgs) -> Result<()> {
    plumbd_logging::init_logging(true).map_err(anyhow::Error::msg)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build fixture tokio runtime")?;

    runtime.block_on(async move {
        let shutdown_signal = install_shutdown_signal()?;
        tokio::pin!(shutdown_signal);

        let timeout = Duration::from_secs(args.shutdown_timeout);
        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        #[cfg(target_os = "linux")]
        let observer = args.bench_observer;
        let _resources = start(&engine, args).context("start native TUN fixture")?;
        #[cfg(target_os = "linux")]
        tokio::select! {
            () = &mut shutdown_signal => (),
            result = crate::observer::serve(observer, &engine, |_| {}) => return Ok(result?),
        }
        #[cfg(not(target_os = "linux"))]
        shutdown_signal.await;
        tracing::info!(target: "plumbd::service", event = "engine_stopping", "fixture stopping");
        let outcome = engine.drain(Some(timeout)).await;
        if outcome == ShutdownOutcome::Aborted {
            bail!("shutdown deadline exceeded; remaining work was aborted");
        }
        tracing::info!(target: "plumbd::service", event = "engine_stopped", "fixture stopped");
        Ok(())
    })
}
