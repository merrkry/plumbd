//! Isolated Linux netns real `/dev/net/tun` E2E test suite.
#![cfg(target_os = "linux")]

use crate::{
    netns::{
        CLIENT_V4, CLIENT_V6, ControlledTraffic, PlumbdDaemon, REMOTE_V4, REMOTE_V6, RunnerMode,
        TUN_NAME, TunArtifacts, TunDaemonConfig, TunPath, build_e2e_artifacts,
        configure_isolated_network, in_isolated_netns, reexec_in_isolated_netns, wait_tun_removed,
    },
    packets::PacketInjector,
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, ValueEnum};
use plumbd_core::{BoxFuture, DefaultPlatformHost};
use plumbd_engine::{
    Engine, Forward, Handlers, OutboundSpec, Outcome, Protocol, Server, TcpHandler, TcpSession,
    UdpHandler, UdpSession,
};
use serde_json::Value;
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener as AsyncTcpListener, TcpSocket, TcpStream as AsyncTcpStream},
    sync::oneshot,
};

const START_PORT: u16 = 12000;
const EPHEMERAL_PORT_RANGE: &str = "20000 65535";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum TunProfile {
    Quick,
    Stress,
}

#[derive(Debug, Args)]
pub struct TunTestArgs {
    /// Test profile: `quick` (MTU 1500/9000) or `stress` (MTU 1280/1500/9000/65535).
    #[arg(long, value_enum, default_value_t = TunProfile::Quick)]
    pub profile: TunProfile,
    /// Runner mode: `wasi` (real `plumbd <wasm>`) or `native` (`xtask tun-fixture`).
    #[arg(long, value_enum, default_value_t = RunnerMode::Wasi)]
    pub runner: RunnerMode,
    /// Build and test release binaries instead of debug binaries.
    #[arg(long, default_value_t = false)]
    pub release: bool,
    /// Optional substring filter over workload case names.
    #[arg(long)]
    pub case: Option<String>,
}

struct TrafficCase {
    name: &'static str,
    protocol: &'static str,
    workload: &'static str,
    direction: &'static str,
    connections: usize,
    rounds: u64,
    bytes: usize,
    datagram_bytes: usize,
    rate: u64,
    malformed: bool,
}

fn cases_for(profile: TunProfile) -> Vec<TrafficCase> {
    let (multi, rounds) = match profile {
        TunProfile::Quick => (4, 4),
        TunProfile::Stress => (16, 16),
    };
    vec![
        TrafficCase {
            name: "tcp-bulk-1",
            protocol: "tcp",
            workload: "bulk",
            direction: "duplex",
            connections: 1,
            rounds,
            bytes: 262_144,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "tcp-bulk-multi",
            protocol: "tcp",
            workload: "bulk",
            direction: "duplex",
            connections: multi,
            rounds,
            bytes: 262_144,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "tcp-upload",
            protocol: "tcp",
            workload: "bulk",
            direction: "upload",
            connections: 1,
            rounds: 2,
            bytes: 4 * 1024 * 1024 + 1,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "tcp-download",
            protocol: "tcp",
            workload: "bulk",
            direction: "download",
            connections: 1,
            rounds: 2,
            bytes: 4 * 1024 * 1024 + 1,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "tcp-churn",
            protocol: "tcp",
            workload: "churn",
            direction: "duplex",
            connections: multi,
            rounds,
            bytes: 64,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "tcp-sparse",
            protocol: "tcp",
            workload: "sparse",
            direction: "duplex",
            connections: multi,
            rounds: 4,
            bytes: 64,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "udp-bulk",
            protocol: "udp",
            workload: "bulk",
            direction: "duplex",
            connections: multi,
            rounds,
            bytes: 64,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "udp-fragmented",
            protocol: "udp",
            workload: "bulk",
            direction: "duplex",
            connections: 4,
            rounds,
            bytes: 64,
            datagram_bytes: 8192,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "udp-boundaries",
            protocol: "udp",
            workload: "boundaries",
            direction: "duplex",
            connections: 1,
            rounds: 2,
            bytes: 64,
            datagram_bytes: 1200,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "udp-churn",
            protocol: "udp",
            workload: "churn",
            direction: "duplex",
            connections: multi,
            rounds,
            bytes: 64,
            datagram_bytes: 512,
            rate: 0,
            malformed: false,
        },
        TrafficCase {
            name: "udp-paced",
            protocol: "udp",
            workload: "bulk",
            direction: "duplex",
            connections: 2,
            rounds: 100,
            bytes: 64,
            datagram_bytes: 1200,
            rate: 500,
            malformed: false,
        },
        TrafficCase {
            name: "mixed-malformed",
            protocol: "tcp",
            workload: "mixed",
            direction: "duplex",
            connections: 8,
            rounds: 4,
            bytes: 65_536,
            datagram_bytes: 1200,
            rate: 0,
            malformed: true,
        },
    ]
}

fn mtus_for(profile: TunProfile) -> &'static [u16] {
    match profile {
        TunProfile::Quick => &[1500, 9000],
        TunProfile::Stress => &[1280, 1500, 9000, 65535],
    }
}

pub fn run(root: &Path, args: TunTestArgs) -> Result<()> {
    if !in_isolated_netns()? {
        let _ = build_e2e_artifacts(root, args.release)?;
        return reexec_in_isolated_netns();
    }

    let artifacts = TunArtifacts::resolve(root, args.release)?;

    configure_isolated_network(EPHEMERAL_PORT_RANGE)?;

    let mut next_port = START_PORT;
    let cases = cases_for(args.profile);

    for &mtu in mtus_for(args.profile) {
        eprintln!(
            "=== TUN matrix runner={} mtu={mtu} ===",
            args.runner.label()
        );
        let mut daemon =
            PlumbdDaemon::start_tun(&artifacts, &TunDaemonConfig::new(args.runner, mtu))?;

        for &(family, src, dst) in &[
            ("ipv4", CLIENT_V4, REMOTE_V4),
            ("ipv6", CLIENT_V6, REMOTE_V6),
        ] {
            for case in &cases {
                if let Some(filter) = &args.case
                    && !case.name.contains(filter.as_str())
                {
                    continue;
                }
                let port = next_port;
                next_port += 1;
                eprintln!("  [mtu={mtu} {family}] {} (port={port})", case.name);
                let result =
                    run_traffic_case(&artifacts.traffic_bin, TUN_NAME, src, dst, port, mtu, case)?;
                if case.malformed {
                    let pos = result["positive_controls"].as_u64().unwrap_or(0);
                    ensure!(
                        pos > 0,
                        "expected positive_controls > 0 during malformed injection, got {pos}"
                    );
                    // Recovery pass on the same daemon after malformed corpus.
                    let rec_port = next_port;
                    next_port += 1;
                    let recovery = TrafficCase {
                        name: "recovery-udp-boundaries",
                        protocol: "udp",
                        workload: "boundaries",
                        direction: "duplex",
                        connections: 1,
                        rounds: 2,
                        bytes: 64,
                        datagram_bytes: 1200,
                        rate: 0,
                        malformed: false,
                    };
                    let _ = run_traffic_case(
                        &artifacts.traffic_bin,
                        TUN_NAME,
                        src,
                        dst,
                        rec_port,
                        mtu,
                        &recovery,
                    )?;
                }
            }
        }

        daemon.stop_tun(TUN_NAME, Duration::from_secs(15))?;
    }

    if args.case.is_none() {
        run_generic_relay_test(&artifacts, args.runner, &mut next_port)?;
        run_lifecycle_tests(&artifacts, args.runner, &mut next_port)?;
    }

    eprintln!("=== TUN test suite passed ({}) ===", args.runner.label());
    Ok(())
}

fn run_traffic_case(
    traffic_bin: &Path,
    dev: &str,
    src: IpAddr,
    dst: IpAddr,
    port: u16,
    mtu: u16,
    case: &TrafficCase,
) -> Result<Value> {
    let mut cmd = Command::new(traffic_bin);
    cmd.args([
        "--source",
        &src.to_string(),
        "--target",
        &dst.to_string(),
        "--port",
        &port.to_string(),
        "--protocol",
        case.protocol,
        "--workload",
        case.workload,
        "--direction",
        case.direction,
        "--close-mode",
        "half-close",
        "--connections",
        &case.connections.to_string(),
        "--rounds",
        &case.rounds.to_string(),
        "--bytes",
        &case.bytes.to_string(),
        "--datagram-bytes",
        &case.datagram_bytes.to_string(),
        "--mtu",
        &mtu.to_string(),
        "--rate",
        &case.rate.to_string(),
        "--timeout",
        "20",
        "--controlled",
    ]);
    if case.malformed {
        cmd.arg("--expect-positive-control");
    }

    let mut traffic = ControlledTraffic::spawn(cmd)?;
    let injector = if case.malformed {
        Some(PacketInjector::start(dev, src, dst, port)?)
    } else {
        None
    };

    traffic.start()?;
    let complete = traffic.wait_complete()?;

    if let Some(inj) = injector {
        let counts = inj.stop()?;
        let sent_controls = counts.get("positive-control").copied().unwrap_or(0);
        ensure!(
            sent_controls > 0,
            "packet injector sent zero positive-control packets"
        );
    }

    traffic.finish()?;
    Ok(complete)
}

/// Minimal static forwarding policy for non-WASI Rust datapath fixtures.
pub(crate) struct StaticForwardPolicy {
    forward: Forward,
    routed_count: AtomicU64,
}

impl StaticForwardPolicy {
    pub(crate) fn routed_count(&self) -> u64 {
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
/// forwarded directly over System or through another SOCKS5 server.
pub(crate) fn start_in_process_socks5(
    via: Option<SocketAddr>,
) -> Result<(
    Arc<Engine>,
    plumbd_engine::Inbound,
    SocketAddr,
    Arc<StaticForwardPolicy>,
)> {
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let system = engine.system().outbound()?;
    let outbound = match via {
        Some(server) => engine.create_outbound(OutboundSpec::Socks5 {
            server: plumbd_core::Endpoint::Ip(server),
            credentials: None,
            carrier: system,
        })?,
        None => system,
    };
    let policy = Arc::new(StaticForwardPolicy {
        forward: Forward::new(outbound),
        routed_count: AtomicU64::new(0),
    });
    let server = Server::new(
        Protocol::Socks5 {
            credentials: None,
            udp_idle_timeout: None,
        },
        Handlers::shared(policy.clone()),
    )?;
    let inbound = engine.system().listen("127.0.0.1:0".parse()?, server)?;
    let addr = inbound.local_addr()?;
    Ok((engine, inbound, addr, policy))
}

/// Verify TUN -> SOCKS5 outbound -> in-process Rust SOCKS5 server -> direct echo
/// over both IPv4 and IPv6, dogfooding pure-Rust `Engine` alongside the TUN daemon.
fn run_generic_relay_test(
    artifacts: &TunArtifacts,
    runner: RunnerMode,
    next_port: &mut u16,
) -> Result<()> {
    eprintln!("=== TUN generic relay test (TUN -> SOCKS5 -> direct) ===");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let (socks_engine, _socks_inbound, socks_addr, socks_policy) = {
        let _enter = rt.enter();
        start_in_process_socks5(None)?
    };

    let mut daemon = PlumbdDaemon::start_tun(
        artifacts,
        &TunDaemonConfig {
            path: TunPath::Socks5(socks_addr),
            ..TunDaemonConfig::new(runner, 1500)
        },
    )?;

    for &(family, src, dst) in &[
        ("ipv4", CLIENT_V4, REMOTE_V4),
        ("ipv6", CLIENT_V6, REMOTE_V6),
    ] {
        for case in [
            TrafficCase {
                name: "relay-tcp-bulk",
                protocol: "tcp",
                workload: "bulk",
                direction: "duplex",
                connections: 2,
                rounds: 3,
                bytes: 131_072,
                datagram_bytes: 1200,
                rate: 0,
                malformed: false,
            },
            TrafficCase {
                name: "relay-udp-boundaries",
                protocol: "udp",
                workload: "boundaries",
                direction: "duplex",
                connections: 1,
                rounds: 2,
                bytes: 64,
                datagram_bytes: 1200,
                rate: 0,
                malformed: false,
            },
        ] {
            let port = *next_port;
            *next_port += 1;
            eprintln!("  [relay {family}] {} (port={port})", case.name);
            let _ = run_traffic_case(
                &artifacts.traffic_bin,
                TUN_NAME,
                src,
                dst,
                port,
                1500,
                &case,
            )?;
        }
    }

    daemon.stop_tun(TUN_NAME, Duration::from_secs(15))?;
    let outcome = rt.block_on(socks_engine.drain(Some(Duration::from_secs(5))));
    ensure!(
        outcome == plumbd_core::ShutdownOutcome::Drained,
        "in-process SOCKS5 backend did not drain cleanly: {outcome:?}"
    );
    let routed = socks_policy.routed_count();
    ensure!(
        routed >= 6,
        "expected traffic to traverse the SOCKS5 hop (>= 6 sessions), observed {routed}"
    );
    Ok(())
}

/// Bind an async TCP client socket to `src:0` and connect to `dst:port` so it
/// routes through `TUN_NAME`.
async fn connect_bound(src: IpAddr, dst: IpAddr, port: u16) -> Result<AsyncTcpStream> {
    let socket = if src.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(SocketAddr::new(src, 0))?;
    tokio::time::timeout(
        Duration::from_secs(5),
        socket.connect(SocketAddr::new(dst, port)),
    )
    .await
    .context("bound TCP connect timed out")?
    .context("bound TCP connect failed")
}

/// Verify RST abort, SIGTERM graceful drain finishing active IPv4+IPv6 TCP streams,
/// forced shutdown timeout, and duplicate TUN startup failure cleanup.
fn run_lifecycle_tests(
    artifacts: &TunArtifacts,
    runner: RunnerMode,
    next_port: &mut u16,
) -> Result<()> {
    eprintln!("=== TUN lifecycle tests ({}) ===", runner.label());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    // 1. Immediate SO_LINGER RST + Graceful SIGTERM drain + duplicate name failure.
    let mut daemon = PlumbdDaemon::start_tun(artifacts, &TunDaemonConfig::new(runner, 1500))?;

    // 1a. Duplicate TUN name startup failure must fail cleanly without killing the live daemon.
    let mut dup = PlumbdDaemon::spawn_tun(
        artifacts,
        &TunDaemonConfig {
            shutdown_timeout: 5,
            ..TunDaemonConfig::new(runner, 1500)
        },
    )?;
    let dup_status = dup.wait_exit(Duration::from_secs(10))?;
    ensure!(
        dup_status.code() == Some(1),
        "duplicate TUN daemon must exit cleanly with status 1, got {dup_status}"
    );

    // 1b. Client SO_LINGER(1, 0) abort cleanly closes upstream on IPv4 & IPv6.
    rt.block_on(async {
        for &(src, dst) in &[(CLIENT_V4, REMOTE_V4), (CLIENT_V6, REMOTE_V6)] {
            let port = *next_port;
            *next_port += 1;
            let listener = AsyncTcpListener::bind(SocketAddr::new(dst, port)).await?;
            let (ack_tx, ack_rx) = oneshot::channel::<()>();
            let srv = tokio::spawn(async move {
                let (mut s, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .context("timed out waiting for incoming TCP connection")??;
                let mut buf = [0u8; 9];
                tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
                    .await
                    .context("timed out reading pre-abort payload")??;
                ensure!(
                    &buf == b"rst-check",
                    "unexpected pre-abort payload: {buf:?}"
                );
                let _ = ack_tx.send(());
                let mut tail = [0u8; 16];
                match tokio::time::timeout(Duration::from_secs(5), s.read(&mut tail))
                    .await
                    .context("timed out waiting for upstream close after abort")?
                {
                    Ok(0) => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionAborted
                        ) => {}
                    Ok(n) => bail!("unexpected extra {n} bytes after client abort"),
                    Err(err) => {
                        bail!("unexpected error waiting for upstream close after abort: {err}")
                    }
                }
                Ok::<_, anyhow::Error>(())
            });
            let mut client = connect_bound(src, dst, port).await?;
            client.write_all(b"rst-check").await?;
            tokio::time::timeout(Duration::from_secs(5), ack_rx)
                .await
                .context("server did not receive pre-RST payload")??;
            client.set_zero_linger()?;
            drop(client);
            srv.await.context("RST echo task panicked")??;
        }
        Ok::<_, anyhow::Error>(())
    })?;

    // 1c. Graceful SIGTERM drain with active IPv4 and IPv6 TCP streams.
    let (active_clients, server_tasks) = rt.block_on(async {
        let mut clients = Vec::new();
        let mut tasks = Vec::new();
        for &(src, dst) in &[(CLIENT_V4, REMOTE_V4), (CLIENT_V6, REMOTE_V6)] {
            let port = *next_port;
            *next_port += 1;
            let listener = AsyncTcpListener::bind(SocketAddr::new(dst, port)).await?;
            let srv = tokio::spawn(async move {
                let (mut s, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .context("timed out waiting for drain connection")??;
                s.write_all(b"ready").await?;
                let mut data = Vec::new();
                tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut data))
                    .await
                    .context("timed out reading drained payload")??;
                ensure!(
                    data == b"during-drain",
                    "unexpected drained payload: {data:?}"
                );
                s.write_all(b"trailer-eof").await?;
                s.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            });
            let mut client = connect_bound(src, dst, port).await?;
            let mut banner = [0u8; 5];
            tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut banner))
                .await
                .context("timed out reading drain banner")??;
            ensure!(&banner == b"ready", "unexpected banner");
            clients.push(client);
            tasks.push(srv);
        }
        Ok::<_, anyhow::Error>((clients, tasks))
    })?;

    daemon.send_sigterm()?;
    daemon.wait_event("engine_stopping", Duration::from_secs(5))?;

    rt.block_on(async {
        for mut client in active_clients {
            client.write_all(b"during-drain").await?;
            client.shutdown().await?;
            let mut trailer = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut trailer))
                .await
                .context("timed out reading drain trailer")??;
            ensure!(trailer == b"trailer-eof", "lost trailer during drain");
        }
        for srv in server_tasks {
            srv.await.context("drain server task panicked")??;
        }
        Ok::<_, anyhow::Error>(())
    })?;
    daemon.wait_event("engine_stopped", Duration::from_secs(10))?;
    let status = daemon.wait_exit(Duration::from_secs(5))?;
    ensure!(
        status.success(),
        "graceful drain exited with {status}; logs:\n{}",
        daemon.logs()
    );
    wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;

    // 2. Forced shutdown timeout (1s) with stalled TCP stream -> non-zero exit & TUN removed.
    let mut stalled_daemon = PlumbdDaemon::start_tun(
        artifacts,
        &TunDaemonConfig {
            shutdown_timeout: 1,
            ..TunDaemonConfig::new(runner, 1500)
        },
    )?;

    let stall_port = *next_port;
    *next_port += 1;
    let (stalled_client, hold_tx, srv) = rt.block_on(async {
        let listener = AsyncTcpListener::bind(SocketAddr::new(REMOTE_V4, stall_port)).await?;
        let (hold_tx, hold_rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            if let Ok(Ok((mut s, _))) =
                tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
            {
                let _ = s.write_all(b"ok").await;
                let mut buf = [0u8; 64];
                tokio::select! {
                    _ = hold_rx => {}
                    _ = async {
                        while matches!(s.read(&mut buf).await, Ok(1..)) {}
                    } => {}
                }
            }
        });

        let mut client = connect_bound(CLIENT_V4, REMOTE_V4, stall_port).await?;
        let mut ok = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut ok))
            .await
            .context("timed out reading stalled stream banner")??;
        ensure!(&ok == b"ok", "stalled stream banner mismatch");
        Ok::<_, anyhow::Error>((client, hold_tx, srv))
    })?;

    stalled_daemon.send_sigterm()?;
    let exit_status = stalled_daemon.wait_exit(Duration::from_secs(10))?;
    let _ = hold_tx.send(());
    drop(stalled_client);
    let _ = rt.block_on(srv);
    ensure!(
        exit_status.code() == Some(1),
        "forced shutdown with stalled stream must exit cleanly with status 1, got {exit_status}"
    );
    wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;

    Ok(())
}
