//! Socket workloads shared by isolated TUN correctness and performance runners.
mod payload;
mod source_ports;
mod stats;
mod tcp;
mod udp;
#[cfg(target_os = "linux")]
mod udp_echo;

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use serde_json::json;
use std::{io::Write, net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, BufReader},
    sync::{Barrier, oneshot, watch},
    task::JoinSet,
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Workload {
    Bulk,
    Churn,
    Sparse,
    Mixed,
    Boundaries,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Direction {
    Upload,
    Download,
    Duplex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CloseMode {
    HalfClose,
    Exchange,
}

#[derive(Clone, Parser)]
struct Args {
    #[arg(long)]
    source: IpAddr,
    #[arg(long)]
    target: IpAddr,
    #[arg(long, default_value_t = 9001)]
    port: u16,
    /// Echo SO_RCVBUF request in bytes; zero inherits the host default.
    #[arg(long, default_value_t = if cfg!(target_os = "linux") { 1048576 } else { 0 })]
    udp_server_receive_buffer: u32,
    /// Receive and echo up to N datagrams per syscall; one selects ordinary I/O.
    #[arg(long, default_value_t = if cfg!(target_os = "linux") { 32 } else { 1 }, value_parser = clap::value_parser!(u8).range(1..=32))]
    udp_echo_batch: u8,
    /// Explicit source ports for strict UDP churn, partitioned evenly among flows.
    #[arg(long)]
    udp_source_ports: Option<source_ports::SourcePorts>,
    /// Generator workers, independent of the daemon CPU budget.
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=64))]
    worker_threads: u16,
    #[arg(long, value_enum, default_value = "tcp")]
    protocol: Protocol,
    #[arg(long, value_enum, default_value = "bulk")]
    workload: Workload,
    #[arg(long, value_enum, default_value = "duplex")]
    direction: Direction,
    /// E2E checks replies after FIN; comparisons can finish their protocol before FIN.
    #[arg(long, value_enum, default_value = "half-close")]
    close_mode: CloseMode,
    #[arg(long, default_value_t = 1)]
    connections: usize,
    #[arg(long, default_value_t = 8)]
    rounds: u64,
    /// A nonzero duration replaces the fixed round count. Complete the last operation.
    #[arg(long, default_value_t = 0)]
    duration_ms: u64,
    #[arg(long, default_value_t = 1048576)]
    bytes: usize,
    #[arg(long, default_value_t = 1200)]
    datagram_bytes: usize,
    #[arg(long, default_value_t = 1500)]
    mtu: usize,
    #[arg(long, default_value_t = 10)]
    interval_ms: u64,
    /// Per-flow offered UDP rate. Zero uses request/reply operation.
    #[arg(long, default_value_t = 0)]
    rate: u64,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long, default_value_t = 30)]
    timeout: u64,
    /// Permit loss only for the explicitly paced UDP load mode.
    #[arg(long)]
    allow_loss: bool,
    /// Wait for a start line on stdin, then remain alive until a finish line.
    #[arg(long)]
    controlled: bool,
    /// Keep the UDP echo server alive after flows finish until a CONTROL datagram arrives.
    #[arg(long)]
    expect_positive_control: bool,
}

impl Args {
    fn more(&self, round: u64, started: Instant) -> bool {
        if round == 0 {
            return true;
        }
        if self.duration_ms == 0 {
            round < self.rounds
        } else {
            started.elapsed() < Duration::from_millis(self.duration_ms)
        }
    }
}

fn emit(value: serde_json::Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, &value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(usize::from(args.worker_threads))
        .enable_all()
        .build()?;
    runtime.block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    run_with_hooks(args, BufReader::new(tokio::io::stdin()), emit, None).await
}

async fn run_with_hooks(
    args: Args,
    input: impl AsyncBufRead + Unpin,
    mut emit_event: impl FnMut(serde_json::Value) -> Result<()>,
    on_flows_done: Option<oneshot::Sender<()>>,
) -> Result<()> {
    ensure!(
        args.source.is_ipv4() == args.target.is_ipv4(),
        "address families differ"
    );
    ensure!(
        args.connections > 0 && args.connections <= 4096,
        "connections must be in 1..=4096"
    );
    ensure!(
        args.bytes > 0 && args.bytes <= 64 * 1024 * 1024,
        "bytes must be in 1..=64 MiB"
    );
    ensure!(
        args.datagram_bytes >= 16 && args.datagram_bytes <= 60000,
        "datagram bytes must be in 16..=60000"
    );
    ensure!(
        args.rounds > 0 && args.timeout > 0,
        "rounds and timeout must be positive"
    );
    ensure!((1280..=65535).contains(&args.mtu), "unsupported MTU");
    ensure!(args.interval_ms > 0, "interval must be positive");
    ensure!(
        !args.allow_loss || args.rate > 0,
        "allow-loss requires paced UDP"
    );
    ensure!(
        args.rate <= 1_000_000,
        "per-flow rate exceeds one million datagrams/s"
    );

    if let Some(ports) = args.udp_source_ports {
        ensure!(
            args.protocol == Protocol::Udp && args.workload == Workload::Churn && args.rate == 0,
            "udp-source-ports requires strict UDP churn"
        );
        ports.validate(args.connections)?;
    }

    let args = Arc::new(args);
    let (stop, stopping) = oneshot::channel();
    let server = tcp::serve(args.clone(), stopping).await?;
    let (udp_stop, udp_stopping) = oneshot::channel();
    let (udp_server, receive_buffer, mut positive_control_rx) =
        udp::serve(args.clone(), udp_stopping).await?;
    let settings = json!({
        "worker_threads": args.worker_threads,
        "udp_echo_batch": args.udp_echo_batch,
        "udp_server_receive_buffer_requested": args.udp_server_receive_buffer,
        "udp_server_receive_buffer_actual": receive_buffer,
    });
    let mut input = input.lines();
    emit_event(json!({"event": "ready", "settings": settings}))?;
    if args.controlled {
        ensure!(
            input.next_line().await?.as_deref() == Some("start"),
            "expected start command"
        );
    }

    let started = Instant::now();
    let barrier = Arc::new(Barrier::new(args.connections));
    let mut tasks = JoinSet::new();
    for flow in 0..args.connections {
        let mut spec = (*args).clone();
        if spec.workload == Workload::Mixed {
            (spec.protocol, spec.workload) = match flow % 4 {
                0 => (Protocol::Tcp, Workload::Bulk),
                1 => (Protocol::Tcp, Workload::Sparse),
                2 => (Protocol::Tcp, Workload::Churn),
                _ => (
                    Protocol::Udp,
                    if spec.rate > 0 {
                        Workload::Bulk
                    } else {
                        Workload::Boundaries
                    },
                ),
            };
        }
        let barrier = barrier.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            let kind = format!("{:?}-{:?}", spec.protocol, spec.workload).to_lowercase();
            let run = async {
                match spec.protocol {
                    Protocol::Tcp => tcp::run(&spec, flow as u64).await,
                    Protocol::Udp => udp::run(&spec, flow as u64).await,
                }
            };
            let stats = tokio::time::timeout(
                Duration::from_secs(spec.timeout + 5) + Duration::from_millis(spec.duration_ms),
                run,
            )
            .await
            .with_context(|| format!("flow={flow} {kind} socket deadline"))?
            .with_context(|| format!("flow={flow} {kind}"))?;
            ensure!(stats.operations > 0, "flow={flow} {kind} made no progress");
            let completed_at = stats.completed_at.unwrap_or_else(Instant::now);
            let seconds = completed_at
                .saturating_duration_since(started)
                .as_secs_f64();
            Ok::<_, anyhow::Error>((completed_at, stats.json(flow, &kind, seconds)))
        });
    }
    let mut flows = Vec::new();
    let mut last_completed: Option<Instant> = None;
    while let Some(result) = tasks.join_next().await {
        let (completed_at, flow) = result??;
        last_completed = Some(last_completed.map_or(completed_at, |prev| prev.max(completed_at)));
        flows.push(flow);
    }
    let _ = stop.send(());
    server.await??;
    if let Some(done) = on_flows_done {
        let _ = done.send(());
    }
    if args.expect_positive_control {
        wait_for_positive_control(Duration::from_secs(args.timeout), &mut positive_control_rx)
            .await;
    }
    let _ = udp_stop.send(());
    let positive_controls = udp_server.await??;
    flows.sort_by_key(|v| v["flow"].as_u64());
    let elapsed = started.elapsed();
    let active = last_completed
        .map_or(elapsed, |at| at.saturating_duration_since(started))
        .min(elapsed);
    emit_event(json!({
        "event": "complete",
        "schema_version": 1,
        "seconds": elapsed.as_secs_f64(),
        "active_seconds": active.as_secs_f64(),
        "flows": flows,
        "positive_controls": positive_controls,
        "settings": settings,
    }))?;
    if args.controlled {
        ensure!(
            input.next_line().await?.as_deref() == Some("finish"),
            "expected finish command"
        );
    }
    Ok(())
}

async fn wait_for_positive_control(timeout: Duration, controls: &mut watch::Receiver<u64>) {
    let _ = tokio::time::timeout(timeout, controls.wait_for(|&count| count > 0)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn explicit_udp_ports_reject_incompatible_workloads_before_server_start() {
        for (protocol, workload, rate) in [
            ("tcp", "churn", "0"),
            ("udp", "bulk", "0"),
            ("udp", "mixed", "0"),
            ("udp", "churn", "1"),
        ] {
            let args = Args::try_parse_from([
                "plumbd-tun-traffic",
                "--source",
                "127.0.0.1",
                "--target",
                "127.0.0.1",
                "--protocol",
                protocol,
                "--workload",
                workload,
                "--rate",
                rate,
                "--udp-source-ports",
                "50000-50063",
            ])
            .unwrap();
            let error = run(args).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                "udp-source-ports requires strict UDP churn"
            );
        }
    }

    async fn free_tcp_udp_port() -> u16 {
        for _ in 0..128 {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            if tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return port;
            }
        }
        panic!("could not reserve a free TCP+UDP port");
    }

    #[tokio::test]
    async fn expect_positive_control_keeps_udp_server_alive_until_control_arrives() {
        let batches: &[u8] = if cfg!(target_os = "linux") {
            &[1, 32]
        } else {
            &[1]
        };
        for &batch in batches {
            let port = free_tcp_udp_port().await;

            let args = Args::try_parse_from([
                "plumbd-tun-traffic",
                "--source",
                "127.0.0.1",
                "--target",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--protocol",
                "tcp",
                "--workload",
                "bulk",
                "--connections",
                "1",
                "--rounds",
                "1",
                "--bytes",
                "16",
                "--timeout",
                "30",
                "--udp-echo-batch",
                &batch.to_string(),
                "--expect-positive-control",
            ])
            .unwrap();
            let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
            let (flows_done_tx, flows_done_rx) = oneshot::channel();
            let task = tokio::spawn(async move {
                run_with_hooks(
                    args,
                    BufReader::new(tokio::io::empty()),
                    move |event| {
                        let _ = events_tx.send(event);
                        Ok(())
                    },
                    Some(flows_done_tx),
                )
                .await
            });

            let ready = tokio::time::timeout(Duration::from_secs(5), events_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ready["event"], "ready");

            tokio::time::timeout(Duration::from_secs(5), flows_done_rx)
                .await
                .unwrap()
                .unwrap();

            let peer: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.send_to(b"ordinary", peer).await.unwrap();
            let mut reply = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply[..n], b"ordinary");
            assert!(
                events_rx.try_recv().is_err(),
                "completed before CONTROL arrived"
            );

            client.send_to(b"CONTROL12345678", peer).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply[..n], b"CONTROL12345678");

            let complete = tokio::time::timeout(Duration::from_secs(5), events_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(complete["event"], "complete");
            assert_eq!(complete["positive_controls"], 1);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
}
