//! Pure-Rust Linux TUN benchmark harness with verified content, merged exact
//! histograms, daemon + generator `/proc/<pid>` CPU/RSS/PSS tracking, optional
//! A/B alternation against `sing-box`, and 64-port ephemeral UDP churn regression.
#![cfg(target_os = "linux")]

use crate::{
    netns::{
        CLIENT_V4, CLIENT_V6, PlumbdDaemon, REMOTE_V4, REMOTE_V6, RunnerMode, TUN_NAME,
        TunArtifacts, build_e2e_artifacts, command_with_cpu_pin, configure_isolated_network,
        configure_tun_routes, in_isolated_netns, reexec_in_isolated_netns, wait_tun_removed,
        wait_tun_up,
    },
    packets::PacketInjector,
    procfs::{PeakSampler, ResourceSummary, sample_pid},
};
use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const START_PORT: u16 = 14000;
const EPHEMERAL_PORT_RANGE: &str = "20000 65535";
const UDP_CHURN_EPHEMERAL_RANGE: &str = "60000 60063";
const UDP_CHURN_CLIENT_PORTS: &str = "50000-50063";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum BenchProfile {
    Smoke,
    Quick,
    Full,
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Benchmark profile (`smoke`, `quick`, `full`).
    #[arg(long, value_enum, default_value_t = BenchProfile::Quick)]
    pub profile: BenchProfile,
    /// Runner mode for the Plumbd candidate (`wasi` default, or `native` fixture).
    #[arg(long, value_enum, default_value_t = RunnerMode::Wasi)]
    pub runner: RunnerMode,
    /// Run the dedicated 64-port ephemeral UDP churn regression check instead of standard benchmarks.
    #[arg(long, default_value_t = false)]
    pub udp_churn_check: bool,
    /// Build release binaries (enabled automatically for `quick`/`full` profiles; `smoke` and
    /// `--udp-churn-check` default to debug unless `--release` is passed).
    #[arg(long, default_value_t = false)]
    pub release: bool,
    /// Optional path to `sing-box` binary for interleaved A/B comparison.
    #[arg(long)]
    pub sing_box: Option<PathBuf>,
    /// Output directory for `results.json` and `samples.csv`.
    #[arg(long)]
    pub output_dir: Option<PathBuf>,
    /// Optional CPU list passed to `taskset --cpu-list` for the daemon process.
    #[arg(long)]
    pub daemon_cpus: Option<String>,
    /// Override warmup duration in milliseconds.
    #[arg(long)]
    pub warmup_ms: Option<u64>,
    /// Override measurement duration in milliseconds.
    #[arg(long)]
    pub duration_ms: Option<u64>,
    /// Override repetitions per case.
    #[arg(long)]
    pub repetitions: Option<usize>,
}

#[derive(Clone)]
struct BenchCase {
    name: &'static str,
    family: &'static str,
    src: IpAddr,
    dst: IpAddr,
    protocol: &'static str,
    workload: &'static str,
    direction: &'static str,
    connections: usize,
    bytes: usize,
    datagram_bytes: usize,
    rate: u64,
    allow_loss: bool,
    malformed: bool,
}

#[derive(Clone, Debug, Serialize)]
struct MergedHistogram {
    count: u64,
    p50: u64,
    p95: u64,
    p99: u64,
    max: u64,
}

#[derive(Clone, Debug, Serialize)]
struct SampleMetrics {
    window_seconds: f64,
    wall_seconds: f64,
    active_seconds: f64,
    confirmed_bytes: u64,
    bytes_per_second: f64,
    operations: u64,
    operations_per_second: f64,
    udp_sent: u64,
    udp_received: u64,
    udp_lost: u64,
    positive_controls: u64,
    latency_us_by_kind: BTreeMap<String, MergedHistogram>,
}

#[derive(Clone, Debug, Serialize)]
struct SampleRecord {
    case: String,
    mtu: u16,
    implementation: String,
    repetition: usize,
    metrics: SampleMetrics,
    daemon: ResourceSummary,
    generator: ResourceSummary,
}

#[derive(Clone, Debug, Serialize)]
struct ComparisonSummary {
    case: String,
    mtu: u16,
    candidate_median_bps: f64,
    reference_median_bps: f64,
    candidate_relative_change: f64,
}

struct SingBoxDaemon {
    child: Child,
    _cfg_dir: PathBuf,
}

impl SingBoxDaemon {
    fn spawn(sing_box: &Path, dev: &str, mtu: u16, cpu_list: Option<&str>) -> Result<Self> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let cfg_dir = std::env::temp_dir().join(format!("plumbd-bench-sb-{ts}"));
        fs::create_dir_all(&cfg_dir)?;
        let cfg_path = cfg_dir.join("config.json");
        // sing-box 1.15+ uses sing-tun's built-in Go TCP/IP stack by default when `stack` is
        // omitted (passing `stack` explicitly triggers a deprecation warning in 1.15).
        let cfg = json!({
            "log": { "level": "warn" },
            "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "interface_name": dev,
                "address": ["10.255.0.1/30", "fdff::1/126"],
                "mtu": mtu,
                "auto_route": false,
                "dns_mode": "disabled",
                "multi_queue": true,
                "udp_timeout": "60s"
            }],
            "outbounds": [{
                "type": "direct",
                "tag": "direct"
            }],
            "route": {
                "final": "direct"
            }
        });
        fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg)?)?;

        let mut cmd = command_with_cpu_pin(sing_box, cpu_list);
        cmd.args(["run", "-c", &cfg_path.to_string_lossy()])
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn sing-box ({})", sing_box.display()))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                anyhow::bail!("sing-box exited during startup with {status}");
            }
            if crate::netns::tun_is_up(dev) {
                return Ok(Self {
                    child,
                    _cfg_dir: cfg_dir,
                });
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        anyhow::bail!("sing-box TUN interface `{dev}` did not come UP within 10s");
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn stop(mut self) {
        if let Ok(pid) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: `pid` is a child process owned by this handle.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = fs::remove_dir_all(&self._cfg_dir);
    }
}

impl Drop for SingBoxDaemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = fs::remove_dir_all(&self._cfg_dir);
    }
}

fn cases_for(profile: BenchProfile) -> (Vec<u16>, Vec<BenchCase>, u64, u64, usize) {
    match profile {
        BenchProfile::Smoke => (
            vec![1500],
            vec![
                BenchCase {
                    name: "tcp-bulk-1",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "bulk",
                    direction: "duplex",
                    connections: 1,
                    bytes: 262_144,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "udp-paced",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "udp",
                    workload: "bulk",
                    direction: "duplex",
                    connections: 2,
                    bytes: 64,
                    datagram_bytes: 1200,
                    rate: 1000,
                    allow_loss: true,
                    malformed: false,
                },
                BenchCase {
                    name: "mixed-malformed",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "mixed",
                    direction: "duplex",
                    connections: 8,
                    bytes: 65_536,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: true,
                },
            ],
            0,
            1000,
            1,
        ),
        BenchProfile::Quick => (
            vec![1500, 9000],
            vec![
                BenchCase {
                    name: "tcp-bulk-1",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "bulk",
                    direction: "duplex",
                    connections: 1,
                    bytes: 1_048_577,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "tcp-bulk-4",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "bulk",
                    direction: "duplex",
                    connections: 4,
                    bytes: 1_048_577,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "tcp-churn",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "churn",
                    direction: "duplex",
                    connections: 8,
                    bytes: 64,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "tcp-sparse",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "sparse",
                    direction: "duplex",
                    connections: 64,
                    bytes: 64,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "udp-paced",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "udp",
                    workload: "bulk",
                    direction: "duplex",
                    connections: 4,
                    bytes: 64,
                    datagram_bytes: 1200,
                    rate: 10_000,
                    allow_loss: true,
                    malformed: false,
                },
                BenchCase {
                    name: "mixed-malformed",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "mixed",
                    direction: "duplex",
                    connections: 16,
                    bytes: 262_144,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: true,
                },
            ],
            1000,
            3000,
            3,
        ),
        BenchProfile::Full => {
            let (_, mut cases, warmup, dur, reps) = cases_for(BenchProfile::Quick);
            cases.extend([
                BenchCase {
                    name: "tcp-upload-1",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "bulk",
                    direction: "upload",
                    connections: 1,
                    bytes: 1_048_577,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "tcp-download-1",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "bulk",
                    direction: "download",
                    connections: 1,
                    bytes: 1_048_577,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "tcp-bulk-4-v6",
                    family: "ipv6",
                    src: CLIENT_V6,
                    dst: REMOTE_V6,
                    protocol: "tcp",
                    workload: "bulk",
                    direction: "duplex",
                    connections: 4,
                    bytes: 1_048_577,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "udp-large-4",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "udp",
                    workload: "bulk",
                    direction: "duplex",
                    connections: 4,
                    bytes: 64,
                    datagram_bytes: 8192,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
                BenchCase {
                    name: "udp-boundaries-v6",
                    family: "ipv6",
                    src: CLIENT_V6,
                    dst: REMOTE_V6,
                    protocol: "udp",
                    workload: "boundaries",
                    direction: "duplex",
                    connections: 1,
                    bytes: 64,
                    datagram_bytes: 1200,
                    rate: 0,
                    allow_loss: false,
                    malformed: false,
                },
            ]);
            (vec![1500, 9000], cases, warmup, dur, reps)
        }
    }
}

pub fn run(root: &Path, args: BenchArgs) -> Result<()> {
    let use_release =
        args.release || (args.profile != BenchProfile::Smoke && !args.udp_churn_check);
    if !in_isolated_netns()? {
        let _ = build_e2e_artifacts(root, use_release)?;
        return reexec_in_isolated_netns(&[]);
    }

    let artifacts = TunArtifacts {
        plumbd_bin: crate::netns::built_binary_path(root, "plumbd", use_release),
        traffic_bin: crate::netns::built_binary_path(root, "plumbd-tun-traffic", use_release),
        e2e_policy_wasm: crate::netns::e2e_policy_wasm_path(root, use_release),
        xtask_bin: if use_release {
            crate::netns::built_binary_path(root, "xtask", true)
        } else {
            std::env::current_exe().context("resolve xtask binary")?
        },
    };

    if args.udp_churn_check {
        return run_udp_churn_regression(&artifacts, args.runner);
    }

    configure_isolated_network(EPHEMERAL_PORT_RANGE)?;

    let (mtus, cases, def_warmup, def_dur, def_reps) = cases_for(args.profile);
    let warmup_ms = args.warmup_ms.unwrap_or(def_warmup);
    let duration_ms = args.duration_ms.unwrap_or(def_dur);
    let repetitions = args.repetitions.unwrap_or(def_reps);

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let out_dir = args
        .output_dir
        .clone()
        .unwrap_or_else(|| root.join("target/benchmarks").join(format!("run-{ts}")));
    fs::create_dir_all(&out_dir)?;

    let mut samples: Vec<SampleRecord> = Vec::new();
    let mut next_port = START_PORT;

    for mtu in mtus {
        for case in &cases {
            for rep in 0..repetitions {
                let mut order: Vec<&str> = vec![args.runner.label()];
                if args.sing_box.is_some() && !case.malformed {
                    order.push("sing-box");
                    if rep % 2 == 1 {
                        order.reverse();
                    }
                }

                for impl_name in order {
                    let port = next_port;
                    next_port += 1;
                    eprintln!(
                        "bench [mtu={mtu} {} rep={}/{} impl={impl_name}] {}",
                        case.family,
                        rep + 1,
                        repetitions,
                        case.name
                    );
                    let sample = if impl_name == "sing-box" {
                        let sb_path = args.sing_box.as_ref().context("missing sing-box path")?;
                        let sb = SingBoxDaemon::spawn(
                            sb_path,
                            TUN_NAME,
                            mtu,
                            args.daemon_cpus.as_deref(),
                        )?;
                        configure_tun_routes(TUN_NAME)?;
                        let res = measure_sample(
                            &artifacts.traffic_bin,
                            sb.pid(),
                            TUN_NAME,
                            mtu,
                            case,
                            port,
                            warmup_ms,
                            duration_ms,
                            impl_name,
                            rep,
                        );
                        sb.stop();
                        wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;
                        res?
                    } else {
                        let mut daemon = PlumbdDaemon::spawn_tun(
                            &artifacts,
                            args.runner,
                            TUN_NAME,
                            mtu,
                            None,
                            10,
                            "warn,plumbd=info,xtask=info",
                            args.daemon_cpus.as_deref(),
                        )?;
                        daemon.wait_event("engine_ready", Duration::from_secs(15))?;
                        wait_tun_up(TUN_NAME, Duration::from_secs(5))?;
                        configure_tun_routes(TUN_NAME)?;
                        let res = measure_sample(
                            &artifacts.traffic_bin,
                            daemon.pid(),
                            TUN_NAME,
                            mtu,
                            case,
                            port,
                            warmup_ms,
                            duration_ms,
                            impl_name,
                            rep,
                        );
                        daemon.stop_graceful(Duration::from_secs(15))?;
                        wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;
                        res?
                    };

                    if case.malformed {
                        ensure!(
                            sample.metrics.positive_controls > 0,
                            "mixed-malformed observed zero positive controls"
                        );
                    }
                    eprintln!(
                        "  -> {:.2} MiB/s, {:.1} ops/s, daemon_cpu={:.2} cores, gen_cpu={:.2} cores, daemon_peak_rss={:.1} MiB, udp_lost={}",
                        sample.metrics.bytes_per_second / (1024.0 * 1024.0),
                        sample.metrics.operations_per_second,
                        sample.daemon.cpu_cores,
                        sample.generator.cpu_cores,
                        sample.daemon.observed_peak_rss_bytes as f64 / (1024.0 * 1024.0),
                        sample.metrics.udp_lost,
                    );
                    samples.push(sample);
                }
            }
        }
    }

    // Only emit candidate-vs-reference ratios when Plumbd and the generator were built in release mode.
    let comparisons = if use_release {
        compute_comparisons(&samples, args.runner.label())
    } else {
        Vec::new()
    };
    let report = json!({
        "schema_version": 2,
        "runner": args.runner.label(),
        "release": use_release,
        "warmup_ms": warmup_ms,
        "duration_ms": duration_ms,
        "repetitions": repetitions,
        "samples": samples,
        "comparisons": comparisons,
    });
    let json_path = out_dir.join("results.json");
    fs::write(&json_path, serde_json::to_vec_pretty(&report)?)?;

    let csv_path = out_dir.join("samples.csv");
    write_csv(&csv_path, &samples)?;
    eprintln!(
        "Benchmark results written to {} and {}",
        json_path.display(),
        csv_path.display()
    );
    Ok(())
}

/// 64-port ephemeral UDP churn regression check: constrains ephemeral ports to
/// `60000..=60063`, assigns client sockets `50000..=50063` (8 flows x 8 ports),
/// runs 512 warmup + 512 measured rounds on a single shared server port, and
/// asserts zero loss plus bounded daemon FD retention.
fn run_udp_churn_regression(artifacts: &TunArtifacts, runner: RunnerMode) -> Result<()> {
    eprintln!(
        "=== 64-port ephemeral UDP churn regression ({}) ===",
        runner.label()
    );
    configure_isolated_network(UDP_CHURN_EPHEMERAL_RANGE)?;

    let mut daemon = PlumbdDaemon::spawn_tun(
        artifacts,
        runner,
        TUN_NAME,
        1500,
        None,
        10,
        "warn,plumbd=info,xtask=info",
        None,
    )?;
    daemon.wait_event("engine_ready", Duration::from_secs(15))?;
    wait_tun_up(TUN_NAME, Duration::from_secs(5))?;
    configure_tun_routes(TUN_NAME)?;

    let port = START_PORT;
    let before = sample_pid(daemon.pid())?;

    for (phase, seed) in [("warmup", 1u64), ("measure", 2u64)] {
        let output = Command::new(&artifacts.traffic_bin)
            .args([
                "--source",
                &CLIENT_V4.to_string(),
                "--target",
                &REMOTE_V4.to_string(),
                "--port",
                &port.to_string(),
                "--protocol",
                "udp",
                "--workload",
                "churn",
                "--connections",
                "8",
                "--rounds",
                "512",
                "--datagram-bytes",
                "64",
                "--udp-source-ports",
                UDP_CHURN_CLIENT_PORTS,
                "--seed",
                &seed.to_string(),
                "--timeout",
                "30",
            ])
            .output()
            .with_context(|| format!("run UDP churn {phase}"))?;
        ensure!(
            output.status.success(),
            "UDP churn {phase} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let complete_line = stdout
            .lines()
            .rfind(|l| l.contains("\"complete\""))
            .context("missing complete JSON line in UDP churn output")?;
        let val: Value = serde_json::from_str(complete_line)?;
        let flows = val["flows"].as_array().context("missing flows array")?;
        ensure!(flows.len() == 8, "expected 8 flows");
        for flow in flows {
            let lost = flow["lost_datagrams"].as_u64().unwrap_or(1);
            let ops = flow["operations"].as_u64().unwrap_or(0);
            ensure!(lost == 0 && ops == 512, "flow churn mismatch: {flow}");
        }
    }

    let after = sample_pid(daemon.pid())?;
    let fd_delta = after.fds.saturating_sub(before.fds);
    eprintln!(
        "  UDP churn passed: 8 flows x 1024 rounds across 64 ephemeral ports (daemon FDs {} -> {}, delta={fd_delta})",
        before.fds, after.fds
    );
    // 64 bounded associations must stay well below 2x the 64-port budget.
    ensure!(
        fd_delta <= 96,
        "daemon retained excessive FDs after 64-port UDP churn (before={}, after={})",
        before.fds,
        after.fds
    );

    daemon.stop_graceful(Duration::from_secs(15))?;
    wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "single benchmark sample combines daemon, traffic, and timing parameters"
)]
fn measure_sample(
    traffic_bin: &Path,
    daemon_pid: u32,
    dev: &str,
    mtu: u16,
    case: &BenchCase,
    port: u16,
    warmup_ms: u64,
    duration_ms: u64,
    implementation: &str,
    repetition: usize,
) -> Result<SampleRecord> {
    if warmup_ms > 0 {
        let _ = run_controlled_traffic(
            traffic_bin,
            daemon_pid,
            dev,
            mtu,
            case,
            port,
            warmup_ms,
            false,
        )?;
    }
    let (complete, wall_seconds, daemon_res, gen_res) = run_controlled_traffic(
        traffic_bin,
        daemon_pid,
        dev,
        mtu,
        case,
        port,
        duration_ms,
        case.malformed,
    )?;
    let metrics = compute_metrics(&complete, wall_seconds)?;
    Ok(SampleRecord {
        case: case.name.to_owned(),
        mtu,
        implementation: implementation.to_owned(),
        repetition,
        metrics,
        daemon: daemon_res,
        generator: gen_res,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "controlled generator run passes explicit traffic and sampling knobs"
)]
fn run_controlled_traffic(
    traffic_bin: &Path,
    daemon_pid: u32,
    dev: &str,
    mtu: u16,
    case: &BenchCase,
    port: u16,
    duration_ms: u64,
    inject_malformed: bool,
) -> Result<(Value, f64, ResourceSummary, ResourceSummary)> {
    let mut cmd = Command::new(traffic_bin);
    cmd.args([
        "--source",
        &case.src.to_string(),
        "--target",
        &case.dst.to_string(),
        "--port",
        &port.to_string(),
        "--protocol",
        case.protocol,
        "--workload",
        case.workload,
        "--direction",
        case.direction,
        "--close-mode",
        "exchange",
        "--connections",
        &case.connections.to_string(),
        "--duration-ms",
        &duration_ms.to_string(),
        "--bytes",
        &case.bytes.to_string(),
        "--datagram-bytes",
        &case.datagram_bytes.to_string(),
        "--mtu",
        &mtu.to_string(),
        "--rate",
        &case.rate.to_string(),
        "--timeout",
        "30",
        "--controlled",
    ]);
    if case.allow_loss {
        cmd.arg("--allow-loss");
    }
    if inject_malformed {
        cmd.arg("--expect-positive-control");
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn().context("spawn plumbd-tun-traffic")?;
    let gen_pid = child.id();
    let mut stdin = child.stdin.take().context("traffic stdin not piped")?;
    let stdout = child.stdout.take().context("traffic stdout not piped")?;
    let mut lines = BufReader::new(stdout).lines();

    let ready_line = lines.next().context("generator exited before ready")??;
    let ready: Value = serde_json::from_str(&ready_line)?;
    ensure!(ready["event"] == "ready", "expected ready event");

    let daemon_before = sample_pid(daemon_pid)?;
    let gen_before = sample_pid(gen_pid)?;
    let daemon_sampler = PeakSampler::start(daemon_pid, daemon_before);
    let gen_sampler = PeakSampler::start(gen_pid, gen_before);

    let injector = if inject_malformed {
        Some(PacketInjector::start(dev, case.src, case.dst, port)?)
    } else {
        None
    };

    let started = Instant::now();
    writeln!(stdin, "start")?;
    stdin.flush()?;

    let complete_line = lines.next().context("generator exited before complete")??;
    let wall_seconds = started.elapsed().as_secs_f64();
    let complete: Value = serde_json::from_str(&complete_line)?;
    ensure!(complete["event"] == "complete", "expected complete event");

    if let Some(inj) = injector {
        let _ = inj.stop()?;
    }

    let daemon_after = sample_pid(daemon_pid)?;
    let gen_after = sample_pid(gen_pid)?;

    writeln!(stdin, "finish")?;
    stdin.flush()?;
    drop(stdin);
    let status = child.wait()?;
    ensure!(status.success(), "generator exited with {status}");

    let metrics = compute_metrics(&complete, wall_seconds)?;
    let daemon_res = daemon_sampler.finish(
        daemon_before,
        daemon_after,
        metrics.window_seconds,
        metrics.confirmed_bytes,
    );
    let gen_res = gen_sampler.finish(
        gen_before,
        gen_after,
        metrics.window_seconds,
        metrics.confirmed_bytes,
    );
    Ok((complete, wall_seconds, daemon_res, gen_res))
}

fn compute_metrics(complete: &Value, wall_seconds: f64) -> Result<SampleMetrics> {
    let total_seconds = complete["seconds"].as_f64().unwrap_or(wall_seconds);
    let active_seconds = complete["active_seconds"].as_f64().unwrap_or(total_seconds);
    let idle_drain = (total_seconds - active_seconds).max(0.0);
    let window_seconds = active_seconds.max((wall_seconds - idle_drain).max(0.001));

    let flows = complete["flows"]
        .as_array()
        .context("missing flows array in complete JSON")?;

    let mut confirmed_bytes = 0u64;
    let mut operations = 0u64;
    let mut udp_sent = 0u64;
    let mut udp_received = 0u64;
    let mut buckets_by_kind: BTreeMap<String, BTreeMap<u64, u64>> = BTreeMap::new();

    for flow in flows {
        let kind = flow["kind"].as_str().unwrap_or("unknown").to_owned();
        let sent = flow["sent_bytes"].as_u64().unwrap_or(0);
        let recv = flow["received_bytes"].as_u64().unwrap_or(0);
        let is_udp = kind.starts_with("udp");
        let confirmed = if is_udp {
            let lost_bytes = sent.saturating_sub(recv);
            sent.saturating_add(recv).saturating_sub(lost_bytes)
        } else {
            sent.saturating_add(recv)
        };
        confirmed_bytes = confirmed_bytes.saturating_add(confirmed);
        operations = operations.saturating_add(flow["operations"].as_u64().unwrap_or(0));
        if is_udp {
            udp_sent = udp_sent.saturating_add(flow["sent_datagrams"].as_u64().unwrap_or(0));
            udp_received =
                udp_received.saturating_add(flow["received_datagrams"].as_u64().unwrap_or(0));
        }

        if let Some(buckets) = flow["latency_us"]["buckets"].as_array() {
            let entry = buckets_by_kind.entry(kind).or_default();
            for pair in buckets {
                if let (Some(upper), Some(cnt)) = (
                    pair.get(0).and_then(Value::as_u64),
                    pair.get(1).and_then(Value::as_u64),
                ) {
                    *entry.entry(upper).or_insert(0) += cnt;
                }
            }
        }
    }

    let mut latency_us_by_kind = BTreeMap::new();
    for (kind, hist) in buckets_by_kind {
        latency_us_by_kind.insert(kind, merge_buckets(&hist));
    }

    Ok(SampleMetrics {
        window_seconds,
        wall_seconds,
        active_seconds,
        confirmed_bytes,
        bytes_per_second: confirmed_bytes as f64 / window_seconds,
        operations,
        operations_per_second: operations as f64 / window_seconds,
        udp_sent,
        udp_received,
        udp_lost: udp_sent.saturating_sub(udp_received),
        positive_controls: complete["positive_controls"].as_u64().unwrap_or(0),
        latency_us_by_kind,
    })
}

fn merge_buckets(buckets: &BTreeMap<u64, u64>) -> MergedHistogram {
    let total: u64 = buckets.values().sum();
    if total == 0 {
        return MergedHistogram {
            count: 0,
            p50: 0,
            p95: 0,
            p99: 0,
            max: 0,
        };
    }
    let quantile = |q: f64| -> u64 {
        let target = ((total as f64) * q).ceil().max(1.0) as u64;
        let mut seen = 0u64;
        for (&upper, &cnt) in buckets {
            seen += cnt;
            if seen >= target {
                return upper;
            }
        }
        buckets.keys().next_back().copied().unwrap_or(0)
    };
    MergedHistogram {
        count: total,
        p50: quantile(0.50),
        p95: quantile(0.95),
        p99: quantile(0.99),
        max: buckets.keys().next_back().copied().unwrap_or(0),
    }
}

fn median(mut values: Vec<f64>) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    }
}

fn compute_comparisons(samples: &[SampleRecord], candidate_label: &str) -> Vec<ComparisonSummary> {
    let mut grouped: BTreeMap<(String, u16), (Vec<f64>, Vec<f64>)> = BTreeMap::new();
    for s in samples {
        let entry = grouped.entry((s.case.clone(), s.mtu)).or_default();
        if s.implementation == candidate_label {
            entry.0.push(s.metrics.bytes_per_second);
        } else {
            entry.1.push(s.metrics.bytes_per_second);
        }
    }
    let mut out = Vec::new();
    for ((case, mtu), (cand, refr)) in grouped {
        if cand.is_empty() || refr.is_empty() {
            continue;
        }
        let c = median(cand);
        let r = median(refr);
        let rel = if r > 0.0 { (c / r) - 1.0 } else { 0.0 };
        out.push(ComparisonSummary {
            case,
            mtu,
            candidate_median_bps: c,
            reference_median_bps: r,
            candidate_relative_change: rel,
        });
    }
    out
}

fn write_csv(path: &Path, samples: &[SampleRecord]) -> Result<()> {
    let mut out = String::from(
        "case,mtu,implementation,repetition,bytes_per_second,operations_per_second,daemon_cpu_cores,generator_cpu_cores,daemon_peak_rss_bytes,udp_lost,p99_us_by_kind\n",
    );
    for s in samples {
        let p99s = s
            .metrics
            .latency_us_by_kind
            .iter()
            .map(|(k, h)| format!("{k}={}", h.p99))
            .collect::<Vec<_>>()
            .join(";");
        out.push_str(&format!(
            "{},{},{},{},{:.2},{:.2},{:.4},{:.4},{},{},{}\n",
            s.case,
            s.mtu,
            s.implementation,
            s.repetition,
            s.metrics.bytes_per_second,
            s.metrics.operations_per_second,
            s.daemon.cpu_cores,
            s.generator.cpu_cores,
            s.daemon.observed_peak_rss_bytes,
            s.metrics.udp_lost,
            p99s
        ));
    }
    fs::write(path, out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_histogram_computes_exact_quantiles_across_buckets() {
        let mut buckets = BTreeMap::new();
        buckets.insert(10, 50);
        buckets.insert(100, 45);
        buckets.insert(1000, 5);
        let merged = merge_buckets(&buckets);
        assert_eq!(merged.count, 100);
        assert_eq!(merged.p50, 10);
        assert_eq!(merged.p95, 100);
        assert_eq!(merged.p99, 1000);
        assert_eq!(merged.max, 1000);
    }
}
