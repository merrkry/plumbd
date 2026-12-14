//! Pure-Rust Linux TUN benchmark harness with verified content, merged exact
//! histograms, daemon + generator `/proc/<pid>` CPU/RSS/PSS tracking, optional
//! A/B alternation against `sing-box`, and 64-port ephemeral UDP churn regression.
#![cfg(target_os = "linux")]

use crate::{
    interop::wireguard::paths::{self, Mode, Network},
    netns::{
        CLIENT_V4, CLIENT_V6, PlumbdDaemon, REMOTE_V4, REMOTE_V6, RunnerMode, TUN_NAME,
        TunArtifacts, TunPath, available_cpus, build_e2e_artifacts, command_with_cpu_pin,
        configure_isolated_network, configure_tun_routes, in_isolated_netns,
        reexec_in_isolated_netns, resolve_cpu_partitions, thread_siblings, wait_tun_removed,
        wait_tun_up,
    },
    packets::PacketInjector,
    procfs::{PeakSampler, ResourceSummary, sample_pid},
};
use anyhow::{Context, Result, bail, ensure};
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
    /// Exercise a WireGuard path with Linux kernel peers (requires wg or WG_BIN).
    #[arg(long, value_enum, conflicts_with_all = ["sing_box", "udp_churn_check"])]
    pub wireguard: Option<Mode>,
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
    /// CPU list for `taskset --cpu-list` on the daemon (default: 2 CPUs on distinct physical cores; pass `all` for unpinned).
    #[arg(long)]
    pub daemon_cpus: Option<String>,
    /// CPU list for `taskset --cpu-list` on the traffic generator (default: remaining available CPUs excluding daemon SMT siblings; pass `all` for unpinned).
    #[arg(long)]
    pub generator_cpus: Option<String>,
    /// Base PRNG seed passed to `plumbd-tun-traffic` (`seed + repetition`) for deterministic payload
    /// and pacing generation. OS ephemeral ports and daemon per-endpoint worker hashes remain
    /// randomized as in production; use multiple repetitions and median/range summaries accordingly.
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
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

impl BenchCase {
    fn uses_tcp(&self) -> bool {
        self.protocol == "tcp" || self.workload == "mixed"
    }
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
    seed: u64,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: Option<SampleMetrics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daemon: Option<ResourceSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generator: Option<ResourceSummary>,
}

#[derive(Clone, Debug, Serialize)]
struct MetricStats {
    min: f64,
    median: f64,
    max: f64,
}

#[derive(Clone, Debug, Serialize)]
struct GroupSummary {
    case: String,
    mtu: u16,
    implementation: String,
    ok_samples: usize,
    failed_samples: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_per_second: Option<MetricStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operations_per_second: Option<MetricStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daemon_cpu_cores: Option<MetricStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daemon_cpu_ns_per_byte: Option<MetricStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daemon_peak_rss_bytes: Option<MetricStats>,
    udp_lost_total: u64,
    median_p99_us_by_kind: BTreeMap<String, f64>,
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
        let child = cmd
            .spawn()
            .with_context(|| format!("spawn sing-box ({})", sing_box.display()))?;
        let mut daemon = Self {
            child,
            _cfg_dir: cfg_dir,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(status) = daemon.child.try_wait()? {
                anyhow::bail!("sing-box exited during startup with {status}");
            }
            if crate::netns::tun_is_up(dev) {
                return Ok(daemon);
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

fn cases_for(
    profile: BenchProfile,
    wireguard: Option<Mode>,
) -> (Vec<u16>, Vec<BenchCase>, u64, u64, usize) {
    // The injector tests a TUN proxy's transport validation. L3 forwarding
    // preserves transport headers, and the two-tunnel path has no TUN.
    let (mixed, malformed) = match wireguard {
        None => ("mixed-malformed", true),
        Some(_) => ("mixed", false),
    };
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
                // Duration-bounded throughput benchmark with paced UDP + malformed injection;
                // `allow_loss: true` matches `udp-paced` (saturated mixed throughput reports
                // `udp_lost` in results rather than aborting; strict zero-loss verification of
                // unpaced `udp-boundaries` + malformed traffic lives in `xtask tun-test`).
                BenchCase {
                    name: mixed,
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "mixed",
                    direction: "duplex",
                    connections: 8,
                    bytes: 65_536,
                    datagram_bytes: 1200,
                    rate: 1000,
                    allow_loss: true,
                    malformed,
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
                    name: mixed,
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "mixed",
                    direction: "duplex",
                    connections: 16,
                    bytes: 1_048_577,
                    datagram_bytes: 1200,
                    rate: 10_000,
                    allow_loss: true,
                    malformed,
                },
            ],
            1000,
            3000,
            5,
        ),
        BenchProfile::Full => {
            let (_, mut cases, warmup, dur, reps) = cases_for(BenchProfile::Quick, wireguard);
            cases.extend([
                BenchCase {
                    name: "mixed-clean",
                    family: "ipv4",
                    src: CLIENT_V4,
                    dst: REMOTE_V4,
                    protocol: "tcp",
                    workload: "mixed",
                    direction: "duplex",
                    connections: 16,
                    bytes: 1_048_577,
                    datagram_bytes: 1200,
                    rate: 10_000,
                    allow_loss: true,
                    malformed: false,
                },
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
        return reexec_in_isolated_netns();
    }

    let artifacts = TunArtifacts::resolve(root, use_release)?;

    if args.udp_churn_check {
        return run_udp_churn_regression(&artifacts, args.runner);
    }

    configure_isolated_network(EPHEMERAL_PORT_RANGE)?;
    let wg = if args.wireguard.is_some() {
        paths::configure_routes()?;
        Some(crate::interop::find_wg(None).context("WireGuard benchmarks require wg or WG_BIN")?)
    } else {
        None
    };
    let candidate = match args.wireguard {
        Some(mode) => format!("{}-wg-{}", args.runner.label(), mode.label()),
        None => args.runner.label().to_owned(),
    };

    let (daemon_cpus, generator_cpus) = resolve_cpu_partitions(
        &available_cpus(),
        args.daemon_cpus.as_deref(),
        args.generator_cpus.as_deref(),
        thread_siblings,
    );

    let (mtus, cases, def_warmup, def_dur, def_reps) = cases_for(args.profile, args.wireguard);
    let warmup_ms = args.warmup_ms.unwrap_or(def_warmup);
    let duration_ms = args.duration_ms.unwrap_or(def_dur);
    let repetitions = args.repetitions.unwrap_or(def_reps);

    eprintln!(
        "bench config: profile={:?}, runner={}, release={use_release}, daemon_cpus={}, generator_cpus={}, warmup_ms={warmup_ms}, duration_ms={duration_ms}, reps={repetitions}, seed={}",
        args.profile,
        candidate,
        daemon_cpus.as_deref().unwrap_or("all"),
        generator_cpus.as_deref().unwrap_or("all"),
        args.seed,
    );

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
    let mut failed_count = 0usize;

    for mtu in mtus {
        for case in &cases {
            for rep in 0..repetitions {
                let mut order: Vec<&str> = vec![&candidate];
                if args.sing_box.is_some() && !case.malformed {
                    order.push("sing-box");
                    if rep % 2 == 1 {
                        order.reverse();
                    }
                }
                let seed = args.seed.wrapping_add(rep as u64);

                for impl_name in order {
                    let warmup_port = next_port;
                    next_port = next_port.wrapping_add(1);
                    let measure_port = if case.uses_tcp() {
                        let p = next_port;
                        next_port = next_port.wrapping_add(1);
                        p
                    } else {
                        warmup_port
                    };

                    eprintln!(
                        "bench [mtu={mtu} {} rep={}/{} seed={seed} impl={impl_name}] {}",
                        case.family,
                        rep + 1,
                        repetitions,
                        case.name
                    );
                    let sample_res = run_single_sample(
                        &artifacts,
                        &args,
                        wg.as_deref(),
                        impl_name,
                        mtu,
                        case,
                        warmup_port,
                        measure_port,
                        warmup_ms,
                        duration_ms,
                        rep,
                        seed,
                        daemon_cpus.as_deref(),
                        generator_cpus.as_deref(),
                    );

                    match sample_res {
                        Ok(sample) => {
                            if let (Some(m), Some(d), Some(g)) =
                                (&sample.metrics, &sample.daemon, &sample.generator)
                            {
                                eprintln!(
                                    "  -> {:.2} MiB/s, {:.1} ops/s, daemon_cpu={:.2} cores ({:.2} ns/B), gen_cpu={:.2} cores, daemon_peak_rss={:.1} MiB, udp_lost={}",
                                    m.bytes_per_second / (1024.0 * 1024.0),
                                    m.operations_per_second,
                                    d.cpu_cores,
                                    d.cpu_ns_per_confirmed_byte.unwrap_or(0.0),
                                    g.cpu_cores,
                                    d.observed_peak_rss_bytes as f64 / (1024.0 * 1024.0),
                                    m.udp_lost,
                                );
                            }
                            samples.push(sample);
                        }
                        Err(err) => {
                            failed_count += 1;
                            eprintln!("  -> ERROR: {err:#}");
                            samples.push(SampleRecord {
                                case: case.name.to_owned(),
                                mtu,
                                implementation: impl_name.to_owned(),
                                repetition: rep,
                                seed,
                                status: "error".to_owned(),
                                error: Some(format!("{err:#}")),
                                metrics: None,
                                daemon: None,
                                generator: None,
                            });
                        }
                    }
                }
            }
        }
    }

    let summaries = summarize_samples(&samples);
    let comparisons = if use_release {
        compute_comparisons(&samples, &candidate)
    } else {
        Vec::new()
    };
    let report = json!({
        "schema_version": 3,
        "runner": candidate,
        "release": use_release,
        "daemon_cpus": daemon_cpus,
        "generator_cpus": generator_cpus,
        "seed": args.seed,
        "warmup_ms": warmup_ms,
        "duration_ms": duration_ms,
        "repetitions": repetitions,
        "failed_samples": failed_count,
        "summaries": summaries,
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
    if failed_count > 0 {
        bail!(
            "{failed_count} benchmark sample(s) failed; see {}",
            json_path.display()
        );
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "single sample orchestrates daemon lifecycle, CPU pinning, and traffic generation"
)]
fn run_single_sample(
    artifacts: &TunArtifacts,
    args: &BenchArgs,
    wg: Option<&Path>,
    impl_name: &str,
    mtu: u16,
    case: &BenchCase,
    warmup_port: u16,
    measure_port: u16,
    warmup_ms: u64,
    duration_ms: u64,
    rep: usize,
    seed: u64,
    daemon_cpus: Option<&str>,
    generator_cpus: Option<&str>,
) -> Result<SampleRecord> {
    let sample = if impl_name == "sing-box" {
        let sb_path = args.sing_box.as_ref().context("missing sing-box path")?;
        let sb = match SingBoxDaemon::spawn(sb_path, TUN_NAME, mtu, daemon_cpus) {
            Ok(sb) => sb,
            Err(err) => {
                let _ = wait_tun_removed(TUN_NAME, Duration::from_secs(5));
                return Err(err);
            }
        };
        configure_tun_routes(TUN_NAME)?;
        let res = measure_sample(
            &artifacts.traffic_bin,
            sb.pid(),
            None,
            TUN_NAME,
            mtu,
            case,
            warmup_port,
            measure_port,
            warmup_ms,
            duration_ms,
            impl_name,
            rep,
            seed,
            generator_cpus,
        );
        sb.stop();
        wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;
        res?
    } else {
        let (network, mut daemon) = if let Some(mode) = args.wireguard {
            let (network, daemon) = Network::start(
                wg.context("missing wg executable")?,
                mode,
                artifacts,
                args.runner,
                mtu,
                daemon_cpus,
            )?;
            (Some(network), daemon)
        } else {
            let mut daemon = PlumbdDaemon::spawn_tun(
                artifacts,
                args.runner,
                TUN_NAME,
                mtu,
                TunPath::System,
                10,
                "warn,plumbd=info,xtask=info",
                daemon_cpus,
            )?;
            daemon.wait_event("inbound_listening", Duration::from_secs(15))?;
            wait_tun_up(TUN_NAME, Duration::from_secs(5))?;
            configure_tun_routes(TUN_NAME)?;
            (None, daemon)
        };
        let res = measure_sample(
            &artifacts.traffic_bin,
            daemon.pid(),
            network.as_ref(),
            TUN_NAME,
            mtu,
            case,
            warmup_port,
            measure_port,
            warmup_ms,
            duration_ms,
            impl_name,
            rep,
            seed,
            generator_cpus,
        );
        let stop_res = daemon.stop_graceful(Duration::from_secs(15));
        let remove_res = wait_tun_removed(TUN_NAME, Duration::from_secs(5));
        let sample = res?;
        stop_res?;
        remove_res?;
        sample
    };

    if case.malformed {
        let positive_controls = sample.metrics.as_ref().map_or(0, |m| m.positive_controls);
        ensure!(
            positive_controls > 0,
            "mixed-malformed observed zero positive controls"
        );
    }
    Ok(sample)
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
        TunPath::System,
        10,
        "warn,plumbd=info,xtask=info",
        None,
    )?;
    daemon.wait_event("inbound_listening", Duration::from_secs(15))?;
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
    network: Option<&Network<'_>>,
    dev: &str,
    mtu: u16,
    case: &BenchCase,
    warmup_port: u16,
    measure_port: u16,
    warmup_ms: u64,
    duration_ms: u64,
    implementation: &str,
    repetition: usize,
    seed: u64,
    generator_cpus: Option<&str>,
) -> Result<SampleRecord> {
    if warmup_ms > 0 {
        let warmup_seed = seed.wrapping_add(1_000_000);
        let _ = run_controlled_traffic(
            traffic_bin,
            daemon_pid,
            dev,
            mtu,
            case,
            warmup_port,
            warmup_ms,
            warmup_seed,
            false,
            generator_cpus,
        )?;
    }
    let before = network.map(Network::transfers).transpose()?;
    let (complete, wall_seconds, daemon_res, gen_res) = run_controlled_traffic(
        traffic_bin,
        daemon_pid,
        dev,
        mtu,
        case,
        measure_port,
        duration_ms,
        seed,
        case.malformed,
        generator_cpus,
    )?;
    let metrics = compute_metrics(&complete, wall_seconds)?;
    if let (Some(network), Some(before)) = (network, before) {
        network.check_transfers(&before, metrics.confirmed_bytes)?;
    }
    Ok(SampleRecord {
        case: case.name.to_owned(),
        mtu,
        implementation: implementation.to_owned(),
        repetition,
        seed,
        status: "ok".to_owned(),
        error: None,
        metrics: Some(metrics),
        daemon: Some(daemon_res),
        generator: Some(gen_res),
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
    seed: u64,
    inject_malformed: bool,
    generator_cpus: Option<&str>,
) -> Result<(Value, f64, ResourceSummary, ResourceSummary)> {
    let mut cmd = command_with_cpu_pin(traffic_bin, generator_cpus);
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
        "--seed",
        &seed.to_string(),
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

fn stats(mut values: Vec<f64>) -> Option<MetricStats> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let min = values[0];
    let max = values[values.len() - 1];
    let mid = values.len() / 2;
    let median = if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    };
    Some(MetricStats { min, median, max })
}

fn median(values: Vec<f64>) -> f64 {
    stats(values).map_or(0.0, |s| s.median)
}

fn summarize_samples(samples: &[SampleRecord]) -> Vec<GroupSummary> {
    let mut grouped: BTreeMap<(String, u16, String), Vec<&SampleRecord>> = BTreeMap::new();
    for s in samples {
        grouped
            .entry((s.case.clone(), s.mtu, s.implementation.clone()))
            .or_default()
            .push(s);
    }
    let mut out = Vec::with_capacity(grouped.len());
    for ((case, mtu, implementation), records) in grouped {
        let mut ok_samples = 0usize;
        let mut failed_samples = 0usize;
        let mut bps = Vec::new();
        let mut ops = Vec::new();
        let mut cpu_cores = Vec::new();
        let mut cpu_ns = Vec::new();
        let mut peak_rss = Vec::new();
        let mut udp_lost_total = 0u64;
        let mut p99_by_kind: BTreeMap<String, Vec<f64>> = BTreeMap::new();

        for r in records {
            if r.status != "ok" {
                failed_samples += 1;
                continue;
            }
            let (Some(m), Some(d)) = (&r.metrics, &r.daemon) else {
                failed_samples += 1;
                continue;
            };
            ok_samples += 1;
            bps.push(m.bytes_per_second);
            ops.push(m.operations_per_second);
            cpu_cores.push(d.cpu_cores);
            if let Some(ns) = d.cpu_ns_per_confirmed_byte {
                cpu_ns.push(ns);
            }
            peak_rss.push(d.observed_peak_rss_bytes as f64);
            udp_lost_total = udp_lost_total.saturating_add(m.udp_lost);
            for (kind, hist) in &m.latency_us_by_kind {
                if hist.count > 0 {
                    p99_by_kind
                        .entry(kind.clone())
                        .or_default()
                        .push(hist.p99 as f64);
                }
            }
        }
        let median_p99_us_by_kind = p99_by_kind
            .into_iter()
            .map(|(k, vals)| (k, median(vals)))
            .collect();

        out.push(GroupSummary {
            case,
            mtu,
            implementation,
            ok_samples,
            failed_samples,
            bytes_per_second: stats(bps),
            operations_per_second: stats(ops),
            daemon_cpu_cores: stats(cpu_cores),
            daemon_cpu_ns_per_byte: stats(cpu_ns),
            daemon_peak_rss_bytes: stats(peak_rss),
            udp_lost_total,
            median_p99_us_by_kind,
        });
    }
    out
}

fn compute_comparisons(samples: &[SampleRecord], candidate_label: &str) -> Vec<ComparisonSummary> {
    let mut grouped: BTreeMap<(String, u16), (Vec<f64>, Vec<f64>)> = BTreeMap::new();
    for s in samples {
        let Some(m) = &s.metrics else {
            continue;
        };
        let entry = grouped.entry((s.case.clone(), s.mtu)).or_default();
        if s.implementation == candidate_label {
            entry.0.push(m.bytes_per_second);
        } else {
            entry.1.push(m.bytes_per_second);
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

fn format_quantiles(
    map: &BTreeMap<String, MergedHistogram>,
    extract: impl Fn(&MergedHistogram) -> u64,
) -> String {
    map.iter()
        .map(|(k, h)| format!("{k}={}", extract(h)))
        .collect::<Vec<_>>()
        .join(";")
}

fn write_csv(path: &Path, samples: &[SampleRecord]) -> Result<()> {
    let mut out = String::from(
        "case,mtu,implementation,repetition,seed,status,bytes_per_second,operations_per_second,daemon_cpu_cores,daemon_cpu_ns_per_byte,generator_cpu_cores,daemon_peak_rss_bytes,udp_lost,p50_us_by_kind,p95_us_by_kind,p99_us_by_kind\n",
    );
    for s in samples {
        if let (Some(m), Some(d), Some(g)) = (&s.metrics, &s.daemon, &s.generator) {
            let p50s = format_quantiles(&m.latency_us_by_kind, |h| h.p50);
            let p95s = format_quantiles(&m.latency_us_by_kind, |h| h.p95);
            let p99s = format_quantiles(&m.latency_us_by_kind, |h| h.p99);
            let ns_per_byte = d
                .cpu_ns_per_confirmed_byte
                .map(|v| format!("{v:.4}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "{},{},{},{},{},{},{:.2},{:.2},{:.4},{},{:.4},{},{},{},{},{}\n",
                s.case,
                s.mtu,
                s.implementation,
                s.repetition,
                s.seed,
                s.status,
                m.bytes_per_second,
                m.operations_per_second,
                d.cpu_cores,
                ns_per_byte,
                g.cpu_cores,
                d.observed_peak_rss_bytes,
                m.udp_lost,
                p50s,
                p95s,
                p99s
            ));
        } else {
            out.push_str(&format!(
                "{},{},{},{},{},{},,,,,,,,,,\n",
                s.case, s.mtu, s.implementation, s.repetition, s.seed, s.status
            ));
        }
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

    #[test]
    fn cpu_partition_and_override_exclude_smt_siblings() {
        let cpus: Vec<usize> = (0..16).collect();
        // Split-half SMT topology: (0,8), (1,9), ..., (7,15).
        let split_smt = |cpu: usize| vec![cpu % 8, (cpu % 8) + 8];
        let (daemon, generator) = resolve_cpu_partitions(&cpus, None, None, split_smt);
        assert_eq!(daemon.as_deref(), Some("0-1"));
        assert_eq!(generator.as_deref(), Some("2-7,10-15"));

        // Custom daemon override still excludes its SMT siblings from generator default.
        let (daemon_custom, gen_custom) =
            resolve_cpu_partitions(&cpus, Some("0,2"), None, split_smt);
        assert_eq!(daemon_custom.as_deref(), Some("0,2"));
        assert_eq!(gen_custom.as_deref(), Some("1,3-7,9,11-15"));

        // Adjacent-pair SMT topology: (0,1), (2,3), (4,5), (6,7).
        let adj_smt = |cpu: usize| vec![cpu & !1, (cpu & !1) + 1];
        let (daemon_adj, gen_adj) =
            resolve_cpu_partitions(&[0, 1, 2, 3, 4, 5, 6, 7], None, None, adj_smt);
        assert_eq!(daemon_adj.as_deref(), Some("0,2"));
        assert_eq!(gen_adj.as_deref(), Some("4-7"));

        // Strided `taskset` daemon mask (`0-4:2` => CPUs 0, 2, 4) excludes those CPUs.
        let (daemon_stride, gen_stride) =
            resolve_cpu_partitions(&[0, 1, 2, 3, 4, 5], Some("0-4:2"), None, |c| vec![c]);
        assert_eq!(daemon_stride.as_deref(), Some("0-4:2"));
        assert_eq!(gen_stride.as_deref(), Some("1,3,5"));

        // Three physical cores still isolate the single remaining core for the generator.
        let (daemon_three, gen_three) = resolve_cpu_partitions(&[0, 1, 2], None, None, |c| vec![c]);
        assert_eq!(daemon_three.as_deref(), Some("0-1"));
        assert_eq!(gen_three.as_deref(), Some("2"));

        // `all` disables pinning.
        assert_eq!(
            resolve_cpu_partitions(&cpus, Some("all"), None, split_smt),
            (None, None)
        );
        assert_eq!(
            resolve_cpu_partitions(&[0], None, None, |c| vec![c]),
            (None, None)
        );
    }

    #[test]
    fn mixed_malformed_cases_are_paced_with_loss_allowed() {
        for profile in [BenchProfile::Smoke, BenchProfile::Quick, BenchProfile::Full] {
            let (_, cases, _, _, reps) = cases_for(profile, None);
            if profile != BenchProfile::Smoke {
                assert_eq!(reps, 5);
            }
            let mixed = cases
                .iter()
                .find(|c| c.name == "mixed-malformed")
                .expect("mixed-malformed case");
            assert!(mixed.rate > 0, "mixed-malformed must pace UDP flows");
            assert!(mixed.allow_loss, "mixed-malformed must tolerate UDP loss");
            assert!(mixed.malformed);
            for mode in [Mode::Forward, Mode::Proxy, Mode::Between] {
                let (_, wg_cases, _, _, _) = cases_for(profile, Some(mode));
                assert!(wg_cases.iter().all(|case| !case.malformed));
                let wg_mixed = wg_cases.iter().find(|case| case.name == "mixed").unwrap();
                assert_eq!(wg_mixed.workload, mixed.workload);
                assert_eq!(wg_mixed.rate, mixed.rate);
            }
        }
    }
}
