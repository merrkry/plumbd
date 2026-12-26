//! Pure-Rust Linux TUN benchmark harness with verified content, merged exact
//! histograms, daemon + generator `/proc/<pid>` CPU/RSS/PSS tracking, optional
//! A/B alternation against `sing-box`, and 64-port ephemeral UDP churn regression.
#![cfg(target_os = "linux")]

use crate::{
    interop::wireguard::paths::{self, Mode, Network},
    netns::{
        CLIENT_V4, CLIENT_V6, ControlledTraffic, PlumbdDaemon, REMOTE_V4, REMOTE_V6, RunnerMode,
        TUN_NAME, TunArtifacts, TunDaemonConfig, available_cpus, build_e2e_policy_wasm,
        command_with_cpu_pin, configure_isolated_network, configure_tun_routes, in_isolated_netns,
        reexec_in_isolated_netns, resolve_cpu_partitions, send_sigterm_pid, thread_siblings,
        wait_tun_removed,
    },
    observer::{Gauges, Observer, Snapshot},
    packets::PacketInjector,
    procfs::{PeakSampler, ResourceSummary, sample_pid},
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fmt, fs,
    net::IpAddr,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;

const START_PORT: u16 = 14000;
const EPHEMERAL_PORT_RANGE: &str = "20000 65535";
const UDP_CHURN_EPHEMERAL_RANGE: &str = "60000 60063";
const UDP_CHURN_CLIENT_PORTS: &str = "50000-50063";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum BenchProfile {
    Smoke,
    Quick,
    Full,
    /// Rotate no subscriber, a live event reader and a stalled reader at MTU 1500.
    Observe,
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Benchmark profile.
    #[arg(long, value_enum, default_value_t = BenchProfile::Quick)]
    pub profile: BenchProfile,
    /// Run one event configuration (default: none, or all three for observe).
    #[arg(long, value_enum, conflicts_with = "udp_churn_check")]
    pub observer: Option<Observer>,
    /// Isolate one named workload in this profile for profiling or reruns.
    #[arg(long, conflicts_with = "udp_churn_check")]
    pub case: Option<String>,
    /// Runner mode for the Plumbd candidate (`wasi` default, or `native` fixture).
    #[arg(long, value_enum, default_value_t = RunnerMode::Wasi)]
    pub runner: RunnerMode,
    /// Exercise a WireGuard path with Linux kernel peers (requires wg or WG_BIN).
    #[arg(long, value_enum, conflicts_with_all = ["sing_box", "udp_churn_check"])]
    pub wireguard: Option<Mode>,
    /// Run the dedicated 64-port ephemeral UDP churn regression check instead of standard benchmarks.
    #[arg(long, default_value_t = false)]
    pub udp_churn_check: bool,
    /// Build release binaries (enabled automatically for `quick`, `full` and `observe` profiles; `smoke` and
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
    fn v4(
        name: &'static str,
        protocol: &'static str,
        workload: &'static str,
        connections: usize,
    ) -> Self {
        Self {
            name,
            family: "ipv4",
            src: CLIENT_V4,
            dst: REMOTE_V4,
            protocol,
            workload,
            direction: "duplex",
            connections,
            bytes: 64,
            datagram_bytes: 1200,
            rate: 0,
            allow_loss: false,
            malformed: false,
        }
    }

    fn v6(
        name: &'static str,
        protocol: &'static str,
        workload: &'static str,
        connections: usize,
    ) -> Self {
        Self {
            family: "ipv6",
            src: CLIENT_V6,
            dst: REMOTE_V6,
            ..Self::v4(name, protocol, workload, connections)
        }
    }

    fn direction(mut self, direction: &'static str) -> Self {
        self.direction = direction;
        self
    }

    fn bytes(mut self, bytes: usize) -> Self {
        self.bytes = bytes;
        self
    }

    fn datagram_bytes(mut self, datagram_bytes: usize) -> Self {
        self.datagram_bytes = datagram_bytes;
        self
    }

    fn paced(mut self, rate: u64) -> Self {
        self.rate = rate;
        self.allow_loss = true;
        self
    }

    fn malformed(mut self, malformed: bool) -> Self {
        self.malformed = malformed;
        self
    }

    fn uses_tcp(&self) -> bool {
        self.protocol == "tcp" || self.workload == "mixed"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum SampleStatus {
    Ok,
    Error,
}

impl fmt::Display for SampleStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("ok"),
            Self::Error => f.write_str("error"),
        }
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

#[derive(Debug, Serialize)]
struct InternalMetrics {
    delta: BTreeMap<String, u64>,
    before: Gauges,
    after: Gauges,
}

fn snapshot(mut socket: &UnixStream) -> Result<Snapshot> {
    use std::io::{BufRead, BufReader, Write};
    socket
        .write_all(b"?")
        .context("request benchmark snapshot")?;
    let mut line = String::new();
    BufReader::new(socket)
        .read_line(&mut line)
        .context("receive benchmark snapshot")?;
    serde_json::from_str(&line).context("decode benchmark snapshot")
}

impl InternalMetrics {
    fn between(before: Snapshot, after: Snapshot) -> Result<Self> {
        ensure!(
            before.counters.keys().eq(after.counters.keys()),
            "benchmark counters changed"
        );
        let mut delta = after.counters;
        for (name, value) in &mut delta {
            *value = value
                .checked_sub(before.counters[name])
                .with_context(|| format!("benchmark counter {name} decreased"))?;
        }
        Ok(Self {
            delta,
            before: before.gauges,
            after: after.gauges,
        })
    }
}

#[derive(Debug, Serialize)]
struct SampleMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    internal: Option<InternalMetrics>,
    window_seconds: f64,
    wall_seconds: f64,
    active_seconds: f64,
    confirmed_bytes: u64,
    bytes_per_second: f64,
    operations: u64,
    tcp_connections: u64,
    operations_per_second: f64,
    udp_sent: u64,
    udp_received: u64,
    udp_lost: u64,
    positive_controls: u64,
    latency_us_by_kind: BTreeMap<String, MergedHistogram>,
}

#[derive(Debug, Serialize)]
struct SampleRecord {
    case: String,
    mtu: u16,
    implementation: String,
    repetition: usize,
    seed: u64,
    status: SampleStatus,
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
    _cfg_dir: TempDir,
}

impl SingBoxDaemon {
    fn spawn(sing_box: &Path, dev: &str, mtu: u16, cpu_list: Option<&str>) -> Result<Self> {
        let cfg_dir = tempfile::Builder::new()
            .prefix("plumbd-bench-sb-")
            .tempdir()?;
        let cfg_path = cfg_dir.path().join("config.json");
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

    fn kill_and_wait(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn stop(mut self) {
        let _ = send_sigterm_pid(self.child.id());
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.kill_and_wait();
    }
}

impl Drop for SingBoxDaemon {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn cases_for(
    profile: BenchProfile,
    wireguard: Option<Mode>,
) -> (Vec<u16>, Vec<BenchCase>, u64, u64, usize) {
    // The injector tests a TUN proxy's transport validation. IP forwarding
    // preserves transport headers, and the two-tunnel path has no TUN.
    let (mixed, malformed) = match wireguard {
        None => ("mixed-malformed", true),
        Some(_) => ("mixed", false),
    };
    match profile {
        BenchProfile::Smoke => (
            vec![1500],
            vec![
                BenchCase::v4("tcp-bulk-1", "tcp", "bulk", 1).bytes(262_144),
                BenchCase::v4("udp-paced", "udp", "bulk", 2).paced(1000),
                // Duration-bounded throughput benchmark with paced UDP + malformed injection;
                // `allow_loss: true` matches `udp-paced` (saturated mixed throughput reports
                // `udp_lost` in results rather than aborting; strict zero-loss verification of
                // unpaced `udp-boundaries` + malformed traffic lives in `xtask tun-test`).
                BenchCase::v4(mixed, "tcp", "mixed", 8)
                    .bytes(65_536)
                    .paced(1000)
                    .malformed(malformed),
            ],
            0,
            1000,
            1,
        ),
        BenchProfile::Quick => (
            vec![1500, 9000],
            vec![
                BenchCase::v4("tcp-bulk-1", "tcp", "bulk", 1).bytes(1_048_577),
                BenchCase::v4("tcp-bulk-4", "tcp", "bulk", 4).bytes(1_048_577),
                BenchCase::v4("tcp-churn", "tcp", "churn", 8),
                BenchCase::v4("tcp-sparse", "tcp", "sparse", 64),
                BenchCase::v4("udp-paced", "udp", "bulk", 4).paced(10_000),
                BenchCase::v4(mixed, "tcp", "mixed", 16)
                    .bytes(1_048_577)
                    .paced(10_000)
                    .malformed(malformed),
            ],
            1000,
            3000,
            5,
        ),
        BenchProfile::Observe => {
            let (_, mut cases, warmup, dur, reps) = cases_for(BenchProfile::Quick, wireguard);
            cases.retain(|c| {
                matches!(
                    c.name,
                    "tcp-bulk-4" | "tcp-churn" | "tcp-sparse" | "udp-paced"
                )
            });
            (vec![1500], cases, warmup, dur, reps)
        }
        BenchProfile::Full => {
            let (_, mut cases, warmup, dur, reps) = cases_for(BenchProfile::Quick, wireguard);
            cases.extend([
                BenchCase::v4("mixed-clean", "tcp", "mixed", 16)
                    .bytes(1_048_577)
                    .paced(10_000),
                BenchCase::v4("tcp-upload-1", "tcp", "bulk", 1)
                    .direction("upload")
                    .bytes(1_048_577),
                BenchCase::v4("tcp-download-1", "tcp", "bulk", 1)
                    .direction("download")
                    .bytes(1_048_577),
                BenchCase::v6("tcp-bulk-4-v6", "tcp", "bulk", 4).bytes(1_048_577),
                BenchCase::v4("udp-large-4", "udp", "bulk", 4).datagram_bytes(8192),
                BenchCase::v6("udp-boundaries-v6", "udp", "boundaries", 1),
            ]);
            (vec![1500, 9000], cases, warmup, dur, reps)
        }
    }
}

pub fn run(root: &Path, args: BenchArgs) -> Result<()> {
    let rotate = args.profile == BenchProfile::Observe && args.observer.is_none();
    ensure!(
        !rotate || args.sing_box.is_none(),
        "select one --observer for sing-box comparisons"
    );
    let (mtus, mut cases, def_warmup, def_dur, def_reps) = cases_for(args.profile, args.wireguard);
    if let Some(name) = &args.case {
        cases.retain(|c| c.name == name);
        ensure!(
            !cases.is_empty(),
            "case {name} is absent from {:?}",
            args.profile
        );
    }
    let use_release =
        args.release || (args.profile != BenchProfile::Smoke && !args.udp_churn_check);
    if !in_isolated_netns()? {
        // Use the same feature set and generator binary for both runners.
        let mut build = vec![
            "build",
            "--locked",
            "-p",
            "plumbd-tun-traffic",
            "-p",
            "plumbd-cli",
            "--features",
            "plumbd-cli/bench",
        ];
        if use_release {
            build.extend(["-p", "xtask", "--release"]);
        }
        crate::exec(root, "cargo", &build)?;
        build_e2e_policy_wasm(root, use_release)?;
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

    let observers = if rotate {
        vec![Observer::None, Observer::Events, Observer::Lagged]
    } else {
        vec![args.observer.unwrap_or(Observer::None)]
    };
    let candidates: Vec<_> = observers
        .into_iter()
        .map(|mode| {
            let label = match mode {
                Observer::None => candidate.clone(),
                Observer::Events => format!("{candidate}-events"),
                Observer::Lagged => format!("{candidate}-lagged"),
            };
            (label, Some(mode))
        })
        .collect();
    let (daemon_cpus, generator_cpus) = resolve_cpu_partitions(
        &available_cpus(),
        args.daemon_cpus.as_deref(),
        args.generator_cpus.as_deref(),
        thread_siblings,
    );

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

    let runner = BenchRunner {
        artifacts: &artifacts,
        args: &args,
        wg: wg.as_deref(),
        daemon_cpus: daemon_cpus.as_deref(),
        generator_cpus: generator_cpus.as_deref(),
        warmup_ms,
        duration_ms,
    };

    let mut samples: Vec<SampleRecord> = Vec::new();
    let mut next_port = START_PORT;
    let mut failed_count = 0usize;

    for mtu in mtus {
        for case in &cases {
            for rep in 0..repetitions {
                let mut order = candidates.clone();
                if args.sing_box.is_some() && !case.malformed {
                    order.push(("sing-box".to_owned(), None));
                }
                let shift = rep % order.len();
                order.rotate_left(shift);
                let seed = args.seed.wrapping_add(rep as u64);

                for (impl_name, observer) in order {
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
                    let spec = SampleSpec {
                        impl_name: &impl_name,
                        observer,
                        mtu,
                        case,
                        warmup_port,
                        measure_port,
                        repetition: rep,
                        seed,
                    };
                    let sample_res = runner.run_single_sample(&spec);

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
                                implementation: impl_name,
                                repetition: rep,
                                seed,
                                status: SampleStatus::Error,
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
    let comparisons = if use_release && args.sing_box.is_some() {
        compute_comparisons(&samples, &candidates[0].0)
    } else {
        Vec::new()
    };
    let report = json!({
        "schema_version": 4,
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

struct BenchRunner<'a> {
    artifacts: &'a TunArtifacts,
    args: &'a BenchArgs,
    wg: Option<&'a Path>,
    daemon_cpus: Option<&'a str>,
    generator_cpus: Option<&'a str>,
    warmup_ms: u64,
    duration_ms: u64,
}

struct SampleSpec<'a> {
    impl_name: &'a str,
    observer: Option<Observer>,
    mtu: u16,
    case: &'a BenchCase,
    warmup_port: u16,
    measure_port: u16,
    repetition: usize,
    seed: u64,
}

struct TrafficRun<'a> {
    daemon_pid: u32,
    mtu: u16,
    case: &'a BenchCase,
    port: u16,
    duration_ms: u64,
    seed: u64,
    inject_malformed: bool,
    channel: Option<&'a UnixStream>,
}

impl BenchRunner<'_> {
    fn run_single_sample(&self, spec: &SampleSpec<'_>) -> Result<SampleRecord> {
        let sample = if spec.observer.is_none() {
            let sb_path = self
                .args
                .sing_box
                .as_ref()
                .context("missing sing-box path")?;
            let sb = match SingBoxDaemon::spawn(sb_path, TUN_NAME, spec.mtu, self.daemon_cpus) {
                Ok(sb) => sb,
                Err(err) => {
                    let _ = wait_tun_removed(TUN_NAME, Duration::from_secs(5));
                    return Err(err);
                }
            };
            configure_tun_routes(TUN_NAME)?;
            let res = self.measure_sample(sb.pid(), None, None, spec);
            sb.stop();
            wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;
            res?
        } else {
            let (network, mut daemon) = if let Some(mode) = self.args.wireguard {
                let (network, daemon) = Network::start(
                    self.wg.context("missing wg executable")?,
                    mode,
                    self.artifacts,
                    self.args.runner,
                    spec.mtu,
                    self.daemon_cpus,
                    spec.observer,
                )?;
                (Some(network), daemon)
            } else {
                let daemon = PlumbdDaemon::start_tun(
                    self.artifacts,
                    &TunDaemonConfig {
                        cpu_list: self.daemon_cpus,
                        observer: spec.observer,
                        ..TunDaemonConfig::new(self.args.runner, spec.mtu)
                    },
                )?;
                (None, daemon)
            };
            let channel = daemon
                .metrics
                .as_ref()
                .context("missing benchmark channel")?;
            let res = self.measure_sample(daemon.pid(), Some(channel), network.as_ref(), spec);
            let stop_res = daemon.stop_graceful(Duration::from_secs(15));
            let remove_res = if self.args.wireguard == Some(Mode::Between) {
                Ok(())
            } else {
                wait_tun_removed(TUN_NAME, Duration::from_secs(5))
            };
            let sample = res?;
            stop_res?;
            remove_res?;
            sample
        };

        if spec.case.malformed {
            let positive_controls = sample.metrics.as_ref().map_or(0, |m| m.positive_controls);
            ensure!(
                positive_controls > 0,
                "mixed-malformed observed zero positive controls"
            );
        }
        Ok(sample)
    }

    fn measure_sample(
        &self,
        daemon_pid: u32,
        channel: Option<&UnixStream>,
        network: Option<&Network<'_>>,
        spec: &SampleSpec<'_>,
    ) -> Result<SampleRecord> {
        if self.warmup_ms > 0 {
            let _ = self.run_controlled_traffic(&TrafficRun {
                daemon_pid,
                mtu: spec.mtu,
                case: spec.case,
                port: spec.warmup_port,
                duration_ms: self.warmup_ms,
                seed: spec.seed.wrapping_add(1_000_000),
                inject_malformed: false,
                channel: None,
            })?;
        }
        let before = network.map(Network::transfers).transpose()?;
        let (metrics, daemon_res, gen_res) = self.run_controlled_traffic(&TrafficRun {
            daemon_pid,
            mtu: spec.mtu,
            case: spec.case,
            port: spec.measure_port,
            duration_ms: self.duration_ms,
            seed: spec.seed,
            inject_malformed: spec.case.malformed,
            channel,
        })?;
        if let (Some(network), Some(before)) = (network, before) {
            network.check_transfers(&before, metrics.confirmed_bytes)?;
        }
        Ok(SampleRecord {
            case: spec.case.name.to_owned(),
            mtu: spec.mtu,
            implementation: spec.impl_name.to_owned(),
            repetition: spec.repetition,
            seed: spec.seed,
            status: SampleStatus::Ok,
            error: None,
            metrics: Some(metrics),
            daemon: Some(daemon_res),
            generator: Some(gen_res),
        })
    }

    fn run_controlled_traffic(
        &self,
        run: &TrafficRun<'_>,
    ) -> Result<(SampleMetrics, ResourceSummary, ResourceSummary)> {
        let mut cmd = command_with_cpu_pin(&self.artifacts.traffic_bin, self.generator_cpus);
        cmd.args([
            "--source",
            &run.case.src.to_string(),
            "--target",
            &run.case.dst.to_string(),
            "--port",
            &run.port.to_string(),
            "--protocol",
            run.case.protocol,
            "--workload",
            run.case.workload,
            "--direction",
            run.case.direction,
            "--close-mode",
            "exchange",
            "--connections",
            &run.case.connections.to_string(),
            "--duration-ms",
            &run.duration_ms.to_string(),
            "--bytes",
            &run.case.bytes.to_string(),
            "--datagram-bytes",
            &run.case.datagram_bytes.to_string(),
            "--mtu",
            &run.mtu.to_string(),
            "--rate",
            &run.case.rate.to_string(),
            "--seed",
            &run.seed.to_string(),
            "--timeout",
            "30",
            "--controlled",
        ]);
        if run.case.allow_loss {
            cmd.arg("--allow-loss");
        }
        if run.inject_malformed {
            cmd.arg("--expect-positive-control");
        }

        let mut traffic = ControlledTraffic::spawn(cmd)?;
        let gen_pid = traffic.pid();

        let before = run.channel.map(snapshot).transpose()?;
        let daemon_before = sample_pid(run.daemon_pid)?;
        let gen_before = sample_pid(gen_pid)?;
        let daemon_sampler = PeakSampler::start(run.daemon_pid, daemon_before);
        let gen_sampler = PeakSampler::start(gen_pid, gen_before);

        let injector = if run.inject_malformed {
            Some(PacketInjector::start(
                TUN_NAME,
                run.case.src,
                run.case.dst,
                run.port,
            )?)
        } else {
            None
        };

        let started = Instant::now();
        traffic.start()?;
        let complete = traffic.wait_complete()?;
        let wall_seconds = started.elapsed().as_secs_f64();

        if let Some(inj) = injector {
            let _ = inj.stop()?;
        }

        let daemon_after = sample_pid(run.daemon_pid)?;
        let gen_after = sample_pid(gen_pid)?;
        let after = run.channel.map(snapshot).transpose()?;
        traffic.finish()?;

        let mut metrics = compute_metrics(&complete, wall_seconds)?;
        if let Some((before, after)) = before.zip(after) {
            metrics.internal = Some(InternalMetrics::between(before, after)?);
        }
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
        Ok((metrics, daemon_res, gen_res))
    }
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

    let mut daemon = PlumbdDaemon::start_tun(artifacts, &TunDaemonConfig::new(runner, 1500))?;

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

    daemon.stop_tun(TUN_NAME, Duration::from_secs(15))?;
    Ok(())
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
    let mut tcp_connections = 0u64;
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
        if !is_udp {
            tcp_connections += flow["connections"]
                .as_u64()
                .context("missing TCP connection count")?;
        } else {
            udp_sent = udp_sent.saturating_add(flow["sent_datagrams"].as_u64().unwrap_or(0));
            udp_received =
                udp_received.saturating_add(flow["received_datagrams"].as_u64().unwrap_or(0));
        }

        for field in [
            "latency_us",
            "connect_us",
            "first_response_us",
            "scheduled_latency_us",
        ] {
            let Some(buckets) = flow[field]["buckets"].as_array().filter(|b| !b.is_empty()) else {
                continue;
            };
            let label = if field == "latency_us" {
                kind.clone()
            } else {
                format!("{kind}.{field}")
            };
            let entry = buckets_by_kind.entry(label).or_default();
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
        internal: None,
        window_seconds,
        wall_seconds,
        active_seconds,
        confirmed_bytes,
        bytes_per_second: confirmed_bytes as f64 / window_seconds,
        operations,
        tcp_connections,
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
            if r.status != SampleStatus::Ok {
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_reader_reports_loss_without_losing_sessions_or_counting_warmup() {
        use plumbd_core::{DefaultPlatformHost, Endpoint, UdpFlow};
        use plumbd_engine::{Engine, Relay};
        use std::sync::Arc;

        let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
        let (parent, child) = UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let host = engine.clone();
        let task = tokio::spawn(async move {
            crate::observer::observe(child, Observer::Lagged, &host, |_| {})
                .await
                .unwrap();
        });
        let (ctx, _cancel) = plumbd_core::Context::root();
        let outbound = engine.system().outbound().unwrap();
        let route = async |count| {
            for _ in 0..count {
                let (_peer, mut flow) = UdpFlow::pair(1024);
                engine
                    .handle_udp(
                        &ctx,
                        Relay::new(outbound.clone()),
                        None,
                        Endpoint::Ip("127.0.0.1:1234".parse().unwrap()),
                        &mut flow,
                    )
                    .await
                    .unwrap();
            }
        };
        let read = || tokio::task::block_in_place(|| snapshot(&parent).unwrap());
        read();
        route(500).await;
        let before = read();
        route(400).await;
        let after = read();
        task.abort();
        let sample = InternalMetrics::between(before, after).unwrap();
        assert_eq!(sample.delta["opened"], 400);
        assert_eq!(sample.delta["returned"], 400);
        assert!(sample.delta["events_skipped"] > 0);
        assert_eq!(
            sample.delta["events_received"] + sample.delta["events_skipped"],
            1200
        );
        assert!(sample.after.largest_batch.is_none());
    }

    #[test]
    fn window_keeps_gauges_and_rejects_counter_resets() {
        let sample = |opened, active, largest_batch| Snapshot {
            counters: BTreeMap::from([("opened".into(), opened)]),
            gauges: Gauges {
                active,
                largest_batch: Some(largest_batch),
                ..Default::default()
            },
        };
        let metrics = InternalMetrics::between(sample(18, 8, 6), sample(20, 1, 6)).unwrap();
        assert_eq!(metrics.delta["opened"], 2);
        assert_eq!((metrics.before.active, metrics.after.active), (8, 1));
        assert_eq!(metrics.after.largest_batch, Some(6));
        let error = InternalMetrics::between(sample(18, 8, 6), sample(1, 1, 1)).unwrap_err();
        assert!(error.to_string().contains("opened decreased"));
    }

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
            let (_, cases, _, _, _) = cases_for(profile, None);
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
