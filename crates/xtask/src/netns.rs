//! Isolated Linux network namespace setup and daemon lifecycle helpers for
//! TUN correctness tests and benchmarks.
#![cfg(target_os = "linux")]

use crate::observer::Observer;
use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use serde_json::Value;
use std::{
    env, fs,
    io::{BufRead, BufReader, Lines, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::{
        fd::OwnedFd,
        unix::{net::UnixStream, process::ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub const TUN_NAME: &str = "ptest0";
pub const TUN_V4_CIDR: &str = "192.0.2.1/30";
pub const TUN_V6_CIDR: &str = "fd00::1/126";
pub const CLIENT_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
pub const REMOTE_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
pub const CLIENT_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
pub const REMOTE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));

const PARENT_NETNS_ENV: &str = "PLUMBD_TUN_PARENT_NETNS";

// Debug Wasmtime compilation can take tens of seconds on shared CI runners.
const WASI_STARTUP_TIMEOUT: Duration = Duration::from_secs(180);

/// Selects how TUN tests and benchmarks launch the Plumbd datapath.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RunnerMode {
    /// Full end-to-end `plumbd <plumbd_e2e_policy.wasm>` including
    /// WASI 0.3 async handoff and `plumbd-policy-sdk` guest routing.
    Wasi,
    /// Native Rust `xtask tun-fixture` driving `plumbd-engine` directly without WASI.
    Native,
}

impl RunnerMode {
    pub fn startup_timeout(self, native_secs: u64) -> Duration {
        match self {
            Self::Wasi => WASI_STARTUP_TIMEOUT,
            Self::Native => Duration::from_secs(native_secs),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Wasi => "plumbd-wasi",
            Self::Native => "plumbd-native",
        }
    }
}

/// Pre-built binaries and guest policy artifacts passed into the isolated netns.
#[derive(Clone, Debug)]
pub struct TunArtifacts {
    pub plumbd_bin: PathBuf,
    pub traffic_bin: PathBuf,
    pub e2e_policy_wasm: PathBuf,
    pub xtask_bin: PathBuf,
}

fn current_netns_id() -> Result<String> {
    let link = fs::read_link("/proc/self/ns/net").context("read /proc/self/ns/net")?;
    Ok(link.to_string_lossy().into_owned())
}

/// Returns `true` if we are already executing inside an isolated child netns
/// launched by [`reexec_in_isolated_netns`].
pub fn in_isolated_netns() -> Result<bool> {
    let Some(parent) = env::var_os(PARENT_NETNS_ENV) else {
        return Ok(false);
    };
    let parent = parent.to_string_lossy();
    let current = current_netns_id()?;
    ensure!(
        parent != current,
        "refusing to run TUN network setup in the host network namespace ({current})"
    );
    Ok(true)
}

/// Re-executes the current `xtask` binary with the same arguments inside an
/// isolated Linux network namespace, trying unprivileged `unshare -Urn` first
/// and falling back to `unshare --net` (when root) or `sudo -n unshare --net`.
pub fn reexec_in_isolated_netns() -> Result<()> {
    run_in_isolated_netns(
        env::args().skip(1),
        &[
            "sh",
            "-c",
            "ip link set lo up && sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null && ip tuntap add mode tun dev probe0 && ip link del probe0",
        ],
    )
}

/// Launch just the selected test, even when called from the nightly suite.
pub fn run_in_isolated_netns(
    args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
    probe: &[&str],
) -> Result<()> {
    let parent = current_netns_id()?;
    let exe = env::current_exe().context("resolve current xtask executable")?;
    // SAFETY: `geteuid` has no preconditions and never fails.
    let is_root = unsafe { libc::geteuid() == 0 };
    let mut cmd = if is_root {
        let mut cmd = Command::new("unshare");
        cmd.arg("--net");
        cmd
    } else if Command::new("unshare")
        .arg("-Urn")
        .args(probe)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        let mut cmd = Command::new("unshare");
        cmd.arg("-Urn");
        cmd
    } else {
        let mut cmd = Command::new("sudo");
        cmd.args([
            "-n",
            "env",
            &format!("{PARENT_NETNS_ENV}={parent}"),
            "unshare",
            "--net",
        ]);
        cmd
    };

    let status = cmd
        .arg("--")
        .arg(exe)
        .args(args)
        .env(PARENT_NETNS_ENV, parent)
        .status()
        .context("failed to launch isolated netns")?;
    ensure!(
        status.success(),
        "isolated netns command exited with {status}"
    );
    Ok(())
}

/// Configure loopback addresses, sysctls, and policy routing rules inside the
/// isolated netns so client-bound sockets route through the TUN interface while
/// the daemon's own outbound sockets reach local echo servers directly.
pub fn configure_isolated_network(ephemeral_port_range: &str) -> Result<()> {
    ensure!(
        in_isolated_netns()?,
        "configure_isolated_network called outside isolated netns"
    );

    run_cmd(
        "sysctl",
        &[
            "-q",
            "-w",
            "net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.default.rp_filter=0",
            "net.ipv4.conf.all.accept_local=1",
            "net.ipv4.conf.default.accept_local=1",
            "net.ipv4.tcp_tw_reuse=1",
            &format!("net.ipv4.ip_local_port_range={ephemeral_port_range}"),
            "net.ipv4.ip_local_reserved_ports=22222-22224",
        ],
    )?;

    run_cmd("ip", &["link", "set", "lo", "up"])?;
    for cidr in [
        "192.0.2.2/32",
        "198.18.0.1/32",
        "fd00::2/128",
        "2001:db8::1/128",
    ] {
        let mut args = vec!["addr", "replace", cidr, "dev", "lo"];
        if cidr.contains(':') {
            args.push("nodad");
        }
        run_cmd("ip", &args)?;
    }

    // Move kernel `local` lookup below our source-based TUN routing rule (table 100)
    // so packets sourced from CLIENT_V4/CLIENT_V6 enter the TUN device instead of
    // short-circuiting to `lo`, while the daemon's unbound sockets still hit `local`.
    for (family, client) in [("-4", "192.0.2.2/32"), ("-6", "fd00::2/128")] {
        let _ = Command::new("ip")
            .args([family, "rule", "add", "priority", "1000", "lookup", "local"])
            .status();
        let _ = Command::new("ip")
            .args([family, "rule", "del", "priority", "0"])
            .status();
        let _ = Command::new("ip")
            .args([
                family, "rule", "del", "priority", "100", "from", client, "lookup", "100",
            ])
            .stderr(Stdio::null())
            .status();
        run_cmd(
            "ip",
            &[
                family, "rule", "add", "priority", "100", "from", client, "lookup", "100",
            ],
        )?;
    }
    Ok(())
}

/// Point table 100 default IPv4 and IPv6 routes at `dev` once the TUN device is up.
pub fn configure_tun_routes(dev: &str) -> Result<()> {
    ensure!(
        in_isolated_netns()?,
        "configure_tun_routes called outside isolated netns"
    );
    run_cmd(
        "ip",
        &[
            "-4", "route", "replace", "default", "dev", dev, "table", "100",
        ],
    )?;
    run_cmd(
        "ip",
        &[
            "-6", "route", "replace", "default", "dev", dev, "table", "100",
        ],
    )?;
    Ok(())
}

pub fn tun_exists(dev: &str) -> bool {
    let Ok(c_dev) = std::ffi::CString::new(dev) else {
        return false;
    };
    // SAFETY: `c_dev` is a valid NUL-terminated C string; `if_nametoindex`
    // queries the current network namespace regardless of `/sys` mount state.
    unsafe { libc::if_nametoindex(c_dev.as_ptr()) != 0 }
}

pub fn wait_tun_removed(dev: &str, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !tun_exists(dev) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    bail!("TUN interface `{dev}` was still present after {timeout:?}");
}

pub fn tun_is_up(dev: &str) -> bool {
    let Ok(output) = Command::new("ip")
        .args(["-j", "link", "show", "dev", dev])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok(links) = serde_json::from_slice::<Value>(&output.stdout) else {
        return false;
    };
    links.as_array().is_some_and(|arr| {
        arr.iter().any(|link| {
            link["ifname"].as_str() == Some(dev)
                && link["flags"]
                    .as_array()
                    .is_some_and(|flags| flags.iter().any(|f| f.as_str() == Some("UP")))
        })
    })
}

pub fn wait_tun_up(dev: &str, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if tun_is_up(dev) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    bail!("TUN interface `{dev}` did not come UP within {timeout:?}");
}

pub fn run_cmd(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `{program}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "`{program} {}` exited with {}: {}",
            args.join(" "),
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Send `SIGTERM` to a child process owned by the caller.
pub fn send_sigterm_pid(pid: u32) -> Result<()> {
    let pid = libc::pid_t::try_from(pid).context("pid overflow")?;
    // SAFETY: `pid` is a positive child PID owned by this process.
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("send SIGTERM");
    }
    Ok(())
}

/// Network configuration shared by the native and WASI test runners.
pub enum TunPath<'a> {
    System,
    Socks5(SocketAddr),
    WireGuard(&'a [(&'static str, String)]),
}

/// Configuration for launching a TUN-backed Plumbd daemon.
pub struct TunDaemonConfig<'a> {
    pub runner: RunnerMode,
    pub dev: &'a str,
    pub mtu: u16,
    pub path: TunPath<'a>,
    pub shutdown_timeout: u64,
    pub rust_log: &'a str,
    pub cpu_list: Option<&'a str>,
    pub observer: Option<Observer>,
}

impl<'a> TunDaemonConfig<'a> {
    pub fn new(runner: RunnerMode, mtu: u16) -> Self {
        Self {
            runner,
            dev: TUN_NAME,
            mtu,
            path: TunPath::System,
            shutdown_timeout: 10,
            rust_log: "warn,plumbd=info,xtask=info",
            cpu_list: None,
            observer: None,
        }
    }
}

fn service_event(record: &Value, event: &str) -> bool {
    // Only the E2E policy knows when the full WireGuard path is configured.
    record["fields"]["event"] == event
        && (record["target"] == "plumbd::service"
            || (event == "wireguard_path_ready" && record["target"] == "plumbd::policy"))
}

#[test]
fn policy_logs_cannot_announce_host_services() {
    let record = |target, event| serde_json::json!({"target": target, "fields": {"event": event}});
    assert!(!service_event(
        &record("plumbd::policy", "inbound_listening"),
        "inbound_listening"
    ));
    assert!(service_event(
        &record("plumbd::service", "inbound_listening"),
        "inbound_listening"
    ));
    assert!(!service_event(
        &record("plumbd::service", "ip_stack_started"),
        "inbound_listening"
    ));
    assert!(service_event(
        &record("plumbd::policy", "wireguard_path_ready"),
        "wireguard_path_ready"
    ));
}

/// Managed Plumbd daemon process (`plumbd <wasm>` or `xtask tun-fixture`)
/// with structured JSON stderr event reader and `SIGKILL` cleanup on drop.
pub struct PlumbdDaemon {
    pub metrics: Option<UnixStream>,
    child: Child,
    events: mpsc::Receiver<String>,
    _reader: Option<thread::JoinHandle<()>>,
    captured: Vec<String>,
}

impl PlumbdDaemon {
    pub fn spawn_tun(artifacts: &TunArtifacts, cfg: &TunDaemonConfig<'_>) -> Result<Self> {
        let mut cmd = match cfg.runner {
            RunnerMode::Wasi => {
                let mut c = command_with_cpu_pin(&artifacts.plumbd_bin, cfg.cpu_list);
                c.args([
                    "--log-format",
                    "json",
                    "--shutdown-timeout",
                    &format!("{}s", cfg.shutdown_timeout),
                    "--env",
                    "INBOUND_KIND=tun",
                    "--env",
                    &format!("TUN_NAME={}", cfg.dev),
                    "--env",
                    &format!("TUN_MTU={}", cfg.mtu),
                    "--env",
                    &format!("TUN_ADDRESSES={TUN_V4_CIDR},{TUN_V6_CIDR}"),
                ]);
                match cfg.path {
                    TunPath::Socks5(socks) => {
                        c.args([
                            "--env",
                            "OUTBOUND_KIND=socks5",
                            "--env",
                            &format!("OUTBOUND_SERVER={socks}"),
                        ]);
                    }
                    TunPath::System => {
                        c.args(["--env", "OUTBOUND_KIND=system"]);
                    }
                    TunPath::WireGuard(settings) => {
                        for (key, value) in settings {
                            c.args(["--env", &format!("{key}={value}")]);
                        }
                    }
                }
                c.arg(&artifacts.e2e_policy_wasm);
                c
            }
            RunnerMode::Native => {
                let mut c = command_with_cpu_pin(&artifacts.xtask_bin, cfg.cpu_list);
                c.env_remove("PLUMBD_TEST_WG_PATH");
                c.args([
                    "tun-fixture",
                    "--name",
                    cfg.dev,
                    "--address",
                    TUN_V4_CIDR,
                    "--address",
                    TUN_V6_CIDR,
                    "--mtu",
                    &cfg.mtu.to_string(),
                    "--shutdown-timeout",
                    &cfg.shutdown_timeout.to_string(),
                ]);
                match cfg.path {
                    TunPath::Socks5(socks) => {
                        c.args(["--via-socks5", &socks.to_string()]);
                    }
                    TunPath::System => {}
                    TunPath::WireGuard(settings) => {
                        c.envs(settings.iter().map(|(key, value)| (*key, value)));
                    }
                }
                c
            }
        };
        Self::spawn_with_cmd(&mut cmd, cfg.rust_log, cfg.observer)
    }

    /// Spawn a TUN daemon, wait for `ip_stack_started` and interface UP, then install TUN routes.
    pub fn start_tun(artifacts: &TunArtifacts, cfg: &TunDaemonConfig<'_>) -> Result<Self> {
        let mut daemon = Self::spawn_tun(artifacts, cfg)?;
        daemon.wait_event("ip_stack_started", cfg.runner.startup_timeout(15))?;
        wait_tun_up(cfg.dev, Duration::from_secs(5))?;
        configure_tun_routes(cfg.dev)?;
        Ok(daemon)
    }

    /// Start a WASI policy and wait for its inbound to listen.
    pub fn start_inbound(
        plumbd_bin: &Path,
        policy_wasm: &Path,
        envs: &[(&str, String)],
        shutdown_timeout: u64,
        rust_log: &str,
    ) -> Result<Self> {
        let mut cmd = Command::new(plumbd_bin);
        cmd.args([
            "--log-format",
            "json",
            "--shutdown-timeout",
            &format!("{shutdown_timeout}s"),
        ]);
        for (k, v) in envs {
            cmd.args(["--env", &format!("{k}={v}")]);
        }
        cmd.arg(policy_wasm);
        let mut daemon = Self::spawn_with_cmd(&mut cmd, rust_log, None)?;
        daemon.wait_event("inbound_listening", WASI_STARTUP_TIMEOUT)?;
        Ok(daemon)
    }

    fn spawn_with_cmd(
        cmd: &mut Command,
        rust_log: &str,
        observer: Option<Observer>,
    ) -> Result<Self> {
        cmd.env("RUST_LOG", format!("{rust_log},plumbd::service=info"));
        let metrics = if let Some(mode) = observer {
            let (parent, child) = UnixStream::pair()?;
            parent.set_read_timeout(Some(Duration::from_secs(5)))?;
            parent.set_write_timeout(Some(Duration::from_secs(5)))?;
            cmd.arg("--bench-observer")
                .arg(
                    mode.to_possible_value()
                        .context("missing observer name")?
                        .get_name(),
                )
                .stdin(OwnedFd::from(child));
            Some(parent)
        } else {
            cmd.stdin(Stdio::null());
            None
        };
        cmd.stdout(Stdio::null()).stderr(Stdio::piped());
        let mut child = cmd.spawn().context("spawn plumbd daemon")?;
        let stderr = child.stderr.take().context("daemon stderr not piped")?;
        let (tx, rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            let buf = BufReader::new(stderr);
            for line in buf.lines().map_while(std::result::Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            events: rx,
            metrics,
            _reader: Some(reader),
            captured: Vec::new(),
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn wait_event(&mut self, target: &str, timeout: Duration) -> Result<Value> {
        let deadline = Instant::now() + timeout;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                bail!(
                    "timed out waiting for event `{target}`; logs:\n{}",
                    self.captured.join("\n")
                );
            };
            match self.events.recv_timeout(remaining) {
                Ok(line) => {
                    self.captured.push(line.clone());
                    if let Ok(val) = serde_json::from_str::<Value>(&line)
                        && service_event(&val, target)
                    {
                        return Ok(val);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    bail!(
                        "timed out waiting for event `{target}`; logs:\n{}",
                        self.captured.join("\n")
                    );
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let status = self.child.wait().ok();
                    bail!(
                        "plumbd exited ({status:?}) before event `{target}`; logs:\n{}",
                        self.captured.join("\n")
                    );
                }
            }
        }
    }

    pub fn send_sigterm(&self) -> Result<()> {
        send_sigterm_pid(self.child.id()).context("send SIGTERM to plumbd")
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Result<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(20));
        }
        bail!(
            "plumbd did not exit within {timeout:?}; logs:\n{}",
            self.captured.join("\n")
        );
    }

    pub fn stop_graceful(&mut self, timeout: Duration) -> Result<()> {
        self.send_sigterm()?;
        self.wait_event("engine_stopped", timeout)?;
        let status = self.wait_exit(timeout)?;
        ensure!(
            status.success(),
            "plumbd exited with {status} (signal={:?}); logs:\n{}",
            status.signal(),
            self.captured.join("\n")
        );
        Ok(())
    }

    /// Gracefully stop a TUN daemon and wait for the TUN device to disappear.
    pub fn stop_tun(&mut self, dev: &str, timeout: Duration) -> Result<()> {
        self.stop_graceful(timeout)?;
        wait_tun_removed(dev, Duration::from_secs(5))
    }

    pub fn logs(&self) -> String {
        self.captured.join("\n")
    }
}

impl Drop for PlumbdDaemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(reader) = self._reader.take() {
            let _ = reader.join();
        }
    }
}

/// Managed `plumbd-tun-traffic --controlled` subprocess that drives the
/// `ready` -> `start` -> `complete` -> `finish` protocol and cleans up on drop.
pub struct ControlledTraffic {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Lines<BufReader<ChildStdout>>,
}

impl ControlledTraffic {
    pub fn spawn(mut cmd: Command) -> Result<Self> {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().context("spawn plumbd-tun-traffic")?;
        let stdin = child.stdin.take().context("traffic stdin not piped")?;
        let stdout = child.stdout.take().context("traffic stdout not piped")?;
        let mut handle = Self {
            child,
            stdin: Some(stdin),
            lines: BufReader::new(stdout).lines(),
        };
        let ready_line = handle
            .lines
            .next()
            .context("traffic generator exited before ready")??;
        let ready: Value = serde_json::from_str(&ready_line).context("parse ready JSON")?;
        ensure!(
            ready["event"] == "ready",
            "expected ready event, got {ready}"
        );
        Ok(handle)
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn start(&mut self) -> Result<()> {
        let stdin = self
            .stdin
            .as_mut()
            .context("traffic stdin already closed")?;
        writeln!(stdin, "start")?;
        stdin.flush()?;
        Ok(())
    }

    pub fn wait_complete(&mut self) -> Result<Value> {
        let line = self
            .lines
            .next()
            .context("traffic generator exited before complete")??;
        let complete: Value = serde_json::from_str(&line).context("parse complete JSON")?;
        ensure!(
            complete["event"] == "complete",
            "expected complete event, got {complete}"
        );
        Ok(complete)
    }

    pub fn finish(mut self) -> Result<()> {
        if let Some(mut stdin) = self.stdin.take() {
            writeln!(stdin, "finish")?;
            stdin.flush()?;
        }
        let status = self.child.wait().context("wait for plumbd-tun-traffic")?;
        ensure!(status.success(), "plumbd-tun-traffic exited with {status}");
        Ok(())
    }
}

impl Drop for ControlledTraffic {
    fn drop(&mut self) {
        self.stdin.take();
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub fn command_with_cpu_pin(program: &Path, cpu_list: Option<&str>) -> Command {
    if let Some(cpus) = cpu_list {
        let mut c = Command::new("taskset");
        c.args(["--cpu-list", cpus]).arg(program);
        c
    } else {
        Command::new(program)
    }
}

/// Return the sorted list of CPU indices currently allowed by this process's
/// Linux scheduler affinity mask.
pub fn available_cpus() -> Vec<usize> {
    // SAFETY: `cpu_set_t` is plain old data; `CPU_ZERO` initializes it before
    // `sched_getaffinity` writes the current thread's affinity mask.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return Vec::new();
        }
        let mut cpus = Vec::new();
        for cpu in 0..(libc::CPU_SETSIZE as usize) {
            if libc::CPU_ISSET(cpu, &set) {
                cpus.push(cpu);
            }
        }
        cpus
    }
}

/// Format a sorted slice of CPU indices into a compact `taskset --cpu-list` string.
pub fn format_cpu_list(cpus: &[usize]) -> Option<String> {
    if cpus.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    let mut start = cpus[0];
    let mut prev = cpus[0];
    for &cpu in &cpus[1..] {
        if cpu == prev + 1 {
            prev = cpu;
        } else {
            if start == prev {
                parts.push(start.to_string());
            } else {
                parts.push(format!("{start}-{prev}"));
            }
            start = cpu;
            prev = cpu;
        }
    }
    if start == prev {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}-{prev}"));
    }
    Some(parts.join(","))
}

/// Parse a Linux CPU list string (e.g. `"0,8"`, `"2-7,10-15"`, or strided
/// `"0-4:2"` as accepted by `taskset --cpu-list`) into sorted deduplicated CPU
/// indices.
pub fn parse_cpu_list(spec: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (range_part, step) = match part.split_once(':') {
            Some((r, s)) => match s.trim().parse::<usize>() {
                Ok(step) if step > 0 => (r.trim(), step),
                _ => continue,
            },
            None => (part, 1),
        };
        if let Some((start, end)) = range_part.split_once('-') {
            if let (Ok(s), Ok(e)) = (start.trim().parse::<usize>(), end.trim().parse::<usize>())
                && s <= e
            {
                out.extend((s..=e).step_by(step));
            }
        } else if step == 1
            && let Ok(cpu) = range_part.parse::<usize>()
        {
            out.push(cpu);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Read SMT thread siblings for `cpu` from sysfs, falling back to `[cpu]`.
pub fn thread_siblings(cpu: usize) -> Vec<usize> {
    let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
    let parsed = fs::read_to_string(path)
        .ok()
        .map(|s| parse_cpu_list(&s))
        .unwrap_or_default();
    if parsed.is_empty() { vec![cpu] } else { parsed }
}

/// Resolve effective `(daemon_cpus, generator_cpus)` masks.
///
/// Unless overridden (`"all"`/`"none"` disables pinning), the daemon defaults to
/// 2 CPUs on distinct physical cores when available, and the generator defaults
/// to the remaining available CPUs excluding all SMT thread siblings of the
/// resolved daemon mask whenever at least 1 isolated CPU remains.
pub fn resolve_cpu_partitions(
    available: &[usize],
    daemon_override: Option<&str>,
    generator_override: Option<&str>,
    siblings: impl Fn(usize) -> Vec<usize>,
) -> (Option<String>, Option<String>) {
    let parse_override = |arg: Option<&str>| -> Option<Option<String>> {
        match arg {
            Some(raw) if raw.eq_ignore_ascii_case("all") || raw.eq_ignore_ascii_case("none") => {
                Some(None)
            }
            Some(raw) if !raw.trim().is_empty() => Some(Some(raw.trim().to_owned())),
            _ => None,
        }
    };

    let daemon_cpus = match parse_override(daemon_override) {
        Some(explicit) => explicit,
        None if available.len() >= 2 => {
            let mut chosen = Vec::with_capacity(2);
            let mut used_siblings = Vec::new();
            for &cpu in available {
                if !used_siblings.contains(&cpu) {
                    chosen.push(cpu);
                    used_siblings.extend(siblings(cpu));
                    if chosen.len() == 2 {
                        break;
                    }
                }
            }
            if chosen.len() < 2 {
                for &cpu in available {
                    if !chosen.contains(&cpu) {
                        chosen.push(cpu);
                        if chosen.len() == 2 {
                            break;
                        }
                    }
                }
            }
            chosen.sort_unstable();
            format_cpu_list(&chosen)
        }
        None => None,
    };

    let generator_cpus = match parse_override(generator_override) {
        Some(explicit) => explicit,
        None => match daemon_cpus.as_deref() {
            Some(daemon_spec) => {
                let mut excluded = Vec::new();
                for cpu in parse_cpu_list(daemon_spec) {
                    excluded.push(cpu);
                    excluded.extend(siblings(cpu));
                }
                excluded.sort_unstable();
                excluded.dedup();
                let remaining: Vec<usize> = available
                    .iter()
                    .copied()
                    .filter(|cpu| !excluded.contains(cpu))
                    .collect();
                format_cpu_list(&remaining)
            }
            None => None,
        },
    };

    (daemon_cpus, generator_cpus)
}

pub fn built_binary_path(root: &Path, name: &str, release: bool) -> PathBuf {
    root.join("target")
        .join(if release { "release" } else { "debug" })
        .join(name)
}

pub fn e2e_policy_wasm_path(root: &Path, release: bool) -> PathBuf {
    root.join("guests/target/wasm32-wasip3")
        .join(if release { "release" } else { "debug" })
        .join("plumbd_e2e_policy.wasm")
}

impl TunArtifacts {
    /// Resolve pre-built artifact paths for the given profile (used after
    /// re-execing inside the isolated network namespace).
    pub fn resolve(root: &Path, release: bool) -> Result<Self> {
        Ok(Self {
            plumbd_bin: built_binary_path(root, "plumbd", release),
            traffic_bin: built_binary_path(root, "plumbd-tun-traffic", release),
            e2e_policy_wasm: e2e_policy_wasm_path(root, release),
            xtask_bin: if release {
                built_binary_path(root, "xtask", true)
            } else {
                env::current_exe().context("resolve current xtask binary")?
            },
        })
    }
}

/// Build one or more host workspace packages (`cargo build --locked`).
pub fn build_host_packages(root: &Path, packages: &[&str], release: bool) -> Result<()> {
    let mut args = vec!["build", "--locked"];
    for pkg in packages {
        args.push("-p");
        args.push(pkg);
    }
    if release {
        args.push("--release");
    }
    crate::exec(root, "cargo", &args)
}

/// Build the `plumbd-e2e-policy` WASI 0.3 guest component and return its `.wasm` path.
pub fn build_e2e_policy_wasm(root: &Path, release: bool) -> Result<PathBuf> {
    let mut args = vec![
        "build",
        "--manifest-path",
        "guests/Cargo.toml",
        "--target",
        "wasm32-wasip3",
        "--locked",
        "-p",
        "plumbd-e2e-policy",
    ];
    if release {
        args.push("--release");
    }
    crate::exec(root, "cargo", &args)?;
    Ok(e2e_policy_wasm_path(root, release))
}

/// Build the host binaries (`plumbd`, `plumbd-tun-traffic`) and guest WASI
/// component (`plumbd-e2e-policy`) before entering the isolated netns.
pub fn build_e2e_artifacts(root: &Path, release: bool) -> Result<TunArtifacts> {
    let mut packages = vec!["plumbd-cli", "plumbd-tun-traffic"];
    if release {
        packages.push("xtask");
    }
    build_host_packages(root, &packages, release)?;
    let _ = build_e2e_policy_wasm(root, release)?;
    TunArtifacts::resolve(root, release)
}
