//! Linux `/proc/<pid>` CPU, RSS/PSS, and FD sampler for TUN benchmarks.
#![cfg(target_os = "linux")]

use anyhow::Result;
use serde::Serialize;
use std::{
    fs,
    sync::mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct ProcSnapshot {
    pub cpu_seconds: f64,
    pub rss_bytes: u64,
    pub pss_bytes: Option<u64>,
    pub fds: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResourceSummary {
    pub cpu_seconds: f64,
    pub cpu_cores: f64,
    pub cpu_ns_per_confirmed_byte: Option<f64>,
    pub rss_before_bytes: u64,
    pub rss_after_bytes: u64,
    pub observed_peak_rss_bytes: u64,
    pub observed_peak_pss_bytes: Option<u64>,
    pub fds_before: usize,
    pub fds_after: usize,
}

fn clk_tck() -> f64 {
    // SAFETY: `sysconf(_SC_CLK_TCK)` has no memory preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as f64 } else { 100.0 }
}

fn parse_kib_field(content: &str, key: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

pub fn sample_pid(pid: u32) -> Result<ProcSnapshot> {
    let base = format!("/proc/{pid}");
    let stat = fs::read_to_string(format!("{base}/stat"))?;
    let rparen = stat
        .rfind(')')
        .ok_or_else(|| anyhow::anyhow!("malformed /proc/{pid}/stat"))?;
    let fields: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
    // Fields after `comm`: index 11 = utime, 12 = stime (0-based from state at index 0).
    let utime: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    let cpu_seconds = (utime + stime) as f64 / clk_tck();

    let status = fs::read_to_string(format!("{base}/status"))?;
    let rss_bytes = parse_kib_field(&status, "VmRSS:").unwrap_or(0);
    let pss_bytes = fs::read_to_string(format!("{base}/smaps_rollup"))
        .ok()
        .and_then(|s| parse_kib_field(&s, "Pss:"));
    let fds = fs::read_dir(format!("{base}/fd"))
        .map(|rd| rd.count())
        .unwrap_or(0);

    Ok(ProcSnapshot {
        cpu_seconds,
        rss_bytes,
        pss_bytes,
        fds,
    })
}

pub struct PeakSampler {
    stop_tx: Option<mpsc::Sender<()>>,
    handle: Option<JoinHandle<(u64, Option<u64>)>>,
}

impl PeakSampler {
    pub fn start(pid: u32, initial: ProcSnapshot) -> Self {
        let (stop_tx, stop_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut peak_rss = initial.rss_bytes;
            let mut peak_pss = initial.pss_bytes;
            loop {
                if let Ok(snap) = sample_pid(pid) {
                    peak_rss = peak_rss.max(snap.rss_bytes);
                    if let Some(p) = snap.pss_bytes {
                        peak_pss = Some(peak_pss.map_or(p, |prev| prev.max(p)));
                    }
                }
                match stop_rx.recv_timeout(Duration::from_millis(100)) {
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            (peak_rss, peak_pss)
        });
        Self {
            stop_tx: Some(stop_tx),
            handle: Some(handle),
        }
    }

    pub fn finish(
        mut self,
        before: ProcSnapshot,
        after: ProcSnapshot,
        window_seconds: f64,
        confirmed_bytes: u64,
    ) -> ResourceSummary {
        self.stop_tx.take();
        let (mut peak_rss, mut peak_pss) = self
            .handle
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or((before.rss_bytes, before.pss_bytes));
        peak_rss = peak_rss.max(after.rss_bytes);
        if let Some(p) = after.pss_bytes {
            peak_pss = Some(peak_pss.map_or(p, |prev| prev.max(p)));
        }
        let cpu_seconds = (after.cpu_seconds - before.cpu_seconds).max(0.0);
        let cpu_cores = if window_seconds > 0.0 {
            cpu_seconds / window_seconds
        } else {
            0.0
        };
        let cpu_ns_per_confirmed_byte = if confirmed_bytes > 0 {
            Some((cpu_seconds * 1e9) / confirmed_bytes as f64)
        } else {
            None
        };
        ResourceSummary {
            cpu_seconds,
            cpu_cores,
            cpu_ns_per_confirmed_byte,
            rss_before_bytes: before.rss_bytes,
            rss_after_bytes: after.rss_bytes,
            observed_peak_rss_bytes: peak_rss,
            observed_peak_pss_bytes: peak_pss,
            fds_before: before.fds,
            fds_after: after.fds,
        }
    }
}

impl Drop for PeakSampler {
    fn drop(&mut self) {
        self.stop_tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
