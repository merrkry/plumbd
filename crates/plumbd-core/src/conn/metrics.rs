use super::{ConnInner, TcpConn, UdpConn};
use crate::{CoreError, Result, TransportProtocol};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};
use tokio::time::Instant;

/// Cumulative counts for one transport. An attempt starts when the lazy
/// opener runs. Dropping an in-flight attempt counts as cancellation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DialMetrics {
    pub prepared: u64,
    pub started: u64,
    pub established: u64,
    pub failed: u64,
    pub cancelled: u64,
    /// Total time in finished attempts, including failures and cancellations.
    pub establish_us: u64,
}

#[derive(Default)]
pub(super) struct Counters {
    prepared: AtomicU64,
    started: AtomicU64,
    established: AtomicU64,
    failed: AtomicU64,
    cancelled: AtomicU64,
    establish_us: AtomicU64,
}

#[derive(Default)]
pub struct DialCounters {
    tcp: Arc<Counters>,
    udp: Arc<Counters>,
}

impl DialCounters {
    pub fn snapshot(&self, protocol: TransportProtocol) -> DialMetrics {
        let c = match protocol {
            TransportProtocol::Tcp => &self.tcp,
            TransportProtocol::Udp => &self.udp,
        };
        DialMetrics {
            prepared: c.prepared.load(Relaxed),
            started: c.started.load(Relaxed),
            established: c.established.load(Relaxed),
            failed: c.failed.load(Relaxed),
            cancelled: c.cancelled.load(Relaxed),
            establish_us: c.establish_us.load(Relaxed),
        }
    }

    pub fn track_tcp(&self, mut conn: TcpConn) -> TcpConn {
        self.tcp.track(&mut conn.core.inner);
        conn
    }

    pub fn track_udp(&self, mut conn: UdpConn) -> UdpConn {
        self.udp.track(&mut conn.core.inner);
        conn
    }
}

impl Counters {
    // A delegate may return the carrier's original handle unchanged.
    fn track<T, P>(self: &Arc<Self>, inner: &mut ConnInner<T, P>) {
        if let ConnInner::Lazy(_, slot @ None) = inner {
            self.prepared.fetch_add(1, Relaxed);
            *slot = Some(self.clone());
        }
    }

    pub(super) fn start(&self) -> Attempt<'_> {
        self.started.fetch_add(1, Relaxed);
        Attempt {
            counters: self,
            result: &self.cancelled,
            since: Instant::now(),
        }
    }
}

pub(super) struct Attempt<'a> {
    counters: &'a Counters,
    result: &'a AtomicU64,
    since: Instant,
}

impl Attempt<'_> {
    pub(super) fn finish(mut self, result: &Result<()>) {
        self.result = match result {
            Ok(()) => &self.counters.established,
            Err(CoreError::Cancelled(_)) => &self.counters.cancelled,
            Err(_) => &self.counters.failed,
        };
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.counters
            .establish_us
            .fetch_add(self.since.elapsed().as_micros() as u64, Relaxed);
        self.result.fetch_add(1, Relaxed);
    }
}
