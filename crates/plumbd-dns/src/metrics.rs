use crate::{DnsError, Result};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Counts DNS questions, including each family of a hostname lookup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsMetrics {
    pub queries: u64,
    /// Includes cached failures and hits after waiting for capacity.
    pub cache_hits: u64,
    pub inflight_joins: u64,
    /// Transport attempts including connection acquisition, retries and TCP fallback.
    pub upstream_attempts: u64,
    /// Timeout results returned to callers, including shared and cached failures.
    pub timeouts: u64,
}

#[derive(Default)]
pub struct DnsCounters {
    pub(crate) queries: AtomicU64,
    pub(crate) cache_hits: AtomicU64,
    pub(crate) inflight_joins: AtomicU64,
    pub(crate) upstream_attempts: AtomicU64,
    timeouts: AtomicU64,
}

impl DnsCounters {
    pub fn snapshot(&self) -> DnsMetrics {
        DnsMetrics {
            queries: self.queries.load(Relaxed),
            cache_hits: self.cache_hits.load(Relaxed),
            inflight_joins: self.inflight_joins.load(Relaxed),
            upstream_attempts: self.upstream_attempts.load(Relaxed),
            timeouts: self.timeouts.load(Relaxed),
        }
    }

    pub(crate) fn result<T>(&self, result: Result<T>) -> Result<T> {
        if matches!(result, Err(DnsError::Timeout)) {
            self.timeouts.fetch_add(1, Relaxed);
        }
        result
    }
}
