//! Cooperative waits and timeouts on the monotonic clock.
use crate::{clocks::monotonic_clock, network::until_cancelled};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Elapsed;

impl std::fmt::Display for Elapsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("deadline elapsed")
    }
}

impl std::error::Error for Elapsed {}

/// Suspend the current task for at least `duration`.
pub async fn sleep(duration: Duration) {
    monotonic_clock::wait_for(u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)).await;
}

/// Drop the future after `duration`. Work ready on the same poll wins.
/// Blocking calls cannot be interrupted and completed writes are not rolled back.
pub async fn timeout<T>(duration: Duration, work: impl Future<Output = T>) -> Result<T, Elapsed> {
    let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
    let deadline = monotonic_clock::now().saturating_add(nanos);
    until_cancelled(work, || monotonic_clock::wait_until(deadline))
        .await
        .ok_or(Elapsed)
}

/// Like [`timeout`], with a deadline that can be shared across operations.
pub async fn timeout_at<T>(deadline: Instant, work: impl Future<Output = T>) -> Result<T, Elapsed> {
    timeout(deadline.saturating_duration_since(Instant::now()), work).await
}
