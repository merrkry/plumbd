//! Cooperative timers using the WASI monotonic clock.
use crate::{bindings::wasi::clocks::monotonic_clock, network::until_cancelled};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Elapsed;

impl std::fmt::Display for Elapsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("deadline elapsed")
    }
}

impl std::error::Error for Elapsed {}

/// Time since the monotonic clock's unspecified origin.
pub fn now() -> Duration {
    Duration::from_nanos(monotonic_clock::now())
}

pub async fn sleep_until(deadline: Duration) {
    monotonic_clock::wait_until(u64::try_from(deadline.as_nanos()).unwrap_or(u64::MAX)).await;
}

pub async fn sleep(duration: Duration) {
    sleep_until(now().saturating_add(duration)).await;
}

/// Drop the future on expiry. Work ready on the same poll wins.
/// Blocking calls cannot be interrupted and completed writes are not rolled back.
pub async fn timeout_at<T>(
    deadline: Duration,
    work: impl Future<Output = T>,
) -> Result<T, Elapsed> {
    until_cancelled(work, sleep_until(deadline))
        .await
        .ok_or(Elapsed)
}

pub async fn timeout<T>(duration: Duration, work: impl Future<Output = T>) -> Result<T, Elapsed> {
    timeout_at(now().saturating_add(duration), work).await
}
