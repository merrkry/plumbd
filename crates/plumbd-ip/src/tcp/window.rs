use super::storage::Counters;
use plumbd_core::queue;
use std::{sync::atomic::Ordering, time::Duration};
use tokio::time::Instant;

// A 1 Gbit/s path at 100 ms needs about 12 MiB in flight.
pub(super) const WINDOW_SHIFT: u8 = 8;
const MAX_WINDOW: usize = (u16::MAX as usize) << WINDOW_SHIFT;

pub(super) struct Window {
    since: Instant,
    completed: usize,
}

impl Window {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            since: now,
            completed: 0,
        }
    }

    // Only application reads (RX) and peer acknowledgments (TX) count
    // towards the measured rate. Return whether a writer can make progress.
    pub(super) fn update(&mut self, now: Instant, rtt: Duration, counters: &Counters) -> bool {
        let released = if counters.released.load(Ordering::Relaxed) != 0 {
            counters.released.swap(0, Ordering::AcqRel)
        } else {
            0
        };
        let elapsed = now.saturating_duration_since(self.since);
        let interval = rtt.max(queue::FEEDBACK_INTERVAL);
        if elapsed < interval && released == 0 {
            return false;
        }
        let current = counters.target.load(Ordering::Relaxed);
        let mut target = current;
        if elapsed >= interval {
            // Reserve room for the next flight while the current one is in transit.
            let horizon = rtt.saturating_mul(2).max(queue::TARGET_DELAY);
            let sample =
                (self.completed as u128).saturating_mul(horizon.as_nanos()) / elapsed.as_nanos();
            let periods = (elapsed.as_nanos() / interval.as_nanos()).min(usize::BITS as u128 - 1);
            target = usize::try_from(sample)
                .unwrap_or(usize::MAX)
                .max(current >> periods);
            self.since = now;
            self.completed = 0;
        }

        self.completed = self.completed.saturating_add(released);
        // During slow start the bytes already delivered this RTT are a
        // lower bound on the next sample, even before the interval ends.
        if rtt >= queue::FEEDBACK_INTERVAL {
            target = target.max(self.completed.saturating_mul(2));
        }
        let target = target.clamp(queue::INITIAL_BYTES, MAX_WINDOW);
        if target != current {
            counters.target.store(target, Ordering::Release);
        }
        released != 0 || target > current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use queue::INITIAL_BYTES;

    #[test]
    fn only_delivery_opens_the_window_and_idle_rounds_release_it() {
        let now = Instant::now();
        let rtt = Duration::from_millis(100);
        let counters = Counters::new(INITIAL_BYTES);
        let mut window = Window::new(now);
        let target = || counters.target.load(Ordering::Relaxed);

        counters.outstanding.store(INITIAL_BYTES, Ordering::Relaxed);
        assert!(!window.update(now + rtt, rtt, &counters));
        assert_eq!(target(), INITIAL_BYTES);

        // A flight completed in two bursts can open the window before the
        // next ACK round. A second poll must not count those bytes twice.
        for i in [1, 2] {
            counters
                .outstanding
                .fetch_sub(INITIAL_BYTES / 2, Ordering::Relaxed);
            counters
                .released
                .fetch_add(INITIAL_BYTES / 2, Ordering::Release);
            let at = now + rtt + rtt / 4 * i;
            assert!(window.update(at, rtt, &counters));
            assert!(!window.update(at, rtt, &counters));
            assert_eq!(target(), i as usize * INITIAL_BYTES);
        }
        assert!(!window.update(now + rtt * 2, rtt, &counters));
        assert_eq!(target(), 2 * INITIAL_BYTES);
        assert!(!window.update(now + rtt * 3, rtt, &counters));
        assert_eq!(target(), INITIAL_BYTES);
    }

    #[test]
    fn window_fits_the_advertised_scale_and_decays_after_a_pause() {
        let now = Instant::now();
        let rtt = Duration::from_millis(50);
        let counters = Counters::new(INITIAL_BYTES);
        let mut window = Window::new(now);
        for i in 0..10 {
            let bytes = counters.target.load(Ordering::Relaxed);
            counters.released.store(bytes, Ordering::Release);
            assert!(window.update(now + rtt * i, rtt, &counters));
        }
        assert_eq!(counters.target.load(Ordering::Relaxed), MAX_WINDOW);
        assert!(!window.update(now + rtt * 1000, rtt, &counters));
        assert_eq!(counters.target.load(Ordering::Relaxed), INITIAL_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn without_an_rtt_sample_use_local_queue_feedback() {
        let now = Instant::now();
        let counters = Counters::new(INITIAL_BYTES);
        let mut window = Window::new(now);
        let mut local = queue::Capacity::new(INITIAL_BYTES);
        let bytes = 8 * 1024 * 1024;
        local.complete(bytes, now);
        counters.released.store(bytes, Ordering::Release);
        assert!(window.update(now, Duration::ZERO, &counters));
        assert_eq!(counters.target.load(Ordering::Relaxed), INITIAL_BYTES);
        let next = now + queue::FEEDBACK_INTERVAL;
        // A larger target alone must wake a blocked writer.
        assert!(window.update(next, Duration::ZERO, &counters));
        assert_eq!(counters.target.load(Ordering::Relaxed), local.target(next));
    }
}
