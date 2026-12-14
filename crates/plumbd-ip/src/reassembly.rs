//! Shared accounting for incomplete IP datagrams. Successful assemblies teach
//! the working set; expiry and malformed traffic cannot inflate its allowance.

use plumbd_core::queue::{Capacity, INITIAL_BYTES};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::{sync::watch, time::Instant};

pub(crate) const DEFAULT_BYTES: usize = 4 * INITIAL_BYTES;

#[derive(Clone)]
pub(crate) struct Limits(Arc<Shared>);

struct Shared {
    state: Mutex<State>,
    pressure: watch::Sender<()>,
}

struct State {
    used: usize,
    capacity: Capacity,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(DEFAULT_BYTES)
    }
}

impl Limits {
    pub fn new(initial: usize) -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                used: 0,
                capacity: Capacity::new(initial),
            }),
            pressure: watch::channel(()).0,
        }))
    }

    pub fn pressure(&self) -> watch::Receiver<()> {
        self.0.pressure.subscribe()
    }

    pub fn needs_headroom(&self, now: Instant) -> bool {
        let mut state = self.lock();
        let target = state.capacity.target(now);
        state.used > target - target / 4
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        #[expect(
            clippy::expect_used,
            reason = "only accounting runs under this lock; poisoning invalidates shared totals"
        )]
        self.0.state.lock().expect("reassembly accounting poisoned")
    }

    pub fn reserve(&self, bytes: usize, now: Instant) -> Option<Lease> {
        let mut lease = Lease {
            limits: self.clone(),
            bytes: 0,
        };
        lease.resize(bytes, now).then_some(lease)
    }
}

pub(crate) struct Lease {
    limits: Limits,
    bytes: usize,
}

impl Lease {
    pub fn resize(&mut self, bytes: usize, now: Instant) -> bool {
        self.resize_inner(bytes, now, true)
    }

    /// Resize without signalling global pressure on failure, used for
    /// speculative over-reservation that falls back to an exact size.
    pub fn try_resize(&mut self, bytes: usize, now: Instant) -> bool {
        self.resize_inner(bytes, now, false)
    }

    fn resize_inner(&mut self, bytes: usize, now: Instant, notify_pressure: bool) -> bool {
        if bytes == self.bytes {
            return true;
        }
        let mut state = self.limits.lock();
        debug_assert!(state.used >= self.bytes);
        let rest = state.used - self.bytes;
        let Some(total) = rest.checked_add(bytes) else {
            return false;
        };
        if bytes > self.bytes && total > state.capacity.target(now) {
            drop(state);
            if notify_pressure {
                self.limits.0.pressure.send_replace(());
            }
            return false;
        }
        state.used = total;
        self.bytes = bytes;
        true
    }

    pub fn complete(&self, now: Instant) {
        self.limits.lock().capacity.complete(self.bytes, now);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.bytes != 0 {
            let mut state = self.limits.lock();
            debug_assert!(state.used >= self.bytes);
            state.used -= self.bytes;
        }
    }
}
