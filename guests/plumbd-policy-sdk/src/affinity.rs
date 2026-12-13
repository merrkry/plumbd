use crate::{UdpAffinity, spawn_local};
use futures_util::{
    future::{AbortHandle, abortable},
    lock::Mutex,
};
use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    rc::Rc,
};

struct Entry<T> {
    slot: Rc<Slot<T>>,
    cleanup: AbortHandle,
}

impl<T> Drop for Entry<T> {
    fn drop(&mut self) {
        self.cleanup.abort();
    }
}

struct Slot<T> {
    value: OnceCell<Rc<T>>,
    initializing: Mutex<()>,
}

impl<T> Slot<T> {
    fn publish(&self, value: T) -> Rc<T> {
        self.value.get_or_init(|| Rc::new(value)).clone()
    }
}

/// Guest-local state for related UDP sessions. Each map is independent.
///
/// Share a map across handler calls. Use `get_or_insert_with` for synchronous
/// choices or `get_or_try_init` to coordinate asynchronous selection before
/// the first relay is prepared. The map doesn't force any routing decision.
///
/// Entries expire on affinity closure, including when a mapping outlives the
/// last session. Values already returned to a caller remain usable.
pub struct AffinityMap<T> {
    entries: Rc<RefCell<HashMap<u64, Entry<T>>>>,
}

impl<T> Default for AffinityMap<T> {
    fn default() -> Self {
        Self {
            entries: Rc::default(),
        }
    }
}

impl<T: 'static> AffinityMap<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// A pending initialization has no visible value yet.
    pub fn get(&self, affinity: &UdpAffinity) -> Option<Rc<T>> {
        self.entries
            .borrow()
            .get(&affinity.id())?
            .slot
            .value
            .get()
            .cloned()
    }

    /// The initializer runs without a map borrow. The first value published
    /// wins, including a synchronous insertion during async initialization.
    pub fn get_or_insert_with(&self, affinity: &UdpAffinity, init: impl FnOnce() -> T) -> Rc<T> {
        if let Some(value) = self.get(affinity) {
            return value;
        }
        let value = init();
        self.slot(affinity).publish(value)
    }

    /// Run one async initializer at a time for this affinity. Waiters reuse
    /// a successful result. On error or cancellation a waiter can try its
    /// own initializer. Recursively awaiting the same entry would deadlock.
    pub async fn get_or_try_init<E, F>(
        &self,
        affinity: &UdpAffinity,
        init: impl FnOnce() -> F,
    ) -> Result<Rc<T>, E>
    where
        F: Future<Output = Result<T, E>>,
    {
        let slot = self.slot(affinity);
        if let Some(value) = slot.value.get() {
            return Ok(value.clone());
        }
        let _guard = slot.initializing.lock().await;
        if let Some(value) = slot.value.get() {
            return Ok(value.clone());
        }
        Ok(slot.publish(init().await?))
    }

    fn slot(&self, affinity: &UdpAffinity) -> Rc<Slot<T>> {
        let id = affinity.id();
        let mut entries = self.entries.borrow_mut();
        if let Some(entry) = entries.get(&id) {
            return entry.slot.clone();
        }
        let observer = affinity.duplicate();
        let weak = Rc::downgrade(&self.entries);
        let (watch, cleanup) = abortable(async move {
            observer.closed().await;
            if let Some(entries) = weak.upgrade() {
                let retired = entries.borrow_mut().remove(&id);
                drop(retired);
            }
        });
        let slot = Rc::new(Slot {
            value: OnceCell::new(),
            initializing: Mutex::new(()),
        });
        entries.insert(
            id,
            Entry {
                slot: slot.clone(),
                cleanup,
            },
        );
        drop(entries);
        spawn_local(async move {
            let _ = watch.await;
        });
        slot
    }

    /// Forget a decision, for example after an outbound fails. Pending
    /// callers can finish but cannot populate a replacement entry.
    pub fn remove(&self, affinity: &UdpAffinity) -> Option<Rc<T>> {
        let retired = self.entries.borrow_mut().remove(&affinity.id())?;
        retired.slot.value.get().cloned()
    }
}
