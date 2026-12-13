use crate::{UdpAffinity, spawn_local};
use futures_util::future::{AbortHandle, abortable};
use std::{cell::RefCell, collections::HashMap, rc::Rc};

struct Entry<T> {
    value: Rc<T>,
    cleanup: AbortHandle,
}

impl<T> Drop for Entry<T> {
    fn drop(&mut self) {
        self.cleanup.abort();
    }
}

/// Guest-local state for related UDP sessions. Each map is independent.
///
/// Share a map across handler calls. Choose an outbound synchronously before
/// the first await so concurrent calls see the same choice even while the
/// first relay is being prepared. For asynchronous selection, store a shared
/// future or another pending value. The map doesn't force any routing decision.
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

    pub fn get(&self, affinity: &UdpAffinity) -> Option<Rc<T>> {
        self.entries
            .borrow()
            .get(&affinity.id())
            .map(|e| e.value.clone())
    }

    /// The initializer runs without a map borrow. If it inserts a value
    /// recursively, that earlier insertion wins.
    pub fn get_or_insert_with(&self, affinity: &UdpAffinity, init: impl FnOnce() -> T) -> Rc<T> {
        if let Some(value) = self.get(affinity) {
            return value;
        }
        let value = Rc::new(init());
        let id = affinity.id();
        let mut entries = self.entries.borrow_mut();
        let slot = match entries.entry(id) {
            std::collections::hash_map::Entry::Occupied(e) => return e.get().value.clone(),
            std::collections::hash_map::Entry::Vacant(slot) => slot,
        };
        let observer = affinity.duplicate();
        let weak = Rc::downgrade(&self.entries);
        let (watch, cleanup) = abortable(async move {
            observer.closed().await;
            if let Some(entries) = weak.upgrade() {
                let retired = entries.borrow_mut().remove(&id);
                drop(retired);
            }
        });
        slot.insert(Entry {
            value: value.clone(),
            cleanup,
        });
        drop(entries);
        spawn_local(async move {
            let _ = watch.await;
        });
        value
    }

    /// Forget a decision, for example after an outbound fails.
    pub fn remove(&self, affinity: &UdpAffinity) -> Option<Rc<T>> {
        let retired = self.entries.borrow_mut().remove(&affinity.id())?;
        Some(retired.value.clone())
    }
}
