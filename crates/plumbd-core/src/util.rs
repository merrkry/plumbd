use ahash::AHashMap;
use std::{collections::BTreeSet, hash::Hash, pin::Pin};
use tokio::time::{Instant, Sleep};

/// Wait for a deadline, remaining pending when none is scheduled.
pub async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        // A ready-first select can spend its entire cooperative budget in
        // the work branch on every poll. Always allow the timer to run.
        Some(at) => tokio::task::unconstrained(tokio::time::sleep_until(at)).await,
        None => std::future::pending().await,
    }
}

/// One reusable timer for a select loop. Losing a select keeps the timer
/// registered. Waiting with no deadline disarms it without freeing the slot.
#[derive(Default)]
pub struct DeadlineTimer(Pin<Box<Option<Sleep>>>);

impl DeadlineTimer {
    pub async fn wait(&mut self, deadline: Option<Instant>) {
        let mut slot = self.0.as_mut();
        let Some(at) = deadline else {
            slot.set(None);
            return std::future::pending().await;
        };
        if slot.is_none() {
            slot.set(Some(tokio::time::sleep_until(at)));
        }
        let Some(mut timer) = slot.as_pin_mut() else {
            unreachable!()
        };
        if timer.deadline() != at {
            timer.as_mut().reset(at);
        }
        tokio::task::unconstrained(timer).await;
    }
}

/// Hash map with O(log N) touch and O(expired) eviction ordered by expiry time.
pub struct ExpiringTable<K, V> {
    entries: AHashMap<K, (V, Instant, u64)>,
    order: BTreeSet<(Instant, u64, K)>,
    next_seq: u64,
}

impl<K, V> Default for ExpiringTable<K, V>
where
    K: Eq + Hash + Ord + Clone,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> ExpiringTable<K, V>
where
    K: Eq + Hash + Ord + Clone,
{
    pub fn new() -> Self {
        Self {
            entries: AHashMap::new(),
            order: BTreeSet::new(),
            next_seq: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn insert(&mut self, key: K, value: V, expires_at: Instant) -> Option<V> {
        let prev = self.remove(&key);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let inserted = self.order.insert((expires_at, seq, key.clone()));
        debug_assert!(inserted);
        self.entries.insert(key, (value, expires_at, seq));
        debug_assert_eq!(self.entries.len(), self.order.len());
        prev
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key).map(|(v, _, _)| v)
    }

    pub fn get_and_touch(&mut self, key: &K, expires_at: Instant) -> Option<&mut V> {
        self.get_and_touch_with(key, |_| expires_at)
    }

    /// Renew an entry using its own lifetime, even after the default for new entries changes.
    pub fn get_and_touch_with(
        &mut self,
        key: &K,
        expiry: impl FnOnce(&V) -> Instant,
    ) -> Option<&mut V> {
        let (value, old_exp, old_seq) = self.entries.get_mut(key)?;
        let expires_at = expiry(value);
        let removed = self.order.remove(&(*old_exp, *old_seq, key.clone()));
        debug_assert!(removed);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        *old_exp = expires_at;
        *old_seq = seq;
        let inserted = self.order.insert((expires_at, seq, key.clone()));
        debug_assert!(inserted);
        Some(value)
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let (value, exp, seq) = self.entries.remove(key)?;
        let removed = self.order.remove(&(exp, seq, key.clone()));
        debug_assert!(removed);
        Some(value)
    }

    pub fn drain_all(&mut self) -> Vec<(K, V)> {
        self.order.clear();
        self.entries
            .drain()
            .map(|(key, (value, _, _))| (key, value))
            .collect()
    }

    pub fn evict_expired(&mut self, now: Instant) -> Vec<(K, V)> {
        let mut evicted = Vec::new();
        while self.next_expiry().is_some_and(|exp| exp <= now) {
            if let Some(entry) = self.evict_oldest() {
                evicted.push(entry);
            }
        }
        evicted
    }

    pub fn evict_oldest(&mut self) -> Option<(K, V)> {
        let (_, _, key) = self.order.pop_first()?;
        let entry = self.entries.remove(&key);
        debug_assert!(entry.is_some());
        let (value, _, _) = entry?;
        Some((key, value))
    }

    pub fn next_expiry(&self) -> Option<Instant> {
        self.order.first().map(|(exp, _, _)| *exp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn timer_follows_replaced_and_cleared_deadlines_across_selects() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut timer = DeadlineTimer::default();
        assert!(timer.wait(Some(at(1))).now_or_never().is_none());
        assert!(timer.wait(Some(at(4))).now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(timer.wait(Some(at(4))).now_or_never().is_none());
        timer.wait(Some(at(3))).await;
        assert_eq!(Instant::now(), at(3));
        assert!(timer.wait(Some(at(4))).now_or_never().is_none());
        assert!(timer.wait(None).now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(timer.wait(None).now_or_never().is_none());
        timer.wait(Some(at(6))).await;
        assert_eq!(Instant::now(), at(6));
    }

    #[tokio::test(start_paused = true)]
    async fn expiring_table_evicts_in_order_and_respects_touch() {
        let mut table = ExpiringTable::new();
        let t0 = Instant::now();
        table.insert("a", 1, t0 + Duration::from_secs(5));
        table.insert("b", 2, t0 + Duration::from_secs(10));

        assert_eq!(
            table.get_and_touch(&"a", t0 + Duration::from_secs(15)),
            Some(&mut 1)
        );
        assert_eq!(table.next_expiry(), Some(t0 + Duration::from_secs(10)));

        let expired = table.evict_expired(t0 + Duration::from_secs(10));
        assert_eq!(expired, vec![("b", 2)]);
        assert_eq!(table.len(), 1);
    }
}
