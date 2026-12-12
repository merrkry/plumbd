use std::{
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};

const SLOTS: usize = 64;

/// One direct-mapped table per immutable set. A collision can only evict an
/// entry, since we check the entire original key before reusing a result.
#[derive(Default)]
pub(super) struct Cache<const N: usize>(Mutex<Vec<Entry<N>>>);

// Debug output for a rule set must not reveal previously queried names or IPs.
impl<const N: usize> fmt::Debug for Cache<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache").finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Entry<const N: usize> {
    key: [u8; N],
    len: u8,
    result: Option<bool>,
}

impl<const N: usize> Cache<N> {
    fn slots(&self) -> MutexGuard<'_, Vec<Entry<N>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn lookup(&self, key: &[u8], query: impl FnOnce() -> bool) -> bool {
        const { assert!(N <= u8::MAX as usize) }
        if key.len() > N {
            return query();
        }

        // Use the high bits of FNV-1a to spread short keys across the table.
        let hash = key.iter().fold(0x811c9dc5_u32, |hash, &byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
        });
        let index = (hash >> (u32::BITS - SLOTS.ilog2())) as usize;
        let mut slots = self.slots();
        if slots.is_empty() {
            slots.resize(
                SLOTS,
                Entry {
                    key: [0; N],
                    len: 0,
                    result: None,
                },
            );
        }
        let entry = &slots[index];
        if let Some(result) = entry.result
            && &entry.key[..usize::from(entry.len)] == key
        {
            return result;
        }
        drop(slots);

        let result = query();
        let mut slots = self.slots();
        let entry = &mut slots[index];
        entry.key[..key.len()].copy_from_slice(key);
        entry.len = key.len() as u8;
        entry.result = Some(result);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_queries_skip_the_host_for_both_results() {
        for answer in [false, true] {
            let cache = Cache::<16>::default();
            assert_eq!(cache.lookup(b"example.org", || answer), answer);
            assert_eq!(
                cache.lookup(b"example.org", || panic!("cache miss")),
                answer
            );
        }
    }

    #[test]
    fn distinct_keys_always_query_the_host_even_when_slots_collide() {
        let cache = Cache::<4>::default();
        let mut calls = 0;
        for i in 0..=SLOTS {
            cache.lookup(&(i as u32).to_be_bytes(), || {
                calls += 1;
                true
            });
        }
        assert_eq!(calls, SLOTS + 1);
        assert!(cache.lookup(b"abcd", || true));
        assert!(!cache.lookup(b"abcde", || false));
    }
}
