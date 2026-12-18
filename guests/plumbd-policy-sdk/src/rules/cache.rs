use std::{
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};

const SETS: usize = 128;

/// Two-way set-associative table per immutable set (256 entries, lazily
/// allocated on first lookup). A collision can only evict the least-recently
/// used way in that set, and we always check the entire original key on a hit.
#[derive(Default)]
pub(super) struct Cache<const N: usize>(Mutex<Vec<Set<N>>>);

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

// The most recently used entry is always first.
#[derive(Clone)]
struct Set<const N: usize>([Entry<N>; 2]);

impl<const N: usize> Set<N> {
    const EMPTY: Self = Self(
        [const {
            Entry {
                key: [0; N],
                len: 0,
                result: None,
            }
        }; 2],
    );

    fn get(&mut self, key: &[u8]) -> Option<bool> {
        let way = self.0.iter().position(|entry| {
            entry.result.is_some() && &entry.key[..usize::from(entry.len)] == key
        })?;
        self.0.swap(0, way);
        self.0[0].result
    }
}

fn set_index(key: &[u8]) -> usize {
    let mut hash = key.iter().fold(0x811c9dc5_u32, |hash, &byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
    });
    // Avalanche the final bytes so sequential IPv4 addresses spread across sets.
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x7feb352d);
    hash ^= hash >> 15;
    (hash as usize) & (SETS - 1)
}

impl<const N: usize> Cache<N> {
    fn sets(&self) -> MutexGuard<'_, Vec<Set<N>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn lookup(&self, key: &[u8], query: impl FnOnce() -> bool) -> bool {
        const { assert!(N <= u8::MAX as usize) }
        if key.len() > N {
            return query();
        }

        let index = set_index(key);
        let mut sets = self.sets();
        if sets.is_empty() {
            sets.resize(SETS, Set::EMPTY);
        }
        if let Some(result) = sets[index].get(key) {
            return result;
        }
        drop(sets);

        let result = query();
        let mut sets = self.sets();
        let set = &mut sets[index];
        // Another lookup may have filled the same key during the host call.
        if set.get(key).is_none() {
            set.0.swap(0, 1);
            let entry = &mut set.0[0];
            entry.key[..key.len()].copy_from_slice(key);
            entry.len = key.len() as u8;
            entry.result = Some(result);
        }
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
    fn two_way_lru_retains_colliding_pair_and_evicts_oldest() {
        let colliding: Vec<_> = (0u32..)
            .map(u32::to_be_bytes)
            .filter(|key| set_index(key) == set_index(&[0; 4]))
            .take(3)
            .collect();
        let cache = Cache::<4>::default();
        assert!(cache.lookup(&colliding[0], || true));
        assert!(!cache.lookup(&colliding[1], || false));
        // Both colliding keys remain cached in the two ways.
        assert!(cache.lookup(&colliding[0], || panic!("way 0 evicted")));
        assert!(!cache.lookup(&colliding[1], || panic!("way 1 evicted")));
        // Refresh key 0 so key 1 is least-recently used and gets evicted by key 2.
        assert!(cache.lookup(&colliding[0], || panic!("way 0 evicted")));
        assert!(cache.lookup(&colliding[2], || true));
        assert!(cache.lookup(&colliding[0], || panic!("MRU key evicted")));
        let mut misses = 0;
        assert!(!cache.lookup(&colliding[1], || {
            misses += 1;
            false
        }));
        assert_eq!(misses, 1);
    }

    #[test]
    fn distinct_keys_always_query_the_host_even_when_sets_fill() {
        let cache = Cache::<4>::default();
        let mut calls = 0;
        let total = SETS * 2 + 1;
        for i in 0..total {
            cache.lookup(&(i as u32).to_be_bytes(), || {
                calls += 1;
                true
            });
        }
        assert_eq!(calls, total);
        assert!(cache.lookup(b"abcd", || true));
        assert!(!cache.lookup(b"abcde", || false));
    }
}
