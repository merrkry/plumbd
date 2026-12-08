//! RFC 6479 sliding-window UDP packet replay filter and bounded TCP salt replay filter.

/// Packet ID upper bound (`u64::MAX - 8192`). Packets at or above this limit are rejected.
pub(crate) const PACKET_LIMIT: u64 = u64::MAX - (1 << 13);

const WINDOW_BITS: u64 = 2048;
const RING_WORDS: usize = 64;
const RING_MASK: usize = RING_WORDS - 1;

/// RFC 6479 2048-bit sliding-window replay filter with 64-word ring so the highest
/// active word never aliases the lowest in-window word.
pub(crate) struct PacketWindowFilter {
    initialized: bool,
    last: u64,
    bitmap: [u64; RING_WORDS],
}

impl PacketWindowFilter {
    pub(crate) fn new() -> Self {
        Self {
            initialized: false,
            last: 0,
            bitmap: [0u64; RING_WORDS],
        }
    }

    /// Check whether `packet_id` is unseen and within the sliding window, recording
    /// it on success. Returns `false` for duplicates, too-old IDs, or `>= PACKET_LIMIT`.
    pub(crate) fn check_and_record(&mut self, packet_id: u64) -> bool {
        if packet_id >= PACKET_LIMIT {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.last = packet_id;
            let word = (packet_id >> 6) as usize & RING_MASK;
            let bit = 1u64 << (packet_id & 63);
            self.bitmap[word] = bit;
            return true;
        }

        if packet_id > self.last {
            let old_block = self.last >> 6;
            let new_block = packet_id >> 6;
            let diff = new_block - old_block;
            if diff >= RING_WORDS as u64 {
                self.bitmap = [0u64; RING_WORDS];
            } else {
                for step in 1..=diff {
                    let idx = ((old_block + step) as usize) & RING_MASK;
                    self.bitmap[idx] = 0;
                }
            }
            self.last = packet_id;
            let word = (new_block as usize) & RING_MASK;
            self.bitmap[word] |= 1u64 << (packet_id & 63);
            return true;
        }

        if self.last - packet_id >= WINDOW_BITS {
            return false;
        }
        let word = ((packet_id >> 6) as usize) & RING_MASK;
        let bit = 1u64 << (packet_id & 63);
        if (self.bitmap[word] & bit) != 0 {
            return false;
        }
        self.bitmap[word] |= bit;
        true
    }
}

#[cfg(feature = "inbound")]
pub(crate) mod salt {
    use ahash::AHashSet;
    use parking_lot::Mutex;
    use std::time::{Duration, Instant};

    /// Rotation interval (`>= 60s`, matching the ±30s SIP022 timestamp window).
    const ROTATE_INTERVAL: Duration = Duration::from_secs(65);
    /// Upper bound per generation to prevent unbounded memory under salt-flood DoS.
    /// When reached before `ROTATE_INTERVAL`, new salts fail closed rather than
    /// rotating early and weakening replay protection within the ±30s window.
    const MAX_ENTRIES_PER_GEN: usize = 131_072;

    #[derive(Clone, PartialEq, Eq, Hash)]
    struct SaltBytes {
        bytes: [u8; 32],
        len: u8,
    }

    impl SaltBytes {
        fn new(slice: &[u8]) -> Self {
            let mut bytes = [0u8; 32];
            let len = slice.len().min(32);
            bytes[..len].copy_from_slice(&slice[..len]);
            Self {
                bytes,
                len: len as u8,
            }
        }
    }

    struct State {
        rotated_at: Instant,
        current: AHashSet<SaltBytes>,
        previous: AHashSet<SaltBytes>,
    }

    /// Two-generation ping-pong salt replay filter covering at least 65 seconds.
    pub(crate) struct SaltFilter {
        state: Mutex<State>,
    }

    impl SaltFilter {
        pub(crate) fn new() -> Self {
            Self {
                state: Mutex::new(State {
                    rotated_at: Instant::now(),
                    current: AHashSet::new(),
                    previous: AHashSet::new(),
                }),
            }
        }

        /// Returns `true` if `salt` has not been seen in the current or previous window.
        pub(crate) fn check_and_insert(&self, salt: &[u8]) -> bool {
            let key = SaltBytes::new(salt);
            let mut state = self.state.lock();
            let now = Instant::now();
            if now.duration_since(state.rotated_at) >= ROTATE_INTERVAL {
                state.previous = std::mem::take(&mut state.current);
                state.rotated_at = now;
            }
            if state.current.contains(&key) || state.previous.contains(&key) {
                return false;
            }
            if state.current.len() >= MAX_ENTRIES_PER_GEN {
                return false;
            }
            state.current.insert(key);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_handles_zero_reordering_duplicates_and_limit() {
        let mut filter = PacketWindowFilter::new();
        assert!(filter.check_and_record(0));
        assert!(!filter.check_and_record(0));
        assert!(filter.check_and_record(10));
        assert!(filter.check_and_record(5));
        assert!(!filter.check_and_record(5));
        assert!(filter.check_and_record(3000));
        assert!(!filter.check_and_record(952)); // 3000 - 952 = 2048 >= WINDOW_BITS
        assert!(filter.check_and_record(953)); // 3000 - 953 = 2047 < WINDOW_BITS
        assert!(!filter.check_and_record(953));
        assert!(!filter.check_and_record(PACKET_LIMIT));
        assert!(!filter.check_and_record(u64::MAX));
    }
}
