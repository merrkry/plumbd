//! Reusable initialized blocks shared by payload and packet producers.

use bytes::Bytes;
use crossbeam_queue::ArrayQueue;
use std::sync::Arc;

const MIN_CLASS: u32 = 8;
const SIZE_CLASSES: [usize; 11] = [
    256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 65600, 131072,
];
const CLASSES: usize = SIZE_CLASSES.len();
const MAX_POOLED: usize = SIZE_CLASSES[CLASSES - 1];
const CACHED_PER_CLASS: usize = 32;

fn class_for(length: usize) -> Option<(usize, usize)> {
    if length <= 65536 {
        let capacity = length.max(256).next_power_of_two();
        let index = (capacity.trailing_zeros() - MIN_CLASS) as usize;
        debug_assert_eq!(SIZE_CLASSES[index], capacity);
        Some((index, capacity))
    } else if length <= 65600 {
        Some((9, 65600))
    } else if length <= MAX_POOLED {
        Some((10, MAX_POOLED))
    } else {
        None
    }
}

/// Free blocks are a bounded cache, never an admission limit for live data.
#[derive(Clone)]
pub struct Pool(Arc<[ArrayQueue<Vec<u8>>; CLASSES]>);

impl Default for Pool {
    fn default() -> Self {
        Self(Arc::new(std::array::from_fn(|_| {
            ArrayQueue::new(CACHED_PER_CLASS)
        })))
    }
}

pub struct Lease {
    bytes: Vec<u8>,
    len: usize,
    pool: Pool,
    class: usize,
}

impl AsRef<[u8]> for Lease {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.pool.0[self.class].push(std::mem::take(&mut self.bytes));
    }
}

impl AsMut<[u8]> for Lease {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}

impl Lease {
    /// Backing size class capacity of this lease.
    pub fn capacity(&self) -> usize {
        SIZE_CLASSES[self.class]
    }

    /// Publish initialized bytes. Unpublished capacity remains private to the owner.
    pub fn freeze(mut self, length: usize) -> Bytes {
        assert!(length <= self.len);
        self.len = length;
        Bytes::from_owner(self)
    }

    /// Avoid pinning a large receive allocation for a short message.
    pub fn publish(self, length: usize) -> Bytes {
        if length < self.len / 4 {
            self.pool.copy(&self.bytes[..length])
        } else {
            self.freeze(length)
        }
    }
}

impl Pool {
    pub fn shared() -> Self {
        thread_local! { static POOL: Pool = Pool::default(); }
        POOL.with(Clone::clone)
    }

    pub fn copy(&self, src: &[u8]) -> Bytes {
        if src.is_empty() {
            return Bytes::new();
        }
        let Some((index, capacity)) = class_for(src.len()) else {
            return Bytes::copy_from_slice(src);
        };
        let mut bytes = match self.0[index].pop() {
            Some(bytes) => bytes,
            None => Vec::with_capacity(capacity),
        };
        if bytes.len() >= src.len() {
            bytes[..src.len()].copy_from_slice(src);
        } else {
            let initialized = bytes.len();
            bytes[..initialized].copy_from_slice(&src[..initialized]);
            bytes.extend_from_slice(&src[initialized..]);
        }
        Lease {
            bytes,
            len: src.len(),
            pool: self.clone(),
            class: index,
        }
        .freeze(src.len())
    }

    pub fn fill(&self, length: usize, fill: impl FnOnce(&mut [u8])) -> Bytes {
        self.encode(length, fill).1
    }

    pub fn acquire(&self, length: usize) -> Lease {
        #[expect(
            clippy::expect_used,
            reason = "all callers request at most a maximum IP frame plus headers (131072 bytes)"
        )]
        let (index, capacity) = class_for(length).expect("pooled lease length <= 131072");
        let class = &self.0[index];
        let mut bytes = match class.pop() {
            Some(bytes) => bytes,
            None => Vec::with_capacity(capacity),
        };
        if bytes.len() < length {
            bytes.resize(length, 0);
        }
        Lease {
            bytes,
            len: length,
            pool: self.clone(),
            class: index,
        }
    }

    pub fn encode<R>(&self, length: usize, fill: impl FnOnce(&mut [u8]) -> R) -> (R, Bytes) {
        let mut lease = self.acquire(length);
        let result = fill(lease.as_mut());
        (result, lease.freeze(length))
    }

    pub fn trim(&self) {
        for class in self.0.iter() {
            while class.pop().is_some() {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_reuses_storage_only_after_last_view_is_dropped() {
        let pool = Pool::default();
        let bytes = pool.copy(&[7; 1000]);
        let view = bytes.slice(123..456);
        let ptr = bytes.as_ptr();
        drop(bytes);
        assert!(pool.0.iter().all(ArrayQueue::is_empty));
        assert_eq!(view, [7; 333][..]);
        drop(view);
        let reused = pool.copy(&[9; 1000]);
        assert_eq!(reused.as_ptr(), ptr);
        assert_eq!(reused, [9; 1000][..]);
        drop(reused);
        pool.trim();
        assert!(pool.0.iter().all(ArrayQueue::is_empty));
    }

    #[test]
    fn pool_tight_virtio_class_oversized_copy_and_high_water_reuse() {
        let pool = Pool::default();
        let virtio = pool.acquire(65585);
        assert_eq!(virtio.as_ref().len(), 65585);
        assert_eq!(virtio.bytes.capacity(), 65600);
        drop(virtio);

        let oversized = vec![0x5Au8; MAX_POOLED + 17];
        let copied = pool.copy(&oversized);
        assert_eq!(copied.as_ref(), oversized.as_slice());

        let mut lease = pool.acquire(512);
        let ptr = lease.as_ref().as_ptr();
        lease.as_mut().fill(0xAB);
        drop(lease);

        let smaller = pool.acquire(300);
        assert_eq!(smaller.as_ref().len(), 300);
        assert_eq!(smaller.as_ref().as_ptr(), ptr);
        drop(smaller);

        let regrown = pool.acquire(512);
        assert_eq!(regrown.as_ref().as_ptr(), ptr);
        assert!(regrown.as_ref()[300..512].iter().all(|&byte| byte == 0xAB));
    }
}
