//! Reusable initialized blocks shared by payload and packet producers.

use bytes::{Bytes, BytesMut};
use crossbeam_queue::ArrayQueue;
use std::{
    cell::RefCell,
    fmt,
    ops::Range,
    sync::{Arc, LazyLock},
};

// (block bytes, cached blocks). Keep 2 KiB for non-packet payloads just
// above the Ethernet class. The hot classes absorb several 64-packet bursts.
// Large receive buffers are reused across reads, so one batch suffices.
const CLASSES: [(usize, usize); 11] = [
    (256, 256),
    (512, 256),
    (1024, 256),
    (1536, 512), // MTU 1500 rounded up to 64 bytes.
    (2048, 128),
    (4096, 128),
    (9216, 256), // MTU 9000 rounded up to 1 KiB.
    (16384, 64),
    (32768, 32),
    (65600, 64), // IPv6 header + 65535 payload + 10 virtio bytes, rounded to 64.
    (131072, 32),
];

#[inline]
fn class_for(length: usize) -> Option<(usize, usize)> {
    let index = CLASSES.partition_point(|&(capacity, _)| capacity < length);
    CLASSES.get(index).map(|&(capacity, _)| (index, capacity))
}

/// Free blocks are a bounded cache, never an admission limit for live data.
#[derive(Clone)]
pub struct Pool(Arc<[ArrayQueue<Vec<u8>>; CLASSES.len()]>);

impl Default for Pool {
    fn default() -> Self {
        Self(Arc::new(std::array::from_fn(|index| {
            ArrayQueue::new(CLASSES[index].1)
        })))
    }
}

pub struct Lease {
    bytes: Vec<u8>,
    pool: Pool,
    start: u32,
    end: u32,
    class: u8,
}

impl AsRef<[u8]> for Lease {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[self.start as usize..self.end as usize]
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.bytes.is_empty() {
            let _ = self.pool.0[usize::from(self.class)].push(std::mem::take(&mut self.bytes));
        }
    }
}

impl AsMut<[u8]> for Lease {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.start as usize..self.end as usize]
    }
}

impl Lease {
    /// Backing size class capacity of this lease.
    pub fn capacity(&self) -> usize {
        CLASSES[usize::from(self.class)].0
    }

    /// Keep a subrange without copying. Capacity still describes the full
    /// allocation, including bytes outside the view.
    pub fn retain_range(&mut self, range: Range<usize>) {
        assert!(range.start <= range.end && range.end <= self.as_ref().len());
        self.end = self.start + range.end as u32;
        self.start += range.start as u32;
    }

    pub fn freeze(mut self, length: usize) -> Bytes {
        self.retain_range(0..length);
        Bytes::from_owner(self)
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("len", &self.as_ref().len())
            .field("capacity", &self.capacity())
            .finish()
    }
}

impl Pool {
    /// Retained bytes to reserve before acquiring a block of this length.
    pub fn allocation_size(length: usize) -> usize {
        #[expect(clippy::expect_used, reason = "same size limit as acquire")]
        class_for(length)
            .expect("length exceeds largest pooled block")
            .1
    }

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
            pool: self.clone(),
            start: 0,
            end: src.len() as u32,
            class: index as u8,
        }
        .freeze(src.len())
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
            pool: self.clone(),
            start: 0,
            end: length as u32,
            class: index as u8,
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

/// Writable packet storage for codecs that consume and return a `BytesMut`.
/// The original capacity includes any prefix removed during decoding.
#[derive(Debug)]
pub struct PacketBuffer {
    bytes: BytesMut,
    original: usize,
}

// Keep the common ACK, Ethernet and jumbo sizes separate. A tunnel can
// release packets on a different worker from the one reading its socket.
// Exchange whole batches to keep synchronization off the per-packet path.
const PACKET_SIZES: [usize; 3] = [256, 1536, 9088];
const LOCAL_PACKETS: usize = 32;
type Spares = Vec<BytesMut>;
thread_local! {
    static LOCAL: RefCell<[Spares; PACKET_SIZES.len()]> =
        const { RefCell::new([const { Vec::new() }; PACKET_SIZES.len()]) };
}
static SHARED: LazyLock<[ArrayQueue<Spares>; PACKET_SIZES.len()]> =
    LazyLock::new(|| std::array::from_fn(|_| ArrayQueue::new(4)));

impl PacketBuffer {
    /// Copy an input packet into exclusive storage for the codec.
    pub fn copy(src: &[u8]) -> BytesMut {
        let i = PACKET_SIZES.partition_point(|&size| size < src.len());
        let Some(&size) = PACKET_SIZES.get(i) else {
            return BytesMut::from(src);
        };
        let spare = LOCAL.with_borrow_mut(|free| {
            let bin = &mut free[i];
            if bin.is_empty() {
                *bin = SHARED[i].pop()?;
            }
            bin.pop()
        });
        let mut buf = spare
            .filter(|b| b.capacity() >= src.len())
            .unwrap_or_else(|| BytesMut::with_capacity(size));
        buf.extend_from_slice(src);
        buf
    }

    /// Take back an allocation previously obtained from `copy` or supplied
    /// by the codec. The caller must report its capacity before decoding.
    pub fn new(bytes: BytesMut, original: usize) -> Self {
        debug_assert!(bytes.capacity() <= original);
        Self { bytes, original }
    }

    /// Charge the entire allocation even after the codec removes a header.
    pub fn capacity(&self) -> usize {
        self.original.max(self.bytes.capacity())
    }

    pub fn into_inner(mut self) -> BytesMut {
        std::mem::take(&mut self.bytes)
    }

    /// Trim trailing protocol padding before updating the packet in place.
    pub fn truncate(&mut self, len: usize) -> &mut [u8] {
        self.bytes.truncate(len);
        &mut self.bytes
    }
}

impl From<BytesMut> for PacketBuffer {
    fn from(bytes: BytesMut) -> Self {
        // A slice may share a much larger backing allocation. Don't cache it.
        Self { bytes, original: 0 }
    }
}

impl std::ops::Deref for PacketBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for PacketBuffer {
    fn drop(&mut self) {
        if self.original == 0 || self.bytes.capacity() == 0 {
            return;
        }
        let i = PACKET_SIZES.partition_point(|&size| size < self.original);
        let Some(&size) = PACKET_SIZES.get(i) else {
            return;
        };
        // Small tail packets shouldn't displace full-size buffers.
        if self.original + 64 < size && i != 0 {
            return;
        }
        self.bytes.clear();
        if !self.bytes.try_reclaim(self.original) || self.bytes.capacity() > size {
            return;
        }
        let _ = LOCAL.try_with(|local| {
            let mut free = local.borrow_mut();
            let bin = &mut free[i];
            if bin.len() == LOCAL_PACKETS {
                if SHARED[i].is_full() {
                    return;
                }
                let _ = SHARED[i].push(std::mem::take(bin));
            }
            if bin.capacity() == 0 {
                bin.reserve_exact(LOCAL_PACKETS);
            }
            bin.push(std::mem::take(&mut self.bytes));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_packet_recovers_the_transport_header_before_reuse() {
        use bytes::Buf;
        let mut bytes = PacketBuffer::copy(&[42; 1532]);
        let original = bytes.capacity();
        let ptr = bytes.as_ptr();
        bytes.advance(16);
        bytes.truncate(1500);
        let mut packet = PacketBuffer::new(bytes, original);
        assert_eq!(packet.truncate(400), &[42; 400]);
        assert_eq!(packet.capacity(), original);
        drop(packet);
        let reused = PacketBuffer::copy(&[87; 1532]);
        assert_eq!(reused.as_ptr(), ptr);
        assert_eq!(&reused[..], &[87; 1532]);
    }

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
    fn retaining_a_view_keeps_the_original_charge_at_every_class_boundary() {
        let pool = Pool::default();
        let mut previous = 0;
        for (capacity, _) in CLASSES {
            for length in [previous + 1, capacity] {
                let mut lease = pool.acquire(length);
                assert_eq!(lease.capacity(), Pool::allocation_size(length));
                lease.retain_range(length - 1..length);
                assert_eq!(lease.as_ref().len(), 1);
                assert_eq!(lease.capacity(), capacity);
            }
            previous = capacity;
        }
    }

    #[test]
    fn pool_tight_virtio_class_oversized_copy_and_high_water_reuse() {
        let pool = Pool::default();
        let virtio = pool.acquire(65585);
        assert_eq!(virtio.as_ref().len(), 65585);
        assert_eq!(virtio.bytes.capacity(), 65600);
        drop(virtio);

        let oversized = vec![0x5Au8; CLASSES.last().unwrap().0 + 17];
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
