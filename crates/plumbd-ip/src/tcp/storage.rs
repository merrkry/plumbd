//! TCP payload ownership. The worker owns the index; immutable blocks move
//! to/from the application without copying their payload or sharing the socket.

use bytes::{Buf, Bytes, BytesMut};
use plumbd_core::pool::Pool;
use plumbd_netstack::socket::tcp::Buffer;
use std::{
    cell::Cell,
    collections::{BTreeMap, VecDeque},
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

const COALESCE_SMALL: usize = 512;
const COALESCE_MAX: usize = 4096;

/// Per-direction window counters shared between `tcp::Shared` and `Storage`.
pub(crate) struct Counters {
    pub target: AtomicUsize,
    pub outstanding: AtomicUsize,
    pub released: AtomicUsize,
}

impl Counters {
    pub fn new(initial: usize) -> Arc<Self> {
        Arc::new(Self {
            target: AtomicUsize::new(initial),
            outstanding: AtomicUsize::new(0),
            released: AtomicUsize::new(0),
        })
    }
}

enum RxBlock {
    Frozen(Bytes),
    Mutable(BytesMut),
}

impl RxBlock {
    fn len(&self) -> usize {
        match self {
            Self::Frozen(bytes) => bytes.len(),
            Self::Mutable(bytes) => bytes.len(),
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Frozen(bytes) => bytes,
            Self::Mutable(bytes) => bytes,
        }
    }

    fn into_bytes(self) -> Bytes {
        match self {
            Self::Frozen(bytes) => bytes,
            Self::Mutable(bytes) => bytes.freeze(),
        }
    }

    fn is_small(&self) -> bool {
        matches!(self, Self::Mutable(_)) || self.len() <= COALESCE_SMALL
    }

    fn append(&mut self, data: &[u8]) {
        match self {
            Self::Mutable(buf) => buf.extend_from_slice(data),
            Self::Frozen(old) => {
                let total = old.len() + data.len();
                let cap = total.max(256).next_power_of_two().min(COALESCE_MAX);
                let mut buf = BytesMut::with_capacity(cap);
                buf.extend_from_slice(old);
                buf.extend_from_slice(data);
                *self = Self::Mutable(buf);
            }
        }
    }
}

pub(crate) struct RxStorage {
    /// Contiguous in-order prefix covering `head .. contiguous_end`.
    contiguous: VecDeque<RxBlock>,
    contiguous_end: usize,
    /// Out-of-order segments strictly at or beyond `contiguous_end`.
    blocks: BTreeMap<usize, RxBlock>,
    head: usize,
    length: usize,
    pub counters: Arc<Counters>,
    pool: Pool,
    pub source: Option<Bytes>,
}

impl RxStorage {
    pub fn new(pool: Pool, counters: Arc<Counters>) -> Self {
        Self {
            contiguous: VecDeque::new(),
            contiguous_end: 0,
            blocks: BTreeMap::new(),
            head: 0,
            length: 0,
            counters,
            pool,
            source: None,
        }
    }

    /// Release retained heap storage once the socket enters TIME_WAIT.
    pub fn release_memory(&mut self) {
        self.clear();
        self.contiguous = VecDeque::new();
        self.blocks = BTreeMap::new();
        self.source = None;
    }

    fn promote_contiguous(&mut self) {
        while let Some((&start, _)) = self.blocks.first_key_value() {
            if start != self.contiguous_end {
                break;
            }
            #[expect(
                clippy::expect_used,
                reason = "first_key_value confirmed this entry exists"
            )]
            let block = self.blocks.pop_first().expect("contiguous OOO block").1;
            let len = block.len();
            if let Some(back) = self.contiguous.back_mut()
                && back.len() + len <= COALESCE_MAX
                && (back.is_small() || block.is_small())
            {
                back.append(block.as_slice());
            } else {
                self.contiguous.push_back(block);
            }
            self.contiguous_end += len;
        }
    }

    fn spill_contiguous_to_blocks(&mut self) {
        let mut cursor = self.head;
        while let Some(block) = self.contiguous.pop_front() {
            let len = block.len();
            self.blocks.insert(cursor, block);
            cursor += len;
        }
        debug_assert_eq!(cursor, self.contiguous_end);
        self.contiguous_end = self.head;
    }

    pub fn take(&mut self) -> Option<Bytes> {
        if self.length == 0 {
            return None;
        }
        if self.contiguous.is_empty() {
            self.promote_contiguous();
        }
        #[expect(
            clippy::expect_used,
            reason = "enqueue_unallocated only publishes ranges proven contiguous by TCP's assembler"
        )]
        let block = self
            .contiguous
            .pop_front()
            .expect("TCP contiguous storage missing");
        let mut bytes = block.into_bytes();
        let count = bytes.len().min(self.length);
        if count < bytes.len() {
            let suffix = bytes.split_off(count);
            self.contiguous.push_front(RxBlock::Frozen(suffix));
        }
        self.head += count;
        self.length -= count;
        Some(bytes)
    }

    fn insert(&mut self, start: usize, data: &[u8], view: Option<Bytes>) {
        // Fast path: in-order append with no out-of-order holes ahead.
        if start == self.contiguous_end && self.blocks.is_empty() {
            let small_input = view.is_none() || data.len() <= COALESCE_SMALL;
            if let Some(back) = self.contiguous.back_mut()
                && back.len() + data.len() <= COALESCE_MAX
                && (small_input || back.is_small())
            {
                back.append(data);
            } else {
                let bytes = view.unwrap_or_else(|| self.pool.copy(data));
                self.contiguous.push_back(RxBlock::Frozen(bytes));
            }
            self.contiguous_end += data.len();
            return;
        }

        // Slow path: out-of-order arrival or retransmit overlap.
        if start < self.contiguous_end {
            self.spill_contiguous_to_blocks();
        }
        self.insert_ooo(start, data, view);
        self.promote_contiguous();
    }

    fn insert_ooo(&mut self, start: usize, data: &[u8], view: Option<Bytes>) {
        let end = start + data.len();
        let small_input = view.is_none() || data.len() <= COALESCE_SMALL;

        if let Some((&key, old)) = self.blocks.range(..start).next_back()
            && key + old.len() > start
        {
            #[expect(
                clippy::expect_used,
                reason = "preceding lookup found this key and this worker exclusively owns the map"
            )]
            let old = self
                .blocks
                .remove(&key)
                .expect("TCP overlapping block disappeared")
                .into_bytes();
            if key + old.len() > end {
                self.blocks
                    .insert(end, RxBlock::Frozen(old.slice(end - key..)));
            }
            self.blocks
                .insert(key, RxBlock::Frozen(old.slice(..start - key)));
        }
        while let Some((&key, _)) = self.blocks.range(start..end).next() {
            #[expect(
                clippy::expect_used,
                reason = "lookup above found this key and this worker exclusively owns the map"
            )]
            let old = self
                .blocks
                .remove(&key)
                .expect("TCP overlapping block disappeared")
                .into_bytes();
            if key + old.len() > end {
                self.blocks
                    .insert(end, RxBlock::Frozen(old.slice(end - key..)));
            }
        }

        let prev_merged = self
            .blocks
            .range_mut(..start)
            .next_back()
            .filter(|(prev_key, prev)| {
                **prev_key + prev.len() == start
                    && prev.len() + data.len() <= COALESCE_MAX
                    && (small_input || prev.is_small())
            })
            .map(|(&prev_key, prev)| {
                prev.append(data);
                (prev_key, prev.len())
            });
        if let Some((prev_key, prev_len)) = prev_merged {
            if self
                .blocks
                .get(&end)
                .is_some_and(|next| prev_len + next.len() <= COALESCE_MAX)
            {
                #[expect(
                    clippy::expect_used,
                    reason = "get(&end) confirmed the adjacent block is present"
                )]
                let next = self.blocks.remove(&end).expect("adjacent RX block");
                #[expect(
                    clippy::expect_used,
                    reason = "prev_key was just updated and not removed"
                )]
                self.blocks
                    .get_mut(&prev_key)
                    .expect("preceding RX block")
                    .append(next.as_slice());
            }
            return;
        }

        if self.blocks.get(&end).is_some_and(|next| {
            data.len() + next.len() <= COALESCE_MAX && (small_input || next.is_small())
        }) {
            #[expect(
                clippy::expect_used,
                reason = "get(&end) confirmed the adjacent block is present"
            )]
            let next = self.blocks.remove(&end).expect("adjacent RX block");
            let total = data.len() + next.len();
            let cap = total.max(256).next_power_of_two().min(COALESCE_MAX);
            let mut merged = BytesMut::with_capacity(cap);
            merged.extend_from_slice(data);
            merged.extend_from_slice(next.as_slice());
            self.blocks.insert(start, RxBlock::Mutable(merged));
            return;
        }

        let bytes = view.unwrap_or_else(|| self.pool.copy(data));
        self.blocks.insert(start, RxBlock::Frozen(bytes));
    }

    fn get_allocated(&self, offset: usize, size: usize) -> &[u8] {
        if offset >= self.length {
            return &[];
        }
        let mut rem = offset;
        for block in &self.contiguous {
            let bytes = block.as_slice();
            if rem < bytes.len() {
                return &bytes[rem..bytes.len().min(rem + size.min(self.length - offset))];
            }
            rem -= bytes.len();
        }
        unreachable!(
            "TCP RX block missing for offset {offset} within length {}",
            self.length
        )
    }

    fn read_allocated(&self, offset: usize, out: &mut [u8]) -> usize {
        let mut n = 0;
        while n < out.len() {
            let part = self.get_allocated(offset + n, out.len() - n);
            if part.is_empty() {
                break;
            }
            out[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        n
    }

    fn write_unallocated(&mut self, offset: usize, data: &[u8]) -> usize {
        if !data.is_empty() {
            let view = crate::storage::tcp_view(self.source.as_ref(), data);
            self.insert(self.head + self.length + offset, data, view);
        }
        data.len()
    }

    fn dequeue_allocated(&mut self, count: usize) {
        debug_assert!(count <= self.length);
        let mut remaining = count;
        while remaining > 0 {
            #[expect(
                clippy::expect_used,
                reason = "count <= self.length and contiguous covers head..head+length"
            )]
            let front = self.contiguous.front().expect("TCP RX block missing");
            if front.len() <= remaining {
                remaining -= front.len();
                self.contiguous.pop_front();
            } else {
                #[expect(clippy::expect_used, reason = "front was just inspected above")]
                let bytes = self
                    .contiguous
                    .pop_front()
                    .expect("TCP RX block missing")
                    .into_bytes();
                self.contiguous
                    .push_front(RxBlock::Frozen(bytes.slice(remaining..)));
                remaining = 0;
            }
        }
        self.head += count;
        self.length -= count;
    }

    fn clear(&mut self) {
        self.contiguous.clear();
        self.contiguous_end = 0;
        self.blocks.clear();
        self.head = 0;
        self.length = 0;
    }
}

pub(crate) struct TxStorage {
    blocks: VecDeque<(Bytes, u64)>,
    head_offset: u64,
    length: usize,
    last_idx: Cell<usize>,
    pub counters: Arc<Counters>,
    pool: Pool,
}

impl TxStorage {
    pub fn new(pool: Pool, counters: Arc<Counters>) -> Self {
        Self {
            blocks: VecDeque::new(),
            head_offset: 0,
            length: 0,
            last_idx: Cell::new(0),
            counters,
            pool,
        }
    }

    pub fn release_memory(&mut self) {
        self.clear();
        self.blocks = VecDeque::new();
    }

    pub fn push(&mut self, bytes: Bytes) -> usize {
        let len = bytes.len();
        if len != 0 {
            self.length += len;
            let end = self.head_offset + self.length as u64;
            self.blocks.push_back((bytes, end));
        }
        len
    }

    #[inline]
    fn locate(&self, offset: usize) -> usize {
        debug_assert!(offset < self.length);
        let target = self.head_offset + offset as u64;
        if self.blocks.front().is_some_and(|&(_, end)| end > target) {
            self.last_idx.set(0);
            return 0;
        }
        let len = self.blocks.len();
        let hint = self.last_idx.get();
        if hint < len {
            let (ref block, end) = self.blocks[hint];
            let start = end - block.len() as u64;
            if target >= start && target < end {
                return hint;
            }
            if hint + 1 < len {
                let (ref next_block, next_end) = self.blocks[hint + 1];
                let next_start = next_end - next_block.len() as u64;
                if target >= next_start && target < next_end {
                    self.last_idx.set(hint + 1);
                    return hint + 1;
                }
            }
        }
        let idx = self.blocks.partition_point(|&(_, end)| end <= target);
        debug_assert!(idx < len);
        self.last_idx.set(idx);
        idx
    }

    pub fn segment_count(&self, range: Range<usize>) -> usize {
        if range.is_empty() {
            return 0;
        }
        debug_assert!(range.end <= self.length);
        let start_idx = self.locate(range.start);
        let end_idx = self.locate(range.end - 1);
        end_idx - start_idx + 1
    }

    pub fn segments(&self, range: Range<usize>, capacity: usize) -> Vec<Bytes> {
        let mut result = Vec::with_capacity(capacity);
        if range.is_empty() {
            return result;
        }
        debug_assert!(range.end <= self.length);
        let start_idx = self.locate(range.start);
        let range_start = self.head_offset + range.start as u64;
        let range_end = self.head_offset + range.end as u64;
        for (block, block_end) in self.blocks.iter().skip(start_idx) {
            let block_start = *block_end - block.len() as u64;
            let local_start = range_start.saturating_sub(block_start) as usize;
            let local_end = (range_end - block_start).min(block.len() as u64) as usize;
            debug_assert!(local_start < local_end);
            result.push(block.slice(local_start..local_end));
            if *block_end >= range_end {
                break;
            }
        }
        result
    }

    pub fn copy_range(&self, range: Range<usize>, out: &mut [u8]) {
        debug_assert_eq!(range.len(), out.len());
        if range.is_empty() {
            return;
        }
        debug_assert!(range.end <= self.length);
        let start_idx = self.locate(range.start);
        let range_start = self.head_offset + range.start as u64;
        let range_end = self.head_offset + range.end as u64;
        let mut at = 0;
        for (block, block_end) in self.blocks.iter().skip(start_idx) {
            let block_start = *block_end - block.len() as u64;
            let local_start = range_start.saturating_sub(block_start) as usize;
            let local_end = (range_end - block_start).min(block.len() as u64) as usize;
            let count = local_end - local_start;
            out[at..at + count].copy_from_slice(&block[local_start..local_end]);
            at += count;
            if *block_end >= range_end {
                break;
            }
        }
        debug_assert_eq!(at, out.len());
    }

    fn get_allocated(&self, offset: usize, size: usize) -> &[u8] {
        let wanted = size.min(self.length.saturating_sub(offset));
        if wanted == 0 {
            return &[];
        }
        let idx = self.locate(offset);
        let (block, block_end) = &self.blocks[idx];
        let block_start = *block_end - block.len() as u64;
        let local = (self.head_offset + offset as u64 - block_start) as usize;
        &block[local..block.len().min(local + wanted)]
    }

    fn segment_len(&self, offset: usize, size: usize) -> usize {
        let wanted = size.min(self.length.saturating_sub(offset));
        if wanted == 0 {
            return 0;
        }
        let start_idx = self.locate(offset);
        let max_idx = (start_idx + 63).min(self.blocks.len() - 1);
        let available = (self.blocks[max_idx].1 - (self.head_offset + offset as u64)) as usize;
        available.min(wanted)
    }

    fn read_allocated(&self, offset: usize, out: &mut [u8]) -> usize {
        let count = out.len().min(self.length.saturating_sub(offset));
        self.copy_range(offset..offset + count, &mut out[..count]);
        count
    }

    fn dequeue_allocated(&mut self, count: usize) {
        debug_assert!(count <= self.length);
        let mut remaining = count;
        let mut popped = 0usize;
        while remaining > 0 {
            #[expect(
                clippy::expect_used,
                reason = "count <= self.length and self.length equals the sum of block lengths"
            )]
            let (front, _) = self.blocks.front_mut().expect("TX block missing");
            if front.len() <= remaining {
                remaining -= front.len();
                self.blocks.pop_front();
                popped += 1;
            } else {
                front.advance(remaining);
                remaining = 0;
            }
        }
        self.length -= count;
        if self.blocks.is_empty() {
            self.head_offset = 0;
            self.last_idx.set(0);
        } else {
            self.head_offset += count as u64;
            self.last_idx
                .set(self.last_idx.get().saturating_sub(popped));
        }
        if count != 0 {
            let old = self.counters.outstanding.fetch_sub(count, Ordering::AcqRel);
            debug_assert!(old >= count);
            self.counters.released.fetch_add(count, Ordering::Release);
        }
    }

    fn clear(&mut self) {
        self.dequeue_allocated(self.length);
        self.blocks.clear();
        self.head_offset = 0;
        self.length = 0;
    }
}

pub(crate) enum Storage {
    Rx(RxStorage),
    Tx(TxStorage),
}

impl Storage {
    pub fn rx(pool: Pool, counters: Arc<Counters>) -> Self {
        Self::Rx(RxStorage::new(pool, counters))
    }

    pub fn tx(pool: Pool, counters: Arc<Counters>) -> Self {
        Self::Tx(TxStorage::new(pool, counters))
    }

    pub fn as_rx_mut(&mut self) -> &mut RxStorage {
        match self {
            Self::Rx(rx) => rx,
            Self::Tx(_) => unreachable!("expected TCP RX storage"),
        }
    }

    pub fn as_tx(&self) -> &TxStorage {
        match self {
            Self::Tx(tx) => tx,
            Self::Rx(_) => unreachable!("expected TCP TX storage"),
        }
    }

    pub fn as_tx_mut(&mut self) -> &mut TxStorage {
        match self {
            Self::Tx(tx) => tx,
            Self::Rx(_) => unreachable!("expected TCP TX storage"),
        }
    }
}

impl Buffer for Storage {
    fn capacity(&self) -> usize {
        match self {
            Self::Rx(rx) => rx.counters.target.load(Ordering::Acquire),
            Self::Tx(tx) => tx.counters.target.load(Ordering::Acquire),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Rx(rx) => rx.length,
            Self::Tx(tx) => tx.length,
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Rx(rx) => rx.clear(),
            Self::Tx(tx) => tx.clear(),
        }
    }

    fn window(&self) -> usize {
        match self {
            Self::Rx(rx) => self
                .capacity()
                .saturating_sub(rx.length + rx.counters.outstanding.load(Ordering::Acquire)),
            Self::Tx(tx) => self
                .capacity()
                .saturating_sub(tx.counters.outstanding.load(Ordering::Acquire)),
        }
    }

    fn window_shift(&self) -> Option<u8> {
        Some(7)
    }

    fn enqueue_slice(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.window()).min(65536);
        if n > 0 {
            let tx = self.as_tx_mut();
            let bytes = tx.pool.copy(&data[..n]);
            tx.counters.outstanding.fetch_add(n, Ordering::AcqRel);
            tx.push(bytes);
        }
        n
    }

    fn dequeue_slice(&mut self, out: &mut [u8]) -> usize {
        let n = self.read_allocated(0, out);
        self.dequeue_allocated(n);
        n
    }

    fn get_allocated(&self, offset: usize, size: usize) -> &[u8] {
        match self {
            Self::Rx(rx) => rx.get_allocated(offset, size),
            Self::Tx(tx) => tx.get_allocated(offset, size),
        }
    }

    fn segment_len(&self, offset: usize, size: usize) -> usize {
        match self {
            Self::Tx(tx) => tx.segment_len(offset, size),
            Self::Rx(rx) => rx.get_allocated(offset, size).len(),
        }
    }

    fn read_allocated(&mut self, offset: usize, out: &mut [u8]) -> usize {
        match self {
            Self::Rx(rx) => rx.read_allocated(offset, out),
            Self::Tx(tx) => tx.read_allocated(offset, out),
        }
    }

    fn write_unallocated(&mut self, offset: usize, data: &[u8]) -> usize {
        self.as_rx_mut().write_unallocated(offset, data)
    }

    fn enqueue_unallocated(&mut self, count: usize) {
        let rx = self.as_rx_mut();
        rx.length += count;
        if rx.contiguous_end < rx.head + rx.length {
            rx.promote_contiguous();
        }
        debug_assert!(rx.contiguous_end >= rx.head + rx.length);
    }

    fn dequeue_allocated(&mut self, count: usize) {
        match self {
            Self::Rx(rx) => rx.dequeue_allocated(count),
            Self::Tx(tx) => tx.dequeue_allocated(count),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rx_storage() -> Storage {
        Storage::rx(Pool::default(), Counters::new(128 * 1024))
    }

    fn tx_storage() -> Storage {
        Storage::tx(Pool::default(), Counters::new(128 * 1024))
    }

    #[test]
    fn receive_views_keep_the_frame_alive_through_overlaps_and_consumption() {
        let mut storage = rx_storage();
        let rx = storage.as_rx_mut();
        let source = rx.pool.copy(b"headerabcdefghij");
        let pointer = source.as_ptr();
        rx.source = Some(source.clone());
        rx.write_unallocated(0, &source[6..]);
        rx.source = None;
        drop(source);
        storage.enqueue_unallocated(10);
        let bytes = storage.as_rx_mut().take().unwrap();
        assert_eq!(bytes.as_ptr() as usize, pointer as usize + 6);
        assert_eq!(bytes, b"abcdefghij"[..]);
        storage.write_unallocated(0, b"next");
        storage.enqueue_unallocated(4);
        assert_eq!(storage.as_rx_mut().take().unwrap(), b"next"[..]);
        assert_eq!(bytes, b"abcdefghij"[..]);
    }

    #[test]
    fn sparse_receive_preserves_overlaps_and_holes_after_consumption() {
        let mut storage = rx_storage();
        storage.write_unallocated(10, b"klmnop");
        storage.write_unallocated(0, b"abcdefghij");
        storage.write_unallocated(8, b"IJKLM");
        storage.enqueue_unallocated(16);
        let mut result = Vec::new();
        while let Some(bytes) = storage.as_rx_mut().take() {
            result.extend_from_slice(&bytes);
        }
        assert_eq!(result, b"abcdefghIJKLMnop");

        storage.write_unallocated(65536, b"tail");
        assert_eq!(
            storage
                .as_rx_mut()
                .blocks
                .values()
                .map(RxBlock::len)
                .sum::<usize>(),
            4
        );
        storage.write_unallocated(0, b"next");
        storage.enqueue_unallocated(4);
        assert_eq!(storage.as_rx_mut().take().unwrap(), b"next"[..]);
        let rx = storage.as_rx_mut();
        assert_eq!(rx.blocks.first_key_value().unwrap().0 - rx.head, 65532);
    }

    #[test]
    fn small_rx_segments_do_not_pin_large_sources_and_coalesce_behind_a_hole() {
        let mut storage = rx_storage();
        let large = storage.as_rx_mut().pool.copy(&vec![0x55; 4096]);
        let start_ptr = large.as_ptr() as usize;
        let end_ptr = start_ptr + large.len();
        storage.as_rx_mut().source = Some(large.clone());
        storage.write_unallocated(1, &large[100..110]);
        storage.as_rx_mut().source = None;
        drop(large);
        storage.write_unallocated(0, b"Z");
        storage.enqueue_unallocated(11);
        let first = storage.as_rx_mut().take().unwrap();
        let ptr = first.as_ptr() as usize;
        assert!(!(start_ptr..end_ptr).contains(&ptr));
        assert_eq!(first[0], b'Z');
        assert_eq!(&first[1..], &[0x55; 10]);

        for reverse in [false, true] {
            let mut storage = rx_storage();
            let count = 5000usize;
            if reverse {
                for offset in (1..=count).rev() {
                    storage.write_unallocated(offset, &[(offset % 251) as u8]);
                }
            } else {
                for offset in 1..=count {
                    storage.write_unallocated(offset, &[(offset % 251) as u8]);
                }
            }
            assert!(storage.as_rx_mut().blocks.len() <= count.div_ceil(COALESCE_MAX) + 1);
            storage.write_unallocated(0, &[0xaa]);
            storage.enqueue_unallocated(count + 1);
            let mut out = Vec::with_capacity(count + 1);
            while let Some(chunk) = storage.as_rx_mut().take() {
                out.extend_from_slice(&chunk);
            }
            assert_eq!(out.len(), count + 1);
            assert_eq!(out[0], 0xaa);
            for (offset, &byte) in out.iter().enumerate().skip(1) {
                assert_eq!(byte, (offset % 251) as u8);
            }
        }
    }

    #[test]
    fn wire_segments_cross_application_blocks_and_track_cumulative_offsets() {
        let mut storage = tx_storage();
        for i in 0..80u8 {
            let block = vec![i; 100];
            assert_eq!(storage.enqueue_slice(&block), 100);
        }
        assert_eq!(storage.len(), 8000);
        assert_eq!(storage.segment_len(0, 8000), 6400);
        assert_eq!(storage.segment_len(50, 8000), 6350);
        assert_eq!(storage.segment_len(2000, 1460), 1460);

        let tx = storage.as_tx();
        assert_eq!(tx.segment_count(50..250), 3);
        let parts = tx.segments(50..250, 3);
        assert_eq!(parts.len(), 3);
        assert_eq!(&parts[0][..], &[0u8; 50]);
        assert_eq!(&parts[1][..], &[1u8; 100]);
        assert_eq!(&parts[2][..], &[2u8; 50]);

        let mut copied = vec![0u8; 200];
        tx.copy_range(50..250, &mut copied);
        assert_eq!(&copied[..50], &[0u8; 50]);
        assert_eq!(&copied[50..150], &[1u8; 100]);
        assert_eq!(&copied[150..], &[2u8; 50]);

        storage.dequeue_allocated(150);
        assert_eq!(storage.get_allocated(0, 100), &[1u8; 50]);
        assert_eq!(storage.get_allocated(50, 100), &[2u8; 100]);
        assert_eq!(storage.as_tx().segment_count(25..175), 3);
        storage.dequeue_allocated(storage.len());
        assert_eq!(
            storage.as_tx().counters.outstanding.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            storage.as_tx().counters.released.load(Ordering::Acquire),
            8000
        );
    }

    #[test]
    fn immutable_transmit_blocks_survive_partial_ack_without_copying() {
        let mut storage = tx_storage();
        let bytes = storage.as_tx_mut().pool.copy(b"abcdefgh");
        let pointer = bytes.as_ptr();
        storage
            .as_tx_mut()
            .counters
            .outstanding
            .store(bytes.len(), Ordering::Release);
        storage.as_tx_mut().push(bytes);
        assert_eq!(storage.get_allocated(0, 8).as_ptr(), pointer);
        assert_eq!(storage.get_allocated(2, 4), b"cdef");
        assert_eq!(
            storage.as_tx().counters.outstanding.load(Ordering::Acquire),
            8
        );
        storage.dequeue_allocated(3);
        assert_eq!(storage.get_allocated(0, 8), b"defgh");
        assert_eq!(
            storage.as_tx().counters.outstanding.load(Ordering::Acquire),
            5
        );
        storage.dequeue_allocated(5);
        assert!(storage.as_tx().blocks.is_empty());
        assert_eq!(storage.as_tx().counters.released.load(Ordering::Acquire), 8);
    }
}
