//! Byte-weighted queues with local throughput feedback.

use crossbeam_queue::SegQueue;
use futures_util::task::AtomicWaker;
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{sync::Notify, task::coop, time::Instant};

/// Initial burst allowance, not a maximum allocation or connection quota.
pub const INITIAL_BYTES: usize = 128 * 1024;
pub const FEEDBACK_INTERVAL: Duration = Duration::from_millis(16);
pub const TARGET_DELAY: Duration = Duration::from_micros(512);

fn feedback_target(completed: usize, elapsed_ns: u128, current: usize, initial: usize) -> usize {
    let sample = (completed as u128).saturating_mul(TARGET_DELAY.as_nanos()) / elapsed_ns;
    let sample = usize::try_from(sample).unwrap_or(usize::MAX);
    let periods = (elapsed_ns / FEEDBACK_INTERVAL.as_nanos()).min(usize::BITS as u128 - 1) as u32;
    sample.max(current >> periods).max(initial)
}

/// A queue retains `TARGET_DELAY` of its measured consumption.
/// A stalled consumer cannot increase this target by filling the queue.
#[derive(Debug)]
pub struct Capacity {
    initial: usize,
    target: usize,
    epoch: Instant,
    completed: usize,
}

impl Capacity {
    pub fn new(initial: usize) -> Self {
        Self {
            initial,
            target: initial,
            epoch: Instant::now(),
            completed: 0,
        }
    }

    pub fn target(&mut self, now: Instant) -> usize {
        let elapsed = now.saturating_duration_since(self.epoch);
        if elapsed >= FEEDBACK_INTERVAL {
            self.target = feedback_target(
                self.completed,
                elapsed.as_nanos(),
                self.target,
                self.initial,
            );
            self.completed = 0;
            self.epoch = now;
        }
        self.target
    }

    pub fn complete(&mut self, bytes: usize, now: Instant) {
        self.target(now);
        self.completed = self.completed.saturating_add(bytes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("queue full")]
    Full,
    #[error("queue closed")]
    Closed,
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        io::Error::new(
            match error {
                Error::Full => io::ErrorKind::WouldBlock,
                Error::Closed => io::ErrorKind::BrokenPipe,
            },
            error,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TryRecvError {
    #[error("queue empty")]
    Empty,
    #[error("queue closed")]
    Closed,
}

impl From<TryRecvError> for io::Error {
    fn from(error: TryRecvError) -> Self {
        io::Error::new(
            match error {
                TryRecvError::Empty => io::ErrorKind::WouldBlock,
                TryRecvError::Closed => io::ErrorKind::BrokenPipe,
            },
            error,
        )
    }
}

// Both ends update the byte and operation counts on every transfer. Keep
// these writes on one cache line, away from the limit and wakeup flags.
#[repr(align(64))]
#[derive(Default)]
struct Accounting {
    bytes: AtomicUsize,
    ops: AtomicU32,
    completed: AtomicUsize,
    updated: AtomicU64,
    refreshing: AtomicBool,
}

struct Shared<T> {
    items: SegQueue<(T, usize)>,
    accounting: Accounting,
    initial: usize,
    epoch: Instant,
    senders: AtomicUsize,
    closed: AtomicBool,
    target: AtomicUsize,
    reader_waiting: AtomicBool,
    waiters: AtomicUsize,
    readable: AtomicWaker,
    writable: Notify,
    size: fn(&T) -> usize,
}

impl<T> Shared<T> {
    #[inline]
    fn refresh_maybe(&self) {
        if (self.accounting.ops.fetch_add(1, Ordering::Relaxed) & 63) == 0 {
            self.refresh();
        }
    }

    fn refresh(&self) {
        let accounting = &self.accounting;
        let now = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let updated = accounting.updated.load(Ordering::Acquire);
        let elapsed = now.saturating_sub(updated);
        if elapsed < FEEDBACK_INTERVAL.as_nanos() as u64
            || accounting.refreshing.swap(true, Ordering::Acquire)
        {
            return;
        }
        let elapsed = now.saturating_sub(accounting.updated.load(Ordering::Relaxed));
        let mut grew = false;
        if elapsed >= FEEDBACK_INTERVAL.as_nanos() as u64 {
            let completed = accounting.completed.swap(0, Ordering::AcqRel);
            let current = self.target.load(Ordering::Relaxed);
            let target = feedback_target(completed, elapsed as u128, current, self.initial);
            grew = target > current;
            self.target.store(target, Ordering::SeqCst);
            accounting.updated.store(now, Ordering::Release);
        }
        accounting.refreshing.store(false, Ordering::Release);
        if grew {
            self.notify_writable();
        }
    }

    #[inline]
    fn release(&self, cost: usize) {
        let old = self.accounting.bytes.fetch_sub(cost, Ordering::SeqCst);
        debug_assert!(old >= cost);
    }

    #[inline]
    fn notify_writable(&self) {
        // The sender registers before rechecking both used bytes and target.
        // In the same SeqCst order we publish new capacity before checking
        // for waiters, so at least one side observes the other.
        if self.waiters.load(Ordering::SeqCst) != 0 {
            self.writable.notify_waiters();
        }
    }

    #[inline]
    fn wake_reader(&self) -> bool {
        // Pairs with poll_recv's reader_waiting.store(true, SeqCst) before its
        // second pop attempt and caller's fence(SeqCst) after items.push.
        if self.reader_waiting.load(Ordering::SeqCst)
            && self.reader_waiting.swap(false, Ordering::AcqRel)
        {
            self.readable.wake();
            return true;
        }
        false
    }

    fn discard(&self) {
        while let Some((_, cost)) = self.items.pop() {
            self.release(cost);
        }
    }
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    #[inline]
    fn enter(waiters: &'a AtomicUsize) -> Self {
        waiters.fetch_add(1, Ordering::SeqCst);
        Self(waiters)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct Sender<T>(Arc<Shared<T>>);

/// Handle that revokes a channel immediately on abort/cancellation, discarding
/// queued items and waking both blocked senders and receivers.
pub struct CloseHandle<T>(Arc<Shared<T>>);

impl<T> Clone for CloseHandle<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> CloseHandle<T> {
    pub(crate) fn matches(&self, sender: &Sender<T>) -> bool {
        Arc::ptr_eq(&self.0, &sender.0)
    }

    pub fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        self.0.discard();
        self.0.reader_waiting.store(false, Ordering::Release);
        self.0.readable.wake();
        self.0.writable.notify_waiters();
    }
}

pub struct Receiver<T> {
    shared: Arc<Shared<T>>,
    #[expect(
        clippy::box_collection,
        reason = "keep unbuffered per-session receivers small"
    )]
    prefix: Option<Box<VecDeque<T>>>,
}

/// Byte credits include outstanding reservations. Completion counters and target
/// refreshes are shared atomically; producers reserve against the current target.
pub fn channel<T>(initial: usize, size: fn(&T) -> usize) -> (Sender<T>, Receiver<T>) {
    let shared = Arc::new(Shared {
        items: SegQueue::new(),
        accounting: Accounting::default(),
        initial,
        epoch: Instant::now(),
        senders: AtomicUsize::new(1),
        closed: AtomicBool::new(false),
        target: AtomicUsize::new(initial),
        reader_waiting: AtomicBool::new(false),
        waiters: AtomicUsize::new(0),
        readable: AtomicWaker::new(),
        writable: Notify::new(),
        size,
    });
    (
        Sender(shared.clone()),
        Receiver {
            shared,
            prefix: None,
        },
    )
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        self.0.senders.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        if self.0.senders.fetch_sub(1, Ordering::AcqRel) == 1 {
            // A reader may still be registering when the last sender exits.
            fence(Ordering::SeqCst);
            self.0.reader_waiting.store(false, Ordering::Release);
            self.0.readable.wake();
        }
    }
}

pub struct Permit<'a, T> {
    sender: &'a Sender<T>,
    cost: usize,
}

pub struct BatchPermit<'a, T> {
    sender: &'a Sender<T>,
    remaining: usize,
    pushed: bool,
}

impl<T> Sender<T> {
    #[inline]
    fn item_overhead() -> usize {
        std::mem::size_of::<(T, usize)>().max(1)
    }

    pub fn close_handle(&self) -> CloseHandle<T> {
        CloseHandle(self.0.clone())
    }

    pub fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }

    fn reserve_cost(&self, cost: usize, single: bool) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        self.0.refresh_maybe();
        let mut refreshed = false;
        loop {
            let target = self.0.target.load(Ordering::SeqCst);
            if self
                .0
                .accounting
                .bytes
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                    if (used != 0 || !single) && cost > target.saturating_sub(used) {
                        return None;
                    }
                    used.checked_add(cost)
                })
                .is_ok()
            {
                return Ok(());
            }
            if refreshed {
                return Err(Error::Full);
            }
            self.0.refresh();
            refreshed = true;
        }
    }

    pub fn try_reserve(&self, bytes: usize) -> Result<Permit<'_, T>, Error> {
        let cost = bytes
            .checked_add(Self::item_overhead())
            .ok_or(Error::Full)?;
        self.reserve_cost(cost, true)?;

        let permit = Permit { sender: self, cost };
        if self.is_closed() {
            return Err(Error::Closed);
        }

        Ok(permit)
    }

    /// Reserve byte credits for `count` items totaling `total_bytes` in one
    /// atomic operation so a burst can push and wake the consumer once.
    pub fn try_reserve_many(
        &self,
        count: usize,
        total_bytes: usize,
    ) -> Result<BatchPermit<'_, T>, Error> {
        let overhead = count
            .checked_mul(Self::item_overhead())
            .ok_or(Error::Full)?;
        let cost = total_bytes.checked_add(overhead).ok_or(Error::Full)?;
        if cost != 0 {
            self.reserve_cost(cost, count == 1)?;
        }
        let permit = BatchPermit {
            sender: self,
            remaining: cost,
            pushed: false,
        };
        if self.is_closed() {
            return Err(Error::Closed);
        }
        Ok(permit)
    }

    pub async fn reserve(&self, bytes: usize) -> Result<Permit<'_, T>, Error> {
        coop::cooperative(self.wait_for_capacity(bytes)).await
    }

    async fn wait_for_capacity(&self, bytes: usize) -> Result<Permit<'_, T>, Error> {
        match self.try_reserve(bytes) {
            Err(Error::Full) => {}
            result => return result,
        }
        loop {
            let notified = self.0.writable.notified();
            let _waiter = WaiterGuard::enter(&self.0.waiters);
            match self.try_reserve(bytes) {
                Err(Error::Full) => notified.await,
                result => return result,
            }
        }
    }

    pub fn try_send(&self, item: T) -> Result<(), Error> {
        self.try_reserve((self.0.size)(&item))?.send(item);
        Ok(())
    }

    pub async fn send(&self, item: T) -> Result<(), Error> {
        self.reserve((self.0.size)(&item)).await?.send(item);
        Ok(())
    }
}

impl<T> Permit<'_, T> {
    pub fn send(mut self, item: T) {
        debug_assert!((self.sender.0.size)(&item) <= self.cost - Sender::<T>::item_overhead());
        if self.sender.is_closed() {
            return;
        }
        self.sender.0.items.push((item, self.cost));
        self.cost = 0;
        // Pair with Receiver::drop's store + SeqCst fence so neither side can
        // miss the other's publication and strand pooled items in the queue.
        fence(Ordering::SeqCst);
        if self.sender.0.closed.load(Ordering::Acquire) {
            self.sender.0.discard();
        }
        self.sender.0.wake_reader();
    }
}

impl<T> Drop for Permit<'_, T> {
    fn drop(&mut self) {
        if self.cost != 0 {
            self.sender.0.release(self.cost);
            self.sender.0.notify_writable();
        }
    }
}

impl<T> BatchPermit<'_, T> {
    pub fn push(&mut self, item: T) {
        let item_cost = (self.sender.0.size)(&item).checked_add(Sender::<T>::item_overhead());
        let Some(cost) = item_cost.filter(|cost| *cost <= self.remaining) else {
            panic!("batch exceeded reserved queue capacity");
        };
        if self.sender.is_closed() {
            return;
        }
        self.remaining -= cost;
        self.sender.0.items.push((item, cost));
        self.pushed = true;
    }

    /// Finish the batch as on drop. A true result means the reader had
    /// requested a wakeup. This is a scheduling hint, not a delivery receipt.
    pub fn commit(mut self) -> bool {
        self.finish()
    }

    fn finish(&mut self) -> bool {
        if self.remaining != 0 {
            let unused = std::mem::take(&mut self.remaining);
            self.sender.0.release(unused);
            self.sender.0.notify_writable();
        }
        if std::mem::take(&mut self.pushed) {
            fence(Ordering::SeqCst);
            if self.sender.0.closed.load(Ordering::Acquire) {
                self.sender.0.discard();
            }
            return self.sender.0.wake_reader();
        }
        false
    }
}

impl<T> Drop for BatchPermit<'_, T> {
    fn drop(&mut self) {
        self.finish();
    }
}

impl<T> Receiver<T> {
    /// Replay already-consumed items (e.g. from UDP sniffing) ahead of queued ingress.
    pub fn prepend(&mut self, items: Vec<T>) {
        if items.is_empty() {
            return;
        }
        let Some(prefix) = &mut self.prefix else {
            // Reuse the inspected datagrams' backing allocation.
            self.prefix = Some(Box::new(items.into()));
            return;
        };
        for item in items.into_iter().rev() {
            prefix.push_front(item);
        }
    }

    fn pop_prefix(&mut self) -> Option<T> {
        let prefix = self.prefix.as_mut()?;
        let item = prefix.pop_front();
        if prefix.is_empty() {
            self.prefix = None;
        }
        item
    }

    #[inline]
    fn complete(&mut self, cost: usize) {
        self.shared.release(cost);
        self.shared
            .accounting
            .completed
            .fetch_add(cost, Ordering::Relaxed);
        self.shared.refresh_maybe();
        self.shared.notify_writable();
    }

    pub fn close_handle(&self) -> CloseHandle<T> {
        CloseHandle(self.shared.clone())
    }

    pub fn is_empty(&self) -> bool {
        self.prefix.as_ref().is_none_or(|prefix| prefix.is_empty()) && self.shared.items.is_empty()
    }

    /// Stop accepting sends and return the buffered prefix. Bound the snapshot
    /// even if a retained producer keeps filling newly released capacity.
    pub(crate) fn into_pending(mut self) -> Vec<T> {
        let count = self.prefix.as_ref().map_or(0, |p| p.len()) + self.shared.items.len();
        let mut pending = Vec::new();
        let _ = self.try_recv_many(&mut pending, count);
        pending
    }

    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        self.poll_read(cx, Self::try_recv)
    }

    fn poll_read<R>(
        &mut self,
        cx: &mut Context<'_>,
        mut read: impl FnMut(&mut Self) -> Result<R, TryRecvError>,
    ) -> Poll<Option<R>> {
        let budget = ready!(coop::poll_proceed(cx));
        let mut result = read(self);
        if matches!(result, Err(TryRecvError::Empty)) {
            // Always register again. A producer may have cleared reader_waiting
            // earlier but taken the latest waker only just before this poll.
            self.shared.readable.register(cx.waker());
            // Publish interest before rechecking the queue and final sender.
            self.shared.reader_waiting.store(true, Ordering::SeqCst);
            result = read(self);
            if !matches!(result, Err(TryRecvError::Empty)) {
                self.shared.reader_waiting.store(false, Ordering::Relaxed);
            }
        }
        match result {
            Ok(value) => {
                budget.made_progress();
                Poll::Ready(Some(value))
            }
            Err(TryRecvError::Empty) => Poll::Pending,
            Err(TryRecvError::Closed) => Poll::Ready(None),
        }
    }

    pub async fn recv(&mut self) -> Option<T> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }

    pub fn try_recv(&mut self) -> Result<T, TryRecvError> {
        if self.shared.closed.load(Ordering::Acquire) {
            self.prefix = None;
            return Err(TryRecvError::Closed);
        }
        if let Some(item) = self.pop_prefix() {
            return Ok(item);
        }
        if let Some((item, cost)) = self.shared.items.pop() {
            self.complete(cost);
            return Ok(item);
        }
        if self.shared.senders.load(Ordering::Acquire) == 0 {
            if let Some((item, cost)) = self.shared.items.pop() {
                self.complete(cost);
                return Ok(item);
            }
            Err(TryRecvError::Closed)
        } else {
            Err(TryRecvError::Empty)
        }
    }

    /// Drain up to `limit` queued items without blocking, releasing their byte
    /// credits in a single atomic completion.
    pub fn try_recv_many(&mut self, out: &mut Vec<T>, limit: usize) -> Result<usize, TryRecvError> {
        if limit == 0 {
            return Ok(0);
        }
        if self.shared.closed.load(Ordering::Acquire) {
            self.prefix = None;
            return Err(TryRecvError::Closed);
        }
        let mut count = 0;
        let mut cost = 0;
        while count < limit {
            if let Some(item) = self.pop_prefix() {
                out.push(item);
                count += 1;
                continue;
            }
            let Some((item, bytes)) = self.shared.items.pop() else {
                break;
            };
            out.push(item);
            cost += bytes;
            count += 1;
        }
        if count != 0 {
            if cost != 0 {
                self.complete(cost);
            }
            return Ok(count);
        }
        // A final sender could have pushed between the last pop and the
        // sender-count check. Reuse the single-item close protocol.
        self.try_recv().map(|item| {
            out.push(item);
            1
        })
    }

    pub async fn recv_many(&mut self, out: &mut Vec<T>, limit: usize) -> usize {
        std::future::poll_fn(|cx| self.poll_recv_many(cx, out, limit)).await
    }

    pub fn poll_recv_many(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut Vec<T>,
        limit: usize,
    ) -> Poll<usize> {
        if limit == 0 {
            return Poll::Ready(0);
        }
        self.poll_read(cx, |rx| rx.try_recv_many(out, limit))
            .map(Option::unwrap_or_default)
    }
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        self.shared.discard();
        self.shared.writable.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_late_wake_cannot_disarm_the_next_batch() {
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let (tx, mut rx) = channel(256, |_: &u8| 1);
        assert!(rx.poll_recv(&mut cx).is_pending());

        // Pause a producer between clearing the flag and taking the waker.
        assert!(tx.0.reader_waiting.swap(false, Ordering::AcqRel));
        assert!(rx.poll_recv(&mut cx).is_pending());
        tx.0.readable.wake();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(rx.poll_recv(&mut cx).is_pending());

        let mut batch = tx.try_reserve_many(2, 2).unwrap();
        batch.push(1);
        batch.push(2);
        assert!(batch.commit());
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        let mut next = tx.try_reserve_many(1, 1).unwrap();
        next.push(3);
        assert!(!next.commit());
        let mut out = vec![];
        assert_eq!(rx.try_recv_many(&mut out, 3), Ok(3));
        assert_eq!(out, [1, 2, 3]);
        assert_eq!(tx.0.accounting.bytes.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn partial_batches_return_unused_credits_and_drain_after_last_sender() {
        let (tx, mut rx) = channel(256, Vec::<u8>::len);
        assert!(matches!(tx.try_reserve_many(2, 512), Err(Error::Full)));
        let mut batch = tx.try_reserve_many(2, 160).unwrap();
        batch.push(vec![1; 80]);
        {
            let mut send = std::pin::pin!(tx.send(vec![2; 80]));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(send.as_mut().poll(&mut cx).is_pending());
            drop(batch);
            assert_eq!(send.poll(&mut cx), Poll::Ready(Ok(())));
        }
        drop(tx);
        rx.prepend(vec![vec![0]]);
        let mut out = vec![];
        assert_eq!(rx.recv_many(&mut out, 2).await, 2);
        assert_eq!(rx.recv_many(&mut out, 2).await, 1);
        assert_eq!(rx.recv_many(&mut out, 2).await, 0);
        assert_eq!(out, [vec![0], vec![1; 80], vec![2; 80]]);
        assert_eq!(rx.shared.accounting.bytes.load(Ordering::Acquire), 0);
    }

    #[test]
    fn closing_during_a_batch_discards_published_and_unused_credits() {
        let (tx, mut rx) = channel(256, Vec::<u8>::len);
        let mut batch = tx.try_reserve_many(2, 2).unwrap();
        batch.push(vec![1]);
        rx.close_handle().close();
        batch.push(vec![2]);
        drop(batch);
        assert_eq!(
            rx.try_recv_many(&mut Vec::new(), 2),
            Err(TryRecvError::Closed)
        );
        assert_eq!(rx.shared.accounting.bytes.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn consumption_grows_capacity_but_a_stalled_consumer_does_not() {
        let (tx, mut rx) = channel(128, Vec::<u8>::len);
        tx.try_send(vec![0; 80]).unwrap();
        assert_eq!(tx.try_send(vec![0; 80]), Err(Error::Full));
        tokio::time::advance(FEEDBACK_INTERVAL).await;
        assert_eq!(tx.try_send(vec![0; 80]), Err(Error::Full));
        for _ in 0..1024 {
            rx.try_recv().unwrap();
            tx.try_send(vec![0; 80]).unwrap();
        }
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut waiting = std::pin::pin!(tx.reserve(80));
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        tokio::time::advance(FEEDBACK_INTERVAL).await;
        for _ in 0..8 {
            tx.try_send(vec![0; 80]).unwrap();
        }
        // A producer can publish a larger budget without another receive.
        assert!(count.0.load(Ordering::Relaxed) > 0);
        assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
    }

    #[tokio::test]
    async fn replacing_a_blocked_reservation_releases_its_waiter() {
        let (tx, mut rx) = channel(256, Vec::<u8>::len);
        tx.try_send(vec![1; 128]).unwrap();
        let reservation = tx.reserve(128);
        tokio::pin!(reservation);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(reservation.as_mut().poll(&mut cx).is_pending());
        assert_eq!(tx.0.waiters.load(Ordering::Acquire), 1);
        reservation.set(tx.reserve(8));
        reservation.as_mut().await.unwrap().send(vec![2; 8]);
        assert_eq!(tx.0.waiters.load(Ordering::Acquire), 0);
        assert_eq!(rx.try_recv().unwrap(), vec![1; 128]);
        assert_eq!(rx.try_recv().unwrap(), vec![2; 8]);
        assert_eq!(tx.0.accounting.bytes.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn cancellation_returns_reservations_and_receiver_close_wakes_producers() {
        let (tx, mut rx) = channel(1, Vec::<u8>::len);
        let permit = tx.reserve(1024).await.unwrap();
        assert_eq!(tx.try_send(vec![1]), Err(Error::Full));
        drop(permit);
        tx.try_send(vec![2]).unwrap();
        assert_eq!(rx.recv().await.unwrap(), [2]);
        tx.try_send(vec![3]).unwrap();
        let waiting = tx.send(vec![4]);
        tokio::pin!(waiting);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(waiting.as_mut(), &mut cx).is_pending());
        drop(rx);
        assert_eq!(waiting.await, Err(Error::Closed));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn competing_producers_deliver_in_order_and_release_the_receiver() {
        let (tx, mut rx) = channel(256, |_: &(usize, usize)| 64);
        let mut producers = tokio::task::JoinSet::new();
        for producer in 0..8 {
            let tx = tx.clone();
            producers.spawn(async move {
                for sequence in 0..256 {
                    if sequence % 17 == 0 {
                        drop(tx.reserve(64).await.unwrap());
                    }
                    tx.send((producer, sequence)).await.unwrap();
                }
            });
        }
        drop(tx);
        let mut counts = [0; 8];
        while let Some((producer, sequence)) = rx.recv().await {
            assert_eq!(sequence, counts[producer]);
            counts[producer] += 1;
        }
        assert_eq!(counts, [256; 8]);
        while let Some(result) = producers.join_next().await {
            result.unwrap();
        }
    }

    #[tokio::test]
    async fn prepending_again_preserves_unread_prefix_and_queue_order() {
        let (tx, mut rx) = channel(128, |_: &u8| 1);
        tx.try_send(5).unwrap();
        rx.prepend(vec![1, 4]);
        assert_eq!(rx.recv().await, Some(1));
        rx.prepend(vec![2, 3]);
        let mut out = Vec::new();
        assert_eq!(rx.recv_many(&mut out, 4).await, 4);
        assert_eq!(out, [2, 3, 4, 5]);
        rx.prepend(vec![6]);
        rx.close_handle().close();
        assert_eq!(rx.recv().await, None);
    }

    #[test]
    fn try_recv_distinguishes_empty_final_item_and_closed() {
        let (tx, mut rx) = channel(128, Vec::<u8>::len);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(
            io::Error::from(TryRecvError::Empty).kind(),
            io::ErrorKind::WouldBlock
        );

        tx.try_send(vec![1, 2]).unwrap();
        drop(tx);
        assert_eq!(rx.try_recv(), Ok(vec![1, 2]));
        assert_eq!(rx.try_recv(), Err(TryRecvError::Closed));
        assert_eq!(
            io::Error::from(TryRecvError::Closed).kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
