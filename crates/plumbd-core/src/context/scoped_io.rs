use super::{CancelCause, CancelGuard, Context, WorkGuard};
use futures_util::task::AtomicWaker;
use std::{
    io,
    pin::Pin,
    ptr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicPtr, Ordering, fence},
    },
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct SlotValue<T> {
    io: T,
    _work: WorkGuard,
}

/// Lock-free ownership slot pairing an I/O handle with its [`WorkGuard`] so
/// hot-path polls acquire no mutex while `after_cancel` revokes even unpolled
/// I/O immediately and preserves strict `io`-before-`work` drop order on unwind.
struct SharedSlot<T: Send> {
    value: AtomicPtr<SlotValue<T>>,
    cause: OnceLock<CancelCause>,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl<T: Send> SharedSlot<T> {
    fn new(io: T, work: WorkGuard) -> Arc<Self> {
        let boxed = Box::into_raw(Box::new(SlotValue { io, _work: work }));
        Arc::new(Self {
            value: AtomicPtr::new(boxed),
            cause: OnceLock::new(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        })
    }

    fn closed_ptr() -> *mut SlotValue<T> {
        const {
            assert!(std::mem::align_of::<SlotValue<T>>() >= 2);
        }
        ptr::without_provenance_mut(1)
    }

    fn is_closed(&self) -> bool {
        self.value.load(Ordering::Acquire) == Self::closed_ptr()
    }

    fn take(&self) -> Option<Box<SlotValue<T>>> {
        let closed = Self::closed_ptr();
        let mut current = self.value.load(Ordering::Acquire);
        loop {
            if current.is_null() || current == closed {
                return None;
            }
            match self.value.compare_exchange_weak(
                current,
                ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                // SAFETY: CAS exclusively transfers the sole live Box owned by this slot.
                Ok(ptr) => return Some(unsafe { Box::from_raw(ptr) }),
                Err(next) => current = next,
            }
        }
    }

    fn put(&self, value: Box<SlotValue<T>>) {
        let ptr = Box::into_raw(value);
        if let Err(state) =
            self.value
                .compare_exchange(ptr::null_mut(), ptr, Ordering::Release, Ordering::Relaxed)
        {
            // SAFETY: CAS failed so `ptr` remains exclusively owned by this caller.
            // Dropping `SlotValue` drops `io` strictly before `_work`.
            drop(unsafe { Box::from_raw(ptr) });
            debug_assert_eq!(state, Self::closed_ptr(), "occupied I/O slot");
        }
    }

    fn close(&self, cause: Option<CancelCause>) {
        struct WakeWaiters<'a, T: Send>(&'a SharedSlot<T>);
        impl<T: Send> Drop for WakeWaiters<'_, T> {
            fn drop(&mut self) {
                self.0.reader.wake();
                self.0.writer.wake();
            }
        }

        if let Some(cause) = cause {
            let _ = self.cause.set(cause);
        }
        let closed = Self::closed_ptr();
        let prev = self.value.swap(closed, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        let _wake = WakeWaiters(self);
        if !prev.is_null() && prev != closed {
            // SAFETY: `swap` transferred sole ownership of the live Box.
            drop(unsafe { Box::from_raw(prev) });
        }
    }

    fn with<R>(&self, op: impl FnOnce(&mut T) -> R) -> Option<R> {
        let value = self.take()?;
        Some(self.run_checked_out(value, op))
    }

    fn run_checked_out<R>(&self, mut value: Box<SlotValue<T>>, op: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = UnwindClose::new(self);
        let result = op(&mut value.io);
        guard.disarm();
        self.put(value);
        result
    }

    fn poll_checked_out<R>(
        &self,
        waker_slot: WakerSlot,
        cx: &mut TaskContext<'_>,
        op: impl FnOnce(&mut T, &mut TaskContext<'_>) -> Poll<R>,
        on_closed: impl FnOnce(Option<&CancelCause>) -> R,
    ) -> Poll<R> {
        let waker = match waker_slot {
            WakerSlot::Read => &self.reader,
            WakerSlot::Write => &self.writer,
        };
        let value = match self.take() {
            Some(value) => value,
            None => {
                if self.is_closed() {
                    return Poll::Ready(on_closed(self.cause.get()));
                }
                waker.register(cx.waker());
                fence(Ordering::SeqCst);
                match self.take() {
                    Some(value) => value,
                    None => {
                        return if self.is_closed() {
                            Poll::Ready(on_closed(self.cause.get()))
                        } else {
                            Poll::Pending
                        };
                    }
                }
            }
        };

        let poll = self.run_checked_out(value, |io| op(io, cx));
        if poll.is_pending() {
            waker.register(cx.waker());
            fence(Ordering::SeqCst);
            if self.is_closed() {
                return Poll::Ready(on_closed(self.cause.get()));
            }
        }
        poll
    }
}

#[derive(Clone, Copy)]
enum WakerSlot {
    Read,
    Write,
}

struct UnwindClose<'a, T: Send> {
    slot: &'a SharedSlot<T>,
    armed: bool,
}

impl<'a, T: Send> UnwindClose<'a, T> {
    fn new(slot: &'a SharedSlot<T>) -> Self {
        Self { slot, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<T: Send> Drop for UnwindClose<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            self.slot.close(None);
        }
    }
}

impl<T: Send> Drop for SharedSlot<T> {
    fn drop(&mut self) {
        self.close(None);
    }
}

fn attach_slot_cancel<T: Send + 'static>(ctx: &Context, slot: &Arc<SharedSlot<T>>) -> CancelGuard {
    let weak = Arc::downgrade(slot);
    ctx.after_cancel(move |cause| {
        if let Some(slot) = weak.upgrade() {
            slot.close(Some(cause));
        }
    })
}

/// Wraps an `AsyncRead + AsyncWrite` stream with a [`Context`] using `after_cancel`:
/// when the context cancels, the underlying stream is dropped immediately (even if
/// never polled again) and any waiting reader/writer is woken, with zero mutexes
/// on the hot path, zero parked background tasks, and strict `io`-before-`work`
/// drop ordering even if an inner poll panics.
pub struct ScopedStream<T: Send + 'static> {
    ctx: Context,
    slot: Arc<SharedSlot<T>>,
    _cancel_guard: CancelGuard,
}

impl<T: Send + 'static> ScopedStream<T> {
    pub fn new(ctx: &Context, io: T) -> Result<Self, CancelCause> {
        let work = ctx.track()?;
        let slot = SharedSlot::new(io, work);
        let cancel_guard = attach_slot_cancel(ctx, &slot);
        Ok(Self {
            ctx: ctx.clone(),
            slot,
            _cancel_guard: cancel_guard,
        })
    }
}

impl<T: Send + 'static> Drop for ScopedStream<T> {
    fn drop(&mut self) {
        self.slot.close(None);
    }
}

fn stream_closed_error(kind: io::ErrorKind, cause: Option<&CancelCause>) -> io::Error {
    match cause {
        Some(cause) => io::Error::new(kind, cause.clone()),
        None => io::Error::new(kind, "stream closed"),
    }
}

impl<T: AsyncRead + Unpin + Send + 'static> AsyncRead for ScopedStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.slot.poll_checked_out(
            WakerSlot::Read,
            cx,
            |io, cx| Pin::new(io).poll_read(cx, buf),
            |cause| Err(stream_closed_error(io::ErrorKind::ConnectionAborted, cause)),
        )
    }
}

impl<T: AsyncWrite + Unpin + Send + 'static> AsyncWrite for ScopedStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_write(cx, buf),
            |cause| Err(stream_closed_error(io::ErrorKind::BrokenPipe, cause)),
        )
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_write_vectored(cx, bufs),
            |cause| Err(stream_closed_error(io::ErrorKind::BrokenPipe, cause)),
        )
    }

    fn is_write_vectored(&self) -> bool {
        self.slot.with(|io| io.is_write_vectored()).unwrap_or(false)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_flush(cx),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_shutdown(cx),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }
}

impl<T: crate::ProxyStream + 'static> crate::ProxyStream for ScopedStream<T> {
    fn poll_direct(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_direct(cx),
            |_| Ok(false),
        )
    }

    fn take_over(
        self: Pin<&mut Self>,
        prefix: &mut bytes::Bytes,
        peer: &mut Option<crate::BoxStream>,
        counters: &Arc<crate::TrafficCounters>,
    ) -> Option<crate::BoxFuture<'static, crate::TcpRelayResult>> {
        struct ScopedTakeOver<T: Send + 'static> {
            // Tuple field order drops `fut` strictly before `io`, and `SlotValue`
            // drops `(fut, io)` strictly before `_work`, even on panic or unpolled abort.
            slot: Arc<SharedSlot<(crate::BoxFuture<'static, crate::TcpRelayResult>, T)>>,
            _cancel_guard: CancelGuard,
        }

        impl<T: Send + 'static> Drop for ScopedTakeOver<T> {
            fn drop(&mut self) {
                self.slot.close(None);
            }
        }

        impl<T: Send + 'static> Future for ScopedTakeOver<T> {
            type Output = crate::TcpRelayResult;

            fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
                let poll = self.slot.poll_checked_out(
                    WakerSlot::Read,
                    cx,
                    |(fut, _io), cx| fut.as_mut().poll(cx),
                    |cause| {
                        Err(crate::TcpRelayError::Cancelled(
                            cause.cloned().unwrap_or(CancelCause::Cancelled),
                        ))
                    },
                );
                if poll.is_ready() {
                    self.slot.close(None);
                }
                poll
            }
        }

        let this = self.get_mut();
        let mut value = this.slot.take()?;
        let mut close_on_unwind = UnwindClose::new(&this.slot);
        let fut = Pin::new(&mut value.io).take_over(prefix, peer, counters);
        close_on_unwind.disarm();
        let Some(fut) = fut else {
            this.slot.put(value);
            return None;
        };
        let SlotValue { io, _work: work } = *value;
        let take_over_slot = SharedSlot::new((fut, io), work);
        let cancel_guard = attach_slot_cancel(&this.ctx, &take_over_slot);
        let scoped = ScopedTakeOver {
            slot: take_over_slot,
            _cancel_guard: cancel_guard,
        };
        this.slot.close(None);
        Some(Box::pin(scoped))
    }

    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut crate::ChunkBuffer,
    ) -> Poll<io::Result<bytes::Bytes>> {
        self.slot.poll_checked_out(
            WakerSlot::Read,
            cx,
            |io, cx| Pin::new(io).poll_read_chunk(cx, buffer),
            |cause| Err(stream_closed_error(io::ErrorKind::ConnectionAborted, cause)),
        )
    }

    fn poll_write_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &mut bytes::Bytes,
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_write_chunk(cx, bytes),
            |cause| Err(stream_closed_error(io::ErrorKind::BrokenPipe, cause)),
        )
    }

    fn needs_consume_chunk(&self) -> bool {
        self.slot
            .with(|io| io.needs_consume_chunk())
            .unwrap_or(false)
    }

    fn consume_chunk(self: Pin<&mut Self>, bytes: usize) {
        let _ = self.slot.with(|io| Pin::new(io).consume_chunk(bytes));
    }

    fn prefers_chunk_io(&self) -> bool {
        self.slot.with(|io| io.prefers_chunk_io()).unwrap_or(false)
    }
}

/// Wraps a [`crate::PacketIo`] handle with a [`Context`] using the same
/// lock-free revocation slot as [`ScopedStream`].
pub struct ScopedPacketIo<T: crate::PacketIo + 'static> {
    slot: Arc<SharedSlot<T>>,
    _cancel_guard: CancelGuard,
}

impl<T: crate::PacketIo + 'static> ScopedPacketIo<T> {
    pub fn new(ctx: &Context, io: T) -> Result<Self, CancelCause> {
        let work = ctx.track()?;
        let slot = SharedSlot::new(io, work);
        let cancel_guard = attach_slot_cancel(ctx, &slot);
        Ok(Self {
            slot,
            _cancel_guard: cancel_guard,
        })
    }
}

impl<T: crate::PacketIo + 'static> Drop for ScopedPacketIo<T> {
    fn drop(&mut self) {
        self.slot.close(None);
    }
}

impl<T: crate::PacketIo + 'static> crate::PacketIo for ScopedPacketIo<T> {
    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<bytes::Bytes>,
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Read,
            cx,
            |io, cx| io.poll_recv(cx, out),
            |_| Ok(0),
        )
    }

    fn poll_send(
        &mut self,
        cx: &mut TaskContext<'_>,
        packets: &[bytes::Bytes],
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| io.poll_send(cx, packets),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CancelHandle;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn scoped_stream_revokes_idle_io_allows_self_cancel_and_preserves_panic_drop_order() {
        let (root, cancel) = Context::root();
        let (client, mut peer) = tokio::io::duplex(64);
        let mut scoped = ScopedStream::new(&root, client).unwrap();

        peer.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        scoped.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        let read_task = tokio::spawn(async move {
            let mut out = [0u8; 4];
            scoped.read(&mut out).await
        });
        tokio::task::yield_now().await;

        cancel.cancel();
        let err = read_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        root.wait().await;

        struct SelfCancellingReader(Option<CancelHandle>);
        impl AsyncRead for SelfCancellingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if let Some(cancel) = self.0.take() {
                    cancel.cancel();
                }
                Poll::Pending
            }
        }
        let (ctx2, cancel2) = Context::root();
        let mut self_cancel =
            ScopedStream::new(&ctx2, SelfCancellingReader(Some(cancel2))).unwrap();
        let mut out = [0u8; 4];
        let err = self_cancel.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        ctx2.wait().await;

        struct PanickingReader {
            ctx: Context,
            saw_active_in_drop: Arc<AtomicBool>,
        }
        impl Drop for PanickingReader {
            fn drop(&mut self) {
                if self.ctx.node.active_work.load(Ordering::SeqCst) > 0 {
                    self.saw_active_in_drop.store(true, Ordering::SeqCst);
                }
            }
        }
        impl AsyncRead for PanickingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                panic!("poll failed");
            }
        }
        let (ctx3, _c3) = Context::root();
        let saw_active = Arc::new(AtomicBool::new(false));
        let mut panicking = ScopedStream::new(
            &ctx3,
            PanickingReader {
                ctx: ctx3.clone(),
                saw_active_in_drop: saw_active.clone(),
            },
        )
        .unwrap();
        let joined = tokio::spawn(async move {
            let mut out = [0u8; 4];
            let _ = panicking.read(&mut out).await;
        })
        .await;
        assert!(joined.is_err());
        ctx3.wait().await;
        assert!(saw_active.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn scoped_packet_io_revokes_unpolled_io_and_wakes_waiter_on_cancel() {
        struct IdlePacketIo(Arc<AtomicBool>);
        impl Drop for IdlePacketIo {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        impl crate::PacketIo for IdlePacketIo {
            fn poll_recv(
                &mut self,
                _cx: &mut TaskContext<'_>,
                _out: &mut Vec<bytes::Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_send(
                &mut self,
                _cx: &mut TaskContext<'_>,
                _packets: &[bytes::Bytes],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }

        let (ctx, cancel) = Context::root();
        let dropped = Arc::new(AtomicBool::new(false));
        let mut scoped = ScopedPacketIo::new(&ctx, IdlePacketIo(dropped.clone())).unwrap();
        cancel.cancel();
        ctx.wait().await;
        assert!(dropped.load(Ordering::Acquire));

        let mut out = Vec::new();
        assert_eq!(
            std::future::poll_fn(|cx| crate::PacketIo::poll_recv(&mut scoped, cx, &mut out))
                .await
                .unwrap(),
            0
        );
        let err = std::future::poll_fn(|cx| {
            crate::PacketIo::poll_send(&mut scoped, cx, &[bytes::Bytes::from_static(b"x")])
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
