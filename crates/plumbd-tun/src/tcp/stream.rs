use super::{Shared, direct, reset_error};
use bytes::{Buf, Bytes};
use plumbd_core::{BoxFuture, BoxStream, ChunkBuffer, ProxyStream, TrafficCounters};
use std::{
    io,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
    task::coop,
};

pub(crate) struct Stream {
    shared: Arc<Shared>,
    head: Bytes,
    read_eof: bool,
    write_eof: bool,
}

impl Stream {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            head: Bytes::new(),
            read_eof: false,
            write_eof: false,
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !(self.read_eof && self.write_eof) {
            self.shared.abort.store(true, Ordering::Release);
        }
        self.shared.wake();
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let budget = ready!(coop::poll_proceed(cx));
        self.shared.reader.register(cx.waker());
        if self.shared.reset.load(Ordering::Acquire) {
            return Poll::Ready(Err(reset_error()));
        }
        let before = out.filled().len();
        while out.remaining() != 0 {
            if self.head.is_empty() {
                let Some(bytes) = self.shared.incoming.pop() else {
                    break;
                };
                self.head = bytes;
            }
            let n = out.remaining().min(self.head.len());
            out.put_slice(&self.head[..n]);
            self.head.advance(n);
        }
        let n = out.filled().len() - before;
        if n != 0 {
            let old = self.shared.rx.outstanding.fetch_sub(n, Ordering::AcqRel);
            debug_assert!(old >= n);
            self.shared.rx.released.fetch_add(n, Ordering::Release);
            self.shared.wake();
            budget.made_progress();
            return Poll::Ready(Ok(()));
        }
        if self.shared.eof.load(Ordering::Acquire) {
            if let Some(bytes) = self.shared.incoming.pop() {
                self.head = bytes;
                return self.poll_read(cx, out);
            }
            self.read_eof = true;
            budget.made_progress();
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let budget = ready!(coop::poll_proceed(cx));
        self.shared.writer.register(cx.waker());
        if self.shared.reset.load(Ordering::Acquire) {
            return Poll::Ready(Err(reset_error()));
        }
        if self.write_eof {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let available = self
            .shared
            .tx
            .target
            .load(Ordering::Acquire)
            .saturating_sub(self.shared.tx.outstanding.load(Ordering::Acquire));
        let n = data.len().min(available).min(65536);
        if n == 0 {
            return Poll::Pending;
        }
        let bytes = self.shared.pool.copy(&data[..n]);
        self.shared.tx.outstanding.fetch_add(n, Ordering::Release);
        self.shared.outgoing.push(bytes);
        self.shared.wake();
        budget.made_progress();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shared.reset.load(Ordering::Acquire) {
            Poll::Ready(Err(reset_error()))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shared.reset.load(Ordering::Acquire) {
            return Poll::Ready(Err(reset_error()));
        }
        self.write_eof = true;
        self.shared.finish.store(true, Ordering::Release);
        self.shared.wake();
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for Stream {
    fn take_over<'a>(
        mut self: Pin<&'a mut Self>,
        prefix: &mut Bytes,
        peer: &mut Option<BoxStream>,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'a, io::Result<()>>> {
        if self.read_eof || self.write_eof {
            return None;
        }
        let peer = peer.take()?;
        let prefix = std::mem::take(prefix);
        let head = std::mem::take(&mut self.head);
        if self.shared.reset.load(Ordering::Acquire) || self.shared.retired.load(Ordering::Acquire)
        {
            drop((peer, prefix, head));
            self.read_eof = true;
            self.write_eof = true;
            return Some(Box::pin(async { Err(reset_error()) }));
        }
        let (done, completion) = oneshot::channel();
        self.shared.attachment.push(direct::Attachment {
            peer,
            prefix,
            head,
            counters: counters.clone(),
            done,
        });
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.shared.retired.load(Ordering::Relaxed) {
            while let Some(attachment) = self.shared.attachment.pop() {
                drop(attachment);
            }
        } else {
            self.shared.wake();
        }
        let cancellation = direct::Cancellation {
            shared: self.shared.clone(),
            armed: true,
        };
        Some(Box::pin(async move {
            completion.await.map_err(|_| reset_error())??;
            cancellation.complete();
            self.read_eof = true;
            self.write_eof = true;
            Ok(())
        }))
    }

    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let budget = ready!(coop::poll_proceed(cx));
        self.shared.reader.register(cx.waker());
        if self.shared.reset.load(Ordering::Acquire) {
            return Poll::Ready(Err(reset_error()));
        }
        if self.head.is_empty()
            && let Some(bytes) = self.shared.incoming.pop()
        {
            self.head = bytes;
        }
        if !self.head.is_empty() {
            budget.made_progress();
            return Poll::Ready(Ok(std::mem::take(&mut self.head)));
        }
        if self.shared.eof.load(Ordering::Acquire) {
            if let Some(bytes) = self.shared.incoming.pop() {
                budget.made_progress();
                return Poll::Ready(Ok(bytes));
            }
            self.read_eof = true;
            Poll::Ready(Ok(Bytes::new()))
        } else {
            Poll::Pending
        }
    }

    fn needs_consume_chunk(&self) -> bool {
        true
    }

    fn consume_chunk(self: Pin<&mut Self>, n: usize) {
        let old = self.shared.rx.outstanding.fetch_sub(n, Ordering::AcqRel);
        debug_assert!(old >= n);
        self.shared.rx.released.fetch_add(n, Ordering::Release);
        self.shared.wake();
    }

    fn poll_write_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        let budget = ready!(coop::poll_proceed(cx));
        self.shared.writer.register(cx.waker());
        if self.shared.reset.load(Ordering::Acquire) {
            return Poll::Ready(Err(reset_error()));
        }
        if self.write_eof {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let available = self
            .shared
            .tx
            .target
            .load(Ordering::Acquire)
            .saturating_sub(self.shared.tx.outstanding.load(Ordering::Acquire));
        let n = bytes.len().min(available);
        if n == 0 {
            return Poll::Pending;
        }
        self.shared.tx.outstanding.fetch_add(n, Ordering::Release);
        self.shared.outgoing.push(bytes.split_to(n));
        self.shared.wake();
        budget.made_progress();
        Poll::Ready(Ok(n))
    }
}
