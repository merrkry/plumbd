use super::{Shared, TcpRelayResult, direct};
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
    // Register only when the operation would block. Recheck after registration
    // so a concurrent enqueue, reset or FIN cannot leave us asleep.
    fn poll_head(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut registered = false;
        loop {
            if let Some(&failure) = self.shared.failure.get() {
                return Poll::Ready(Err(failure.into()));
            }
            // Read EOF before the last pop. FIN is published after all data.
            let eof = self.shared.eof.load(Ordering::Acquire);
            if self.head.is_empty()
                && let Some(bytes) = self.shared.incoming.pop()
            {
                self.head = bytes;
            }
            if !self.head.is_empty() || eof {
                self.read_eof = self.head.is_empty();
                return Poll::Ready(Ok(()));
            }
            if registered {
                return Poll::Pending;
            }
            self.shared.reader.register(cx.waker());
            registered = true;
        }
    }

    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        len: usize,
        take: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<usize>> {
        let budget = ready!(coop::poll_proceed(cx));
        let mut registered = false;
        loop {
            if let Some(&failure) = self.shared.failure.get() {
                return Poll::Ready(Err(failure.into()));
            }
            if self.write_eof {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if len == 0 {
                return Poll::Ready(Ok(0));
            }
            let tx = &self.shared.tx;
            let available = tx
                .target
                .load(Ordering::Acquire)
                .saturating_sub(tx.outstanding.load(Ordering::Acquire));
            let n = len.min(available);
            if n != 0 {
                let bytes = take(n);
                tx.outstanding.fetch_add(n, Ordering::Release);
                self.shared.outgoing.push(bytes);
                self.shared.wake();
                budget.made_progress();
                return Poll::Ready(Ok(n));
            }
            if registered {
                return Poll::Pending;
            }
            self.shared.writer.register(cx.waker());
            registered = true;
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
        ready!(self.poll_head(cx))?;
        let before = out.filled().len();
        while !self.head.is_empty() {
            let n = out.remaining().min(self.head.len());
            out.put_slice(&self.head[..n]);
            self.head.advance(n);
            if out.remaining() == 0 {
                break;
            }
            let Some(bytes) = self.shared.incoming.pop() else {
                break;
            };
            self.head = bytes;
        }
        let n = out.filled().len() - before;
        if n != 0 {
            self.consume_chunk(n);
        }
        budget.made_progress();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, data.len().min(65536), |n| {
            self.shared.pool.copy(&data[..n])
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(&failure) = self.shared.failure.get() {
            Poll::Ready(Err(failure.into()))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(&failure) = self.shared.failure.get() {
            return Poll::Ready(Err(failure.into()));
        }
        self.write_eof = true;
        self.shared.finish.store(true, Ordering::Release);
        self.shared.wake();
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for Stream {
    fn take_over(
        mut self: Pin<&mut Self>,
        prefix: &mut Bytes,
        peer: &mut Option<BoxStream>,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'static, TcpRelayResult>> {
        if self.read_eof || self.write_eof {
            return None;
        }
        let peer = peer.take()?;
        let prefix = std::mem::take(prefix);
        let head = std::mem::take(&mut self.head);
        self.read_eof = true;
        self.write_eof = true;
        if self.shared.failure.get().is_some() || self.shared.retired.load(Ordering::Acquire) {
            drop((peer, prefix, head));
            let error = self.shared.relay_error();
            return Some(Box::pin(async move { Err(error) }));
        }
        let (done, completion) = oneshot::channel();
        *self.shared.attachment.lock() = Some(direct::Attachment {
            peer,
            prefix,
            head,
            counters: counters.clone(),
            done,
        });
        self.shared.has_attachment.store(true, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.shared.retired.load(Ordering::Relaxed) {
            if let Some(attachment) = self.shared.attachment.lock().take() {
                attachment.finish(Err(self.shared.relay_error()));
            }
        } else {
            self.shared.wake();
        }
        let cancellation = direct::Cancellation {
            shared: self.shared.clone(),
            armed: true,
        };
        Some(Box::pin(async move {
            let (result, _peer) = completion
                .await
                .map_err(|_| cancellation.shared.relay_error())?;
            cancellation.complete();
            result
        }))
    }

    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let budget = ready!(coop::poll_proceed(cx));
        ready!(self.poll_head(cx))?;
        budget.made_progress();
        Poll::Ready(Ok(std::mem::take(&mut self.head)))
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
        self.poll_send(cx, bytes.len(), |n| bytes.split_to(n))
    }
}
