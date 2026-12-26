//! Established sockets execute on the flow's worker after policy routing.

use super::*;
use TcpOperation::{Flush, Read, Shutdown, Write};
use TcpSide::{Client, Upstream};
use bytes::Buf;
use plumbd_core::{BoxStream, ChunkBuffer, TrafficCounters};
use std::{
    collections::VecDeque,
    io::IoSlice,
    task::{Poll, Waker, ready},
};
use tokio::sync::oneshot;

pub(super) struct Attachment {
    pub peer: BoxStream,
    /// Bytes already read from `Stream` (e.g. during lossless sniffing) before
    /// handoff; NOT counted in `rx.outstanding`.
    pub prefix: Bytes,
    /// Unread suffix of the chunk partially consumed by `Stream` (still counted in `rx.outstanding`).
    pub head: Bytes,
    pub counters: Arc<TrafficCounters>,
    pub done: oneshot::Sender<(TcpRelayResult, BoxStream)>,
}

impl Attachment {
    pub fn finish(self, result: TcpRelayResult) {
        // Dropping the peer releases its lease and can cancel the waiting
        // session. Keep it alive until the session receives the result.
        let _ = self.done.send((result, self.peer));
    }
}

pub(super) struct Cancellation {
    pub shared: Arc<Shared>,
    pub armed: bool,
}

impl Cancellation {
    pub fn complete(mut self) {
        self.armed = false;
    }
}

impl Drop for Cancellation {
    fn drop(&mut self) {
        if self.armed {
            self.shared.abort.store(true, Ordering::Release);
            self.shared.wake();
        }
    }
}

struct State {
    attachment: Attachment,
    buffer: ChunkBuffer,
    prefix_len: usize,
    vectored: bool,
    upload: VecDeque<Bytes>,
    download: Bytes,
    needs_consume: bool,
    peer_eof: bool,
    upload_done: bool,
}

pub(super) struct Direct {
    waker: Waker,
    state: State,
}

impl Direct {
    pub fn new(mut attachment: Attachment, waker: Waker) -> Self {
        let mut upload = VecDeque::new();
        let prefix_len = attachment.prefix.len();
        if prefix_len != 0 {
            upload.push_back(std::mem::take(&mut attachment.prefix));
        }
        let head = std::mem::take(&mut attachment.head);
        if !head.is_empty() {
            upload.push_back(head);
        }
        let vectored = attachment.peer.is_write_vectored();
        let needs_consume = attachment.peer.needs_consume_chunk();
        Self {
            waker,
            state: State {
                attachment,
                buffer: ChunkBuffer::default(),
                prefix_len,
                vectored,
                upload,
                download: Bytes::new(),
                needs_consume,
                peer_eof: false,
                upload_done: false,
            },
        }
    }

    pub fn poll(
        &mut self,
        socket: &mut tcp::Socket<Storage>,
        shared: &Shared,
    ) -> TcpRelayResult<bool> {
        let mut cx = Context::from_waker(&self.waker);
        let upload = self.state.upload(socket, shared, &mut cx)?;
        let download = self.state.download(socket, shared, &mut cx)?;
        Ok(upload.is_ready() && download.is_ready())
    }

    pub fn finish(self, result: TcpRelayResult) {
        self.state.attachment.finish(result);
    }
}

impl State {
    fn release_upload_credit(shared: &Shared, count: usize) {
        if count > 0 {
            let old = shared.rx.outstanding.fetch_sub(count, Ordering::Relaxed);
            debug_assert!(old >= count);
            shared.rx.released.fetch_add(count, Ordering::Relaxed);
        }
    }

    fn upload(
        &mut self,
        socket: &mut tcp::Socket<Storage>,
        shared: &Shared,
        cx: &mut Context<'_>,
    ) -> Poll<TcpRelayResult> {
        if self.upload_done {
            return Poll::Ready(Ok(()));
        }
        while self.upload.len() < 32 {
            let Some(bytes) = shared.incoming.pop() else {
                break;
            };
            self.upload.push_back(bytes);
        }
        if self.upload.len() < 32 && socket.can_recv() {
            socket
                .recv_buffer(|storage| {
                    let rx = storage.as_rx_mut();
                    let mut count = 0;
                    while self.upload.len() < 32 {
                        let Some(bytes) = rx.take() else {
                            break;
                        };
                        count += bytes.len();
                        self.upload.push_back(bytes);
                    }
                    shared.rx.outstanding.fetch_add(count, Ordering::Relaxed);
                    (count, ())
                })
                .map_err(|e| Client.error(Read, io::Error::other(e)))?;
        }

        for _ in 0..32 {
            let Some(front) = self.upload.front_mut() else {
                break;
            };
            let count = if self.vectored {
                ready!(self.write_vectors(cx)).map_err(|e| Upstream.error(Write, e))?
            } else {
                // A stream without writev would consume only the first slice.
                // Give it a chance to take the storage as well.
                let n = ready!(self.attachment.peer.as_mut().poll_write_chunk(cx, front))
                    .map_err(|e| Upstream.error(Write, e))?;
                if front.is_empty() {
                    self.upload.pop_front();
                }
                n
            };
            if count == 0 {
                return Poll::Ready(Err(Upstream.error(Write, io::ErrorKind::WriteZero)));
            }
            // Sniffed bytes have already returned their receive credit.
            let prefix = count.min(self.prefix_len);
            self.prefix_len -= prefix;
            Self::release_upload_credit(shared, count - prefix);
            self.attachment.counters.add_tx_bytes(count as u64);
            if self.vectored {
                break;
            }
        }

        if !self.upload.is_empty() || socket.can_recv() || !shared.incoming.is_empty() {
            shared.wake();
        } else if !socket.may_recv() {
            ready!(self.attachment.peer.as_mut().poll_shutdown(cx))
                .map_err(|e| Upstream.error(Shutdown, e))?;
            self.upload_done = true;
            return Poll::Ready(Ok(()));
        } else {
            ready!(self.attachment.peer.as_mut().poll_flush(cx))
                .map_err(|e| Upstream.error(Flush, e))?;
        }
        Poll::Pending
    }

    fn write_vectors(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut vectors = [IoSlice::new(&[]); 32];
        debug_assert!(self.upload.len() <= vectors.len());
        for (slot, bytes) in vectors.iter_mut().zip(&self.upload) {
            debug_assert!(!bytes.is_empty());
            *slot = IoSlice::new(bytes);
        }
        let count = ready!(
            self.attachment
                .peer
                .as_mut()
                .poll_write_vectored(cx, &vectors[..self.upload.len()])
        )?;
        let mut remaining = count;
        while let Some(front) = self.upload.front_mut() {
            if remaining < front.len() {
                front.advance(remaining);
                remaining = 0;
                break;
            }
            remaining -= front.len();
            self.upload.pop_front();
        }
        debug_assert_eq!(remaining, 0);
        Poll::Ready(Ok(count))
    }

    fn download(
        &mut self,
        socket: &mut tcp::Socket<Storage>,
        shared: &Shared,
        cx: &mut Context<'_>,
    ) -> Poll<TcpRelayResult> {
        while let Some(bytes) = shared.outgoing.pop() {
            socket
                .send_buffer(|storage| (storage.as_tx_mut().push(bytes), ()))
                .map_err(|e| Client.error(Write, io::Error::other(e)))?;
        }
        let mut rx_bytes = 0u64;
        for _ in 0..32 {
            if self.peer_eof && self.download.is_empty() {
                self.attachment.counters.add_rx_bytes(rx_bytes);
                return Poll::Ready(Ok(()));
            }
            let available = shared
                .tx
                .target
                .load(Ordering::Relaxed)
                .saturating_sub(shared.tx.outstanding.load(Ordering::Relaxed));
            if available == 0 {
                self.attachment.counters.add_rx_bytes(rx_bytes);
                return Poll::Pending;
            }
            if self.download.is_empty() {
                match self
                    .attachment
                    .peer
                    .as_mut()
                    .poll_read_chunk(cx, &mut self.buffer)
                {
                    Poll::Ready(Ok(chunk)) => self.download = chunk,
                    Poll::Ready(Err(err)) => {
                        self.attachment.counters.add_rx_bytes(rx_bytes);
                        return Poll::Ready(Err(Upstream.error(Read, err)));
                    }
                    Poll::Pending => {
                        self.attachment.counters.add_rx_bytes(rx_bytes);
                        return Poll::Pending;
                    }
                }
                if self.download.is_empty() {
                    self.peer_eof = true;
                    socket.close();
                    self.attachment.counters.add_rx_bytes(rx_bytes);
                    return Poll::Ready(Ok(()));
                }
            }
            let count = available.min(self.download.len());
            let bytes = self.download.split_to(count);
            shared.tx.outstanding.fetch_add(count, Ordering::Relaxed);
            if let Err(err) = socket
                .send_buffer(|storage| (storage.as_tx_mut().push(bytes), ()))
                .map_err(io::Error::other)
            {
                self.attachment.counters.add_rx_bytes(rx_bytes);
                return Poll::Ready(Err(Client.error(Write, err)));
            }
            if self.needs_consume {
                self.attachment.peer.as_mut().consume_chunk(count);
            }
            rx_bytes += count as u64;
            if rx_bytes >= 256 * 1024 {
                break;
            }
        }
        self.attachment.counters.add_rx_bytes(rx_bytes);
        shared.wake();
        Poll::Pending
    }
}
