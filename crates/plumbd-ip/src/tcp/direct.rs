//! Established sockets execute on the flow's worker after policy routing.

use super::*;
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
    pub done: oneshot::Sender<io::Result<()>>,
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
    prefix: Bytes,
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
        let prefix = std::mem::take(&mut attachment.prefix);
        let head = std::mem::take(&mut attachment.head);
        if !head.is_empty() {
            upload.push_back(head);
        }
        let needs_consume = attachment.peer.needs_consume_chunk();
        Self {
            waker,
            state: State {
                attachment,
                buffer: ChunkBuffer::default(),
                prefix,
                upload,
                download: Bytes::new(),
                needs_consume,
                peer_eof: false,
                upload_done: false,
            },
        }
    }

    pub fn poll(&mut self, socket: &mut tcp::Socket<Storage>, shared: &Shared) -> io::Result<bool> {
        let mut cx = Context::from_waker(&self.waker);
        let upload = self.state.upload(socket, shared, &mut cx)?;
        let download = self.state.download(socket, shared, &mut cx)?;
        Ok(upload.is_ready() && download.is_ready())
    }

    pub fn finish(self, result: io::Result<()>) {
        let _ = self.state.attachment.done.send(result);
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
    ) -> Poll<io::Result<()>> {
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
                .map_err(io::Error::other)?;
        }

        if !self.prefix.is_empty() || !self.upload.is_empty() {
            let mut vectors = [IoSlice::new(&[]); 32];
            let mut vec_len = 0usize;
            if !self.prefix.is_empty() {
                vectors[0] = IoSlice::new(&self.prefix);
                vec_len = 1;
            }
            for bytes in &self.upload {
                if vec_len == vectors.len() {
                    break;
                }
                debug_assert!(!bytes.is_empty());
                vectors[vec_len] = IoSlice::new(bytes);
                vec_len += 1;
            }
            let count = ready!(
                self.attachment
                    .peer
                    .as_mut()
                    .poll_write_vectored(cx, &vectors[..vec_len])
            )?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            debug_assert!(
                count <= self.prefix.len() + self.upload.iter().map(Bytes::len).sum::<usize>()
            );

            let from_prefix = count.min(self.prefix.len());
            if from_prefix > 0 {
                self.prefix.advance(from_prefix);
            }
            let from_upload = count - from_prefix;
            let mut remaining = from_upload;
            while remaining > 0 {
                #[expect(
                    clippy::expect_used,
                    reason = "AsyncWrite accepted a prefix of the offered vectors still held in upload"
                )]
                let front = self.upload.front_mut().expect("accepted upload block");
                let consumed = remaining.min(front.len());
                front.advance(consumed);
                remaining -= consumed;
                if front.is_empty() {
                    self.upload.pop_front();
                }
            }
            Self::release_upload_credit(shared, from_upload);
            self.attachment.counters.add_tx_bytes(count as u64);
        }

        if !self.prefix.is_empty()
            || !self.upload.is_empty()
            || socket.can_recv()
            || !shared.incoming.is_empty()
        {
            shared.wake();
        } else if !socket.may_recv() {
            ready!(self.attachment.peer.as_mut().poll_shutdown(cx))?;
            self.upload_done = true;
            return Poll::Ready(Ok(()));
        } else {
            ready!(self.attachment.peer.as_mut().poll_flush(cx))?;
        }
        Poll::Pending
    }

    fn download(
        &mut self,
        socket: &mut tcp::Socket<Storage>,
        shared: &Shared,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while let Some(bytes) = shared.outgoing.pop() {
            socket
                .send_buffer(|storage| (storage.as_tx_mut().push(bytes), ()))
                .map_err(io::Error::other)?;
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
                        return Poll::Ready(Err(err));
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
                return Poll::Ready(Err(err));
            }
            if self.needs_consume {
                self.attachment.peer.as_mut().consume_chunk(count);
            }
            rx_bytes += count as u64;
        }
        self.attachment.counters.add_rx_bytes(rx_bytes);
        shared.wake();
        Poll::Pending
    }
}
