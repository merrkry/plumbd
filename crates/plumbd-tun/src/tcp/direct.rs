//! Established sockets execute on the flow's worker after policy routing.

use super::*;
use bytes::Buf;
use plumbd_core::{BoxStream, ChunkBuffer, PeerStoppedReading, TrafficCounters};
use std::{
    collections::VecDeque,
    io::IoSlice,
    task::{Poll, Waker, ready},
};
use tokio::sync::oneshot;

pub(super) struct Attachment {
    pub peer: BoxStream,
    /// Sniffed bytes already read from `Stream` (already released from `rx.outstanding`).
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

#[derive(Clone, Copy, Eq, PartialEq)]
enum UploadPhase {
    Copying,
    /// The peer stopped reading; discard client upload until its FIN so the
    /// peer's reply finishes cleanly without resetting the connection.
    Draining,
    Done,
}

struct State {
    attachment: Attachment,
    buffer: ChunkBuffer,
    upload: VecDeque<Bytes>,
    unaccounted: usize,
    download: Bytes,
    peer_eof: bool,
    upload_phase: UploadPhase,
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
        let unaccounted = prefix.len();
        if !prefix.is_empty() {
            upload.push_back(prefix);
        }
        if !head.is_empty() {
            upload.push_back(head);
        }
        Self {
            waker,
            state: State {
                attachment,
                buffer: ChunkBuffer::default(),
                upload,
                unaccounted,
                download: Bytes::new(),
                peer_eof: false,
                upload_phase: UploadPhase::Copying,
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
    fn release_upload_credit(&mut self, shared: &Shared, count: usize) {
        let prefix_consumed = count.min(self.unaccounted);
        self.unaccounted -= prefix_consumed;
        let accounted = count - prefix_consumed;
        if accounted > 0 {
            let old = shared
                .rx
                .outstanding
                .fetch_sub(accounted, Ordering::Relaxed);
            debug_assert!(old >= accounted);
            shared.rx.released.fetch_add(accounted, Ordering::Relaxed);
        }
    }

    fn begin_draining(&mut self, shared: &Shared) {
        let queued: usize = self.upload.drain(..).map(|b| b.len()).sum();
        self.release_upload_credit(shared, queued);
        self.upload_phase = UploadPhase::Draining;
    }

    fn drain_upload(
        &mut self,
        socket: &mut tcp::Socket<Storage>,
        shared: &Shared,
    ) -> Poll<io::Result<()>> {
        let mut drained_incoming = 0;
        for _ in 0..32 {
            let Some(bytes) = shared.incoming.pop() else {
                break;
            };
            drained_incoming += bytes.len();
        }
        if drained_incoming > 0 {
            let old = shared
                .rx
                .outstanding
                .fetch_sub(drained_incoming, Ordering::Relaxed);
            debug_assert!(old >= drained_incoming);
            shared
                .rx
                .released
                .fetch_add(drained_incoming, Ordering::Relaxed);
        }
        if socket.can_recv() {
            socket
                .recv_buffer(|storage| {
                    let rx = storage.as_rx_mut();
                    let mut count = 0;
                    for _ in 0..32 {
                        let Some(bytes) = rx.take() else {
                            break;
                        };
                        count += bytes.len();
                    }
                    shared.rx.released.fetch_add(count, Ordering::Relaxed);
                    (count, ())
                })
                .map_err(io::Error::other)?;
        }
        if socket.can_recv() || !shared.incoming.is_empty() {
            shared.wake();
            Poll::Pending
        } else if !socket.may_recv() {
            self.upload_phase = UploadPhase::Done;
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn upload(
        &mut self,
        socket: &mut tcp::Socket<Storage>,
        shared: &Shared,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.upload_phase {
            UploadPhase::Done => return Poll::Ready(Ok(())),
            UploadPhase::Draining => return self.drain_upload(socket, shared),
            UploadPhase::Copying => {}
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

        if !self.upload.is_empty() {
            let mut vectors = [IoSlice::new(&[]); 32];
            for (vector, bytes) in vectors.iter_mut().zip(&self.upload) {
                debug_assert!(!bytes.is_empty());
                *vector = IoSlice::new(bytes);
            }
            let count = match self
                .attachment
                .peer
                .as_mut()
                .poll_write_vectored(cx, &vectors[..self.upload.len()])
            {
                Poll::Ready(Ok(count)) => count,
                Poll::Ready(Err(error)) if PeerStoppedReading::is(&error) => {
                    self.begin_draining(shared);
                    return self.drain_upload(socket, shared);
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            debug_assert!(count <= self.upload.iter().map(Bytes::len).sum::<usize>());

            let mut remaining = count;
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
            self.release_upload_credit(shared, count);
            self.attachment.counters.add_tx(count as u64, 0);
        }

        if !self.upload.is_empty() || socket.can_recv() || !shared.incoming.is_empty() {
            shared.wake();
        } else if !socket.may_recv() {
            match self.attachment.peer.as_mut().poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    self.upload_phase = UploadPhase::Done;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) if PeerStoppedReading::is(&error) => {
                    self.upload_phase = UploadPhase::Done;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        } else {
            match self.attachment.peer.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) if PeerStoppedReading::is(&error) => {
                    self.begin_draining(shared);
                    return self.drain_upload(socket, shared);
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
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
        for _ in 0..32 {
            if self.peer_eof && self.download.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let available = shared
                .tx
                .target
                .load(Ordering::Relaxed)
                .saturating_sub(shared.tx.outstanding.load(Ordering::Relaxed));
            if available == 0 {
                return Poll::Pending;
            }
            if self.download.is_empty() {
                self.download = ready!(
                    self.attachment
                        .peer
                        .as_mut()
                        .poll_read_chunk(cx, &mut self.buffer)
                )?;
                if self.download.is_empty() {
                    self.peer_eof = true;
                    socket.close();
                    return Poll::Ready(Ok(()));
                }
            }
            let count = available.min(self.download.len());
            let bytes = self.download.split_to(count);
            shared.tx.outstanding.fetch_add(count, Ordering::Relaxed);
            socket
                .send_buffer(|storage| (storage.as_tx_mut().push(bytes), ()))
                .map_err(io::Error::other)?;
            self.attachment.peer.as_mut().consume_chunk(count);
            self.attachment.counters.add_rx(count as u64, 0);
        }
        shared.wake();
        Poll::Pending
    }
}
