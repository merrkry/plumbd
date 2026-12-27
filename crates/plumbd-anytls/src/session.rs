//! AnyTLS v2 multiplexed session engine, 4 MiB receive budget, and `LogicalStream`.

#[cfg(feature = "inbound")]
use crate::frame::decode_settings;
use crate::{
    HANDSHAKE_TIMEOUT, PaddingScheme,
    frame::{Frame, FrameReader, encode_frame, encode_settings},
};
#[cfg(feature = "outbound")]
use crate::{ProtoError, Result, frame::write_auth_preamble, padding::write_shaped_packet};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use plumbd_core::{CancelCause, CancelHandle, Context, ProxyStream};
#[cfg(feature = "outbound")]
use plumbd_core::{CoreError, Endpoint};
use plumbd_proto::socks5_addr;
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
#[cfg(feature = "outbound")]
use tokio::sync::watch;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::Instant,
};

const RECEIVE_BUDGET_BYTES: usize = 4 * 1024 * 1024;
const FRAME_OVERHEAD_PERMIT: usize = 64;
const MAX_PUSH_CHUNK: usize = 16 * 1024;
const WRITE_QUEUE_CAP: usize = 64;
const CONTROL_QUEUE_CAP: usize = 16;
const WRITE_BATCH_MAX: usize = 16;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "inbound")]
const SERVER_MAX_STREAMS: usize = 128;
#[cfg(feature = "inbound")]
const SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(180);

pub(crate) enum StreamEvent {
    Data(Bytes, OwnedSemaphorePermit),
    Error(String),
    Eof,
}

pub(crate) enum CtrlItem {
    Frame(Frame),
    #[cfg(feature = "inbound")]
    AlertAndFlush {
        message: String,
        flushed: oneshot::Sender<()>,
    },
}

pub(crate) enum WriteItem {
    /// Coalesced opening frames written as one counted packet on client (e.g. `[Settings, Syn, Push]`).
    #[cfg(feature = "outbound")]
    Batch(Vec<Frame>),
    Frame(Frame),
    FinAndFlush {
        sid: u32,
        flushed: oneshot::Sender<()>,
    },
}

type ReserveFuture =
    Pin<Box<dyn Future<Output = std::result::Result<mpsc::OwnedPermit<WriteItem>, ()>> + Send>>;

struct StreamEntry {
    tx: mpsc::UnboundedSender<StreamEvent>,
    remote_closed: Arc<AtomicBool>,
    local_closed: bool,
}

struct SessionTables {
    streams: HashMap<u32, StreamEntry>,
    unacked: HashMap<u32, Instant>,
}

struct SessionShared {
    closed: AtomicBool,
    tables: Mutex<SessionTables>,
    writes_tx: mpsc::Sender<WriteItem>,
    fin_tx: mpsc::UnboundedSender<u32>,
    state_notify: Notify,
    on_became_idle: Option<Box<dyn Fn() + Send + Sync>>,
    session_cancel: CancelHandle,
}

// A spawned task can be dropped before its first poll. Give each side of the
// session a guard before spawning so it also closes its sibling in that case.
struct SessionGuard {
    shared: Arc<SessionShared>,
    on_closed: Option<Box<dyn FnOnce() + Send>>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.shared.close_all(Some("AnyTLS session cancelled"));
        if let Some(on_closed) = self.on_closed.take() {
            on_closed();
        }
    }
}

impl SessionGuard {
    fn start(
        owner: &Context,
        writer: impl AsyncWrite + Unpin + Send + 'static,
        shaper: Option<Shaper>,
        on_became_idle: Option<Box<dyn Fn() + Send + Sync>>,
        on_closed: Option<Box<dyn FnOnce() + Send>>,
    ) -> std::result::Result<(Self, Context, mpsc::Sender<CtrlItem>), CancelCause> {
        let (writes_tx, writes_rx) = mpsc::channel(WRITE_QUEUE_CAP);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(CONTROL_QUEUE_CAP);
        let (fin_tx, fin_rx) = mpsc::unbounded_channel();
        let (ctx, session_cancel) = owner.child();
        let shared = Arc::new(SessionShared {
            closed: AtomicBool::new(false),
            tables: Mutex::new(SessionTables {
                streams: HashMap::new(),
                unacked: HashMap::new(),
            }),
            writes_tx,
            fin_tx,
            state_notify: Notify::new(),
            on_became_idle,
            session_cancel,
        });
        let writer_guard = Self {
            shared: shared.clone(),
            on_closed: None,
        };
        ctx.spawn(async move {
            let err = run_writer(writer, writes_rx, ctrl_rx, fin_rx, shaper)
                .await
                .err();
            writer_guard.shared.close_all(err.as_deref());
        })?;
        Ok((Self { shared, on_closed }, ctx, ctrl_tx))
    }
}

impl SessionShared {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn update_tables(&self, update: impl FnOnce(&mut SessionTables) -> bool) -> bool {
        let (changed, became_idle) = {
            let mut tables = self.tables.lock();
            let was_busy = !tables.streams.is_empty() || !tables.unacked.is_empty();
            let changed = update(&mut tables);
            let became_idle =
                changed && was_busy && tables.streams.is_empty() && tables.unacked.is_empty();
            (changed, became_idle)
        };
        if changed {
            self.state_notify.notify_waiters();
        }
        if became_idle {
            self.fire_idle();
        }
        changed
    }

    fn close_all(&self, err_msg: Option<&str>) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let entries: Vec<_> = {
            let mut tables = self.tables.lock();
            tables.unacked.clear();
            tables.streams.drain().map(|(_, e)| e).collect()
        };
        for entry in entries {
            entry.remote_closed.store(true, Ordering::Release);
            let ev = match err_msg {
                Some(msg) => StreamEvent::Error(msg.to_owned()),
                None => StreamEvent::Eof,
            };
            let _ = entry.tx.send(ev);
        }
        self.state_notify.notify_waiters();
        self.session_cancel.cancel_with(CancelCause::Cancelled);
    }

    fn on_local_stream_shutdown(&self, sid: u32) {
        // Keep `sid` in `streams` until `LogicalStream::drop` so `streams.len()`
        // accurately tracks live handles (preserving `SERVER_MAX_STREAMS` and
        // single-fire client idle notifications), and leave `sid` in `unacked`
        // until the peer replies or the 15s watchdog retires a silent server.
        if let Some(entry) = self.tables.lock().streams.get_mut(&sid) {
            entry.local_closed = true;
            let _ = entry.tx.send(StreamEvent::Eof);
        }
    }

    fn on_local_stream_drop(&self, sid: u32, send_fin: bool) {
        let (removed, became_idle) = {
            let mut tables = self.tables.lock();
            let was_busy = !tables.streams.is_empty() || !tables.unacked.is_empty();
            let removed = tables.streams.remove(&sid).is_some();
            let became_idle =
                removed && was_busy && tables.streams.is_empty() && tables.unacked.is_empty();
            (removed, became_idle)
        };
        if removed && send_fin && !self.is_closed() {
            // Prefer the main write channel so drop-FIN stays in FIFO order behind
            // earlier opening batches and PUSH frames; fall back to the unbounded
            // FIN channel only under write backpressure (the writer drains `fin_rx`
            // strictly after `writes_rx` is empty).
            if self
                .writes_tx
                .try_send(WriteItem::Frame(Frame::Fin { sid }))
                .is_err()
            {
                let _ = self.fin_tx.send(sid);
            }
        }
        if removed {
            self.state_notify.notify_waiters();
        }
        if became_idle {
            self.fire_idle();
        }
    }

    fn on_remote_fin(&self, sid: u32) {
        self.update_tables(|tables| {
            let unacked_removed = tables.unacked.remove(&sid).is_some();
            if let Some(entry) = tables.streams.get(&sid) {
                entry.remote_closed.store(true, Ordering::Release);
                let _ = entry.tx.send(StreamEvent::Eof);
            }
            unacked_removed
        });
    }

    #[cfg(feature = "outbound")]
    fn on_client_synack(&self, sid: u32, error: Option<String>) {
        self.update_tables(|tables| {
            let unacked_removed = tables.unacked.remove(&sid).is_some();
            if let Some(err_msg) = error
                && let Some(entry) = tables.streams.get(&sid)
            {
                // Keep stream entry until `LogicalStream::drop` removes it so the
                // session cannot return to the pool while the stream handle lives.
                let _ = entry.tx.send(StreamEvent::Error(err_msg));
            }
            unacked_removed
        });
    }

    #[cfg(feature = "outbound")]
    fn on_client_push(&self, sid: u32, data: Bytes, permit: OwnedSemaphorePermit) {
        self.update_tables(|tables| {
            let unacked_removed = tables.unacked.remove(&sid).is_some();
            if let Some(entry) = tables.streams.get(&sid)
                && !entry.local_closed
                && !entry.remote_closed.load(Ordering::Acquire)
            {
                let _ = entry.tx.send(StreamEvent::Data(data, permit));
            }
            unacked_removed
        });
    }

    fn fire_idle(&self) {
        if self.is_closed() {
            return;
        }
        if let Some(cb) = &self.on_became_idle {
            cb();
        }
    }
}

enum ReadState {
    Open {
        buf: Option<(Bytes, usize, OwnedSemaphorePermit)>,
    },
    Eof,
    Error(String),
}

enum WriteState {
    Open { reserve: Option<ReserveFuture> },
    Flushing(oneshot::Receiver<()>),
    Closed,
}

/// Logical multiplexed stream over an AnyTLS v2 session.
pub(crate) struct LogicalStream {
    sid: u32,
    shared: Arc<SessionShared>,
    remote_closed: Arc<AtomicBool>,
    rx: mpsc::UnboundedReceiver<StreamEvent>,
    read: ReadState,
    write: WriteState,
}

impl LogicalStream {
    fn new(
        sid: u32,
        shared: Arc<SessionShared>,
        remote_closed: Arc<AtomicBool>,
        rx: mpsc::UnboundedReceiver<StreamEvent>,
    ) -> Self {
        Self {
            sid,
            shared,
            remote_closed,
            rx,
            read: ReadState::Open { buf: None },
            write: WriteState::Open { reserve: None },
        }
    }

    fn poll_reserve_permit(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::result::Result<mpsc::OwnedPermit<WriteItem>, ()>> {
        let WriteState::Open { reserve } = &mut self.write else {
            return Poll::Ready(Err(()));
        };
        if let Some(mut fut) = reserve.take() {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    *reserve = Some(fut);
                    Poll::Pending
                }
                ready => ready,
            };
        }
        match self.shared.writes_tx.clone().try_reserve_owned() {
            Ok(permit) => Poll::Ready(Ok(permit)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(())),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let tx = self.shared.writes_tx.clone();
                let mut fut: ReserveFuture =
                    Box::pin(async move { tx.reserve_owned().await.map_err(|_| ()) });
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        *reserve = Some(fut);
                        Poll::Pending
                    }
                    ready => ready,
                }
            }
        }
    }
}

impl Drop for LogicalStream {
    fn drop(&mut self) {
        let fin_sent = !matches!(self.write, WriteState::Open { .. });
        let send_fin = !fin_sent && !self.remote_closed.load(Ordering::Acquire);
        self.shared.on_local_stream_drop(self.sid, send_fin);
    }
}

impl AsyncRead for LogicalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut self.read {
                ReadState::Error(err) => return Poll::Ready(Err(io::Error::other(err.clone()))),
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Open { buf: buffered } => {
                    if let Some((data, pos, permit)) = buffered.take() {
                        let avail = &data[pos..];
                        let to_copy = avail.len().min(buf.remaining());
                        buf.put_slice(&avail[..to_copy]);
                        let new_pos = pos + to_copy;
                        if new_pos < data.len() {
                            *buffered = Some((data, new_pos, permit));
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) | Poll::Ready(Some(StreamEvent::Eof)) => {
                    self.read = ReadState::Eof;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Error(msg))) => {
                    self.read = ReadState::Error(msg.clone());
                    return Poll::Ready(Err(io::Error::other(msg)));
                }
                Poll::Ready(Some(StreamEvent::Data(data, permit))) => {
                    if !data.is_empty() {
                        self.read = ReadState::Open {
                            buf: Some((data, 0, permit)),
                        };
                    }
                }
            }
        }
    }
}

impl AsyncWrite for LogicalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !matches!(self.write, WriteState::Open { .. })
            || self.remote_closed.load(Ordering::Acquire)
            || self.shared.is_closed()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream closed",
            )));
        }

        let permit = match self.poll_reserve_permit(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(p)) => p,
            Poll::Ready(Err(())) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session closed",
                )));
            }
        };

        let len = buf.len().min(MAX_PUSH_CHUNK);
        let data = Bytes::copy_from_slice(&buf[..len]);
        permit.send(WriteItem::Frame(Frame::Push {
            sid: self.sid,
            data,
        }));
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// AnyTLS has no half-close: `CMD_FIN` terminates both directions (matching
    /// `anytls-go` and `sing-box`). Once `FIN` and all earlier writes are flushed
    /// to the transport, mark the stream locally closed and signal EOF to any local
    /// reader without waiting for a peer `FIN`; the entry stays registered until
    /// the handle drops.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.write {
                WriteState::Closed => return Poll::Ready(Ok(())),
                WriteState::Flushing(rx) => {
                    return match Pin::new(rx).poll(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(_) => {
                            self.write = WriteState::Closed;
                            self.shared.on_local_stream_shutdown(self.sid);
                            Poll::Ready(Ok(()))
                        }
                    };
                }
                WriteState::Open { .. } => {
                    if self.remote_closed.load(Ordering::Acquire) || self.shared.is_closed() {
                        self.write = WriteState::Closed;
                        self.shared.on_local_stream_shutdown(self.sid);
                        return Poll::Ready(Ok(()));
                    }
                    let permit = match self.poll_reserve_permit(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(p)) => p,
                        Poll::Ready(Err(())) => {
                            self.write = WriteState::Closed;
                            self.shared.on_local_stream_shutdown(self.sid);
                            return Poll::Ready(Ok(()));
                        }
                    };
                    let (tx, rx) = oneshot::channel();
                    permit.send(WriteItem::FinAndFlush {
                        sid: self.sid,
                        flushed: tx,
                    });
                    self.write = WriteState::Flushing(rx);
                }
            }
        }
    }
}

impl ProxyStream for LogicalStream {}

/// Active client-side AnyTLS v2 session handle.
#[cfg(feature = "outbound")]
pub(crate) struct ClientSession {
    next_sid: u32,
    scheme_rx: watch::Receiver<Arc<PaddingScheme>>,
    shared: Arc<SessionShared>,
}

#[cfg(feature = "outbound")]
impl Drop for ClientSession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(feature = "outbound")]
impl ClientSession {
    /// Authenticate a fresh TLS stream and start the client session reader/writer tasks.
    pub(crate) async fn connect<S>(
        owner_ctx: &Context,
        mut tls_stream: S,
        password_hash: &[u8; 32],
        scheme_tx: watch::Sender<Arc<PaddingScheme>>,
        scheme_rx: watch::Receiver<Arc<PaddingScheme>>,
        on_idle: impl Fn() + Send + Sync + 'static,
        on_closed: impl FnOnce() + Send + 'static,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let auth_pad_len = scheme_rx.borrow().sample_auth_padding_len();
        write_auth_preamble(&mut tls_stream, password_hash, auth_pad_len).await?;

        let (reader, writer) = tokio::io::split(tls_stream);
        let (reader_guard, sess_ctx, ctrl_tx) = SessionGuard::start(
            owner_ctx,
            writer,
            Some(Shaper::new(scheme_rx.clone())),
            Some(Box::new(on_idle)),
            Some(Box::new(on_closed)),
        )
        .map_err(CoreError::Cancelled)?;

        // Reader task with 4 MiB receive budget + 15s SYNACK watchdog.
        let shared = reader_guard.shared.clone();
        sess_ctx
            .spawn(async move {
                let err = run_client_reader(reader, &reader_guard.shared, ctrl_tx, scheme_tx).await;
                reader_guard.shared.close_all(err.as_deref());
            })
            .map_err(CoreError::Cancelled)?;

        Ok(Self {
            next_sid: 1,
            scheme_rx,
            shared,
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    pub(crate) fn close(&self) {
        self.shared.close_all(Some("AnyTLS session closed"));
    }

    /// Optimistically open a logical stream to `target` per `docs/conformance/anytls.md`.
    pub(crate) async fn open(&mut self, target: &Endpoint) -> Result<LogicalStream> {
        if self.is_closed() {
            return Err(ProtoError::Core(CoreError::Closed));
        }
        let sid = self.next_sid;
        if sid == u32::MAX {
            self.close();
            return Err(ProtoError::Core(CoreError::Closed));
        }

        let mut addr_bytes = Vec::with_capacity(64);
        socks5_addr::encode(target, &mut addr_bytes)?;

        // Reserve before publishing the stream. Once registered, queuing the SYN
        // and handing out its stream handle must have no cancellation point.
        let permit = self
            .shared
            .writes_tx
            .reserve()
            .await
            .map_err(|_| CoreError::Closed)?;
        let mut frames = Vec::with_capacity(3);
        if sid == 1 {
            let md5 = self.scheme_rx.borrow().md5_hex().to_owned();
            let settings =
                encode_settings(&[("v", "2"), ("client", "plumbd/0.1"), ("padding-md5", &md5)]);
            frames.push(Frame::Settings(settings));
        }
        frames.push(Frame::Syn { sid });
        frames.push(Frame::Push {
            sid,
            data: Bytes::from(addr_bytes),
        });

        let (tx, rx) = mpsc::unbounded_channel();
        let remote_closed = Arc::new(AtomicBool::new(false));
        {
            let mut tables = self.shared.tables.lock();
            if self.is_closed() {
                return Err(ProtoError::Core(CoreError::Closed));
            }
            tables.streams.insert(
                sid,
                StreamEntry {
                    tx,
                    remote_closed: remote_closed.clone(),
                    local_closed: false,
                },
            );
            tables
                .unacked
                .insert(sid, Instant::now() + HANDSHAKE_TIMEOUT);
        }
        self.next_sid += 1;
        permit.send(WriteItem::Batch(frames));
        // Wake the client reader immediately so the 15s SYNACK watchdog arms.
        self.shared.state_notify.notify_waiters();

        Ok(LogicalStream::new(
            sid,
            self.shared.clone(),
            remote_closed,
            rx,
        ))
    }
}

#[cfg(feature = "outbound")]
async fn run_client_reader<R: AsyncRead + Unpin>(
    reader: R,
    shared: &SessionShared,
    ctrl_tx: mpsc::Sender<CtrlItem>,
    scheme_tx: watch::Sender<Arc<PaddingScheme>>,
) -> Option<String> {
    let mut frames = FrameReader::new(reader);
    let recv_budget = Arc::new(Semaphore::new(RECEIVE_BUDGET_BYTES));
    loop {
        let state_notified = shared.state_notify.notified();
        tokio::pin!(state_notified);
        state_notified.as_mut().enable();

        let next_ack_deadline = shared.tables.lock().unacked.values().copied().min();
        let sleep_ack = async {
            match next_ack_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        let frame = tokio::select! {
            biased;
            () = sleep_ack => {
                // Per docs/conformance/anytls.md: retire session if any stream stays
                // unacknowledged for the handshake timeout (15s).
                return Some("AnyTLS SYNACK timed out".into());
            }
            () = &mut state_notified => continue,
            res = frames.read_next() => match res {
                Ok(Some(f)) => f,
                Ok(None) => return Some("AnyTLS peer closed session unexpectedly".into()),
                Err(err) => return Some(format!("AnyTLS read error: {err}")),
            },
        };

        match frame {
            Frame::Waste | Frame::HeartResponse | Frame::ServerSettings(_) | Frame::Unknown => {}
            Frame::HeartRequest => {
                if ctrl_tx
                    .send(CtrlItem::Frame(Frame::HeartResponse))
                    .await
                    .is_err()
                {
                    return Some("AnyTLS control channel closed".into());
                }
            }
            Frame::UpdatePaddingScheme(raw) => match PaddingScheme::parse(&raw) {
                Ok(parsed) => {
                    let _ = scheme_tx.send(Arc::new(parsed));
                }
                Err(err) => {
                    tracing::debug!(%err, "ignoring invalid server UpdatePaddingScheme");
                }
            },
            Frame::Alert(msg) => {
                return Some(msg);
            }
            Frame::SynAck { sid, error } => {
                shared.on_client_synack(sid, error);
            }
            Frame::Push { sid, data } => {
                let cost = (data.len() + FRAME_OVERHEAD_PERMIT).min(RECEIVE_BUDGET_BYTES) as u32;
                let Ok(permit) = recv_budget.clone().acquire_many_owned(cost).await else {
                    return Some("AnyTLS session cancelled".into());
                };
                shared.on_client_push(sid, data, permit);
            }
            Frame::Fin { sid } => {
                shared.on_remote_fin(sid);
            }
            Frame::Syn { .. } | Frame::Settings(_) => {
                return Some("unexpected frame from AnyTLS server".into());
            }
        }
    }
}

#[cfg(feature = "outbound")]
struct Shaper {
    packet_no: u32,
    scheme_rx: watch::Receiver<Arc<PaddingScheme>>,
}

#[cfg(feature = "outbound")]
impl Shaper {
    fn new(scheme_rx: watch::Receiver<Arc<PaddingScheme>>) -> Self {
        Self {
            packet_no: 1,
            scheme_rx,
        }
    }

    async fn write<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        payload: &[u8],
    ) -> io::Result<bool> {
        let scheme = self.scheme_rx.borrow().clone();
        if self.packet_no < scheme.stop() {
            write_shaped_packet(writer, payload, &scheme, self.packet_no).await?;
            self.packet_no += 1;
            Ok(self.packet_no < scheme.stop())
        } else {
            writer.write_all(payload).await?;
            Ok(false)
        }
    }
}

#[cfg(not(feature = "outbound"))]
enum Shaper {}

async fn run_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut writes_rx: mpsc::Receiver<WriteItem>,
    mut ctrl_rx: mpsc::Receiver<CtrlItem>,
    mut fin_rx: mpsc::UnboundedReceiver<u32>,
    mut shaper: Option<Shaper>,
) -> std::result::Result<(), String> {
    let mut pending_flushes: Vec<oneshot::Sender<()>> = Vec::new();
    let mut deferred_fins: VecDeque<u32> = VecDeque::new();
    let mut ctrl_buf = BytesMut::new();
    let mut data_buf = BytesMut::new();

    loop {
        ctrl_buf.clear();
        data_buf.clear();
        pending_flushes.clear();

        let first = if deferred_fins.is_empty() {
            tokio::select! {
                biased;
                Some(ctrl) = ctrl_rx.recv() => {
                    match ctrl {
                        CtrlItem::Frame(f) => encode_frame(&f, &mut ctrl_buf),
                        #[cfg(feature = "inbound")]
                        CtrlItem::AlertAndFlush { message, flushed } => {
                            encode_frame(&Frame::Alert(message), &mut ctrl_buf);
                            pending_flushes.push(flushed);
                        }
                    }
                    None
                }
                item = writes_rx.recv() => match item {
                    Some(it) => Some(it),
                    None => return Ok(()),
                },
                Some(fin_sid) = fin_rx.recv() => {
                    deferred_fins.push_back(fin_sid);
                    None
                }
            }
        } else {
            match writes_rx.try_recv() {
                Ok(it) => Some(it),
                Err(mpsc::error::TryRecvError::Empty) => None,
                Err(mpsc::error::TryRecvError::Disconnected) => return Ok(()),
            }
        };

        // Drain up to WRITE_BATCH_MAX data items first. Overflow drop-FINs from
        // `fin_rx` are appended to `data_buf` only after `writes_rx` is completely
        // empty, so a FIN never overtakes earlier Settings/SYN/PUSH frames.
        let batched_single_packet = match first {
            #[cfg(feature = "outbound")]
            Some(WriteItem::Batch(frames)) => {
                for f in &frames {
                    encode_frame(f, &mut data_buf);
                }
                true
            }
            Some(WriteItem::Frame(f)) => {
                encode_frame(&f, &mut data_buf);
                false
            }
            Some(WriteItem::FinAndFlush { sid, flushed }) => {
                encode_frame(&Frame::Fin { sid }, &mut data_buf);
                pending_flushes.push(flushed);
                false
            }
            None => false,
        };
        let mut writes_empty = false;

        if !batched_single_packet {
            for _ in 1..WRITE_BATCH_MAX {
                match writes_rx.try_recv() {
                    Ok(WriteItem::Frame(f)) => encode_frame(&f, &mut data_buf),
                    #[cfg(feature = "outbound")]
                    Ok(WriteItem::Batch(frames)) => {
                        for f in &frames {
                            encode_frame(f, &mut data_buf);
                        }
                        break;
                    }
                    Ok(WriteItem::FinAndFlush { sid, flushed }) => {
                        encode_frame(&Frame::Fin { sid }, &mut data_buf);
                        pending_flushes.push(flushed);
                    }
                    Err(_) => {
                        writes_empty = true;
                        break;
                    }
                }
            }
        }

        if writes_empty {
            for _ in 0..32 {
                match fin_rx.try_recv() {
                    Ok(sid) => deferred_fins.push_back(sid),
                    Err(_) => break,
                }
            }
            for _ in 0..32 {
                let Some(sid) = deferred_fins.pop_front() else {
                    break;
                };
                encode_frame(&Frame::Fin { sid }, &mut data_buf);
            }
        }

        for _ in 0..8 {
            match ctrl_rx.try_recv() {
                Ok(CtrlItem::Frame(f)) => encode_frame(&f, &mut ctrl_buf),
                #[cfg(feature = "inbound")]
                Ok(CtrlItem::AlertAndFlush { message, flushed }) => {
                    encode_frame(&Frame::Alert(message), &mut ctrl_buf);
                    pending_flushes.push(flushed);
                }
                Err(_) => break,
            }
        }

        let payload: &[u8] = match (ctrl_buf.is_empty(), data_buf.is_empty()) {
            (true, true) => continue,
            (false, true) => &ctrl_buf,
            (true, false) => &data_buf,
            (false, false) => {
                ctrl_buf.extend_from_slice(&data_buf);
                &ctrl_buf
            }
        };

        let write_fut = async {
            #[cfg(feature = "outbound")]
            if let Some(active) = shaper.as_mut() {
                if !active.write(&mut writer, payload).await? {
                    shaper = None;
                }
            } else {
                writer.write_all(payload).await?;
            }
            #[cfg(not(feature = "outbound"))]
            {
                let _ = &mut shaper;
                writer.write_all(payload).await?;
            }
            writer.flush().await
        };

        match tokio::time::timeout(WRITE_TIMEOUT, write_fut).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(format!("AnyTLS write error: {err}")),
            Err(_) => return Err("AnyTLS write timed out".into()),
        }
        for tx in pending_flushes.drain(..) {
            let _ = tx.send(());
        }
    }
}

#[cfg(feature = "inbound")]
async fn send_alert_and_flush(ctx: &Context, ctrl_tx: &mpsc::Sender<CtrlItem>, message: &str) {
    let (flushed_tx, flushed_rx) = oneshot::channel();
    if ctrl_tx
        .send(CtrlItem::AlertAndFlush {
            message: message.to_owned(),
            flushed: flushed_tx,
        })
        .await
        .is_ok()
    {
        let _ = ctx
            .run(tokio::time::timeout(WRITE_TIMEOUT, flushed_rx))
            .await;
    }
}

/// Drive one authenticated server-side AnyTLS v2 session.
#[cfg(feature = "inbound")]
pub(crate) async fn run_server_session<S>(
    admission: &Context,
    session_ctx: &Context,
    peer: Option<std::net::SocketAddr>,
    tls_stream: S,
    server_scheme: Arc<PaddingScheme>,
    handler: Arc<dyn plumbd_core::InboundHandler>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(tls_stream);
    let mut frames = FrameReader::new(reader);
    let Ok((reader_guard, inner_ctx, ctrl_tx)) =
        SessionGuard::start(session_ctx, writer, None, None, None)
    else {
        return;
    };
    let shared = &reader_guard.shared;

    // Require initial client `Settings` frame within HANDSHAKE_TIMEOUT.
    let first_frame = tokio::select! {
        biased;
        _ = inner_ctx.cancelled() => return,
        _ = admission.cancelled() => return,
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, frames.read_next()) => match res {
            Ok(Ok(Some(f))) => f,
            _ => return,
        }
    };

    let settings_bytes = match first_frame {
        Frame::Settings(bytes) => bytes,
        _ => {
            send_alert_and_flush(
                &inner_ctx,
                &ctrl_tx,
                "expected Settings frame before streams",
            )
            .await;
            return;
        }
    };

    let Ok(settings) = decode_settings(&settings_bytes) else {
        send_alert_and_flush(&inner_ctx, &ctrl_tx, "malformed Settings frame").await;
        return;
    };

    let version: u32 = settings.get("v").and_then(|v| v.parse().ok()).unwrap_or(0);
    if version < 2 {
        // Per docs/conformance/anytls.md: reject clients older than protocol version 2.
        send_alert_and_flush(
            &inner_ctx,
            &ctrl_tx,
            "client protocol version 2 is required",
        )
        .await;
        return;
    }

    if settings.get("padding-md5").map(String::as_str) != Some(server_scheme.md5_hex()) {
        let _ = ctrl_tx
            .send(CtrlItem::Frame(Frame::UpdatePaddingScheme(
                Bytes::copy_from_slice(server_scheme.raw()),
            )))
            .await;
    }
    let _ = ctrl_tx
        .send(CtrlItem::Frame(Frame::ServerSettings(encode_settings(&[
            ("v", "2"),
        ]))))
        .await;

    let recv_budget = Arc::new(Semaphore::new(RECEIVE_BUDGET_BYTES));
    let mut last_sid: u32 = 0;
    let mut idle_deadline: Option<Instant> = Some(Instant::now() + SERVER_IDLE_TIMEOUT);

    let close_reason: Option<String> = loop {
        let state_notified = shared.state_notify.notified();
        tokio::pin!(state_notified);
        state_notified.as_mut().enable();

        let is_idle = shared.tables.lock().streams.is_empty();
        if is_idle {
            if admission.is_cancelled() {
                break Some("AnyTLS server draining".into());
            }
            if idle_deadline.is_none() {
                idle_deadline = Some(Instant::now() + SERVER_IDLE_TIMEOUT);
            }
        } else {
            idle_deadline = None;
        }

        let idle_sleep = async {
            match idle_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        let drain_when_idle = async {
            if is_idle {
                admission.cancelled().await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        let frame = tokio::select! {
            biased;
            _ = inner_ctx.cancelled() => break Some("AnyTLS session cancelled".into()),
            () = drain_when_idle => break Some("AnyTLS server draining".into()),
            () = idle_sleep => break Some("AnyTLS server idle timeout".into()),
            () = &mut state_notified => continue,
            res = frames.read_next() => match res {
                Ok(Some(f)) => f,
                Ok(None) => break Some("AnyTLS client closed connection".into()),
                Err(err) => break Some(format!("AnyTLS read error: {err}")),
            },
        };

        match frame {
            Frame::Waste | Frame::HeartResponse | Frame::Unknown => {}
            Frame::HeartRequest => {
                if idle_deadline.is_some() {
                    idle_deadline = Some(Instant::now() + SERVER_IDLE_TIMEOUT);
                }
                if ctrl_tx
                    .send(CtrlItem::Frame(Frame::HeartResponse))
                    .await
                    .is_err()
                {
                    break Some("AnyTLS control channel closed".into());
                }
            }
            Frame::Settings(_) => {
                send_alert_and_flush(&inner_ctx, &ctrl_tx, "duplicate Settings frame").await;
                break Some("duplicate Settings frame".into());
            }
            Frame::Alert(msg) => break Some(msg),
            Frame::Syn { sid } => {
                if sid <= last_sid {
                    send_alert_and_flush(&inner_ctx, &ctrl_tx, "non-monotonic stream ID").await;
                    break Some("non-monotonic stream ID".into());
                }
                last_sid = sid;

                if admission.is_cancelled() {
                    let _ = ctrl_tx
                        .send(CtrlItem::Frame(Frame::SynAck {
                            sid,
                            error: Some("server stopping".into()),
                        }))
                        .await;
                    let _ = ctrl_tx.send(CtrlItem::Frame(Frame::Fin { sid })).await;
                    continue;
                }

                let over_limit = shared.tables.lock().streams.len() >= SERVER_MAX_STREAMS;
                if over_limit {
                    let _ = ctrl_tx
                        .send(CtrlItem::Frame(Frame::SynAck {
                            sid,
                            error: Some("stream limit reached".into()),
                        }))
                        .await;
                    let _ = ctrl_tx.send(CtrlItem::Frame(Frame::Fin { sid })).await;
                    continue;
                }

                let (tx, rx) = mpsc::unbounded_channel();
                let remote_closed = Arc::new(AtomicBool::new(false));
                shared.tables.lock().streams.insert(
                    sid,
                    StreamEntry {
                        tx,
                        remote_closed: remote_closed.clone(),
                        local_closed: false,
                    },
                );
                // Per docs/conformance/anytls.md: ACK SYN on stream admission before reading target.
                if ctrl_tx
                    .send(CtrlItem::Frame(Frame::SynAck { sid, error: None }))
                    .await
                    .is_err()
                {
                    shared.tables.lock().streams.remove(&sid);
                    break Some("AnyTLS control channel closed".into());
                }

                let mut stream = LogicalStream::new(sid, shared.clone(), remote_closed, rx);
                let handler = handler.clone();
                let s_ctx = inner_ctx.clone();
                let _ = inner_ctx.spawn(async move {
                    let dest = match tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        socks5_addr::read(&mut stream),
                    )
                    .await
                    {
                        Ok(Ok(ep)) => ep,
                        _ => return,
                    };
                    handler
                        .handle_tcp(
                            &s_ctx,
                            plumbd_core::IncomingTcp::accepted(peer, dest, Box::pin(stream)),
                        )
                        .await;
                });
            }
            Frame::Push { sid, data } => {
                let cost = (data.len() + FRAME_OVERHEAD_PERMIT).min(RECEIVE_BUDGET_BYTES) as u32;
                let Ok(Ok(permit)) = inner_ctx
                    .run(recv_budget.clone().acquire_many_owned(cost))
                    .await
                else {
                    break Some("AnyTLS session cancelled".into());
                };
                let tables = shared.tables.lock();
                if let Some(entry) = tables.streams.get(&sid)
                    && !entry.local_closed
                    && !entry.remote_closed.load(Ordering::Acquire)
                {
                    let _ = entry.tx.send(StreamEvent::Data(data, permit));
                }
            }
            Frame::Fin { sid } => {
                shared.on_remote_fin(sid);
            }
            Frame::SynAck { .. } | Frame::UpdatePaddingScheme(_) | Frame::ServerSettings(_) => {
                break Some("unexpected frame from AnyTLS client".into());
            }
        }
    };

    shared.close_all(close_reason.as_deref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "outbound")]
    mod outbound_tests {
        use super::*;
        use std::sync::atomic::AtomicU32;
        use tokio::io::{AsyncReadExt, DuplexStream};

        async fn connect_duplex(
            ctx: &Context,
            on_idle: impl Fn() + Send + Sync + 'static,
        ) -> (ClientSession, DuplexStream) {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (scheme_tx, scheme_rx) = watch::channel(Arc::new(PaddingScheme::default()));
            let sess = ClientSession::connect(
                ctx,
                client_io,
                &[0u8; 32],
                scheme_tx,
                scheme_rx,
                on_idle,
                || {},
            )
            .await
            .unwrap();
            (sess, server_io)
        }

        async fn consume_auth_preamble(server_io: &mut DuplexStream) {
            let mut header = [0u8; 34];
            server_io.read_exact(&mut header).await.unwrap();
            let pad_len = usize::from(u16::from_be_bytes([header[32], header[33]]));
            let mut pad = vec![0u8; pad_len];
            server_io.read_exact(&mut pad).await.unwrap();
        }

        #[tokio::test]
        async fn parent_cancel_before_session_tasks_start_closes_open_stream() {
            let (ctx, cancel) = Context::root();
            let (mut session, _peer) = connect_duplex(&ctx, || {}).await;
            let mut stream = session
                .open(&Endpoint::Ip("127.0.0.1:80".parse().unwrap()))
                .await
                .unwrap();

            // No I/O has yielded to either spawned task on this runtime.
            cancel.cancel();
            ctx.wait().await;
            assert!(session.is_closed());
            let err = stream.read_u8().await.unwrap_err();
            assert!(err.to_string().contains("session cancelled"), "{err}");
            assert_eq!(
                stream.write(b"x").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }

        #[tokio::test]
        async fn cancelled_open_leaves_first_syn_and_idle_accounting_intact() {
            let (ctx, _cancel) = Context::root();
            let idle = Arc::new(AtomicU32::new(0));
            let count = idle.clone();
            let (mut session, mut peer) = connect_duplex(&ctx, move || {
                count.fetch_add(1, Ordering::Relaxed);
            })
            .await;
            let target = Endpoint::Ip("127.0.0.1:80".parse().unwrap());
            let writes = session.shared.writes_tx.clone();
            let capacity = writes.try_reserve_many(WRITE_QUEUE_CAP).unwrap();
            tokio::select! {
                biased;
                _ = session.open(&target) => panic!("open must wait for write capacity"),
                () = std::future::ready(()) => {}
            }
            drop(capacity);
            assert_eq!(idle.load(Ordering::Relaxed), 0);

            let mut stream = session.open(&target).await.unwrap();
            consume_auth_preamble(&mut peer).await;
            let mut frames = FrameReader::new(&mut peer);
            let mut opening = Vec::new();
            while opening.len() < 2 {
                let frame = frames.read_next().await.unwrap().unwrap();
                if !matches!(frame, Frame::Waste) {
                    opening.push(frame);
                }
            }
            assert!(
                matches!(opening[..], [Frame::Settings(_), Frame::Syn { sid: 1 }]),
                "{opening:?}"
            );
            let mut reply = BytesMut::new();
            encode_frame(&Frame::Fin { sid: 1 }, &mut reply);
            peer.write_all(&reply).await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            drop(stream);
            assert_eq!(idle.load(Ordering::Relaxed), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn synack_watchdog_fires_on_silent_server() {
            let (ctx, _cancel) = Context::root();
            let (mut sess, _silent_server) = connect_duplex(&ctx, || {}).await;

            let mut stream = sess
                .open(&Endpoint::Ip("127.0.0.1:80".parse().unwrap()))
                .await
                .unwrap();

            let read_fut = tokio::spawn(async move {
                let mut buf = [0u8; 16];
                stream.read(&mut buf).await
            });

            tokio::time::advance(HANDSHAKE_TIMEOUT + Duration::from_millis(10)).await;
            let err = read_fut.await.unwrap().unwrap_err();
            assert!(
                err.to_string().contains("SYNACK timed out"),
                "unexpected error: {err}"
            );
            assert!(sess.is_closed());
        }

        #[tokio::test]
        async fn notify_mid_frame_does_not_desync_reader() {
            let (ctx, _cancel) = Context::root();
            let (mut sess, mut server_io) = connect_duplex(&ctx, || {}).await;

            let mut s1 = sess
                .open(&Endpoint::Ip("127.0.0.1:80".parse().unwrap()))
                .await
                .unwrap();

            // Build a 100-byte Push for stream 1 whose tail contains an encoded Push for stream 2.
            let mut fake_s2 = BytesMut::new();
            encode_frame(
                &Frame::Push {
                    sid: 2,
                    data: Bytes::from_static(b"INJECTED-BY-STREAM-1-PAYLOAD-0123456789abc"),
                },
                &mut fake_s2,
            );
            let mut s1_payload = vec![b'A'; 100 - fake_s2.len()];
            s1_payload.extend_from_slice(&fake_s2);
            assert_eq!(s1_payload.len(), 100);

            let mut wire = BytesMut::new();
            encode_frame(
                &Frame::SynAck {
                    sid: 1,
                    error: None,
                },
                &mut wire,
            );
            encode_frame(
                &Frame::Push {
                    sid: 1,
                    data: Bytes::from(s1_payload.clone()),
                },
                &mut wire,
            );

            // Deliver SynAck + first part of stream 1 Push, pausing right before `fake_s2`.
            let split_at = wire.len() - fake_s2.len();
            server_io.write_all(&wire[..split_at]).await.unwrap();
            server_io.flush().await.unwrap();
            tokio::task::yield_now().await;

            // Open stream 2 (fires `state_notify` mid-frame!).
            let mut s2 = sess
                .open(&Endpoint::Ip("127.0.0.1:81".parse().unwrap()))
                .await
                .unwrap();
            tokio::task::yield_now().await;

            // Deliver the remaining bytes of stream 1 Push plus a real Push + Fin for stream 2.
            let mut tail = BytesMut::new();
            tail.extend_from_slice(&wire[split_at..]);
            encode_frame(
                &Frame::SynAck {
                    sid: 2,
                    error: None,
                },
                &mut tail,
            );
            encode_frame(
                &Frame::Push {
                    sid: 2,
                    data: Bytes::from_static(b"legit-s2"),
                },
                &mut tail,
            );
            encode_frame(&Frame::Fin { sid: 2 }, &mut tail);
            server_io.write_all(&tail).await.unwrap();
            server_io.flush().await.unwrap();

            // Stream 1 receives its full 100 bytes intact; stream 2 receives ONLY "legit-s2".
            let mut got_s1 = vec![0u8; 100];
            s1.read_exact(&mut got_s1).await.unwrap();
            assert_eq!(got_s1, s1_payload);

            let mut got_s2 = Vec::new();
            s2.read_to_end(&mut got_s2).await.unwrap();
            assert_eq!(got_s2, b"legit-s2");
        }

        #[tokio::test]
        async fn drop_triggered_fin_follows_settings_and_queued_push() {
            let (ctx, _cancel) = Context::root();
            let (mut sess, mut server_io) = connect_duplex(&ctx, || {}).await;

            // Open stream 1, queue payload, and drop immediately so the drop-triggered
            // FIN must stay ordered behind Settings, Syn, and Push.
            let mut s1 = sess
                .open(&Endpoint::Ip("127.0.0.1:80".parse().unwrap()))
                .await
                .unwrap();
            s1.write_all(b"payload-before-drop").await.unwrap();
            s1.flush().await.unwrap();
            drop(s1);

            consume_auth_preamble(&mut server_io).await;

            let mut reader = FrameReader::new(server_io);
            let mut seen = Vec::new();
            while seen.len() < 4 {
                let frame = tokio::time::timeout(Duration::from_secs(2), reader.read_next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                match frame {
                    Frame::Waste => continue,
                    other => seen.push(other),
                }
            }

            assert!(matches!(seen[0], Frame::Settings(_)), "got {seen:?}");
            assert!(matches!(seen[1], Frame::Syn { sid: 1 }), "got {seen:?}");
            let mut pushed = Vec::new();
            for f in &seen[2..] {
                match f {
                    Frame::Push { sid: 1, data } => pushed.extend_from_slice(data),
                    Frame::Fin { sid: 1 } => break,
                    other => panic!("unexpected frame before Fin: {other:?}"),
                }
            }
            // If addr and payload arrived in separate Push frames, read until Fin.
            if !matches!(seen.last(), Some(Frame::Fin { sid: 1 })) {
                loop {
                    let frame = tokio::time::timeout(Duration::from_secs(2), reader.read_next())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    match frame {
                        Frame::Waste => continue,
                        Frame::Push { sid: 1, data } => pushed.extend_from_slice(&data),
                        Frame::Fin { sid: 1 } => break,
                        other => panic!("unexpected frame: {other:?}"),
                    }
                }
            }
            assert!(
                pushed.ends_with(b"payload-before-drop"),
                "payload truncated before Fin: {pushed:?}"
            );
        }

        #[tokio::test]
        async fn remote_fin_does_not_fire_idle_until_handle_drops() {
            let (ctx, _cancel) = Context::root();
            let idle_count = Arc::new(AtomicU32::new(0));
            let idle_counter = idle_count.clone();
            let (mut sess, mut server_io) = connect_duplex(&ctx, move || {
                idle_counter.fetch_add(1, Ordering::AcqRel);
            })
            .await;

            let mut s1 = sess
                .open(&Endpoint::Ip("127.0.0.1:80".parse().unwrap()))
                .await
                .unwrap();

            consume_auth_preamble(&mut server_io).await;

            let mut reply = BytesMut::new();
            encode_frame(
                &Frame::SynAck {
                    sid: 1,
                    error: None,
                },
                &mut reply,
            );
            encode_frame(
                &Frame::Push {
                    sid: 1,
                    data: Bytes::from_static(b"hi"),
                },
                &mut reply,
            );
            encode_frame(&Frame::Fin { sid: 1 }, &mut reply);
            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();

            let mut data = Vec::new();
            s1.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"hi");
            // Stream handle is still alive, so the session must not report idle yet.
            assert_eq!(idle_count.load(Ordering::Acquire), 0);

            // Calling shutdown on a remotely closed handle must also not fire idle early.
            s1.shutdown().await.unwrap();
            assert_eq!(idle_count.load(Ordering::Acquire), 0);

            drop(s1);
            assert_eq!(idle_count.load(Ordering::Acquire), 1);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn concurrent_drop_and_synack_fires_idle_once() {
            for _ in 0..200 {
                let (ctx, _cancel) = Context::root();
                let idle_count = Arc::new(AtomicU32::new(0));
                let idle_counter = idle_count.clone();
                let idle_notify = Arc::new(Notify::new());
                let idle_wake = idle_notify.clone();

                let (mut sess, mut server_io) = connect_duplex(&ctx, move || {
                    idle_counter.fetch_add(1, Ordering::AcqRel);
                    idle_wake.notify_waiters();
                })
                .await;

                let s1 = sess
                    .open(&Endpoint::Ip("127.0.0.1:80".parse().unwrap()))
                    .await
                    .unwrap();

                consume_auth_preamble(&mut server_io).await;

                let mut reply = BytesMut::new();
                encode_frame(
                    &Frame::SynAck {
                        sid: 1,
                        error: None,
                    },
                    &mut reply,
                );

                let drop_task = tokio::spawn(async move {
                    drop(s1);
                });
                server_io.write_all(&reply).await.unwrap();
                server_io.flush().await.unwrap();
                drop_task.await.unwrap();

                let notified = idle_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if idle_count.load(Ordering::Acquire) == 0 {
                    tokio::time::timeout(Duration::from_secs(2), notified)
                        .await
                        .unwrap();
                }
                tokio::task::yield_now().await;
                assert_eq!(idle_count.load(Ordering::Acquire), 1);
                sess.close();
            }
        }
    }

    #[cfg(feature = "inbound")]
    mod inbound_tests {
        use super::*;
        use plumbd_core::{BoxFuture, Endpoint, IncomingTcp, UdpFlow};
        use tokio::io::AsyncReadExt;

        struct Capture(mpsc::UnboundedSender<(Context, IncomingTcp)>);

        impl plumbd_core::InboundHandler for Capture {
            fn handle_tcp(&self, ctx: &Context, stream: IncomingTcp) -> BoxFuture<'static, ()> {
                self.0.send((ctx.clone(), stream)).unwrap();
                Box::pin(async {})
            }

            fn handle_udp(
                &self,
                _: &Context,
                _: Option<std::net::SocketAddr>,
                _: Endpoint,
                _: UdpFlow,
            ) -> BoxFuture<'static, ()> {
                unreachable!()
            }
        }

        #[tokio::test]
        async fn dropping_server_session_aborts_only_its_own_work() {
            let (root, _cancel) = Context::root();
            let (mut client, server) = tokio::io::duplex(4096);
            let (tx, mut accepted) = mpsc::unbounded_channel();
            let ctx = root.clone();
            let task = tokio::spawn(async move {
                run_server_session(
                    &ctx,
                    &ctx,
                    None,
                    server,
                    Arc::new(PaddingScheme::default()),
                    Arc::new(Capture(tx)),
                )
                .await;
            });
            let mut wire = BytesMut::new();
            encode_frame(&Frame::Settings(encode_settings(&[("v", "2")])), &mut wire);
            encode_frame(&Frame::Syn { sid: 1 }, &mut wire);
            encode_frame(
                &Frame::Push {
                    sid: 1,
                    data: Bytes::from_static(&[1, 127, 0, 0, 1, 0, 80]),
                },
                &mut wire,
            );
            client.write_all(&wire).await.unwrap();
            let (ctx, request) = accepted.recv().await.unwrap();
            let mut stream = request.into_datapath(&ctx).await.unwrap();

            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert!(ctx.is_cancelled());
            assert!(!root.is_cancelled());
            root.wait().await;
            let err = stream.read_u8().await.unwrap_err();
            assert!(err.to_string().contains("session cancelled"), "{err}");
        }
    }

    #[cfg(feature = "inbound")]
    #[tokio::test]
    async fn server_enforces_max_streams_after_client_fin() {
        use plumbd_core::{BoxFuture, Endpoint, UdpFlow};
        use std::sync::atomic::AtomicUsize;

        struct HoldHandler {
            alive: Arc<AtomicUsize>,
            release: Arc<Notify>,
        }

        impl plumbd_core::InboundHandler for HoldHandler {
            fn handle_tcp(
                &self,
                _ctx: &Context,
                stream: plumbd_core::IncomingTcp,
            ) -> BoxFuture<'static, ()> {
                let alive = self.alive.clone();
                let release = self.release.clone();
                Box::pin(async move {
                    alive.fetch_add(1, Ordering::AcqRel);
                    release.notified().await;
                    drop(stream);
                })
            }

            fn handle_udp(
                &self,
                _ctx: &Context,
                _source: Option<std::net::SocketAddr>,
                _destination: Endpoint,
                _flow: UdpFlow,
            ) -> BoxFuture<'static, ()> {
                Box::pin(async {})
            }
        }

        let (root, cancel) = Context::root();
        let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
        let alive = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let handler = Arc::new(HoldHandler {
            alive: alive.clone(),
            release: release.clone(),
        });

        let srv_ctx = root.clone();
        let adm_ctx = root.clone();
        let srv_task = tokio::spawn(async move {
            run_server_session(
                &adm_ctx,
                &srv_ctx,
                Some("127.0.0.1:12345".parse().unwrap()),
                server_io,
                Arc::new(PaddingScheme::default()),
                handler,
            )
            .await;
        });

        let mut addr_bytes = Vec::new();
        socks5_addr::encode(
            &Endpoint::Ip("127.0.0.1:80".parse().unwrap()),
            &mut addr_bytes,
        )
        .unwrap();
        let mut wire = BytesMut::new();
        encode_frame(&Frame::Settings(encode_settings(&[("v", "2")])), &mut wire);
        for sid in 1..=(SERVER_MAX_STREAMS as u32 + 32) {
            encode_frame(&Frame::Syn { sid }, &mut wire);
            encode_frame(
                &Frame::Push {
                    sid,
                    data: Bytes::copy_from_slice(&addr_bytes),
                },
                &mut wire,
            );
            encode_frame(&Frame::Fin { sid }, &mut wire);
        }
        client_io.write_all(&wire).await.unwrap();
        client_io.flush().await.unwrap();

        let mut reader = FrameReader::new(client_io);
        let mut rejected = 0usize;
        let mut accepted = 0usize;
        while accepted + rejected < SERVER_MAX_STREAMS + 32 {
            let frame = tokio::time::timeout(Duration::from_secs(5), reader.read_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Frame::SynAck { error, .. } = frame {
                if error.is_some() {
                    rejected += 1;
                } else {
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, SERVER_MAX_STREAMS);
        assert_eq!(rejected, 32);
        assert!(alive.load(Ordering::Acquire) <= SERVER_MAX_STREAMS);

        release.notify_waiters();
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), srv_task).await;
    }
}
