//! AnyTLS v2 multiplexed session engine, 4 MiB receive budget, and `LogicalStream`.

#[cfg(feature = "server")]
use crate::frame::decode_settings;
use crate::{
    AnyTlsError, HANDSHAKE_TIMEOUT, PaddingScheme, Result,
    frame::{Frame, encode_frame, encode_settings, read_frame, write_auth_preamble},
    padding::write_shaped_packet,
};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
#[cfg(feature = "server")]
use plumbd_core::BoxStream;
use plumbd_core::{CancelCause, CancelHandle, Context, CoreError, Endpoint, ProxyStream};
use plumbd_proto::socks5_addr;
use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::Instant,
};

const RECEIVE_BUDGET_BYTES: usize = 4 * 1024 * 1024;
const FRAME_OVERHEAD_PERMIT: usize = 64;
const MAX_PUSH_CHUNK: usize = 16 * 1024;
const WRITE_QUEUE_CAP: usize = 64;
const CONTROL_QUEUE_CAP: usize = 16;
const WRITE_BATCH_MAX: usize = 16;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "server")]
const SERVER_MAX_STREAMS: usize = 128;
#[cfg(feature = "server")]
const SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(180);

pub(crate) enum StreamEvent {
    Data(Bytes, OwnedSemaphorePermit),
    Error(String),
    Eof,
}

pub(crate) enum WriteItem {
    /// Coalesced opening frames written as one counted packet on client (e.g. `[Settings, Syn, Push]`).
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
    fin_received: bool,
}

struct SessionShared {
    closed: AtomicBool,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    unacked: Mutex<HashMap<u32, Instant>>,
    writes_tx: mpsc::Sender<WriteItem>,
    on_became_idle: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    session_cancel: CancelHandle,
}

impl SessionShared {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn close_all(&self, err_msg: Option<&str>) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let entries: Vec<_> = self.streams.lock().drain().map(|(_, e)| e).collect();
        self.unacked.lock().clear();
        for entry in entries {
            let ev = match err_msg {
                Some(msg) => StreamEvent::Error(msg.to_owned()),
                None => StreamEvent::Eof,
            };
            let _ = entry.tx.send(ev);
        }
        self.session_cancel.cancel_with(CancelCause::Cancelled);
    }

    fn on_local_stream_drop(&self, sid: u32, send_fin: bool) {
        let removed = self.streams.lock().remove(&sid).is_some();
        if removed && send_fin && !self.is_closed() {
            let _ = self
                .writes_tx
                .try_send(WriteItem::Frame(Frame::Fin { sid }));
        }
        self.maybe_notify_idle();
    }

    fn maybe_notify_idle(&self) {
        if self.is_closed() {
            return;
        }
        let is_idle = self.streams.lock().is_empty() && self.unacked.lock().is_empty();
        if is_idle && let Some(cb) = self.on_became_idle.lock().as_ref() {
            cb();
        }
    }
}

/// Logical multiplexed stream over an AnyTLS v2 session.
pub(crate) struct LogicalStream {
    sid: u32,
    shared: Arc<SessionShared>,
    // Keeps `ClientSession` alive while any client stream is open so `on_became_idle`
    // can upgrade its `Weak<ClientSession>` and return the session to the pool.
    _client_session: Option<Arc<ClientSession>>,
    rx: mpsc::UnboundedReceiver<StreamEvent>,
    read_buf: Option<(Bytes, usize, OwnedSemaphorePermit)>,
    read_eof: bool,
    read_err: Option<String>,
    pending_reserve: Option<ReserveFuture>,
    pending_flush: Option<oneshot::Receiver<()>>,
    fin_sent: bool,
}

impl Drop for LogicalStream {
    fn drop(&mut self) {
        self.shared.on_local_stream_drop(self.sid, !self.fin_sent);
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
            if let Some((data, pos, permit)) = self.read_buf.take() {
                let avail = &data[pos..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                let new_pos = pos + to_copy;
                if new_pos < data.len() {
                    self.read_buf = Some((data, new_pos, permit));
                }
                // `permit` drops automatically once the entire chunk is consumed!
                return Poll::Ready(Ok(()));
            }
            if let Some(err) = self.read_err.as_ref() {
                return Poll::Ready(Err(io::Error::other(err.clone())));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) | Poll::Ready(Some(StreamEvent::Eof)) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Error(msg))) => {
                    self.read_err = Some(msg.clone());
                    return Poll::Ready(Err(io::Error::other(msg)));
                }
                Poll::Ready(Some(StreamEvent::Data(data, permit))) => {
                    if !data.is_empty() {
                        self.read_buf = Some((data, 0, permit));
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
        if self.fin_sent || self.shared.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream closed",
            )));
        }

        let permit = if let Some(mut fut) = self.pending_reserve.take() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    self.pending_reserve = Some(fut);
                    return Poll::Pending;
                }
                Poll::Ready(Ok(p)) => p,
                Poll::Ready(Err(())) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "AnyTLS session write channel closed",
                    )));
                }
            }
        } else {
            match self.shared.writes_tx.clone().try_reserve_owned() {
                Ok(p) => p,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "AnyTLS session closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.shared.writes_tx.clone();
                    let mut fut: ReserveFuture =
                        Box::pin(async move { tx.reserve_owned().await.map_err(|_| ()) });
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            self.pending_reserve = Some(fut);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(p)) => p,
                        Poll::Ready(Err(())) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "AnyTLS session closed",
                            )));
                        }
                    }
                }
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

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.fin_sent {
            if let Some(rx) = self.pending_flush.as_mut() {
                return match Pin::new(rx).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(_) => {
                        self.pending_flush = None;
                        Poll::Ready(Ok(()))
                    }
                };
            }
            return Poll::Ready(Ok(()));
        }

        if self.shared.is_closed() {
            self.fin_sent = true;
            return Poll::Ready(Ok(()));
        }

        let permit = if let Some(mut fut) = self.pending_reserve.take() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    self.pending_reserve = Some(fut);
                    return Poll::Pending;
                }
                Poll::Ready(Ok(p)) => p,
                Poll::Ready(Err(())) => {
                    self.fin_sent = true;
                    return Poll::Ready(Ok(()));
                }
            }
        } else {
            match self.shared.writes_tx.clone().try_reserve_owned() {
                Ok(p) => p,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.fin_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.shared.writes_tx.clone();
                    let mut fut: ReserveFuture =
                        Box::pin(async move { tx.reserve_owned().await.map_err(|_| ()) });
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            self.pending_reserve = Some(fut);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(p)) => p,
                        Poll::Ready(Err(())) => {
                            self.fin_sent = true;
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        };

        let (tx, rx) = oneshot::channel();
        permit.send(WriteItem::FinAndFlush {
            sid: self.sid,
            flushed: tx,
        });
        self.fin_sent = true;
        self.pending_flush = Some(rx);
        self.poll_shutdown(cx)
    }
}

impl ProxyStream for LogicalStream {}

/// Active client-side AnyTLS v2 session handle.
pub(crate) struct ClientSession {
    next_sid: AtomicU32,
    first_open: AtomicBool,
    scheme_rx: watch::Receiver<Arc<PaddingScheme>>,
    shared: Arc<SessionShared>,
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        self.close();
    }
}

impl ClientSession {
    /// Authenticate a fresh TLS stream and start the client session reader/writer tasks.
    pub(crate) async fn connect<S>(
        owner_ctx: &Context,
        mut tls_stream: S,
        password_hash: &[u8; 32],
        scheme_tx: watch::Sender<Arc<PaddingScheme>>,
        scheme_rx: watch::Receiver<Arc<PaddingScheme>>,
        on_idle: impl Fn() + Send + Sync + 'static,
    ) -> Result<Arc<Self>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let auth_pad_len = scheme_rx.borrow().sample_auth_padding_len();
        write_auth_preamble(&mut tls_stream, password_hash, auth_pad_len).await?;

        let (reader, writer) = tokio::io::split(tls_stream);
        let (writes_tx, writes_rx) = mpsc::channel::<WriteItem>(WRITE_QUEUE_CAP);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Frame>(CONTROL_QUEUE_CAP);
        let (sess_ctx, sess_cancel) = owner_ctx.child();

        let shared = Arc::new(SessionShared {
            closed: AtomicBool::new(false),
            streams: Mutex::new(HashMap::new()),
            unacked: Mutex::new(HashMap::new()),
            writes_tx,
            on_became_idle: Mutex::new(Some(Box::new(on_idle))),
            session_cancel: sess_cancel.clone(),
        });

        let recv_budget = Arc::new(Semaphore::new(RECEIVE_BUDGET_BYTES));

        // Writer task with client padding shaping for packets 1..stop.
        let w_shared = shared.clone();
        let w_ctx = sess_ctx.clone();
        let w_scheme = scheme_rx.clone();
        sess_ctx
            .spawn(async move {
                run_writer(&w_ctx, writer, writes_rx, ctrl_rx, Some(w_scheme)).await;
                w_shared.close_all(None);
            })
            .map_err(CoreError::Cancelled)?;

        // Reader task with 4 MiB receive budget + 15s SYNACK watchdog.
        let r_shared = shared.clone();
        let r_ctx = sess_ctx.clone();
        sess_ctx
            .spawn(async move {
                run_client_reader(
                    &r_ctx,
                    reader,
                    r_shared.clone(),
                    recv_budget,
                    ctrl_tx,
                    scheme_tx,
                )
                .await;
                r_shared.close_all(None);
            })
            .map_err(CoreError::Cancelled)?;

        Ok(Arc::new(Self {
            next_sid: AtomicU32::new(1),
            first_open: AtomicBool::new(true),
            scheme_rx,
            shared,
        }))
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    pub(crate) fn close(&self) {
        self.shared.close_all(None);
    }

    /// Optimistically open a logical stream to `target` per `docs/conformance/anytls.md`.
    pub(crate) async fn open(self: &Arc<Self>, target: &Endpoint) -> Result<LogicalStream> {
        if self.is_closed() {
            return Err(AnyTlsError::Core(CoreError::Closed));
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        if sid == 0 || sid == u32::MAX {
            self.close();
            return Err(AnyTlsError::Core(CoreError::Closed));
        }

        let mut addr_bytes = Vec::with_capacity(64);
        socks5_addr::encode(target, &mut addr_bytes)?;

        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut streams = self.shared.streams.lock();
            if self.is_closed() {
                return Err(AnyTlsError::Core(CoreError::Closed));
            }
            streams.insert(
                sid,
                StreamEntry {
                    tx,
                    fin_received: false,
                },
            );
            self.shared
                .unacked
                .lock()
                .insert(sid, Instant::now() + HANDSHAKE_TIMEOUT);
        }

        let mut frames = Vec::with_capacity(3);
        if self.first_open.swap(false, Ordering::AcqRel) {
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

        if self
            .shared
            .writes_tx
            .send(WriteItem::Batch(frames))
            .await
            .is_err()
        {
            self.shared.streams.lock().remove(&sid);
            self.shared.unacked.lock().remove(&sid);
            return Err(AnyTlsError::Core(CoreError::Closed));
        }

        Ok(LogicalStream {
            sid,
            shared: self.shared.clone(),
            _client_session: Some(Arc::clone(self)),
            rx,
            read_buf: None,
            read_eof: false,
            read_err: None,
            pending_reserve: None,
            pending_flush: None,
            fin_sent: false,
        })
    }
}

async fn run_client_reader<R: AsyncRead + Unpin>(
    ctx: &Context,
    mut reader: R,
    shared: Arc<SessionShared>,
    recv_budget: Arc<Semaphore>,
    ctrl_tx: mpsc::Sender<Frame>,
    scheme_tx: watch::Sender<Arc<PaddingScheme>>,
) {
    loop {
        let next_ack_deadline = shared.unacked.lock().values().copied().min();
        let sleep_ack = async {
            match next_ack_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        let frame = tokio::select! {
            biased;
            _ = ctx.cancelled() => break,
            () = sleep_ack => {
                // Per docs/conformance/anytls.md: retire session if any stream stays
                // unacknowledged for the handshake timeout (15s).
                shared.close_all(Some("AnyTLS SYNACK timed out"));
                break;
            }
            res = read_frame(&mut reader) => match res {
                Ok(Some(f)) => f,
                Ok(None) | Err(_) => break,
            },
        };

        match frame {
            Frame::Waste | Frame::HeartResponse | Frame::ServerSettings(_) | Frame::Unknown => {}
            Frame::HeartRequest => {
                if ctrl_tx.send(Frame::HeartResponse).await.is_err() {
                    break;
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
                shared.close_all(Some(&msg));
                break;
            }
            Frame::SynAck { sid, error } => {
                shared.unacked.lock().remove(&sid);
                if let Some(err_msg) = error
                    && let Some(entry) = shared.streams.lock().remove(&sid)
                {
                    let _ = entry.tx.send(StreamEvent::Error(err_msg));
                }
                shared.maybe_notify_idle();
            }
            Frame::Push { sid, data } => {
                let cost = (data.len() + FRAME_OVERHEAD_PERMIT).min(RECEIVE_BUDGET_BYTES) as u32;
                let Ok(Ok(permit)) = ctx.run(recv_budget.clone().acquire_many_owned(cost)).await
                else {
                    break;
                };
                let streams = shared.streams.lock();
                if let Some(entry) = streams.get(&sid)
                    && !entry.fin_received
                {
                    let _ = entry.tx.send(StreamEvent::Data(data, permit));
                }
            }
            Frame::Fin { sid } => {
                if let Some(entry) = shared.streams.lock().get_mut(&sid) {
                    entry.fin_received = true;
                    let _ = entry.tx.send(StreamEvent::Eof);
                }
            }
            Frame::Syn { .. } | Frame::Settings(_) => {
                break;
            }
        }
    }
}

async fn run_writer<W: AsyncWrite + Unpin>(
    ctx: &Context,
    mut writer: W,
    mut writes_rx: mpsc::Receiver<WriteItem>,
    mut ctrl_rx: mpsc::Receiver<Frame>,
    client_scheme: Option<watch::Receiver<Arc<PaddingScheme>>>,
) {
    let mut packet_no: u32 = 1;
    let mut shaping_active = client_scheme.is_some();
    let mut pending_flushes: Vec<oneshot::Sender<()>> = Vec::new();
    let mut ctrl_buf = BytesMut::new();
    let mut data_buf = BytesMut::new();

    loop {
        ctrl_buf.clear();
        data_buf.clear();
        pending_flushes.clear();

        let first = tokio::select! {
            biased;
            _ = ctx.cancelled() => break,
            Some(ctrl) = ctrl_rx.recv() => {
                encode_frame(&ctrl, &mut ctrl_buf);
                None
            }
            item = writes_rx.recv() => match item {
                Some(it) => Some(it),
                None => break,
            },
        };

        // Drain up to WRITE_BATCH_MAX data items, and up to 8 control items placed ahead of data.
        let mut batched_single_packet = false;
        if let Some(item) = first {
            match item {
                WriteItem::Batch(frames) => {
                    for f in &frames {
                        encode_frame(f, &mut data_buf);
                    }
                    batched_single_packet = true;
                }
                WriteItem::Frame(f) => encode_frame(&f, &mut data_buf),
                WriteItem::FinAndFlush { sid, flushed } => {
                    encode_frame(&Frame::Fin { sid }, &mut data_buf);
                    pending_flushes.push(flushed);
                }
            }
        }

        if !batched_single_packet {
            for _ in 1..WRITE_BATCH_MAX {
                match writes_rx.try_recv() {
                    Ok(WriteItem::Frame(f)) => encode_frame(&f, &mut data_buf),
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
                    Err(_) => break,
                }
            }
        }

        for _ in 0..8 {
            match ctrl_rx.try_recv() {
                Ok(f) => encode_frame(&f, &mut ctrl_buf),
                Err(_) => break,
            }
        }

        let mut combined = BytesMut::with_capacity(ctrl_buf.len() + data_buf.len());
        combined.extend_from_slice(&ctrl_buf);
        combined.extend_from_slice(&data_buf);
        if combined.is_empty() {
            continue;
        }

        let write_fut = async {
            if shaping_active && let Some(scheme_rx) = &client_scheme {
                let scheme = scheme_rx.borrow().clone();
                if packet_no < scheme.stop() {
                    write_shaped_packet(&mut writer, &combined, &scheme, packet_no).await?;
                    packet_no += 1;
                    if packet_no >= scheme.stop() {
                        shaping_active = false;
                    }
                } else {
                    shaping_active = false;
                    writer.write_all(&combined).await?;
                }
            } else {
                writer.write_all(&combined).await?;
            }
            writer.flush().await
        };

        let res = tokio::select! {
            biased;
            _ = ctx.cancelled() => break,
            res = tokio::time::timeout(WRITE_TIMEOUT, write_fut) => res,
        };
        if !matches!(res, Ok(Ok(()))) {
            break;
        }
        for tx in pending_flushes.drain(..) {
            let _ = tx.send(());
        }
    }
    let _ = writer.shutdown().await;
}

/// Drive one authenticated server-side AnyTLS v2 session.
#[cfg(feature = "server")]
pub(crate) async fn run_server_session<S>(
    admission: &Context,
    session_ctx: &Context,
    peer: std::net::SocketAddr,
    tls_stream: S,
    server_scheme: Arc<PaddingScheme>,
    handler: Arc<dyn plumbd_proto::InboundHandler>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = tokio::io::split(tls_stream);
    let (writes_tx, writes_rx) = mpsc::channel::<WriteItem>(WRITE_QUEUE_CAP);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Frame>(CONTROL_QUEUE_CAP);
    let (inner_ctx, inner_cancel) = session_ctx.child();

    let shared = Arc::new(SessionShared {
        closed: AtomicBool::new(false),
        streams: Mutex::new(HashMap::new()),
        unacked: Mutex::new(HashMap::new()),
        writes_tx,
        on_became_idle: Mutex::new(None),
        session_cancel: inner_cancel.clone(),
    });

    // Start unpadded server writer task.
    let w_shared = shared.clone();
    let w_ctx = inner_ctx.clone();
    if inner_ctx
        .spawn(async move {
            run_writer(&w_ctx, writer, writes_rx, ctrl_rx, None).await;
            w_shared.close_all(None);
        })
        .is_err()
    {
        return;
    }

    // Require initial client `Settings` frame within HANDSHAKE_TIMEOUT.
    let first_frame = tokio::select! {
        biased;
        _ = inner_ctx.cancelled() => {
            shared.close_all(None);
            return;
        }
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut reader)) => match res {
            Ok(Ok(Some(f))) => f,
            _ => {
                shared.close_all(None);
                return;
            }
        }
    };

    let settings_bytes = match first_frame {
        Frame::Settings(bytes) => bytes,
        _ => {
            let _ = ctrl_tx
                .send(Frame::Alert(
                    "expected Settings frame before streams".into(),
                ))
                .await;
            tokio::task::yield_now().await;
            shared.close_all(None);
            return;
        }
    };

    let Ok(settings) = decode_settings(&settings_bytes) else {
        let _ = ctrl_tx
            .send(Frame::Alert("malformed Settings frame".into()))
            .await;
        shared.close_all(None);
        return;
    };

    let version: u32 = settings.get("v").and_then(|v| v.parse().ok()).unwrap_or(0);
    if version < 2 {
        // Per docs/conformance/anytls.md: reject clients older than protocol version 2.
        let _ = ctrl_tx
            .send(Frame::Alert("client protocol version 2 is required".into()))
            .await;
        // Brief flush yield by closing write channel after queuing alert.
        drop(ctrl_tx);
        let _ = inner_ctx
            .run(tokio::time::sleep(Duration::from_millis(20)))
            .await;
        shared.close_all(None);
        return;
    }

    if settings.get("padding-md5").map(String::as_str) != Some(server_scheme.md5_hex()) {
        let _ = ctrl_tx
            .send(Frame::UpdatePaddingScheme(Bytes::copy_from_slice(
                server_scheme.raw(),
            )))
            .await;
    }
    let _ = ctrl_tx
        .send(Frame::ServerSettings(encode_settings(&[("v", "2")])))
        .await;

    let recv_budget = Arc::new(Semaphore::new(RECEIVE_BUDGET_BYTES));
    let mut last_sid: u32 = 0;
    let mut idle_deadline = Instant::now() + SERVER_IDLE_TIMEOUT;

    loop {
        let is_idle = shared.streams.lock().is_empty();
        let idle_sleep = async {
            if is_idle {
                tokio::time::sleep_until(idle_deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        let frame = tokio::select! {
            biased;
            _ = inner_ctx.cancelled() => break,
            () = idle_sleep => break,
            res = read_frame(&mut reader) => match res {
                Ok(Some(f)) => f,
                Ok(None) | Err(_) => break,
            },
        };

        match frame {
            Frame::Waste | Frame::HeartResponse | Frame::Unknown => {}
            Frame::HeartRequest => {
                idle_deadline = Instant::now() + SERVER_IDLE_TIMEOUT;
                if ctrl_tx.send(Frame::HeartResponse).await.is_err() {
                    break;
                }
            }
            Frame::Settings(_) => {
                let _ = ctrl_tx
                    .send(Frame::Alert("duplicate Settings frame".into()))
                    .await;
                break;
            }
            Frame::Alert(_) => break,
            Frame::Syn { sid } => {
                if sid <= last_sid {
                    let _ = ctrl_tx
                        .send(Frame::Alert("non-monotonic stream ID".into()))
                        .await;
                    break;
                }
                last_sid = sid;

                if admission.is_cancelled() {
                    let _ = ctrl_tx
                        .send(Frame::SynAck {
                            sid,
                            error: Some("server stopping".into()),
                        })
                        .await;
                    let _ = ctrl_tx.send(Frame::Fin { sid }).await;
                    continue;
                }

                let over_limit = shared.streams.lock().len() >= SERVER_MAX_STREAMS;
                if over_limit {
                    let _ = ctrl_tx
                        .send(Frame::SynAck {
                            sid,
                            error: Some("stream limit reached".into()),
                        })
                        .await;
                    let _ = ctrl_tx.send(Frame::Fin { sid }).await;
                    continue;
                }

                let (tx, rx) = mpsc::unbounded_channel();
                shared.streams.lock().insert(
                    sid,
                    StreamEntry {
                        tx,
                        fin_received: false,
                    },
                );
                // Per docs/conformance/anytls.md: ACK SYN on stream admission before reading target.
                if ctrl_tx
                    .send(Frame::SynAck { sid, error: None })
                    .await
                    .is_err()
                {
                    shared.streams.lock().remove(&sid);
                    break;
                }

                let mut stream = LogicalStream {
                    sid,
                    shared: shared.clone(),
                    _client_session: None,
                    rx,
                    read_buf: None,
                    read_eof: false,
                    read_err: None,
                    pending_reserve: None,
                    pending_flush: None,
                    fin_sent: false,
                };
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
                    if crate::uot::is_uot_magic(&dest) {
                        crate::uot::handle_server_uot(
                            &s_ctx,
                            peer,
                            Box::pin(stream) as BoxStream,
                            handler,
                        )
                        .await;
                    } else {
                        handler
                            .handle_tcp(&s_ctx, peer, dest, Box::pin(stream) as BoxStream)
                            .await;
                    }
                });
            }
            Frame::Push { sid, data } => {
                let cost = (data.len() + FRAME_OVERHEAD_PERMIT).min(RECEIVE_BUDGET_BYTES) as u32;
                let Ok(Ok(permit)) = inner_ctx
                    .run(recv_budget.clone().acquire_many_owned(cost))
                    .await
                else {
                    break;
                };
                let streams = shared.streams.lock();
                if let Some(entry) = streams.get(&sid)
                    && !entry.fin_received
                {
                    let _ = entry.tx.send(StreamEvent::Data(data, permit));
                }
            }
            Frame::Fin { sid } => {
                if let Some(entry) = shared.streams.lock().get_mut(&sid) {
                    entry.fin_received = true;
                    let _ = entry.tx.send(StreamEvent::Eof);
                }
                idle_deadline = Instant::now() + SERVER_IDLE_TIMEOUT;
            }
            Frame::SynAck { .. } | Frame::UpdatePaddingScheme(_) | Frame::ServerSettings(_) => {
                break;
            }
        }
    }

    shared.close_all(None);
}
