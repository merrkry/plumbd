use crate::{
    CancelGuard, Context, CoreError, Endpoint, Result, WorkGuard,
    context::CancelOnDrop,
    pool::{Lease, Pool},
    queue,
};
use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use std::{
    cell::RefCell,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context as TaskContext, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::coop,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type BoxStream = Pin<Box<dyn ProxyStream>>;

thread_local! {
    // A speculative read must not leave 64 KiB attached to every idle stream.
    // Reads finish synchronously, so streams on a worker thread share this scratch.
    static RECEIVE_SCRATCH: RefCell<Option<Lease>> = const { RefCell::new(None) };
}

fn take_receive_scratch(pool: &Pool) -> Lease {
    RECEIVE_SCRATCH
        .with_borrow_mut(Option::take)
        .unwrap_or_else(|| pool.acquire(65536))
}

fn restore_receive_scratch(lease: Lease) {
    RECEIVE_SCRATCH.with_borrow_mut(|scratch| {
        if scratch.is_none() {
            *scratch = Some(lease);
        }
    });
}

/// Reusable receive storage for I/O implementations that cannot return owned data.
pub struct ChunkBuffer {
    pool: Pool,
}

impl Default for ChunkBuffer {
    fn default() -> Self {
        Self {
            pool: Pool::shared(),
        }
    }
}

/// Buffers one received chunk across `AsyncRead` and `ProxyStream::poll_read_chunk` / `consume_chunk`.
#[derive(Default)]
pub struct ChunkReader {
    pending: Bytes,
    lent: usize,
}

impl ChunkReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_prefix(bytes: Bytes) -> Self {
        Self {
            pending: bytes,
            lent: 0,
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn is_lent(&self) -> bool {
        self.lent != 0
    }

    pub fn set_pending(&mut self, bytes: Bytes) {
        debug_assert!(self.pending.is_empty());
        debug_assert_eq!(self.lent, 0);
        self.pending = bytes;
    }

    pub fn take_pending(&mut self) -> Bytes {
        debug_assert_eq!(self.lent, 0);
        std::mem::take(&mut self.pending)
    }

    fn poll_fill(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut fill: impl FnMut(&mut TaskContext<'_>) -> Poll<io::Result<Option<Bytes>>>,
    ) -> Poll<io::Result<bool>> {
        for _ in 0..32 {
            if !self.pending.is_empty() {
                return Poll::Ready(Ok(true));
            }
            match ready!(fill(cx))? {
                Some(bytes) => self.pending = bytes,
                None => return Poll::Ready(Ok(false)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Copy up to `out.remaining()` bytes into `out`, returning the byte count written (0 on EOF).
    pub fn poll_read(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
        fill: impl FnMut(&mut TaskContext<'_>) -> Poll<io::Result<Option<Bytes>>>,
    ) -> Poll<io::Result<usize>> {
        debug_assert_eq!(self.lent, 0);
        if out.remaining() == 0 || !ready!(self.poll_fill(cx, fill))? {
            return Poll::Ready(Ok(0));
        }
        let n = out.remaining().min(self.pending.len());
        out.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(n))
    }

    /// Lend the next non-empty chunk, or an empty `Bytes` on EOF.
    /// The caller must release every accepted byte through [`Self::consume_chunk`].
    pub fn poll_read_chunk(
        &mut self,
        cx: &mut TaskContext<'_>,
        fill: impl FnMut(&mut TaskContext<'_>) -> Poll<io::Result<Option<Bytes>>>,
    ) -> Poll<io::Result<Bytes>> {
        debug_assert_eq!(self.lent, 0);
        if !ready!(self.poll_fill(cx, fill))? {
            return Poll::Ready(Ok(Bytes::new()));
        }
        self.lent = self.pending.len();
        Poll::Ready(Ok(self.pending.clone()))
    }

    pub fn consume_chunk(&mut self, bytes: usize) {
        debug_assert!(bytes <= self.lent);
        self.lent -= bytes;
        self.pending.advance(bytes);
    }
}

/// Write error indicating the peer stopped reading while bytes it sent earlier
/// may still be readable. Relays keep forwarding the other direction and drain
/// this direction's input until EOF instead of resetting the source.
#[derive(Debug)]
pub struct PeerStoppedReading;

impl PeerStoppedReading {
    pub fn error() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, Self)
    }

    pub fn is(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }
}

impl std::fmt::Display for PeerStoppedReading {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("peer stopped reading")
    }
}

impl std::error::Error for PeerStoppedReading {}

/// Unified bidirectional byte stream supporting optional zero-copy chunk I/O
/// and zero-hop direct worker handoff (`take_over`).
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// True when a worker may poll this established stream directly on its own
    /// thread via [`Self::take_over`].
    fn poll_direct(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }

    /// Optional handoff before relay I/O. Acceptance takes `peer` and any sniffed
    /// `prefix` bytes and returns a completion future; dropping that future must
    /// cancel the handoff. Declining leaves both `peer` and `prefix` intact.
    fn take_over<'a>(
        self: Pin<&'a mut Self>,
        _peer: &mut Option<BoxStream>,
        _prefix: &mut Bytes,
        _counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'a, io::Result<()>>> {
        None
    }

    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let mut lease = take_receive_scratch(&buffer.pool);
        let mut out = ReadBuf::new(lease.as_mut());
        let result = self.as_mut().poll_read(cx, &mut out);
        let n = out.filled().len();
        match result {
            Poll::Pending => {
                restore_receive_scratch(lease);
                Poll::Pending
            }
            Poll::Ready(Err(error)) => {
                restore_receive_scratch(lease);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) if n == 0 => {
                restore_receive_scratch(lease);
                Poll::Ready(Ok(Bytes::new()))
            }
            Poll::Ready(Ok(())) if n < 16384 => {
                let bytes = buffer.pool.copy(&lease.as_ref()[..n]);
                restore_receive_scratch(lease);
                Poll::Ready(Ok(bytes))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(lease.freeze(n))),
        }
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.as_mut().poll_write(cx, bytes))?;
        bytes.advance(n);
        Poll::Ready(Ok(n))
    }

    fn consume_chunk(self: Pin<&mut Self>, _bytes: usize) {}
}

impl ProxyStream for tokio::net::TcpStream {
    fn poll_direct(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(true))
    }

    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let budget = ready!(coop::poll_proceed(cx));
        loop {
            ready!(self.poll_read_ready(cx))?;
            let result: io::Result<Bytes> = RECEIVE_SCRATCH.with_borrow_mut(|scratch| {
                let lease = scratch.get_or_insert_with(|| buffer.pool.acquire(65536));
                let n = self.try_read(lease.as_mut())?;
                if n == 0 {
                    return Ok(Bytes::new());
                }
                if n < 16384 {
                    return Ok(buffer.pool.copy(&lease.as_ref()[..n]));
                }
                #[expect(
                    clippy::expect_used,
                    reason = "scratch lease stayed installed during try_read with no suspension"
                )]
                Ok(scratch.take().expect("socket read scratch").freeze(n))
            });
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => {
                    budget.made_progress();
                    return Poll::Ready(result);
                }
            }
        }
    }
}

impl ProxyStream for tokio::io::DuplexStream {}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> ProxyStream for tokio::io::BufStream<S> {}

impl ProxyStream for BoxStream {
    fn poll_direct(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        self.as_mut().get_mut().as_mut().poll_direct(cx)
    }

    fn take_over<'a>(
        self: Pin<&'a mut Self>,
        peer: &mut Option<BoxStream>,
        prefix: &mut Bytes,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'a, io::Result<()>>> {
        self.get_mut().as_mut().take_over(peer, prefix, counters)
    }

    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        self.as_mut().get_mut().as_mut().poll_read_chunk(cx, buffer)
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        self.as_mut().get_mut().as_mut().poll_write_chunk(cx, bytes)
    }

    fn consume_chunk(mut self: Pin<&mut Self>, bytes: usize) {
        self.as_mut().get_mut().as_mut().consume_chunk(bytes);
    }
}

struct PrefixStream {
    bytes: Bytes,
    inner: BoxStream,
    prefix_read: bool,
}

/// Preserve read-ahead bytes (e.g. from sniffing or handshake parsing) without
/// hiding native chunk I/O or `take_over`.
pub fn prefix_stream(bytes: Bytes, inner: BoxStream) -> BoxStream {
    if bytes.is_empty() {
        return inner;
    }
    Box::pin(PrefixStream {
        bytes,
        inner,
        prefix_read: false,
    })
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.bytes.is_empty() {
            let n = out.remaining().min(self.bytes.len());
            out.put_slice(&self.bytes.split_to(n));
            return Poll::Ready(Ok(()));
        }
        self.inner.as_mut().poll_read(cx, out)
    }
}

impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, bytes)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write_vectored(cx, bytes)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}

impl ProxyStream for PrefixStream {
    fn poll_direct(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        if self.bytes.is_empty() {
            self.inner.as_mut().poll_direct(cx)
        } else {
            Poll::Ready(Ok(false))
        }
    }

    fn take_over<'a>(
        self: Pin<&'a mut Self>,
        peer: &mut Option<BoxStream>,
        prefix: &mut Bytes,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'a, io::Result<()>>> {
        let this = self.get_mut();
        if prefix.is_empty() {
            this.inner
                .as_mut()
                .take_over(peer, &mut this.bytes, counters)
        } else if this.bytes.is_empty() {
            this.inner.as_mut().take_over(peer, prefix, counters)
        } else {
            let mut combined = BytesMut::with_capacity(prefix.len() + this.bytes.len());
            combined.extend_from_slice(prefix);
            combined.extend_from_slice(&this.bytes);
            let mut combined = combined.freeze();
            let completion = this
                .inner
                .as_mut()
                .take_over(peer, &mut combined, counters)?;
            debug_assert!(combined.is_empty());
            prefix.clear();
            this.bytes.clear();
            Some(completion)
        }
    }

    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        self.prefix_read = !self.bytes.is_empty();
        if self.prefix_read {
            return Poll::Ready(Ok(std::mem::take(&mut self.bytes)));
        }
        self.inner.as_mut().poll_read_chunk(cx, buffer)
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write_chunk(cx, bytes)
    }

    fn consume_chunk(mut self: Pin<&mut Self>, bytes: usize) {
        if !self.prefix_read {
            self.inner.as_mut().consume_chunk(bytes);
        }
    }
}

/// Lock-free atomic traffic counters shared by relay loops and session snapshots.
#[derive(Debug, Default)]
pub struct TrafficCounters {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficSnapshot {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

impl TrafficCounters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn add_tx(&self, bytes: u64, packets: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.tx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    pub fn add_rx(&self, bytes: u64, packets: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.rx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
        }
    }
}

/// Lifetime binding for a [`UdpFlow`]. Releases its [`WorkGuard`] immediately
/// when `flow_ctx` cancels so an abort/timeout completes even while callers still
/// retain a closed sender/receiver half.
struct FlowLifetime {
    work: Arc<Mutex<Option<WorkGuard>>>,
    _release_on_cancel: CancelGuard,
    _cancel_on_drop: CancelOnDrop,
    _caller_link: CancelGuard,
}

impl Drop for FlowLifetime {
    fn drop(&mut self) {
        let guard = self.work.lock().take();
        drop(guard);
    }
}

/// Sending half of a [`UdpFlow`]. Keeps attached nested lifetimes alive until dropped.
#[derive(Clone)]
pub struct UdpFlowSender {
    tx: queue::Sender<Bytes>,
    _lifetimes: Arc<Vec<Arc<FlowLifetime>>>,
}

impl UdpFlowSender {
    pub async fn send(&self, payload: Bytes) -> Result<()> {
        self.tx.send(payload).await.map_err(|_| CoreError::Closed)
    }

    pub fn try_send(&self, payload: Bytes) -> std::result::Result<(), queue::Error> {
        self.tx.try_send(payload)
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Receiving half of a [`UdpFlow`]. Keeps attached nested lifetimes alive until dropped.
pub struct UdpFlowReceiver {
    rx: queue::Receiver<Bytes>,
    _lifetimes: Arc<Vec<Arc<FlowLifetime>>>,
}

impl UdpFlowReceiver {
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }

    pub async fn recv_many(&mut self, out: &mut Vec<Bytes>, limit: usize) -> usize {
        self.rx.recv_many(out, limit).await
    }

    pub fn try_recv(&mut self) -> std::result::Result<Bytes, queue::TryRecvError> {
        self.rx.try_recv()
    }
}

/// Single-target UDP flow backed by byte-weighted queues with local throughput
/// feedback. Avoids cloning an [`Endpoint`] on every datagram and preserves
/// nested carrier lifetimes when composed across outbounds.
pub struct UdpFlow {
    tx: queue::Sender<Bytes>,
    rx: queue::Receiver<Bytes>,
    lifetimes: Vec<Arc<FlowLifetime>>,
}

impl UdpFlow {
    pub fn new(tx: queue::Sender<Bytes>, rx: queue::Receiver<Bytes>) -> Self {
        Self {
            tx,
            rx,
            lifetimes: Vec::new(),
        }
    }

    /// Create a connected pair of flows using `initial_bytes` as each queue's
    /// initial byte budget (pass [`queue::INITIAL_BYTES`] for standard workloads).
    pub fn pair(initial_bytes: usize) -> (Self, Self) {
        let budget = initial_bytes.max(1);
        let (a_tx, b_rx) = queue::channel(budget, Bytes::len);
        let (b_tx, a_rx) = queue::channel(budget, Bytes::len);
        (Self::new(a_tx, a_rx), Self::new(b_tx, b_rx))
    }

    /// Push an outer resource lifetime onto this flow without displacing any
    /// inner carrier lifetimes. On `flow_ctx` cancellation, the tracked work
    /// guard releases immediately even if the caller keeps holding the flow.
    pub fn push_lifetime(
        mut self,
        flow_ctx: &Context,
        work: WorkGuard,
        cancel_on_drop: CancelOnDrop,
        caller_link: CancelGuard,
    ) -> Self {
        let work = Arc::new(Mutex::new(Some(work)));
        let weak_work = Arc::downgrade(&work);
        let release_on_cancel = flow_ctx.after_cancel(move |_| {
            if let Some(slot) = weak_work.upgrade() {
                let guard = slot.lock().take();
                drop(guard);
            }
        });
        // Insert at front so outer lifetimes drop BEFORE inner carrier lifetimes.
        self.lifetimes.insert(
            0,
            Arc::new(FlowLifetime {
                work,
                _release_on_cancel: release_on_cancel,
                _cancel_on_drop: cancel_on_drop,
                _caller_link: caller_link,
            }),
        );
        self
    }

    pub fn split(self) -> (UdpFlowSender, UdpFlowReceiver) {
        let lifetimes = Arc::new(self.lifetimes);
        (
            UdpFlowSender {
                tx: self.tx,
                _lifetimes: lifetimes.clone(),
            },
            UdpFlowReceiver {
                rx: self.rx,
                _lifetimes: lifetimes,
            },
        )
    }

    pub async fn send(&self, payload: Bytes) -> Result<()> {
        self.tx.send(payload).await.map_err(|_| CoreError::Closed)
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }
}

/// Unified outbound transport connector. Every outbound protocol chains over a
/// lower `Connector`, terminating at the host network (`System`).
pub trait Connector: Send + Sync {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<BoxStream>>;

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<UdpFlow>> {
        let _ = (ctx, target);
        Box::pin(async { Err(CoreError::Unsupported("udp flow")) })
    }
}

#[derive(Default, PartialEq, Eq)]
enum RelayPhase {
    #[default]
    Copying,
    /// Destination stopped reading; drain source until EOF without resetting.
    Draining,
    Done,
}

#[derive(Default)]
struct RelayDirection {
    buffer: ChunkBuffer,
    bytes: Bytes,
    eof: bool,
    phase: RelayPhase,
}

impl RelayDirection {
    fn poll(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut reader: Pin<&mut dyn ProxyStream>,
        writer: Pin<&mut dyn ProxyStream>,
        record: impl Fn(u64),
    ) -> Poll<io::Result<()>> {
        if self.phase == RelayPhase::Copying {
            match self.transfer(cx, reader.as_mut(), writer, record) {
                Poll::Ready(Err(error)) if PeerStoppedReading::is(&error) => {
                    reader.as_mut().consume_chunk(self.bytes.len());
                    self.bytes = Bytes::new();
                    self.phase = if self.eof {
                        RelayPhase::Done
                    } else {
                        RelayPhase::Draining
                    };
                }
                result => return result,
            }
        }
        if self.phase == RelayPhase::Draining {
            return self.drain(cx, reader);
        }
        Poll::Ready(Ok(()))
    }

    fn drain(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut reader: Pin<&mut dyn ProxyStream>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..32 {
            let bytes = ready!(reader.as_mut().poll_read_chunk(cx, &mut self.buffer))?;
            if bytes.is_empty() {
                self.phase = RelayPhase::Done;
                return Poll::Ready(Ok(()));
            }
            reader.as_mut().consume_chunk(bytes.len());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn transfer(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut reader: Pin<&mut dyn ProxyStream>,
        mut writer: Pin<&mut dyn ProxyStream>,
        record: impl Fn(u64),
    ) -> Poll<io::Result<()>> {
        for _ in 0..32 {
            if self.bytes.is_empty() && !self.eof {
                match reader.as_mut().poll_read_chunk(cx, &mut self.buffer) {
                    Poll::Ready(result) => {
                        self.bytes = result?;
                        self.eof = self.bytes.is_empty();
                    }
                    Poll::Pending => {
                        ready!(writer.as_mut().poll_flush(cx))?;
                        return Poll::Pending;
                    }
                }
            }
            if self.eof {
                ready!(writer.as_mut().poll_flush(cx))?;
                ready!(writer.as_mut().poll_shutdown(cx))?;
                self.phase = RelayPhase::Done;
                return Poll::Ready(Ok(()));
            }
            let before = self.bytes.len();
            let n = ready!(writer.as_mut().poll_write_chunk(cx, &mut self.bytes))?;
            debug_assert_eq!(before - self.bytes.len(), n);
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            reader.as_mut().consume_chunk(n);
            record(n as u64);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

async fn copy_bidirectional_streams(
    mut inbound: Pin<&mut dyn ProxyStream>,
    mut outbound: Pin<&mut dyn ProxyStream>,
    counters: &TrafficCounters,
) -> io::Result<()> {
    let mut upload = RelayDirection::default();
    let mut download = RelayDirection::default();
    std::future::poll_fn(|cx| {
        let first = upload.poll(cx, inbound.as_mut(), outbound.as_mut(), |n| {
            counters.add_tx(n, 0);
        })?;
        let second = download.poll(cx, outbound.as_mut(), inbound.as_mut(), |n| {
            counters.add_rx(n, 0);
        })?;
        ready!(first);
        ready!(second);
        Poll::Ready(Ok(()))
    })
    .await
}

/// Bidirectional TCP relay with chunk I/O, buffered-stream flushing, half-close
/// propagation, prompt termination on fatal I/O errors, cancellation via `ctx`,
/// and lock-free byte counting.
pub async fn relay_tcp<A, B>(
    ctx: &Context,
    mut inbound: A,
    mut outbound: B,
    counters: &TrafficCounters,
) -> Result<()>
where
    A: ProxyStream,
    B: ProxyStream,
{
    let work = async {
        copy_bidirectional_streams(Pin::new(&mut inbound), Pin::new(&mut outbound), counters)
            .await?;
        Ok::<(), CoreError>(())
    };
    match ctx.run(work).await {
        Ok(result) => result,
        Err(cause) => Err(CoreError::Cancelled(cause)),
    }
}

/// Bidirectional TCP relay on boxed streams that prefers zero-hop direct worker
/// handoff (`ProxyStream::take_over`) whenever `outbound` supports direct polling.
pub async fn relay_tcp_boxed(
    ctx: &Context,
    mut inbound: BoxStream,
    mut outbound: BoxStream,
    counters: &Arc<TrafficCounters>,
) -> Result<()> {
    let work = async {
        let direct = std::future::poll_fn(|cx| outbound.as_mut().poll_direct(cx)).await?;
        if direct {
            let mut peer = Some(outbound);
            let mut prefix = Bytes::new();
            if let Some(completion) = inbound.as_mut().take_over(&mut peer, &mut prefix, counters) {
                debug_assert!(prefix.is_empty());
                completion.await?;
                return Ok::<(), CoreError>(());
            }
            #[expect(
                clippy::expect_used,
                reason = "take_over contract leaves a declined peer in its slot"
            )]
            {
                outbound = peer.expect("declined stream takeover");
            }
        }
        copy_bidirectional_streams(inbound.as_mut(), outbound.as_mut(), counters).await?;
        Ok::<(), CoreError>(())
    };
    match ctx.run(work).await {
        Ok(result) => result,
        Err(cause) => Err(CoreError::Cancelled(cause)),
    }
}

/// Bidirectional single-target UDP flow relay with cancellation and packet/byte counters.
pub async fn relay_udp_flow(
    ctx: &Context,
    inbound: UdpFlow,
    outbound: UdpFlow,
    counters: &TrafficCounters,
) -> Result<()> {
    let (in_tx, mut in_rx) = inbound.split();
    let (out_tx, mut out_rx) = outbound.split();

    let up = async {
        let mut batch = Vec::with_capacity(32);
        while in_rx.recv_many(&mut batch, 32).await != 0 {
            for payload in batch.drain(..) {
                let len = payload.len() as u64;
                if out_tx.send(payload).await.is_err() {
                    return;
                }
                counters.add_tx(len, 1);
            }
        }
    };

    let down = async {
        let mut batch = Vec::with_capacity(32);
        while out_rx.recv_many(&mut batch, 32).await != 0 {
            for payload in batch.drain(..) {
                let len = payload.len() as u64;
                if in_tx.send(payload).await.is_err() {
                    return;
                }
                counters.add_rx(len, 1);
            }
        }
    };

    let work = async {
        tokio::select! {
            () = up => {}
            () = down => {}
        }
    };

    match ctx.run(work).await {
        Ok(()) => Ok(()),
        Err(cause) => Err(CoreError::Cancelled(cause)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufStream};

    #[tokio::test]
    async fn relay_tcp_flushes_buffered_streams_and_propagates_half_close() {
        let (ctx, _cancel) = Context::root();
        let (mut client, in_server) = tokio::io::duplex(256);
        let (out_client, mut target) = tokio::io::duplex(256);
        let counters = TrafficCounters::new();

        let relay = tokio::spawn({
            let ctx = ctx.clone();
            let counters = counters.clone();
            async move {
                relay_tcp(
                    &ctx,
                    BufStream::new(in_server),
                    BufStream::new(out_client),
                    &counters,
                )
                .await
            }
        });

        client.write_all(b"ping").await.unwrap();
        let mut req = [0u8; 4];
        target.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");

        target.write_all(b"pong!").await.unwrap();
        let mut resp = [0u8; 5];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong!");

        client.shutdown().await.unwrap();
        target.shutdown().await.unwrap();

        relay.await.unwrap().unwrap();
        let snap = counters.snapshot();
        assert_eq!(snap.tx_bytes, 4);
        assert_eq!(snap.rx_bytes, 5);
    }

    #[tokio::test]
    async fn relay_tcp_ends_promptly_on_one_sided_io_error() {
        struct ResetReader;
        impl AsyncRead for ResetReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            }
        }
        impl AsyncWrite for ResetReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl ProxyStream for ResetReader {}

        let (ctx, _cancel) = Context::root();
        let (idle_out, _idle_peer) = tokio::io::duplex(64);
        let counters = TrafficCounters::new();
        let err = relay_tcp(&ctx, ResetReader, idle_out, &counters)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionReset));
    }

    #[tokio::test]
    async fn relay_tcp_drains_upload_when_peer_stops_reading() {
        struct ClosedPeer(Bytes);
        impl AsyncRead for ClosedPeer {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let n = out.remaining().min(self.0.len());
                out.put_slice(&self.0.split_to(n));
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for ClosedPeer {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(PeerStoppedReading::error()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl ProxyStream for ClosedPeer {}

        let (ctx, _cancel) = Context::root();
        let (local, mut app) = tokio::io::duplex(64);
        let counters = TrafficCounters::new();
        let client = async {
            app.write_all(&[1; 4096]).await.unwrap();
            let mut reply = Vec::new();
            app.read_to_end(&mut reply).await.unwrap();
            app.shutdown().await.unwrap();
            reply
        };
        let (res, reply) = tokio::join!(
            relay_tcp(
                &ctx,
                local,
                ClosedPeer(Bytes::from_static(b"rejected")),
                &counters
            ),
            client
        );
        res.unwrap();
        assert_eq!(reply, b"rejected");
        assert_eq!(counters.snapshot().rx_bytes, 8);
    }

    #[tokio::test]
    async fn relay_udp_flow_counts_packets_and_stops_on_cancel() {
        let (ctx, cancel) = Context::root();
        let (mut client, in_flow) = UdpFlow::pair(queue::INITIAL_BYTES);
        let (out_flow, mut target) = UdpFlow::pair(queue::INITIAL_BYTES);
        let counters = TrafficCounters::new();

        let relay = tokio::spawn({
            let ctx = ctx.clone();
            let counters = counters.clone();
            async move { relay_udp_flow(&ctx, in_flow, out_flow, &counters).await }
        });

        client.send(Bytes::from_static(b"ping")).await.unwrap();
        assert_eq!(target.recv().await.unwrap(), Bytes::from_static(b"ping"));
        target.send(Bytes::from_static(b"pong!")).await.unwrap();
        assert_eq!(client.recv().await.unwrap(), Bytes::from_static(b"pong!"));

        cancel.cancel();
        assert!(relay.await.unwrap().unwrap_err().is_closed_or_cancelled());
        let snap = counters.snapshot();
        assert_eq!(snap.tx_bytes, 4);
        assert_eq!(snap.tx_packets, 1);
        assert_eq!(snap.rx_bytes, 5);
        assert_eq!(snap.rx_packets, 1);
    }
}
