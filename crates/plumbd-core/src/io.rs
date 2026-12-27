use crate::{
    CancelGuard, ConnLease, Context, CoreError, Endpoint, Result,
    context::CancelOnDrop,
    pool::{Lease, Pool},
    queue,
};
use bytes::{Buf, Bytes, BytesMut};
use std::{
    cell::RefCell,
    future::Future,
    io,
    net::SocketAddr,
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

const RECEIVE_SCRATCH_CAP: usize = 65536;
const RECEIVE_COPY_THRESHOLD: usize = 16384;

thread_local! {
    // A speculative read must not leave 64 KiB attached to every idle stream.
    // Reads finish synchronously, so streams on a worker thread share this scratch.
    static RECEIVE_SCRATCH: RefCell<Option<Lease>> = const { RefCell::new(None) };
}

fn take_receive_scratch(pool: &Pool) -> Lease {
    RECEIVE_SCRATCH
        .with_borrow_mut(Option::take)
        .unwrap_or_else(|| pool.acquire(RECEIVE_SCRATCH_CAP))
}

fn restore_receive_scratch(lease: Lease) {
    RECEIVE_SCRATCH.with_borrow_mut(|scratch| {
        if scratch.is_none() {
            *scratch = Some(lease);
        }
    });
}

fn poll_read_scratch(
    reader: Pin<&mut (impl AsyncRead + ?Sized)>,
    cx: &mut TaskContext<'_>,
    pool: &Pool,
) -> Poll<io::Result<(Lease, usize)>> {
    let mut lease = take_receive_scratch(pool);
    let mut out = ReadBuf::new(lease.as_mut());
    let result = reader.poll_read(cx, &mut out);
    let n = out.filled().len();
    match result {
        Poll::Ready(Ok(())) => Poll::Ready(Ok((lease, n))),
        Poll::Ready(Err(e)) => {
            restore_receive_scratch(lease);
            Poll::Ready(Err(e))
        }
        Poll::Pending => {
            restore_receive_scratch(lease);
            Poll::Pending
        }
    }
}

fn finish_receive_scratch(pool: &Pool, mut lease: Lease, range: std::ops::Range<usize>) -> Bytes {
    let n = range.len();
    if n == 0 {
        restore_receive_scratch(lease);
        Bytes::new()
    } else if n < RECEIVE_COPY_THRESHOLD {
        let bytes = pool.copy(&lease.as_ref()[range]);
        restore_receive_scratch(lease);
        bytes
    } else {
        lease.retain_range(range);
        Bytes::from_owner(lease)
    }
}

macro_rules! delegate_async_write {
    ($ty:ty, $field:ident) => {
        impl ::tokio::io::AsyncWrite for $ty {
            fn poll_write(
                mut self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                buf: &[u8],
            ) -> ::std::task::Poll<::std::io::Result<usize>> {
                ::std::pin::Pin::new(&mut self.$field).poll_write(cx, buf)
            }

            fn poll_write_vectored(
                mut self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                bufs: &[::std::io::IoSlice<'_>],
            ) -> ::std::task::Poll<::std::io::Result<usize>> {
                ::std::pin::Pin::new(&mut self.$field).poll_write_vectored(cx, bufs)
            }

            fn is_write_vectored(&self) -> bool {
                self.$field.is_write_vectored()
            }

            fn poll_flush(
                mut self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                ::std::pin::Pin::new(&mut self.$field).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                ::std::pin::Pin::new(&mut self.$field).poll_shutdown(cx)
            }
        }
    };
}
pub(crate) use delegate_async_write;

struct IoStream<T>(T);

/// Wrap any standard `AsyncRead + AsyncWrite` transport as a [`BoxStream`].
pub fn box_stream<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: T) -> BoxStream {
    Box::pin(IoStream(io))
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for IoStream<T> {}

impl<T: AsyncRead + Unpin> AsyncRead for IoStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IoStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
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

/// The stream reporting an error, which may itself wrap a proxy or tunnel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpSide {
    Client,
    Upstream,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpOperation {
    Accept,
    Establish,
    PollDirect,
    Read,
    Write,
    Flush,
    Shutdown,
    Unknown,
}

#[derive(Debug, thiserror::Error)]
pub enum TcpRelayError {
    #[error("cancelled: {0}")]
    Cancelled(#[from] crate::CancelCause),
    #[error("{side:?} {operation:?}: {source}")]
    Io {
        side: TcpSide,
        operation: TcpOperation,
        source: io::Error,
    },
}

pub type TcpRelayResult<T = ()> = std::result::Result<T, TcpRelayError>;

impl TcpSide {
    pub fn error(self, operation: TcpOperation, source: impl Into<io::Error>) -> TcpRelayError {
        let source = source.into();
        // Scoped streams can report a local cancellation through AsyncRead
        // or AsyncWrite before the relay's own context observes it.
        if let Some(cause) = source
            .get_ref()
            .and_then(|e| e.downcast_ref::<crate::CancelCause>())
        {
            return TcpRelayError::Cancelled(cause.clone());
        }
        TcpRelayError::Io {
            side: self,
            operation,
            source,
        }
    }
}

/// Unified bidirectional byte stream supporting optional zero-copy chunk I/O
/// and zero-hop direct worker handoff (`take_over`).
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// True when a worker may poll this established stream directly on its own
    /// thread via [`Self::take_over`].
    fn poll_direct(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }

    /// Optional handoff before relay I/O. Acceptance takes `peer` and any
    /// already-read `prefix` bytes (which are NOT counted in the inner stream's
    /// receive credit) and returns a `'static` completion future; dropping that
    /// future must cancel the handoff. Declining leaves `prefix` and `peer` intact.
    fn take_over(
        self: Pin<&mut Self>,
        _prefix: &mut Bytes,
        _peer: &mut Option<BoxStream>,
        _counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'static, TcpRelayResult>> {
        None
    }

    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        poll_read_scratch(self, cx, &buffer.pool)
            .map_ok(|(lease, n)| finish_receive_scratch(&buffer.pool, lease, 0..n))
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

    fn needs_consume_chunk(&self) -> bool {
        false
    }

    fn consume_chunk(self: Pin<&mut Self>, _bytes: usize) {}

    /// Keep owned chunks in the relay when either endpoint can transfer
    /// ownership directly or needs explicit receive credit.
    fn prefers_chunk_io(&self) -> bool {
        self.needs_consume_chunk()
    }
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
            let mut lease = take_receive_scratch(&buffer.pool);
            match self.try_read(lease.as_mut()) {
                Ok(n) => {
                    let bytes = finish_receive_scratch(&buffer.pool, lease, 0..n);
                    budget.made_progress();
                    return Poll::Ready(Ok(bytes));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    restore_receive_scratch(lease);
                    continue;
                }
                Err(error) => {
                    restore_receive_scratch(lease);
                    budget.made_progress();
                    return Poll::Ready(Err(error));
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

    fn take_over(
        self: Pin<&mut Self>,
        prefix: &mut Bytes,
        peer: &mut Option<BoxStream>,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'static, TcpRelayResult>> {
        self.get_mut().as_mut().take_over(prefix, peer, counters)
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

    fn needs_consume_chunk(&self) -> bool {
        self.as_ref().get_ref().needs_consume_chunk()
    }

    fn consume_chunk(mut self: Pin<&mut Self>, bytes: usize) {
        self.as_mut().get_mut().as_mut().consume_chunk(bytes);
    }

    fn prefers_chunk_io(&self) -> bool {
        self.as_ref().get_ref().prefers_chunk_io()
    }
}

struct PrefixStream {
    bytes: Bytes,
    inner: BoxStream,
    prefix_read: bool,
}

/// Replay read-ahead bytes (from protocol handshakes or lossless sniffing)
/// ahead of `inner` without losing `ProxyStream` chunk I/O.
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

delegate_async_write!(PrefixStream, inner);

impl ProxyStream for PrefixStream {
    fn poll_direct(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        self.inner.as_mut().poll_direct(cx)
    }

    fn take_over(
        self: Pin<&mut Self>,
        prefix: &mut Bytes,
        peer: &mut Option<BoxStream>,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'static, TcpRelayResult>> {
        let this = self.get_mut();
        if this.bytes.is_empty() {
            return this.inner.as_mut().take_over(prefix, peer, counters);
        }
        if prefix.is_empty() {
            return this
                .inner
                .as_mut()
                .take_over(&mut this.bytes, peer, counters);
        }
        let mut combined = BytesMut::with_capacity(prefix.len() + this.bytes.len());
        combined.extend_from_slice(prefix);
        combined.extend_from_slice(&this.bytes);
        let mut merged = combined.freeze();
        if let Some(fut) = this.inner.as_mut().take_over(&mut merged, peer, counters) {
            *prefix = Bytes::new();
            this.bytes = Bytes::new();
            Some(fut)
        } else {
            None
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

    fn needs_consume_chunk(&self) -> bool {
        self.inner.needs_consume_chunk()
    }

    fn consume_chunk(mut self: Pin<&mut Self>, bytes: usize) {
        if !self.prefix_read {
            self.inner.as_mut().consume_chunk(bytes);
        }
    }

    fn prefers_chunk_io(&self) -> bool {
        !self.bytes.is_empty() || self.inner.prefers_chunk_io()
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
        if bytes != 0 {
            self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        if packets != 0 {
            self.tx_packets.fetch_add(packets, Ordering::Relaxed);
        }
    }

    pub fn add_rx(&self, bytes: u64, packets: u64) {
        if bytes != 0 {
            self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        if packets != 0 {
            self.rx_packets.fetch_add(packets, Ordering::Relaxed);
        }
    }

    pub fn add_tx_bytes(&self, bytes: u64) {
        if bytes != 0 {
            self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_rx_bytes(&self, bytes: u64) {
        if bytes != 0 {
            self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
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

/// Shared lifetime and channel teardown guards kept alive by a [`UdpFlow`] and
/// its split halves. Field order drops outer resource leases before closing
/// materialized driver channels.
#[derive(Default)]
struct FlowGuards {
    leases: Vec<ConnLease>,
    close_guards: Vec<CancelGuard>,
    driver_cancel: Option<CancelOnDrop>,
}

/// Sending half of a [`UdpFlow`]. Keeps attached nested leases alive until dropped.
#[derive(Clone)]
pub struct UdpFlowSender {
    tx: queue::Sender<Bytes>,
    _guards: Arc<FlowGuards>,
}

impl UdpFlowSender {
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn try_send(&self, payload: Bytes) -> std::result::Result<(), queue::Error> {
        self.tx.try_send(payload)
    }

    pub async fn send(&self, payload: Bytes) -> Result<()> {
        self.tx.send(payload).await.map_err(|_| CoreError::Closed)
    }
}

/// Receiving half of a [`UdpFlow`]. Keeps attached nested leases alive until dropped.
pub struct UdpFlowReceiver {
    rx: queue::Receiver<Bytes>,
    _guards: Arc<FlowGuards>,
}

impl UdpFlowReceiver {
    pub fn poll_recv(&mut self, cx: &mut TaskContext<'_>) -> Poll<Option<Bytes>> {
        self.rx.poll_recv(cx)
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }

    pub async fn recv_many(&mut self, out: &mut Vec<Bytes>, limit: usize) -> usize {
        self.rx.recv_many(out, limit).await
    }
}

/// Batched single-target packet transport for direct worker execution.
///
/// Prefix progress counts complete datagrams. Empty payloads remain valid.
/// `Poll::Pending` leaves `out` and `packets` unchanged; an error accepts no
/// new datagrams. Returning `Ok(0)` from `poll_recv` signals EOF/closure.
pub trait PacketIo: Send {
    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>>;

    fn poll_send(&mut self, cx: &mut TaskContext<'_>, packets: &[Bytes])
    -> Poll<io::Result<usize>>;
}

pub type BoxPacketIo = Box<dyn PacketIo>;

impl PacketIo for BoxPacketIo {
    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        (**self).poll_recv(cx, out)
    }

    fn poll_send(
        &mut self,
        cx: &mut TaskContext<'_>,
        packets: &[Bytes],
    ) -> Poll<io::Result<usize>> {
        (**self).poll_send(cx, packets)
    }
}

struct ClosedPacketIo;

impl PacketIo for ClosedPacketIo {
    fn poll_recv(
        &mut self,
        _cx: &mut TaskContext<'_>,
        _out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_send(
        &mut self,
        _cx: &mut TaskContext<'_>,
        _packets: &[Bytes],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "packet io closed",
        )))
    }
}

/// Returns `true` for per-packet ICMP/transient socket errors that should not
/// terminate a long-lived UDP association.
pub fn is_transient_udp_recv_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    )
}

/// Optional zero-hop worker handoff offered by a UDP inbound (such as TUN) so a
/// [`PacketIo`]-backed outbound runs directly on the inbound's worker loop.
pub trait UdpDirectHandoff: Send {
    fn take_over(
        self: Box<Self>,
        io: BoxPacketIo,
        incoming: queue::Receiver<Bytes>,
        counters: Arc<TrafficCounters>,
    ) -> BoxFuture<'static, io::Result<()>>;
}

struct LifetimePacketIo {
    io: BoxPacketIo,
    _leases: Vec<ConnLease>,
}

impl PacketIo for LifetimePacketIo {
    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        self.io.poll_recv(cx, out)
    }

    fn poll_send(
        &mut self,
        cx: &mut TaskContext<'_>,
        packets: &[Bytes],
    ) -> Poll<io::Result<usize>> {
        self.io.poll_send(cx, packets)
    }
}

enum UdpFlowInner {
    Channel {
        tx: queue::Sender<Bytes>,
        rx: queue::Receiver<Bytes>,
        handoff: Option<Box<dyn UdpDirectHandoff>>,
    },
    Direct {
        ctx: Context,
        io: BoxPacketIo,
        runtime: tokio::runtime::Handle,
    },
}

/// Single-target UDP flow backed either by byte-weighted queues or by a lazy
/// [`PacketIo`] handle that hands off directly to IP workers when paired with
/// a [`UdpDirectHandoff`] inbound.
pub struct UdpFlow {
    origin: Option<crate::udp_mapping::UdpOrigin>,
    inner: UdpFlowInner,
    guards: FlowGuards,
}

impl UdpFlow {
    pub fn new(tx: queue::Sender<Bytes>, rx: queue::Receiver<Bytes>) -> Self {
        Self {
            inner: UdpFlowInner::Channel {
                tx,
                rx,
                handoff: None,
            },
            origin: None,
            guards: FlowGuards::default(),
        }
    }

    /// Allow an address-preserving relay to reply from a different peer.
    pub fn with_origin(mut self, origin: crate::udp_mapping::UdpOrigin) -> Self {
        self.origin = Some(origin);
        self
    }

    pub fn affinity(&self) -> Option<crate::udp_mapping::UdpAffinity> {
        self.origin
            .as_ref()
            .map(crate::udp_mapping::UdpOrigin::affinity)
    }

    pub(crate) fn take_origin(&mut self) -> Option<crate::udp_mapping::UdpOrigin> {
        self.origin.take()
    }

    /// Attach an optional zero-hop worker handoff to this channel-backed inbound flow.
    pub fn with_direct_handoff(mut self, handoff: Box<dyn UdpDirectHandoff>) -> Self {
        if let UdpFlowInner::Channel {
            handoff: ref mut slot,
            ..
        } = self.inner
        {
            *slot = Some(handoff);
        }
        self
    }

    /// Create an outbound UDP flow backed directly by a batched [`PacketIo`],
    /// bound to `ctx` via [`crate::ScopedIo`] so both direct handoff and channel
    /// fallback revoke `io` when `ctx` cancels. Captures the current Tokio
    /// runtime handle so later synchronous [`UdpFlow::split`] calls never panic;
    /// returns an I/O error if called outside a Tokio runtime.
    pub fn from_packet_io<T: PacketIo + 'static>(ctx: &Context, io: T) -> Result<Self> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            CoreError::Io(io::Error::other(
                "UdpFlow::from_packet_io requires a Tokio runtime",
            ))
        })?;
        let scoped = crate::ScopedIo::new(ctx, io)?;
        Ok(Self {
            inner: UdpFlowInner::Direct {
                ctx: ctx.clone(),
                io: Box::new(scoped),
                runtime,
            },
            origin: None,
            guards: FlowGuards::default(),
        })
    }

    /// Create a connected pair of flows using `initial_bytes` as each queue's
    /// initial byte budget (pass [`queue::INITIAL_BYTES`] for standard workloads).
    pub fn pair(initial_bytes: usize) -> (Self, Self) {
        let budget = initial_bytes.max(1);
        let (a_tx, b_rx) = queue::channel(budget, Bytes::len);
        let (b_tx, a_rx) = queue::channel(budget, Bytes::len);
        (Self::new(a_tx, a_rx), Self::new(b_tx, b_rx))
    }

    /// Revoke this flow and its owned carrier leases on outer cancellation,
    /// even when the caller retains split halves or a direct handoff.
    pub fn with_lease(mut self, lease: ConnLease) -> Self {
        let ctx = lease.ctx();
        // A prior send or receive may already have moved the transport into
        // a single driver task. Join its teardown even for a later owner.
        if let Some(driver) = &self.guards.driver_cancel
            && let Ok(work) = ctx.track()
        {
            driver.handle().ctx().after_idle(move || drop(work));
        }
        if let Some(inner) = self.guards.leases.first_mut() {
            inner.follow(&lease);
        } else if let Some(driver) = &self.guards.driver_cancel {
            self.guards
                .close_guards
                .push(ctx.link_cancel(driver.handle().clone()));
        } else if let UdpFlowInner::Channel { tx, rx, .. } = &self.inner {
            let tx = tx.close_handle();
            let rx = rx.close_handle();
            self.guards.close_guards.push(ctx.after_cancel(move |_| {
                tx.close();
                rx.close();
            }));
        }
        // Cancellation links revoke leases immediately. Each independent
        // owner must also join an I/O poll that has checked the transport out.
        if let UdpFlowInner::Direct {
            ctx: transport, io, ..
        } = &mut self.inner
            && !transport.same_as(ctx)
            && !transport.is_descendant_of(ctx)
        {
            let prev = std::mem::replace(io, Box::new(ClosedPacketIo));
            if let Ok(scoped) = crate::ScopedIo::new(ctx, prev) {
                *io = Box::new(scoped);
            }
        }
        self.guards.leases.insert(0, lease);
        self
    }

    /// Returns `true` once the underlying channel queues or governing contexts
    /// have closed.
    pub fn is_closed(&self) -> bool {
        if self.guards.leases.iter().any(ConnLease::is_cancelled) {
            return true;
        }
        match &self.inner {
            UdpFlowInner::Channel { tx, .. } => tx.is_closed(),
            UdpFlowInner::Direct { ctx, .. } => ctx.is_cancelled(),
        }
    }

    fn materialize_channel(&mut self) -> (&mut queue::Sender<Bytes>, &mut queue::Receiver<Bytes>) {
        if matches!(self.inner, UdpFlowInner::Direct { .. }) {
            let (caller_tx, driver_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let (driver_tx, caller_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let tx_close = caller_tx.close_handle();
            let rx_close = caller_rx.close_handle();
            let prev = std::mem::replace(
                &mut self.inner,
                UdpFlowInner::Channel {
                    tx: caller_tx,
                    rx: caller_rx,
                    handoff: None,
                },
            );
            if let UdpFlowInner::Direct { ctx, io, runtime } = prev {
                let (driver_ctx, driver_cancel) = ctx.scoped_child();
                if let Some(inner) = self.guards.leases.last()
                    && !ctx.same_as(inner.ctx())
                    && !ctx.is_descendant_of(inner.ctx())
                {
                    self.guards
                        .close_guards
                        .push(inner.ctx().link_cancel(driver_cancel.handle().clone()));
                }
                self.guards
                    .close_guards
                    .push(driver_ctx.after_cancel(move |_| {
                        tx_close.close();
                        rx_close.close();
                    }));
                self.guards.driver_cancel = Some(driver_cancel);
                if let Ok(task) = driver_ctx.task(drive_packet_io(io, driver_tx, driver_rx)) {
                    runtime.spawn(task);
                }
            }
        }
        match &mut self.inner {
            UdpFlowInner::Channel { tx, rx, .. } => (tx, rx),
            UdpFlowInner::Direct { .. } => unreachable!("materialized above"),
        }
    }

    pub fn split(mut self) -> (UdpFlowSender, UdpFlowReceiver) {
        let _ = self.materialize_channel();
        let guards = Arc::new(self.guards);
        match self.inner {
            UdpFlowInner::Channel { tx, rx, .. } => (
                UdpFlowSender {
                    tx,
                    _guards: guards.clone(),
                },
                UdpFlowReceiver {
                    rx,
                    _guards: guards,
                },
            ),
            UdpFlowInner::Direct { .. } => unreachable!("materialized above"),
        }
    }

    pub async fn send(&mut self, payload: Bytes) -> Result<()> {
        let (tx, _) = self.materialize_channel();
        tx.send(payload).await.map_err(|_| CoreError::Closed)
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        let (_, rx) = self.materialize_channel();
        rx.recv().await
    }

    /// Replay inspected ingress datagrams in arrival order before subsequent receives.
    pub fn prepend(&mut self, items: Vec<Bytes>) {
        let (_, rx) = self.materialize_channel();
        rx.prepend(items);
    }
}

type BlockedSend = BoxFuture<'static, std::result::Result<(), queue::Error>>;

enum Step {
    Stop,
    Continue(bool),
}

enum InboundState {
    Open {
        received: Vec<Bytes>,
        offset: usize,
        blocked: Option<BlockedSend>,
    },
    Closed,
}

struct PacketIoDriver {
    io: BoxPacketIo,
    tx: queue::Sender<Bytes>,
    rx: queue::Receiver<Bytes>,
    pending_send: Vec<Bytes>,
    outbound_closed: bool,
    inbound: InboundState,
    discard_buf: Vec<Bytes>,
}

impl PacketIoDriver {
    fn new(io: BoxPacketIo, tx: queue::Sender<Bytes>, rx: queue::Receiver<Bytes>) -> Self {
        Self {
            io,
            tx,
            rx,
            pending_send: Vec::with_capacity(32),
            outbound_closed: false,
            inbound: InboundState::Open {
                received: Vec::with_capacity(32),
                offset: 0,
                blocked: None,
            },
            discard_buf: Vec::new(),
        }
    }

    fn poll_inbound_forward(&mut self, cx: &mut TaskContext<'_>) -> bool {
        let InboundState::Open {
            received,
            offset,
            blocked,
        } = &mut self.inbound
        else {
            return false;
        };
        let mut progress = false;
        let mut closed = false;

        if let Some(send_fut) = blocked.as_mut() {
            match send_fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {
                    *blocked = None;
                    progress = true;
                }
                Poll::Ready(Err(_)) => {
                    closed = true;
                    progress = true;
                }
                Poll::Pending => {}
            }
        }

        if !closed && blocked.is_none() && *offset < received.len() {
            while *offset < received.len() {
                let payload = std::mem::take(&mut received[*offset]);
                match self.tx.try_reserve(payload.len()) {
                    Ok(permit) => {
                        permit.send(payload);
                        *offset += 1;
                        progress = true;
                    }
                    Err(queue::Error::Closed) => {
                        closed = true;
                        progress = true;
                        break;
                    }
                    Err(queue::Error::Full) => {
                        *offset += 1;
                        let tx = self.tx.clone();
                        let mut fut: BlockedSend = Box::pin(async move { tx.send(payload).await });
                        match fut.as_mut().poll(cx) {
                            Poll::Ready(Ok(())) => {
                                progress = true;
                            }
                            Poll::Ready(Err(_)) => {
                                closed = true;
                                progress = true;
                                break;
                            }
                            Poll::Pending => {
                                *blocked = Some(fut);
                                break;
                            }
                        }
                    }
                }
            }
            if *offset == received.len() {
                received.clear();
                *offset = 0;
            }
        }

        if closed || self.tx.is_closed() {
            self.inbound = InboundState::Closed;
            return true;
        }
        progress
    }

    fn step(&mut self, cx: &mut TaskContext<'_>) -> Step {
        let mut progress = false;
        if !self.outbound_closed && self.pending_send.is_empty() {
            match self.rx.poll_recv_many(cx, &mut self.pending_send, 32) {
                Poll::Ready(0) => {
                    self.outbound_closed = true;
                    progress = true;
                }
                Poll::Ready(_) | Poll::Pending => {}
            }
        }
        if !self.pending_send.is_empty() {
            match self.io.poll_send(cx, &self.pending_send) {
                Poll::Ready(Ok(count)) => {
                    debug_assert!(count > 0 && count <= self.pending_send.len());
                    self.pending_send.drain(..count);
                    progress = true;
                }
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
                    return Step::Stop;
                }
                Poll::Ready(Err(error)) => {
                    tracing::debug!(%error, "direct UDP packet send error");
                    self.pending_send.remove(0);
                    progress = true;
                }
                Poll::Pending => {}
            }
        }

        if self.poll_inbound_forward(cx) {
            progress = true;
        }

        if self.outbound_closed
            && self.pending_send.is_empty()
            && matches!(self.inbound, InboundState::Closed)
        {
            return Step::Stop;
        }

        let recv_target = match &mut self.inbound {
            InboundState::Open {
                received,
                offset,
                blocked: None,
            } if received.is_empty() => {
                *offset = 0;
                Some((received, false))
            }
            InboundState::Open { .. } => None,
            InboundState::Closed => Some((&mut self.discard_buf, true)),
        };
        if let Some((buf, discard)) = recv_target {
            match self.io.poll_recv(cx, buf) {
                Poll::Ready(Ok(0)) => return Step::Stop,
                Poll::Ready(Ok(_)) => {
                    if discard {
                        buf.clear();
                    }
                    progress = true;
                }
                Poll::Ready(Err(error)) if is_transient_udp_recv_error(&error) => {
                    tracing::debug!(%error, "transient direct UDP receive error");
                    progress = true;
                }
                Poll::Ready(Err(error)) => {
                    tracing::debug!(%error, "direct UDP receive failed");
                    return Step::Stop;
                }
                Poll::Pending => {}
            }
        }

        Step::Continue(progress)
    }
}

async fn drive_packet_io(io: BoxPacketIo, tx: queue::Sender<Bytes>, rx: queue::Receiver<Bytes>) {
    let mut driver = PacketIoDriver::new(io, tx, rx);
    let _ = std::future::poll_fn(|cx| {
        for _ in 0..32 {
            let budget = ready!(coop::poll_proceed(cx));
            match driver.step(cx) {
                Step::Stop => return Poll::Ready(()),
                Step::Continue(true) => budget.made_progress(),
                Step::Continue(false) => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Protocol adapters pass pending and accepted TCP requests through the same
/// entry point. The adapter retains responsibility for encoding any reply.
pub trait InboundHandler: Send + Sync + 'static {
    fn handle_tcp(&self, ctx: &Context, request: crate::IncomingTcp) -> BoxFuture<'static, ()>;

    fn handle_udp(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        flow: UdpFlow,
    ) -> BoxFuture<'static, ()>;
}

#[derive(Default)]
struct RelayDirection {
    buffer: ChunkBuffer,
    bytes: Bytes,
    eof: bool,
    done: bool,
}

enum RelayChunk {
    Owned(Bytes),
    Scratch(Lease, usize),
}

impl RelayDirection {
    fn poll(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut reader: Pin<&mut dyn ProxyStream>,
        mut writer: Pin<&mut dyn ProxyStream>,
        (read, write): (TcpSide, TcpSide),
        record: impl Fn(u64),
    ) -> Poll<TcpRelayResult> {
        if self.done {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..32 {
            let mut scratch = None;
            if self.bytes.is_empty() && !self.eof {
                let input = if reader.prefers_chunk_io() || writer.prefers_chunk_io() {
                    reader
                        .as_mut()
                        .poll_read_chunk(cx, &mut self.buffer)
                        .map_ok(RelayChunk::Owned)
                } else {
                    poll_read_scratch(reader.as_mut(), cx, &self.buffer.pool)
                        .map_ok(|(lease, n)| RelayChunk::Scratch(lease, n))
                };
                match input.map_err(|e| read.error(TcpOperation::Read, e))? {
                    Poll::Ready(RelayChunk::Owned(bytes)) => self.bytes = bytes,
                    Poll::Ready(RelayChunk::Scratch(lease, 0)) => restore_receive_scratch(lease),
                    Poll::Ready(RelayChunk::Scratch(lease, n)) => scratch = Some((lease, n)),
                    Poll::Pending => {
                        ready!(writer.as_mut().poll_flush(cx))
                            .map_err(|e| write.error(TcpOperation::Flush, e))?;
                        return Poll::Pending;
                    }
                }
                self.eof = scratch.is_none() && self.bytes.is_empty();
            }
            if self.eof {
                ready!(writer.as_mut().poll_flush(cx))
                    .map_err(|e| write.error(TcpOperation::Flush, e))?;
                ready!(writer.as_mut().poll_shutdown(cx))
                    .map_err(|e| write.error(TcpOperation::Shutdown, e))?;
                self.done = true;
                return Poll::Ready(Ok(()));
            }
            let written = if let Some((lease, len)) = scratch {
                let result = writer.as_mut().poll_write(cx, &lease.as_ref()[..len]);
                match result {
                    Poll::Ready(Ok(n)) if n > 0 && n < len => {
                        self.bytes = finish_receive_scratch(&self.buffer.pool, lease, n..len);
                    }
                    Poll::Pending => {
                        self.bytes = finish_receive_scratch(&self.buffer.pool, lease, 0..len);
                    }
                    _ => restore_receive_scratch(lease),
                }
                result
            } else {
                let before = self.bytes.len();
                let result = writer.as_mut().poll_write_chunk(cx, &mut self.bytes);
                if let Poll::Ready(Ok(n)) = result {
                    debug_assert_eq!(before - self.bytes.len(), n);
                    if self.bytes.is_empty() {
                        self.bytes = Bytes::new();
                    }
                    if n > 0 {
                        reader.as_mut().consume_chunk(n);
                    }
                }
                result
            };
            let n = ready!(written).map_err(|e| write.error(TcpOperation::Write, e))?;
            if n == 0 {
                return Poll::Ready(Err(
                    write.error(TcpOperation::Write, io::ErrorKind::WriteZero)
                ));
            }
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
) -> TcpRelayResult {
    use TcpSide::{Client, Upstream};
    let mut upload = RelayDirection::default();
    let mut download = RelayDirection::default();
    std::future::poll_fn(|cx| {
        let first = upload.poll(
            cx,
            inbound.as_mut(),
            outbound.as_mut(),
            (Client, Upstream),
            |n| {
                counters.add_tx(n, 0);
            },
        )?;
        let second = download.poll(
            cx,
            outbound.as_mut(),
            inbound.as_mut(),
            (Upstream, Client),
            |n| {
                counters.add_rx(n, 0);
            },
        )?;
        ready!(first);
        ready!(second);
        Poll::Ready(Ok(()))
    })
    .await
}

/// Bidirectional TCP relay on boxed streams that prefers zero-hop direct worker
/// handoff (`ProxyStream::take_over`) whenever `outbound` supports direct polling.
pub async fn relay_tcp_boxed(
    ctx: &Context,
    mut inbound: BoxStream,
    mut outbound: BoxStream,
    counters: &Arc<TrafficCounters>,
) -> TcpRelayResult {
    let work = async {
        let direct = std::future::poll_fn(|cx| outbound.as_mut().poll_direct(cx))
            .await
            .map_err(|e| TcpSide::Upstream.error(TcpOperation::PollDirect, e))?;
        if direct {
            let mut prefix = Bytes::new();
            let mut peer = Some(outbound);
            if let Some(completion) = inbound.as_mut().take_over(&mut prefix, &mut peer, counters) {
                return completion.await;
            }
            #[expect(
                clippy::expect_used,
                reason = "take_over contract leaves a declined peer in its slot"
            )]
            {
                outbound = peer.expect("declined stream takeover");
            }
        }
        copy_bidirectional_streams(inbound.as_mut(), outbound.as_mut(), counters).await
    };
    ctx.run(work).await?
}

async fn forward_udp_direction(
    rx: &mut UdpFlowReceiver,
    tx: &UdpFlowSender,
    record: impl Fn(u64, u64),
) {
    let mut batch = Vec::with_capacity(32);
    while rx.recv_many(&mut batch, 32).await != 0 {
        let mut bytes = 0u64;
        let mut pkts = 0u64;
        for payload in batch.drain(..) {
            let len = payload.len() as u64;
            if tx.send(payload).await.is_err() {
                record(bytes, pkts);
                return;
            }
            bytes += len;
            pkts += 1;
        }
        record(bytes, pkts);
    }
}

/// Bidirectional single-target UDP flow relay with cancellation, packet/byte
/// counters, and zero-hop direct worker handoff when `inbound` exposes a
/// [`UdpDirectHandoff`] and `outbound` is backed by a [`PacketIo`].
pub async fn relay_udp_flow(
    ctx: &Context,
    inbound: UdpFlow,
    outbound: UdpFlow,
    counters: &Arc<TrafficCounters>,
) -> Result<()> {
    ctx.check()?;
    let (inbound, outbound) = match (inbound, outbound) {
        (
            UdpFlow {
                inner:
                    UdpFlowInner::Channel {
                        tx: reply_tx,
                        rx: incoming,
                        handoff: Some(handoff),
                    },
                guards: mut in_guards,
                ..
            },
            UdpFlow {
                inner:
                    UdpFlowInner::Direct {
                        ctx: transport_ctx,
                        io,
                        ..
                    },
                guards: out_guards,
                ..
            },
        ) => {
            in_guards.leases.extend(out_guards.leases);
            let mut governing_ctxs: Vec<Context> = Vec::with_capacity(1 + in_guards.leases.len());
            governing_ctxs.push(transport_ctx);
            governing_ctxs.extend(in_guards.leases.iter().map(|l| l.ctx().clone()));
            if let Some(cause) = governing_ctxs.iter().find_map(Context::cause) {
                return Err(CoreError::Cancelled(cause));
            }
            let (handoff_ctx, handoff_cancel) = ctx.child();
            let _cancel_links: Vec<CancelGuard> = governing_ctxs
                .iter()
                .map(|c| c.link_cancel(handoff_cancel.clone()))
                .collect();
            let wrapped: BoxPacketIo = if in_guards.leases.is_empty() {
                io
            } else {
                Box::new(LifetimePacketIo {
                    io,
                    _leases: in_guards.leases,
                })
            };
            let counters = counters.clone();
            let work = async move {
                let completion = handoff.take_over(wrapped, incoming, counters);
                drop(reply_tx);
                completion.await.map_err(CoreError::Io)
            };
            return handoff_ctx.run(work).await?;
        }
        pair => pair,
    };

    let (in_tx, mut in_rx) = inbound.split();
    let (out_tx, mut out_rx) = outbound.split();

    let up = forward_udp_direction(&mut in_rx, &out_tx, |b, p| counters.add_tx(b, p));
    let down = forward_udp_direction(&mut out_rx, &in_tx, |b, p| counters.add_rx(b, p));

    let work = async {
        tokio::select! {
            () = up => {}
            () = down => {}
        }
    };

    ctx.run(work).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufStream};

    #[tokio::test]
    async fn relay_tcp_flushes_buffered_streams_and_propagates_half_close() {
        let ctx = Context::background();
        let (mut client, in_server) = tokio::io::duplex(256);
        let (out_client, mut target) = tokio::io::duplex(256);
        let counters = TrafficCounters::new();

        let relay = tokio::spawn({
            let ctx = ctx.clone();
            let counters = counters.clone();
            async move {
                relay_tcp_boxed(
                    &ctx,
                    Box::pin(BufStream::new(in_server)),
                    Box::pin(BufStream::new(out_client)),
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
    async fn relay_releases_drained_chunks_and_preserves_partial_writes() {
        // A full prefix blocks the first body write. A short one lets the
        // relay deliver part of the body before the writer fills up.
        const CAPACITY: usize = 7000;
        for (prefix_len, body_len) in [(4, 40_000), (CAPACITY, 9000)] {
            let ctx = Context::background();
            let (mut client, inbound) = tokio::io::duplex(65536);
            let (outbound, mut target) = tokio::io::duplex(CAPACITY);
            let counters = TrafficCounters::new();
            let header: Arc<[u8]> = vec![0xab; prefix_len].into();
            let owner = Arc::downgrade(&header);
            let inbound = prefix_stream(Bytes::from_owner(header), Box::pin(inbound));
            let relay = relay_tcp_boxed(&ctx, inbound, Box::pin(outbound), &counters);
            let body: Vec<_> = (0..body_len).map(|i| (i % 251) as u8).collect();
            if prefix_len == CAPACITY {
                client.write_all(&body).await.unwrap();
            }
            let transfer = async {
                let mut prefix = vec![0; prefix_len];
                target.read_exact(&mut prefix).await.unwrap();
                assert_eq!(prefix, vec![0xab; prefix_len]);
                assert!(owner.upgrade().is_none());
                if prefix_len < CAPACITY {
                    client.write_all(&body).await.unwrap();
                }
                client.shutdown().await.unwrap();
                let mut received = Vec::new();
                target.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, body);
                target.shutdown().await.unwrap();
                assert_eq!(
                    counters.snapshot().tx_bytes,
                    (prefix_len + body.len()) as u64
                );
            };
            let (result, ()) = tokio::join!(relay, transfer);
            result.unwrap();
        }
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

        let ctx = Context::background();
        let (idle_out, _idle_peer) = tokio::io::duplex(64);
        let counters = TrafficCounters::new();
        let err = relay_tcp_boxed(&ctx, Box::pin(ResetReader), Box::pin(idle_out), &counters)
            .await
            .unwrap_err();
        assert!(matches!(err, TcpRelayError::Io {
            side: TcpSide::Client, operation: TcpOperation::Read, source
        } if source.kind() == io::ErrorKind::ConnectionReset));
    }

    #[tokio::test]
    async fn relay_tcp_reports_the_writer_when_delivery_to_client_fails() {
        let ctx = Context::background();
        let (client, inbound) = tokio::io::duplex(8);
        let (outbound, mut target) = tokio::io::duplex(8);
        target.write_all(b"reply").await.unwrap();
        drop(client);
        let counters = TrafficCounters::new();
        let result = relay_tcp_boxed(&ctx, Box::pin(inbound), Box::pin(outbound), &counters).await;
        assert!(matches!(result, Err(TcpRelayError::Io {
            side: TcpSide::Client, operation: TcpOperation::Write, source
        }) if source.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(counters.snapshot().rx_bytes, 0);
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

    #[tokio::test]
    async fn relay_udp_flow_prefers_direct_handoff_and_preserves_prepended_packets() {
        struct EchoPacketIo {
            queue: std::collections::VecDeque<Bytes>,
        }
        impl PacketIo for EchoPacketIo {
            fn poll_recv(
                &mut self,
                _cx: &mut TaskContext<'_>,
                out: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                if self.queue.is_empty() {
                    return Poll::Pending;
                }
                let n = self.queue.len();
                out.extend(self.queue.drain(..));
                Poll::Ready(Ok(n))
            }
            fn poll_send(
                &mut self,
                _cx: &mut TaskContext<'_>,
                packets: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                self.queue.extend(packets.iter().cloned());
                Poll::Ready(Ok(packets.len()))
            }
        }

        struct TestHandoff {
            saw_order: Arc<Mutex<Vec<Bytes>>>,
        }
        impl UdpDirectHandoff for TestHandoff {
            fn take_over(
                self: Box<Self>,
                mut io: BoxPacketIo,
                mut incoming: queue::Receiver<Bytes>,
                counters: Arc<TrafficCounters>,
            ) -> BoxFuture<'static, io::Result<()>> {
                Box::pin(async move {
                    let mut received = Vec::new();
                    while let Ok(pkt) = incoming.try_recv() {
                        let len = pkt.len() as u64;
                        let n =
                            std::future::poll_fn(|cx| io.poll_send(cx, std::slice::from_ref(&pkt)))
                                .await?;
                        assert_eq!(n, 1);
                        counters.add_tx(len, 1);
                        let got =
                            std::future::poll_fn(|cx| io.poll_recv(cx, &mut received)).await?;
                        assert_eq!(got, 1);
                        counters.add_rx(len, 1);
                    }
                    *self.saw_order.lock() = received;
                    Ok(())
                })
            }
        }

        let ctx = Context::background();
        let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (reply_tx, _reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let saw_order = Arc::new(Mutex::new(Vec::new()));
        let mut inbound =
            UdpFlow::new(reply_tx, in_rx).with_direct_handoff(Box::new(TestHandoff {
                saw_order: saw_order.clone(),
            }));
        in_tx.try_send(Bytes::from_static(b"second")).unwrap();
        inbound.prepend(vec![Bytes::from_static(b"first")]);
        drop(in_tx);

        let outbound = UdpFlow::from_packet_io(
            &ctx,
            EchoPacketIo {
                queue: std::collections::VecDeque::new(),
            },
        )
        .unwrap();
        let counters = TrafficCounters::new();
        relay_udp_flow(&ctx, inbound, outbound, &counters)
            .await
            .unwrap();
        assert_eq!(
            *saw_order.lock(),
            vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );
        let snap = counters.snapshot();
        assert_eq!(snap.tx_packets, 2);
        assert_eq!(snap.rx_packets, 2);
    }

    #[tokio::test]
    async fn split_packet_io_flow_retains_batch_under_backpressure_and_keeps_send_runnable() {
        struct BatchIo {
            replies: Option<(Vec<Bytes>, tokio::sync::oneshot::Sender<()>)>,
            sent: tokio::sync::mpsc::UnboundedSender<Bytes>,
        }
        impl PacketIo for BatchIo {
            fn poll_recv(
                &mut self,
                _cx: &mut TaskContext<'_>,
                out: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                if let Some((batch, delivered)) = self.replies.take() {
                    let n = batch.len();
                    out.extend(batch);
                    delivered.send(()).unwrap();
                    Poll::Ready(Ok(n))
                } else {
                    Poll::Pending
                }
            }
            fn poll_send(
                &mut self,
                _cx: &mut TaskContext<'_>,
                packets: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                for pkt in packets {
                    let _ = self.sent.send(pkt.clone());
                }
                Poll::Ready(Ok(packets.len()))
            }
        }

        let (ctx, cancel) = Context::root();
        let (sent_tx, mut sent_rx) = tokio::sync::mpsc::unbounded_channel();
        let (delivered, batch_ready) = tokio::sync::oneshot::channel();
        // Force backpressure without relying on a particular queue size.
        let batch: Vec<_> = (0..=queue::INITIAL_BYTES / 60_000)
            .map(|index| Bytes::from(vec![index as u8; 60_000]))
            .collect();
        let flow = UdpFlow::from_packet_io(
            &ctx,
            BatchIo {
                replies: Some((batch.clone(), delivered)),
                sent: sent_tx,
            },
        )
        .unwrap();
        let (tx, mut rx) = flow.split();
        batch_ready.await.unwrap();

        // Reverse direction must remain runnable while receive queue is full.
        tx.send(Bytes::from_static(b"outbound-ok")).await.unwrap();
        assert_eq!(
            sent_rx.recv().await.unwrap(),
            Bytes::from_static(b"outbound-ok")
        );

        for expected in batch {
            assert_eq!(rx.recv().await.unwrap(), expected);
        }
        cancel.cancel();
        ctx.wait().await;
    }

    #[test]
    fn split_packet_io_flow_after_leaving_runtime() {
        struct EchoIo {
            queue: std::collections::VecDeque<Bytes>,
            waker: Option<std::task::Waker>,
        }
        impl PacketIo for EchoIo {
            fn poll_recv(
                &mut self,
                cx: &mut TaskContext<'_>,
                out: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                if self.queue.is_empty() {
                    self.waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = self.queue.len();
                out.extend(self.queue.drain(..));
                Poll::Ready(Ok(n))
            }
            fn poll_send(
                &mut self,
                _cx: &mut TaskContext<'_>,
                packets: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                self.queue.extend(packets.iter().cloned());
                if let Some(w) = self.waker.take() {
                    w.wake();
                }
                Poll::Ready(Ok(packets.len()))
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (ctx, cancel) = Context::root();
        let flow = rt.block_on(async {
            UdpFlow::from_packet_io(
                &ctx,
                EchoIo {
                    queue: std::collections::VecDeque::new(),
                    waker: None,
                },
            )
            .unwrap()
        });
        // Split outside any Tokio runtime context.
        let (tx, mut rx) = flow.split();
        rt.block_on(async move {
            tx.send(Bytes::from_static(b"ping")).await.unwrap();
            assert_eq!(rx.recv().await.unwrap(), Bytes::from_static(b"ping"));
        });
        cancel.cancel();
    }

    #[tokio::test]
    async fn direct_handoff_revokes_packet_io_when_transport_context_cancels() {
        struct PendingIo {
            sends: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl PacketIo for PendingIo {
            fn poll_recv(
                &mut self,
                _cx: &mut TaskContext<'_>,
                _out: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_send(
                &mut self,
                _cx: &mut TaskContext<'_>,
                packets: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                self.sends.fetch_add(packets.len(), Ordering::SeqCst);
                Poll::Ready(Ok(packets.len()))
            }
        }
        struct CaptureHandoff(
            tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<BoxPacketIo>>>,
        );
        impl UdpDirectHandoff for CaptureHandoff {
            fn take_over(
                self: Box<Self>,
                io: BoxPacketIo,
                _incoming: queue::Receiver<Bytes>,
                _counters: Arc<TrafficCounters>,
            ) -> BoxFuture<'static, io::Result<()>> {
                Box::pin(async move {
                    if let Some(tx) = self.0.lock().await.take() {
                        let _ = tx.send(io);
                    }
                    std::future::pending::<io::Result<()>>().await
                })
            }
        }

        let relay_ctx = Context::background();
        let (transport_ctx, transport_cancel) = Context::root();
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (reply_tx, _reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (_in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (io_tx, io_rx) = tokio::sync::oneshot::channel();
        let inbound = UdpFlow::new(reply_tx, in_rx).with_direct_handoff(Box::new(CaptureHandoff(
            tokio::sync::Mutex::new(Some(io_tx)),
        )));
        let outbound = UdpFlow::from_packet_io(
            &transport_ctx,
            PendingIo {
                sends: sends.clone(),
            },
        )
        .unwrap();

        let counters = TrafficCounters::new();
        let task =
            tokio::spawn(
                async move { relay_udp_flow(&relay_ctx, inbound, outbound, &counters).await },
            );
        let mut captured_io = io_rx.await.unwrap();
        transport_cancel.cancel();

        let err = task.await.unwrap().unwrap_err();
        assert!(err.is_closed_or_cancelled());
        let mut received = Vec::new();
        let n = std::future::poll_fn(|cx| captured_io.poll_recv(cx, &mut received))
            .await
            .unwrap();
        assert_eq!(n, 0, "revoked transport must report EOF");
        let send_err =
            std::future::poll_fn(|cx| captured_io.poll_send(cx, &[Bytes::from_static(b"probe")]))
                .await
                .unwrap_err();
        assert_eq!(send_err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(sends.load(Ordering::SeqCst), 0);
    }

    struct NoopIo;

    impl PacketIo for NoopIo {
        fn poll_recv(
            &mut self,
            _: &mut TaskContext<'_>,
            _: &mut Vec<Bytes>,
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_send(&mut self, _: &mut TaskContext<'_>, _: &[Bytes]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }

    #[test]
    fn from_packet_io_outside_runtime_returns_error() {
        let ctx = Context::background();
        let err = UdpFlow::from_packet_io(&ctx, NoopIo).err().unwrap();
        assert!(matches!(err, CoreError::Io(_)));
    }

    #[tokio::test]
    async fn cancelled_relay_udp_flow_skips_direct_handoff() {
        struct CountingHandoff(Arc<std::sync::atomic::AtomicUsize>);
        impl UdpDirectHandoff for CountingHandoff {
            fn take_over(
                self: Box<Self>,
                _io: BoxPacketIo,
                _incoming: queue::Receiver<Bytes>,
                _counters: Arc<TrafficCounters>,
            ) -> BoxFuture<'static, io::Result<()>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }

        let (relay_ctx, relay_cancel) = Context::root();
        let transport_ctx = Context::background();
        relay_cancel.cancel();

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (reply_tx, _reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (_in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let inbound = UdpFlow::new(reply_tx, in_rx)
            .with_direct_handoff(Box::new(CountingHandoff(calls.clone())));
        let outbound = UdpFlow::from_packet_io(&transport_ctx, NoopIo).unwrap();
        let counters = TrafficCounters::new();

        let err = relay_udp_flow(&relay_ctx, inbound, outbound, &counters)
            .await
            .unwrap_err();
        assert!(err.is_closed_or_cancelled());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn transport_cancel_ends_direct_relay_even_when_handoff_is_parked() {
        struct ParkedHandoff(Arc<std::sync::atomic::AtomicBool>);
        impl UdpDirectHandoff for ParkedHandoff {
            fn take_over(
                self: Box<Self>,
                _io: BoxPacketIo,
                _incoming: queue::Receiver<Bytes>,
                _counters: Arc<TrafficCounters>,
            ) -> BoxFuture<'static, io::Result<()>> {
                struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let flag = DropFlag(self.0);
                Box::pin(async move {
                    let _flag = flag;
                    std::future::pending::<io::Result<()>>().await
                })
            }
        }

        let relay_ctx = Context::background();
        let (transport_ctx, transport_cancel) = Context::root();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (reply_tx, _reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (_in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let inbound = UdpFlow::new(reply_tx, in_rx)
            .with_direct_handoff(Box::new(ParkedHandoff(dropped.clone())));
        let outbound = UdpFlow::from_packet_io(&transport_ctx, NoopIo).unwrap();
        let counters = TrafficCounters::new();

        use futures_util::FutureExt;
        let mut relay = std::pin::pin!(relay_udp_flow(&relay_ctx, inbound, outbound, &counters));
        assert!(relay.as_mut().now_or_never().is_none());
        transport_cancel.cancel();
        assert!(matches!(
            relay.await,
            Err(CoreError::Cancelled(crate::CancelCause::Cancelled))
        ));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn outer_lease_joins_a_revoked_packet_poll_and_its_destructor() {
        use futures_util::FutureExt;

        struct Revoke {
            outer: Context,
            stop: crate::CancelHandle,
            events: tokio::sync::mpsc::UnboundedSender<(&'static str, Option<()>)>,
        }

        impl PacketIo for Revoke {
            fn poll_recv(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                self.stop.cancel();
                self.events
                    .send(("poll", self.outer.wait().now_or_never()))
                    .unwrap();
                Poll::Pending
            }

            fn poll_send(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                unreachable!()
            }
        }

        impl Drop for Revoke {
            fn drop(&mut self) {
                self.events
                    .send(("drop", self.outer.wait().now_or_never()))
                    .unwrap();
            }
        }

        for started in [false, true] {
            let carrier = Context::background();
            let inner = ConnLease::new(&carrier).unwrap();
            let (outer, stop) = Context::root();
            let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
            let io = Revoke {
                outer: outer.clone(),
                stop,
                events,
            };
            let mut flow = UdpFlow::from_packet_io(inner.ctx(), io)
                .unwrap()
                .with_lease(inner);
            if started {
                assert!(flow.recv().now_or_never().is_none());
            }
            let flow = flow.with_lease(ConnLease::new(&outer).unwrap());
            let (tx, mut rx) = flow.split();
            assert_eq!(observed.recv().await, Some(("poll", None)));
            assert_eq!(observed.recv().await, Some(("drop", None)));
            outer.wait().await;
            carrier.wait().await;
            assert!(tx.is_closed());
            assert_eq!(rx.recv().await, None);
        }
    }

    #[tokio::test]
    async fn the_first_lease_on_a_running_driver_joins_a_pending_send() {
        use futures_util::FutureExt;
        use tokio::sync::oneshot;

        struct Sending {
            entered: Option<oneshot::Sender<()>>,
            _held: oneshot::Sender<()>,
        }
        impl PacketIo for Sending {
            fn poll_send(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                if let Some(entered) = self.entered.take() {
                    entered.send(()).unwrap();
                }
                Poll::Pending
            }

            fn poll_recv(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }

        let transport = Context::background();
        let (owner, cancel) = Context::root();
        let (entered, sending) = oneshot::channel();
        let (held, mut dropped) = oneshot::channel::<()>();
        let mut flow = UdpFlow::from_packet_io(
            &transport,
            Sending {
                entered: Some(entered),
                _held: held,
            },
        )
        .unwrap();
        assert!(flow.recv().now_or_never().is_none());
        let mut flow = flow.with_lease(ConnLease::new(&owner).unwrap());
        flow.send(Bytes::from_static(b"packet")).await.unwrap();
        sending.await.unwrap();
        cancel.cancel();
        owner.wait().await;
        assert_eq!(
            dropped.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
        assert!(flow.is_closed());
        assert!(!transport.is_cancelled());
        transport.wait().await;
    }

    #[tokio::test]
    async fn flow_lifetime_drop_order_and_materialized_abort() {
        use std::sync::atomic::AtomicBool;
        use std::task::Waker;

        // 1. Lease drop cancels child_ctx strictly before releasing owner work.
        let owner_ctx = Context::background();
        let lease = ConnLease::new(&owner_ctx).unwrap();
        let child_ctx = lease.ctx().clone();
        let (_peer, flow) = UdpFlow::pair(queue::INITIAL_BYTES);
        let flow = flow.with_lease(lease);
        let saw_active = Arc::new(AtomicBool::new(false));
        let flag = saw_active.clone();
        let check_owner = owner_ctx.clone();
        let _guard = child_ctx.after_cancel(move |_| {
            let fut = check_owner.wait();
            tokio::pin!(fut);
            let mut cx = TaskContext::from_waker(Waker::noop());
            if fut.poll(&mut cx).is_pending() {
                flag.store(true, Ordering::SeqCst);
            }
        });
        drop(flow);
        assert!(saw_active.load(Ordering::SeqCst));
        owner_ctx.wait().await;

        // 2. Materialized PacketIo flow discards buffered packets immediately on lease cancel.
        struct OnePacketIo {
            sent: bool,
            delivered: Option<tokio::sync::oneshot::Sender<()>>,
        }
        impl PacketIo for OnePacketIo {
            fn poll_recv(
                &mut self,
                _: &mut TaskContext<'_>,
                out: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                if !self.sent {
                    self.sent = true;
                    out.push(Bytes::from_static(b"buffered"));
                    Poll::Ready(Ok(1))
                } else {
                    // The driver polls for another batch only after forwarding the first.
                    if let Some(tx) = self.delivered.take() {
                        let _ = tx.send(());
                    }
                    Poll::Pending
                }
            }
            fn poll_send(
                &mut self,
                _: &mut TaskContext<'_>,
                packets: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(packets.len()))
            }
        }
        let inner_ctx = Context::background();
        let (outer_ctx, outer_cancel) = Context::root();
        let lease = ConnLease::new(&outer_ctx).unwrap();
        let (delivered_tx, delivered_rx) = tokio::sync::oneshot::channel();
        let flow = UdpFlow::from_packet_io(
            &inner_ctx,
            OnePacketIo {
                sent: false,
                delivered: Some(delivered_tx),
            },
        )
        .unwrap()
        .with_lease(lease);
        let (_tx, mut rx) = flow.split();
        delivered_rx.await.unwrap();
        outer_cancel.cancel();
        outer_ctx.wait().await;
        inner_ctx.wait().await;
        assert!(!inner_ctx.is_cancelled());
        assert_eq!(rx.recv().await, None);
    }
}
