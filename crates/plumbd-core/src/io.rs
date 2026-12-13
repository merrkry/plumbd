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
    ) -> Option<BoxFuture<'static, io::Result<()>>> {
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

    fn needs_consume_chunk(&self) -> bool {
        false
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

    fn take_over(
        self: Pin<&mut Self>,
        prefix: &mut Bytes,
        peer: &mut Option<BoxStream>,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'static, io::Result<()>>> {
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
        self.inner.as_mut().poll_direct(cx)
    }

    fn take_over(
        self: Pin<&mut Self>,
        prefix: &mut Bytes,
        peer: &mut Option<BoxStream>,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'static, io::Result<()>>> {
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
        true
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

/// Lifetime binding for a [`UdpFlow`]. Revokes the underlying channel/packet I/O
/// and releases its [`WorkGuard`] immediately when `ctx` cancels so an
/// abort/timeout completes even while callers retain a closed handle or half.
///
/// Field order enforces teardown order on normal drop: unregister hooks first,
/// cancel `ctx` via `_cancel_on_drop`, and drop `_work` strictly last.
struct FlowLifetime {
    ctx: Context,
    _release_on_cancel: CancelGuard,
    _caller_link: Option<CancelGuard>,
    _cancel_on_drop: Option<CancelOnDrop>,
    _work: Arc<Mutex<Option<WorkGuard>>>,
}

/// Sending half of a [`UdpFlow`]. Keeps attached nested lifetimes alive until dropped.
#[derive(Clone)]
pub struct UdpFlowSender {
    tx: queue::Sender<Bytes>,
    _lifetimes: Arc<Vec<Arc<FlowLifetime>>>,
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

/// Receiving half of a [`UdpFlow`]. Keeps attached nested lifetimes alive until dropped.
pub struct UdpFlowReceiver {
    rx: queue::Receiver<Bytes>,
    _lifetimes: Arc<Vec<Arc<FlowLifetime>>>,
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
    _lifetimes: Vec<Arc<FlowLifetime>>,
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
/// [`PacketIo`] handle that hands off directly to TUN workers when paired with
/// a [`UdpDirectHandoff`] inbound.
pub struct UdpFlow {
    origin: Option<crate::udp_mapping::UdpOrigin>,
    inner: UdpFlowInner,
    lifetimes: Vec<Arc<FlowLifetime>>,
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
            lifetimes: Vec::new(),
        }
    }

    /// Allow a transparent relay to reply from a different peer.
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
    /// bound to `ctx` via [`crate::ScopedPacketIo`] so both direct handoff and channel
    /// fallback revoke `io` when `ctx` cancels. Captures the current Tokio
    /// runtime handle so later synchronous [`UdpFlow::split`] calls never panic;
    /// returns an I/O error if called outside a Tokio runtime.
    pub fn from_packet_io<T: PacketIo + 'static>(ctx: &Context, io: T) -> Result<Self> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            CoreError::Io(io::Error::other(
                "UdpFlow::from_packet_io requires a Tokio runtime",
            ))
        })?;
        let scoped = crate::ScopedPacketIo::new(ctx, io).map_err(CoreError::Cancelled)?;
        Ok(Self {
            inner: UdpFlowInner::Direct {
                ctx: ctx.clone(),
                io: Box::new(scoped),
                runtime,
            },
            origin: None,
            lifetimes: Vec::new(),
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

    /// Push an outer resource lifetime onto this flow without displacing any
    /// inner carrier lifetimes. On `flow_ctx` cancellation, the underlying
    /// channel or `PacketIo` is revoked before releasing the tracked work guard,
    /// even if callers retain split halves or direct handoff handles.
    pub fn push_lifetime(
        mut self,
        flow_ctx: &Context,
        work: WorkGuard,
        cancel_on_drop: CancelOnDrop,
        caller_link: Option<CancelGuard>,
    ) -> Self {
        let channel_handles = match &mut self.inner {
            UdpFlowInner::Channel { tx, rx, .. } => Some((tx.close_handle(), rx.close_handle())),
            UdpFlowInner::Direct { ctx, io, .. } => {
                if !ctx.same_as(flow_ctx) {
                    let prev = std::mem::replace(io, Box::new(ClosedPacketIo));
                    match crate::ScopedPacketIo::new(flow_ctx, prev) {
                        Ok(scoped) => *io = Box::new(scoped),
                        Err(_) => {
                            // Already cancelled: `prev` dropped above; leave `ClosedPacketIo`.
                        }
                    }
                }
                None
            }
        };
        let work = Arc::new(Mutex::new(Some(work)));
        let weak_work = Arc::downgrade(&work);
        let release_on_cancel = flow_ctx.after_cancel(move |_| {
            if let Some((tx_close, rx_close)) = &channel_handles {
                tx_close.close();
                rx_close.close();
            }
            if let Some(slot) = weak_work.upgrade() {
                let guard = slot.lock().take();
                drop(guard);
            }
        });
        // Insert at front so outer lifetimes drop BEFORE inner carrier lifetimes.
        self.lifetimes.insert(
            0,
            Arc::new(FlowLifetime {
                ctx: flow_ctx.clone(),
                _release_on_cancel: release_on_cancel,
                _caller_link: caller_link,
                _cancel_on_drop: Some(cancel_on_drop),
                _work: work,
            }),
        );
        self
    }

    /// Returns `true` once the underlying channel queues or governing contexts
    /// have closed.
    pub fn is_closed(&self) -> bool {
        if self.lifetimes.iter().any(|l| l.ctx.is_cancelled()) {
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
                // Bind both newly created queues to `ctx` and every attached lifetime
                // so abort/cancellation discards buffered packets immediately.
                let mut cancel_ctxs: Vec<Context> =
                    self.lifetimes.iter().map(|l| l.ctx.clone()).collect();
                if !cancel_ctxs.iter().any(|c| c.same_as(&ctx)) {
                    cancel_ctxs.push(ctx.clone());
                }
                for cancel_ctx in cancel_ctxs {
                    let tx_c = tx_close.clone();
                    let rx_c = rx_close.clone();
                    let guard = cancel_ctx.after_cancel(move |_| {
                        tx_c.close();
                        rx_c.close();
                    });
                    self.lifetimes.push(Arc::new(FlowLifetime {
                        ctx: cancel_ctx,
                        _release_on_cancel: guard,
                        _caller_link: None,
                        _cancel_on_drop: None,
                        _work: Arc::new(Mutex::new(None)),
                    }));
                }
                let (driver_ctx, driver_cancel) = ctx.child();
                let tx_c = tx_close;
                let rx_c = rx_close;
                let driver_guard = driver_ctx.after_cancel(move |_| {
                    tx_c.close();
                    rx_c.close();
                });
                self.lifetimes.push(Arc::new(FlowLifetime {
                    ctx: driver_ctx.clone(),
                    _release_on_cancel: driver_guard,
                    _caller_link: None,
                    _cancel_on_drop: Some(
                        driver_cancel.cancel_on_drop(crate::CancelCause::Cancelled),
                    ),
                    _work: Arc::new(Mutex::new(None)),
                }));
                let _ = driver_ctx.spawn_on(&runtime, drive_packet_io(io, driver_tx, driver_rx));
            }
        }
        match &mut self.inner {
            UdpFlowInner::Channel { tx, rx, .. } => (tx, rx),
            UdpFlowInner::Direct { .. } => unreachable!("materialized above"),
        }
    }

    pub fn split(mut self) -> (UdpFlowSender, UdpFlowReceiver) {
        let _ = self.materialize_channel();
        let lifetimes = Arc::new(self.lifetimes);
        match self.inner {
            UdpFlowInner::Channel { tx, rx, .. } => (
                UdpFlowSender {
                    tx,
                    _lifetimes: lifetimes.clone(),
                },
                UdpFlowReceiver {
                    rx,
                    _lifetimes: lifetimes,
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

async fn drive_packet_io(
    mut io: BoxPacketIo,
    tx: queue::Sender<Bytes>,
    mut rx: queue::Receiver<Bytes>,
) {
    let mut pending = Vec::with_capacity(32);
    let mut received: Vec<Bytes> = Vec::with_capacity(32);
    let mut received_offset = 0usize;
    let mut pending_recv_send: Option<BoxFuture<'static, std::result::Result<(), queue::Error>>> =
        None;
    let mut caller_tx_closed = false;
    let mut caller_rx_closed = false;
    let _ = std::future::poll_fn(|cx| {
        for _ in 0..32 {
            let budget = ready!(coop::poll_proceed(cx));
            let mut progress = false;
            if !caller_tx_closed && pending.is_empty() {
                match rx.poll_recv_many(cx, &mut pending, 32) {
                    Poll::Ready(0) => {
                        caller_tx_closed = true;
                        progress = true;
                    }
                    Poll::Ready(_) => {}
                    Poll::Pending => {}
                }
            }
            if !pending.is_empty() {
                match io.poll_send(cx, &pending) {
                    Poll::Ready(Ok(count)) => {
                        debug_assert!(count > 0 && count <= pending.len());
                        pending.drain(..count);
                        progress = true;
                    }
                    Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
                        return Poll::Ready(());
                    }
                    Poll::Ready(Err(error)) => {
                        tracing::debug!(%error, "direct UDP packet send error");
                        pending.remove(0);
                        progress = true;
                    }
                    Poll::Pending => {}
                }
            }

            if !caller_rx_closed {
                if let Some(send_fut) = pending_recv_send.as_mut() {
                    match send_fut.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => {
                            pending_recv_send = None;
                            progress = true;
                        }
                        Poll::Ready(Err(_)) => {
                            caller_rx_closed = true;
                            pending_recv_send = None;
                            received.clear();
                            received_offset = 0;
                            progress = true;
                        }
                        Poll::Pending => {}
                    }
                }

                if !caller_rx_closed
                    && pending_recv_send.is_none()
                    && received_offset < received.len()
                {
                    while received_offset < received.len() {
                        let payload = std::mem::take(&mut received[received_offset]);
                        match tx.try_reserve(payload.len()) {
                            Ok(permit) => {
                                permit.send(payload);
                                received_offset += 1;
                                progress = true;
                            }
                            Err(queue::Error::Closed) => {
                                caller_rx_closed = true;
                                received.clear();
                                received_offset = 0;
                                progress = true;
                                break;
                            }
                            Err(queue::Error::Full) => {
                                received_offset += 1;
                                let tx = tx.clone();
                                let mut fut: BoxFuture<
                                    'static,
                                    std::result::Result<(), queue::Error>,
                                > = Box::pin(async move { tx.send(payload).await });
                                match fut.as_mut().poll(cx) {
                                    Poll::Ready(Ok(())) => {
                                        progress = true;
                                    }
                                    Poll::Ready(Err(_)) => {
                                        caller_rx_closed = true;
                                        received.clear();
                                        received_offset = 0;
                                        progress = true;
                                        break;
                                    }
                                    Poll::Pending => {
                                        pending_recv_send = Some(fut);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if received_offset == received.len() {
                        received.clear();
                        received_offset = 0;
                    }
                }
            }

            if !caller_rx_closed && tx.is_closed() {
                caller_rx_closed = true;
                pending_recv_send = None;
                received.clear();
                received_offset = 0;
                progress = true;
            }

            if caller_tx_closed && pending.is_empty() && caller_rx_closed {
                return Poll::Ready(());
            }

            if pending_recv_send.is_none() && received.is_empty() {
                match io.poll_recv(cx, &mut received) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(()),
                    Poll::Ready(Ok(_)) => {
                        if caller_rx_closed {
                            received.clear();
                        }
                        received_offset = 0;
                        progress = true;
                    }
                    Poll::Ready(Err(error)) if is_transient_udp_recv_error(&error) => {
                        tracing::debug!(%error, "transient direct UDP receive error");
                        progress = true;
                    }
                    Poll::Ready(Err(error)) => {
                        tracing::debug!(%error, "direct UDP receive failed");
                        return Poll::Ready(());
                    }
                    Poll::Pending => {}
                }
            }

            if progress {
                budget.made_progress();
            } else {
                return Poll::Pending;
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

impl RelayDirection {
    fn poll(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut reader: Pin<&mut dyn ProxyStream>,
        mut writer: Pin<&mut dyn ProxyStream>,
        record: impl Fn(u64),
    ) -> Poll<io::Result<()>> {
        if self.done {
            return Poll::Ready(Ok(()));
        }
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
                self.done = true;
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
            let mut prefix = Bytes::new();
            let mut peer = Some(outbound);
            if let Some(completion) = inbound.as_mut().take_over(&mut prefix, &mut peer, counters) {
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

/// Bidirectional single-target UDP flow relay with cancellation, packet/byte
/// counters, and zero-hop direct worker handoff when `inbound` exposes a
/// [`UdpDirectHandoff`] and `outbound` is backed by a [`PacketIo`].
pub async fn relay_udp_flow(
    ctx: &Context,
    inbound: UdpFlow,
    outbound: UdpFlow,
    counters: &Arc<TrafficCounters>,
) -> Result<()> {
    if let Some(cause) = ctx.cause() {
        return Err(CoreError::Cancelled(cause));
    }
    if matches!(
        inbound.inner,
        UdpFlowInner::Channel {
            handoff: Some(_),
            ..
        }
    ) && matches!(outbound.inner, UdpFlowInner::Direct { .. })
    {
        let UdpFlow {
            inner:
                UdpFlowInner::Channel {
                    tx: reply_tx,
                    rx: incoming,
                    handoff: Some(handoff),
                },
            mut lifetimes,
            ..
        } = inbound
        else {
            unreachable!()
        };
        let UdpFlow {
            inner:
                UdpFlowInner::Direct {
                    ctx: transport_ctx,
                    io,
                    ..
                },
            lifetimes: outbound_lifetimes,
            ..
        } = outbound
        else {
            unreachable!()
        };
        lifetimes.extend(outbound_lifetimes);
        let mut governing_ctxs: Vec<Context> = Vec::with_capacity(1 + lifetimes.len());
        governing_ctxs.push(transport_ctx);
        governing_ctxs.extend(lifetimes.iter().map(|l| l.ctx.clone()));
        if let Some(cause) = governing_ctxs.iter().find_map(Context::cause) {
            return Err(CoreError::Cancelled(cause));
        }
        let (handoff_ctx, handoff_cancel) = ctx.child();
        let _cancel_links: Vec<CancelGuard> = governing_ctxs
            .iter()
            .map(|c| {
                let cancel = handoff_cancel.clone();
                c.after_cancel(move |cause| cancel.cancel_with(cause))
            })
            .collect();
        let wrapped: BoxPacketIo = if lifetimes.is_empty() {
            io
        } else {
            Box::new(LifetimePacketIo {
                io,
                _lifetimes: lifetimes,
            })
        };
        let counters = counters.clone();
        let work = async move {
            let completion = handoff.take_over(wrapped, incoming, counters);
            drop(reply_tx);
            completion.await.map_err(CoreError::Io)
        };
        return match handoff_ctx.run(work).await {
            Ok(result) => result,
            Err(cause) => Err(CoreError::Cancelled(cause)),
        };
    }

    let (in_tx, mut in_rx) = inbound.split();
    let (out_tx, mut out_rx) = outbound.split();

    let up = async {
        let mut batch = Vec::with_capacity(32);
        while in_rx.recv_many(&mut batch, 32).await != 0 {
            let mut bytes = 0u64;
            let mut pkts = 0u64;
            for payload in batch.drain(..) {
                let len = payload.len() as u64;
                if out_tx.send(payload).await.is_err() {
                    counters.add_tx(bytes, pkts);
                    return;
                }
                bytes += len;
                pkts += 1;
            }
            counters.add_tx(bytes, pkts);
        }
    };

    let down = async {
        let mut batch = Vec::with_capacity(32);
        while out_rx.recv_many(&mut batch, 32).await != 0 {
            let mut bytes = 0u64;
            let mut pkts = 0u64;
            for payload in batch.drain(..) {
                let len = payload.len() as u64;
                if in_tx.send(payload).await.is_err() {
                    counters.add_rx(bytes, pkts);
                    return;
                }
                bytes += len;
                pkts += 1;
            }
            counters.add_rx(bytes, pkts);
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
        let err = relay_tcp_boxed(&ctx, Box::pin(ResetReader), Box::pin(idle_out), &counters)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionReset));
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

        let (ctx, _cancel) = Context::root();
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
            replies: Option<Vec<Bytes>>,
            sent: tokio::sync::mpsc::UnboundedSender<Bytes>,
        }
        impl PacketIo for BatchIo {
            fn poll_recv(
                &mut self,
                _cx: &mut TaskContext<'_>,
                out: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                if let Some(batch) = self.replies.take() {
                    let n = batch.len();
                    out.extend(batch);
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
        // Three 60 KiB replies exceed queue::INITIAL_BYTES (128 KiB), forcing the 3rd to wait.
        let batch = vec![
            Bytes::from(vec![1u8; 60_000]),
            Bytes::from(vec![2u8; 60_000]),
            Bytes::from(vec![3u8; 60_000]),
        ];
        let flow = UdpFlow::from_packet_io(
            &ctx,
            BatchIo {
                replies: Some(batch),
                sent: sent_tx,
            },
        )
        .unwrap();
        let (tx, mut rx) = flow.split();
        tokio::task::yield_now().await;

        // Reverse direction must remain runnable while receive queue is full.
        tx.send(Bytes::from_static(b"outbound-ok")).await.unwrap();
        assert_eq!(
            sent_rx.recv().await.unwrap(),
            Bytes::from_static(b"outbound-ok")
        );

        let got = [
            rx.recv().await.unwrap()[0],
            rx.recv().await.unwrap()[0],
            rx.recv().await.unwrap()[0],
        ];
        assert_eq!(got, [1, 2, 3]);
        cancel.cancel();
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

        let (relay_ctx, _relay_cancel) = Context::root();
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

    #[test]
    fn from_packet_io_outside_runtime_returns_error() {
        struct NoopIo;
        impl PacketIo for NoopIo {
            fn poll_recv(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_send(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        let (ctx, _cancel) = Context::root();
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
        struct NoopIo;
        impl PacketIo for NoopIo {
            fn poll_recv(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_send(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }

        let (relay_ctx, relay_cancel) = Context::root();
        let (transport_ctx, _transport_cancel) = Context::root();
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
        struct NoopIo;
        impl PacketIo for NoopIo {
            fn poll_recv(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_send(
                &mut self,
                _: &mut TaskContext<'_>,
                _: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }

        let (relay_ctx, _relay_cancel) = Context::root();
        let (transport_ctx, transport_cancel) = Context::root();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (reply_tx, _reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (_in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let inbound = UdpFlow::new(reply_tx, in_rx)
            .with_direct_handoff(Box::new(ParkedHandoff(dropped.clone())));
        let outbound = UdpFlow::from_packet_io(&transport_ctx, NoopIo).unwrap();
        let counters = TrafficCounters::new();

        let task =
            tokio::spawn(
                async move { relay_udp_flow(&relay_ctx, inbound, outbound, &counters).await },
            );
        tokio::task::yield_now().await;
        transport_cancel.cancel();
        let err = task.await.unwrap().unwrap_err();
        assert!(err.is_closed_or_cancelled());
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn flow_lifetime_drop_order_and_materialized_abort() {
        use std::sync::atomic::AtomicBool;
        use std::task::Waker;

        // 1. FlowLifetime drop cancels child_ctx strictly before releasing owner work.
        let (owner_ctx, _owner_cancel) = Context::root();
        let (child_ctx, child_cancel) = owner_ctx.child();
        let work = child_ctx.track().unwrap();
        let (_peer, flow) = UdpFlow::pair(queue::INITIAL_BYTES);
        let flow = flow.push_lifetime(
            &child_ctx,
            work,
            child_cancel.cancel_on_drop(crate::CancelCause::Cancelled),
            None,
        );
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
                    if let Some(tx) = self.delivered.take() {
                        let _ = tx.send(());
                    }
                    Poll::Ready(Ok(1))
                } else {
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
        let (inner_ctx, _inner_cancel) = Context::root();
        let (outer_ctx, outer_cancel) = Context::root();
        let (lease_ctx, lease_cancel) = outer_ctx.child();
        let lease_work = lease_ctx.track().unwrap();
        let (delivered_tx, delivered_rx) = tokio::sync::oneshot::channel();
        let flow = UdpFlow::from_packet_io(
            &inner_ctx,
            OnePacketIo {
                sent: false,
                delivered: Some(delivered_tx),
            },
        )
        .unwrap()
        .push_lifetime(
            &lease_ctx,
            lease_work,
            lease_cancel.cancel_on_drop(crate::CancelCause::Cancelled),
            None,
        );
        let (_tx, mut rx) = flow.split();
        delivered_rx.await.unwrap();
        tokio::task::yield_now().await;
        outer_cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_millis(100), outer_ctx.wait())
            .await
            .unwrap();
        assert_eq!(rx.recv().await, None);
    }
}
