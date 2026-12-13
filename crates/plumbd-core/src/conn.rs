//! Three-tier lazy connection abstractions ([`TcpConn`] and [`UdpConn`]).
//!
//! 1. **Opaque handle (lazy by default)**: carries resource leases and
//!    read-only metadata without forcing eager on-wire handshakes; supports
//!    explicit [`TcpConn::establish`] / [`UdpConn::establish`] and read-only
//!    state inspection ([`ConnState`]).
//! 2. **Internal datapath view** (`into_datapath`): unwraps into [`BoxStream`]
//!    or [`UdpFlow`], preserving zero-hop `take_over` and batched `PacketIo`.
//! 3. **Restricted standard I/O view** (`into_io`): consumes the opaque handle
//!    to open [`TcpIo`] or [`UdpIo`] for policy-side reads, writes, and probes.
//!
//! ## Lifetime contract
//!
//! Cancellation flows strictly top-down:
//! - Dropping a handle (or its unwrapped datapath/I/O) cancels its owned
//!   connection context and releases its resource lease.
//! - Aborting or cancelling an owning resource immediately
//!   revokes the underlying transport and releases work accounting even while a
//!   caller retains a closed handle or split half.
//! - Graceful drain waits for callers to finish and drop admitted handles,
//!   falling back to abort on timeout (see `docs/design.md`).

use crate::udp_mapping::UdpOrigin;
use crate::{
    BoxFuture, BoxStream, CancelCause, CancelGuard, ChunkBuffer, Context, CoreError, Endpoint,
    ProxyStream, Result, ScopedStream, TrafficCounters, UdpFlow, UdpFlowReceiver, UdpFlowSender,
    WorkGuard, context::CancelOnDrop,
};
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Lifecycle state of an opaque [`TcpConn`] or [`UdpConn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    Lazy,
    Established,
    Closed,
}

impl ConnState {
    fn require_established(self) -> Result<()> {
        match self {
            Self::Lazy => Err(CoreError::InvalidTarget(
                "handler input must be established".into(),
            )),
            Self::Closed => Err(CoreError::Closed),
            Self::Established => Ok(()),
        }
    }
}

/// Read-only observability metadata attached to a [`TcpConn`] or [`UdpConn`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnMeta {
    /// Registered outbound resource ID that produced this handle, when dialed
    /// through an engine registry.
    pub resource_id: Option<u64>,
    /// Logical destination endpoint requested from the dialer.
    pub target: Option<Endpoint>,
    /// Concrete socket address of the dialed target when known to this hop
    /// (for example, direct IP targets or the winning address after local
    /// resolution; `None` while lazy before resolution or for domain targets
    /// resolved remotely by an upstream proxy).
    pub remote_addr: Option<SocketAddr>,
}

/// Resource lifetime and cancellation lease attached to a connection handle.
///
/// Field order enforces teardown order: unregister hooks first, cancel the
/// child context before releasing the resource [`WorkGuard`]. While lazy,
/// cancelling `ctx` releases the [`WorkGuard`] immediately so resource abort
/// completes even if a caller retains the closed handle.
pub struct ConnLease {
    ctx: Context,
    _release_on_cancel: CancelGuard,
    caller_link: Option<CancelGuard>,
    cancel_on_drop: CancelOnDrop,
    work: Arc<Mutex<Option<WorkGuard>>>,
}

impl ConnLease {
    /// Acquire a child context and [`WorkGuard`] bound to `resource_work`.
    pub fn new(resource_work: &Context) -> Result<Self> {
        let (ctx, cancel) = resource_work.child();
        let work = ctx.track().map_err(CoreError::Cancelled)?;
        Ok(Self::from_parts(
            ctx,
            cancel.cancel_on_drop(CancelCause::Cancelled),
            work,
            None,
        ))
    }

    /// Construct a lease from pre-acquired resource tracking parts.
    pub fn from_parts(
        ctx: Context,
        cancel_on_drop: CancelOnDrop,
        work: WorkGuard,
        caller_link: Option<CancelGuard>,
    ) -> Self {
        let work = Arc::new(Mutex::new(Some(work)));
        let weak_work = Arc::downgrade(&work);
        let release_on_cancel = ctx.after_cancel(move |_| {
            if let Some(slot) = weak_work.upgrade() {
                let guard = slot.lock().take();
                drop(guard);
            }
        });
        Self {
            ctx,
            _release_on_cancel: release_on_cancel,
            caller_link,
            cancel_on_drop,
            work,
        }
    }

    pub fn ctx(&self) -> &Context {
        &self.ctx
    }

    pub fn is_cancelled(&self) -> bool {
        self.ctx.is_cancelled()
    }

    fn into_tcp_parts(self) -> (Context, LeaseDropGuard) {
        let Self {
            ctx,
            _release_on_cancel,
            caller_link,
            cancel_on_drop,
            work,
        } = self;
        drop(_release_on_cancel);
        drop(work);
        (
            ctx,
            LeaseDropGuard {
                _caller_link: caller_link,
                _cancel_on_drop: cancel_on_drop,
            },
        )
    }

    fn into_udp_parts(self) -> Result<(Context, CancelOnDrop, WorkGuard, Option<CancelGuard>)> {
        let Self {
            ctx,
            _release_on_cancel,
            caller_link,
            cancel_on_drop,
            work,
        } = self;
        drop(_release_on_cancel);
        let Some(guard) = work.lock().take() else {
            return Err(CoreError::Cancelled(
                ctx.cause().unwrap_or(CancelCause::Cancelled),
            ));
        };
        Ok((ctx, cancel_on_drop, guard, caller_link))
    }
}

/// Drop-only cancellation side of a TCP [`ConnLease`]; work accounting is owned
/// by the paired [`ScopedStream`] so revocation releases work immediately.
struct LeaseDropGuard {
    _caller_link: Option<CancelGuard>,
    _cancel_on_drop: CancelOnDrop,
}

type Opener<T, P> = Box<
    dyn FnOnce(Context, Context, P) -> BoxFuture<'static, Result<(T, Option<SocketAddr>)>> + Send,
>;

enum ConnInner<T, P = ()> {
    Lazy(Opener<T, P>),
    Established(T),
    Closed,
}

struct ConnCore<T, P = ()> {
    inner: ConnInner<T, P>,
    meta: ConnMeta,
    pending_leases: Vec<ConnLease>,
    lease_ctxs: Vec<Context>,
}

impl<T, P> ConnCore<T, P> {
    fn lazy<F>(meta: ConnMeta, opener: F) -> Self
    where
        F: FnOnce(Context, Context, P) -> BoxFuture<'static, Result<(T, Option<SocketAddr>)>>
            + Send
            + 'static,
    {
        Self {
            inner: ConnInner::Lazy(Box::new(opener)),
            meta,
            pending_leases: Vec::new(),
            lease_ctxs: Vec::new(),
        }
    }

    fn established(transport: T, meta: ConnMeta) -> Self {
        Self {
            inner: ConnInner::Established(transport),
            meta,
            pending_leases: Vec::new(),
            lease_ctxs: Vec::new(),
        }
    }

    fn state(&self, transport_closed: impl FnOnce(&T) -> bool) -> ConnState {
        if self.lease_ctxs.iter().any(Context::is_cancelled) {
            return ConnState::Closed;
        }
        match &self.inner {
            ConnInner::Lazy(_) => ConnState::Lazy,
            ConnInner::Established(transport) => {
                if transport_closed(transport) {
                    ConnState::Closed
                } else {
                    ConnState::Established
                }
            }
            ConnInner::Closed => ConnState::Closed,
        }
    }

    fn with_lease(
        mut self,
        lease: ConnLease,
        attach: impl FnOnce(T, ConnLease) -> Result<T>,
    ) -> Self {
        self.lease_ctxs.insert(0, lease.ctx.clone());
        match std::mem::replace(&mut self.inner, ConnInner::Closed) {
            ConnInner::Lazy(opener) => {
                self.inner = ConnInner::Lazy(opener);
                self.pending_leases.insert(0, lease);
            }
            ConnInner::Established(transport) => {
                if let Ok(wrapped) = attach(transport, lease) {
                    self.inner = ConnInner::Established(wrapped);
                }
            }
            ConnInner::Closed => {}
        }
        self
    }

    async fn establish_with(
        &mut self,
        attempt_ctx: &Context,
        persistent_ctx: &Context,
        params: P,
        attach_leases: impl FnOnce(T, Vec<ConnLease>) -> Result<T>,
        transport_closed: impl Fn(&T) -> bool,
    ) -> Result<()> {
        if let Some(cause) = self.lease_ctxs.iter().find_map(Context::cause) {
            self.inner = ConnInner::Closed;
            self.pending_leases.clear();
            return Err(CoreError::Cancelled(cause));
        }
        if let Some(cause) = attempt_ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        match std::mem::replace(&mut self.inner, ConnInner::Closed) {
            ConnInner::Established(transport) => {
                if transport_closed(&transport) {
                    return Err(CoreError::Closed);
                }
                if self.lease_ctxs.is_empty() {
                    let own_lease = ConnLease::new(persistent_ctx)?;
                    let own_ctx = own_lease.ctx().clone();
                    let transport = attach_leases(transport, vec![own_lease])?;
                    self.lease_ctxs.push(own_ctx);
                    self.inner = ConnInner::Established(transport);
                } else {
                    self.inner = ConnInner::Established(transport);
                }
                Ok(())
            }
            ConnInner::Closed => Err(CoreError::Closed),
            ConnInner::Lazy(opener) => {
                // Keep in-flight work guards declared before `pending_leases` and the
                // opener future so dropping this future mid-await drops the opener first,
                // then cancels pending leases, and releases work accounting last.
                let mut in_flight_work = Vec::with_capacity(self.pending_leases.len().max(1));
                let mut pending_leases = std::mem::take(&mut self.pending_leases);
                if pending_leases.is_empty() {
                    // Always give an unleased connection an owned child lease of
                    // `persistent_ctx` so opener workers cancel on failure, dropped
                    // establish, or datapath drop.
                    let own_lease = ConnLease::new(persistent_ctx)?;
                    self.lease_ctxs.push(own_lease.ctx().clone());
                    pending_leases.push(own_lease);
                }
                for lease in &pending_leases {
                    match lease.ctx.track() {
                        Ok(guard) => in_flight_work.push(guard),
                        Err(cause) => {
                            drop(pending_leases);
                            drop(in_flight_work);
                            return Err(CoreError::Cancelled(cause));
                        }
                    }
                }

                debug_assert!(!pending_leases.is_empty());
                let conn_ctx = pending_leases
                    .last()
                    .map_or_else(|| persistent_ctx.clone(), |lease| lease.ctx.clone());
                let (dial_ctx, dial_cancel) = conn_ctx.child();
                let _dial_cancel_on_drop =
                    dial_cancel.clone().cancel_on_drop(CancelCause::Cancelled);
                let _lease_links: Vec<_> = pending_leases
                    .iter()
                    .map(|lease| {
                        let c = dial_cancel.clone();
                        lease.ctx.after_cancel(move |cause| c.cancel_with(cause))
                    })
                    .collect();
                let _caller_link =
                    attempt_ctx.after_cancel(move |cause| dial_cancel.cancel_with(cause));

                let opened = dial_ctx
                    .run(opener(dial_ctx.clone(), conn_ctx, params))
                    .await
                    .map_err(CoreError::Cancelled);
                let (transport, remote_addr) = match opened {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        drop(pending_leases);
                        drop(in_flight_work);
                        return Err(err);
                    }
                    Err(err) => {
                        drop(pending_leases);
                        drop(in_flight_work);
                        return Err(err);
                    }
                };

                let transport = attach_leases(transport, pending_leases)?;
                if transport_closed(&transport) {
                    drop(transport);
                    drop(in_flight_work);
                    return Err(CoreError::Closed);
                }
                if remote_addr.is_some() {
                    self.meta.remote_addr = remote_addr;
                }
                self.inner = ConnInner::Established(transport);
                drop(in_flight_work);
                Ok(())
            }
        }
    }

    async fn into_established(
        mut self,
        ctx: &Context,
        params: P,
        attach_leases: impl FnOnce(T, Vec<ConnLease>) -> Result<T>,
        transport_closed: impl Fn(&T) -> bool,
    ) -> Result<T> {
        self.establish_with(ctx, ctx, params, attach_leases, transport_closed)
            .await?;
        let ConnInner::Established(transport) =
            std::mem::replace(&mut self.inner, ConnInner::Closed)
        else {
            return Err(CoreError::Closed);
        };
        Ok(transport)
    }
}

/// Field order ensures `_guard` cancels the lease context before `stream` drops
/// (triggering immediate `ScopedStream` revocation and `io`-before-`work` drop order).
struct LeasedStream {
    _guard: LeaseDropGuard,
    stream: BoxStream,
}

fn attach_tcp_lease(stream: BoxStream, lease: ConnLease) -> Result<BoxStream> {
    let scoped = ScopedStream::new(&lease.ctx, stream).map_err(CoreError::Cancelled)?;
    let (_ctx, guard) = lease.into_tcp_parts();
    Ok(Box::pin(LeasedStream {
        _guard: guard,
        stream: Box::pin(scoped) as BoxStream,
    }) as BoxStream)
}

fn attach_tcp_leases(mut stream: BoxStream, leases: Vec<ConnLease>) -> Result<BoxStream> {
    debug_assert!(!leases.is_empty());
    // Wrap from innermost to outermost so outer leases cancel and revoke before inner carriers.
    for lease in leases.into_iter().rev() {
        stream = attach_tcp_lease(stream, lease)?;
    }
    Ok(stream)
}

fn attach_udp_lease(flow: UdpFlow, lease: ConnLease) -> Result<UdpFlow> {
    let (lease_ctx, cancel_on_drop, work, caller_link) = lease.into_udp_parts()?;
    Ok(flow.push_lifetime(&lease_ctx, work, cancel_on_drop, caller_link))
}

fn attach_udp_leases(mut flow: UdpFlow, leases: Vec<ConnLease>) -> Result<UdpFlow> {
    debug_assert!(!leases.is_empty());
    // Push from innermost to outermost so `push_lifetime`'s front insertion
    // preserves outer-before-inner drop order.
    for lease in leases.into_iter().rev() {
        flow = attach_udp_lease(flow, lease)?;
    }
    Ok(flow)
}

impl AsyncRead for LeasedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for LeasedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.stream.as_mut().poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.stream.as_mut().poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_shutdown(cx)
    }
}

impl ProxyStream for LeasedStream {
    fn poll_direct(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        self.stream.as_mut().poll_direct(cx)
    }

    fn take_over(
        self: Pin<&mut Self>,
        prefix: &mut Bytes,
        peer: &mut Option<BoxStream>,
        counters: &Arc<TrafficCounters>,
    ) -> Option<BoxFuture<'static, io::Result<()>>> {
        self.get_mut()
            .stream
            .as_mut()
            .take_over(prefix, peer, counters)
    }

    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        self.stream.as_mut().poll_read_chunk(cx, buffer)
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        self.stream.as_mut().poll_write_chunk(cx, bytes)
    }

    fn needs_consume_chunk(&self) -> bool {
        self.stream.needs_consume_chunk()
    }

    fn consume_chunk(mut self: Pin<&mut Self>, bytes: usize) {
        self.stream.as_mut().consume_chunk(bytes);
    }
}

/// Opaque, lazy-by-default TCP connection handle carrying resource leases and
/// read-only metadata.
pub struct TcpConn<Role = Client> {
    core: ConnCore<BoxStream>,
    role: Role,
}

pub struct Client;
pub struct Server {
    reply: Option<Reply>,
}
pub type IncomingTcp = TcpConn<Server>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpReply {
    Accept,
    Reject,
}

type Reply = Box<dyn FnOnce(BoxStream, TcpReply) -> BoxFuture<'static, Result<BoxStream>> + Send>;

impl TcpConn<Server> {
    /// The adapter owns wire framing. It must return the original stream,
    /// including any data read ahead while parsing the request.
    pub fn pending<F>(
        source: Option<SocketAddr>,
        destination: Endpoint,
        stream: BoxStream,
        reply: F,
    ) -> Self
    where
        F: FnOnce(BoxStream, TcpReply) -> BoxFuture<'static, Result<BoxStream>> + Send + 'static,
    {
        let mut request = Self::accepted(source, destination, stream);
        request.role.reply = Some(Box::new(reply));
        request
    }

    pub fn accepted(source: Option<SocketAddr>, destination: Endpoint, stream: BoxStream) -> Self {
        let meta = ConnMeta {
            remote_addr: source,
            target: Some(destination),
            resource_id: None,
        };
        Self {
            core: ConnCore::established(stream, meta),
            role: Server { reply: None },
        }
    }

    pub fn source(&self) -> Option<SocketAddr> {
        self.core.meta.remote_addr
    }

    #[expect(
        clippy::expect_used,
        reason = "both server constructors populate immutable peer metadata"
    )]
    pub fn destination(&self) -> &Endpoint {
        self.core
            .meta
            .target
            .as_ref()
            .expect("incoming connections have a destination")
    }

    pub fn state(&self) -> ConnState {
        if self.role.reply.is_some() {
            ConnState::Lazy
        } else {
            self.core.state(|_| false)
        }
    }

    /// Commit the success reply once. Cancellation during a partial write
    /// leaves the request closed so a second reply can never be sent.
    pub async fn accept(&mut self, ctx: &Context) -> Result<()> {
        if let Some(reply) = self.role.reply.take() {
            let stream = self.take_stream()?;
            let stream = ctx.run(reply(stream, TcpReply::Accept)).await??;
            self.core.inner = ConnInner::Established(stream);
        }
        match self.state() {
            ConnState::Established => Ok(()),
            _ => Err(CoreError::Closed),
        }
    }

    /// Send a protocol refusal while pending, or close an accepted stream.
    pub async fn reject(mut self, ctx: &Context) -> Result<()> {
        let stream = self.take_stream()?;
        if let Some(reply) = self.role.reply.take() {
            ctx.run(reply(stream, TcpReply::Reject)).await??;
        }
        Ok(())
    }

    /// Consume input silently until the peer closes or the owner stops accepting.
    /// Dropping an established socket immediately could signal rejection to the peer.
    pub async fn discard(mut self, ctx: &Context) -> Result<()> {
        let mut stream = self.take_stream()?;
        ctx.run(tokio::io::copy(&mut stream, &mut tokio::io::sink()))
            .await??;
        Ok(())
    }

    fn take_stream(&mut self) -> Result<BoxStream> {
        match std::mem::replace(&mut self.core.inner, ConnInner::Closed) {
            ConnInner::Established(stream) => Ok(stream),
            _ => Err(CoreError::Closed),
        }
    }

    /// Borrow the native stream for lossless, cancellation-safe sniffing.
    pub fn inspect(&mut self) -> Result<Inspection<'_>> {
        if self.state() != ConnState::Established {
            return Err(CoreError::Closed);
        }
        let stream = self.take_stream()?;
        Ok(Inspection {
            inner: &mut self.core.inner,
            stream: Some(stream),
        })
    }

    pub async fn into_datapath(mut self, ctx: &Context) -> Result<BoxStream> {
        self.accept(ctx).await?;
        self.take_stream()
    }

    pub async fn into_io(self, ctx: &Context) -> Result<TcpIo> {
        Ok(TcpIo {
            inner: self.into_datapath(ctx).await?,
        })
    }
}

pub struct Inspection<'a> {
    inner: &'a mut ConnInner<BoxStream>,
    pub stream: Option<BoxStream>,
}

impl Drop for Inspection<'_> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            *self.inner = ConnInner::Established(stream);
        }
    }
}

/// Temporarily present a connected stream to a handler as accepted input.
/// Sniffing may replace the stream with a replay buffer. Always put that
/// stream back, including when the handler future is dropped.
pub struct BorrowedIncoming<'a> {
    slot: &'a mut ConnInner<BoxStream>,
    pub incoming: IncomingTcp,
}

impl Drop for BorrowedIncoming<'_> {
    fn drop(&mut self) {
        debug_assert!(matches!(self.slot, ConnInner::Closed));
        std::mem::swap(self.slot, &mut self.incoming.core.inner);
    }
}

impl TcpConn {
    pub fn borrow_incoming(
        &mut self,
        source: Option<SocketAddr>,
        destination: Endpoint,
    ) -> Result<BorrowedIncoming<'_>> {
        self.state().require_established()?;
        let ConnInner::Established(stream) =
            std::mem::replace(&mut self.core.inner, ConnInner::Closed)
        else {
            unreachable!()
        };
        Ok(BorrowedIncoming {
            slot: &mut self.core.inner,
            incoming: IncomingTcp::accepted(source, destination, stream),
        })
    }

    /// Construct a lazy TCP connection that defers on-wire establishment until
    /// [`Self::establish`], [`Self::into_datapath`], or [`Self::into_io`].
    ///
    /// `opener` receives `(dial_ctx, conn_ctx)`:
    /// - `dial_ctx` cancels if the caller cancels the establishment attempt;
    /// - `conn_ctx` represents the persistent connection lifetime bound to any
    ///   owning resource lease.
    pub fn lazy<F>(meta: ConnMeta, opener: F) -> Self
    where
        F: FnOnce(Context, Context) -> BoxFuture<'static, Result<(BoxStream, Option<SocketAddr>)>>
            + Send
            + 'static,
    {
        Self {
            role: Client,
            core: ConnCore::lazy(meta, move |dial, conn, ()| opener(dial, conn)),
        }
    }

    /// Construct an already-established TCP connection handle.
    pub fn established(stream: BoxStream, meta: ConnMeta) -> Self {
        Self {
            role: Client,
            core: ConnCore::established(stream, meta),
        }
    }

    /// Attach an outer resource lease. Outer leases drop strictly before inner
    /// carrier leases.
    pub fn with_lease(self, lease: ConnLease) -> Self {
        Self {
            role: Client,
            core: self.core.with_lease(lease, attach_tcp_lease),
        }
    }

    pub fn with_resource_id(mut self, id: u64) -> Self {
        self.core.meta.resource_id = Some(id);
        self
    }

    pub fn with_target(mut self, target: Endpoint) -> Self {
        self.core.meta.target = Some(target);
        self
    }

    /// Read-only inspection of the connection's current lifecycle state.
    pub fn state(&self) -> ConnState {
        self.core.state(|_| false)
    }
}

impl<R> TcpConn<R> {
    pub fn meta(&self) -> &ConnMeta {
        &self.core.meta
    }

    pub fn resource_id(&self) -> Option<u64> {
        self.core.meta.resource_id
    }

    pub fn target(&self) -> Option<&Endpoint> {
        self.core.meta.target.as_ref()
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.core.meta.remote_addr
    }

    /// Outermost resource lease context attached to this handle, if any.
    pub fn lease_ctx(&self) -> Option<&Context> {
        self.core.lease_ctxs.first()
    }
}

impl TcpConn {
    /// Explicitly establish the underlying transport now without sending
    /// synthetic application payload. Idempotent once established.
    ///
    /// When a resource lease is attached, `ctx` only bounds the establishment
    /// attempt. On an unleased handle, `ctx` also becomes the parent of the
    /// persistent connection lifetime; use [`Self::establish_with`] to separate
    /// the two.
    pub async fn establish(&mut self, ctx: &Context) -> Result<()> {
        self.establish_with(ctx, ctx).await
    }
}

impl TcpConn {
    /// Explicitly establish the underlying transport using `dial_ctx` to bound
    /// the establishment attempt and `conn_ctx` as the persistent connection
    /// lifetime when no resource lease is attached.
    pub async fn establish_with(&mut self, dial_ctx: &Context, conn_ctx: &Context) -> Result<()> {
        self.core
            .establish_with(dial_ctx, conn_ctx, (), attach_tcp_leases, |_| false)
            .await
    }

    /// Tier 2: unwrap into the internal high-performance datapath [`BoxStream`],
    /// preserving `ProxyStream::poll_direct`, `take_over`, and chunk I/O.
    ///
    /// On an unleased handle, `ctx` also bounds the returned datapath lifetime
    /// unless already established via [`Self::establish_with`].
    pub async fn into_datapath(self, ctx: &Context) -> Result<BoxStream> {
        self.core
            .into_established(ctx, (), attach_tcp_leases, |_| false)
            .await
    }

    /// Tier 3: consume this handle and open a restricted standard I/O view
    /// ([`TcpIo`]) for policy-side reads, writes, and probes.
    ///
    /// On an unleased handle, `ctx` also bounds the returned I/O lifetime
    /// unless already established via [`Self::establish_with`].
    pub async fn into_io(self, ctx: &Context) -> Result<TcpIo> {
        let stream = self.into_datapath(ctx).await?;
        Ok(TcpIo { inner: stream })
    }
}

/// Tier 3 restricted standard TCP I/O view for policy-side reads and writes.
///
/// Intentionally exposes only `AsyncRead + AsyncWrite` and hides internal
/// datapath operations such as `ProxyStream::take_over` and chunk pooling.
pub struct TcpIo {
    inner: BoxStream,
}

impl AsyncRead for TcpIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write_vectored(cx, bufs)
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

/// Opaque, lazy-by-default single-target UDP connection handle carrying
/// resource leases and read-only metadata.
pub struct UdpConn {
    core: ConnCore<UdpFlow, Option<UdpOrigin>>,
}

impl UdpConn {
    /// Construct a lazy UDP connection that defers socket/carrier opening until
    /// [`Self::establish`], [`Self::into_datapath`], or [`Self::into_io`].
    ///
    /// `opener` receives `(dial_ctx, conn_ctx)`:
    /// - `dial_ctx` cancels if the caller cancels the establishment attempt;
    /// - `conn_ctx` represents the persistent connection lifetime bound to any
    ///   owning resource lease.
    pub fn lazy<F>(meta: ConnMeta, opener: F) -> Self
    where
        F: FnOnce(Context, Context) -> BoxFuture<'static, Result<(UdpFlow, Option<SocketAddr>)>>
            + Send
            + 'static,
    {
        Self::lazy_routed(meta, move |dial, conn, _| opener(dial, conn))
    }

    /// The origin is present only for transparent, address-aware relays.
    pub fn lazy_routed<F>(meta: ConnMeta, opener: F) -> Self
    where
        F: FnOnce(
                Context,
                Context,
                Option<UdpOrigin>,
            ) -> BoxFuture<'static, Result<(UdpFlow, Option<SocketAddr>)>>
            + Send
            + 'static,
    {
        Self {
            core: ConnCore::lazy(meta, opener),
        }
    }

    /// Construct an already-established UDP connection handle.
    pub fn established(flow: UdpFlow, meta: ConnMeta) -> Self {
        Self {
            core: ConnCore::established(flow, meta),
        }
    }

    /// Attach an outer resource lease. Outer leases drop strictly before inner
    /// carrier leases.
    pub fn with_lease(self, lease: ConnLease) -> Self {
        Self {
            core: self.core.with_lease(lease, attach_udp_lease),
        }
    }

    pub fn with_resource_id(mut self, id: u64) -> Self {
        self.core.meta.resource_id = Some(id);
        self
    }

    pub fn with_target(mut self, target: Endpoint) -> Self {
        self.core.meta.target = Some(target);
        self
    }

    /// Read-only inspection of the connection's current lifecycle state.
    pub fn state(&self) -> ConnState {
        self.core.state(UdpFlow::is_closed)
    }

    /// Borrow an established flow without disturbing its leases or metadata.
    pub fn borrow_flow(&mut self) -> Result<&mut UdpFlow> {
        self.state().require_established()?;
        let ConnInner::Established(flow) = &mut self.core.inner else {
            unreachable!()
        };
        Ok(flow)
    }

    pub fn meta(&self) -> &ConnMeta {
        &self.core.meta
    }

    pub fn resource_id(&self) -> Option<u64> {
        self.core.meta.resource_id
    }

    pub fn target(&self) -> Option<&Endpoint> {
        self.core.meta.target.as_ref()
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.core.meta.remote_addr
    }

    /// Outermost resource lease context attached to this handle, if any.
    pub fn lease_ctx(&self) -> Option<&Context> {
        self.core.lease_ctxs.first()
    }

    /// Explicitly establish the underlying UDP flow now. Idempotent once established.
    ///
    /// When a resource lease is attached, `ctx` only bounds the establishment
    /// attempt. On an unleased handle, `ctx` also becomes the parent of the
    /// persistent flow lifetime; use [`Self::establish_with`] to separate the
    /// two.
    pub async fn establish(&mut self, ctx: &Context) -> Result<()> {
        self.establish_with(ctx, ctx).await
    }

    /// Explicitly establish the underlying UDP flow using `dial_ctx` to bound
    /// the establishment attempt and `conn_ctx` as the persistent flow lifetime
    /// when no resource lease is attached.
    pub async fn establish_with(&mut self, dial_ctx: &Context, conn_ctx: &Context) -> Result<()> {
        self.core
            .establish_with(
                dial_ctx,
                conn_ctx,
                None,
                attach_udp_leases,
                UdpFlow::is_closed,
            )
            .await
    }

    /// Tier 2: unwrap into the internal high-performance datapath [`UdpFlow`],
    /// preserving direct `PacketIo` handoff and outer-before-inner lease teardown.
    ///
    /// On an unleased handle, `ctx` also bounds the returned datapath lifetime
    /// unless already established via [`Self::establish_with`].
    pub async fn into_datapath(self, ctx: &Context) -> Result<UdpFlow> {
        self.core
            .into_established(ctx, None, attach_udp_leases, UdpFlow::is_closed)
            .await
    }

    /// Keep rewritten targets on private transports so their replies can
    /// be translated back to the original destination unambiguously.
    pub async fn into_relay(
        self,
        ctx: &Context,
        destination: &Endpoint,
        inbound: &mut UdpFlow,
    ) -> Result<UdpFlow> {
        let origin = if let Endpoint::Ip(addr) = destination
            && addr.ip() == addr.ip().to_canonical()
            && self.target() == Some(destination)
        {
            inbound
                .take_origin()
                .map(|origin| origin.with_outbound(self.resource_id()))
        } else {
            None
        };
        self.core
            .into_established(ctx, origin, attach_udp_leases, UdpFlow::is_closed)
            .await
    }

    /// Tier 3: consume this handle and open a restricted standard datagram I/O
    /// view ([`UdpIo`]) for policy-side probes and active networking.
    ///
    /// On an unleased handle, `ctx` also bounds the returned I/O lifetime
    /// unless already established via [`Self::establish_with`].
    pub async fn into_io(self, ctx: &Context) -> Result<UdpIo> {
        let flow = self.into_datapath(ctx).await?;
        Ok(UdpIo { inner: flow })
    }
}

/// Tier 3 restricted standard UDP datagram I/O view for policy-side networking.
pub struct UdpIo {
    inner: UdpFlow,
}

impl UdpIo {
    pub async fn send(&mut self, payload: Bytes) -> Result<()> {
        self.inner.send(payload).await
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        self.inner.recv().await
    }

    pub fn split(self) -> (UdpIoSender, UdpIoReceiver) {
        let (tx, rx) = self.inner.split();
        (UdpIoSender { inner: tx }, UdpIoReceiver { inner: rx })
    }
}

#[derive(Clone)]
pub struct UdpIoSender {
    inner: UdpFlowSender,
}

impl UdpIoSender {
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub async fn send(&self, payload: Bytes) -> Result<()> {
        self.inner.send(payload).await
    }
}

pub struct UdpIoReceiver {
    inner: UdpFlowReceiver,
}

impl UdpIoReceiver {
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.inner.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn interrupted_accept_cannot_emit_a_second_reply() {
        let (ctx, _cancel) = Context::root();
        let addr = "127.0.0.1:8000".parse().unwrap();
        let (mut client, stream) = tokio::io::duplex(1);
        let mut request = IncomingTcp::pending(
            Some(addr),
            Endpoint::Ip(addr),
            Box::pin(stream),
            |mut stream, reply| {
                Box::pin(async move {
                    assert_eq!(reply, TcpReply::Accept);
                    stream.write_all(b"ok").await?;
                    Ok(stream)
                })
            },
        );
        // Only the first byte fits. Drop the accept future while it is
        // waiting for space for the second byte.
        let mut first = [0];
        tokio::select! {
            biased;
            result = request.accept(&ctx) => panic!("unexpected completion {result:?}"),
            result = client.read_exact(&mut first) => { result.unwrap(); }
        }
        assert_eq!(&first, b"o");
        assert_eq!(request.state(), ConnState::Closed);
        assert!(matches!(request.accept(&ctx).await, Err(CoreError::Closed)));
        assert!(matches!(request.reject(&ctx).await, Err(CoreError::Closed)));
        assert_eq!(client.read(&mut first).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn tcp_conn_stays_lazy_until_explicit_establish_and_supports_io() {
        let (root, _cancel) = Context::root();
        let opened = Arc::new(AtomicBool::new(false));
        let opened_flag = opened.clone();
        let (mut peer, server) = tokio::io::duplex(256);
        let remote: SocketAddr = "192.0.2.10:443".parse().unwrap();

        let mut conn = TcpConn::lazy(
            ConnMeta {
                resource_id: Some(7),
                target: Some(Endpoint::Ip(remote)),
                remote_addr: None,
            },
            move |_dial_ctx, _conn_ctx| {
                Box::pin(async move {
                    opened_flag.store(true, Ordering::SeqCst);
                    Ok((Box::pin(server) as BoxStream, Some(remote)))
                })
            },
        );

        assert_eq!(conn.state(), ConnState::Lazy);
        assert_eq!(conn.resource_id(), Some(7));
        assert_eq!(conn.remote_addr(), None);
        assert!(!opened.load(Ordering::SeqCst));

        conn.establish(&root).await.unwrap();
        assert_eq!(conn.state(), ConnState::Established);
        assert_eq!(conn.remote_addr(), Some(remote));
        assert!(opened.load(Ordering::SeqCst));

        // Second establish is idempotent.
        conn.establish(&root).await.unwrap();

        let mut io = conn.into_io(&root).await.unwrap();
        io.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[tokio::test]
    async fn tcp_conn_lease_tracks_work_and_survives_establish_ctx_cancel() {
        let (resource_ctx, resource_cancel) = Context::root();
        let lease = ConnLease::new(&resource_ctx).unwrap();
        let (mut peer, server) = tokio::io::duplex(256);

        let mut conn = TcpConn::lazy(ConnMeta::default(), move |_dial_ctx, _conn_ctx| {
            Box::pin(async move { Ok((Box::pin(server) as BoxStream, None)) })
        })
        .with_lease(lease);

        let (attempt_ctx, attempt_cancel) = Context::root();
        conn.establish(&attempt_ctx).await.unwrap();
        // Cancelling the transient dial attempt context after establish must not close the winner.
        attempt_cancel.cancel();
        assert_eq!(conn.state(), ConnState::Established);

        let mut io = conn.into_io(&resource_ctx).await.unwrap();
        io.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        // Cancelling the owning resource revokes the stream and releases work tracking.
        resource_cancel.cancel();
        assert!(io.read(&mut buf).await.is_err());
        drop(io);
        resource_ctx.wait().await;
    }

    #[tokio::test]
    async fn udp_conn_preserves_lazy_state_and_standard_io() {
        let (root, _cancel) = Context::root();
        let (mut peer, flow) = UdpFlow::pair(crate::queue::INITIAL_BYTES);
        let remote: SocketAddr = "198.51.100.2:53".parse().unwrap();

        let mut conn = UdpConn::lazy(ConnMeta::default(), move |_dial_ctx, _conn_ctx| {
            Box::pin(async move { Ok((flow, Some(remote))) })
        });
        assert_eq!(conn.state(), ConnState::Lazy);
        conn.establish(&root).await.unwrap();
        assert_eq!(conn.state(), ConnState::Established);
        assert_eq!(conn.remote_addr(), Some(remote));

        let mut io = conn.into_io(&root).await.unwrap();
        io.send(Bytes::from_static(b"ping")).await.unwrap();
        assert_eq!(peer.recv().await.unwrap(), Bytes::from_static(b"ping"));
    }

    #[tokio::test]
    async fn leased_tcp_conn_preserves_take_over_and_cancels_work_on_abort() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct TakeOverStream {
            cancelled: Arc<AtomicBool>,
            transport_dropped: Arc<AtomicBool>,
        }
        impl Drop for TakeOverStream {
            fn drop(&mut self) {
                self.transport_dropped.store(true, Ordering::SeqCst);
            }
        }
        impl AsyncRead for TakeOverStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for TakeOverStream {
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
        impl ProxyStream for TakeOverStream {
            fn take_over(
                self: Pin<&mut Self>,
                _prefix: &mut Bytes,
                peer: &mut Option<BoxStream>,
                _counters: &Arc<TrafficCounters>,
            ) -> Option<BoxFuture<'static, io::Result<()>>> {
                let _peer = peer.take()?;
                struct OnDrop(Arc<AtomicBool>);
                impl Drop for OnDrop {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let guard = OnDrop(self.cancelled.clone());
                Some(Box::pin(async move {
                    let _guard = guard;
                    std::future::pending::<io::Result<()>>().await
                }))
            }
        }

        let (resource_ctx, resource_cancel) = Context::root();
        let cancelled = Arc::new(AtomicBool::new(false));
        let transport_dropped = Arc::new(AtomicBool::new(false));
        let conn = TcpConn::established(
            Box::pin(TakeOverStream {
                cancelled: cancelled.clone(),
                transport_dropped: transport_dropped.clone(),
            }),
            ConnMeta::default(),
        )
        .with_lease(ConnLease::new(&resource_ctx).unwrap());

        let mut stream = conn.into_datapath(&resource_ctx).await.unwrap();
        let (peer, _other) = tokio::io::duplex(16);
        let mut peer = Some(Box::pin(peer) as BoxStream);
        let fut = stream
            .as_mut()
            .take_over(&mut Bytes::new(), &mut peer, &TrafficCounters::new())
            .expect("leased datapath must preserve ProxyStream::take_over");

        // Cancelling the resource aborts takeover, drops the transport, and releases work
        // immediately even while `fut` is unpolled and `stream` is still held.
        resource_cancel.cancel();
        assert!(cancelled.load(Ordering::SeqCst));
        assert!(transport_dropped.load(Ordering::SeqCst));
        tokio::time::timeout(std::time::Duration::from_millis(100), resource_ctx.wait())
            .await
            .expect("resource work must release even while takeover future is unpolled");
        assert!(fut.await.is_err());
        drop(stream);
    }

    #[tokio::test]
    async fn dropped_establish_unleased_workers_and_closed_udp_enforce_lifetime() {
        // 1. Dropping an in-flight `establish` future releases pending lease work immediately.
        let (resource_ctx, _resource_cancel) = Context::root();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let mut lazy = TcpConn::lazy(ConnMeta::default(), move |_dial, _conn| {
            Box::pin(async move {
                let _ = started_tx.send(());
                std::future::pending::<Result<(BoxStream, Option<SocketAddr>)>>().await
            })
        })
        .with_lease(ConnLease::new(&resource_ctx).unwrap());

        {
            let establish_fut = lazy.establish(&resource_ctx);
            tokio::pin!(establish_fut);
            let mut started_rx = started_rx;
            tokio::select! {
                _ = &mut establish_fut => panic!("establish should remain pending"),
                _ = &mut started_rx => {}
            }
        }
        assert_eq!(lazy.state(), ConnState::Closed);
        tokio::time::timeout(std::time::Duration::from_millis(100), resource_ctx.wait())
            .await
            .expect("dropping establish future must release pending leases");

        // 2. Unleased opener workers cancel on failed establish and on datapath drop.
        let (owner_ctx, _owner_cancel) = Context::root();
        let mut failing = TcpConn::lazy(ConnMeta::default(), move |_dial, conn_ctx| {
            Box::pin(async move {
                let _ = conn_ctx.spawn(async { std::future::pending::<()>().await });
                Err(CoreError::Closed)
            })
        });
        assert!(failing.establish(&owner_ctx).await.is_err());
        tokio::time::timeout(std::time::Duration::from_millis(100), owner_ctx.wait())
            .await
            .expect("failed unleased establish must cancel opener worker");

        let succeeding = TcpConn::lazy(ConnMeta::default(), move |_dial, conn_ctx| {
            Box::pin(async move {
                let _ = conn_ctx.spawn(async { std::future::pending::<()>().await });
                let (_peer, local) = tokio::io::duplex(16);
                Ok((Box::pin(local) as BoxStream, None))
            })
        });
        let io = succeeding.into_io(&owner_ctx).await.unwrap();
        drop(io);
        tokio::time::timeout(std::time::Duration::from_millis(100), owner_ctx.wait())
            .await
            .expect("dropping unleased datapath must cancel opener worker");

        // 3. Closing an established UdpConn's peer flips state() to Closed and rejects reuse.
        let (udp_peer, flow) = UdpFlow::pair(crate::queue::INITIAL_BYTES);
        let mut udp_conn = UdpConn::established(flow, ConnMeta::default());
        assert_eq!(udp_conn.state(), ConnState::Established);
        drop(udp_peer);
        assert_eq!(udp_conn.state(), ConnState::Closed);
        assert!(matches!(
            udp_conn.establish(&owner_ctx).await,
            Err(CoreError::Closed)
        ));
    }
}
