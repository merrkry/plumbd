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

mod metrics;
pub use metrics::{DialCounters, DialMetrics};

use crate::udp_mapping::UdpOrigin;
use crate::{
    BoxFuture, BoxStream, CancelGuard, Context, CoreError, Endpoint, Operation, Result, ScopedIo,
    UdpFlow, UdpFlowReceiver, UdpFlowSender, context::OwnedContext,
};
use bytes::Bytes;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};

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

/// A retained handle must not block abort. The context owns the work guard
/// until revocation, and dropping the handle cancels the owned child.
#[must_use]
pub struct ConnLease {
    owner: OwnedContext,
    _release: CancelGuard,
    outer: Option<CancelGuard>,
}

impl Operation {
    /// Transfer the operation to a handle which may be held after cancellation.
    pub fn into_lease(self) -> ConnLease {
        let Self { owner, work } = self;
        let release = owner.ctx.after_cancel(move |_| drop(work));
        ConnLease {
            owner,
            _release: release,
            outer: None,
        }
    }
}

impl ConnLease {
    pub fn new(resource: &Context) -> Result<Self> {
        Ok(resource.operation()?.into_lease())
    }

    pub fn ctx(&self) -> &Context {
        &self.owner.ctx
    }

    pub fn is_cancelled(&self) -> bool {
        self.ctx().is_cancelled()
    }

    // Only the child owned by this connection follows the outer lease. The
    // carrier resource and unrelated users of the same transport stay alive.
    pub(crate) fn follow(&mut self, outer: &Self) {
        if self.outer.is_none() && !self.ctx().is_descendant_of(outer.ctx()) {
            self.outer = Some(outer.ctx().link_cancel(self.owner.cancel_handle()));
        }
    }
}

type Open<T> = BoxFuture<'static, Result<(T, Option<SocketAddr>)>>;

// Either establishment or revocation takes the captures. Keep the closure
// in the same allocation as the slot and never run user code under its lock.
trait Opener<T, P>: Send + Sync {
    fn open(&self, dial: Context, owner: Context, params: P) -> Result<Open<T>>;
    fn revoke(&self);
}

impl<T, P, F> Opener<T, P> for parking_lot::Mutex<Option<F>>
where
    F: FnOnce(Context, Context, P) -> Open<T> + Send,
{
    fn open(&self, dial: Context, owner: Context, params: P) -> Result<Open<T>> {
        let open = self.lock().take();
        let Some(open) = open else {
            return Err(owner
                .cause()
                .map_or(CoreError::Closed, CoreError::Cancelled));
        };
        Ok(open(dial, owner, params))
    }

    fn revoke(&self) {
        let open = self.lock().take();
        drop(open);
    }
}

struct Pending<T, P> {
    opener: Arc<dyn Opener<T, P>>,
    revoke: Option<CancelGuard>,
    leases: Vec<ConnLease>,
}

enum ConnInner<T, P = ()> {
    Lazy(Pending<T, P>, Option<Arc<metrics::Counters>>),
    Established(T),
    Closed,
}

struct ConnCore<T, P = ()> {
    inner: ConnInner<T, P>,
    meta: ConnMeta,
    lease_ctxs: Vec<Context>,
}

impl<T: 'static, P: 'static> ConnCore<T, P> {
    fn lazy<F>(meta: ConnMeta, opener: F) -> Self
    where
        F: FnOnce(Context, Context, P) -> BoxFuture<'static, Result<(T, Option<SocketAddr>)>>
            + Send
            + 'static,
    {
        Self {
            inner: ConnInner::Lazy(
                Pending {
                    opener: Arc::new(parking_lot::Mutex::new(Some(opener))),
                    revoke: None,
                    leases: Vec::new(),
                },
                None,
            ),
            meta,
            lease_ctxs: Vec::new(),
        }
    }

    fn established(transport: T, meta: ConnMeta) -> Self {
        Self {
            inner: ConnInner::Established(transport),
            meta,
            lease_ctxs: Vec::new(),
        }
    }

    fn state(&self, transport_closed: impl FnOnce(&T) -> bool) -> ConnState {
        if self.lease_ctxs.iter().any(Context::is_cancelled) {
            return ConnState::Closed;
        }
        match &self.inner {
            ConnInner::Lazy(..) => ConnState::Lazy,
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
        self.lease_ctxs.insert(0, lease.ctx().clone());
        self.inner = match self.inner {
            ConnInner::Lazy(mut pending, counters) => {
                if let Some(inner) = pending.leases.first_mut() {
                    inner.follow(&lease);
                } else {
                    let opener = pending.opener.clone();
                    pending.revoke = Some(lease.ctx().after_cancel(move |_| opener.revoke()));
                }
                pending.leases.insert(0, lease);
                ConnInner::Lazy(pending, counters)
            }
            ConnInner::Established(transport) => {
                attach(transport, lease).map_or(ConnInner::Closed, ConnInner::Established)
            }
            ConnInner::Closed => ConnInner::Closed,
        };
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
            return Err(CoreError::Cancelled(cause));
        }
        attempt_ctx.check()?;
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
            ConnInner::Lazy(pending, counters) => {
                // Revocation releases a lease even if the opener is still being
                // torn down. Count that work through the drop of the opener.
                let mut outer_work = Vec::new();
                let mut pending_leases = pending.leases;
                if pending_leases.is_empty() {
                    // Always give an unleased connection an owned child lease of
                    // `persistent_ctx` so opener workers cancel on failure, dropped
                    // establish, or datapath drop.
                    let own_lease = ConnLease::new(persistent_ctx)?;
                    self.lease_ctxs.push(own_lease.ctx().clone());
                    pending_leases.push(own_lease);
                }
                let Some((inner, outer)) = pending_leases.split_last() else {
                    unreachable!()
                };
                for lease in outer {
                    outer_work.push(lease.ctx().track()?);
                }
                let conn_ctx = inner.ctx().clone();
                let dial = conn_ctx.operation_for(attempt_ctx)?;
                let dial_ctx = dial.ctx();

                let attempt = counters.as_deref().map(metrics::Counters::start);
                let result = async {
                    let opening = pending.opener.open(dial_ctx.clone(), conn_ctx, params)?;
                    drop((pending.revoke, pending.opener));
                    let (transport, remote_addr) = dial_ctx.run(opening).await??;

                    // Cancellation during the last poll still belongs to the
                    // attempt. Once handed off, only the lease owns the I/O.
                    attempt_ctx.check()?;
                    let transport = attach_leases(transport, pending_leases)?;
                    if transport_closed(&transport) {
                        return Err(CoreError::Closed);
                    }
                    if remote_addr.is_some() {
                        self.meta.remote_addr = remote_addr;
                    }
                    self.inner = ConnInner::Established(transport);
                    Ok(())
                }
                .await;
                if let Some(attempt) = attempt {
                    attempt.finish(&result);
                }
                result
            }
        }
    }

    async fn into_established(
        mut self,
        dial: &Context,
        owner: &Context,
        params: P,
        attach_leases: impl FnOnce(T, Vec<ConnLease>) -> Result<T>,
        transport_closed: impl Fn(&T) -> bool,
    ) -> Result<T> {
        self.establish_with(dial, owner, params, attach_leases, transport_closed)
            .await?;
        let ConnInner::Established(transport) =
            std::mem::replace(&mut self.inner, ConnInner::Closed)
        else {
            return Err(CoreError::Closed);
        };
        Ok(transport)
    }
}

fn attach_tcp_lease(stream: BoxStream, lease: ConnLease) -> Result<BoxStream> {
    Ok(Box::pin(ScopedIo::owned(lease.owner, stream)?))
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
    lease.ctx().check()?;
    Ok(flow.with_lease(lease))
}

fn attach_udp_leases(mut flow: UdpFlow, leases: Vec<ConnLease>) -> Result<UdpFlow> {
    debug_assert!(!leases.is_empty());
    for lease in leases.into_iter().rev() {
        flow = attach_udp_lease(flow, lease)?;
    }
    Ok(flow)
}

/// Opaque, lazy-by-default TCP connection handle carrying resource leases and
/// read-only metadata.
pub struct TcpConn {
    core: ConnCore<BoxStream>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpReply {
    Accept,
    Reject,
}

type Reply = Box<dyn FnOnce(BoxStream, TcpReply) -> BoxFuture<'static, Result<BoxStream>> + Send>;

enum IncomingState {
    Pending { stream: BoxStream, reply: Reply },
    Accepted(BoxStream),
    Closed,
}

/// Server-side incoming TCP request presented to an [`crate::InboundHandler`].
pub struct IncomingTcp {
    source: Option<SocketAddr>,
    destination: Endpoint,
    state: IncomingState,
}

impl IncomingTcp {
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
        Self {
            source,
            destination,
            state: IncomingState::Pending {
                stream,
                reply: Box::new(reply),
            },
        }
    }

    pub fn accepted(source: Option<SocketAddr>, destination: Endpoint, stream: BoxStream) -> Self {
        Self {
            source,
            destination,
            state: IncomingState::Accepted(stream),
        }
    }

    pub fn source(&self) -> Option<SocketAddr> {
        self.source
    }

    pub fn destination(&self) -> &Endpoint {
        &self.destination
    }

    pub fn state(&self) -> ConnState {
        match &self.state {
            IncomingState::Pending { .. } => ConnState::Lazy,
            IncomingState::Accepted(_) => ConnState::Established,
            IncomingState::Closed => ConnState::Closed,
        }
    }

    /// Commit the success reply once. Cancellation during a partial write
    /// leaves the request closed so a second reply can never be sent.
    pub async fn accept(&mut self, ctx: &Context) -> Result<()> {
        match std::mem::replace(&mut self.state, IncomingState::Closed) {
            IncomingState::Pending { stream, reply } => {
                let stream = ctx.run(reply(stream, TcpReply::Accept)).await??;
                self.state = IncomingState::Accepted(stream);
                Ok(())
            }
            IncomingState::Accepted(stream) => {
                self.state = IncomingState::Accepted(stream);
                Ok(())
            }
            IncomingState::Closed => Err(CoreError::Closed),
        }
    }

    /// Send a protocol refusal while pending, or close an accepted stream.
    pub async fn reject(mut self, ctx: &Context) -> Result<()> {
        match std::mem::replace(&mut self.state, IncomingState::Closed) {
            IncomingState::Pending { stream, reply } => {
                ctx.run(reply(stream, TcpReply::Reject)).await??;
                Ok(())
            }
            IncomingState::Accepted(_) => Ok(()),
            IncomingState::Closed => Err(CoreError::Closed),
        }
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
        match std::mem::replace(&mut self.state, IncomingState::Closed) {
            IncomingState::Pending { stream, .. } | IncomingState::Accepted(stream) => Ok(stream),
            IncomingState::Closed => Err(CoreError::Closed),
        }
    }

    /// Borrow the native stream for lossless, cancellation-safe sniffing.
    pub fn inspect(&mut self) -> Result<Inspection<'_>> {
        if !matches!(self.state, IncomingState::Accepted(_)) {
            return Err(CoreError::Closed);
        }
        let stream = self.take_stream()?;
        Ok(Inspection {
            state: &mut self.state,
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
    state: &'a mut IncomingState,
    pub stream: Option<BoxStream>,
}

impl Drop for Inspection<'_> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            *self.state = IncomingState::Accepted(stream);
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
        if let IncomingState::Accepted(stream) =
            std::mem::replace(&mut self.incoming.state, IncomingState::Closed)
        {
            *self.slot = ConnInner::Established(stream);
        }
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
            core: ConnCore::lazy(meta, move |dial, conn, ()| opener(dial, conn)),
        }
    }

    /// Construct an already-established TCP connection handle.
    pub fn established(stream: BoxStream, meta: ConnMeta) -> Self {
        Self {
            core: ConnCore::established(stream, meta),
        }
    }

    /// Attach an outer resource lease. Outer leases drop strictly before inner
    /// carrier leases.
    pub fn with_lease(self, lease: ConnLease) -> Self {
        Self {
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
        self.into_datapath_with(ctx, ctx).await
    }

    /// Open and take the stream in one step. As in [`Self::establish_with`],
    /// `dial` bounds establishment and `owner` owns unleased I/O.
    pub async fn into_datapath_with(self, dial: &Context, owner: &Context) -> Result<BoxStream> {
        self.core
            .into_established(dial, owner, (), attach_tcp_leases, |_| false)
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

crate::io::delegate_async_write!(TcpIo, inner);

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

    /// The origin is present only for address-preserving UDP relays.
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
        self.into_datapath_with(ctx, ctx).await
    }

    /// Open and take the flow in one step. As in [`Self::establish_with`],
    /// `dial` bounds establishment and `owner` owns unleased I/O.
    pub async fn into_datapath_with(self, dial: &Context, owner: &Context) -> Result<UdpFlow> {
        self.core
            .into_established(dial, owner, None, attach_udp_leases, UdpFlow::is_closed)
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
            .into_established(ctx, ctx, origin, attach_udp_leases, UdpFlow::is_closed)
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
    use crate::{CancelCause, ProxyStream, TrafficCounters};
    use futures_util::FutureExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

    #[tokio::test]
    async fn outer_abort_releases_the_inner_lease_of_a_retained_lazy_connection() {
        let carrier = Context::background();
        let (outer, cancel) = Context::root();
        let conn = TcpConn::lazy(ConnMeta::default(), |_, _| unreachable!())
            .with_lease(ConnLease::new(&carrier).unwrap())
            .with_lease(ConnLease::new(&outer).unwrap());
        assert!(carrier.wait().now_or_never().is_none());
        cancel.cancel_with(CancelCause::Aborted);
        assert_eq!(conn.state(), ConnState::Closed);
        assert!(carrier.wait().now_or_never().is_some());
        assert!(!carrier.is_cancelled());
    }

    #[tokio::test]
    async fn outer_abort_releases_all_owned_udp_leases_while_split_halves_are_held() {
        let carrier = Context::background();
        let (outer, cancel) = Context::root();
        let (mut peer, flow) = UdpFlow::pair(crate::queue::INITIAL_BYTES);
        let inner = ConnLease::new(&carrier).unwrap();
        let inner_ctx = inner.ctx().clone();
        let conn = UdpConn::established(flow, ConnMeta::default())
            .with_lease(inner)
            .with_lease(ConnLease::new(&outer).unwrap());
        let (tx, mut rx) = conn.into_datapath(&outer).await.unwrap().split();
        peer.send(Bytes::from_static(b"buffered")).await.unwrap();
        cancel.cancel_with(CancelCause::Aborted);
        assert!(tx.is_closed());
        assert_eq!(rx.recv().await, None);
        assert_eq!(inner_ctx.cause(), Some(CancelCause::Aborted));
        assert!(carrier.wait().now_or_never().is_some());
        assert!(!carrier.is_cancelled());
    }

    #[tokio::test]
    async fn interrupted_accept_cannot_emit_a_second_reply() {
        let ctx = Context::background();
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
        let root = Context::background();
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
    async fn attempt_owns_an_in_flight_opener_only_until_handoff() {
        let owner = Context::background();
        let (attempt, stop) = Context::root();
        let mut conn = TcpConn::lazy(ConnMeta::default(), |_, _| Box::pin(std::future::pending()));
        {
            let mut opening = std::pin::pin!(conn.establish_with(&attempt, &owner));
            assert!(opening.as_mut().now_or_never().is_none());
            stop.cancel();
            assert!(attempt.wait().now_or_never().is_none());
            assert!(owner.wait().now_or_never().is_none());
        }
        assert_eq!(conn.state(), ConnState::Closed);
        assert!(attempt.wait().now_or_never().is_some());
        assert!(owner.wait().now_or_never().is_some());

        let (attempt, stop) = Context::root();
        let mut conn = TcpConn::lazy(ConnMeta::default(), move |_, _| {
            Box::pin(async move {
                stop.cancel_with(CancelCause::DeadlineExceeded);
                let (_, local) = tokio::io::duplex(16);
                Ok((Box::pin(local) as BoxStream, None))
            })
        });
        assert!(matches!(
            conn.establish_with(&attempt, &owner).await,
            Err(CoreError::Cancelled(CancelCause::DeadlineExceeded))
        ));
        assert_eq!(conn.state(), ConnState::Closed);
        assert!(owner.wait().now_or_never().is_some());
    }

    #[tokio::test]
    async fn taking_unleased_io_separates_the_dial_attempt_from_the_owner() {
        let (owner, close) = Context::root();
        let (attempt, stop) = Context::root();
        let (mut peer, stream) = tokio::io::duplex(16);
        let mut tcp = TcpConn::established(Box::pin(stream), ConnMeta::default())
            .into_datapath_with(&attempt, &owner)
            .await
            .unwrap();
        let (mut other, flow) = UdpFlow::pair(crate::queue::INITIAL_BYTES);
        let mut udp = UdpConn::established(flow, ConnMeta::default())
            .into_datapath_with(&attempt, &owner)
            .await
            .unwrap();
        stop.cancel();
        assert!(attempt.wait().now_or_never().is_some());
        tcp.write_all(b"t").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b't');
        udp.send(Bytes::from_static(b"u")).await.unwrap();
        assert_eq!(other.recv().await.unwrap(), b"u"[..]);

        close.cancel();
        assert!(owner.wait().now_or_never().is_some());
        assert!(tcp.write_all(b"x").await.is_err());
        assert!(udp.is_closed());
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
        let root = Context::background();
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
            ) -> Option<BoxFuture<'static, crate::TcpRelayResult>> {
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
                    std::future::pending().await
                }))
            }
        }

        for retain_stream in [true, false] {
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

            let stream = retain_stream.then_some(stream);
            assert!(!cancelled.load(Ordering::SeqCst));
            assert!(!transport_dropped.load(Ordering::SeqCst));
            assert!(resource_ctx.wait().now_or_never().is_none());

            // The takeover owns the transport whether or not the old stream is retained.
            resource_cancel.cancel_with(CancelCause::Aborted);
            assert!(cancelled.load(Ordering::SeqCst));
            assert!(transport_dropped.load(Ordering::SeqCst));
            assert!(resource_ctx.wait().now_or_never().is_some());
            assert!(matches!(
                fut.await,
                Err(crate::TcpRelayError::Cancelled(CancelCause::Aborted))
            ));
            drop(stream);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_establish_unleased_workers_and_closed_udp_enforce_lifetime() {
        // 1. Dropping an in-flight `establish` future releases pending lease work immediately.
        let resource_ctx = Context::background();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let lazy = TcpConn::lazy(ConnMeta::default(), move |_dial, _conn| {
            Box::pin(async move {
                let _ = started_tx.send(());
                std::future::pending::<Result<(BoxStream, Option<SocketAddr>)>>().await
            })
        })
        .with_lease(ConnLease::new(&resource_ctx).unwrap());

        let counters = DialCounters::default();
        let mut lazy = counters.track_tcp(lazy);
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        {
            let establish_fut = lazy.establish(&resource_ctx);
            tokio::pin!(establish_fut);
            let mut started_rx = started_rx;
            tokio::select! {
                _ = &mut establish_fut => panic!("establish should remain pending"),
                _ = &mut started_rx => {}
            }
            assert_eq!(counters.snapshot(crate::TransportProtocol::Tcp).started, 1);
            tokio::time::advance(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            counters.snapshot(crate::TransportProtocol::Tcp),
            DialMetrics {
                prepared: 1,
                started: 1,
                cancelled: 1,
                establish_us: 5000,
                ..DialMetrics::default()
            }
        );
        assert_eq!(lazy.state(), ConnState::Closed);
        assert!(resource_ctx.wait().now_or_never().is_some());

        // 2. Unleased opener workers cancel on failed establish and on datapath drop.
        let owner_ctx = Context::background();
        let mut failing = TcpConn::lazy(ConnMeta::default(), move |_dial, conn_ctx| {
            Box::pin(async move {
                let _ = conn_ctx.spawn(async { std::future::pending::<()>().await });
                Err(CoreError::Closed)
            })
        });
        assert!(failing.establish(&owner_ctx).await.is_err());
        owner_ctx.wait().await;

        let succeeding = TcpConn::lazy(ConnMeta::default(), move |_dial, conn_ctx| {
            Box::pin(async move {
                let _ = conn_ctx.spawn(async { std::future::pending::<()>().await });
                let (_peer, local) = tokio::io::duplex(16);
                Ok((Box::pin(local) as BoxStream, None))
            })
        });
        let io = succeeding.into_io(&owner_ctx).await.unwrap();
        drop(io);
        owner_ctx.wait().await;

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
