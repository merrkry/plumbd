//! Pure Rust datapath kernel (`Engine`): owns active network resources,
//! acyclic carrier dependencies, make-before-break outbound slots, session
//! tracking, and explicit `drain`/`abort` lifecycle.

mod direct;
mod proto;
mod resources;
mod sessions;
mod system;
mod tun;
#[cfg(target_os = "linux")]
mod udp_batch;

#[cfg(feature = "anytls-outbound")]
pub use plumbd_anytls::AnyTlsClientConfig;
#[cfg(any(feature = "anytls-inbound", feature = "anytls-outbound"))]
pub use plumbd_anytls::PaddingScheme;
#[cfg(feature = "anytls-inbound")]
pub use plumbd_anytls::server::AnyTlsServerConfig;
pub use plumbd_dns::{DnsConfig, DnsUpstream};
#[cfg(feature = "hysteria2-outbound")]
pub use plumbd_hysteria2::Hysteria2ClientConfig;
#[cfg(feature = "hysteria2-inbound")]
pub use plumbd_hysteria2::server::Hysteria2ServerConfig;
pub use plumbd_proto::{
    Credentials,
    sniff::{SniffConfig, SniffInfo, SniffProtocol},
};
#[cfg(any(feature = "ss2022-inbound", feature = "ss2022-outbound"))]
pub use plumbd_ss2022::CipherMethod as Ss2022Method;
#[cfg(feature = "ss2022-inbound")]
pub use plumbd_ss2022::server::{ServerConfig as Ss2022ServerConfig, UserPsk as Ss2022User};
pub use resources::{
    DnsResolverId, DnsResolverSpec, InboundAddress, InboundId, InboundSpec, OutboundId,
    OutboundSpec, OutboundTarget, ResourceId, SlotId,
};
pub use sessions::{EngineEvent, SessionId, SessionSnapshot};

use ahash::AHashMap;
use parking_lot::Mutex;
#[cfg(feature = "anytls-outbound")]
use plumbd_anytls::AnyTlsConnector;
#[cfg(any(feature = "anytls-inbound", feature = "anytls-outbound"))]
use plumbd_anytls::AnyTlsError;
use plumbd_core::{
    BoxFuture, BoxStream, CancelCause, CancelHandle, ChunkBuffer, Connector, Context, CoreError,
    DnsResolver, Endpoint, Graceful, PlatformHost, ProxyStream, ScopedStream, ShutdownController,
    ShutdownOutcome, TrafficCounters, TransportProtocol, UdpFlow, relay_tcp_boxed, relay_udp_flow,
};
use plumbd_dns::{DnsClient, DnsError};
#[cfg(feature = "hysteria2-outbound")]
use plumbd_hysteria2::Hysteria2Connector;
#[cfg(any(feature = "hysteria2-inbound", feature = "hysteria2-outbound"))]
use plumbd_hysteria2::Hysteria2Error;
#[cfg(feature = "http-outbound")]
use plumbd_proto::http::HttpConnector;
use plumbd_proto::sniff;
#[cfg(feature = "socks5-outbound")]
use plumbd_proto::socks5::Socks5Connector;
#[cfg(feature = "ss2022-outbound")]
use plumbd_ss2022::Ss2022Connector;
#[cfg(any(feature = "ss2022-inbound", feature = "ss2022-outbound"))]
use plumbd_ss2022::Ss2022Error;
use resources::{ResourceGraph, Tier, cancel_on_drop_guard, link_cancel};
use sessions::SessionRegistry;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::{broadcast, watch};
use tracing::Instrument;

pub type Result<T> = std::result::Result<T, EngineError>;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("engine is shutting down or stopped")]
    Stopped,
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("resource is closed")]
    Closed,
    #[error("resource still has {0} active dependent(s)")]
    HasDependents(usize),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error(transparent)]
    Core(#[from] CoreError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnginePhase {
    Running,
    Draining,
    Aborting,
    Stopped,
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: SessionId,
    pub inbound: InboundId,
    pub source: SocketAddr,
    pub protocol: TransportProtocol,
    pub destination: Endpoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Forward {
        outbound: OutboundTarget,
        /// Optional target override (supported for both TCP and UDP).
        destination: Option<Endpoint>,
        /// Optional per-session DNS resolver override attached to the dial
        /// [`Context`] when forwarding through a `System` outbound.
        dns: Option<DnsResolverId>,
    },
    Reject,
}

impl RouteDecision {
    /// Forward a session through `outbound` without overriding destination or DNS.
    pub fn forward(outbound: OutboundTarget) -> Self {
        Self::Forward {
            outbound,
            destination: None,
            dns: None,
        }
    }
}

enum PendingTransport {
    Tcp(BoxStream),
    Udp(UdpFlow),
}

struct PendingSniffSlot {
    session_ctx: Context,
    transport: tokio::sync::Mutex<Option<PendingTransport>>,
}

struct PendingSniffGuard<'a> {
    map: &'a Mutex<AHashMap<SessionId, Arc<PendingSniffSlot>>>,
    session_id: SessionId,
}

impl Drop for PendingSniffGuard<'_> {
    fn drop(&mut self) {
        self.map.lock().remove(&self.session_id);
    }
}

/// Pure Rust policy interface invoked by the datapath on session admission.
pub trait Policy: Send + Sync + 'static {
    fn route<'a>(
        &'a self,
        ctx: &'a Context,
        info: SessionInfo,
    ) -> BoxFuture<'a, Result<RouteDecision>>;
}

/// Owns one datapath instance and all of its active network resources.
/// Holds no behavior-affecting process-global state (thread-local buffer pools
/// and idempotent read-only caches are internal optimizations only).
pub struct Engine {
    inner: Arc<EngineInner>,
}

pub(crate) struct EngineInner {
    root: Context,
    root_cancel: CancelHandle,
    policy: Arc<dyn Policy>,
    platform: Arc<dyn PlatformHost>,
    phase: watch::Sender<EnginePhase>,
    shutdown: ShutdownController,
    graph: Arc<ResourceGraph>,
    sessions: SessionRegistry,
    pending_sniff: Mutex<AHashMap<SessionId, Arc<PendingSniffSlot>>>,
}

impl Engine {
    pub fn new(policy: Arc<dyn Policy>, platform: Arc<dyn PlatformHost>) -> Self {
        let (root, root_cancel) = Context::root();
        let (phase, _) = watch::channel(EnginePhase::Running);
        let inner = Arc::new(EngineInner {
            root,
            root_cancel,
            policy,
            platform,
            phase,
            shutdown: ShutdownController::new(),
            graph: ResourceGraph::new(),
            sessions: SessionRegistry::new(),
            pending_sniff: Mutex::new(AHashMap::new()),
        });
        Self { inner }
    }

    pub fn phase(&self) -> EnginePhase {
        *self.inner.phase.borrow()
    }

    pub fn phase_subscribe(&self) -> watch::Receiver<EnginePhase> {
        self.inner.phase.subscribe()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<EngineEvent> {
        self.inner.sessions.subscribe()
    }

    pub fn sessions(&self) -> Vec<SessionSnapshot> {
        self.inner.sessions.list()
    }

    pub fn close_session(&self, id: SessionId) -> bool {
        self.inner.sessions.close(id)
    }

    pub fn inbound_address(&self, id: InboundId) -> Option<InboundAddress> {
        self.inner.graph.inbound_address(id)
    }

    pub fn resource_count(&self) -> usize {
        self.inner.graph.resource_count()
    }

    pub fn create_outbound(&self, spec: OutboundSpec) -> Result<OutboundId> {
        self.inner.create_outbound(spec)
    }

    pub fn create_dns_resolver(&self, spec: DnsResolverSpec) -> Result<DnsResolverId> {
        self.inner.create_dns_resolver(spec)
    }

    pub async fn create_inbound(&self, spec: InboundSpec) -> Result<(InboundId, InboundAddress)> {
        self.inner.create_inbound(spec).await
    }

    /// Resolve `host` to Happy-Eyeballs-ordered IP addresses through a registered
    /// DNS resolver, bound to both `ctx` and the resolver's lifetime.
    pub async fn resolve_ips(
        &self,
        ctx: &Context,
        resolver: DnsResolverId,
        host: &str,
    ) -> Result<Vec<IpAddr>> {
        self.inner.resolve_ips(ctx, resolver, host).await
    }

    /// Exchange a raw DNS wire query through a registered DNS resolver.
    pub async fn exchange_dns(
        &self,
        ctx: &Context,
        resolver: DnsResolverId,
        wire: &[u8],
    ) -> Result<Vec<u8>> {
        self.inner.exchange_dns_wire(ctx, resolver, wire).await
    }

    /// Create an atomically swappable outbound slot for make-before-break updates.
    pub fn create_outbound_slot(&self, initial: OutboundId) -> Result<SlotId> {
        self.inner.graph.create_slot(initial)
    }

    /// Atomically redirect `slot` to `replacement`, returning the previous outbound ID.
    /// Existing sessions on the previous outbound continue undisturbed and can be drained.
    pub fn replace_outbound_slot(
        &self,
        slot: SlotId,
        replacement: OutboundId,
    ) -> Result<OutboundId> {
        self.inner.graph.replace_slot(slot, replacement)
    }

    pub fn delete_outbound_slot(&self, slot: SlotId) -> Result<OutboundId> {
        self.inner.graph.delete_slot(slot)
    }

    /// Evict cached upstream connection pools and DNS caches across all live
    /// outbounds and DNS resolvers without disabling future pooling.
    pub fn reset_pools(&self) {
        self.inner.graph.reset_pools();
    }

    /// Stop accepting new work on `id` and wait for accepted work to complete.
    /// Falls back to abort if `timeout` elapses first.
    pub async fn drain_resource(
        &self,
        id: ResourceId,
        timeout: Option<Duration>,
    ) -> Result<ShutdownOutcome> {
        self.inner.graph.close_resource(id, timeout, false).await
    }

    /// Immediately abort `id` and wait for its work to release.
    pub async fn abort_resource(&self, id: ResourceId) -> Result<()> {
        let _ = self.inner.graph.close_resource(id, None, true).await?;
        Ok(())
    }

    /// Stop accepting new resources and drain all entry points (inbounds and
    /// already-accepted sessions, including in-flight policy routing calls) while
    /// keeping service resources (outbounds) alive.
    ///
    /// Returns `true` if all entry points drained before `timeout`, or `false` if
    /// `timeout` elapsed first or the engine was aborted.
    pub async fn drain_entry_points(&self, timeout: Option<Duration>) -> bool {
        if matches!(self.phase(), EnginePhase::Aborting | EnginePhase::Stopped) {
            return false;
        }
        self.inner.graph.stop_accepting();
        self.inner.phase.send_if_modified(|p| {
            if *p == EnginePhase::Running {
                *p = EnginePhase::Draining;
                true
            } else {
                false
            }
        });

        let mut phase_rx = self.inner.phase.subscribe();
        let drain_fut = self.inner.graph.drain_tier_concurrently(Tier::EntryPoint);
        let aborted_fut = async {
            let _ = phase_rx
                .wait_for(|p| matches!(*p, EnginePhase::Aborting | EnginePhase::Stopped))
                .await;
        };
        let sleep_fut = async {
            match timeout {
                Some(dur) => tokio::time::sleep(dur).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;
            () = aborted_fut => false,
            () = drain_fut => !matches!(self.phase(), EnginePhase::Aborting | EnginePhase::Stopped),
            () = sleep_fut => false,
        }
    }

    /// Gracefully drain entry points, then service resources in reverse
    /// dependency order. Falls back to abort if `timeout` elapses. Calling
    /// `drain` with an earlier timeout tightens any in-progress drain.
    ///
    /// Outbound slots are cleared once entry points finish draining, so direct
    /// embedders not using `HostRuntime` should stop their policy before calling
    /// `drain` (or run [`Self::drain_entry_points`], stop the policy, then call
    /// `drain`) to avoid concurrent slot operations failing with `NotFound`.
    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        self.inner.shutdown(timeout, false).await
    }

    /// Immediately abort all resources and wait for every task to finish.
    pub async fn abort(&self) {
        let _ = self.inner.shutdown(None, true).await;
    }

    /// Losslessly inspect the opening payload of a session currently inside
    /// [`Policy::route`]. Buffered bytes are preserved in order so forwarding
    /// (including TUN worker direct takeover) replays them seamlessly.
    ///
    /// Returns `Ok(None)` when no configured protocol matched or the timeout
    /// elapsed. May be called multiple times during routing; returns
    /// `EngineError::NotFound` once routing has completed.
    pub async fn sniff_session(
        &self,
        ctx: &Context,
        id: SessionId,
        config: SniffConfig,
    ) -> Result<Option<SniffInfo>> {
        self.inner.sniff_session(ctx, id, &config).await
    }

    /// Return a resource-bound connector for an immutable outbound `id`.
    /// Holds only a weak engine reference (so composing carriers never creates
    /// a reference cycle) and checks live admission/tracking on every dial.
    pub fn outbound_connector(&self, id: OutboundId) -> Result<Arc<dyn Connector>> {
        self.validate_outbound_target(OutboundTarget::Direct(id))?;
        Ok(Arc::new(BoundConnector {
            engine: Arc::downgrade(&self.inner),
            id,
        }))
    }

    /// Return a resource-bound [`DnsResolver`] for a registered resolver `id`.
    pub fn dns_resolver(&self, id: DnsResolverId) -> Result<Arc<dyn DnsResolver>> {
        let acquired = self.inner.graph.acquire_resolver(id, &self.inner.root)?;
        drop(acquired);
        Ok(Arc::new(BoundResolver {
            engine: Arc::downgrade(&self.inner),
            id,
        }))
    }

    /// Derive a [`Context`] carrying a scoped DNS resolver override inherited
    /// by descendant dials unless overridden or cleared.
    pub fn context_with_dns(&self, ctx: &Context, id: DnsResolverId) -> Result<Context> {
        Ok(ctx.with_dns_resolver(self.dns_resolver(id)?))
    }

    /// Derive a [`Context`] carrying a scoped outbound connector binding
    /// inherited by descendant calls unless overridden or cleared.
    pub fn context_with_outbound(&self, ctx: &Context, id: OutboundId) -> Result<Context> {
        Ok(ctx.with_outbound(self.outbound_connector(id)?))
    }

    /// Verify that `target` currently resolves to a live, accepting outbound.
    pub fn validate_outbound_target(&self, target: OutboundTarget) -> Result<()> {
        let acquired = self
            .inner
            .graph
            .acquire_outbound(target, &self.inner.root)?;
        drop(acquired);
        Ok(())
    }

    /// Dial a TCP stream directly through `target` (a concrete outbound or a
    /// mutable slot), bound to both `ctx` and the resolved outbound's lifetime.
    pub async fn connect_tcp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<BoxStream> {
        self.inner.connect_tcp_via(ctx, target, destination).await
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.inner.graph.stop_accepting();
        self.inner.root_cancel.cancel_with(CancelCause::Aborted);
    }
}

/// Resource-bound [`DnsResolver`] returned by [`Engine::dns_resolver`].
struct BoundResolver {
    engine: Weak<EngineInner>,
    id: DnsResolverId,
}

impl DnsResolver for BoundResolver {
    fn resolve_ips<'a>(
        &'a self,
        ctx: &'a Context,
        host: &'a str,
    ) -> BoxFuture<'a, plumbd_core::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(CoreError::Closed)?;
            engine
                .resolve_ips(ctx, self.id, host)
                .await
                .map_err(|err| match err {
                    EngineError::Core(c) => c,
                    EngineError::Closed | EngineError::Stopped => CoreError::Closed,
                    other => CoreError::Io(std::io::Error::other(other.to_string())),
                })
        })
    }
}

/// Resource-bound [`Connector`] returned by [`Engine::outbound_connector`].
///
/// Clears any inner-session DNS override from `ctx` before dialing the carrier
/// so chaining a proxy outbound over a `System` carrier resolves the proxy
/// server using the carrier's own DNS resolver rather than the inner session's.
struct BoundConnector {
    engine: Weak<EngineInner>,
    id: OutboundId,
}

impl Connector for BoundConnector {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(CoreError::Closed)?;
            let carrier_ctx = ctx.without_dns_resolver();
            engine
                .connect_tcp_via(&carrier_ctx, OutboundTarget::Direct(self.id), target)
                .await
                .map_err(|err| match err {
                    EngineError::Core(c) => c,
                    _ => CoreError::Closed,
                })
        })
    }

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpFlow>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(CoreError::Closed)?;
            let carrier_ctx = ctx.without_dns_resolver();
            let acquired = engine
                .graph
                .acquire_outbound(OutboundTarget::Direct(self.id), &carrier_ctx)
                .map_err(|_| CoreError::Closed)?;
            let caller_link = link_cancel(&carrier_ctx, acquired.cancel.clone());
            let cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());

            let flow = acquired
                .ctx
                .run(acquired.connector.connect_udp_flow(&acquired.ctx, target))
                .await
                .map_err(CoreError::Cancelled)??;
            Ok(flow.push_lifetime(
                &acquired.ctx,
                acquired.work,
                cancel_on_drop,
                Some(caller_link),
            ))
        })
    }
}

struct OwnedBoundStream {
    stream: ScopedStream<BoxStream>,
    _cancel_on_drop: plumbd_core::context::CancelOnDrop,
    _caller_link: plumbd_core::CancelGuard,
}

/// Active outbound lease owned by a routed session.
///
/// Field order enforces teardown order: unlink the session cancellation bridge
/// and cancel the outbound child context before releasing the outbound's
/// `WorkGuard`.
struct SessionOutboundLease {
    connector: Arc<dyn Connector>,
    relay_ctx: Context,
    dial_ctx: Context,
    _session_link: plumbd_core::CancelGuard,
    _cancel_on_drop: plumbd_core::context::CancelOnDrop,
    _work: plumbd_core::WorkGuard,
}

/// Fully admitted and routed session ready for outbound dialing and relaying.
///
/// Field order drops the outbound lease (releasing outbound work) before
/// unregistering the session and cancelling its inbound context.
struct RoutedSession {
    transport: PendingTransport,
    target: Endpoint,
    counters: Arc<TrafficCounters>,
    outbound: SessionOutboundLease,
    _registration: sessions::SessionGuard,
    _session_cancel_on_drop: plumbd_core::context::CancelOnDrop,
}

impl tokio::io::AsyncRead for OwnedBoundStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for OwnedBoundStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl ProxyStream for OwnedBoundStream {
    fn poll_direct(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<bool>> {
        std::pin::Pin::new(&mut self.stream).poll_direct(cx)
    }

    fn poll_read_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut ChunkBuffer,
    ) -> std::task::Poll<std::io::Result<bytes::Bytes>> {
        std::pin::Pin::new(&mut self.stream).poll_read_chunk(cx, buffer)
    }

    fn poll_write_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &mut bytes::Bytes,
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write_chunk(cx, bytes)
    }

    fn needs_consume_chunk(&self) -> bool {
        self.stream.needs_consume_chunk()
    }

    fn consume_chunk(mut self: std::pin::Pin<&mut Self>, bytes: usize) {
        std::pin::Pin::new(&mut self.stream).consume_chunk(bytes);
    }
}

macro_rules! impl_protocol_error_map {
    ($fn_name:ident, $err_ty:path) => {
        pub(crate) fn $fn_name(error: $err_ty) -> EngineError {
            type E = $err_ty;
            match error {
                E::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
                E::Core(c) => EngineError::Core(c),
                E::Io(io) => EngineError::Core(CoreError::Io(io)),
                other => EngineError::Core(CoreError::Io(std::io::Error::other(other.to_string()))),
            }
        }
    };
}

#[cfg(any(feature = "http-inbound", feature = "socks5-inbound"))]
impl_protocol_error_map!(map_proto_error, plumbd_proto::ProtoError);
impl_protocol_error_map!(map_dns_error, DnsError);
#[cfg(any(feature = "ss2022-inbound", feature = "ss2022-outbound"))]
impl_protocol_error_map!(map_ss2022_error, Ss2022Error);
#[cfg(any(feature = "anytls-inbound", feature = "anytls-outbound"))]
impl_protocol_error_map!(map_anytls_error, AnyTlsError);
#[cfg(any(feature = "hysteria2-inbound", feature = "hysteria2-outbound"))]
impl_protocol_error_map!(map_hysteria2_error, Hysteria2Error);

impl EngineInner {
    async fn connect_tcp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<BoxStream> {
        let acquired = self.graph.acquire_outbound(target, ctx)?;
        let caller_link = link_cancel(ctx, acquired.cancel.clone());
        let cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());

        let stream = acquired
            .ctx
            .run(acquired.connector.connect_tcp(&acquired.ctx, destination))
            .await
            .map_err(CoreError::Cancelled)??;

        let scoped = ScopedStream::new(&acquired.ctx, stream).map_err(CoreError::Cancelled)?;
        Ok(Box::pin(OwnedBoundStream {
            stream: scoped,
            _cancel_on_drop: cancel_on_drop,
            _caller_link: caller_link,
        }) as BoxStream)
    }

    fn bound_connector(self: &Arc<Self>, id: OutboundId) -> Result<Arc<dyn Connector>> {
        let _ = self
            .graph
            .acquire_outbound(OutboundTarget::Direct(id), &self.root)?;
        Ok(Arc::new(BoundConnector {
            engine: Arc::downgrade(self),
            id,
        }))
    }

    #[cfg(any(feature = "anytls-outbound", feature = "hysteria2-outbound"))]
    fn register_pooled_outbound<C>(
        self: &Arc<Self>,
        carrier: OutboundId,
        build: impl FnOnce(Arc<dyn Connector>, Context) -> Result<C>,
        begin_drain: fn(&C),
        reset_pools: fn(&C),
    ) -> Result<OutboundId>
    where
        C: Connector + 'static,
    {
        let carrier_conn = self.bound_connector(carrier)?;
        let graceful = Graceful::new(&self.root);
        let connector = Arc::new(build(carrier_conn, graceful.work().clone())?);
        let drain_ref = connector.clone();
        let on_drain = graceful
            .admission()
            .after_cancel(move |_| begin_drain(&drain_ref));
        let reset_ref = connector.clone();
        let on_reset: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            reset_pools(&reset_ref);
        });
        let res = self.graph.register_outbound_with_graceful(
            graceful,
            connector.clone(),
            vec![ResourceId::from(carrier)],
            Some(on_drain),
            Some(on_reset),
        );
        if res.is_err() {
            begin_drain(&connector);
        }
        res
    }

    async fn with_resolver<T, F, Fut>(
        &self,
        ctx: &Context,
        resolver: DnsResolverId,
        op: F,
    ) -> Result<T>
    where
        F: FnOnce(Arc<DnsClient>, Context) -> Fut,
        Fut: std::future::Future<Output = plumbd_dns::Result<T>>,
    {
        let acquired = self.graph.acquire_resolver(resolver, ctx)?;
        let _caller_link = link_cancel(ctx, acquired.cancel.clone());
        let _cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());
        let _work = acquired.work;

        acquired
            .ctx
            .run(op(acquired.client, acquired.ctx.clone()))
            .await
            .map_err(CoreError::Cancelled)?
            .map_err(map_dns_error)
    }

    fn create_dns_resolver(self: &Arc<Self>, spec: DnsResolverSpec) -> Result<DnsResolverId> {
        let carrier_conn = self.bound_connector(spec.carrier)?;
        let uses = vec![ResourceId::from(spec.carrier)];

        let graceful = Graceful::new(&self.root);
        let client = Arc::new(
            DnsClient::new(spec.config, carrier_conn, graceful.work().clone())
                .map_err(map_dns_error)?,
        );
        self.graph.register_resolver(graceful, client, uses)
    }

    pub(crate) async fn resolve_ips(
        &self,
        ctx: &Context,
        resolver: DnsResolverId,
        host: &str,
    ) -> Result<Vec<IpAddr>> {
        self.with_resolver(ctx, resolver, |client, rctx| async move {
            client.resolve_ips(&rctx, host).await
        })
        .await
    }

    async fn exchange_dns_wire(
        &self,
        ctx: &Context,
        resolver: DnsResolverId,
        wire: &[u8],
    ) -> Result<Vec<u8>> {
        self.with_resolver(ctx, resolver, |client, rctx| async move {
            client.exchange_wire(&rctx, wire).await
        })
        .await
    }

    pub(crate) async fn exchange_dns_message(
        &self,
        ctx: &Context,
        resolver: DnsResolverId,
        query: plumbd_dns::Message,
    ) -> Result<plumbd_dns::Message> {
        self.with_resolver(ctx, resolver, |client, rctx| async move {
            client.exchange_message(&rctx, query).await
        })
        .await
    }

    fn create_outbound(self: &Arc<Self>, spec: OutboundSpec) -> Result<OutboundId> {
        match spec {
            OutboundSpec::System { hints, dns } => {
                let mut uses = Vec::new();
                let resolver_ref = if let Some(resolver_id) = dns {
                    let _ = self.graph.acquire_resolver(resolver_id, &self.root)?;
                    uses.push(ResourceId::from(resolver_id));
                    Some((Arc::downgrade(self), resolver_id))
                } else {
                    None
                };
                let connector: Arc<dyn Connector> = Arc::new(system::SystemOutbound::new(
                    self.platform.clone(),
                    hints,
                    resolver_ref,
                ));
                self.graph.register_outbound(&self.root, connector, uses)
            }
            #[cfg(feature = "http-outbound")]
            OutboundSpec::Http {
                server,
                credentials,
                carrier,
            } => {
                let carrier_conn = self.bound_connector(carrier)?;
                let connector: Arc<dyn Connector> =
                    Arc::new(HttpConnector::new(server, credentials, carrier_conn));
                self.graph
                    .register_outbound(&self.root, connector, vec![ResourceId::from(carrier)])
            }
            #[cfg(feature = "socks5-outbound")]
            OutboundSpec::Socks5 {
                server,
                credentials,
                carrier,
            } => {
                let carrier_conn = self.bound_connector(carrier)?;
                let connector: Arc<dyn Connector> =
                    Arc::new(Socks5Connector::new(server, credentials, carrier_conn));
                self.graph
                    .register_outbound(&self.root, connector, vec![ResourceId::from(carrier)])
            }
            #[cfg(feature = "ss2022-outbound")]
            OutboundSpec::Shadowsocks2022 {
                server,
                method,
                password,
                carrier,
            } => {
                let carrier_conn = self.bound_connector(carrier)?;
                let connector: Arc<dyn Connector> = Arc::new(
                    Ss2022Connector::new(server, method, &password, carrier_conn)
                        .map_err(map_ss2022_error)?,
                );
                self.graph
                    .register_outbound(&self.root, connector, vec![ResourceId::from(carrier)])
            }
            #[cfg(feature = "anytls-outbound")]
            OutboundSpec::AnyTls { config, carrier } => self.register_pooled_outbound(
                carrier,
                |carrier_conn, work_ctx| {
                    AnyTlsConnector::new(config, carrier_conn, work_ctx).map_err(map_anytls_error)
                },
                AnyTlsConnector::begin_drain,
                AnyTlsConnector::reset_pools,
            ),
            #[cfg(feature = "hysteria2-outbound")]
            OutboundSpec::Hysteria2 { config, carrier } => self.register_pooled_outbound(
                carrier,
                |carrier_conn, work_ctx| {
                    Hysteria2Connector::new(config, carrier_conn, work_ctx)
                        .map_err(map_hysteria2_error)
                },
                Hysteria2Connector::begin_drain,
                Hysteria2Connector::reset_pools,
            ),
            OutboundSpec::Custom { connector, uses } => {
                let dep_rids = uses.into_iter().map(ResourceId::from).collect();
                self.graph
                    .register_outbound(&self.root, connector, dep_rids)
            }
        }
    }

    async fn create_inbound(
        self: &Arc<Self>,
        spec: InboundSpec,
    ) -> Result<(InboundId, InboundAddress)> {
        match spec {
            InboundSpec::Direct {
                listen,
                destination,
                udp,
                udp_idle_timeout,
            } => {
                direct::spawn_direct_inbound(self, listen, destination, udp, udp_idle_timeout).await
            }
            InboundSpec::Tun { config } => tun::spawn_tun_inbound(self, config).await,
            InboundSpec::CustomTun { tun } => tun::spawn_custom_tun_inbound(self, tun).await,
            #[cfg(feature = "http-inbound")]
            InboundSpec::Http {
                listen,
                credentials,
            } => proto::spawn_http_inbound(self, listen, credentials).await,
            #[cfg(feature = "socks5-inbound")]
            InboundSpec::Socks5 {
                listen,
                credentials,
                udp_idle_timeout,
            } => proto::spawn_socks5_inbound(self, listen, credentials, udp_idle_timeout).await,
            InboundSpec::Dns {
                listen,
                udp,
                tcp,
                resolver,
            } => proto::spawn_dns_inbound(self, listen, udp, tcp, resolver).await,
            #[cfg(feature = "ss2022-inbound")]
            InboundSpec::Shadowsocks2022 { listen, config } => {
                proto::spawn_ss2022_inbound(self, listen, config).await
            }
            #[cfg(feature = "anytls-inbound")]
            InboundSpec::AnyTls { listen, config } => {
                proto::spawn_anytls_inbound(self, listen, config).await
            }
            #[cfg(feature = "hysteria2-inbound")]
            InboundSpec::Hysteria2 { listen, config } => {
                proto::spawn_hysteria2_inbound(self, listen, config).await
            }
        }
    }

    async fn sniff_session(
        &self,
        caller_ctx: &Context,
        session_id: SessionId,
        config: &SniffConfig,
    ) -> Result<Option<SniffInfo>> {
        let slot = self
            .pending_sniff
            .lock()
            .get(&session_id)
            .cloned()
            .ok_or_else(|| {
                EngineError::NotFound(format!("session {session_id} is not awaiting routing"))
            })?;
        let (sniff_ctx, sniff_cancel) = slot.session_ctx.child();
        let _caller_link = link_cancel(caller_ctx, sniff_cancel.clone());
        let _cancel_on_drop = cancel_on_drop_guard(sniff_cancel);

        let mut guard = sniff_ctx
            .run(slot.transport.lock())
            .await
            .map_err(CoreError::Cancelled)?;
        let transport = guard.take().ok_or(EngineError::Closed)?;

        match transport {
            PendingTransport::Tcp(stream) => match sniff::tcp(&sniff_ctx, config, stream).await {
                Ok((info, replayed)) => {
                    *guard = Some(PendingTransport::Tcp(replayed));
                    if let Some(cause) = sniff_ctx.cause() {
                        return Err(EngineError::Core(CoreError::Cancelled(cause)));
                    }
                    Ok(info)
                }
                Err(error) => Err(EngineError::Core(CoreError::Io(error))),
            },
            PendingTransport::Udp(mut flow) => {
                let info = sniff::udp(&sniff_ctx, config, &mut flow).await;
                *guard = Some(PendingTransport::Udp(flow));
                if let Some(cause) = sniff_ctx.cause() {
                    return Err(EngineError::Core(CoreError::Cancelled(cause)));
                }
                Ok(info)
            }
        }
    }

    /// Admit, route, and acquire an outbound lease for a TCP or UDP session.
    /// Encapsulates session registration, sniff-slot lifetime, outbound cancel
    /// linking, work-guard tracking, and per-route DNS resolver override in a
    /// single drop-ordered [`RoutedSession`] value.
    async fn admit_and_route_session(
        self: &Arc<Self>,
        info: SessionInfo,
        session_ctx: Context,
        session_cancel: CancelHandle,
        transport: PendingTransport,
    ) -> Option<RoutedSession> {
        let session_id = info.id;
        let original_destination = info.destination.clone();
        let session_cancel_on_drop = session_cancel
            .clone()
            .cancel_on_drop(CancelCause::Cancelled);
        let counters = TrafficCounters::new();

        let registration = self
            .sessions
            .register(&info, counters.clone(), session_cancel);

        let sniff_slot = Arc::new(PendingSniffSlot {
            session_ctx: session_ctx.clone(),
            transport: tokio::sync::Mutex::new(Some(transport)),
        });
        self.pending_sniff
            .lock()
            .insert(session_id, sniff_slot.clone());
        let sniff_guard = PendingSniffGuard {
            map: &self.pending_sniff,
            session_id,
        };

        let decision = match self.call_route(&session_ctx, info).await {
            Ok(decision) => decision,
            Err(error) => {
                tracing::debug!(%error, "route failed");
                return None;
            }
        };
        drop(sniff_guard);

        let (outbound_target, target, dns_override) = match decision {
            RouteDecision::Reject => {
                tracing::debug!("session rejected by policy");
                return None;
            }
            RouteDecision::Forward {
                outbound,
                destination: override_dest,
                dns,
            } => (outbound, override_dest.unwrap_or(original_destination), dns),
        };

        let transport = {
            let Ok(mut guard) = session_ctx.run(sniff_slot.transport.lock()).await else {
                return None;
            };
            guard.take()?
        };

        let acquired = match self.graph.acquire_outbound(outbound_target, &session_ctx) {
            Ok(acquired) => acquired,
            Err(error) => {
                tracing::debug!(%error, "outbound acquire failed");
                return None;
            }
        };
        registration.set_routed(acquired.id, target.clone());

        let session_link = link_cancel(&session_ctx, acquired.cancel.clone());
        let out_cancel_on_drop = cancel_on_drop_guard(acquired.cancel);
        let dial_ctx = if let Some(resolver_id) = dns_override {
            acquired.ctx.with_dns_resolver(Arc::new(BoundResolver {
                engine: Arc::downgrade(self),
                id: resolver_id,
            }))
        } else {
            acquired.ctx.clone()
        };

        Some(RoutedSession {
            transport,
            target,
            counters,
            outbound: SessionOutboundLease {
                connector: acquired.connector,
                relay_ctx: acquired.ctx,
                dial_ctx,
                _session_link: session_link,
                _cancel_on_drop: out_cancel_on_drop,
                _work: acquired.work,
            },
            _registration: registration,
            _session_cancel_on_drop: session_cancel_on_drop,
        })
    }

    pub(crate) async fn handle_tcp_session(
        self: &Arc<Self>,
        inbound_id: InboundId,
        inbound_work: &Context,
        source: SocketAddr,
        destination: Endpoint,
        inbound_stream: BoxStream,
    ) {
        let (session_ctx, session_cancel) = inbound_work.child();
        self.handle_tcp_session_scoped(
            inbound_id,
            session_ctx,
            session_cancel,
            source,
            destination,
            inbound_stream,
        )
        .await;
    }

    pub(crate) async fn handle_tcp_session_scoped(
        self: &Arc<Self>,
        inbound_id: InboundId,
        session_ctx: Context,
        session_cancel: CancelHandle,
        source: SocketAddr,
        destination: Endpoint,
        inbound_stream: BoxStream,
    ) {
        let session_id = self.sessions.next_id();
        let span = tracing::debug_span!(
            "session",
            session_id = session_id.get(),
            inbound_id = inbound_id.get(),
            protocol = "tcp",
            %source,
            %destination,
        );

        async move {
            let info = SessionInfo {
                id: session_id,
                inbound: inbound_id,
                source,
                protocol: TransportProtocol::Tcp,
                destination,
            };
            let Some(routed) = self
                .admit_and_route_session(
                    info,
                    session_ctx,
                    session_cancel,
                    PendingTransport::Tcp(inbound_stream),
                )
                .await
            else {
                return;
            };
            let PendingTransport::Tcp(inbound_stream) = routed.transport else {
                debug_assert!(false, "TCP session returned non-TCP pending transport");
                return;
            };

            let outbound_stream = match routed
                .outbound
                .dial_ctx
                .run(
                    routed
                        .outbound
                        .connector
                        .connect_tcp(&routed.outbound.dial_ctx, &routed.target),
                )
                .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "outbound tcp dial failed");
                    return;
                }
                Err(cause) => {
                    tracing::debug!(%cause, "outbound tcp dial cancelled");
                    return;
                }
            };

            if let Err(error) = relay_tcp_boxed(
                &routed.outbound.relay_ctx,
                inbound_stream,
                outbound_stream,
                &routed.counters,
            )
            .await
                && !error.is_closed_or_cancelled()
            {
                tracing::debug!(%error, "tcp relay ended with error");
            }
        }
        .instrument(span)
        .await;
    }

    pub(crate) async fn handle_udp_flow_session(
        self: &Arc<Self>,
        inbound_id: InboundId,
        inbound_work: &Context,
        source: SocketAddr,
        destination: Endpoint,
        inbound_flow: UdpFlow,
    ) {
        let (session_ctx, session_cancel) = inbound_work.child();
        self.handle_udp_flow_session_scoped(
            inbound_id,
            session_ctx,
            session_cancel,
            source,
            destination,
            inbound_flow,
        )
        .await;
    }

    pub(crate) async fn handle_udp_flow_session_scoped(
        self: &Arc<Self>,
        inbound_id: InboundId,
        session_ctx: Context,
        session_cancel: CancelHandle,
        source: SocketAddr,
        destination: Endpoint,
        inbound_flow: UdpFlow,
    ) {
        let session_id = self.sessions.next_id();
        let span = tracing::debug_span!(
            "session",
            session_id = session_id.get(),
            inbound_id = inbound_id.get(),
            protocol = "udp",
            %source,
            %destination,
        );

        async move {
            let info = SessionInfo {
                id: session_id,
                inbound: inbound_id,
                source,
                protocol: TransportProtocol::Udp,
                destination,
            };
            let Some(routed) = self
                .admit_and_route_session(
                    info,
                    session_ctx,
                    session_cancel,
                    PendingTransport::Udp(inbound_flow),
                )
                .await
            else {
                return;
            };
            let PendingTransport::Udp(inbound_flow) = routed.transport else {
                debug_assert!(false, "UDP session returned non-UDP pending transport");
                return;
            };

            let outbound_flow = match routed
                .outbound
                .dial_ctx
                .run(
                    routed
                        .outbound
                        .connector
                        .connect_udp_flow(&routed.outbound.dial_ctx, &routed.target),
                )
                .await
            {
                Ok(Ok(flow)) => flow,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "outbound udp flow failed");
                    return;
                }
                Err(cause) => {
                    tracing::debug!(%cause, "outbound udp flow cancelled");
                    return;
                }
            };

            if let Err(error) = relay_udp_flow(
                &routed.outbound.relay_ctx,
                inbound_flow,
                outbound_flow,
                &routed.counters,
            )
            .await
                && !error.is_closed_or_cancelled()
            {
                tracing::debug!(%error, "udp relay ended with error");
            }
        }
        .instrument(span)
        .await;
    }

    async fn call_route(&self, ctx: &Context, info: SessionInfo) -> Result<RouteDecision> {
        match ctx.run(self.policy.route(ctx, info)).await {
            Ok(result) => result,
            Err(cause) => Err(EngineError::Core(CoreError::Cancelled(cause))),
        }
    }

    async fn shutdown(
        self: &Arc<Self>,
        timeout: Option<Duration>,
        immediate_abort: bool,
    ) -> ShutdownOutcome {
        self.graph.stop_accepting();
        if immediate_abort {
            self.phase.send_if_modified(|p| {
                if *p != EnginePhase::Stopped && *p != EnginePhase::Aborting {
                    *p = EnginePhase::Aborting;
                    true
                } else {
                    false
                }
            });
        } else {
            self.phase.send_if_modified(|p| {
                if *p == EnginePhase::Running {
                    *p = EnginePhase::Draining;
                    true
                } else {
                    false
                }
            });
        }

        let drain_engine = self.clone();
        let abort_engine = self.clone();
        let complete_engine = self.clone();

        self.shutdown
            .run(
                timeout,
                immediate_abort,
                move || async move {
                    drain_engine
                        .graph
                        .drain_tier_concurrently(Tier::EntryPoint)
                        .await;
                    drain_engine.graph.clear_slots();
                    drain_engine
                        .graph
                        .drain_tier_in_dependency_order(Tier::Service)
                        .await;
                },
                move |cause| async move {
                    abort_engine.phase.send_replace(EnginePhase::Aborting);
                    abort_engine.graph.clear_slots();
                    abort_engine.root_cancel.cancel_with(cause);
                    abort_engine.root.wait().await;
                    abort_engine.graph.release_all_on_abort();
                },
                move |_| {
                    complete_engine.phase.send_replace(EnginePhase::Stopped);
                },
            )
            .await
    }
}
