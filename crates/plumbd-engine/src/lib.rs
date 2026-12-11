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
    AnyDialer, BoxFuture, BoxStream, CancelCause, CancelHandle, ConnLease, Context, CoreError,
    DomainEndpoint, Endpoint, Graceful, PlatformHost, ResolveStream, Resolver, ShutdownController,
    ShutdownOutcome, TcpConn, TcpDialer, TrafficCounters, TransportProtocol, UdpConn, UdpDialer,
    UdpFlow, relay_tcp_boxed, relay_udp_flow,
};
use plumbd_dns::{DnsClient, DnsError};
#[cfg(feature = "hysteria2-outbound")]
use plumbd_hysteria2::Hysteria2Connector;
#[cfg(any(feature = "hysteria2-inbound", feature = "hysteria2-outbound"))]
use plumbd_hysteria2::Hysteria2Error;
use plumbd_proto::happy_eyeballs::ResolveDialer;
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
    num::NonZeroU64,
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
    },
    Reject,
}

impl RouteDecision {
    /// Forward a session through `outbound` without overriding destination.
    pub fn forward(outbound: OutboundTarget) -> Self {
        Self::Forward {
            outbound,
            destination: None,
        }
    }
}

enum PendingTransport {
    Tcp(BoxStream),
    Udp(UdpFlow),
}

struct PendingSniffSlot {
    route_ctx: Context,
    transport: tokio::sync::Mutex<Option<PendingTransport>>,
}

struct PendingSniffGuard<'a> {
    map: &'a Mutex<AHashMap<SessionId, Arc<PendingSniffSlot>>>,
    session_id: SessionId,
    route_cancel: CancelHandle,
}

impl Drop for PendingSniffGuard<'_> {
    fn drop(&mut self) {
        self.map.lock().remove(&self.session_id);
        self.route_cancel.cancel();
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

    /// Return a resource-bound [`AnyDialer`] for an immutable outbound `id`.
    /// Holds only a weak engine reference (so composing carriers never creates
    /// a reference cycle) and checks live admission and tracking on every dial.
    pub fn outbound_dialer(&self, id: OutboundId) -> Result<Arc<dyn AnyDialer>> {
        Ok(Arc::new(self.inner.bound_outbound(id)?))
    }

    /// Return a resource-bound [`Resolver`] for an immutable DNS resolver `id`.
    pub fn resolver(&self, id: DnsResolverId) -> Result<Arc<dyn Resolver>> {
        self.inner.bound_resolver(id)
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

    /// Dial a lazy [`TcpConn`] directly through `target` (a concrete outbound
    /// or a mutable slot), bound to the resolved outbound's lifecycle.
    pub async fn dial_tcp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<TcpConn> {
        self.inner.dial_tcp_via(ctx, target, destination).await
    }

    /// Dial a lazy [`UdpConn`] directly through `target` (a concrete outbound
    /// or a mutable slot), bound to the resolved outbound's lifecycle.
    pub async fn dial_udp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<UdpConn> {
        self.inner.dial_udp_via(ctx, target, destination).await
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.inner.graph.stop_accepting();
        self.inner.root_cancel.cancel_with(CancelCause::Aborted);
    }
}

#[derive(Clone, Copy)]
struct DialerCaps {
    ip_tcp: bool,
    ip_udp: bool,
    domain_tcp: bool,
    domain_udp: bool,
}

impl DialerCaps {
    fn from_dialer(dialer: &dyn AnyDialer) -> Self {
        Self {
            ip_tcp: dialer.as_ip_tcp().is_some(),
            ip_udp: dialer.as_ip_udp().is_some(),
            domain_tcp: dialer.as_domain_tcp().is_some(),
            domain_udp: dialer.as_domain_udp().is_some(),
        }
    }
}

/// Resource-bound dialer returned by [`Engine::outbound_dialer`] and passed as
/// a strongly-typed generic carrier into chained outbounds.
#[derive(Clone)]
struct BoundOutbound {
    engine: Weak<EngineInner>,
    id: OutboundId,
    caps: DialerCaps,
}

impl BoundOutbound {
    fn map_err(err: EngineError) -> CoreError {
        match err {
            EngineError::Core(c) => c,
            _ => CoreError::Closed,
        }
    }
}

impl TcpDialer<Endpoint> for BoundOutbound {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(CoreError::Closed)?;
            engine
                .dial_tcp_via(ctx, OutboundTarget::Direct(self.id), target)
                .await
                .map_err(Self::map_err)
        })
    }
}

impl TcpDialer<SocketAddr> for BoundOutbound {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        Box::pin(async move { self.dial_tcp(ctx, &Endpoint::Ip(addr)).await })
    }
}

impl TcpDialer<DomainEndpoint> for BoundOutbound {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a DomainEndpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        let ep: Endpoint = target.clone().into();
        Box::pin(async move { self.dial_tcp(ctx, &ep).await })
    }
}

impl UdpDialer<Endpoint> for BoundOutbound {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(CoreError::Closed)?;
            engine
                .dial_udp_via(ctx, OutboundTarget::Direct(self.id), target)
                .await
                .map_err(Self::map_err)
        })
    }
}

impl UdpDialer<SocketAddr> for BoundOutbound {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        Box::pin(async move { self.dial_udp(ctx, &Endpoint::Ip(addr)).await })
    }
}

impl UdpDialer<DomainEndpoint> for BoundOutbound {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a DomainEndpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        let ep: Endpoint = target.clone().into();
        Box::pin(async move { self.dial_udp(ctx, &ep).await })
    }
}

impl AnyDialer for BoundOutbound {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        self.caps
            .ip_tcp
            .then_some(self as &dyn TcpDialer<SocketAddr>)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        self.caps
            .ip_udp
            .then_some(self as &dyn UdpDialer<SocketAddr>)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        self.caps
            .domain_tcp
            .then_some(self as &dyn TcpDialer<DomainEndpoint>)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        self.caps
            .domain_udp
            .then_some(self as &dyn UdpDialer<DomainEndpoint>)
    }
}

/// Resource-bound [`Resolver`] returned by [`Engine::resolver`].
struct BoundResolver {
    engine: Weak<EngineInner>,
    id: DnsResolverId,
}

impl Resolver for BoundResolver {
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        let Some(engine) = self.engine.upgrade() else {
            return ResolveStream::from_error("engine is stopped");
        };
        let acquired = match engine.graph.acquire_resolver(self.id, ctx) {
            Ok(acquired) => acquired,
            Err(err) => return ResolveStream::from_error(err.to_string()),
        };
        let caller_link = link_cancel(ctx, acquired.cancel.clone());
        let cancel_on_drop = cancel_on_drop_guard(acquired.cancel);
        if let Some(cause) = acquired.ctx.cause() {
            return ResolveStream::from_error(cause.to_string());
        }
        let stream = acquired.client.resolve(&acquired.ctx, host);
        drop(acquired.work);
        stream
            .with_drop_guard(caller_link)
            .with_drop_guard(cancel_on_drop)
    }
}

/// Fully admitted and routed session ready for outbound dialing and relaying.
///
/// Connection lifetime tracking lives on the dialed [`TcpConn`] / [`UdpConn`]
/// lease, which drops before `_registration` unregisters the session and
/// cancels its inbound context.
struct RoutedSession {
    transport: PendingTransport,
    outbound_target: OutboundTarget,
    target: Endpoint,
    counters: Arc<TrafficCounters>,
    session_ctx: Context,
    registration: sessions::SessionGuard,
    _session_cancel_on_drop: plumbd_core::context::CancelOnDrop,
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
    async fn dial_tcp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<TcpConn> {
        let acquired = self.graph.acquire_outbound(target, ctx)?;
        let cancel_on_drop = cancel_on_drop_guard(acquired.cancel);
        let conn = acquired
            .ctx
            .run(acquired.dialer.dial_tcp(&acquired.ctx, destination))
            .await
            .map_err(CoreError::Cancelled)??;
        let lease = ConnLease::from_parts(
            acquired.ctx,
            cancel_on_drop,
            acquired.work,
            Some(acquired.caller_link),
        );
        Ok(conn
            .with_lease(lease)
            .with_resource_id(acquired.id.get())
            .with_target(destination.clone()))
    }

    async fn dial_udp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<UdpConn> {
        let acquired = self.graph.acquire_outbound(target, ctx)?;
        let cancel_on_drop = cancel_on_drop_guard(acquired.cancel);
        let conn = acquired
            .ctx
            .run(acquired.dialer.dial_udp(&acquired.ctx, destination))
            .await
            .map_err(CoreError::Cancelled)??;
        let lease = ConnLease::from_parts(
            acquired.ctx,
            cancel_on_drop,
            acquired.work,
            Some(acquired.caller_link),
        );
        Ok(conn
            .with_lease(lease)
            .with_resource_id(acquired.id.get())
            .with_target(destination.clone()))
    }

    fn bound_outbound(self: &Arc<Self>, id: OutboundId) -> Result<BoundOutbound> {
        let acquired = self
            .graph
            .acquire_outbound(OutboundTarget::Direct(id), &self.root)?;
        let caps = DialerCaps::from_dialer(acquired.dialer.as_ref());
        drop(acquired);

        Ok(BoundOutbound {
            engine: Arc::downgrade(self),
            id,
            caps,
        })
    }

    fn bound_resolver(self: &Arc<Self>, id: DnsResolverId) -> Result<Arc<dyn Resolver>> {
        let _ = self.graph.acquire_resolver(id, &self.root)?;
        Ok(Arc::new(BoundResolver {
            engine: Arc::downgrade(self),
            id,
        }))
    }

    #[cfg(any(feature = "anytls-outbound", feature = "hysteria2-outbound"))]
    fn register_pooled_outbound<C>(
        self: &Arc<Self>,
        carrier: OutboundId,
        build: impl FnOnce(Context) -> Result<C>,
        begin_drain: fn(&C),
        reset_pools: fn(&C),
    ) -> Result<OutboundId>
    where
        C: AnyDialer,
    {
        let graceful = Graceful::new(&self.root);
        let connector = Arc::new(build(graceful.work().clone())?);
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
            connector.clone() as Arc<dyn AnyDialer>,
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
        let carrier_dialer: Arc<dyn AnyDialer> = Arc::new(self.bound_outbound(spec.carrier)?);
        let uses = vec![ResourceId::from(spec.carrier)];

        let graceful = Graceful::new(&self.root);
        let client = Arc::new(
            DnsClient::new(spec.config, carrier_dialer, graceful.work().clone())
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
            OutboundSpec::System { hints } => {
                let system: Arc<dyn AnyDialer> =
                    Arc::new(system::SystemOutbound::new(self.platform.clone(), hints));
                self.graph.register_outbound(&self.root, system, Vec::new())
            }
            OutboundSpec::Resolve { resolver, carrier } => {
                let bound_resolver = self.bound_resolver(resolver)?;
                let bound = self.bound_outbound(carrier)?;
                let dialer: Arc<dyn AnyDialer> = match (bound.caps.ip_tcp, bound.caps.ip_udp) {
                    (true, true) => Arc::new(ResolveDialer::new(bound_resolver, bound)),
                    (true, false) => Arc::new(ResolveDialer::tcp_only(bound_resolver, bound)),
                    (false, true) => Arc::new(ResolveDialer::udp_only(bound_resolver, bound)),
                    (false, false) => {
                        return Err(EngineError::InvalidConfig(
                            "resolve outbound carrier must support IP TCP or IP UDP dialing".into(),
                        ));
                    }
                };
                self.graph.register_outbound(
                    &self.root,
                    dialer,
                    vec![ResourceId::from(resolver), ResourceId::from(carrier)],
                )
            }
            #[cfg(feature = "http-outbound")]
            OutboundSpec::Http {
                server,
                credentials,
                carrier,
            } => {
                let bound = self.bound_outbound(carrier)?;
                (&bound as &dyn AnyDialer).require_tcp(&server)?;
                let dialer: Arc<dyn AnyDialer> =
                    Arc::new(HttpConnector::new(server, bound, credentials));
                self.graph
                    .register_outbound(&self.root, dialer, vec![ResourceId::from(carrier)])
            }
            #[cfg(feature = "socks5-outbound")]
            OutboundSpec::Socks5 {
                server,
                credentials,
                carrier,
            } => {
                let bound = self.bound_outbound(carrier)?;
                (&bound as &dyn AnyDialer).require_tcp(&server)?;
                let has_udp = bound.caps.ip_udp;
                let dialer: Arc<dyn AnyDialer> = if has_udp {
                    Arc::new(Socks5Connector::with_endpoint_udp(
                        server,
                        credentials,
                        bound.clone(),
                        bound,
                    ))
                } else {
                    Arc::new(Socks5Connector::tcp_only(server, credentials, bound))
                };
                self.graph
                    .register_outbound(&self.root, dialer, vec![ResourceId::from(carrier)])
            }
            #[cfg(feature = "ss2022-outbound")]
            OutboundSpec::Shadowsocks2022 {
                server,
                method,
                password,
                carrier,
            } => {
                let bound = self.bound_outbound(carrier)?;
                let any_bound: &dyn AnyDialer = &bound;
                let dialer: Arc<dyn AnyDialer> = match (
                    any_bound.require_tcp(&server),
                    any_bound.require_udp(&server),
                ) {
                    (Ok(()), Ok(())) => Arc::new(
                        Ss2022Connector::new(server, method, &password, bound)
                            .map_err(map_ss2022_error)?,
                    ),
                    (Ok(()), Err(_)) => Arc::new(
                        Ss2022Connector::tcp_only(server, method, &password, bound)
                            .map_err(map_ss2022_error)?,
                    ),
                    (Err(_), Ok(())) => Arc::new(
                        Ss2022Connector::udp_only(server, method, &password, bound)
                            .map_err(map_ss2022_error)?,
                    ),
                    (Err(err), Err(_)) => return Err(EngineError::Core(err)),
                };
                self.graph
                    .register_outbound(&self.root, dialer, vec![ResourceId::from(carrier)])
            }
            #[cfg(feature = "anytls-outbound")]
            OutboundSpec::AnyTls { config, carrier } => {
                let bound = self.bound_outbound(carrier)?;
                (&bound as &dyn AnyDialer).require_tcp(&config.server)?;
                self.register_pooled_outbound(
                    carrier,
                    |work_ctx| {
                        AnyTlsConnector::new(config, bound, work_ctx).map_err(map_anytls_error)
                    },
                    AnyTlsConnector::begin_drain,
                    AnyTlsConnector::reset_pools,
                )
            }
            #[cfg(feature = "hysteria2-outbound")]
            OutboundSpec::Hysteria2 { config, carrier } => {
                let bound = self.bound_outbound(carrier)?;
                (&bound as &dyn AnyDialer).require_udp(&config.server)?;
                self.register_pooled_outbound(
                    carrier,
                    |work_ctx| {
                        Hysteria2Connector::new(config, bound, work_ctx)
                            .map_err(map_hysteria2_error)
                    },
                    Hysteria2Connector::begin_drain,
                    Hysteria2Connector::reset_pools,
                )
            }
            OutboundSpec::Custom { dialer, uses } => {
                if !dialer.has_any() {
                    return Err(EngineError::InvalidConfig(
                        "custom outbound must expose at least one dialing capability".into(),
                    ));
                }
                let dep_rids = uses.into_iter().map(ResourceId::from).collect();
                self.graph.register_outbound(&self.root, dialer, dep_rids)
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
        let (sniff_ctx, sniff_cancel) = slot.route_ctx.child();
        let _caller_link = link_cancel(caller_ctx, sniff_cancel.clone());
        let _cancel_on_drop = cancel_on_drop_guard(sniff_cancel);

        let mut guard = sniff_ctx
            .run(slot.transport.lock())
            .await
            .map_err(CoreError::Cancelled)?;

        match guard.as_mut().ok_or(EngineError::Closed)? {
            PendingTransport::Tcp(_) => {
                // Keep restoration strictly synchronous via Drop so cancelling
                // `sniff_session` mid-flight never drops the session's TCP stream.
                struct RestoreTcp<'a> {
                    transport: &'a mut Option<PendingTransport>,
                    stream: Option<BoxStream>,
                }
                impl Drop for RestoreTcp<'_> {
                    fn drop(&mut self) {
                        if let Some(stream) = self.stream.take() {
                            *self.transport = Some(PendingTransport::Tcp(stream));
                        }
                    }
                }
                let Some(PendingTransport::Tcp(stream)) = guard.take() else {
                    unreachable!("matched PendingTransport::Tcp");
                };
                let mut restore = RestoreTcp {
                    transport: &mut guard,
                    stream: Some(stream),
                };
                let res = sniff::tcp(&sniff_ctx, config, &mut restore.stream).await;
                drop(restore);
                match res {
                    Ok(info) => {
                        if let Some(cause) = sniff_ctx.cause() {
                            return Err(EngineError::Core(CoreError::Cancelled(cause)));
                        }
                        Ok(info)
                    }
                    Err(error) => Err(EngineError::Core(CoreError::Io(error))),
                }
            }
            PendingTransport::Udp(flow) => {
                let info = sniff::udp(&sniff_ctx, config, flow).await;
                if let Some(cause) = sniff_ctx.cause() {
                    return Err(EngineError::Core(CoreError::Cancelled(cause)));
                }
                Ok(info)
            }
        }
    }

    /// Admit, route, and acquire an outbound lease for a TCP or UDP session.
    /// Encapsulates session registration, sniff-slot lifetime, outbound cancel
    /// linking, and work-guard tracking in a single drop-ordered [`RoutedSession`]
    /// value.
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

        let (route_ctx, route_cancel) = session_ctx.child();
        let sniff_slot = Arc::new(PendingSniffSlot {
            route_ctx: route_ctx.clone(),
            transport: tokio::sync::Mutex::new(Some(transport)),
        });
        self.pending_sniff
            .lock()
            .insert(session_id, sniff_slot.clone());
        let sniff_guard = PendingSniffGuard {
            map: &self.pending_sniff,
            session_id,
            route_cancel,
        };

        let decision = match self.call_route(&route_ctx, info).await {
            Ok(decision) => decision,
            Err(error) => {
                tracing::debug!(%error, "route failed");
                return None;
            }
        };
        drop(sniff_guard);

        let (outbound_target, target) = match decision {
            RouteDecision::Reject => {
                tracing::debug!("session rejected by policy");
                return None;
            }
            RouteDecision::Forward {
                outbound,
                destination: override_dest,
            } => (outbound, override_dest.unwrap_or(original_destination)),
        };

        let transport = {
            let Ok(mut guard) = session_ctx.run(sniff_slot.transport.lock()).await else {
                return None;
            };
            guard.take()?
        };

        Some(RoutedSession {
            transport,
            outbound_target,
            target,
            counters,
            session_ctx,
            registration,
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

            let conn = match self
                .dial_tcp_via(&routed.session_ctx, routed.outbound_target, &routed.target)
                .await
            {
                Ok(conn) => conn,
                Err(error) => {
                    tracing::debug!(%error, "outbound tcp dial failed");
                    return;
                }
            };
            if let Some(raw_id) = conn.resource_id().and_then(NonZeroU64::new) {
                routed
                    .registration
                    .set_routed(OutboundId::from_raw(raw_id), routed.target.clone());
            }

            let (relay_ctx, relay_cancel) = routed.session_ctx.child();
            let _outbound_cancel_link = conn
                .lease_ctx()
                .map(|ctx| link_cancel(ctx, relay_cancel.clone()));
            let _relay_cancel_on_drop = cancel_on_drop_guard(relay_cancel);

            let outbound_stream = match conn.into_datapath(&routed.session_ctx).await {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::debug!(%error, "outbound tcp establish failed");
                    return;
                }
            };

            if let Err(error) = relay_tcp_boxed(
                &relay_ctx,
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

            let conn = match self
                .dial_udp_via(&routed.session_ctx, routed.outbound_target, &routed.target)
                .await
            {
                Ok(conn) => conn,
                Err(error) => {
                    tracing::debug!(%error, "outbound udp dial failed");
                    return;
                }
            };
            if let Some(raw_id) = conn.resource_id().and_then(NonZeroU64::new) {
                routed
                    .registration
                    .set_routed(OutboundId::from_raw(raw_id), routed.target.clone());
            }

            let (relay_ctx, relay_cancel) = routed.session_ctx.child();
            let _outbound_cancel_link = conn
                .lease_ctx()
                .map(|ctx| link_cancel(ctx, relay_cancel.clone()));
            let _relay_cancel_on_drop = cancel_on_drop_guard(relay_cancel);

            let outbound_flow = match conn.into_datapath(&routed.session_ctx).await {
                Ok(flow) => flow,
                Err(error) => {
                    tracing::debug!(%error, "outbound udp establish failed");
                    return;
                }
            };

            if let Err(error) =
                relay_udp_flow(&relay_ctx, inbound_flow, outbound_flow, &routed.counters).await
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
