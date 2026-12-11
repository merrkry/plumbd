//! Pure Rust datapath kernel (`Engine`): owns active network resources,
//! acyclic carrier dependencies, make-before-break outbound slots, session
//! tracking, and explicit `drain`/`abort` lifecycle.

mod direct;
mod dispatch;
mod handler;
mod proto;
mod resources;
mod sessions;
mod system;
mod tun;
#[cfg(target_os = "linux")]
mod udp_batch;

pub use handler::{
    Forward, HandlerBinding, Handlers, Outcome, TcpHandler, TcpSession, UdpHandler, UdpSession,
};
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
    DnsHandlerId, DnsResolverId, DnsResolverSpec, DnsTarget, HandlerId, InboundAddress, InboundId,
    InboundSpec, OutboundId, OutboundSpec, OutboundTarget, ResourceId, SlotId,
};
pub use sessions::{EngineEvent, SessionId, SessionSnapshot};

#[cfg(feature = "anytls-outbound")]
use plumbd_anytls::AnyTlsConnector;
#[cfg(any(feature = "anytls-inbound", feature = "anytls-outbound"))]
use plumbd_anytls::AnyTlsError;
use plumbd_core::{
    AnyDialer, BoxFuture, CancelCause, CancelHandle, Context, CoreError, DomainEndpoint, Endpoint,
    Graceful, PlatformHost, ResolveStream, Resolver, ShutdownController, ShutdownOutcome, TcpConn,
    TcpDialer, TransportProtocol, UdpConn, UdpDialer,
};
use plumbd_dns::{DnsClient, DnsError};
#[cfg(feature = "hysteria2-outbound")]
use plumbd_hysteria2::Hysteria2Connector;
#[cfg(any(feature = "hysteria2-inbound", feature = "hysteria2-outbound"))]
use plumbd_hysteria2::Hysteria2Error;
use plumbd_proto::happy_eyeballs::ResolveDialer;
#[cfg(feature = "http-outbound")]
use plumbd_proto::http::HttpConnector;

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

/// Owns one datapath instance and all of its active network resources.
/// Holds no behavior-affecting process-global state (thread-local buffer pools
/// and idempotent read-only caches are internal optimizations only).
pub struct Engine {
    inner: Arc<EngineInner>,
}

pub(crate) struct EngineInner {
    root: Context,
    root_cancel: CancelHandle,
    platform: Arc<dyn PlatformHost>,
    phase: watch::Sender<EnginePhase>,
    shutdown: ShutdownController,
    graph: Arc<ResourceGraph>,
    sessions: SessionRegistry,
}

impl Engine {
    pub fn new(platform: Arc<dyn PlatformHost>) -> Self {
        let (root, root_cancel) = Context::root();
        let (phase, _) = watch::channel(EnginePhase::Running);
        let inner = Arc::new(EngineInner {
            root,
            root_cancel,
            platform,
            phase,
            shutdown: ShutdownController::new(),
            graph: ResourceGraph::new(),
            sessions: SessionRegistry::new(),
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

    pub async fn create_dns_inbound(
        &self,
        listen: SocketAddr,
        udp: bool,
        tcp: bool,
        handler: DnsTarget,
    ) -> Result<(InboundId, InboundAddress)> {
        proto::spawn_dns_inbound(&self.inner, listen, udp, tcp, handler).await
    }

    pub fn create_handler(&self, handlers: Handlers, uses: Vec<ResourceId>) -> Result<HandlerId> {
        self.inner
            .graph
            .register_callback(
                &self.inner.root,
                resources::Callback::Sessions(handlers),
                uses,
            )
            .map(HandlerId::from_raw)
    }

    pub fn create_dns_handler(
        &self,
        handler: Arc<dyn plumbd_dns::DnsHandler>,
        uses: Vec<ResourceId>,
    ) -> Result<DnsHandlerId> {
        self.inner
            .graph
            .register_callback(&self.inner.root, resources::Callback::Dns(handler), uses)
            .map(DnsHandlerId::from_raw)
    }

    /// Inline handlers live with their inbound. A registered handler can be
    /// shared by several inbounds and retains its declared dependencies.
    pub async fn create_inbound(
        &self,
        spec: InboundSpec,
        binding: impl Into<HandlerBinding>,
    ) -> Result<(InboundId, InboundAddress)> {
        let (handlers, dependency) = match binding.into() {
            HandlerBinding::Inline(handlers) => (handlers, None),
            HandlerBinding::Registered(id) => {
                let (resources::Callback::Sessions(handlers), _) =
                    self.inner.graph.callback(id.into())?
                else {
                    return Err(EngineError::NotFound(format!("session handler {id}")));
                };
                (handlers, Some(id))
            }
        };
        self.inner.create_inbound(spec, handlers, dependency).await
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

    /// Return a resource-bound [`AnyDialer`] for an immutable outbound `id`.
    /// Holds only a weak engine reference (so composing carriers never creates
    /// a reference cycle) and checks live admission and tracking on every dial.
    pub fn outbound_dialer(&self, id: OutboundId) -> Result<Arc<dyn AnyDialer>> {
        Ok(Arc::new(BoundOutbound {
            scope: DialScope::Operation,
            ..self.inner.bound_outbound(id)?
        }))
    }

    /// Return a resource-bound [`Resolver`] for an immutable DNS resolver `id`.
    pub fn resolver(&self, id: DnsResolverId) -> Result<Arc<dyn Resolver>> {
        self.inner.bound_resolver(id)
    }

    /// Verify that `target` currently resolves to a live, accepting outbound.
    pub fn validate_outbound_target(&self, target: OutboundTarget) -> Result<()> {
        let acquired =
            self.inner
                .graph
                .acquire_outbound(target, &self.inner.root, DialScope::Operation)?;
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
        self.inner
            .dial_tcp_via(ctx, target, destination, DialScope::Operation)
            .await
    }

    /// Dial a lazy [`UdpConn`] directly through `target` (a concrete outbound
    /// or a mutable slot), bound to the resolved outbound's lifecycle.
    pub async fn dial_udp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<UdpConn> {
        self.inner
            .dial_udp_via(ctx, target, destination, DialScope::Operation)
            .await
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

/// A protocol's carrier belongs to its enclosing transport. A policy call
/// only bounds the dial itself and can move the result to a relay or pool.
#[derive(Clone, Copy)]
enum DialScope {
    Operation,
    Carrier,
}

/// Resource-bound dialer returned by [`Engine::outbound_dialer`] and passed as
/// a strongly-typed generic carrier into chained outbounds.
#[derive(Clone)]
struct BoundOutbound {
    engine: Weak<EngineInner>,
    id: OutboundId,
    caps: DialerCaps,
    scope: DialScope,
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
                .dial_tcp_via(ctx, OutboundTarget::Direct(self.id), target, self.scope)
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
                .dial_udp_via(ctx, OutboundTarget::Direct(self.id), target, self.scope)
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
        let stream = acquired.client.resolver().resolve(&acquired.ctx, host);
        drop(acquired.work);
        stream
            .with_drop_guard(caller_link)
            .with_drop_guard(cancel_on_drop)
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
    async fn dial_tcp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
        scope: DialScope,
    ) -> Result<TcpConn> {
        let acquired = self.graph.acquire_outbound(target, ctx, scope)?;
        let conn = acquired
            .ctx
            .run(acquired.dialer.dial_tcp(&acquired.ctx, destination))
            .await
            .map_err(CoreError::Cancelled)??;
        let id = acquired.id;
        Ok(conn
            .with_lease(acquired.into_lease()?)
            .with_resource_id(id.get())
            .with_target(destination.clone()))
    }

    async fn dial_udp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
        scope: DialScope,
    ) -> Result<UdpConn> {
        let acquired = self.graph.acquire_outbound(target, ctx, scope)?;
        let conn = acquired
            .ctx
            .run(acquired.dialer.dial_udp(&acquired.ctx, destination))
            .await
            .map_err(CoreError::Cancelled)??;
        let id = acquired.id;
        Ok(conn
            .with_lease(acquired.into_lease()?)
            .with_resource_id(id.get())
            .with_target(destination.clone()))
    }

    fn bound_outbound(self: &Arc<Self>, id: OutboundId) -> Result<BoundOutbound> {
        let acquired = self.graph.acquire_outbound(
            OutboundTarget::Direct(id),
            &self.root,
            DialScope::Operation,
        )?;
        let caps = DialerCaps::from_dialer(acquired.dialer.as_ref());
        drop(acquired);

        Ok(BoundOutbound {
            engine: Arc::downgrade(self),
            id,
            caps,
            scope: DialScope::Carrier,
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
            client.resolver().resolve_ips(&rctx, host).await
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
        handlers: Handlers,
        dependency: Option<HandlerId>,
    ) -> Result<(InboundId, InboundAddress)> {
        let needs_udp = match &spec {
            InboundSpec::Direct { udp, .. } => *udp,
            #[cfg(feature = "http-inbound")]
            InboundSpec::Http { .. } => false,
            _ => true,
        };
        if needs_udp && handlers.udp.is_none() {
            return Err(EngineError::InvalidConfig(
                "inbound requires a UDP handler".into(),
            ));
        }
        let binding = Arc::new(proto::EngineInboundHandler {
            engine: self.clone(),
            inbound_id: self.graph.alloc_inbound_id()?,
            handlers,
            dependency,
            graceful: Graceful::new(&self.root),
        });
        match spec {
            InboundSpec::Direct {
                listen,
                destination,
                udp,
                udp_idle_timeout,
            } => {
                direct::spawn_direct_inbound(&binding, listen, destination, udp, udp_idle_timeout)
                    .await
            }
            InboundSpec::Tun { config } => tun::spawn_tun_inbound(&binding, config).await,
            InboundSpec::CustomTun { tun } => tun::spawn_custom_tun_inbound(&binding, tun).await,
            #[cfg(feature = "http-inbound")]
            InboundSpec::Http {
                listen,
                credentials,
            } => proto::spawn_http_inbound(&binding, listen, credentials).await,
            #[cfg(feature = "socks5-inbound")]
            InboundSpec::Socks5 {
                listen,
                credentials,
                udp_idle_timeout,
            } => proto::spawn_socks5_inbound(&binding, listen, credentials, udp_idle_timeout).await,
            #[cfg(feature = "ss2022-inbound")]
            InboundSpec::Shadowsocks2022 { listen, config } => {
                proto::spawn_ss2022_inbound(&binding, listen, config).await
            }
            #[cfg(feature = "anytls-inbound")]
            InboundSpec::AnyTls { listen, config } => {
                proto::spawn_anytls_inbound(&binding, listen, config).await
            }
            #[cfg(feature = "hysteria2-inbound")]
            InboundSpec::Hysteria2 { listen, config } => {
                proto::spawn_hysteria2_inbound(&binding, listen, config).await
            }
        }
    }

    fn dns_handler(&self, id: DnsHandlerId) -> Result<(Arc<dyn plumbd_dns::DnsHandler>, Graceful)> {
        let (resources::Callback::Dns(handler), graceful) = self.graph.callback(id.into())? else {
            return Err(EngineError::NotFound(format!("DNS handler {id}")));
        };
        Ok((handler, graceful))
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
