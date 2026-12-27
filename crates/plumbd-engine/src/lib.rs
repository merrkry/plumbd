//! Native datapath, session tracking and resource lifecycle management.

mod dispatch;
mod events;
mod handler;
mod inbound;
mod ip;
mod raw;
mod resources;
mod sessions;
mod socket;
mod system;

pub use events::EventSubscription;
pub use handler::{
    HandlerBinding, Handlers, Outcome, Relay, TcpHandler, TcpSession, UdpHandler, UdpSession,
};
pub use inbound::Server;
pub use ip::{Attached, IpStack, IpStackBuilder};
pub use plumbd_ip::{
    Attachable, InterfaceId, IpCidr, IpInterface, IpStatistics, IpWorkerMetrics, Origin, Route,
    RouteTable, RpFilter, TableId,
};
#[cfg(feature = "tailscale")]
pub use plumbd_tailscale as tailscale;
#[cfg(feature = "wireguard")]
pub use plumbd_wireguard::{
    WireGuard, WireGuardConfig, WireGuardControl, WireGuardPeer, WireGuardPeerInfo,
};
#[cfg(feature = "tailscale")]
pub use socket::TailscaleDataPlane;
pub use socket::{TcpListener, TcpSocket, TcpUdpSockets, UdpSocket};
pub use system::System;
pub type Rule = plumbd_ip::Rule<HandlerBinding>;
pub type Routing = plumbd_ip::Routing<HandlerBinding>;
pub type IpAction = plumbd_ip::Action<HandlerBinding>;
#[cfg(feature = "anytls-outbound")]
pub use plumbd_anytls::AnyTlsClientConfig;
#[cfg(any(feature = "anytls-inbound", feature = "anytls-outbound"))]
pub use plumbd_anytls::PaddingScheme;
#[cfg(feature = "anytls-inbound")]
pub use plumbd_anytls::server::AnyTlsServerConfig;
pub use plumbd_core::conn::{DialCounters, DialMetrics};
pub use plumbd_core::server::{DatagramSocket, StreamInput};
pub use plumbd_dns::{DnsConfig, DnsMetrics, DnsUpstream};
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
#[cfg(feature = "vless-outbound")]
pub use plumbd_vless::VlessClientConfig;
#[cfg(feature = "vless-inbound")]
pub use plumbd_vless::server::{ServerTls as VlessServerTls, VlessServerConfig};
#[cfg(any(feature = "vless-inbound", feature = "vless-outbound"))]
pub use plumbd_vless::{XhttpConfig, XhttpMode};
pub use resources::{
    DnsClientHandle, DnsClientId, DnsClientSpec, DnsHandler, DnsHandlerId, DnsTarget, Handle,
    Handler, HandlerId, Inbound, InboundId, IpStackId, LifecycleChange, LifecycleEvent,
    LifecycleSnapshot, Outbound, OutboundId, OutboundSpec, Protocol, ResolverHandle, ResolverId,
    ResourceCounts, ResourceInfo, ResourceKind, ResourceSnapshot, ResourceTier, SocketId,
    Transports,
};
pub use sessions::{
    EngineEvent, SessionDecision, SessionEnd, SessionId, SessionMetrics, SessionSnapshot,
    SessionStage,
};

#[cfg(feature = "anytls-outbound")]
use plumbd_anytls::AnyTlsConnector;
use plumbd_core::{
    AnyDialer, BoxFuture, CancelCause, CancelHandle, Context, CoreError, DomainEndpoint, Endpoint,
    Graceful, PlatformHost, ResolveStream, Resolver, ShutdownController, ShutdownOutcome,
    ShutdownRequest, TcpConn, TcpDialer, TransportProtocol, UdpConn, UdpDialer,
};
use plumbd_dns::{DnsClient, DnsError};
#[cfg(feature = "hysteria2-outbound")]
use plumbd_hysteria2::Hysteria2Connector;
use plumbd_proto::happy_eyeballs::ResolveDialer;
#[cfg(feature = "http-outbound")]
use plumbd_proto::http::HttpConnector;

#[cfg(feature = "socks5-outbound")]
use plumbd_proto::socks5::Socks5Connector;
#[cfg(feature = "ss2022-outbound")]
use plumbd_ss2022::Ss2022Connector;
use resources::Registry;
use sessions::SessionRegistry;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;

pub type Result<T> = std::result::Result<T, EngineError>;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("engine is shutting down or stopped")]
    Stopped,
    #[error("resource is closed")]
    Closed,
    #[error("cannot sniff a TCP request that has not been accepted")]
    NotAccepted,
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    TcpRelay(#[from] plumbd_core::TcpRelayError),
}

impl From<plumbd_core::CancelCause> for EngineError {
    fn from(cause: plumbd_core::CancelCause) -> Self {
        Self::Core(CoreError::Cancelled(cause))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnginePhase {
    Running,
    Draining,
    Aborting,
    Stopped,
}

impl EnginePhase {
    const fn rank(self) -> u8 {
        match self {
            Self::Running => 0,
            Self::Draining => 1,
            Self::Aborting => 2,
            Self::Stopped => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionOrigin {
    Inbound(InboundId),
    Intercept {
        stack: IpStackId,
        interface: InterfaceId,
    },
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: SessionId,
    /// Absent for direct calls and individual streams.
    pub origin: Option<SessionOrigin>,
    pub source: Option<SocketAddr>,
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
    root: CancelHandle,
    platform: Arc<dyn PlatformHost>,
    phase: watch::Sender<EnginePhase>,
    shutdown: ShutdownController,
    registry: Arc<Registry>,
    internal: Graceful,
    sessions: Arc<SessionRegistry>,
    dns: Arc<plumbd_dns::DnsCounters>,
}

impl Engine {
    pub fn new(platform: Arc<dyn PlatformHost>) -> Self {
        let (root, root_cancel) = Context::root();
        let (phase, _) = watch::channel(EnginePhase::Running);
        let registry = Registry::new(root.clone());
        let inner = Arc::new(EngineInner {
            sessions: Arc::new(SessionRegistry::new(registry.handler_work.clone())),
            registry,
            internal: Graceful::new(&root),
            root: root_cancel,
            platform,
            phase,
            shutdown: ShutdownController::default(),
            dns: Default::default(),
        });
        Self { inner }
    }

    pub fn phase(&self) -> EnginePhase {
        *self.inner.phase.borrow()
    }

    pub fn phase_subscribe(&self) -> watch::Receiver<EnginePhase> {
        self.inner.phase.subscribe()
    }

    /// Resource and phase transitions have their own bounded buffer. Subscribe
    /// before taking a lifecycle snapshot. On lag, take another snapshot and
    /// discard queued events through its revision.
    pub fn subscribe_lifecycle(&self) -> EventSubscription<LifecycleEvent> {
        self.inner.registry.subscribe()
    }

    /// The revision covers registration and phase changes. Work counts are
    /// sampled independently and may change without an event.
    pub fn lifecycle(&self) -> LifecycleSnapshot {
        self.inner.registry.snapshot(*self.inner.phase.borrow())
    }

    pub fn subscribe_events(&self) -> EventSubscription<EngineEvent> {
        self.inner.sessions.subscribe()
    }

    /// Samples each shard once, including live traffic. Cost scales with active sessions.
    pub fn metrics(&self) -> SessionMetrics {
        self.inner.sessions.metrics()
    }

    /// One sample per distinct lazy opener, including carrier connections.
    /// A proxy dial and its carrier can overlap in time.
    pub fn dials(&self) -> &DialCounters {
        &self.inner.registry.dials
    }

    /// Cumulative across all DNS clients created by this engine.
    pub fn dns_statistics(&self) -> DnsMetrics {
        self.inner.dns.snapshot()
    }

    /// Read-only views of registered stacks, including those owned by a policy.
    /// Keeping a view preserves the final counters without keeping the stack alive.
    pub fn ip_statistics(&self) -> Vec<(IpStackId, IpStatistics)> {
        self.inner.registry.ip_statistics()
    }

    pub fn sessions(&self) -> Vec<SessionSnapshot> {
        self.inner.sessions.list()
    }

    pub fn close_session(&self, id: SessionId) -> bool {
        self.inner.sessions.close(id)
    }

    pub fn inbound_address(&self, id: InboundId) -> Option<SocketAddr> {
        self.inner.registry.inbound_address(id)
    }

    pub fn resources(&self) -> ResourceCounts {
        self.inner.registry.counts()
    }

    pub fn resource_count(&self) -> usize {
        self.inner.registry.resource_count()
    }

    /// Bind and dial through the host's network stack.
    pub fn system(&self) -> System<'_> {
        System(&self.inner)
    }

    pub fn create_outbound(&self, spec: OutboundSpec) -> Result<Outbound> {
        self.inner.create_outbound(spec)
    }

    pub fn create_dns_client(&self, spec: DnsClientSpec) -> Result<DnsClientHandle> {
        let carrier = Arc::new(spec.carrier.bound(DialScope::Carrier)?);
        let graceful = Graceful::new(self.inner.root.ctx());
        let client = Arc::new(
            DnsClient::new(
                spec.config,
                carrier,
                graceful.work().clone(),
                self.inner.dns.clone(),
            )
            .map_err(map_dns_error)?,
        );
        self.inner
            .registry
            .service(graceful, client.clone(), Some(client))
    }

    pub fn create_resolver(&self, resolver: Arc<dyn Resolver>) -> Result<ResolverHandle> {
        let pool = resolver.connection_pool();
        self.inner
            .registry
            .service(Graceful::new(self.inner.root.ctx()), resolver, pool)
    }

    pub fn create_handler(&self, handlers: Handlers) -> Result<Handler> {
        self.inner.registry.register(Arc::new(handlers))
    }

    pub fn create_dns_handler(
        &self,
        handler: Arc<dyn plumbd_dns::DnsHandler>,
    ) -> Result<DnsHandler> {
        self.inner.registry.register(handler)
    }

    /// Evict cached connections and DNS answers across all services.
    /// Active requests can finish and pools can refill.
    pub fn reset_pools(&self) {
        self.inner.registry.reset_pools();
    }

    /// Stop new entry point work on the first poll. Services stay available
    /// to accepted requests. An earlier timeout tightens an in-progress drain.
    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        self.inner.shutdown(ShutdownRequest::drain(timeout)).await
    }

    /// Revoke all resources on the first poll and wait for teardown to finish.
    pub async fn abort(&self) {
        let _ = self.inner.shutdown(ShutdownRequest::Abort).await;
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.inner.registry.stop_accepting();
        self.inner.root.cancel_with(CancelCause::Aborted);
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

#[derive(Clone)]
struct BoundOutbound {
    outbound: Outbound,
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

    #[cfg(any(
        feature = "http-outbound",
        feature = "socks5-outbound",
        feature = "ss2022-outbound",
        feature = "vless-outbound",
        feature = "anytls-outbound",
    ))]
    fn require_tcp(&self, target: &Endpoint) -> plumbd_core::Result<()> {
        <dyn AnyDialer>::require_tcp(self, target)
    }

    #[cfg(any(feature = "ss2022-outbound", feature = "hysteria2-outbound"))]
    fn require_udp(&self, target: &Endpoint) -> plumbd_core::Result<()> {
        <dyn AnyDialer>::require_udp(self, target)
    }
}

impl DnsTarget {
    pub(crate) fn graceful(&self) -> &Graceful {
        match self {
            Self::Forward(client) => client.graceful(),
            Self::Handler(handler) => handler.graceful(),
        }
    }
}

impl plumbd_dns::DnsHandler for DnsTarget {
    fn handle<'a>(
        &'a self,
        ctx: &'a Context,
        query: plumbd_dns::Message,
    ) -> BoxFuture<'a, plumbd_dns::Result<plumbd_dns::DnsHandlerResult>> {
        Box::pin(async move {
            let closed = |_| DnsError::Core(CoreError::Closed);
            match self {
                Self::Forward(client) => {
                    let call = client.call(ctx).map_err(closed)?;
                    let reply = call
                        .ctx()
                        .run(call.value.exchange_message(call.ctx(), query))
                        .await
                        .map_err(CoreError::Cancelled)??;
                    Ok(plumbd_dns::DnsHandlerResult::Reply(reply))
                }
                Self::Handler(handler) => {
                    let call = handler.call(ctx).map_err(closed)?;
                    call.ctx()
                        .run(call.value.handle(call.ctx(), query))
                        .await
                        .map_err(CoreError::Cancelled)?
                }
            }
        })
    }
}

impl TcpDialer<Endpoint> for BoundOutbound {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        Box::pin(async move {
            self.outbound
                .dial_tcp_scoped(ctx, target, self.scope)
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
            self.outbound
                .dial_udp_scoped(ctx, target, self.scope)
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

impl Resolver for DnsClientHandle {
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        match self.call(ctx) {
            Ok(call) => call
                .value
                .resolver()
                .resolve(call.ctx(), host)
                .with_lease(call.into_lease()),
            Err(err) => ResolveStream::from_error(err.to_string()),
        }
    }
}

impl Resolver for ResolverHandle {
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        match self.call(ctx) {
            Ok(call) => call
                .value
                .resolve(call.ctx(), host)
                .with_lease(call.into_lease()),
            Err(err) => ResolveStream::from_error(err.to_string()),
        }
    }
}

impl ResolverHandle {
    pub async fn resolve_ips(&self, ctx: &Context, host: &str) -> Result<Vec<IpAddr>> {
        let call = self.call(ctx)?;
        let ips = call
            .value
            .resolve(call.ctx(), host)
            .collect_ips(call.ctx())
            .await?;
        Ok(plumbd_proto::happy_eyeballs::order_addresses(ips))
    }
}

impl DnsClientHandle {
    pub async fn exchange_dns(
        &self,
        ctx: &Context,
        query: plumbd_dns::Message,
    ) -> Result<plumbd_dns::Message> {
        let call = self.call(ctx)?;
        call.ctx()
            .run(call.value.exchange_message(call.ctx(), query))
            .await?
            .map_err(map_dns_error)
    }
}

#[cfg(any(
    feature = "socks5-inbound",
    feature = "ss2022-inbound",
    feature = "ss2022-outbound",
    feature = "vless-inbound",
    feature = "vless-outbound",
    feature = "anytls-inbound",
    feature = "anytls-outbound",
    feature = "hysteria2-inbound",
    feature = "hysteria2-outbound",
))]
pub(crate) fn map_proto_error(error: plumbd_proto::ProtoError) -> EngineError {
    match error {
        plumbd_proto::ProtoError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        other => EngineError::Core(CoreError::from(other)),
    }
}

pub(crate) fn map_dns_error(error: DnsError) -> EngineError {
    match error {
        DnsError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        DnsError::Core(c) => EngineError::Core(c),
        DnsError::Io(io) => EngineError::Core(CoreError::Io(io)),
        other => EngineError::Core(CoreError::Io(std::io::Error::other(other.to_string()))),
    }
}

impl Outbound {
    pub async fn dial_tcp(&self, ctx: &Context, destination: &Endpoint) -> Result<TcpConn> {
        self.dial_tcp_scoped(ctx, destination, DialScope::Operation)
            .await
    }

    pub async fn dial_udp(&self, ctx: &Context, destination: &Endpoint) -> Result<UdpConn> {
        self.dial_udp_scoped(ctx, destination, DialScope::Operation)
            .await
    }

    async fn dial_tcp_scoped(
        &self,
        ctx: &Context,
        destination: &Endpoint,
        scope: DialScope,
    ) -> Result<TcpConn> {
        let acquired = self.acquire(ctx, scope)?;
        let ctx = acquired.call.ctx();
        let conn = ctx
            .run(acquired.call.value.dial_tcp(ctx, destination))
            .await??;
        let conn = conn
            .with_lease(acquired.into_lease()?)
            .with_resource_id(self.id().get())
            .with_target(destination.clone());
        Ok(self.track_dial(conn, DialCounters::track_tcp))
    }

    async fn dial_udp_scoped(
        &self,
        ctx: &Context,
        destination: &Endpoint,
        scope: DialScope,
    ) -> Result<UdpConn> {
        let acquired = self.acquire(ctx, scope)?;
        let ctx = acquired.call.ctx();
        let conn = ctx
            .run(acquired.call.value.dial_udp(ctx, destination))
            .await??;
        let conn = conn
            .with_lease(acquired.into_lease()?)
            .with_resource_id(self.id().get())
            .with_target(destination.clone());
        Ok(self.track_dial(conn, DialCounters::track_udp))
    }

    fn bound(&self, scope: DialScope) -> Result<BoundOutbound> {
        let caps = DialerCaps::from_dialer(self.get()?.as_ref());
        Ok(BoundOutbound {
            outbound: self.clone(),
            caps,
            scope,
        })
    }

    pub fn dialer(&self) -> Result<Arc<dyn AnyDialer>> {
        Ok(Arc::new(self.bound(DialScope::Operation)?))
    }
}

impl EngineInner {
    fn create_outbound(&self, spec: OutboundSpec) -> Result<Outbound> {
        let graceful = Graceful::new(self.root.ctx());
        let dialer: Arc<dyn AnyDialer> = match spec {
            OutboundSpec::Resolve { resolver, carrier } => {
                if !resolver.is_admitting() {
                    return Err(EngineError::Closed);
                }
                let bound = carrier.bound(DialScope::Carrier)?;
                match (bound.caps.ip_tcp, bound.caps.ip_udp) {
                    (true, true) => Arc::new(ResolveDialer::new(resolver, bound)),
                    (true, false) => Arc::new(ResolveDialer::tcp_only(resolver, bound)),
                    (false, true) => Arc::new(ResolveDialer::udp_only(resolver, bound)),
                    (false, false) => {
                        return Err(EngineError::InvalidConfig(
                            "resolve outbound carrier must support IP TCP or IP UDP dialing".into(),
                        ));
                    }
                }
            }
            #[cfg(feature = "http-outbound")]
            OutboundSpec::Http {
                server,
                credentials,
                carrier,
            } => {
                let bound = carrier.bound(DialScope::Carrier)?;
                bound.require_tcp(&server)?;
                Arc::new(HttpConnector::new(server, bound, credentials))
            }
            #[cfg(feature = "socks5-outbound")]
            OutboundSpec::Socks5 {
                server,
                credentials,
                carrier,
            } => {
                let bound = carrier.bound(DialScope::Carrier)?;
                bound.require_tcp(&server)?;
                if bound.caps.ip_udp {
                    Arc::new(Socks5Connector::with_endpoint_udp(
                        server,
                        credentials,
                        bound.clone(),
                        bound,
                    ))
                } else {
                    Arc::new(Socks5Connector::tcp_only(server, credentials, bound))
                }
            }
            #[cfg(feature = "ss2022-outbound")]
            OutboundSpec::Shadowsocks2022 {
                server,
                method,
                password,
                carrier,
            } => {
                let bound = carrier.bound(DialScope::Carrier)?;
                match (bound.require_tcp(&server), bound.require_udp(&server)) {
                    (Ok(()), Ok(())) => Arc::new(
                        Ss2022Connector::new(server, method, &password, bound)
                            .map_err(map_proto_error)?,
                    ),
                    (Ok(()), Err(_)) => Arc::new(
                        Ss2022Connector::tcp_only(server, method, &password, bound)
                            .map_err(map_proto_error)?,
                    ),
                    (Err(_), Ok(())) => Arc::new(
                        Ss2022Connector::udp_only(server, method, &password, bound)
                            .map_err(map_proto_error)?,
                    ),
                    (Err(err), Err(_)) => return Err(EngineError::Core(err)),
                }
            }
            #[cfg(feature = "vless-outbound")]
            OutboundSpec::Vless { config, carrier } => {
                use plumbd_proto::uot::{UotExt, Xudp};
                let bound = carrier.bound(DialScope::Carrier)?;
                bound.require_tcp(&config.server)?;
                Arc::new(
                    plumbd_vless::VlessConnector::new(config, bound, graceful.work().clone())
                        .map_err(map_proto_error)?
                        .with_uot(Xudp),
                )
            }
            #[cfg(feature = "anytls-outbound")]
            OutboundSpec::AnyTls { config, carrier } => {
                use plumbd_proto::uot::{SingUotV2, UotExt};
                let bound = carrier.bound(DialScope::Carrier)?;
                bound.require_tcp(&config.server)?;
                Arc::new(
                    AnyTlsConnector::new(config, bound, graceful.work().clone())
                        .map_err(map_proto_error)?
                        .with_uot(SingUotV2),
                )
            }
            #[cfg(feature = "hysteria2-outbound")]
            OutboundSpec::Hysteria2 { config, carrier } => {
                let bound = carrier.bound(DialScope::Carrier)?;
                bound.require_udp(&config.server)?;
                Arc::new(
                    Hysteria2Connector::new(config, bound, graceful.work().clone())
                        .map_err(map_proto_error)?,
                )
            }
            OutboundSpec::Custom { dialer } => {
                if !dialer.has_any() {
                    return Err(EngineError::InvalidConfig(
                        "custom outbound must expose at least one dialing capability".into(),
                    ));
                }
                dialer
            }
        };
        let pool = dialer.connection_pool();
        self.registry.service(graceful, dialer, pool)
    }

    fn advance_phase(&self, target: EnginePhase) {
        self.phase.send_if_modified(|current| {
            if target.rank() > current.rank() {
                *current = target;
                self.registry.phase_changed(target);
                true
            } else {
                false
            }
        });
    }

    fn begin_abort(&self, cause: CancelCause) {
        self.advance_phase(EnginePhase::Aborting);
        self.root.cancel_with(cause);
    }

    async fn shutdown(self: &Arc<Self>, request: ShutdownRequest) -> ShutdownOutcome {
        self.registry.stop_accepting();
        let mut inputs = match request {
            ShutdownRequest::Drain(_) => {
                self.advance_phase(EnginePhase::Draining);
                self.internal.begin_drain();
                Some(self.registry.begin_drain(ResourceTier::EntryPoint))
            }
            ShutdownRequest::Abort => {
                self.begin_abort(CancelCause::Aborted);
                None
            }
        };

        self.shutdown
            .run(request, |drain| {
                let engine = self.clone();
                let inputs = inputs.take();
                async move {
                    let orderly = async {
                        if let Some(inputs) = inputs {
                            tokio::join!(engine.internal.work().wait(), inputs);
                        }
                        engine.registry.drain_services().await;
                    };
                    if let Err(cause) = drain.run(orderly).await {
                        if cause == CancelCause::DeadlineExceeded {
                            let snapshot = engine.registry.snapshot(*engine.phase.borrow());
                            snapshot.warn_pending_work();
                        }
                        engine.begin_abort(cause);
                    }
                    // A concurrent abort can finish the last operation before
                    // this driver observes the request.
                    let outcome = if engine.root.ctx().is_cancelled() {
                        engine.root.ctx().wait().await;
                        debug_assert_eq!(engine.registry.resource_count(), 0);
                        ShutdownOutcome::Aborted
                    } else {
                        ShutdownOutcome::Drained
                    };
                    engine.advance_phase(EnginePhase::Stopped);
                    outcome
                }
            })
            .await
    }
}
