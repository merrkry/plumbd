//! Native datapath, session tracking and resource lifecycle management.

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
    DnsClientHandle, DnsClientId, DnsClientSpec, DnsHandler, DnsHandlerId, DnsTarget, Handle,
    Handler, HandlerId, Inbound, InboundAddress, InboundId, InboundSpec, Outbound, OutboundId,
    OutboundSpec, ResolverHandle, ResolverId, Transports,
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
use resources::{Registry, Tier};
use sessions::SessionRegistry;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{broadcast, watch};

pub type Result<T> = std::result::Result<T, EngineError>;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("engine is shutting down or stopped")]
    Stopped,
    #[error("resource is closed")]
    Closed,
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
    registry: Arc<Registry>,
    sessions: SessionRegistry,
}

impl Engine {
    pub fn new(platform: Arc<dyn PlatformHost>) -> Self {
        let (root, root_cancel) = Context::root();
        let (phase, _) = watch::channel(EnginePhase::Running);
        let inner = Arc::new(EngineInner {
            registry: Registry::new(root.clone()),
            root,
            root_cancel,
            platform,
            phase,
            shutdown: ShutdownController::new(),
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
        self.inner.registry.inbound_address(id)
    }

    pub fn resource_count(&self) -> usize {
        self.inner.registry.resource_count()
    }

    pub fn create_outbound(&self, spec: OutboundSpec) -> Result<Outbound> {
        self.inner.create_outbound(spec)
    }

    pub fn create_dns_client(&self, spec: DnsClientSpec) -> Result<DnsClientHandle> {
        let carrier = Arc::new(spec.carrier.bound(DialScope::Carrier)?);
        let graceful = Graceful::new(&self.inner.root);
        let client = Arc::new(
            DnsClient::new(spec.config, carrier, graceful.work().clone()).map_err(map_dns_error)?,
        );
        self.inner.registry.service(
            DnsClientId::from_raw,
            graceful,
            client.clone(),
            Some(client),
        )
    }

    pub fn create_resolver(&self, resolver: Arc<dyn Resolver>) -> Result<ResolverHandle> {
        let pool = resolver.connection_pool();
        self.inner.registry.service(
            ResolverId::from_raw,
            Graceful::new(&self.inner.root),
            resolver,
            pool,
        )
    }

    pub async fn create_dns_inbound(
        &self,
        listen: SocketAddr,
        udp: bool,
        tcp: bool,
        handler: DnsTarget,
    ) -> Result<(Inbound, InboundAddress)> {
        proto::spawn_dns_inbound(&self.inner, listen, udp, tcp, handler).await
    }

    pub fn create_handler(&self, handlers: Handlers) -> Result<Handler> {
        self.inner
            .registry
            .register(HandlerId::from_raw, Arc::new(handlers), Tier::Handler)
    }

    pub fn create_dns_handler(
        &self,
        handler: Arc<dyn plumbd_dns::DnsHandler>,
    ) -> Result<DnsHandler> {
        self.inner
            .registry
            .register(DnsHandlerId::from_raw, handler, Tier::Handler)
    }

    pub async fn create_inbound(
        &self,
        spec: InboundSpec,
        binding: impl Into<HandlerBinding>,
    ) -> Result<(Inbound, InboundAddress)> {
        self.inner.create_inbound(spec, binding.into()).await
    }

    /// Evict cached connections and DNS answers across all services.
    /// Active requests can finish and pools can refill.
    pub fn reset_pools(&self) {
        self.inner.registry.reset_pools();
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
        self.inner.registry.stop_accepting();
        self.inner.phase.send_if_modified(|p| {
            if *p == EnginePhase::Running {
                *p = EnginePhase::Draining;
                true
            } else {
                false
            }
        });

        let mut phase_rx = self.inner.phase.subscribe();
        let drain_fut = self.inner.registry.drain_tier(Tier::EntryPoint);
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

    /// Drain entry points before services. An earlier timeout tightens an
    /// in-progress drain, escalating to abort when the deadline expires.
    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        self.inner.shutdown(timeout, false).await
    }

    /// Immediately abort all resources and wait for every task to finish.
    pub async fn abort(&self) {
        let _ = self.inner.shutdown(None, true).await;
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.inner.registry.stop_accepting();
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
            Ok((client, call)) => client
                .resolver()
                .resolve(&call.ctx, host)
                .until_cancelled(&call.ctx)
                .with_drop_guard(call.into_lease()),
            Err(err) => ResolveStream::from_error(err.to_string()),
        }
    }
}

impl Resolver for ResolverHandle {
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        match self.call(ctx) {
            Ok((resolver, call)) => resolver
                .resolve(&call.ctx, host)
                .until_cancelled(&call.ctx)
                .with_drop_guard(call.into_lease()),
            Err(err) => ResolveStream::from_error(err.to_string()),
        }
    }
}

impl ResolverHandle {
    pub async fn resolve_ips(&self, ctx: &Context, host: &str) -> Result<Vec<IpAddr>> {
        let (resolver, call) = self.call(ctx)?;
        let ips = resolver
            .resolve(&call.ctx, host)
            .collect_ips(&call.ctx)
            .await?;
        Ok(plumbd_proto::happy_eyeballs::order_addresses(ips))
    }
}

impl DnsClientHandle {
    pub async fn exchange_dns(&self, ctx: &Context, wire: &[u8]) -> Result<Vec<u8>> {
        let (client, call) = self.call(ctx)?;
        call.ctx
            .run(client.exchange_wire(&call.ctx, wire))
            .await
            .map_err(CoreError::Cancelled)?
            .map_err(map_dns_error)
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

    async fn dial_udp_scoped(
        &self,
        ctx: &Context,
        destination: &Endpoint,
        scope: DialScope,
    ) -> Result<UdpConn> {
        let acquired = self.acquire(ctx, scope)?;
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
    fn create_outbound(self: &Arc<Self>, spec: OutboundSpec) -> Result<Outbound> {
        let graceful = Graceful::new(&self.root);
        let dialer: Arc<dyn AnyDialer> = match spec {
            OutboundSpec::System { hints } => {
                Arc::new(system::SystemOutbound::new(self.platform.clone(), hints))
            }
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
                (&bound as &dyn AnyDialer).require_tcp(&server)?;
                Arc::new(HttpConnector::new(server, bound, credentials))
            }
            #[cfg(feature = "socks5-outbound")]
            OutboundSpec::Socks5 {
                server,
                credentials,
                carrier,
            } => {
                let bound = carrier.bound(DialScope::Carrier)?;
                (&bound as &dyn AnyDialer).require_tcp(&server)?;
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
                let any_bound: &dyn AnyDialer = &bound;
                match (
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
                }
            }
            #[cfg(feature = "anytls-outbound")]
            OutboundSpec::AnyTls { config, carrier } => {
                let bound = carrier.bound(DialScope::Carrier)?;
                (&bound as &dyn AnyDialer).require_tcp(&config.server)?;
                Arc::new(
                    AnyTlsConnector::new(config, bound, graceful.work().clone())
                        .map_err(map_anytls_error)?,
                )
            }
            #[cfg(feature = "hysteria2-outbound")]
            OutboundSpec::Hysteria2 { config, carrier } => {
                let bound = carrier.bound(DialScope::Carrier)?;
                (&bound as &dyn AnyDialer).require_udp(&config.server)?;
                Arc::new(
                    Hysteria2Connector::new(config, bound, graceful.work().clone())
                        .map_err(map_hysteria2_error)?,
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
        self.registry
            .service(OutboundId::from_raw, graceful, dialer, pool)
    }

    async fn create_inbound(
        self: &Arc<Self>,
        spec: InboundSpec,
        handlers: HandlerBinding,
    ) -> Result<(Inbound, InboundAddress)> {
        handlers.get()?.require(spec.transports())?;
        let binding = Arc::new(proto::EngineInboundHandler {
            engine: self.clone(),
            inbound_id: self.registry.alloc_inbound_id()?,
            handlers,
            graceful: Graceful::new(&self.root),
        });
        match spec {
            InboundSpec::Direct {
                listen,
                destination,
                transports,
                udp_idle_timeout,
            } => {
                direct::spawn_direct_inbound(
                    &binding,
                    listen,
                    destination,
                    transports,
                    udp_idle_timeout,
                )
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

    async fn shutdown(
        self: &Arc<Self>,
        timeout: Option<Duration>,
        immediate_abort: bool,
    ) -> ShutdownOutcome {
        self.registry.stop_accepting();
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
                    drain_engine.registry.drain_tier(Tier::EntryPoint).await;
                    drain_engine.registry.drain_services().await;
                },
                move |cause| async move {
                    abort_engine.phase.send_replace(EnginePhase::Aborting);
                    abort_engine.root_cancel.cancel_with(cause);
                    abort_engine.root.wait().await;
                    abort_engine.registry.release_all_on_abort();
                },
                move |_| {
                    complete_engine.phase.send_replace(EnginePhase::Stopped);
                },
            )
            .await
    }
}
