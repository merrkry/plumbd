use crate::{DialCounters, DialScope, EngineError, EnginePhase, Result};
use ahash::AHashMap;
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, CancelCause, CancelGuard, CancelHandle, ConnLease, ConnectionPool, Context,
    Graceful, Operation, ShutdownOutcome, WorkGuard,
};
use plumbd_dns::{DnsClient, DnsConfig};
#[cfg(any(
    feature = "http-inbound",
    feature = "http-outbound",
    feature = "socks5-inbound",
    feature = "socks5-outbound"
))]
use plumbd_proto::Credentials;
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{broadcast, watch},
    task::JoinSet,
};

macro_rules! define_id {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(::std::num::NonZeroU64);

        impl $name {
            pub fn from_raw(raw: ::std::num::NonZeroU64) -> Self {
                Self(raw)
            }

            pub fn get(self) -> u64 {
                self.0.get()
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

pub(crate) use define_id;

pub(crate) trait ResourceId {
    const KIND: ResourceKind;
    fn new(raw: NonZeroU64) -> Self;
}

macro_rules! resource_ids {
    ($($id:ident => $kind:ident),*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ResourceKind {
            $($kind),*
        }

        $(
            define_id!($id);
            impl ResourceId for $id {
                const KIND: ResourceKind = ResourceKind::$kind;
                fn new(raw: NonZeroU64) -> Self { Self(raw) }
            }
        )*
    };
}

resource_ids!(
    SocketId => Socket,
    InboundId => Inbound,
    IpStackId => IpStack,
    OutboundId => Outbound,
    DnsClientId => DnsClient,
    ResolverId => Resolver,
    HandlerId => Handler,
    DnsHandlerId => DnsHandler
);

pub type Inbound = Handle<InboundId, crate::inbound::Listener>;
pub type Outbound = Handle<OutboundId, dyn AnyDialer>;
pub type Handler = Handle<HandlerId, crate::Handlers>;
pub type DnsHandler = Handle<DnsHandlerId, dyn plumbd_dns::DnsHandler>;
pub type DnsClientHandle = Handle<DnsClientId, DnsClient>;
pub type ResolverHandle = Handle<ResolverId, dyn plumbd_core::Resolver>;

#[derive(Clone, Debug)]
pub enum DnsTarget {
    Forward(DnsClientHandle),
    Handler(DnsHandler),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceTier {
    EntryPoint,
    Network,
    Handler,
    Service,
}

impl ResourceKind {
    fn tier(self) -> ResourceTier {
        match self {
            Self::Socket | Self::Inbound => ResourceTier::EntryPoint,
            Self::IpStack => ResourceTier::Network,
            Self::Handler | Self::DnsHandler => ResourceTier::Handler,
            Self::Outbound | Self::DnsClient | Self::Resolver => ResourceTier::Service,
        }
    }
}

/// A registration, independent of any owning handle. IDs are engine-local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceInfo {
    pub id: u64,
    pub kind: ResourceKind,
    pub tier: ResourceTier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceSnapshot {
    pub info: ResourceInfo,
    /// Admission from policy has closed, including on abort.
    pub draining: bool,
    /// Outstanding work guards, including descendants. Counts can overlap.
    pub active_work: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleChange {
    Admitted(ResourceInfo),
    Draining(ResourceInfo),
    Released(ResourceInfo),
    PhaseChanged(EnginePhase),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleEvent {
    pub revision: u64,
    pub change: LifecycleChange,
}

#[derive(Debug)]
pub struct LifecycleSnapshot {
    /// Missed deliveries reported by lifecycle receivers, counted per reader.
    pub events_skipped: u64,
    pub revision: u64,
    pub phase: EnginePhase,
    pub resources: Vec<ResourceSnapshot>,
}

/// Session transports an inbound delivers to its handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transports {
    Tcp,
    Udp,
    Both,
}

impl Transports {
    pub(crate) fn tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    pub(crate) fn udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }
}

pub enum Protocol {
    Raw {
        destination: plumbd_core::Endpoint,
        transports: Transports,
        /// Drain closes active UDP peer associations without waiting for idle expiry.
        /// During normal operation the idle timeout defaults to 60 seconds.
        udp_idle_timeout: Option<Duration>,
    },
    /// HTTP/1.1 CONNECT proxy inbound.
    #[cfg(feature = "http-inbound")]
    Http { credentials: Option<Credentials> },
    /// SOCKS5 TCP CONNECT + UDP ASSOCIATE proxy inbound.
    #[cfg(feature = "socks5-inbound")]
    Socks5 {
        credentials: Option<Credentials>,
        udp_idle_timeout: Option<Duration>,
    },
    /// Shadowsocks 2022 (SIP022/SIP023) TCP + UDP inbound.
    #[cfg(feature = "ss2022-inbound")]
    Shadowsocks2022 {
        config: plumbd_ss2022::server::ServerConfig,
    },
    #[cfg(feature = "vless-inbound")]
    Vless {
        config: plumbd_vless::server::VlessServerConfig,
    },
    /// AnyTLS v2 TLS + UoT v2 proxy inbound.
    #[cfg(feature = "anytls-inbound")]
    AnyTls {
        config: plumbd_anytls::server::AnyTlsServerConfig,
    },
    /// Hysteria 2 QUIC/HTTP3 proxy inbound.
    #[cfg(feature = "hysteria2-inbound")]
    Hysteria2 {
        config: plumbd_hysteria2::server::Hysteria2ServerConfig,
    },
}

impl Protocol {
    pub(crate) fn transports(&self) -> Transports {
        match self {
            Self::Raw { transports, .. } => *transports,
            #[cfg(feature = "http-inbound")]
            Self::Http { .. } => Transports::Tcp,
            #[cfg(feature = "socks5-inbound")]
            Self::Socks5 { .. } => Transports::Both,
            #[cfg(feature = "ss2022-inbound")]
            Self::Shadowsocks2022 { .. } => Transports::Both,
            #[cfg(feature = "vless-inbound")]
            Self::Vless { .. } => Transports::Both,
            #[cfg(feature = "anytls-inbound")]
            Self::AnyTls { .. } => Transports::Both,
            #[cfg(feature = "hysteria2-inbound")]
            Self::Hysteria2 { .. } => Transports::Both,
        }
    }
}

pub enum OutboundSpec {
    /// Composes a registered DNS resolver with an IP-dialing carrier outbound
    /// to provide domain dialing (incremental RFC 8305 Happy Eyeballs for TCP).
    Resolve {
        resolver: ResolverHandle,
        carrier: Outbound,
    },
    #[cfg(feature = "http-outbound")]
    Http {
        server: plumbd_core::Endpoint,
        credentials: Option<Credentials>,
        carrier: Outbound,
    },
    #[cfg(feature = "socks5-outbound")]
    Socks5 {
        server: plumbd_core::Endpoint,
        credentials: Option<Credentials>,
        carrier: Outbound,
    },
    #[cfg(feature = "ss2022-outbound")]
    Shadowsocks2022 {
        server: plumbd_core::Endpoint,
        method: plumbd_ss2022::CipherMethod,
        password: String,
        carrier: Outbound,
    },
    #[cfg(feature = "vless-outbound")]
    Vless {
        config: plumbd_vless::VlessClientConfig,
        carrier: Outbound,
    },
    #[cfg(feature = "anytls-outbound")]
    AnyTls {
        config: plumbd_anytls::AnyTlsClientConfig,
        carrier: Outbound,
    },
    #[cfg(feature = "hysteria2-outbound")]
    Hysteria2 {
        config: plumbd_hysteria2::Hysteria2ClientConfig,
        carrier: Outbound,
    },
    Custom {
        dialer: Arc<dyn AnyDialer>,
    },
}

#[derive(Debug, Clone)]
pub struct DnsClientSpec {
    pub config: DnsConfig,
    /// Carrier outbound used by every DNS upstream transport (UDP/TCP/DoT/DoH/DoQ).
    pub carrier: Outbound,
}

/// Clones share a resource. Dropping the last handle starts a graceful drain.
/// An explicit drain or abort closes admission for every clone.
#[must_use = "dropping the last handle starts a drain"]
pub struct Handle<I, T: ?Sized> {
    owner: Arc<Owner<I, T>>,
}

pub(crate) struct WeakHandle<I, T: ?Sized>(Weak<Owner<I, T>>);

impl<I, T: ?Sized> WeakHandle<I, T> {
    pub(crate) fn upgrade(&self) -> Result<Handle<I, T>> {
        let owner = self.0.upgrade().ok_or(EngineError::Closed)?;
        Ok(Handle { owner })
    }
}

impl<I, T: ?Sized> Clone for Handle<I, T> {
    fn clone(&self) -> Self {
        Self {
            owner: self.owner.clone(),
        }
    }
}

impl<I: std::fmt::Debug, T: ?Sized> std::fmt::Debug for Handle<I, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.owner.id.fmt(f)
    }
}

impl<I: Copy, T: ?Sized> Handle<I, T> {
    pub(crate) fn downgrade(&self) -> WeakHandle<I, T> {
        WeakHandle(Arc::downgrade(&self.owner))
    }

    pub fn id(&self) -> I {
        self.owner.id
    }

    /// Whether this resource accepts new requests from policy.
    pub fn is_admitting(&self) -> bool {
        self.graceful().is_admitting() && !self.owner.scopes.services.ctx().is_cancelled()
    }

    /// Stop new work and wait for accepted work, aborting on timeout.
    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        self.graceful().drain(timeout).await
    }

    /// Revoke accepted work, including connections held by other callers.
    pub async fn abort(&self) {
        self.graceful().abort().await;
    }

    pub(crate) fn graceful(&self) -> &Graceful {
        &self.owner.control.graceful
    }

    pub(crate) fn get(&self) -> Result<Arc<T>> {
        self.admit(false)
    }

    // Work is tracked before checking admission. During whole-engine drain
    // an admitted opener can still make nested calls through its own context.
    // A resource-specific drain closes admission even to those calls.
    fn admit(&self, nested: bool) -> Result<Arc<T>> {
        if !self.graceful().is_admitting()
            || (!nested && self.owner.scopes.services.ctx().is_cancelled())
        {
            return Err(EngineError::Closed);
        }
        self.owner.value.upgrade().ok_or(EngineError::Closed)
    }

    fn call_with(
        &self,
        caller: &Context,
        start: impl FnOnce(&Context) -> std::result::Result<Operation, CancelCause>,
    ) -> Result<Call<T>> {
        let control = &self.owner.control;
        let scopes = &self.owner.scopes;
        let nested = caller.is_descendant_of(&scopes.root);
        // Policy can keep a dial result beyond the handler call. A network's
        // own carriers, even through a custom dialer, end with that network.
        let work = if !nested || caller.is_descendant_of(&scopes.handlers) {
            &control.clients
        } else {
            self.graceful().work()
        };
        let operation = start(work).map_err(|cause| {
            if self.graceful().is_admitting() {
                cause.into()
            } else {
                EngineError::Closed
            }
        })?;
        Ok(Call {
            value: self.admit(nested)?,
            operation,
        })
    }

    pub(crate) fn call(&self, parent: &Context) -> Result<Call<T>> {
        self.call_with(parent, |work| work.operation_for(parent))
    }
}

// Releasing the operation can synchronously retire the registry entry.
// Drop the call's strong reference first, including on early return or abort.
pub(crate) struct Call<T: ?Sized> {
    pub(crate) value: Arc<T>,
    pub(crate) operation: Operation,
}

impl<T: ?Sized> Call<T> {
    pub(crate) fn ctx(&self) -> &Context {
        self.operation.ctx()
    }

    pub(crate) fn into_lease(self) -> ConnLease {
        drop(self.value);
        self.operation.into_lease()
    }
}

impl<T> Handle<SocketId, T> {
    /// A bound socket stops accepting new work at prepare_connect. Keep its
    /// reservation and the network it needs alive until the dial lease ends.
    pub(crate) fn into_connection(self) -> Result<(ConnLease, Weak<T>)> {
        let lease = ConnLease::new(&self.owner.control.clients)?;
        if !self.is_admitting() {
            return Err(EngineError::Closed);
        }
        let control = &self.owner.control;
        let registry = control.registry.upgrade().ok_or(EngineError::Stopped)?;
        let mut state = registry.state.lock();
        if !state.accepting {
            return Err(EngineError::Stopped);
        }
        let State {
            entries, lifecycle, ..
        } = &mut *state;
        let entry = entries.get_mut(&control.id).ok_or(EngineError::Closed)?;
        if !control.graceful.is_admitting() {
            return Err(EngineError::Closed);
        }
        debug_assert_eq!(entry.info.tier, ResourceTier::EntryPoint);
        entry.info.tier = ResourceTier::Service;
        lifecycle.draining(entry);
        Ok((lease, self.owner.value.clone()))
    }
}

pub(crate) struct AcquiredOutbound {
    pub(crate) call: Call<dyn AnyDialer>,
    attempt: Option<(CancelGuard, WorkGuard)>,
}

impl AcquiredOutbound {
    pub(crate) fn into_lease(self) -> Result<ConnLease> {
        if let Some((link, _work)) = self.attempt {
            // Keep the caller counted until the operation has been cancelled
            // or ownership has transferred to the connection.
            let call = self.call;
            link.unregister()?;
            return Ok(call.into_lease());
        }
        Ok(self.call.into_lease())
    }
}

impl Outbound {
    pub(crate) fn track_dial<C>(&self, conn: C, track: fn(&DialCounters, C) -> C) -> C {
        match self.owner.control.registry.upgrade() {
            Some(registry) => track(&registry.dials, conn),
            None => conn,
        }
    }

    /// Capture the lifetime of cached connections before dialing. A network
    /// reset or drain stops reuse without interrupting an active exchange.
    /// The future does not keep the outbound or its registry alive.
    pub fn pool_invalidated(&self) -> impl Future<Output = ()> + Send + use<> {
        let admission = self.graceful().admission().clone();
        let services = self.owner.scopes.services.ctx().clone();
        let reset = self
            .owner
            .control
            .registry
            .upgrade()
            .map(|r| r.pool_reset.subscribe());
        async move {
            if let Some(mut reset) = reset {
                tokio::select! {
                    _ = admission.cancelled() => {},
                    _ = services.cancelled() => {},
                    _ = reset.changed() => {},
                }
            }
        }
    }

    pub(crate) fn acquire(
        &self,
        caller_ctx: &Context,
        scope: DialScope,
    ) -> Result<AcquiredOutbound> {
        let (call, attempt) = match scope {
            DialScope::Operation => {
                let work = caller_ctx.track()?;
                let call = self.call_with(caller_ctx, Context::operation)?;
                let link = caller_ctx.link_cancel(call.operation.cancel_handle());
                (call, Some((link, work)))
            }
            DialScope::Carrier => (self.call(caller_ctx)?, None),
        };
        Ok(AcquiredOutbound { call, attempt })
    }
}

#[derive(Clone)]
struct Control {
    id: NonZeroU64,
    registry: Weak<Registry>,
    graceful: Graceful,
    // Service clients are policy requests. A network's clients include
    // all its outbounds, even those used as carriers by other networks.
    clients: Context,
}

// The registry holds the payload until accepted work finishes. Closing a
// resource releases its captures even if policy keeps a handle to it.
struct Owner<I, T: ?Sized> {
    id: I,
    value: Weak<T>,
    scopes: Arc<EngineScopes>,
    control: Control,
    _stack_drain: Option<CancelGuard>,
}

impl<I, T: ?Sized> Drop for Owner<I, T> {
    fn drop(&mut self) {
        self.control.graceful.begin_drain();
    }
}

struct PoolRegistration {
    _resource_drain: CancelGuard,
    _engine_drain: CancelGuard,
    control: Arc<dyn ConnectionPool>,
}

/// Live registrations by shutdown tier, including resources still draining.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceCounts {
    pub entry_points: u64,
    pub networks: u64,
    pub handlers: u64,
    pub services: u64,
}

impl LifecycleSnapshot {
    /// Report outstanding work before forced cancellation destroys the evidence.
    pub fn warn_pending_work(&self) {
        for resource in &self.resources {
            if resource.active_work > 0 {
                tracing::warn!(
                    event = "shutdown_pending_work",
                    resource_id = resource.info.id,
                    kind = ?resource.info.kind,
                    tier = ?resource.info.tier,
                    draining = resource.draining,
                    active_work = resource.active_work,
                    "resource still has work at shutdown deadline"
                );
            }
        }
    }
}

struct Entry {
    info: ResourceInfo,
    draining: bool,
    _admission: CancelGuard,
    control: Control,
    payload: Box<dyn std::any::Any + Send + Sync>,
    pool: Option<PoolRegistration>,
}

#[derive(Default)]
struct Lifecycle {
    skipped: Arc<AtomicU64>,
    revision: u64,
    events: Option<broadcast::Sender<LifecycleEvent>>,
}

impl Lifecycle {
    fn publish(&mut self, change: LifecycleChange) {
        self.revision += 1;
        if let Some(events) = &self.events {
            let _ = events.send(LifecycleEvent {
                revision: self.revision,
                change,
            });
        }
    }

    fn draining(&mut self, entry: &mut Entry) {
        if !entry.draining {
            entry.draining = true;
            self.publish(LifecycleChange::Draining(entry.info));
        }
    }

    fn release(&mut self, entry: &mut Entry) {
        // Dropping the registry can release entries that are still active.
        self.draining(entry);
        self.publish(LifecycleChange::Released(entry.info));
    }
}

struct State {
    lifecycle: Lifecycle,
    accepting: bool,
    entries: AHashMap<NonZeroU64, Entry>,
}

impl Drop for State {
    fn drop(&mut self) {
        for entry in self.entries.values_mut() {
            self.lifecycle.release(entry);
        }
    }
}

// Shared by handles so classifying a call needs no registry reference.
struct EngineScopes {
    root: Context,
    handlers: Context,
    services: CancelHandle,
}

/// Supervises shutdown without retaining an owning handle to any resource.
pub(crate) struct Registry {
    pub(crate) dials: DialCounters,
    scopes: Arc<EngineScopes>,
    pool_reset: watch::Sender<()>,
    next_id: AtomicU64,
    state: Mutex<State>,
}

impl Registry {
    pub(crate) fn new(root: Context) -> Arc<Self> {
        let (_, services) = root.child();
        Arc::new(Self {
            dials: Default::default(),
            scopes: Arc::new(EngineScopes {
                handlers: root.child().0,
                root,
                services,
            }),
            pool_reset: watch::Sender::new(()),
            next_id: AtomicU64::new(0),
            state: Mutex::new(State {
                accepting: true,
                lifecycle: Lifecycle::default(),
                entries: AHashMap::new(),
            }),
        })
    }

    pub(crate) fn handler_work(&self) -> Context {
        self.scopes.handlers.clone()
    }

    fn alloc_id(&self) -> Result<NonZeroU64> {
        self.next_id
            .fetch_add(1, Ordering::Relaxed)
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| EngineError::InvalidConfig("resource IDs exhausted".into()))
    }

    pub(crate) fn stop_accepting(&self) {
        self.state.lock().accepting = false;
    }

    pub(crate) fn subscribe(&self) -> crate::EventSubscription<LifecycleEvent> {
        let lifecycle = &mut self.state.lock().lifecycle;
        let events = lifecycle
            .events
            .get_or_insert_with(|| broadcast::Sender::new(256));
        crate::EventSubscription {
            rx: events.subscribe(),
            skipped: lifecycle.skipped.clone(),
        }
    }

    pub(crate) fn phase_changed(&self, phase: EnginePhase) {
        self.state
            .lock()
            .lifecycle
            .publish(LifecycleChange::PhaseChanged(phase));
    }

    pub(crate) fn snapshot(&self, phase: EnginePhase) -> LifecycleSnapshot {
        let state = self.state.lock();
        LifecycleSnapshot {
            revision: state.lifecycle.revision,
            events_skipped: state.lifecycle.skipped.load(Ordering::Relaxed),
            phase,
            resources: state
                .entries
                .values()
                .map(|entry| ResourceSnapshot {
                    info: entry.info,
                    draining: entry.draining
                        || !entry.control.graceful.is_admitting()
                        || self.scopes.services.ctx().is_cancelled(),
                    active_work: entry.control.graceful.work().active_work() as u64,
                })
                .collect(),
        }
    }

    pub(crate) fn counts(&self) -> ResourceCounts {
        let mut counts = ResourceCounts::default();
        for entry in self.state.lock().entries.values() {
            match entry.info.tier {
                ResourceTier::EntryPoint => counts.entry_points += 1,
                ResourceTier::Service => counts.services += 1,
                ResourceTier::Network => counts.networks += 1,
                ResourceTier::Handler => counts.handlers += 1,
            }
        }
        counts
    }

    pub(crate) fn resource_count(&self) -> usize {
        self.state.lock().entries.len()
    }

    pub(crate) fn ip_statistics(&self) -> Vec<(IpStackId, plumbd_ip::IpStatistics)> {
        self.state
            .lock()
            .entries
            .iter()
            .filter_map(|(&id, entry)| {
                let stack = entry.payload.downcast_ref::<Arc<crate::ip::Stack>>()?;
                Some((IpStackId(id), stack.statistics.clone()))
            })
            .collect()
    }

    pub(crate) fn inbound_address(&self, id: InboundId) -> Option<SocketAddr> {
        let state = self.state.lock();
        let entry = state.entries.get(&id.0)?;
        let listener = entry
            .payload
            .downcast_ref::<Arc<crate::inbound::Listener>>()?;
        Some(listener.address)
    }

    pub(crate) fn socket<T: Send + 'static>(
        self: &Arc<Self>,
        stack: Option<&Graceful>,
        socket: T,
    ) -> Result<Handle<SocketId, Mutex<Option<T>>>> {
        let graceful = Graceful::new(stack.map_or(&self.scopes.root, Graceful::work));
        self.insert(
            self.alloc_id()?,
            graceful,
            Arc::new(Mutex::new(Some(socket))),
            None,
            stack,
        )
    }

    pub(crate) fn inbound(
        self: &Arc<Self>,
        stack: Option<&Graceful>,
        build: impl FnOnce(InboundId, Graceful) -> crate::inbound::Listener,
    ) -> Result<Inbound> {
        let raw = self.alloc_id()?;
        let graceful = Graceful::new(stack.map_or(&self.scopes.root, Graceful::work));
        let listener = build(InboundId::from_raw(raw), graceful.clone());
        self.insert(raw, graceful, Arc::new(listener), None, stack)
    }

    pub(crate) fn stack_outbound(
        self: &Arc<Self>,
        stack: &Handle<IpStackId, crate::ip::Stack>,
        dialer: plumbd_ip::IpDialer,
    ) -> Result<Outbound> {
        self.insert(
            self.alloc_id()?,
            Graceful::new(&stack.owner.control.clients),
            Arc::new(dialer) as Arc<dyn AnyDialer>,
            None,
            Some(stack.graceful()),
        )
    }

    pub(crate) fn register<I: ResourceId, T: ?Sized + Send + Sync + 'static>(
        self: &Arc<Self>,
        value: Arc<T>,
    ) -> Result<Handle<I, T>> {
        let parent = match I::KIND.tier() {
            ResourceTier::Handler => &self.scopes.handlers,
            _ => &self.scopes.root,
        };
        self.insert(self.alloc_id()?, Graceful::new(parent), value, None, None)
    }

    pub(crate) fn service<I: ResourceId, T: ?Sized + Send + Sync + 'static>(
        self: &Arc<Self>,
        graceful: Graceful,
        value: Arc<T>,
        pool: Option<Arc<dyn ConnectionPool>>,
    ) -> Result<Handle<I, T>> {
        let registration = pool.as_ref().map(|control| {
            let resource = control.clone();
            let engine = control.clone();
            PoolRegistration {
                _resource_drain: graceful
                    .admission()
                    .after_cancel(move |_| resource.begin_drain()),
                _engine_drain: self
                    .scopes
                    .services
                    .ctx()
                    .after_cancel(move |_| engine.begin_drain()),
                control: control.clone(),
            }
        });
        self.insert(self.alloc_id()?, graceful, value, registration, None)
            .inspect_err(|_| {
                if let Some(pool) = pool {
                    pool.begin_drain();
                }
            })
    }

    fn insert<I: ResourceId, T: ?Sized + Send + Sync + 'static>(
        self: &Arc<Self>,
        raw: NonZeroU64,
        graceful: Graceful,
        value: Arc<T>,
        pool: Option<PoolRegistration>,
        stack: Option<&Graceful>,
    ) -> Result<Handle<I, T>> {
        let info = ResourceInfo {
            id: raw.get(),
            kind: I::KIND,
            tier: I::KIND.tier(),
        };
        let clients = match info.tier {
            ResourceTier::Network | ResourceTier::Service => graceful.work().child().0,
            ResourceTier::EntryPoint | ResourceTier::Handler => graceful.work().clone(),
        };
        let control = Control {
            id: raw,
            registry: Arc::downgrade(self),
            graceful,
            clients,
        };
        let weak = Arc::downgrade(&value);
        // Installing the link can close a child synchronously. Do it before
        // taking the registry lock and checking admission for publication.
        let stack_drain = stack.map(|stack| {
            let child = control.graceful.clone();
            stack.admission().after_cancel(move |_| child.begin_drain())
        });
        let registry = Arc::downgrade(self);
        let work = control.graceful.work().clone();
        let admission = control.graceful.admission().after_cancel(move |_| {
            if let Some(registry) = registry.upgrade() {
                let mut state = registry.state.lock();
                let State {
                    entries, lifecycle, ..
                } = &mut *state;
                if let Some(entry) = entries.get_mut(&raw) {
                    lifecycle.draining(entry);
                }
            }
            work.after_idle(move || {
                if let Some(registry) = registry.upgrade() {
                    registry.retire(raw);
                }
            });
        });
        let mut state = self.state.lock();
        if !state.accepting {
            return Err(EngineError::Stopped);
        }
        if !control.graceful.is_admitting() || stack.is_some_and(|s| !s.is_admitting()) {
            return Err(EngineError::Closed);
        }
        let previous = state.entries.insert(
            raw,
            Entry {
                info,
                draining: false,
                _admission: admission,
                control: control.clone(),
                payload: Box::new(value),
                pool,
            },
        );
        debug_assert!(previous.is_none());
        state.lifecycle.publish(LifecycleChange::Admitted(info));
        drop(state);
        Ok(Handle {
            owner: Arc::new(Owner {
                id: I::new(raw),
                value: weak,
                control,
                scopes: self.scopes.clone(),
                _stack_drain: stack_drain,
            }),
        })
    }

    fn retire(&self, id: NonZeroU64) {
        // Destructors can release other handles or inspect the registry.
        let mut state = self.state.lock();
        let Some(mut entry) = state.entries.remove(&id) else {
            return;
        };
        state.lifecycle.release(&mut entry);
        drop(state);
        drop(entry);
    }

    pub(crate) fn reset_pools(&self) {
        self.pool_reset.send_replace(());
        let pools: Vec<_> = self
            .state
            .lock()
            .entries
            .values()
            .filter_map(|e| e.pool.as_ref().map(|pool| pool.control.clone()))
            .collect();
        for pool in pools {
            pool.reset_pools();
        }
    }

    fn controls(&self, tier: ResourceTier) -> Vec<Control> {
        self.state
            .lock()
            .entries
            .values()
            .filter(|e| e.info.tier == tier)
            .map(|e| e.control.clone())
            .collect()
    }

    /// Close all admission synchronously. The returned future joins accepted work.
    pub(crate) fn begin_drain(&self, tier: ResourceTier) -> impl Future<Output = ()> + use<> {
        debug_assert_ne!(tier, ResourceTier::Network);
        let controls = self.controls(tier);
        for control in &controls {
            control.graceful.begin_drain();
        }
        async move {
            for control in controls {
                control.graceful.work().wait().await;
            }
        }
    }

    async fn drain_networks(&self) {
        // Tunnels can use both bound UDP sockets and stack outbounds.
        // Wait for each network's own consumers independently.
        let mut tasks = JoinSet::new();
        for control in self.controls(ResourceTier::Network) {
            tasks.spawn(async move {
                let scope = control.graceful;
                scope.admission().wait().await;
                control.clients.wait().await;
                scope.begin_drain();
                scope.work().wait().await;
            });
        }
        tasks.join_all().await;
    }

    pub(crate) async fn drain_services(&self) {
        // Registered handlers can hold idle connections. Release them before
        // waiting for leases, then stop pooling while accepted work finishes.
        self.begin_drain(ResourceTier::Handler).await;
        self.scopes.services.cancel_with(CancelCause::Draining);
        {
            let mut state = self.state.lock();
            let State {
                entries, lifecycle, ..
            } = &mut *state;
            for entry in entries.values_mut() {
                lifecycle.draining(entry);
            }
        }
        // Accepted requests can still select any network. Network-owned
        // carriers finish when the network releases them.
        for service in self.controls(ResourceTier::Service) {
            service.clients.wait().await;
        }
        self.drain_networks().await;
        self.scopes.root.wait().await;
        self.begin_drain(ResourceTier::Service).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{DefaultPlatformHost, ResolveStream, Resolver};
    use std::{
        sync::mpsc,
        task::{Context as TaskContext, Waker},
    };

    #[tokio::test]
    async fn resolver_drain_joins_the_last_reference_owned_by_a_cancelled_call() {
        struct PendingResolver {
            work: Mutex<Option<Context>>,
            dropped: mpsc::Sender<bool>,
        }
        impl Resolver for PendingResolver {
            fn resolve(&self, _: &Context, _: &str) -> ResolveStream {
                let (tx, stream) = ResolveStream::channel(1);
                stream.with_drop_guard(tx)
            }
        }
        impl Drop for PendingResolver {
            fn drop(&mut self) {
                let owner = self.work.get_mut().take().unwrap();
                let mut cx = TaskContext::from_waker(Waker::noop());
                self.dropped
                    .send(std::pin::pin!(owner.wait()).poll(&mut cx).is_pending())
                    .unwrap();
            }
        }

        let engine = crate::Engine::new(Arc::new(DefaultPlatformHost));
        let (dropped, observed) = mpsc::channel();
        let value = Arc::new(PendingResolver {
            work: Mutex::default(),
            dropped,
        });
        let resolver = engine.create_resolver(value.clone()).unwrap();
        *value.work.lock() = Some(resolver.graceful().work().clone());
        drop(value);
        let mut cx = TaskContext::from_waker(Waker::noop());
        let caller = Context::background();
        let mut request = Box::pin(resolver.resolve_ips(&caller, "pending.test"));
        assert!(request.as_mut().poll(&mut cx).is_pending());
        let mut shutdown = std::pin::pin!(resolver.drain(None));
        assert!(shutdown.as_mut().poll(&mut cx).is_pending());
        drop(request);
        assert_eq!(shutdown.await, ShutdownOutcome::Drained);
        assert!(observed.try_recv().unwrap());
    }
}
