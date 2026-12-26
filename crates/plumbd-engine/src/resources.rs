use crate::{DialCounters, DialScope, EngineError, Result};
use ahash::AHashMap;
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, CancelCause, CancelGuard, CancelHandle, CancelOnDrop, ConnLease, ConnectionPool,
    Context, CoreError, Graceful, ShutdownOutcome, WorkGuard,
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
use tokio::{sync::watch, task::JoinSet};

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

define_id!(InboundId);
define_id!(IpStackId);
define_id!(OutboundId);
define_id!(DnsClientId);
define_id!(ResolverId);
define_id!(HandlerId);
define_id!(DnsHandlerId);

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
pub(crate) enum Tier {
    EntryPoint,
    Network,
    Handler,
    Service,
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
        self.graceful().is_admitting() && !self.owner.services.is_cancelled()
    }

    /// Stop new work and wait for accepted work, aborting on timeout.
    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        self.owner.control.close(timeout, false).await
    }

    /// Revoke accepted work, including connections held by other callers.
    pub async fn abort(&self) {
        self.owner.control.close(None, true).await;
    }

    pub(crate) fn graceful(&self) -> &Graceful {
        &self.owner.control.graceful
    }

    pub(crate) fn retire_when_idle(&self) {
        self.owner.control.retire_when_idle();
    }

    pub(crate) fn get(&self) -> Result<Arc<T>> {
        self.admit(None)
    }

    // Work is tracked before checking admission. During whole-engine drain
    // an admitted opener can still make nested calls through its own context.
    // A resource-specific drain closes admission even to those calls.
    fn admit(&self, caller: Option<&Context>) -> Result<Arc<T>> {
        if !self.graceful().is_admitting() {
            return Err(EngineError::Closed);
        }
        if self.owner.services.is_cancelled() {
            let registry = self
                .owner
                .control
                .registry
                .upgrade()
                .ok_or(EngineError::Closed)?;
            if !caller.is_some_and(|ctx| ctx.is_descendant_of(&registry.root)) {
                return Err(EngineError::Closed);
            }
        }
        self.owner.value.upgrade().ok_or(EngineError::Closed)
    }

    pub(crate) fn call(&self, parent: &Context) -> Result<(Arc<T>, Call)> {
        let call = Call::new(self.graceful(), parent)?;
        Ok((self.admit(Some(parent))?, call))
    }
}

impl<T> Handle<(), T> {
    /// A bound socket stops accepting new work at prepare_connect. Keep its
    /// reservation and the network it needs alive until the dial lease ends.
    pub(crate) fn into_connection(self) -> Result<(ConnLease, Weak<T>)> {
        let lease = ConnLease::new(self.graceful().work())?;
        if !self.is_admitting() {
            return Err(EngineError::Closed);
        }
        let control = &self.owner.control;
        let registry = control.registry.upgrade().ok_or(EngineError::Stopped)?;
        let mut state = registry.state.lock();
        if !state.accepting {
            return Err(EngineError::Stopped);
        }
        let entry = state
            .entries
            .get_mut(&control.id)
            .ok_or(EngineError::Closed)?;
        debug_assert_eq!(entry.tier, Tier::EntryPoint);
        entry.tier = Tier::Service;
        Ok((lease, self.owner.value.clone()))
    }
}

pub(crate) struct Call {
    pub(crate) ctx: Context,
    _link: CancelGuard,
    _cancel: CancelOnDrop,
    _work: WorkGuard,
}

impl Call {
    pub(crate) fn new(graceful: &Graceful, parent: &Context) -> Result<Self> {
        let (ctx, cancel) = graceful.work().child_also_tracked_by(parent);
        let work = ctx.track().map_err(|_| EngineError::Closed)?;
        Ok(Self {
            ctx,
            _link: parent.link_cancel(cancel.clone()),
            _cancel: cancel.cancel_on_drop(CancelCause::Cancelled),
            _work: work,
        })
    }

    pub(crate) fn into_lease(self) -> ConnLease {
        ConnLease::from_parts(self.ctx, self._cancel, self._work, Some(self._link))
    }
}

enum Caller {
    Operation { link: CancelGuard, _work: WorkGuard },
    Carrier(CancelGuard),
}

pub(crate) struct AcquiredOutbound {
    pub(crate) id: OutboundId,
    pub(crate) dialer: Arc<dyn AnyDialer>,
    pub(crate) ctx: Context,
    caller: Caller,
    cancel: CancelOnDrop,
    work: WorkGuard,
}

impl AcquiredOutbound {
    pub(crate) fn into_lease(self) -> Result<ConnLease> {
        let owner = match self.caller {
            Caller::Carrier(link) => Some(link),
            Caller::Operation { link, .. } => {
                // If cancellation already took the hook, it can still revoke this
                // context. Never hand a raced connection to a relay or pool.
                if !link.unregister() {
                    return Err(CoreError::Cancelled(
                        self.ctx.cause().unwrap_or(CancelCause::Cancelled),
                    )
                    .into());
                }
                None
            }
        };
        Ok(ConnLease::from_parts(
            self.ctx,
            self.cancel,
            self.work,
            owner,
        ))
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
        let services = self.owner.services.clone();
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
        let resource = self.graceful().work();
        let (ctx, cancel, caller) = match scope {
            DialScope::Operation => {
                let work = caller_ctx.track().map_err(CoreError::Cancelled)?;
                let (ctx, cancel) = resource.child();
                let link = caller_ctx.link_cancel(cancel.clone());
                (ctx, cancel, Caller::Operation { link, _work: work })
            }
            DialScope::Carrier => {
                let (ctx, cancel) = resource.child_also_tracked_by(caller_ctx);
                let link = caller_ctx.link_cancel(cancel.clone());
                (ctx, cancel, Caller::Carrier(link))
            }
        };
        let work = ctx.track().map_err(|cause| {
            if !self.graceful().is_admitting() {
                EngineError::Closed
            } else {
                EngineError::Core(CoreError::Cancelled(cause))
            }
        })?;
        Ok(AcquiredOutbound {
            id: self.id(),
            dialer: self.admit(Some(caller_ctx))?,
            ctx,
            cancel: cancel.cancel_on_drop(CancelCause::Cancelled),
            work,
            caller,
        })
    }
}

#[derive(Clone)]
struct Control {
    id: NonZeroU64,
    registry: Weak<Registry>,
    graceful: Graceful,
}

impl Control {
    fn retire_when_idle(&self) {
        self.graceful.begin_drain();
        let registry = self.registry.clone();
        let id = self.id;
        self.graceful.work().after_idle(move || {
            if let Some(registry) = registry.upgrade() {
                registry.retire(id);
            }
        });
    }

    fn retire(&self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.retire(self.id);
        }
    }

    async fn close(&self, timeout: Option<Duration>, abort: bool) -> ShutdownOutcome {
        let control = self.clone();
        self.graceful
            .drain_with(timeout, abort, move |_| control.retire())
            .await
    }
}

// The registry holds the payload until accepted work finishes. Closing a
// resource releases its captures even if policy keeps a handle to it.
struct Owner<I, T: ?Sized> {
    id: I,
    value: Weak<T>,
    services: Context,
    control: Control,
    _stack_drain: Option<CancelGuard>,
}

impl<I, T: ?Sized> Drop for Owner<I, T> {
    fn drop(&mut self) {
        if self.control.graceful.is_admitting() {
            self.control.retire_when_idle();
        }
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

struct Entry {
    tier: Tier,
    control: Control,
    payload: Box<dyn std::any::Any + Send + Sync>,
    pool: Option<PoolRegistration>,
}

struct State {
    accepting: bool,
    entries: AHashMap<NonZeroU64, Entry>,
}

/// Supervises shutdown without retaining an owning handle to any resource.
pub(crate) struct Registry {
    pub(crate) dials: DialCounters,
    root: Context,
    services: Context,
    stop_services: CancelHandle,
    pool_reset: watch::Sender<()>,
    next_id: AtomicU64,
    state: Mutex<State>,
}

impl Registry {
    pub(crate) fn new(root: Context) -> Arc<Self> {
        let (services, stop_services) = root.child();
        Arc::new(Self {
            dials: Default::default(),
            root,
            services,
            stop_services,
            pool_reset: watch::Sender::new(()),
            next_id: AtomicU64::new(0),
            state: Mutex::new(State {
                accepting: true,
                entries: AHashMap::new(),
            }),
        })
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

    pub(crate) fn counts(&self) -> ResourceCounts {
        let mut counts = ResourceCounts::default();
        for entry in self.state.lock().entries.values() {
            match entry.tier {
                Tier::EntryPoint => counts.entry_points += 1,
                Tier::Service => counts.services += 1,
                Tier::Network => counts.networks += 1,
                Tier::Handler => counts.handlers += 1,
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
    ) -> Result<Handle<(), Mutex<Option<T>>>> {
        let graceful = Graceful::new(stack.map_or(&self.root, Graceful::work));
        self.insert(
            self.control(self.alloc_id()?, graceful),
            |_| (),
            Arc::new(Mutex::new(Some(socket))),
            Tier::EntryPoint,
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
        let graceful = Graceful::new(stack.map_or(&self.root, Graceful::work));
        let listener = build(InboundId::from_raw(raw), graceful.clone());
        self.insert(
            self.control(raw, graceful),
            InboundId,
            Arc::new(listener),
            Tier::EntryPoint,
            None,
            stack,
        )
    }

    pub(crate) fn stack_outbound(
        self: &Arc<Self>,
        stack: &Graceful,
        dialer: plumbd_ip::IpDialer,
    ) -> Result<Outbound> {
        self.insert(
            self.control(self.alloc_id()?, Graceful::new(stack.work())),
            OutboundId,
            Arc::new(dialer) as Arc<dyn AnyDialer>,
            Tier::Service,
            None,
            Some(stack),
        )
    }

    pub(crate) fn register<I, T: ?Sized + Send + Sync + 'static>(
        self: &Arc<Self>,
        id: fn(NonZeroU64) -> I,
        value: Arc<T>,
        tier: Tier,
    ) -> Result<Handle<I, T>> {
        self.insert(
            self.control(self.alloc_id()?, Graceful::new(&self.root)),
            id,
            value,
            tier,
            None,
            None,
        )
    }

    pub(crate) fn service<I, T: ?Sized + Send + Sync + 'static>(
        self: &Arc<Self>,
        id: fn(NonZeroU64) -> I,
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
                _engine_drain: self.services.after_cancel(move |_| engine.begin_drain()),
                control: control.clone(),
            }
        });
        self.insert(
            self.control(self.alloc_id()?, graceful),
            id,
            value,
            Tier::Service,
            registration,
            None,
        )
        .inspect_err(|_| {
            if let Some(pool) = pool {
                pool.begin_drain();
            }
        })
    }

    fn control(self: &Arc<Self>, id: NonZeroU64, graceful: Graceful) -> Control {
        Control {
            id,
            registry: Arc::downgrade(self),
            graceful,
        }
    }

    fn insert<I, T: ?Sized + Send + Sync + 'static>(
        self: &Arc<Self>,
        control: Control,
        id: fn(NonZeroU64) -> I,
        value: Arc<T>,
        tier: Tier,
        pool: Option<PoolRegistration>,
        stack: Option<&Graceful>,
    ) -> Result<Handle<I, T>> {
        let raw = control.id;
        let weak = Arc::downgrade(&value);
        let mut state = self.state.lock();
        if !state.accepting {
            return Err(EngineError::Stopped);
        }
        let previous = state.entries.insert(
            raw,
            Entry {
                tier,
                control: control.clone(),
                payload: Box::new(value),
                pool,
            },
        );
        debug_assert!(previous.is_none());
        drop(state);
        // A stack can already be closing. The callback may retire this entry
        // synchronously, so install it only after publishing and unlocking.
        let stack_drain = stack.map(|stack| {
            let child = control.clone();
            stack
                .admission()
                .after_cancel(move |_| child.retire_when_idle())
        });
        if stack.is_some_and(|stack| !stack.is_admitting()) {
            control.retire_when_idle();
            return Err(EngineError::Closed);
        }
        Ok(Handle {
            owner: Arc::new(Owner {
                id: id(raw),
                value: weak,
                control,
                services: self.services.clone(),
                _stack_drain: stack_drain,
            }),
        })
    }

    fn retire(&self, id: NonZeroU64) {
        // Destructors can release other handles or inspect the registry.
        let entry = self.state.lock().entries.remove(&id);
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

    fn controls(&self, tier: Tier) -> Vec<Control> {
        self.state
            .lock()
            .entries
            .values()
            .filter(|e| e.tier == tier)
            .map(|e| e.control.clone())
            .collect()
    }

    pub(crate) async fn drain_tier(&self, tier: Tier) {
        let mut tasks = JoinSet::new();
        for control in self.controls(tier) {
            if tier != Tier::Network {
                control.graceful.begin_drain();
            }
            tasks.spawn(async move {
                if tier == Tier::Network {
                    // A tunnel starts after the network that supplies its UDP
                    // socket. Wait for those consumers independently so stacks
                    // with no dependents can finish in parallel.
                    control.graceful.admission().wait().await;
                }
                control.close(None, false).await;
            });
        }
        tasks.join_all().await;
    }

    pub(crate) async fn drain_services(&self) {
        // Registered handlers can hold idle connections. Release them before
        // waiting for leases, then stop pooling while accepted work finishes.
        self.drain_tier(Tier::Handler).await;
        self.stop_services.cancel_with(CancelCause::Draining);
        // An admitted operation can still open a connection through a carrier.
        // Keep the packet workers alive until those operations release their leases.
        for service in self.controls(Tier::Service) {
            service.graceful.work().wait().await;
        }
        self.drain_tier(Tier::Network).await;
        self.root.wait().await;
        self.drain_tier(Tier::Service).await;
    }

    pub(crate) fn release_all_on_abort(&self) {
        let entries = std::mem::take(&mut self.state.lock().entries);
        drop(entries);
    }
}
