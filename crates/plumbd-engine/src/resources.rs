use crate::{DialScope, EngineError, Result};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, CancelCause, CancelGuard, CancelHandle, ConnLease, Context, CoreError, Graceful,
    ShutdownOutcome, SocketHints, WorkGuard,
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
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Notify, task::JoinSet};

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

define_id!(ResourceId);
define_id!(InboundId);
define_id!(OutboundId);
define_id!(DnsResolverId);
define_id!(SlotId);
define_id!(HandlerId);
define_id!(DnsHandlerId);

impl From<HandlerId> for ResourceId {
    fn from(id: HandlerId) -> Self {
        Self(id.0)
    }
}

impl From<DnsHandlerId> for ResourceId {
    fn from(id: DnsHandlerId) -> Self {
        Self(id.0)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum DnsTarget {
    Forward(DnsResolverId),
    Handler(DnsHandlerId),
}

#[derive(Clone)]
pub(crate) enum Callback {
    Sessions(crate::Handlers),
    Dns(Arc<dyn plumbd_dns::DnsHandler>),
}

impl From<InboundId> for ResourceId {
    fn from(id: InboundId) -> Self {
        Self(id.0)
    }
}

impl From<OutboundId> for ResourceId {
    fn from(id: OutboundId) -> Self {
        Self(id.0)
    }
}

impl From<DnsResolverId> for ResourceId {
    fn from(id: DnsResolverId) -> Self {
        Self(id.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tier {
    EntryPoint,
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundTarget {
    Direct(OutboundId),
    Slot(SlotId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundAddress {
    Socket(SocketAddr),
    Tun(String),
}

pub enum InboundSpec {
    Direct {
        listen: SocketAddr,
        destination: plumbd_core::Endpoint,
        /// Enable connectionless UDP forwarding alongside TCP.
        ///
        /// Because connectionless UDP has no peer-close signal or request/reply
        /// framing, graceful drain closes active UDP peer associations promptly
        /// instead of waiting out `udp_idle_timeout`.
        udp: bool,
        /// Idle lifetime for UDP peer sessions during normal operation.
        /// Defaults to 60 seconds when `None`.
        udp_idle_timeout: Option<Duration>,
    },
    /// L3 TUN inbound (uses `PlatformHost::external_tun_fd` when present,
    /// otherwise creates a platform-managed Linux multi-queue TUN device).
    Tun { config: plumbd_core::TunConfig },
    /// Custom packet-queue TUN inbound for embedded harnesses and rootless tests.
    CustomTun { tun: plumbd_tun::CustomTun },
    /// HTTP/1.1 CONNECT proxy inbound.
    #[cfg(feature = "http-inbound")]
    Http {
        listen: SocketAddr,
        credentials: Option<Credentials>,
    },
    /// SOCKS5 TCP CONNECT + UDP ASSOCIATE proxy inbound.
    #[cfg(feature = "socks5-inbound")]
    Socks5 {
        listen: SocketAddr,
        credentials: Option<Credentials>,
        udp_idle_timeout: Option<Duration>,
    },
    /// Shadowsocks 2022 (SIP022/SIP023) TCP + optional UDP inbound.
    #[cfg(feature = "ss2022-inbound")]
    Shadowsocks2022 {
        listen: SocketAddr,
        config: plumbd_ss2022::server::ServerConfig,
    },
    /// AnyTLS v2 TLS + UoT v2 proxy inbound.
    #[cfg(feature = "anytls-inbound")]
    AnyTls {
        listen: SocketAddr,
        config: plumbd_anytls::server::AnyTlsServerConfig,
    },
    /// Hysteria 2 QUIC/HTTP3 proxy inbound.
    #[cfg(feature = "hysteria2-inbound")]
    Hysteria2 {
        listen: SocketAddr,
        config: plumbd_hysteria2::server::Hysteria2ServerConfig,
    },
}

pub enum OutboundSpec {
    /// Direct IP-only host network outbound (OS sockets).
    System { hints: SocketHints },
    /// Composes a registered DNS resolver with an IP-dialing carrier outbound
    /// to provide domain dialing (incremental RFC 8305 Happy Eyeballs for TCP).
    Resolve {
        resolver: DnsResolverId,
        carrier: OutboundId,
    },
    #[cfg(feature = "http-outbound")]
    Http {
        server: plumbd_core::Endpoint,
        credentials: Option<Credentials>,
        carrier: OutboundId,
    },
    #[cfg(feature = "socks5-outbound")]
    Socks5 {
        server: plumbd_core::Endpoint,
        credentials: Option<Credentials>,
        carrier: OutboundId,
    },
    #[cfg(feature = "ss2022-outbound")]
    Shadowsocks2022 {
        server: plumbd_core::Endpoint,
        method: plumbd_ss2022::CipherMethod,
        password: String,
        carrier: OutboundId,
    },
    #[cfg(feature = "anytls-outbound")]
    AnyTls {
        config: plumbd_anytls::AnyTlsClientConfig,
        carrier: OutboundId,
    },
    #[cfg(feature = "hysteria2-outbound")]
    Hysteria2 {
        config: plumbd_hysteria2::Hysteria2ClientConfig,
        carrier: OutboundId,
    },
    Custom {
        dialer: Arc<dyn AnyDialer>,
        /// Carrier outbounds this outbound depends on (typed to prevent depending on inbounds).
        uses: Vec<OutboundId>,
    },
}

#[derive(Debug, Clone)]
pub struct DnsResolverSpec {
    pub config: DnsConfig,
    /// Carrier outbound used by every DNS upstream transport (UDP/TCP/DoT/DoH/DoQ).
    pub carrier: OutboundId,
}

pub(crate) struct ResolverEntry {
    pub(crate) client: Arc<DnsClient>,
    pub(crate) graceful: Graceful,
    _on_drain: CancelGuard,
}

pub(crate) struct AcquiredResolver {
    pub(crate) client: Arc<DnsClient>,
    pub(crate) ctx: Context,
    pub(crate) cancel: CancelHandle,
    pub(crate) work: WorkGuard,
}

impl ResolverEntry {
    pub(crate) fn acquire(&self, caller_ctx: &Context) -> Result<AcquiredResolver> {
        let (ctx, cancel) = self.graceful.work().child_also_tracked_by(caller_ctx);
        let work = ctx.track().map_err(|_| EngineError::Closed)?;
        if !self.graceful.is_admitting() {
            drop(work);
            return Err(EngineError::Closed);
        }
        Ok(AcquiredResolver {
            client: self.client.clone(),
            ctx,
            cancel,
            work,
        })
    }
}

pub(crate) struct OutboundEntry {
    pub(crate) id: OutboundId,
    pub(crate) dialer: Arc<dyn AnyDialer>,
    pub(crate) graceful: Graceful,
    _on_drain: Option<CancelGuard>,
    on_reset_pools: Option<Arc<dyn Fn() + Send + Sync>>,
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
    cancel: plumbd_core::context::CancelOnDrop,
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

impl OutboundEntry {
    fn acquire(&self, caller_ctx: &Context, scope: DialScope) -> Result<AcquiredOutbound> {
        let resource = self.graceful.work();
        let (ctx, cancel, caller) = match scope {
            DialScope::Operation => {
                let work = caller_ctx.track().map_err(CoreError::Cancelled)?;
                let (ctx, cancel) = resource.child();
                let link = link_cancel(caller_ctx, cancel.clone());
                (ctx, cancel, Caller::Operation { link, _work: work })
            }
            DialScope::Carrier => {
                let (ctx, cancel) = resource.child_also_tracked_by(caller_ctx);
                let link = link_cancel(caller_ctx, cancel.clone());
                (ctx, cancel, Caller::Carrier(link))
            }
        };
        let work = ctx.track().map_err(|cause| {
            if !self.graceful.is_admitting() {
                EngineError::Closed
            } else {
                EngineError::Core(plumbd_core::CoreError::Cancelled(cause))
            }
        })?;
        if !self.graceful.is_admitting() {
            drop(work);
            return Err(EngineError::Closed);
        }
        Ok(AcquiredOutbound {
            id: self.id,
            dialer: self.dialer.clone(),
            ctx,
            cancel: cancel_on_drop_guard(cancel),
            work,
            caller,
        })
    }
}

struct ResourceEntry {
    tier: Tier,
    graceful: Graceful,
    uses: Vec<ResourceId>,
    users: usize,
    closing: bool,
    inbound_address: Option<InboundAddress>,
}

struct GraphState {
    accepting: bool,
    entries: AHashMap<ResourceId, ResourceEntry>,
    slots: AHashMap<SlotId, OutboundId>,
    callbacks: AHashMap<ResourceId, Callback>,
}

impl GraphState {
    /// Validate that every dependency in `uses` is an active service resource
    /// and increment each dependency's `users` count atomically.
    fn retain_dependencies(&mut self, uses: &[ResourceId], label: &str) -> Result<()> {
        if !self.accepting {
            return Err(EngineError::Stopped);
        }
        for dep in uses {
            let Some(entry) = self.entries.get(dep) else {
                return Err(EngineError::NotFound(format!("{label} {dep}")));
            };
            if entry.tier != Tier::Service {
                return Err(EngineError::InvalidConfig(format!(
                    "{label} {dep} is not a service resource"
                )));
            }
            if entry.closing || !entry.graceful.is_admitting() {
                return Err(EngineError::Closed);
            }
        }
        for dep in uses {
            if let Some(entry) = self.entries.get_mut(dep) {
                entry.users += 1;
            }
        }
        Ok(())
    }
}

/// Owns the acyclic resource dependency graph, lock-free hot-path outbound
/// snapshots, make-before-break outbound slots, and caller-independent teardown.
pub(crate) struct ResourceGraph {
    next_id: AtomicU64,
    state: Mutex<GraphState>,
    outbounds: ArcSwap<AHashMap<OutboundId, Arc<OutboundEntry>>>,
    resolvers: ArcSwap<AHashMap<DnsResolverId, Arc<ResolverEntry>>>,
    slot_refs: ArcSwap<AHashMap<SlotId, Arc<ArcSwap<OutboundEntry>>>>,
    changed: Notify,
}

impl ResourceGraph {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(0),
            state: Mutex::new(GraphState {
                accepting: true,
                entries: AHashMap::new(),
                slots: AHashMap::new(),
                callbacks: AHashMap::new(),
            }),
            outbounds: ArcSwap::from_pointee(AHashMap::new()),
            resolvers: ArcSwap::from_pointee(AHashMap::new()),
            slot_refs: ArcSwap::from_pointee(AHashMap::new()),
            changed: Notify::new(),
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

    pub(crate) fn resource_count(&self) -> usize {
        self.state.lock().entries.len()
    }

    pub(crate) fn inbound_address(&self, id: InboundId) -> Option<InboundAddress> {
        self.state
            .lock()
            .entries
            .get(&ResourceId::from(id))
            .and_then(|e| e.inbound_address.clone())
    }

    pub(crate) fn alloc_inbound_id(&self) -> Result<InboundId> {
        let state = self.state.lock();
        if !state.accepting {
            return Err(EngineError::Stopped);
        }
        drop(state);
        Ok(InboundId::from_raw(self.alloc_id()?))
    }

    pub(crate) fn commit_inbound(
        &self,
        id: InboundId,
        graceful: Graceful,
        address: InboundAddress,
        uses: Vec<ResourceId>,
    ) -> Result<()> {
        let rid = ResourceId::from(id);
        let mut state = self.state.lock();
        state.retain_dependencies(&uses, "dependency")?;
        state.entries.insert(
            rid,
            ResourceEntry {
                tier: Tier::EntryPoint,
                graceful,
                uses,
                users: 0,
                closing: false,
                inbound_address: Some(address),
            },
        );
        Ok(())
    }

    pub(crate) fn register_callback(
        &self,
        root: &Context,
        value: Callback,
        uses: Vec<ResourceId>,
    ) -> Result<NonZeroU64> {
        let id = self.alloc_id()?;
        let mut state = self.state.lock();
        state.retain_dependencies(&uses, "handler dependency")?;
        state.entries.insert(
            ResourceId(id),
            ResourceEntry {
                tier: Tier::Service,
                graceful: Graceful::new(root),
                uses,
                users: 0,
                closing: false,
                inbound_address: None,
            },
        );
        state.callbacks.insert(ResourceId(id), value);
        Ok(id)
    }

    pub(crate) fn callback(&self, id: ResourceId) -> Result<(Callback, Graceful)> {
        let state = self.state.lock();
        let entry = state
            .entries
            .get(&id)
            .ok_or_else(|| EngineError::NotFound(format!("handler {id}")))?;
        if entry.closing || !entry.graceful.is_admitting() {
            return Err(EngineError::Closed);
        }
        let callback = state
            .callbacks
            .get(&id)
            .ok_or_else(|| EngineError::NotFound(format!("handler {id}")))?;
        Ok((callback.clone(), entry.graceful.clone()))
    }

    pub(crate) fn register_outbound(
        &self,
        root: &Context,
        dialer: Arc<dyn AnyDialer>,
        uses: Vec<ResourceId>,
    ) -> Result<OutboundId> {
        self.register_outbound_with_graceful(Graceful::new(root), dialer, uses, None, None)
    }

    pub(crate) fn register_outbound_with_graceful(
        &self,
        graceful: Graceful,
        dialer: Arc<dyn AnyDialer>,
        uses: Vec<ResourceId>,
        on_drain: Option<CancelGuard>,
        on_reset_pools: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<OutboundId> {
        let raw = self.alloc_id()?;
        let id = OutboundId::from_raw(raw);
        let rid = ResourceId::from(id);
        let dep_rids = uses;

        let prev_map = {
            let mut state = self.state.lock();
            state.retain_dependencies(&dep_rids, "dependency")?;

            state.entries.insert(
                rid,
                ResourceEntry {
                    tier: Tier::Service,
                    graceful: graceful.clone(),
                    uses: dep_rids,
                    users: 0,
                    closing: false,
                    inbound_address: None,
                },
            );

            let outbound_entry = Arc::new(OutboundEntry {
                id,
                dialer,
                graceful,
                _on_drain: on_drain,
                on_reset_pools,
            });
            let mut next_map = (**self.outbounds.load()).clone();
            next_map.insert(id, outbound_entry);
            self.outbounds.swap(Arc::new(next_map))
        };
        drop(prev_map);

        Ok(id)
    }

    pub(crate) fn register_resolver(
        &self,
        graceful: Graceful,
        client: Arc<DnsClient>,
        uses: Vec<ResourceId>,
    ) -> Result<DnsResolverId> {
        let raw = self.alloc_id()?;
        let id = DnsResolverId::from_raw(raw);
        let rid = ResourceId::from(id);

        let prev_map = {
            let mut state = self.state.lock();
            state.retain_dependencies(&uses, "carrier")?;

            state.entries.insert(
                rid,
                ResourceEntry {
                    tier: Tier::Service,
                    graceful: graceful.clone(),
                    uses,
                    users: 0,
                    closing: false,
                    inbound_address: None,
                },
            );

            let client_for_drain = client.clone();
            let on_drain = graceful
                .admission()
                .after_cancel(move |_| client_for_drain.begin_drain());
            let resolver_entry = Arc::new(ResolverEntry {
                client,
                graceful,
                _on_drain: on_drain,
            });
            let mut next_map = (**self.resolvers.load()).clone();
            next_map.insert(id, resolver_entry);
            self.resolvers.swap(Arc::new(next_map))
        };
        drop(prev_map);

        Ok(id)
    }

    pub(crate) fn reset_pools(&self) {
        let outbounds = self.outbounds.load();
        for entry in outbounds.values() {
            if let Some(reset) = &entry.on_reset_pools {
                reset();
            }
        }
        let resolvers = self.resolvers.load();
        for entry in resolvers.values() {
            entry.client.reset_pools();
        }
    }

    pub(crate) fn resolver_lifetime(&self, id: DnsResolverId) -> Result<Graceful> {
        self.resolvers
            .load()
            .get(&id)
            .map(|entry| entry.graceful.clone())
            .ok_or_else(|| EngineError::NotFound(format!("dns resolver {id}")))
    }

    pub(crate) fn acquire_resolver(
        &self,
        id: DnsResolverId,
        caller_ctx: &Context,
    ) -> Result<AcquiredResolver> {
        let entry = self
            .resolvers
            .load()
            .get(&id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound(format!("dns resolver {id}")))?;
        entry.acquire(caller_ctx)
    }

    pub(crate) fn create_slot(&self, initial: OutboundId) -> Result<SlotId> {
        let raw = self.alloc_id()?;
        let slot_id = SlotId::from_raw(raw);

        let prev_slots = {
            let mut state = self.state.lock();
            if !state.accepting {
                return Err(EngineError::Stopped);
            }
            let target_entry = self
                .outbounds
                .load()
                .get(&initial)
                .cloned()
                .ok_or_else(|| EngineError::NotFound(format!("outbound {initial}")))?;
            let Some(res) = state.entries.get_mut(&ResourceId::from(initial)) else {
                return Err(EngineError::NotFound(format!("outbound {initial}")));
            };
            if res.closing || !res.graceful.is_admitting() {
                return Err(EngineError::Closed);
            }
            res.users += 1;
            state.slots.insert(slot_id, initial);

            let mut next_slots = (**self.slot_refs.load()).clone();
            next_slots.insert(slot_id, Arc::new(ArcSwap::from(target_entry)));
            self.slot_refs.swap(Arc::new(next_slots))
        };
        drop(prev_slots);

        Ok(slot_id)
    }

    pub(crate) fn replace_slot(
        &self,
        slot_id: SlotId,
        replacement: OutboundId,
    ) -> Result<OutboundId> {
        let (prev_id, prev_entry) = {
            let mut state = self.state.lock();
            let Some(&prev_id) = state.slots.get(&slot_id) else {
                return Err(EngineError::NotFound(format!("slot {slot_id}")));
            };
            if prev_id == replacement {
                return Ok(prev_id);
            }

            let new_entry = self
                .outbounds
                .load()
                .get(&replacement)
                .cloned()
                .ok_or_else(|| EngineError::NotFound(format!("outbound {replacement}")))?;
            let Some(new_res) = state.entries.get_mut(&ResourceId::from(replacement)) else {
                return Err(EngineError::NotFound(format!("outbound {replacement}")));
            };
            if new_res.closing || !new_res.graceful.is_admitting() {
                return Err(EngineError::Closed);
            }
            new_res.users += 1;

            if let Some(old_res) = state.entries.get_mut(&ResourceId::from(prev_id)) {
                debug_assert!(old_res.users > 0);
                old_res.users -= 1;
            }
            state.slots.insert(slot_id, replacement);

            let prev_entry = self
                .slot_refs
                .load()
                .get(&slot_id)
                .map(|slot_swap| slot_swap.swap(new_entry));
            self.changed.notify_waiters();
            (prev_id, prev_entry)
        };
        drop(prev_entry);
        Ok(prev_id)
    }

    pub(crate) fn delete_slot(&self, slot_id: SlotId) -> Result<OutboundId> {
        let (prev_id, prev_slots) = {
            let mut state = self.state.lock();
            let Some(prev_id) = state.slots.remove(&slot_id) else {
                return Err(EngineError::NotFound(format!("slot {slot_id}")));
            };
            if let Some(old_res) = state.entries.get_mut(&ResourceId::from(prev_id)) {
                debug_assert!(old_res.users > 0);
                old_res.users -= 1;
            }
            let mut next_slots = (**self.slot_refs.load()).clone();
            next_slots.remove(&slot_id);
            let prev_slots = self.slot_refs.swap(Arc::new(next_slots));
            self.changed.notify_waiters();
            (prev_id, prev_slots)
        };
        drop(prev_slots);
        Ok(prev_id)
    }

    pub(crate) fn clear_slots(&self) {
        let prev_slots = {
            let mut state = self.state.lock();
            let removed: Vec<OutboundId> = state.slots.drain().map(|(_, id)| id).collect();
            for id in removed {
                if let Some(res) = state.entries.get_mut(&ResourceId::from(id)) {
                    debug_assert!(res.users > 0);
                    res.users -= 1;
                }
            }
            let prev = self.slot_refs.swap(Arc::new(AHashMap::new()));
            self.changed.notify_waiters();
            prev
        };
        drop(prev_slots);
    }

    /// Lock-free hot-path outbound acquisition combining slot/outbound resolution,
    /// admission check, and work tracking into one atomic operation. Retries if
    /// a slot was concurrently replaced while acquiring the superseded outbound.
    pub(crate) fn acquire_outbound(
        &self,
        target: OutboundTarget,
        caller_ctx: &Context,
        scope: DialScope,
    ) -> Result<AcquiredOutbound> {
        match target {
            OutboundTarget::Direct(id) => {
                let entry = self
                    .outbounds
                    .load()
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| EngineError::NotFound(format!("outbound {id}")))?;
                entry.acquire(caller_ctx, scope)
            }
            OutboundTarget::Slot(slot_id) => loop {
                let slots = self.slot_refs.load();
                let slot = slots
                    .get(&slot_id)
                    .ok_or_else(|| EngineError::NotFound(format!("slot {slot_id}")))?;
                let entry = slot.load_full();
                match entry.acquire(caller_ctx, scope) {
                    Ok(acquired) => return Ok(acquired),
                    Err(EngineError::Closed) => {
                        let current = slot.load_full();
                        if !Arc::ptr_eq(&entry, &current) {
                            continue;
                        }
                        return Err(EngineError::Closed);
                    }
                    Err(other) => return Err(other),
                }
            },
        }
    }

    /// Delegate caller-independent resource teardown to `Graceful::drain_with`,
    /// sealing admission under the graph mutex without invoking user hooks.
    pub(crate) async fn close_resource(
        self: &Arc<Self>,
        id: ResourceId,
        timeout: Option<Duration>,
        immediate_abort: bool,
    ) -> Result<ShutdownOutcome> {
        let graceful = {
            let mut state = self.state.lock();
            let Some(entry) = state.entries.get_mut(&id) else {
                return Err(EngineError::NotFound(format!("resource {id}")));
            };
            if !entry.closing {
                if entry.users > 0 {
                    return Err(EngineError::HasDependents(entry.users));
                }
                entry.closing = true;
            }
            entry.graceful.clone()
        };

        let graph = self.clone();
        let outcome = graceful
            .drain_with(timeout, immediate_abort, move |_| {
                graph.release_entry(id);
            })
            .await;
        Ok(outcome)
    }

    /// Seal admission on every resource in `tier` simultaneously, then drain
    /// them concurrently so no entry point admits new sessions during drain.
    pub(crate) async fn drain_tier_concurrently(self: &Arc<Self>, tier: Tier) {
        let ids: Vec<ResourceId> = {
            let mut state = self.state.lock();
            let mut ids = Vec::new();
            for (id, entry) in &mut state.entries {
                if entry.tier == tier {
                    entry.closing = true;
                    ids.push(*id);
                }
            }
            ids
        };

        let mut join_set = JoinSet::new();
        for id in ids {
            let graph = self.clone();
            join_set.spawn(async move {
                let _ = graph.close_resource(id, None, false).await;
            });
        }
        while join_set.join_next().await.is_some() {}
    }

    /// Drain all resources in `tier` concurrently in reverse topological order.
    pub(crate) async fn drain_tier_in_dependency_order(self: &Arc<Self>, tier: Tier) {
        loop {
            let ready: Vec<ResourceId> = {
                let state = self.state.lock();
                let mut any_remaining = false;
                let mut wave = Vec::new();
                for (id, entry) in &state.entries {
                    if entry.tier == tier {
                        any_remaining = true;
                        if entry.users == 0 {
                            wave.push(*id);
                        }
                    }
                }
                if !any_remaining {
                    return;
                }
                wave
            };

            if ready.is_empty() {
                let notified = self.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let (any_remaining, has_ready) = {
                    let state = self.state.lock();
                    let mut remaining = false;
                    let mut ready_now = false;
                    for entry in state.entries.values() {
                        if entry.tier == tier {
                            remaining = true;
                            if entry.users == 0 {
                                ready_now = true;
                                break;
                            }
                        }
                    }
                    (remaining, ready_now)
                };
                if !any_remaining {
                    return;
                }
                if !has_ready {
                    notified.await;
                }
                continue;
            }

            let mut join_set = JoinSet::new();
            for id in ready {
                let graph = self.clone();
                join_set.spawn(async move {
                    let _ = graph.close_resource(id, None, false).await;
                });
            }
            while join_set.join_next().await.is_some() {}
        }
    }

    /// Retire every remaining resource on abort in reverse dependency order,
    /// dropping dependent connectors OUTSIDE the graph mutex BEFORE retiring
    /// their carriers.
    pub(crate) fn release_all_on_abort(&self) {
        self.clear_slots();

        loop {
            let (wave_uses, retired_outbounds, retired_resolvers, callbacks) = {
                let mut state = self.state.lock();
                state.accepting = false;
                if state.entries.is_empty() {
                    break;
                }

                let wave: Vec<ResourceId> = state
                    .entries
                    .iter()
                    .filter(|(_, e)| e.users == 0)
                    .map(|(id, _)| *id)
                    .collect();
                debug_assert!(
                    !wave.is_empty(),
                    "resource dependency graph must be acyclic"
                );
                if wave.is_empty() {
                    break;
                }

                let mut uses = Vec::new();
                let mut next_outbounds = (**self.outbounds.load()).clone();
                let mut next_resolvers = (**self.resolvers.load()).clone();
                let mut outbounds_changed = false;
                let mut resolvers_changed = false;

                let mut callbacks = Vec::new();
                for id in wave {
                    if let Some(callback) = state.callbacks.remove(&id) {
                        callbacks.push(callback);
                    }
                    if let Some(entry) = state.entries.remove(&id) {
                        uses.extend(entry.uses);
                    }
                    let out_id = OutboundId::from_raw(id.0);
                    if next_outbounds.remove(&out_id).is_some() {
                        outbounds_changed = true;
                    }
                    let res_id = DnsResolverId::from_raw(id.0);
                    if next_resolvers.remove(&res_id).is_some() {
                        resolvers_changed = true;
                    }
                }

                let retired_outbounds = if outbounds_changed {
                    Some(self.outbounds.swap(Arc::new(next_outbounds)))
                } else {
                    None
                };
                let retired_resolvers = if resolvers_changed {
                    Some(self.resolvers.swap(Arc::new(next_resolvers)))
                } else {
                    None
                };
                (uses, retired_outbounds, retired_resolvers, callbacks)
            };

            drop(callbacks);
            drop(retired_outbounds);
            drop(retired_resolvers);

            let mut state = self.state.lock();
            for dep in wave_uses {
                if let Some(dep_entry) = state.entries.get_mut(&dep) {
                    dep_entry.users = dep_entry.users.saturating_sub(1);
                }
            }
            self.changed.notify_waiters();
        }
    }

    /// Remove `id` from the live graph, drop its connector/resolver snapshot OUTSIDE the
    /// lock, and ONLY THEN decrement its carriers' `users` counts.
    fn release_entry(&self, id: ResourceId) {
        let (uses, retired_outbounds, retired_resolvers, callback) = {
            let mut state = self.state.lock();
            let Some(entry) = state.entries.remove(&id) else {
                return;
            };
            let out_id = OutboundId::from_raw(id.0);
            let retired_outbounds = if self.outbounds.load().contains_key(&out_id) {
                let mut next_map = (**self.outbounds.load()).clone();
                next_map.remove(&out_id);
                Some(self.outbounds.swap(Arc::new(next_map)))
            } else {
                None
            };
            let res_id = DnsResolverId::from_raw(id.0);
            let retired_resolvers = if self.resolvers.load().contains_key(&res_id) {
                let mut next_map = (**self.resolvers.load()).clone();
                next_map.remove(&res_id);
                Some(self.resolvers.swap(Arc::new(next_map)))
            } else {
                None
            };
            (
                entry.uses,
                retired_outbounds,
                retired_resolvers,
                state.callbacks.remove(&id),
            )
        };

        drop(callback);
        drop(retired_outbounds);
        drop(retired_resolvers);

        let mut state = self.state.lock();
        for dep in uses {
            if let Some(dep_entry) = state.entries.get_mut(&dep) {
                debug_assert!(dep_entry.users > 0);
                dep_entry.users -= 1;
            }
        }
        self.changed.notify_waiters();
    }
}

pub(crate) fn link_cancel(from: &Context, to: CancelHandle) -> plumbd_core::CancelGuard {
    from.after_cancel(move |cause| to.cancel_with(cause))
}

pub(crate) fn cancel_on_drop_guard(handle: CancelHandle) -> plumbd_core::context::CancelOnDrop {
    handle.cancel_on_drop(CancelCause::Cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{AnyDialer, BoxFuture, TcpConn, TcpDialer};
    use std::time::Duration;

    struct NoopDialer;
    impl TcpDialer<SocketAddr> for NoopDialer {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async { Err(plumbd_core::CoreError::Closed) })
        }
    }
    impl AnyDialer for NoopDialer {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_tier_in_dependency_order_finishes_when_last_resource_is_closed_concurrently() {
        for _ in 0..64 {
            let (root, _cancel) = Context::root();
            let graph = ResourceGraph::new();
            let out = graph
                .register_outbound(&root, Arc::new(NoopDialer), Vec::new())
                .unwrap();
            let slot = graph.create_slot(out).unwrap();

            let drain_graph = graph.clone();
            let drain = tokio::spawn(async move {
                drain_graph
                    .drain_tier_in_dependency_order(Tier::Service)
                    .await
            });
            let closer_graph = graph.clone();
            let closer = tokio::spawn(async move {
                let _ = closer_graph.delete_slot(slot);
                let _ = closer_graph
                    .close_resource(ResourceId::from(out), None, false)
                    .await;
            });

            tokio::time::timeout(Duration::from_secs(2), async {
                drain.await.unwrap();
                closer.await.unwrap();
            })
            .await
            .expect("drain_tier_in_dependency_order must not stall when tier becomes empty");
        }
    }
}
