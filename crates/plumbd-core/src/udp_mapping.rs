//! A client may share one transport across independently routed IP flows.
//! Each outbound owns a pool. A mapping can outlive all its routes, but
//! never the inbound scope that knows how to deliver its replies.

mod affinity;
#[cfg(test)]
mod model;
pub mod relay;
pub use affinity::{UdpAffinity, UdpMapping};

use crate::{
    Activity, CancelGuard, CancelHandle, ConnectionPool, Context, CoreError, Endpoint, Result,
    TrafficCounters, TrafficSnapshot, UdpFlow, queue,
};
use ahash::AHashMap;
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    hash::{BuildHasher, RandomState},
    net::SocketAddr,
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};
use tokio::{runtime::Handle, sync::OnceCell, task::AbortHandle};

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_IDLE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Client {
    Socket(SocketAddr),
    Association(u64),
}

type LiveRoutes = Arc<Mutex<AHashMap<(Client, SocketAddr), usize>>>;

/// A UDP scope such as an IP interface, protocol association, or QUIC connection.
pub struct UdpScope {
    // A redial may outlive the last affinity lease. Scope the transport's
    // opaque client identifier to this inbound without retaining old leases.
    client_ids: RandomState,
    affinities: affinity::Affinities,
    ctx: Context,
    cancel: CancelHandle,
    live: LiveRoutes,
}

impl Default for UdpScope {
    fn default() -> Self {
        let (ctx, cancel) = Context::root();
        Self {
            ctx,
            cancel,
            client_ids: RandomState::new(),
            affinities: Default::default(),
            live: Arc::default(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    affinity: u64,
    outbound: Option<u64>,
}

type Reply = Box<dyn Fn(SocketAddr, Bytes, &Arc<MappingTraffic>) + Send + Sync>;

impl Drop for UdpScope {
    fn drop(&mut self) {
        self.close();
    }
}

/// Provided only when the inbound can report the actual source of a reply.
pub struct UdpOrigin {
    client_id: u64,
    scope: Context,
    lease: Arc<affinity::Lease>,
    outbound: Option<u64>,
    reply: Reply,
}

impl UdpOrigin {
    pub fn affinity(&self) -> UdpAffinity {
        self.lease.view.clone()
    }

    pub(crate) fn with_outbound(mut self, id: Option<u64>) -> Self {
        self.outbound = id;
        self
    }
}

pub struct RouteClaim {
    _lease: Arc<affinity::Lease>,
    live: LiveRoutes,
    key: (Client, SocketAddr),
}

impl Drop for RouteClaim {
    fn drop(&mut self) {
        let mut live = self.live.lock();
        if let Some(count) = live.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                live.remove(&self.key);
            }
        }
    }
}

impl UdpScope {
    pub fn close(&self) {
        self.cancel.cancel();
    }

    /// Reserve the original address before routing, including for rewritten
    /// and intercepted traffic. A reply via another outbound must never
    /// appear to belong to a live flow on this inbound.
    pub fn bind(
        &self,
        client: SocketAddr,
        target: SocketAddr,
        reply: impl Fn(SocketAddr, Bytes, &Arc<MappingTraffic>) + Send + Sync + 'static,
    ) -> (UdpOrigin, RouteClaim) {
        self.bind_client(Client::Socket(client), target, reply)
    }

    /// Protocol IDs are local to this scope and independent of carrier addresses.
    /// Only IP destinations have an unambiguous reply address for route lookup.
    pub fn bind_association(
        &self,
        id: u64,
        target: &Endpoint,
        flow: UdpFlow,
        reply: impl Fn(SocketAddr, Bytes, &Arc<MappingTraffic>) + Send + Sync + 'static,
    ) -> (UdpFlow, Option<RouteClaim>) {
        let Some(addr) = target.as_ip() else {
            return (flow, None);
        };
        let (origin, claim) = self.bind_client(Client::Association(id), addr, reply);
        (flow.with_origin(origin), Some(claim))
    }

    fn bind_client(
        &self,
        client: Client,
        target: SocketAddr,
        reply: impl Fn(SocketAddr, Bytes, &Arc<MappingTraffic>) + Send + Sync + 'static,
    ) -> (UdpOrigin, RouteClaim) {
        let key = (client, target);
        *self.live.lock().entry(key).or_default() += 1;
        let live = self.live.clone();
        let lease = self.affinities.acquire(&self.ctx, client, target.is_ipv4());
        let origin = UdpOrigin {
            client_id: self.client_ids.hash_one((client, target.is_ipv4())),
            scope: self.ctx.clone(),
            lease: lease.clone(),
            outbound: None,
            reply: Box::new(move |source, payload, traffic| {
                if !live.lock().contains_key(&(client, source)) {
                    reply(source, payload, traffic);
                }
            }),
        };
        (
            origin,
            RouteClaim {
                _lease: lease,
                live: self.live.clone(),
                key,
            },
        )
    }
}

/// Payload counters at the mapping boundary. A forwarded packet can also
/// belong to a route, so mapping and session totals must not be added.
#[derive(Default)]
pub struct MappingTraffic {
    counters: TrafficCounters,
    activity: Activity,
}

impl MappingTraffic {
    pub fn sent(&self, bytes: usize, packets: usize) {
        self.counters.add_tx(bytes as u64, packets as u64);
        self.activity.record();
    }

    pub fn received(&self, bytes: usize) {
        self.counters.add_rx(bytes as u64, 1);
        self.activity.record();
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        self.counters.snapshot()
    }
}

type Peers = AHashMap<SocketAddr, queue::Sender<Bytes>>;

pub struct Replies {
    // An empty table accepts alternate sources. None revokes all delivery.
    peers: Mutex<Option<Peers>>,
    alternate: Reply,
    ipv4: bool,
    pub traffic: Arc<MappingTraffic>,
}

impl Replies {
    /// Never wait on one destination while reading a shared transport.
    pub fn deliver(&self, source: SocketAddr, payload: Bytes) {
        if source.is_ipv4() != self.ipv4 {
            return;
        }
        let routes = self.peers.lock();
        let Some(peers) = routes.as_ref() else { return };
        // Sending or dropping the last sender can synchronously reenter the pool.
        let route = peers.get(&source).cloned();
        drop(routes);
        if let Some(tx) = route {
            let len = payload.len();
            if tx.try_send(payload).is_ok() {
                self.traffic.received(len);
            }
        } else {
            (self.alternate)(source, payload, &self.traffic);
        }
    }
}

pub struct Mapping<T> {
    key: Key,
    pool: Weak<UdpMappings<T>>,
    scope_guard: OnceLock<CancelGuard>,
    affinity: UdpAffinity,
    transport: OnceCell<T>,
    pub replies: Replies,
}

impl<T> Mapping<T> {
    /// Publish only a successfully opened transport. Concurrent destinations
    /// share initialization, and a failed open leaves no visible mapping.
    pub async fn transport<F: Future<Output = Result<T>>>(
        &self,
        open: impl FnOnce() -> F,
    ) -> Result<&T> {
        self.transport
            .get_or_try_init(|| async {
                let transport = open().await?;
                let peers = self.replies.peers.lock();
                if peers.is_none() {
                    return Err(CoreError::Closed);
                }
                if let Some(id) = self.key.outbound {
                    self.affinity.publish(id, &self.replies.traffic);
                }
                Ok(transport)
            })
            .await
    }

    /// Discard this generation on control EOF or transport failure.
    pub fn close(&self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let retired = {
            let mut state = pool.state.lock();
            state
                .entries
                .get(&self.key)
                .is_some_and(|m| std::ptr::eq(m.mapping.as_ref(), self))
                .then(|| state.remove(self.key))
                .flatten()
        };
        drop(retired);
    }
}

struct Idle {
    timer: AbortHandle,
    generation: u64,
}

impl Drop for Idle {
    fn drop(&mut self) {
        self.timer.abort();
    }
}

struct Entry<T> {
    _lease: Arc<affinity::Lease>,
    mapping: Arc<Mapping<T>>,
    idle: Option<Idle>,
}

impl<T> Entry<T> {
    /// Revoke peer delivery and affinity publication while still holding the
    /// pool lock so a superseded generation cannot publish over a replacement.
    fn revoke(&self) -> Option<Peers> {
        let mut peers = self.mapping.replies.peers.lock();
        let retired = peers.take()?;
        if let Some(id) = self.mapping.key.outbound {
            self.mapping
                .affinity
                .retire(id, &self.mapping.replies.traffic);
        }
        Some(retired)
    }
}

impl<T> Drop for Entry<T> {
    fn drop(&mut self) {
        // A transport reader may already have upgraded its weak reference.
        drop(self.revoke());
    }
}

struct State<T> {
    entries: AHashMap<Key, Entry<T>>,
    // Ordered by the transition to zero routes, independent of packet rate.
    idle: BTreeMap<u64, Key>,
    generation: u64,
    draining: bool,
}

impl<T> State<T> {
    fn remove(&mut self, key: Key) -> Option<(Entry<T>, Option<Peers>)> {
        let entry = self.entries.remove(&key)?;
        if let Some(idle) = &entry.idle {
            self.idle.remove(&idle.generation);
        }
        let peers = entry.revoke();
        debug_assert!(peers.is_some());
        Some((entry, peers))
    }
}

pub struct UdpMappings<T> {
    state: Mutex<State<T>>,
    max_idle: usize,
}

impl<T> Default for UdpMappings<T> {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                entries: AHashMap::new(),
                idle: BTreeMap::new(),
                generation: 0,
                draining: false,
            }),
            max_idle: MAX_IDLE,
        }
    }
}

impl<T: Send + Sync> ConnectionPool for UdpMappings<T> {
    fn begin_drain(&self) {
        self.state.lock().draining = true;
        self.reset_pools();
    }

    fn reset_pools(&self) {
        let retired = {
            let mut state = self.state.lock();
            let idle = std::mem::take(&mut state.idle);
            idle.into_values()
                .filter_map(|key| state.remove(key))
                .collect::<Vec<_>>()
        };
        drop(retired);
    }
}

pub struct Registration<T: Send + Sync + 'static> {
    pub mapping: Arc<Mapping<T>>,
    target: SocketAddr,
    close: queue::CloseHandle<Bytes>,
    runtime: Handle,
}

impl<T: Send + Sync + 'static> UdpMappings<T> {
    /// Claim the peer under the pool lock so expiry cannot retire a mapping
    /// between lookup and registration.
    pub fn register(
        self: &Arc<Self>,
        origin: UdpOrigin,
        target: SocketAddr,
    ) -> Result<(Registration<T>, queue::Receiver<Bytes>)> {
        let key = Key {
            affinity: origin.lease.view.id(),
            outbound: origin.outbound,
        };
        let runtime = Handle::try_current().map_err(std::io::Error::other)?;
        let (tx, incoming) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (mapping, replaced) = {
            let mut state = self.state.lock();
            let entry = match state.entries.entry(key) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => e.insert(Entry {
                    _lease: origin.lease.clone(),
                    mapping: Arc::new(Mapping {
                        affinity: origin.lease.view.clone(),
                        pool: Arc::downgrade(self),
                        key,
                        scope_guard: OnceLock::new(),
                        transport: OnceCell::new(),
                        replies: Replies {
                            peers: Mutex::new(Some(Peers::new())),
                            alternate: origin.reply,
                            ipv4: target.is_ipv4(),
                            traffic: Arc::default(),
                        },
                    }),
                    idle: None,
                }),
            };
            let mapping = entry.mapping.clone();
            if let Some(idle) = entry.idle.take() {
                state.idle.remove(&idle.generation);
            }
            let replaced = mapping
                .replies
                .peers
                .lock()
                .as_mut()
                .ok_or(CoreError::Closed)?
                .insert(target, tx);
            (mapping, replaced)
        };
        drop(replaced);
        mapping.scope_guard.get_or_init(|| {
            let weak = Arc::downgrade(&mapping);
            origin.scope.after_cancel(move |_| {
                if let Some(mapping) = weak.upgrade() {
                    mapping.close();
                }
            })
        });
        if origin.scope.is_cancelled() {
            return Err(CoreError::Closed);
        }
        Ok((
            Registration {
                mapping,
                target,
                close: incoming.close_handle(),
                runtime,
            },
            incoming,
        ))
    }
}

impl<T: Send + Sync + 'static> Drop for Registration<T> {
    fn drop(&mut self) {
        self.close.close();
        let Some(pool) = self.mapping.pool.upgrade() else {
            return;
        };
        let key = self.mapping.key;
        let _removed;
        let mut state = pool.state.lock();
        let State {
            entries,
            idle,
            generation,
            draining,
        } = &mut *state;
        let Some(entry) = entries.get_mut(&key) else {
            return;
        };
        if !Arc::ptr_eq(&entry.mapping, &self.mapping) {
            return;
        }
        let mut routes = self.mapping.replies.peers.lock();
        let Some(peers) = routes.as_mut() else { return };
        if !peers
            .get(&self.target)
            .is_some_and(|sender| self.close.matches(sender))
        {
            return;
        }
        _removed = peers.remove(&self.target);
        if !peers.is_empty() {
            return;
        }
        drop(routes);

        let traffic = &self.mapping.replies.traffic;
        debug_assert!(entry.idle.is_none());
        if *draining || traffic.snapshot().tx_packets == 0 {
            let retired = state.remove(key);
            drop(state);
            drop(retired);
            return;
        }
        *generation = generation.wrapping_add(1);
        let generation = *generation;
        let weak = Arc::downgrade(&pool);
        let activity = traffic.activity.clone();
        let timer = self
            .runtime
            .spawn(async move {
                activity.until_idle(IDLE_TIMEOUT).await;
                let Some(pool) = weak.upgrade() else { return };
                // Reacquiring can race the timer after it has already woken.
                let expired = {
                    let mut state = pool.state.lock();
                    state
                        .idle
                        .remove(&generation)
                        .and_then(|key| state.remove(key))
                };
                drop(expired);
            })
            .abort_handle();
        entry.idle = Some(Idle { timer, generation });
        idle.insert(generation, key);
        // Capacity pressure can evict only mappings with no active routes.
        let oldest = (idle.len() > pool.max_idle)
            .then(|| idle.pop_first().map(|(_, oldest)| oldest))
            .flatten();
        let retired = oldest.and_then(|oldest| state.remove(oldest));
        drop(state);
        drop(retired);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[tokio::test]
    async fn reply_wakers_can_reenter_the_mapping_on_send_replacement_and_close() {
        use std::task::{Context as TaskContext, Wake, Waker};

        struct CheckLocks(Weak<Mapping<()>>, mpsc::Sender<(bool, bool)>);
        impl Wake for CheckLocks {
            fn wake(self: Arc<Self>) {
                let mapping = self.0.upgrade().unwrap();
                let pool = mapping.pool.upgrade().unwrap();
                let unlocked = (
                    pool.state.try_lock().is_some(),
                    mapping.replies.peers.try_lock().is_some(),
                );
                self.1.send(unlocked).unwrap();
            }
        }

        let scope = UdpScope::default();
        let target = "198.18.0.1:3478".parse().unwrap();
        let client = "192.0.2.1:43000".parse().unwrap();
        let pool = Arc::new(UdpMappings::<()>::default());
        let open = || {
            let (origin, _claim) = scope.bind(client, target, |_, _, _| unreachable!());
            pool.register(origin, target).unwrap()
        };
        let (route, mut rx) = open();
        let (tx, wakeups) = mpsc::channel();
        let waker = Waker::from(Arc::new(CheckLocks(Arc::downgrade(&route.mapping), tx)));
        let mut cx = TaskContext::from_waker(&waker);
        assert!(rx.poll_recv(&mut cx).is_pending());
        route
            .mapping
            .replies
            .deliver(target, Bytes::from_static(b"ok"));
        assert_eq!(rx.try_recv().unwrap(), b"ok"[..]);

        assert!(rx.poll_recv(&mut cx).is_pending());
        let (_replacement, mut next) = open();
        assert_eq!(rx.try_recv(), Err(queue::TryRecvError::Closed));
        assert!(next.poll_recv(&mut cx).is_pending());
        scope.close();
        assert_eq!(next.try_recv(), Err(queue::TryRecvError::Closed));
        assert_eq!(wakeups.try_iter().collect::<Vec<_>>(), [(true, true); 3]);
    }

    #[tokio::test]
    async fn closed_affinity_hides_mappings_before_transport_cleanup() {
        let scope = UdpScope::default();
        let (origin, _claim) = scope.bind(
            "192.0.2.1:43000".parse().unwrap(),
            "198.18.0.1:3478".parse().unwrap(),
            |_, _, _| unreachable!(),
        );
        let affinity = origin.affinity();
        // Scope cancellation wakes observers before running pool cleanup callbacks.
        let traffic = Arc::new(MappingTraffic::default());
        affinity.publish(7, &traffic);
        let observation = affinity.mapping(7).unwrap();
        scope.close();
        affinity.closed().await;
        assert!(affinity.mapping(7).is_none());
        assert!(affinity.mappings().is_empty());
        affinity.retire(7, &traffic);
        assert_eq!(observation.outbound_id(), 7);
    }

    #[tokio::test(start_paused = true)]
    async fn affinity_spans_pending_sessions_and_idle_mappings_but_not_observers() {
        let scope = UdpScope::default();
        let client = "192.0.2.1:43000".parse().unwrap();
        let a = "198.18.0.1:3478".parse().unwrap();
        let b = "198.18.0.2:3478".parse().unwrap();
        let bind = |target| {
            scope.bind(client, target, |_, data, traffic| {
                traffic.received(data.len())
            })
        };
        let (origin, first) = bind(a);
        let affinity = origin.affinity();
        let (other, second) = bind(b);
        assert_eq!(affinity.id(), other.affinity().id());
        assert_ne!(
            affinity.id(),
            bind("[::1]:3478".parse().unwrap()).0.affinity().id()
        );
        let pool = Arc::new(UdpMappings::<()>::default());
        let (route, _incoming) = pool.register(origin.with_outbound(Some(7)), a).unwrap();
        assert!(affinity.mappings().is_empty());
        route.mapping.transport(|| async { Ok(()) }).await.unwrap();
        route.mapping.replies.traffic.sent(7, 1);
        let observation = affinity.mapping(7).unwrap();
        assert_eq!(observation.outbound_id(), 7);
        assert!(affinity.mapping(8).is_none());
        drop((route, first, other, second));
        assert_eq!(affinity.mappings().len(), 1);
        let (next, claim) = bind(b);
        assert_eq!(next.affinity().id(), affinity.id());
        let (route, _) = pool.register(next.with_outbound(Some(7)), b).unwrap();
        route.mapping.replies.traffic.sent(5, 1);
        assert_eq!(observation.traffic().tx_bytes, 12);
        drop((route, claim));
        let start = tokio::time::Instant::now();
        affinity.closed().await;
        assert_eq!(start.elapsed(), IDLE_TIMEOUT);
        assert!(affinity.mappings().is_empty());
        assert_ne!(bind(a).0.affinity().id(), affinity.id());
    }

    #[tokio::test]
    async fn failed_dial_keeps_only_the_pending_sessions_affinity() {
        let scope = UdpScope::default();
        let client = "192.0.2.1:43000".parse().unwrap();
        let a = "198.18.0.1:3478".parse().unwrap();
        let (origin, claim) = scope.bind(client, a, |_, _, _| unreachable!());
        let affinity = origin.affinity();
        let pool = Arc::new(UdpMappings::<()>::default());
        let (route, _) = pool.register(origin.with_outbound(Some(7)), a).unwrap();
        assert!(
            route
                .mapping
                .transport(|| async { Err(CoreError::Closed) })
                .await
                .is_err()
        );
        assert!(affinity.mapping(7).is_none());
        drop(route);
        assert!(!affinity.is_closed());
        drop(claim);
        assert!(affinity.is_closed());
    }

    #[tokio::test]
    async fn alternate_replies_cannot_shadow_live_routes() {
        let client = "192.0.2.1:43000".parse().unwrap();
        let a = "198.18.0.1:3478".parse().unwrap();
        let b = "198.18.0.2:3478".parse().unwrap();
        let (tx, rx) = mpsc::channel();
        let scope = UdpScope::default();
        let bind = |target| {
            scope.bind(client, target, {
                let tx = tx.clone();
                move |peer, packet, traffic| {
                    tx.send(peer).unwrap();
                    traffic.received(packet.len());
                }
            })
        };
        let one = Arc::new(UdpMappings::<()>::default());
        let two = Arc::new(UdpMappings::<()>::default());
        let (origin, _a_claim) = bind(a);
        let affinity = origin.affinity();
        let (route, _incoming) = one.register(origin.with_outbound(Some(1)), a).unwrap();
        let mapping = &route.mapping;
        mapping.transport(|| async { Ok(()) }).await.unwrap();
        mapping.replies.deliver(b, Bytes::new());
        assert_eq!(rx.try_recv().unwrap(), b);

        let (origin, claim) = bind(b);
        let (old, _retired) = two.register(origin.with_outbound(Some(2)), b).unwrap();
        let (origin, next_claim) = bind(b);
        let (new, mut incoming) = two.register(origin.with_outbound(Some(2)), b).unwrap();
        new.mapping.transport(|| async { Ok(()) }).await.unwrap();
        assert_eq!(affinity.mappings().len(), 2);
        drop(claim);
        drop(old);
        new.mapping.replies.deliver(b, Bytes::from_static(b"new"));
        assert_eq!(incoming.try_recv().unwrap(), b"new"[..]);
        mapping.replies.deliver(b, Bytes::new());
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        assert_eq!(mapping.replies.traffic.snapshot().rx_packets, 1);
        assert_eq!(affinity.mapping(2).unwrap().traffic().rx_bytes, 3);
        drop(new);
        assert!(affinity.mapping(2).is_none());
        assert_eq!(affinity.mapping(1).unwrap().traffic().rx_packets, 1);
        drop(next_claim);
        mapping.replies.deliver(b, Bytes::new());
        assert_eq!(rx.try_recv().unwrap(), b);
    }

    #[tokio::test(start_paused = true)]
    async fn only_forwarded_payload_refreshes_and_counts_toward_the_mapping() {
        let scope = UdpScope::default();
        let client = "192.0.2.1:43000".parse().unwrap();
        let a = "198.18.0.1:3478".parse().unwrap();
        let b = "198.18.0.2:3478".parse().unwrap();
        let pool = Arc::new(UdpMappings::default());
        let (origin, claim) =
            scope.bind(client, a, |_, data, traffic| traffic.received(data.len()));
        let (route, mut incoming) = pool.register(origin, a).unwrap();
        let (alive, expired) = tokio::sync::oneshot::channel::<()>();
        route.mapping.transport.set(alive).unwrap();
        let reader = route.mapping.clone();
        let replies = &reader.replies;
        replies.traffic.sent(10, 2);
        replies.deliver(a, Bytes::from_static(b"known"));
        assert_eq!(incoming.try_recv().unwrap(), b"known"[..]);
        drop((route, claim));
        tokio::time::advance(IDLE_TIMEOUT / 2).await;
        replies.deliver(b, Bytes::from_static(b"peer"));
        let refreshed = tokio::time::Instant::now();
        tokio::time::advance(IDLE_TIMEOUT / 2).await;
        let (_, _other_route) = scope.bind(client, b, |_, _, _| unreachable!());
        replies.deliver(b, Bytes::from_static(b"conflict"));
        replies.deliver("[::1]:3478".parse().unwrap(), Bytes::new());
        assert_eq!(
            replies.traffic.snapshot(),
            TrafficSnapshot {
                tx_packets: 2,
                tx_bytes: 10,
                rx_packets: 2,
                rx_bytes: 9,
            }
        );
        drop(reader);
        assert!(expired.await.is_err());
        assert_eq!(refreshed.elapsed(), IDLE_TIMEOUT);
    }

    #[tokio::test]
    async fn reset_releases_idle_transports_and_drain_prevents_retention() {
        let scope = UdpScope::default();
        let client = "192.0.2.1:43000".parse().unwrap();
        let target = "198.18.0.1:3478".parse().unwrap();
        let pool = Arc::new(UdpMappings::<()>::default());
        let open = || {
            let (origin, _claim) = scope.bind(client, target, |_, _, _| unreachable!());
            pool.register(origin, target).unwrap().0
        };
        let unused = open();
        let first = Arc::downgrade(&unused.mapping);
        drop(unused);
        assert!(first.upgrade().is_none());

        let route = open();
        let second = Arc::downgrade(&route.mapping);
        route.mapping.replies.traffic.sent(0, 1);
        drop(route);
        assert!(second.upgrade().is_some());
        pool.reset_pools();
        assert!(second.upgrade().is_none());

        let route = open();
        let third = Arc::downgrade(&route.mapping);
        route.mapping.replies.traffic.sent(1, 1);
        pool.begin_drain();
        assert!(third.upgrade().is_some());
        drop(route);
        assert!(third.upgrade().is_none());
    }

    #[tokio::test]
    async fn capacity_evicts_only_the_oldest_idle_mapping() {
        let scope = UdpScope::default();
        let target = "198.18.0.1:3478".parse().unwrap();
        let pool = Arc::new(UdpMappings::<()> {
            max_idle: 2,
            ..Default::default()
        });
        let open = |port| {
            let client = SocketAddr::from(([192, 0, 2, 1], port));
            let (origin, _claim) = scope.bind(client, target, |_, _, _| unreachable!());
            let (route, _) = pool.register(origin, target).unwrap();
            route.mapping.replies.traffic.sent(1, 1);
            route
        };
        let first = Arc::downgrade(&open(1).mapping);
        let second = Arc::downgrade(&open(2).mapping);
        let active = open(1);
        assert!(first.ptr_eq(&Arc::downgrade(&active.mapping)));
        let third = Arc::downgrade(&open(3).mapping);
        let fourth = Arc::downgrade(&open(4).mapping);
        assert!(second.upgrade().is_none());
        assert!(third.upgrade().is_some());
        assert!(fourth.upgrade().is_some());
        drop(active);
        assert!(third.upgrade().is_none());
        assert!(first.upgrade().is_some());
        scope.close();
        assert!(first.upgrade().is_none());
        assert!(fourth.upgrade().is_none());
    }

    #[tokio::test]
    async fn a_reader_in_flight_cannot_forward_after_revocation() {
        let scope = UdpScope::default();
        let target = "198.18.0.1:3478".parse().unwrap();
        let client = "192.0.2.1:43000".parse().unwrap();
        let pool = Arc::new(UdpMappings::<()>::default());
        let (origin, claim) = scope.bind(client, target, |_, data, traffic| {
            traffic.received(data.len())
        });
        let (route, _incoming) = pool.register(origin, target).unwrap();
        let reader = route.mapping.clone();
        reader.replies.traffic.sent(1, 1);
        drop((route, claim));
        pool.reset_pools();
        reader.replies.deliver(target, Bytes::from_static(b"late"));
        assert_eq!(reader.replies.traffic.snapshot().rx_packets, 0);
    }

    #[tokio::test]
    async fn retiring_a_replaced_route_cannot_release_its_successor() {
        let scope = UdpScope::default();
        let target = "198.18.0.1:3478".parse().unwrap();
        let client = "192.0.2.1:43000".parse().unwrap();
        let pool = Arc::new(UdpMappings::<()>::default());
        let open = || {
            let (origin, _claim) = scope.bind(client, target, |_, _, _| unreachable!());
            pool.register(origin, target).unwrap().0
        };
        // Both readers are gone, but the newer upload still owns its route.
        let old = open();
        let new = open();
        drop(old);
        let current = open();
        assert!(Arc::ptr_eq(&new.mapping, &current.mapping));
        current.mapping.close();
        let replacement = open();
        assert!(!Arc::ptr_eq(&current.mapping, &replacement.mapping));
        drop((new, current));
        assert!(Arc::ptr_eq(&open().mapping, &replacement.mapping));
    }

    #[tokio::test]
    async fn superseded_opener_cannot_overwrite_or_retire_replacement_counters() {
        let scope = UdpScope::default();
        let client = "192.0.2.1:43000".parse().unwrap();
        let target = "198.18.0.1:3478".parse().unwrap();
        let pool = Arc::new(UdpMappings::<()>::default());

        let (origin, old_claim) = scope.bind(client, target, |_, _, _| unreachable!());
        let affinity = origin.affinity();
        let (old, _old_rx) = pool
            .register(origin.with_outbound(Some(7)), target)
            .unwrap();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let old_mapping = old.mapping.clone();
        let opener = tokio::spawn(async move {
            old_mapping
                .transport(|| async move {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                    Ok(())
                })
                .await
                .map(|_| ())
        });
        entered_rx.await.unwrap();

        // Remove the old generation under the pool lock while keeping the
        // retired Entry alive across replacement registration and old opener
        // completion, exercising the window before Entry::drop runs.
        let retired = pool.state.lock().remove(old.mapping.key);
        assert!(retired.is_some());
        let (origin, _new_claim) = scope.bind(client, target, |_, _, _| unreachable!());
        let (new, _new_rx) = pool
            .register(origin.with_outbound(Some(7)), target)
            .unwrap();
        new.mapping.transport(|| async { Ok(()) }).await.unwrap();
        new.mapping.replies.traffic.sent(99, 1);
        assert_eq!(affinity.mapping(7).unwrap().traffic().tx_bytes, 99);

        let _ = release_tx.send(());
        assert!(matches!(opener.await.unwrap(), Err(CoreError::Closed)));
        assert_eq!(affinity.mapping(7).unwrap().traffic().tx_bytes, 99);
        drop((retired, old, old_claim));
        assert_eq!(affinity.mapping(7).unwrap().traffic().tx_bytes, 99);
    }
}
