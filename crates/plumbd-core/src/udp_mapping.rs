//! A client may share one transport across independently routed IP flows.
//! Each outbound owns a pool. A mapping can outlive all its routes, but
//! never the inbound scope that knows how to deliver its replies.

use crate::{
    Activity, CancelGuard, CancelHandle, ConnectionPool, Context, CoreError, Result,
    TrafficCounters, TrafficSnapshot, queue,
};
use ahash::AHashMap;
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{runtime::Handle, sync::OnceCell, task::AbortHandle};

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_IDLE: usize = 4096;

type LiveRoutes = Arc<Mutex<AHashMap<(SocketAddr, SocketAddr), usize>>>;

/// One TUN instance or one SOCKS5 control connection.
pub struct UdpScope {
    id: u64,
    ctx: Context,
    cancel: CancelHandle,
    live: LiveRoutes,
}

impl Default for UdpScope {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let (ctx, cancel) = Context::root();
        Self {
            ctx,
            cancel,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            live: Arc::default(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    scope: u64,
    client: SocketAddr,
    ipv4: bool,
}

type Reply = Box<dyn Fn(SocketAddr, Bytes, &Arc<MappingTraffic>) + Send + Sync>;

impl Drop for UdpScope {
    fn drop(&mut self) {
        self.close();
    }
}

/// Provided only when the inbound can report the actual source of a reply.
pub struct UdpOrigin {
    ctx: Context,
    scope: u64,
    client: SocketAddr,
    reply: Reply,
}

pub struct RouteClaim {
    live: LiveRoutes,
    key: (SocketAddr, SocketAddr),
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
        let key = (client, target);
        *self.live.lock().entry(key).or_default() += 1;
        let live = self.live.clone();
        let origin = UdpOrigin {
            ctx: self.ctx.clone(),
            scope: self.id,
            client,
            reply: Box::new(move |source, payload, traffic| {
                if !live.lock().contains_key(&(client, source)) {
                    reply(source, payload, traffic);
                }
            }),
        };
        (
            origin,
            RouteClaim {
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
        if let Some(tx) = peers.get(&source) {
            let len = payload.len();
            if tx.try_send(payload).is_ok() {
                self.traffic.received(len);
            }
        } else {
            drop(routes);
            (self.alternate)(source, payload, &self.traffic);
        }
    }
}

pub struct Mapping<T> {
    key: Key,
    pool: Weak<UdpMappings<T>>,
    scope_guard: OnceLock<CancelGuard>,
    pub transport: OnceCell<T>,
    pub replies: Replies,
}

impl<T> Mapping<T> {
    /// Discard this generation on control EOF or transport failure.
    pub fn close(&self) {
        if let Some(pool) = self.pool.upgrade() {
            let mut state = pool.state.lock();
            if state
                .entries
                .get(&self.key)
                .is_some_and(|m| std::ptr::eq(m.mapping.as_ref(), self))
            {
                state.remove(self.key);
            }
        }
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
    mapping: Arc<Mapping<T>>,
    idle: Option<Idle>,
}

impl<T> Drop for Entry<T> {
    fn drop(&mut self) {
        // A transport reader may already have upgraded its weak reference.
        self.mapping.replies.peers.lock().take();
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
    fn remove(&mut self, key: Key) -> Option<Entry<T>> {
        let entry = self.entries.remove(&key)?;
        if let Some(idle) = &entry.idle {
            self.idle.remove(&idle.generation);
        }
        Some(entry)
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
                .filter_map(|key| state.entries.remove(&key))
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
            scope: origin.scope,
            client: origin.client,
            ipv4: target.is_ipv4(),
        };
        let runtime = Handle::try_current().map_err(std::io::Error::other)?;
        let (tx, incoming) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let mapping = {
            let mut state = self.state.lock();
            let entry = state.entries.entry(key).or_insert_with(|| Entry {
                mapping: Arc::new(Mapping {
                    pool: Arc::downgrade(self),
                    key,
                    scope_guard: OnceLock::new(),
                    transport: OnceCell::new(),
                    replies: Replies {
                        peers: Mutex::new(Some(Peers::new())),
                        alternate: origin.reply,
                        ipv4: key.ipv4,
                        traffic: Arc::default(),
                    },
                }),
                idle: None,
            });
            let mapping = entry.mapping.clone();
            if let Some(idle) = entry.idle.take() {
                state.idle.remove(&idle.generation);
            }
            mapping
                .replies
                .peers
                .lock()
                .as_mut()
                .ok_or(CoreError::Closed)?
                .insert(target, tx);
            mapping
        };
        mapping.scope_guard.get_or_init(|| {
            let weak = Arc::downgrade(&mapping);
            origin.ctx.after_cancel(move |_| {
                if let Some(mapping) = weak.upgrade() {
                    mapping.close();
                }
            })
        });
        if origin.ctx.is_cancelled() {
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
        peers.remove(&self.target);
        if !peers.is_empty() {
            return;
        }
        drop(routes);

        let traffic = &self.mapping.replies.traffic;
        debug_assert!(entry.idle.is_none());
        if *draining || traffic.snapshot().tx_packets == 0 {
            entries.remove(&key);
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
                        .and_then(|key| state.entries.remove(&key))
                };
                drop(expired);
            })
            .abort_handle();
        entry.idle = Some(Idle { timer, generation });
        idle.insert(generation, key);
        // Capacity pressure can evict only mappings with no active routes.
        let retired = if idle.len() > pool.max_idle {
            idle.pop_first()
                .and_then(|(_, oldest)| entries.remove(&oldest))
        } else {
            None
        };
        drop(state);
        drop(retired);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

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
        let (route, _incoming) = one.register(origin, a).unwrap();
        let mapping = &route.mapping;
        mapping.replies.deliver(b, Bytes::new());
        assert_eq!(rx.try_recv().unwrap(), b);

        let (origin, claim) = bind(b);
        let (old, _retired) = two.register(origin, b).unwrap();
        let (origin, next_claim) = bind(b);
        let (new, mut incoming) = two.register(origin, b).unwrap();
        drop(claim);
        drop(old);
        new.mapping.replies.deliver(b, Bytes::from_static(b"new"));
        assert_eq!(incoming.try_recv().unwrap(), b"new"[..]);
        mapping.replies.deliver(b, Bytes::new());
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        assert_eq!(mapping.replies.traffic.snapshot().rx_packets, 1);
        assert_eq!(new.mapping.replies.traffic.snapshot().rx_bytes, 3);
        drop(new);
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
}
