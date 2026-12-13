//! A client may share one transport across independently routed IP flows.
//! The pool belongs to an outbound. Only live flows keep the transport alive.

use crate::queue;
use ahash::AHashMap;
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::OnceCell;

type LiveRoutes = Arc<Mutex<AHashMap<(SocketAddr, SocketAddr), usize>>>;

/// One TUN instance or one SOCKS5 control connection.
pub struct UdpScope {
    id: u64,
    live: LiveRoutes,
}

impl Default for UdpScope {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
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

type Reply = Box<dyn Fn(SocketAddr, Bytes) + Send + Sync>;

/// Provided only when the inbound can report the actual source of a reply.
pub struct UdpOrigin {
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
    /// Reserve the original address before routing, including for rewritten
    /// and intercepted traffic. A reply via another outbound must never
    /// appear to belong to a live flow on this inbound.
    pub fn bind(
        &self,
        client: SocketAddr,
        target: SocketAddr,
        reply: impl Fn(SocketAddr, Bytes) + Send + Sync + 'static,
    ) -> (UdpOrigin, RouteClaim) {
        let key = (client, target);
        *self.live.lock().entry(key).or_default() += 1;
        let live = self.live.clone();
        let origin = UdpOrigin {
            scope: self.id,
            client,
            reply: Box::new(move |source, payload| {
                if !live.lock().contains_key(&(client, source)) {
                    reply(source, payload);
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

pub struct UdpMappings<T>(Mutex<AHashMap<Key, Weak<Mapping<T>>>>);

impl<T> Default for UdpMappings<T> {
    fn default() -> Self {
        Self(Mutex::new(AHashMap::new()))
    }
}

pub struct Mapping<T> {
    pool: Arc<UdpMappings<T>>,
    key: Key,
    pub transport: OnceCell<T>,
    pub replies: Arc<Replies>,
}

impl<T> Drop for Mapping<T> {
    fn drop(&mut self) {
        let mut pool = self.pool.0.lock();
        if pool
            .get(&self.key)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
        {
            pool.remove(&self.key);
        }
    }
}

pub struct Replies {
    peers: Mutex<AHashMap<SocketAddr, queue::Sender<Bytes>>>,
    alternate: Reply,
    ipv4: bool,
}

impl Replies {
    /// Never wait on one destination while reading a shared transport.
    pub fn deliver(&self, source: SocketAddr, payload: Bytes) {
        if source.is_ipv4() != self.ipv4 {
            return;
        }
        let peers = self.peers.lock();
        if let Some(tx) = peers.get(&source) {
            let _ = tx.try_send(payload);
        } else {
            drop(peers);
            (self.alternate)(source, payload);
        }
    }
}

impl<T> UdpMappings<T> {
    pub fn acquire(self: &Arc<Self>, origin: UdpOrigin, target: SocketAddr) -> Arc<Mapping<T>> {
        let key = Key {
            scope: origin.scope,
            client: origin.client,
            ipv4: target.is_ipv4(),
        };
        let mut pool = self.0.lock();
        if let Some(mapping) = pool.get(&key).and_then(Weak::upgrade) {
            return mapping;
        }
        let mapping = Arc::new(Mapping {
            pool: self.clone(),
            key,
            transport: OnceCell::new(),
            replies: Arc::new(Replies {
                peers: Mutex::new(AHashMap::new()),
                alternate: origin.reply,
                ipv4: key.ipv4,
            }),
        });
        pool.insert(key, Arc::downgrade(&mapping));
        mapping
    }
}

/// A flow registration never outlives its own receiver. Delayed teardown of
/// a cancelled flow must leave a replacement for the same peer intact.
pub struct Registration<T> {
    pub mapping: Arc<Mapping<T>>,
    target: SocketAddr,
    close: queue::CloseHandle<Bytes>,
}

impl<T> Mapping<T> {
    pub fn register(
        self: &Arc<Self>,
        target: SocketAddr,
    ) -> (Registration<T>, queue::Receiver<Bytes>) {
        let (tx, incoming) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        self.replies.peers.lock().insert(target, tx);
        (
            Registration {
                mapping: self.clone(),
                target,
                close: incoming.close_handle(),
            },
            incoming,
        )
    }
}

impl<T> Drop for Registration<T> {
    fn drop(&mut self) {
        self.close.close();
        let mut peers = self.mapping.replies.peers.lock();
        if peers
            .get(&self.target)
            .is_some_and(queue::Sender::is_closed)
        {
            peers.remove(&self.target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn alternate_replies_cannot_shadow_live_routes() {
        let client = "192.0.2.1:43000".parse().unwrap();
        let a = "198.18.0.1:3478".parse().unwrap();
        let b = "198.18.0.2:3478".parse().unwrap();
        let (tx, rx) = mpsc::channel();
        let scope = UdpScope::default();
        let bind = |target| {
            scope.bind(client, target, {
                let tx = tx.clone();
                move |peer, _| tx.send(peer).unwrap()
            })
        };
        let one = Arc::new(UdpMappings::<()>::default());
        let two = Arc::new(UdpMappings::<()>::default());
        let (origin, _a_claim) = bind(a);
        let mapping = one.acquire(origin, a);
        let (_a, _incoming) = mapping.register(a);
        mapping.replies.deliver(b, Bytes::new());
        assert_eq!(rx.try_recv().unwrap(), b);

        let (origin, claim) = bind(b);
        let other = two.acquire(origin, b);
        let (old, _retired) = other.register(b);
        let (_origin, next_claim) = bind(b);
        let (new, mut incoming) = other.register(b);
        drop(claim);
        drop(old);
        other.replies.deliver(b, Bytes::from_static(b"new"));
        assert_eq!(incoming.try_recv().unwrap(), b"new"[..]);
        mapping.replies.deliver(b, Bytes::new());
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        drop(new);
        drop(next_claim);
        mapping.replies.deliver(b, Bytes::new());
        assert_eq!(rx.try_recv().unwrap(), b);
    }
}
