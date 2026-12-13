//! Identity before routing, scoped to one inbound client and IP family.

use super::MappingTraffic;
use crate::{CancelHandle, Context, TrafficSnapshot};
use ahash::AHashMap;
use parking_lot::Mutex;
use std::{
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

type Client = (SocketAddr, bool);
type Clients = Arc<Mutex<AHashMap<Client, Weak<Lease>>>>;

#[derive(Default)]
pub(super) struct Affinities(Clients);

/// Only a pending or active route and a pool entry may own this lease.
pub(super) struct Lease {
    pub view: UdpAffinity,
    cancel: CancelHandle,
    clients: Clients,
    key: Client,
}

impl Affinities {
    pub fn acquire(&self, scope: &Context, client: SocketAddr, ipv4: bool) -> Arc<Lease> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let key = (client, ipv4);
        let mut clients = self.0.lock();
        if let Some(lease) = clients.get(&key).and_then(Weak::upgrade) {
            return lease;
        }
        let (ctx, cancel) = scope.child();
        let lease = Arc::new(Lease {
            view: UdpAffinity {
                id: NEXT.fetch_add(1, Ordering::Relaxed),
                ctx,
                mappings: Arc::default(),
            },
            cancel,
            clients: self.0.clone(),
            key,
        });
        clients.insert(key, Arc::downgrade(&lease));
        lease
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // A concurrent bind can already have replaced this expired weak entry.
        let mut clients = self.clients.lock();
        if clients
            .get(&self.key)
            .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self))
        {
            clients.remove(&self.key);
        }
        drop(clients);
        self.cancel.cancel();
    }
}

/// A read-only observer. Keeping it doesn't extend any session or transport.
#[derive(Clone)]
pub struct UdpAffinity {
    id: u64,
    ctx: Context,
    mappings: Arc<Mutex<AHashMap<u64, Arc<MappingTraffic>>>>,
}

impl UdpAffinity {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn is_closed(&self) -> bool {
        self.ctx.is_cancelled()
    }

    pub async fn closed(&self) {
        self.ctx.cancelled().await;
    }

    pub fn mapping(&self, outbound_id: u64) -> Option<UdpMapping> {
        let mappings = self.mappings.lock();
        if self.is_closed() {
            return None;
        }
        let traffic = mappings.get(&outbound_id)?.clone();
        Some(UdpMapping {
            outbound_id,
            traffic,
        })
    }

    pub fn mappings(&self) -> Vec<UdpMapping> {
        let mappings = self.mappings.lock();
        if self.is_closed() {
            return Vec::new();
        }
        mappings
            .iter()
            .map(|(&outbound_id, traffic)| UdpMapping {
                outbound_id,
                traffic: traffic.clone(),
            })
            .collect()
    }

    pub(super) fn publish(&self, id: u64, traffic: &Arc<MappingTraffic>) {
        self.mappings.lock().insert(id, traffic.clone());
    }

    pub(super) fn retire(&self, id: u64, traffic: &Arc<MappingTraffic>) {
        let mut mappings = self.mappings.lock();
        if mappings
            .get(&id)
            .is_some_and(|current| Arc::ptr_eq(current, traffic))
        {
            mappings.remove(&id);
        }
    }
}

/// Counters for one mapping generation. A replacement gets new counters.
pub struct UdpMapping {
    outbound_id: u64,
    traffic: Arc<MappingTraffic>,
}

impl UdpMapping {
    pub fn outbound_id(&self) -> u64 {
        self.outbound_id
    }

    pub fn traffic(&self) -> TrafficSnapshot {
        self.traffic.snapshot()
    }
}
