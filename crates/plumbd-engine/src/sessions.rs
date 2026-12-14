use crate::{OutboundId, SessionInfo, SessionOrigin, resources::define_id};
use ahash::AHashMap;
use parking_lot::Mutex;
use plumbd_core::{
    CancelCause, CancelHandle, Endpoint, TrafficCounters, TrafficSnapshot, TransportProtocol,
};
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::broadcast;

define_id!(SessionId);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub id: SessionId,
    pub origin: Option<SessionOrigin>,
    /// `None` while policy routing is in flight; `Some` once assigned to an outbound.
    pub outbound: Option<OutboundId>,
    pub protocol: TransportProtocol,
    pub source: Option<SocketAddr>,
    pub destination: Endpoint,
    pub traffic: TrafficSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    SessionOpened(SessionSnapshot),
    SessionClosed(SessionSnapshot),
}

struct ActiveSession {
    origin: Option<SessionOrigin>,
    outbound: Option<OutboundId>,
    protocol: TransportProtocol,
    source: Option<SocketAddr>,
    destination: Endpoint,
    counters: Arc<TrafficCounters>,
    cancel: CancelHandle,
}

impl ActiveSession {
    fn snapshot(&self, id: SessionId) -> SessionSnapshot {
        SessionSnapshot {
            id,
            origin: self.origin,
            outbound: self.outbound,
            protocol: self.protocol,
            source: self.source,
            destination: self.destination.clone(),
            traffic: self.counters.snapshot(),
        }
    }
}

const SHARDS: usize = 64;

#[repr(align(64))]
struct SessionShard(Mutex<AHashMap<SessionId, ActiveSession>>);

fn shard_index(id: SessionId) -> usize {
    (id.get() as usize) & (SHARDS - 1)
}

pub(crate) struct SessionRegistry {
    next: AtomicU64,
    shards: Arc<[SessionShard; SHARDS]>,
    events: broadcast::Sender<EngineEvent>,
}

impl SessionRegistry {
    pub(crate) fn new() -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            next: AtomicU64::new(0),
            shards: Arc::new(std::array::from_fn(|_| {
                SessionShard(Mutex::new(AHashMap::new()))
            })),
            events,
        }
    }

    pub(crate) fn next_id(&self) -> SessionId {
        loop {
            let raw = self.next.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            if let Some(nz) = NonZeroU64::new(raw) {
                return SessionId(nz);
            }
        }
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.events.subscribe()
    }

    /// Register a session at admission (before routing/dialing) so stalled
    /// policy calls or dials are immediately visible in `sessions()` and
    /// cancellable via `close_session()`.
    pub(crate) fn register(
        &self,
        info: &SessionInfo,
        counters: Arc<TrafficCounters>,
        cancel: CancelHandle,
    ) -> SessionGuard {
        let session = ActiveSession {
            origin: info.origin,
            outbound: None,
            protocol: info.protocol,
            source: info.source,
            destination: info.destination.clone(),
            counters,
            cancel,
        };
        let shard = shard_index(info.id);
        // Check subscriber presence AFTER inserting under the shard lock so any
        // caller subscribing concurrently either receives `SessionOpened` or
        // observes the inserted entry in `list()`.
        let snapshot = {
            let mut map = self.shards[shard].0.lock();
            let entry = map.entry(info.id).insert_entry(session);
            (self.events.receiver_count() > 0).then(|| entry.get().snapshot(info.id))
        };
        if let Some(snapshot) = snapshot {
            let _ = self.events.send(EngineEvent::SessionOpened(snapshot));
        }
        SessionGuard {
            id: info.id,
            shards: self.shards.clone(),
            events: self.events.clone(),
        }
    }

    /// Return a point-in-time snapshot of active sessions across all shards.
    /// Locks all shards in ascending index order so a session removed from one
    /// shard and a later session inserted into another cannot appear together.
    pub(crate) fn list(&self) -> Vec<SessionSnapshot> {
        let mut out = Vec::new();
        {
            let mut guards = Vec::with_capacity(SHARDS);
            for shard in self.shards.iter() {
                guards.push(shard.0.lock());
            }
            for guard in &guards {
                out.extend(guard.iter().map(|(id, session)| session.snapshot(*id)));
            }
        }
        out.sort_by_key(|s| s.id);
        out
    }

    pub(crate) fn close(&self, id: SessionId) -> bool {
        let cancel = self.shards[shard_index(id)]
            .0
            .lock()
            .get(&id)
            .map(|s| s.cancel.clone());
        if let Some(cancel) = cancel {
            cancel.cancel_with(CancelCause::Aborted);
            true
        } else {
            false
        }
    }
}

pub(crate) struct SessionGuard {
    id: SessionId,
    shards: Arc<[SessionShard; SHARDS]>,
    events: broadcast::Sender<EngineEvent>,
}

impl SessionGuard {
    pub(crate) fn set_routed(&self, outbound: OutboundId, destination: Endpoint) {
        if let Some(session) = self.shards[shard_index(self.id)].0.lock().get_mut(&self.id) {
            session.outbound = Some(outbound);
            session.destination = destination;
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let removed = self.shards[shard_index(self.id)].0.lock().remove(&self.id);
        if let Some(session) = removed
            && self.events.receiver_count() > 0
        {
            let snapshot = session.snapshot(self.id);
            let _ = self.events.send(EngineEvent::SessionClosed(snapshot));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_id_skips_zero_without_repeating_one_on_wrap() {
        let registry = SessionRegistry::new();
        registry.next.store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(registry.next_id().get(), u64::MAX);
        assert_eq!(registry.next_id().get(), 1);
        assert_eq!(registry.next_id().get(), 2);
    }

    #[test]
    fn register_inserts_before_checking_subscribers() {
        let registry = SessionRegistry::new();
        let mut rx = registry.subscribe();
        let (_ctx, cancel) = plumbd_core::Context::root();
        let id = registry.next_id();
        let info = SessionInfo {
            id,
            origin: Some(SessionOrigin::Inbound(crate::InboundId::from_raw(
                NonZeroU64::new(1).unwrap(),
            ))),
            protocol: TransportProtocol::Tcp,
            source: Some("127.0.0.1:1000".parse().unwrap()),
            destination: Endpoint::Ip("127.0.0.1:2000".parse().unwrap()),
        };
        let guard = registry.register(&info, TrafficCounters::new(), cancel);
        assert!(registry.list().iter().any(|s| s.id == id));
        assert!(matches!(
            rx.try_recv().unwrap(),
            EngineEvent::SessionOpened(snap) if snap.id == id
        ));
        drop(guard);
        assert!(matches!(
            rx.try_recv().unwrap(),
            EngineEvent::SessionClosed(snap) if snap.id == id
        ));
    }

    #[test]
    fn list_captures_consistent_point_in_time_snapshot_across_shards() {
        let registry = Arc::new(SessionRegistry::new());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer_reg = registry.clone();
        let writer_stop = stop.clone();
        let writer = std::thread::spawn(move || {
            let (_ctx, cancel) = plumbd_core::Context::root();
            while !writer_stop.load(Ordering::Relaxed) {
                let id = writer_reg.next_id();
                let info = SessionInfo {
                    id,
                    origin: Some(SessionOrigin::Inbound(crate::InboundId::from_raw(
                        NonZeroU64::new(1).unwrap(),
                    ))),
                    protocol: TransportProtocol::Tcp,
                    source: Some("127.0.0.1:1000".parse().unwrap()),
                    destination: Endpoint::Ip("127.0.0.1:2000".parse().unwrap()),
                };
                let guard = writer_reg.register(&info, TrafficCounters::new(), cancel.clone());
                drop(guard);
            }
        });

        for _ in 0..500 {
            let snap = registry.list();
            assert!(
                snap.len() <= 1,
                "list observed non-coexisting sessions: {:?}",
                snap.iter().map(|s| s.id.get()).collect::<Vec<_>>()
            );
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
    }
}
