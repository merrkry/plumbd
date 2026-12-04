use crate::{InboundId, OutboundId, SessionInfo};
use ahash::AHashMap;
use parking_lot::Mutex;
use plumbd_core::{
    CancelCause, CancelHandle, Endpoint, TrafficCounters, TrafficSnapshot, TransportProtocol,
};
use std::{
    fmt,
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(NonZeroU64);

impl SessionId {
    pub fn from_raw(raw: NonZeroU64) -> Self {
        Self(raw)
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub id: SessionId,
    pub inbound: InboundId,
    /// `None` while policy routing is in flight; `Some` once assigned to an outbound.
    pub outbound: Option<OutboundId>,
    pub protocol: TransportProtocol,
    pub source: SocketAddr,
    pub destination: Endpoint,
    pub traffic: TrafficSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    SessionOpened(SessionSnapshot),
    SessionClosed(SessionSnapshot),
}

struct ActiveSession {
    inbound: InboundId,
    outbound: Option<OutboundId>,
    protocol: TransportProtocol,
    source: SocketAddr,
    destination: Endpoint,
    counters: Arc<TrafficCounters>,
    cancel: CancelHandle,
}

impl ActiveSession {
    fn snapshot(&self, id: SessionId) -> SessionSnapshot {
        SessionSnapshot {
            id,
            inbound: self.inbound,
            outbound: self.outbound,
            protocol: self.protocol,
            source: self.source,
            destination: self.destination.clone(),
            traffic: self.counters.snapshot(),
        }
    }
}

pub(crate) struct SessionRegistry {
    next: AtomicU64,
    active: Arc<Mutex<AHashMap<SessionId, ActiveSession>>>,
    events: broadcast::Sender<EngineEvent>,
}

impl SessionRegistry {
    pub(crate) fn new() -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            next: AtomicU64::new(0),
            active: Arc::new(Mutex::new(AHashMap::new())),
            events,
        }
    }

    pub(crate) fn next_id(&self) -> SessionId {
        let raw = self.next.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let nz = NonZeroU64::new(raw).unwrap_or(NonZeroU64::MIN);
        SessionId(nz)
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
            inbound: info.inbound,
            outbound: None,
            protocol: info.protocol,
            source: info.source,
            destination: info.destination.clone(),
            counters,
            cancel,
        };
        let snapshot = session.snapshot(info.id);
        self.active.lock().insert(info.id, session);
        let _ = self.events.send(EngineEvent::SessionOpened(snapshot));
        SessionGuard {
            id: info.id,
            active: self.active.clone(),
            events: self.events.clone(),
        }
    }

    pub(crate) fn list(&self) -> Vec<SessionSnapshot> {
        let mut out: Vec<_> = self
            .active
            .lock()
            .iter()
            .map(|(id, session)| session.snapshot(*id))
            .collect();
        out.sort_by_key(|s| s.id);
        out
    }

    pub(crate) fn close(&self, id: SessionId) -> bool {
        let cancel = self.active.lock().get(&id).map(|s| s.cancel.clone());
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
    active: Arc<Mutex<AHashMap<SessionId, ActiveSession>>>,
    events: broadcast::Sender<EngineEvent>,
}

impl SessionGuard {
    pub(crate) fn set_routed(&self, outbound: OutboundId, destination: Endpoint) {
        if let Some(session) = self.active.lock().get_mut(&self.id) {
            session.outbound = Some(outbound);
            session.destination = destination;
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let removed = self.active.lock().remove(&self.id);
        if let Some(session) = removed {
            let snapshot = session.snapshot(self.id);
            let _ = self.events.send(EngineEvent::SessionClosed(snapshot));
        }
    }
}
