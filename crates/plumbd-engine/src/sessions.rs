use crate::EventSubscription;
use crate::{EngineError, OutboundId, SessionInfo, SessionOrigin, resources::define_id};
use ahash::AHashMap;
use parking_lot::Mutex;
use plumbd_core::{
    CancelCause, CancelHandle, Context, CoreError, Endpoint, TcpOperation, TcpRelayError, TcpSide,
    TrafficCounters, TrafficSnapshot, TransportProtocol,
};
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::broadcast;

define_id!(SessionId);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionDecision {
    Relay,
    Reject,
    Drop,
    HijackDns,
}

/// Current operation or action selected by the handler. For a returned
/// decision the caller owns execution and the engine cannot observe it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStage {
    Deciding,
    Establishing,
    Relaying,
    Rejecting,
    Discarding,
    ServingDns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    Completed,
    /// The caller owns the input and applies the returned decision.
    Returned,
    Cancelled,
    Aborted,
    Draining,
    TimedOut,
    Closed,
    PolicyError,
    InvalidConfig,
    IoError,
    /// First observed I/O failure while establishing or running a TCP relay.
    TcpRelayError {
        side: TcpSide,
        operation: TcpOperation,
        kind: std::io::ErrorKind,
    },
    Unsupported,
}

impl From<&CancelCause> for SessionEnd {
    fn from(cause: &CancelCause) -> Self {
        match cause {
            CancelCause::Cancelled => Self::Cancelled,
            CancelCause::DeadlineExceeded => Self::TimedOut,
            CancelCause::Draining => Self::Draining,
            CancelCause::Aborted => Self::Aborted,
        }
    }
}

impl From<&EngineError> for SessionEnd {
    fn from(error: &EngineError) -> Self {
        match error {
            EngineError::Stopped | EngineError::Closed | EngineError::Core(CoreError::Closed) => {
                Self::Closed
            }
            EngineError::Policy(_) | EngineError::NotAccepted => Self::PolicyError,
            EngineError::InvalidConfig(_) | EngineError::Core(CoreError::InvalidTarget(_)) => {
                Self::InvalidConfig
            }
            EngineError::TcpRelay(TcpRelayError::Io {
                side,
                operation,
                source,
            }) => Self::TcpRelayError {
                side: *side,
                operation: *operation,
                kind: source.kind(),
            },
            EngineError::TcpRelay(TcpRelayError::Cancelled(cause))
            | EngineError::Core(CoreError::Cancelled(cause)) => cause.into(),
            EngineError::Core(CoreError::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut => {
                Self::TimedOut
            }
            EngineError::Core(CoreError::Io(_)) => Self::IoError,
            EngineError::Core(CoreError::Unsupported(_) | CoreError::UnsupportedTransport(_)) => {
                Self::Unsupported
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub id: SessionId,
    pub origin: Option<SessionOrigin>,
    pub protocol: TransportProtocol,
    pub source: Option<SocketAddr>,
    /// Original request, even when the handler rewrites the target.
    pub destination: Endpoint,
    pub outbound: Option<OutboundId>,
    pub target: Option<Endpoint>,
    pub stage: SessionStage,
    pub decision: Option<SessionDecision>,
    pub decision_us: Option<u64>,
    pub elapsed_us: u64,
    pub end: Option<SessionEnd>,
    pub traffic: TrafficSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    SessionOpened(SessionSnapshot),
    SessionDecided(SessionSnapshot),
    SessionClosed(SessionSnapshot),
}

struct ActiveSession {
    snapshot: SessionSnapshot,
    started: Instant,
    counters: Arc<TrafficCounters>,
    cancel: CancelHandle,
}

impl ActiveSession {
    fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            elapsed_us: self.started.elapsed().as_micros() as u64,
            traffic: self.counters.snapshot(),
            ..self.snapshot.clone()
        }
    }
}

/// Cumulative proxy sessions, including calls that only return a decision.
/// Traffic includes live sessions and excludes separate mapping and interface totals.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SessionMetrics {
    /// Missed deliveries reported to readers, counted once per lagging receiver.
    pub events_skipped: u64,
    pub opened: u64,
    pub active: u64,
    pub closed: u64,
    pub relay: u64,
    pub reject: u64,
    pub dropped: u64,
    pub hijack_dns: u64,
    pub completed: u64,
    pub returned: u64,
    pub cancelled: u64,
    pub failed: u64,
    /// Sum over successful handler decisions, including returned decisions.
    pub decision_us: u64,
    /// Sum over closed sessions.
    pub lifetime_us: u64,
    pub traffic: TrafficSnapshot,
}

fn add_traffic(total: &mut TrafficSnapshot, sample: TrafficSnapshot) {
    total.tx_bytes += sample.tx_bytes;
    total.rx_bytes += sample.rx_bytes;
    total.tx_packets += sample.tx_packets;
    total.rx_packets += sample.rx_packets;
}

impl SessionMetrics {
    fn merge(&mut self, other: &Self) {
        self.opened += other.opened;
        self.closed += other.closed;
        self.relay += other.relay;
        self.reject += other.reject;
        self.dropped += other.dropped;
        self.hijack_dns += other.hijack_dns;
        self.completed += other.completed;
        self.returned += other.returned;
        self.cancelled += other.cancelled;
        self.failed += other.failed;
        self.decision_us += other.decision_us;
        self.lifetime_us += other.lifetime_us;
        add_traffic(&mut self.traffic, other.traffic);
    }
}

#[derive(Default)]
struct Shard {
    active: AHashMap<SessionId, ActiveSession>,
    totals: SessionMetrics,
}

const SHARDS: usize = 64;

#[repr(align(64))]
struct SessionShard(Mutex<Shard>);

fn shard_index(id: SessionId) -> usize {
    (id.get() as usize) & (SHARDS - 1)
}

pub(crate) struct SessionRegistry {
    pub(crate) handler_work: Context,
    next: AtomicU64,
    skipped: Arc<AtomicU64>,
    shards: Arc<[SessionShard; SHARDS]>,
    events: broadcast::Sender<EngineEvent>,
}

impl SessionRegistry {
    pub(crate) fn new(handler_work: Context) -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            handler_work,
            next: AtomicU64::new(0),
            skipped: Arc::default(),
            shards: Arc::new(std::array::from_fn(|_| SessionShard(Mutex::default()))),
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

    pub(crate) fn subscribe(&self) -> EventSubscription<EngineEvent> {
        EventSubscription {
            rx: self.events.subscribe(),
            skipped: self.skipped.clone(),
        }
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
            snapshot: SessionSnapshot {
                id: info.id,
                origin: info.origin,
                outbound: None,
                target: None,
                protocol: info.protocol,
                source: info.source,
                destination: info.destination.clone(),
                stage: SessionStage::Deciding,
                decision: None,
                decision_us: None,
                elapsed_us: 0,
                end: None,
                traffic: TrafficSnapshot::default(),
            },
            started: Instant::now(),
            counters,
            cancel,
        };
        let shard = shard_index(info.id);
        // Check subscriber presence AFTER inserting under the shard lock so any
        // caller subscribing concurrently either receives `SessionOpened` or
        // observes the inserted entry in `list()`.
        let snapshot = {
            let mut map = self.shards[shard].0.lock();
            map.totals.opened += 1;
            let entry = map.active.entry(info.id).insert_entry(session);
            (self.events.receiver_count() > 0).then(|| entry.get().snapshot())
        };
        if let Some(snapshot) = snapshot {
            let _ = self.events.send(EngineEvent::SessionOpened(snapshot));
        }
        SessionGuard {
            id: info.id,
            end: None,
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
                out.extend(guard.active.values().map(ActiveSession::snapshot));
            }
        }
        out.sort_by_key(|s| s.id);
        out
    }

    /// Sample shards independently. Removal and transfer into closed totals
    /// share a lock so a live session is never missed or counted twice.
    pub(crate) fn metrics(&self) -> SessionMetrics {
        let mut total = SessionMetrics {
            events_skipped: self.skipped.load(Ordering::Relaxed),
            ..Default::default()
        };
        for shard in self.shards.iter() {
            let shard = shard.0.lock();
            total.merge(&shard.totals);
            total.active += shard.active.len() as u64;
            for session in shard.active.values() {
                add_traffic(&mut total.traffic, session.counters.snapshot());
            }
        }
        total
    }

    pub(crate) fn close(&self, id: SessionId) -> bool {
        let cancel = self.shards[shard_index(id)]
            .0
            .lock()
            .active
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
    end: Option<SessionEnd>,
    shards: Arc<[SessionShard; SHARDS]>,
    events: broadcast::Sender<EngineEvent>,
}

impl SessionGuard {
    pub(crate) fn decided(
        &self,
        decision: SessionDecision,
        outbound: Option<u64>,
        target: Option<&Endpoint>,
    ) {
        let snapshot = {
            let mut shard = self.shards[shard_index(self.id)].0.lock();
            let Shard { active, totals } = &mut *shard;
            let Some(session) = active.get_mut(&self.id) else {
                unreachable!("guard owns registration")
            };
            let info = &mut session.snapshot;
            debug_assert!(info.decision.is_none());
            let us = session.started.elapsed().as_micros() as u64;
            totals.decision_us += us;
            info.decision_us = Some(us);
            info.decision = Some(decision);
            info.outbound = outbound.and_then(NonZeroU64::new).map(OutboundId::from_raw);
            info.target = target.cloned();
            info.stage = match decision {
                SessionDecision::Relay => {
                    totals.relay += 1;
                    SessionStage::Establishing
                }
                SessionDecision::Reject => {
                    totals.reject += 1;
                    SessionStage::Rejecting
                }
                SessionDecision::Drop => {
                    totals.dropped += 1;
                    SessionStage::Discarding
                }
                SessionDecision::HijackDns => {
                    totals.hijack_dns += 1;
                    SessionStage::ServingDns
                }
            };
            (self.events.receiver_count() > 0).then(|| session.snapshot())
        };
        if let Some(snapshot) = snapshot {
            let _ = self.events.send(EngineEvent::SessionDecided(snapshot));
        }
    }

    pub(crate) fn relaying(&self) {
        let mut shard = self.shards[shard_index(self.id)].0.lock();
        let Some(session) = shard.active.get_mut(&self.id) else {
            unreachable!("guard owns registration")
        };
        let info = &mut session.snapshot;
        debug_assert_eq!(info.stage, SessionStage::Establishing);
        info.stage = SessionStage::Relaying;
    }

    pub(crate) fn finish<T>(&mut self, result: &crate::Result<T>, success: SessionEnd) {
        self.end = Some(result.as_ref().map_or_else(SessionEnd::from, |_| success));
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let snapshot = {
            let mut shard = self.shards[shard_index(self.id)].0.lock();
            let Some(session) = shard.active.remove(&self.id) else {
                unreachable!("guard owns registration")
            };
            let mut snapshot = session.snapshot;
            snapshot.elapsed_us = session.started.elapsed().as_micros() as u64;
            snapshot.traffic = session.counters.snapshot();
            // The parent task can drop a session before finish runs.
            let end = self.end.unwrap_or_else(|| {
                session
                    .cancel
                    .ctx()
                    .cause()
                    .as_ref()
                    .map_or(SessionEnd::Cancelled, SessionEnd::from)
            });
            snapshot.end = Some(end);
            let totals = &mut shard.totals;
            totals.closed += 1;
            totals.lifetime_us += snapshot.elapsed_us;
            add_traffic(&mut totals.traffic, snapshot.traffic);
            match end {
                SessionEnd::Completed => totals.completed += 1,
                SessionEnd::Returned => totals.returned += 1,
                SessionEnd::Cancelled | SessionEnd::Aborted | SessionEnd::Draining => {
                    totals.cancelled += 1
                }
                _ => totals.failed += 1,
            }
            snapshot
        };
        if self.events.receiver_count() > 0 {
            let _ = self.events.send(EngineEvent::SessionClosed(snapshot));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_survive_absent_and_lagging_subscribers() {
        let registry = SessionRegistry::new(Context::background());
        let (_ctx, cancel) = plumbd_core::Context::root();
        let run = || {
            let info = SessionInfo {
                id: registry.next_id(),
                origin: None,
                protocol: TransportProtocol::Udp,
                source: None,
                destination: Endpoint::Ip("127.0.0.1:2000".parse().unwrap()),
            };
            let counters = TrafficCounters::new();
            let guard = registry.register(&info, counters.clone(), cancel.clone());
            counters.add_tx(12, 1);
            counters.add_rx(18, 2);
            drop(guard);
        };
        run();
        let mut events = registry.subscribe();
        for _ in 0..300 {
            run();
        }
        assert!(matches!(
            events.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(_))
        ));
        let m = registry.metrics();
        assert_eq!(m.events_skipped, 600 - 256);
        assert_eq!(
            (m.opened, m.closed, m.cancelled, m.active),
            (301, 301, 301, 0)
        );
        assert_eq!(
            m.traffic,
            TrafficSnapshot {
                tx_bytes: 12 * 301,
                rx_bytes: 18 * 301,
                tx_packets: 301,
                rx_packets: 602
            }
        );
    }

    #[test]
    fn next_id_skips_zero_without_repeating_one_on_wrap() {
        let registry = SessionRegistry::new(Context::background());
        registry.next.store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(registry.next_id().get(), u64::MAX);
        assert_eq!(registry.next_id().get(), 1);
        assert_eq!(registry.next_id().get(), 2);
    }

    #[test]
    fn list_captures_consistent_point_in_time_snapshot_across_shards() {
        let registry = Arc::new(SessionRegistry::new(Context::background()));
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
