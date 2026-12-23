use plumbd_logging::{MetricAttr, MetricFamily, MetricKind, MetricPoint, MetricsSource};
use plumbd_policy::PolicySession;
use std::sync::Weak;

const DECISION_RELAY: [MetricAttr; 1] = [MetricAttr::new("decision", "relay")];
const DECISION_REJECT: [MetricAttr; 1] = [MetricAttr::new("decision", "reject")];
const DECISION_DROP: [MetricAttr; 1] = [MetricAttr::new("decision", "drop")];
const DECISION_HIJACK_DNS: [MetricAttr; 1] = [MetricAttr::new("decision", "hijack_dns")];

const OUTCOME_COMPLETED: [MetricAttr; 1] = [MetricAttr::new("outcome", "completed")];
const OUTCOME_RETURNED: [MetricAttr; 1] = [MetricAttr::new("outcome", "returned")];
const OUTCOME_CANCELLED: [MetricAttr; 1] = [MetricAttr::new("outcome", "cancelled")];
const OUTCOME_FAILED: [MetricAttr; 1] = [MetricAttr::new("outcome", "failed")];

const DIRECTION_TX: [MetricAttr; 1] = [MetricAttr::new("direction", "tx")];
const DIRECTION_RX: [MetricAttr; 1] = [MetricAttr::new("direction", "rx")];

const TIER_ENTRY_POINT: [MetricAttr; 1] = [MetricAttr::new("tier", "entry_point")];
const TIER_NETWORK: [MetricAttr; 1] = [MetricAttr::new("tier", "network")];
const TIER_HANDLER: [MetricAttr; 1] = [MetricAttr::new("tier", "handler")];
const TIER_SERVICE: [MetricAttr; 1] = [MetricAttr::new("tier", "service")];

pub(crate) struct PolicySessionMetrics {
    session: Weak<PolicySession>,
}

impl PolicySessionMetrics {
    pub(crate) fn new(session: Weak<PolicySession>) -> Self {
        Self { session }
    }
}

impl MetricsSource for PolicySessionMetrics {
    fn collect(&self, out: &mut Vec<MetricFamily>) {
        let Some(session) = self.session.upgrade() else {
            return;
        };

        let sessions = session.engine().metrics();
        let resources = session.engine().resources();
        let dispatch = session.dispatch_statistics();

        out.extend([
            MetricFamily {
                name: "plumbd.sessions.opened",
                description: "Cumulative proxy sessions opened",
                unit: "{session}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(sessions.opened)],
            },
            MetricFamily {
                name: "plumbd.sessions.active",
                description: "Currently active proxy sessions",
                unit: "{session}",
                kind: MetricKind::Gauge,
                points: vec![MetricPoint::new(sessions.active)],
            },
            MetricFamily {
                name: "plumbd.sessions.closed",
                description: "Cumulative proxy sessions closed",
                unit: "{session}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(sessions.closed)],
            },
            MetricFamily {
                name: "plumbd.sessions.events_skipped",
                description: "Missed session event deliveries observed by lagging subscribers",
                unit: "{event}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(sessions.events_skipped)],
            },
            MetricFamily {
                name: "plumbd.sessions.decisions",
                description: "Cumulative session routing decisions",
                unit: "{session}",
                kind: MetricKind::Counter,
                points: vec![
                    MetricPoint::with_attrs(&DECISION_RELAY, sessions.relay),
                    MetricPoint::with_attrs(&DECISION_REJECT, sessions.reject),
                    MetricPoint::with_attrs(&DECISION_DROP, sessions.dropped),
                    MetricPoint::with_attrs(&DECISION_HIJACK_DNS, sessions.hijack_dns),
                ],
            },
            MetricFamily {
                name: "plumbd.sessions.outcomes",
                description: "Cumulative session end outcomes",
                unit: "{session}",
                kind: MetricKind::Counter,
                points: vec![
                    MetricPoint::with_attrs(&OUTCOME_COMPLETED, sessions.completed),
                    MetricPoint::with_attrs(&OUTCOME_RETURNED, sessions.returned),
                    MetricPoint::with_attrs(&OUTCOME_CANCELLED, sessions.cancelled),
                    MetricPoint::with_attrs(&OUTCOME_FAILED, sessions.failed),
                ],
            },
            MetricFamily {
                name: "plumbd.sessions.decision.duration",
                description: "Cumulative microseconds spent reaching session decisions",
                unit: "us",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(sessions.decision_us)],
            },
            MetricFamily {
                name: "plumbd.sessions.lifetime",
                description: "Cumulative lifetime in microseconds of closed sessions",
                unit: "us",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(sessions.lifetime_us)],
            },
            MetricFamily {
                name: "plumbd.sessions.traffic.bytes",
                description: "Cumulative bytes transferred across proxy sessions",
                unit: "By",
                kind: MetricKind::Counter,
                points: vec![
                    MetricPoint::with_attrs(&DIRECTION_TX, sessions.traffic.tx_bytes),
                    MetricPoint::with_attrs(&DIRECTION_RX, sessions.traffic.rx_bytes),
                ],
            },
            MetricFamily {
                name: "plumbd.sessions.traffic.packets",
                description: "Cumulative packets transferred across proxy sessions",
                unit: "{packet}",
                kind: MetricKind::Counter,
                points: vec![
                    MetricPoint::with_attrs(&DIRECTION_TX, sessions.traffic.tx_packets),
                    MetricPoint::with_attrs(&DIRECTION_RX, sessions.traffic.rx_packets),
                ],
            },
            MetricFamily {
                name: "plumbd.resources",
                description: "Live registered engine resources by shutdown tier",
                unit: "{resource}",
                kind: MetricKind::Gauge,
                points: vec![
                    MetricPoint::with_attrs(&TIER_ENTRY_POINT, resources.entry_points),
                    MetricPoint::with_attrs(&TIER_NETWORK, resources.networks),
                    MetricPoint::with_attrs(&TIER_HANDLER, resources.handlers),
                    MetricPoint::with_attrs(&TIER_SERVICE, resources.services),
                ],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.started",
                description: "Cumulative WASI route dispatch requests started",
                unit: "{request}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.started)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.queued",
                description: "Cumulative WASI route dispatch requests queued",
                unit: "{request}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.queued)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.queue_full",
                description: "Cumulative times the WASI route dispatch queue was full",
                unit: "{event}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.queue_full)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.capacity_wait",
                description: "Cumulative microseconds waiting for WASI dispatch queue capacity",
                unit: "us",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.capacity_wait_us)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.delivered",
                description: "Cumulative WASI route requests delivered to policy",
                unit: "{request}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.delivered)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.delivery",
                description: "Cumulative microseconds from queue entry to policy delivery",
                unit: "us",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.delivery_us)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.replies",
                description: "Cumulative WASI route replies returned by policy",
                unit: "{reply}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.replies)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.reply",
                description: "Cumulative microseconds from delivery to policy reply",
                unit: "us",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.reply_us)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.cancelled",
                description: "Cumulative WASI route dispatch requests cancelled before reply",
                unit: "{request}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.cancelled)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.batches",
                description: "Cumulative WASI route dispatch batches delivered",
                unit: "{batch}",
                kind: MetricKind::Counter,
                points: vec![MetricPoint::new(dispatch.batches)],
            },
            MetricFamily {
                name: "plumbd.policy.dispatch.largest_batch",
                description: "Largest WASI route dispatch batch observed",
                unit: "{request}",
                kind: MetricKind::Gauge,
                points: vec![MetricPoint::new(dispatch.largest_batch)],
            },
        ]);
    }
}
