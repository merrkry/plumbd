//! Private benchmark channel. The parent supplies a connected Unix socket
//! as stdin. One request at a time, independent of host logs and guest I/O.
use clap::ValueEnum;
use plumbd_core::TransportProtocol;
use plumbd_engine::Engine;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    os::{fd::AsFd, unix::net::UnixStream},
    time::Instant,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Observer {
    None,
    Events,
    Lagged,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub counters: BTreeMap<String, u64>,
    pub gauges: Gauges,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Gauges {
    pub active: u64,
    pub entry_points: u64,
    pub networks: u64,
    pub handlers: u64,
    pub services: u64,
    pub session_scan_ns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub largest_batch: Option<u64>,
}

impl Snapshot {
    fn capture(engine: &Engine, received: Option<u64>) -> Self {
        let start = Instant::now();
        let m = engine.metrics();
        let session_scan_ns = start.elapsed().as_nanos() as u64;
        let resources = engine.resources();
        let dns = engine.dns_statistics();
        let mut counters = BTreeMap::from([
            ("dns_queries".into(), dns.queries),
            ("dns_cache_hits".into(), dns.cache_hits),
            ("dns_inflight_joins".into(), dns.inflight_joins),
            ("dns_upstream_attempts".into(), dns.upstream_attempts),
            ("dns_timeouts".into(), dns.timeouts),
            ("opened".into(), m.opened),
            ("closed".into(), m.closed),
            ("relay".into(), m.relay),
            ("reject".into(), m.reject),
            ("dropped".into(), m.dropped),
            ("hijack_dns".into(), m.hijack_dns),
            ("completed".into(), m.completed),
            ("returned".into(), m.returned),
            ("cancelled".into(), m.cancelled),
            ("failed".into(), m.failed),
            ("decision_us".into(), m.decision_us),
            ("lifetime_us".into(), m.lifetime_us),
            ("events_skipped".into(), m.events_skipped),
            ("tx_bytes".into(), m.traffic.tx_bytes),
            ("rx_bytes".into(), m.traffic.rx_bytes),
            ("tx_packets".into(), m.traffic.tx_packets),
            ("rx_packets".into(), m.traffic.rx_packets),
        ]);
        for (name, protocol) in [
            ("tcp", TransportProtocol::Tcp),
            ("udp", TransportProtocol::Udp),
        ] {
            let d = engine.dials().snapshot(protocol);
            counters.extend([
                (format!("{name}_prepared"), d.prepared),
                (format!("{name}_started"), d.started),
                (format!("{name}_established"), d.established),
                (format!("{name}_failed"), d.failed),
                (format!("{name}_cancelled"), d.cancelled),
                (format!("{name}_establish_us"), d.establish_us),
            ]);
        }
        for (id, stack) in engine.ip_statistics() {
            for w in stack.snapshot() {
                let key = format!("ip.{id}.{}.{}", w.interface.get(), w.queue);
                counters.extend([
                    (format!("{key}.received_packets"), w.received_packets),
                    (format!("{key}.received_bytes"), w.received_bytes),
                    (format!("{key}.forwarded_packets"), w.forwarded_packets),
                    (format!("{key}.forwarding_drops"), w.forwarding_drops),
                    (format!("{key}.processed_packets"), w.processed_packets),
                    (format!("{key}.capacity_drops"), w.capacity_drops),
                    (format!("{key}.handed_off_packets"), w.handed_off_packets),
                    (format!("{key}.handoff_drops"), w.handoff_drops),
                ]);
            }
        }
        if let Some(n) = received {
            counters.insert("events_received".into(), n);
        }
        Self {
            counters,
            gauges: Gauges {
                active: m.active,
                entry_points: resources.entry_points,
                networks: resources.networks,
                handlers: resources.handlers,
                services: resources.services,
                session_scan_ns,
                largest_batch: None,
            },
        }
    }
}

pub async fn serve(
    mode: Option<Observer>,
    engine: &Engine,
    add_dispatch: impl Fn(&mut Snapshot),
) -> io::Result<()> {
    let Some(mode) = mode else {
        return std::future::pending().await;
    };
    let socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    observe(socket, mode, engine, add_dispatch).await
}

pub async fn observe(
    socket: UnixStream,
    mode: Observer,
    engine: &Engine,
    add_dispatch: impl Fn(&mut Snapshot),
) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    let mut socket = tokio::net::UnixStream::from_std(socket)?;
    let mut events = (mode != Observer::None).then(|| engine.subscribe_events());
    let mut received = 0;
    loop {
        tokio::select! {
            result = socket.read_u8() => {
                if result? != b'?' {
                    return Err(io::Error::other("invalid snapshot request"));
                }
                // A stalled subscriber only reads at boundaries. Account for lag
                // now so a full warmup queue cannot spill into the measured delta.
                if let Some(rx) = &mut events {
                    loop {
                        match rx.try_recv() {
                            Ok(_) => received += 1,
                            Err(TryRecvError::Lagged(_)) => continue,
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Closed) => return Err(io::Error::other("events closed")),
                        }
                    }
                }
                let mut sample = Snapshot::capture(engine, events.as_ref().map(|_| received));
                add_dispatch(&mut sample);
                let mut line = serde_json::to_vec(&sample)?;
                line.push(b'\n');
                socket.write_all(&line).await?;
            }
            result = async {
                match &mut events {
                    Some(rx) if mode == Observer::Events => rx.recv().await,
                    _ => std::future::pending().await,
                }
            } => match result {
                Ok(_) => received += 1,
                Err(RecvError::Lagged(_)) => (),
                Err(RecvError::Closed) => return Err(io::Error::other("events closed")),
            }
        }
    }
}
