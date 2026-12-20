mod tcp;
mod udp;
mod udp_direct;

use crate::{
    PacketReceive,
    endpoint::IpContext,
    packet::{
        Decoder, FlowId, FlowKey, IpMeta, Packet, ReassemblyLimits, RouteKey, TcpKey,
        TransportProtocol,
    },
    stack::{Decision, Handler, QueueOwner},
    tcp::Link,
    transmit::Transmit,
};
use ahash::AHashMap as HashMap;
use plumbd_core::{Context as CoreContext, pool::Pool, queue};
use std::{
    collections::BTreeMap,
    future::poll_fn,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Poll, Wake},
};
use tcp::{RetiredTcp, TcpEntry};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};
use udp::UdpEntry;

pub(crate) const DEFAULT_MAX_TCP_FLOWS: usize = 65_536;
pub(crate) const DEFAULT_MAX_HALF_OPEN_TCP: usize = 4_096;
pub(crate) const DEFAULT_MAX_UDP_FLOWS: usize = 65_536;

/// Per-worker admission ceilings for active and half-open transport state.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FlowLimits {
    pub max_tcp_flows: usize,
    pub max_half_open_tcp: usize,
    pub max_udp_flows: usize,
}

impl FlowLimits {
    pub fn for_workers(workers: usize) -> Self {
        debug_assert!(workers > 0);
        let workers = workers.max(1);
        Self {
            max_tcp_flows: DEFAULT_MAX_TCP_FLOWS.div_ceil(workers),
            max_half_open_tcp: DEFAULT_MAX_HALF_OPEN_TCP.div_ceil(workers),
            max_udp_flows: DEFAULT_MAX_UDP_FLOWS.div_ceil(workers),
        }
    }
}

pub(crate) struct Shared {
    pub udp_scope: plumbd_core::udp_mapping::UdpScope,
    pub drained: mpsc::UnboundedSender<usize>,
    pub reassembly: ReassemblyLimits,
    pub fragments: crate::fragments::Routes,
    pub limits: FlowLimits,
    pub stop: CoreContext,
}

pub(crate) struct Forwarded {
    packet: ForwardedPacket,
}

impl Forwarded {
    pub fn connect(request: crate::sockets::Connect) -> Self {
        Self {
            packet: ForwardedPacket::Connect(request),
        }
    }

    pub(crate) fn size(&self) -> usize {
        match &self.packet {
            ForwardedPacket::Connect(_) => 0,
            ForwardedPacket::Frame { frame, .. } => frame.allocation_size,
            ForwardedPacket::LocalTcp(batch) => batch.size(),
            ForwardedPacket::Reassembled { packet, .. } => packet.storage_size(),
            ForwardedPacket::Fragments(delivery) => delivery.size(),
        }
    }
}

enum ForwardedPacket {
    Connect(crate::sockets::Connect),
    Frame {
        frame: crate::Received,
        queue_owner: Option<QueueOwner>,
    },
    Reassembled {
        packet: Packet<'static>,
        queue_owner: Option<QueueOwner>,
    },
    LocalTcp(tcp::Batch),
    Fragments(crate::fragments::Delivery),
}

struct Statistics {
    queue: usize,
    received_packets: u64,
    received_bytes: u64,
    forwarded_packets: u64,
    processed_packets: u64,
    capacity_drops: u64,
    forwarding_drops: u64,
}

impl Drop for Statistics {
    fn drop(&mut self) {
        tracing::debug!(
            queue = self.queue,
            received_packets = self.received_packets,
            received_bytes = self.received_bytes,
            forwarded_packets = self.forwarded_packets,
            processed_packets = self.processed_packets,
            capacity_drops = self.capacity_drops,
            forwarding_drops = self.forwarding_drops,
            "IP receive worker stopped"
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BlockedToken {
    seq: u64,
    bytes: usize,
}

const MAX_HEAD_BYPASSES: u8 = 4;

#[derive(Default)]
pub(super) struct BlockedQueue {
    by_seq: BTreeMap<u64, (FlowId, usize)>,
    by_size: BTreeMap<(usize, u64), FlowId>,
    next_seq: u64,
    head_bypasses: u8,
}

impl BlockedQueue {
    pub fn insert(&mut self, id: FlowId, bytes: usize) -> BlockedToken {
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let seq = self.next_seq;
        self.by_seq.insert(seq, (id, bytes));
        self.by_size.insert((bytes, seq), id);
        BlockedToken { seq, bytes }
    }

    pub fn remove(&mut self, token: Option<BlockedToken>) {
        if let Some(BlockedToken { seq, bytes }) = token {
            let was_head = self
                .by_seq
                .first_key_value()
                .is_some_and(|(&head, _)| head == seq);
            self.by_seq.remove(&seq);
            self.by_size.remove(&(bytes, seq));
            if was_head {
                self.head_bypasses = 0;
            }
        }
    }

    pub fn holding_head(&self) -> bool {
        self.head_bypasses >= MAX_HEAD_BYPASSES
    }

    pub fn note_bypass(&mut self) {
        if !self.by_seq.is_empty() {
            self.head_bypasses = self.head_bypasses.saturating_add(1);
        }
    }

    pub fn min_bytes(&self) -> Option<usize> {
        if self.holding_head() {
            return self.by_seq.first_key_value().map(|(_, &(_, bytes))| bytes);
        }
        self.by_size.first_key_value().map(|(&(bytes, _), _)| bytes)
    }

    pub fn pop_ready(&mut self, output: &queue::Sender<Transmit>) -> Option<FlowId> {
        let (&head_seq, &(head_id, head_bytes)) = self.by_seq.first_key_value()?;
        let (seq, bytes, id) = if output.try_reserve(head_bytes).is_ok() {
            (head_seq, head_bytes, head_id)
        } else {
            let (&(bytes, seq), &id) = self.by_size.first_key_value()?;
            if self.holding_head() || bytes == head_bytes || output.try_reserve(bytes).is_err() {
                return None;
            }
            self.note_bypass();
            (seq, bytes, id)
        };
        self.remove(Some(BlockedToken { seq, bytes }));
        Some(id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DriveSource {
    Runnable,
    Blocked,
    Other,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct DriveOutcome {
    pub produced: usize,
    pub blocked: bool,
}

const MAX_FLOW_TURNS: usize = 32;
const UDP_YIELD_THRESHOLD: usize = 32;

// Stop polling new flows on backpressure. When retrying blocked flows the
// queue can still pick a smaller ready reservation, so finish the bounded pass.
fn drain_flows(
    outcomes: impl Iterator<Item = DriveOutcome>,
    source: DriveSource,
    turns: &mut usize,
) -> bool {
    let mut produced = 0;
    let mut blocked = false;
    for (i, outcome) in outcomes.take(MAX_FLOW_TURNS).enumerate() {
        *turns += usize::from(i != 0);
        produced += outcome.produced;
        blocked |= outcome.blocked;
        if produced >= UDP_YIELD_THRESHOLD || (blocked && source == DriveSource::Runnable) {
            return true;
        }
    }
    blocked
}

// Wake the worker once for a burst of flow events, including UDP handoffs
// and completions. A late event is checked against the flow generation.
pub(crate) enum FlowEvent {
    Ready(FlowId),
    UdpClosed(FlowKey, u64),
    UdpTransfer(Box<udp_direct::Transfer>),
}

pub(crate) struct FlowWake {
    id: FlowId,
    sender: mpsc::UnboundedSender<FlowEvent>,
    queued: AtomicBool,
}

impl FlowWake {
    pub(crate) fn new(id: FlowId, sender: mpsc::UnboundedSender<FlowEvent>) -> Self {
        Self {
            id,
            sender,
            queued: AtomicBool::new(false),
        }
    }

    pub(crate) fn schedule(&self) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            let _ = self.sender.send(FlowEvent::Ready(self.id));
        }
    }

    pub(crate) fn consume(&self) {
        // Acquire changes published by wakes coalesced with this event.
        // A later wake sees false and enqueues another turn. Timers and
        // capacity notifications never consume a pending ready event.
        let queued = self.queued.swap(false, Ordering::Acquire);
        debug_assert!(queued);
    }
}

impl Wake for FlowWake {
    fn wake(self: Arc<Self>) {
        self.schedule();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.schedule();
    }
}

#[derive(Default)]
struct Generation(u64);

impl Generation {
    fn next(&mut self) -> u64 {
        debug_assert_ne!(self.0, u64::MAX, "IP connection generation exhausted");
        #[expect(
            clippy::expect_used,
            reason = "generation IDs must never wrap while old completions may still be queued"
        )]
        {
            self.0 = self
                .0
                .checked_add(1)
                .expect("IP connection generation exhausted");
        }
        self.0
    }
}

struct Worker {
    id: usize,
    context: IpContext,
    shared: Arc<Shared>,
    limits: FlowLimits,
    tcp: HashMap<TcpKey, TcpEntry>,
    retired_tcp: HashMap<u64, RetiredTcp>,
    remote: Option<(usize, tcp::Batch)>,
    transit: crate::forward::Batch,
    woke_peer: bool,
    half_open_tcp: usize,
    intercepted_tcp: usize,
    udp: HashMap<FlowKey, UdpEntry>,
    output: queue::Sender<Transmit>,
    events: mpsc::UnboundedSender<FlowEvent>,
    timers: BTreeMap<(Instant, u64), TcpKey>,
    blocked: BlockedQueue,
    pool: Pool,
    arena: crate::storage::PacketArena,
    routes: crate::routing::RouteCache,
    generation: Generation,
    stopping: bool,
    stats: Statistics,
}

impl Worker {
    pub(super) fn claim_queue_owner(
        &self,
        route_key: RouteKey,
        queue_owner: Option<QueueOwner>,
    ) -> Result<Option<QueueOwner>, (usize, Option<QueueOwner>)> {
        if self.context.ingress.link().is_multi_queue()
            && queue_owner.is_none()
            && !self.owns_flow(route_key)
        {
            let (owner, assigned) = self
                .context
                .ingress
                .link()
                .assign_owner(route_key, Some(self.id));
            if owner != self.id {
                return Err((owner, assigned));
            }
            return Ok(assigned);
        }
        Ok(queue_owner)
    }

    fn begin_stopping(&mut self) {
        self.stopping = true;
        self.context.ingress.ports.stop();
        // Connectionless UDP flows close promptly on graceful drain.
        self.clear_udp();
        for entry in self.tcp.values() {
            entry.connection.wake();
        }
        for retired in self.retired_tcp.values() {
            retired.connection.wake();
        }
        self.pool.trim();
    }

    fn handle_event(&mut self, event: FlowEvent, now: Instant) -> DriveOutcome {
        match event {
            FlowEvent::Ready(id) => return self.drive(id, now, DriveSource::Runnable),
            FlowEvent::UdpClosed(flow, generation) => {
                if self
                    .udp
                    .get(&flow)
                    .is_some_and(|e| e.generation == generation)
                {
                    self.remove_udp(&flow);
                }
            }
            FlowEvent::UdpTransfer(transfer) => self.install_udp_transfer(*transfer),
        }
        DriveOutcome::default()
    }

    fn drive(&mut self, id: FlowId, now: Instant, source: DriveSource) -> DriveOutcome {
        match id {
            FlowId::Tcp(flow, generation) => {
                self.drive_tcp(flow, generation, now, source);
                DriveOutcome::default()
            }
            FlowId::Udp(flow, generation) => self.drive_udp(flow, generation, now, source),
        }
    }

    fn forwarded(
        &mut self,
        forwarded: Forwarded,
        decoder: &mut Decoder,
        now: Instant,
    ) -> std::io::Result<usize> {
        match forwarded.packet {
            ForwardedPacket::Connect(request) => self.open_tcp(request, now),
            ForwardedPacket::LocalTcp(batch) => return self.receive_local(batch, now),
            ForwardedPacket::Frame { frame, queue_owner } => {
                self.route(frame, queue_owner, decoder, now)?
            }
            ForwardedPacket::Reassembled {
                packet,
                queue_owner,
            } => self.reassembled(packet, queue_owner, now)?,
            ForwardedPacket::Fragments(delivery) => self.fragments(delivery, decoder, now)?,
        }
        Ok(1)
    }

    fn frame(
        &mut self,
        frame: crate::Received,
        decoder: &mut Decoder,
        now: Instant,
    ) -> std::io::Result<()> {
        self.stats.received_packets += 1;
        self.stats.received_bytes += frame.as_slice().len() as u64;
        self.route(frame, None, decoder, now)
    }

    pub(super) fn owns_flow(&self, key: RouteKey) -> bool {
        match key {
            RouteKey::Flow(TransportProtocol::Tcp, flow) => {
                self.tcp.contains_key(&TcpKey { flow, local: false })
                    || self.tcp.contains_key(&TcpKey { flow, local: true })
            }
            RouteKey::Flow(TransportProtocol::Udp, flow) => self.udp.contains_key(&flow),
            RouteKey::Fragment(_) => false,
        }
    }

    fn route(
        &mut self,
        mut frame: crate::Received,
        mut queue_owner: Option<QueueOwner>,
        decoder: &mut Decoder,
        now: Instant,
    ) -> std::io::Result<()> {
        if frame.ip.is_none() {
            frame.ip = IpMeta::parse(frame.as_slice());
        }
        let Some(meta) = &frame.ip else {
            return Ok(());
        };
        let key = meta.bind(frame.as_slice()).route();
        // A TCP handshake commits to the selected handler at SYN time.
        if let Some(key @ RouteKey::Flow(..)) = key {
            if self.active(key) {
                let ingress_index = self.context.ingress.index;
                let rejected = self.routes.get().rejects_interception(
                    ingress_index,
                    meta.ip.src_addr(),
                    meta.ip.dst_addr(),
                );
                if !rejected {
                    frame.data.prepare_for_socket(meta);
                    let parsed = meta.bind(frame.as_slice());
                    if let Some(packet) = parsed.decode(decoder, now) {
                        self.packet(packet, Some(&frame), None, false, queue_owner, now)?;
                    }
                }
                return Ok(());
            }
            if self.context.ingress.link().is_multi_queue()
                && queue_owner.is_none()
                && !self.owns_flow(key)
                && let Some(owner) = self.context.ingress.link().lookup_owner(key)
                && owner != self.id
            {
                self.forward_raw(frame, owner, None);
                return Ok(());
            }
        }
        let decision = self.routes.get().ingress(
            self.context.ingress.index,
            meta.ip.src_addr(),
            meta.ip.dst_addr(),
        );
        if matches!(decision, Decision::Reject) {
            return Ok(());
        }

        if let Some(RouteKey::Fragment(key)) = key {
            if !self.needs_transport(&decision) && !self.shared.fragments.may_own(meta) {
                self.raw(frame, &decision);
                return Ok(());
            }
            let link = self.context.ingress.link();
            let owner = link.owner(RouteKey::Fragment(key));
            let parsed = meta.bind(frame.as_slice());
            let first_owner = parsed.first_route().map(|flow| {
                let target = link.lookup_owner(flow).unwrap_or_else(|| link.owner(flow));
                (target, flow)
            });
            let admit_new = parsed.is_supported_transport();
            if let Some(delivery) =
                self.shared
                    .fragments
                    .route(owner, key, first_owner, admit_new, frame, now)
            {
                if delivery.owner == self.id {
                    self.fragments(delivery, decoder, now)?;
                } else {
                    let Ok(entry) = self.context.ingress.link().inboxes[delivery.owner]
                        .try_reserve(delivery.size())
                    else {
                        self.stats.forwarding_drops += 1;
                        return Ok(());
                    };
                    self.stats.forwarded_packets += 1 + delivery
                        .pending
                        .as_ref()
                        .map_or(0, |pending| pending.frames.len() as u64);
                    entry.send(Forwarded {
                        packet: ForwardedPacket::Fragments(delivery),
                    });
                }
            }
            return Ok(());
        }

        if !self.needs_transport(&decision) {
            self.raw(frame, &decision);
        } else if let Some(flow_key @ RouteKey::Flow(..)) = key {
            queue_owner = match self.claim_queue_owner(flow_key, queue_owner) {
                Ok(owner) => owner,
                Err((owner, assigned)) => {
                    self.forward_raw(frame, owner, assigned);
                    return Ok(());
                }
            };
            frame.data.prepare_for_socket(meta);
            let parsed = meta.bind(frame.as_slice());
            if let Some(packet) = parsed.decode(decoder, now) {
                let local = matches!(decision, Decision::Local);
                self.packet(
                    packet,
                    Some(&frame),
                    decision.handler(),
                    local,
                    queue_owner,
                    now,
                )?;
            }
        }
        Ok(())
    }

    fn active(&self, key: RouteKey) -> bool {
        // Local dials and listeners never pin a previous interception rule.
        if self.intercepted_tcp == 0 && self.udp.is_empty() {
            return false;
        }
        match key {
            RouteKey::Flow(TransportProtocol::Tcp, flow) => self
                .tcp
                .get(&TcpKey { flow, local: false })
                .is_some_and(|entry| {
                    !entry.connection.is_closed() && !entry.connection.is_time_wait()
                }),
            RouteKey::Flow(TransportProtocol::Udp, flow) => self
                .udp
                .get(&flow)
                .is_some_and(|entry| !entry.ctx.is_cancelled()),
            RouteKey::Fragment(_) => false,
        }
    }

    fn needs_transport(&self, decision: &Decision) -> bool {
        matches!(decision, Decision::Intercept(_))
            || (matches!(decision, Decision::Local) && self.context.ingress.local.is_none())
    }

    fn raw(&mut self, frame: crate::Received, decision: &Decision) {
        if self.stopping {
            return;
        }
        match decision {
            Decision::Forward(index) => {
                let segments = frame.tcp_segment_size.or(frame.udp_segment_size);
                if self.transit.full()
                    || segments.is_some()
                    || self.transit.target().is_some_and(|target| target != *index)
                {
                    self.flush_transit();
                }
                let target = &self.context.ingress.ports.links[*index];
                if let Some(size) = segments {
                    if crate::forward::segments(
                        frame,
                        size,
                        target.mtu,
                        target.output(self.id),
                        &self.pool,
                    ) {
                        self.stats.forwarded_packets += 1;
                    } else {
                        self.stats.forwarding_drops += 1;
                    }
                } else if !self.transit.push(*index, frame, target.mtu) {
                    self.stats.forwarding_drops += 1;
                }
            }
            Decision::Local => {
                if let Some(local) = &self.context.ingress.local
                    && local.try_send(frame).is_err()
                {
                    self.stats.capacity_drops += 1;
                }
            }
            Decision::Drop | Decision::Reject => {}
            Decision::Intercept(_) => unreachable!(),
        }
    }

    fn flush_transit(&mut self) {
        let Some(index) = self.transit.target() else {
            return;
        };
        let ingress = &self.context.ingress;
        let target = &ingress.ports.links[index];
        let (sent, dropped, woke) = self.transit.flush(target.output(self.id));
        self.stats.forwarded_packets += sent as u64;
        self.stats.forwarding_drops += dropped as u64;
        self.woke_peer |= woke && !target.dedicated && !ingress.link().dedicated;
    }

    fn fragments(
        &mut self,
        mut delivery: crate::fragments::Delivery,
        decoder: &mut Decoder,
        now: Instant,
    ) -> std::io::Result<()> {
        debug_assert_eq!(delivery.owner, self.id);
        if let Some(meta) = &delivery.frame.ip {
            let decision = self.routes.get().ingress(
                self.context.ingress.index,
                meta.ip.src_addr(),
                meta.ip.dst_addr(),
            );
            if matches!(decision, Decision::Reject)
                || (!self.active(delivery.flow) && !self.needs_transport(&decision))
            {
                self.shared.fragments.settle_transit(&delivery);
                if let Some(pending) = &mut delivery.pending {
                    for frame in pending.frames.drain(..) {
                        self.raw(frame, &decision);
                    }
                }
                self.raw(delivery.frame, &decision);
                return Ok(());
            }
        }
        if let Some(pending) = &mut delivery.pending {
            for frame in pending.frames.drain(..) {
                self.fragment(frame, &delivery.binding, decoder, now)?;
            }
        }
        drop(delivery.pending);
        self.fragment(delivery.frame, &delivery.binding, decoder, now)
    }

    fn fragment(
        &mut self,
        frame: crate::Received,
        binding: &Arc<crate::fragments::Binding>,
        decoder: &mut Decoder,
        now: Instant,
    ) -> std::io::Result<()> {
        let packet =
            decoder.decode_fragment_with_meta(frame.as_slice(), frame.ip.as_ref(), now, binding);
        self.shared.fragments.settle(binding, decoder, now);
        if let Some(packet) = packet {
            self.reassembled(packet, None, now)?;
        }
        Ok(())
    }

    fn forward_raw(
        &mut self,
        frame: crate::Received,
        owner: usize,
        queue_owner: Option<QueueOwner>,
    ) {
        debug_assert!(owner < self.context.ingress.link().inboxes.len());
        debug_assert!(frame.as_slice().len() <= 65575);
        let Ok(entry) =
            self.context.ingress.link().inboxes[owner].try_reserve(frame.allocation_size)
        else {
            self.stats.forwarding_drops += 1;
            return;
        };
        entry.send(Forwarded {
            packet: ForwardedPacket::Frame { frame, queue_owner },
        });
        self.stats.forwarded_packets += 1;
    }

    fn forward_packet(
        &mut self,
        packet: Packet<'_>,
        owner: usize,
        queue_owner: Option<QueueOwner>,
    ) {
        debug_assert!(owner < self.context.ingress.link().inboxes.len());
        debug_assert!(packet.ip.buffer_len() <= 65575);
        let Ok(entry) =
            self.context.ingress.link().inboxes[owner].try_reserve(packet.storage_size())
        else {
            self.stats.forwarding_drops += 1;
            return;
        };
        let packet = packet.into_owned();
        entry.send(Forwarded {
            packet: ForwardedPacket::Reassembled {
                packet,
                queue_owner,
            },
        });
        self.stats.forwarded_packets += 1;
    }

    fn reassembled(
        &mut self,
        packet: Packet<'_>,
        queue_owner: Option<QueueOwner>,
        now: Instant,
    ) -> std::io::Result<()> {
        let decision = self.routes.get().ingress(
            self.context.ingress.index,
            packet.ip.src_addr(),
            packet.ip.dst_addr(),
        );
        // A table swap cannot turn an already reassembled packet back into
        // transit traffic. Only an existing session can consume it in that case.
        if matches!(decision, Decision::Reject) {
            return Ok(());
        }
        let active = packet.route().is_some_and(|key| self.active(key));
        if !self.needs_transport(&decision) && !active {
            return Ok(());
        }
        let local = !active && matches!(decision, Decision::Local);
        self.packet(packet, None, decision.handler(), local, queue_owner, now)
    }

    fn packet(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        handler: Option<Handler>,
        local: bool,
        queue_owner: Option<QueueOwner>,
        now: Instant,
    ) -> std::io::Result<()> {
        let verified =
            frame.is_some_and(|frame| frame.checksum_verified) && packet.owned_bytes().is_none();
        let processed = match packet.transport() {
            Some(TransportProtocol::Tcp) => self.handle_tcp(
                tcp::TcpPacketInput {
                    packet,
                    frame,
                    verified,
                    handler,
                    local,
                    queue_owner,
                },
                now,
            )?,
            Some(TransportProtocol::Udp) if !self.stopping => {
                self.handle_udp(packet, frame, verified, handler, queue_owner, now)?
            }
            _ => true,
        };
        if processed {
            self.stats.processed_packets += 1;
        }
        Ok(())
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "stack-local select! result avoids heap-boxing forwarded packets on the hot path"
)]
enum Input {
    Forwarded(Forwarded),
    ReadBatch(std::io::Result<()>),
}

// Keep each watch registration across packet batches. The worker holds
// both senders for its whole lifetime.
async fn changed<T>(mut updates: watch::Receiver<T>) -> watch::Receiver<T> {
    let result = updates.changed().await;
    debug_assert!(result.is_ok());
    updates
}

// After waking another task on this runtime, reschedule ourselves immediately.
// This gives idle workers an opportunity to share the next batch without
// deferring our wake until the next I/O driver turn.
async fn yield_to_peer() {
    let mut yielded = false;
    poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

struct ArmedSleep {
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    armed: Option<Instant>,
}

impl ArmedSleep {
    fn new() -> Self {
        Self {
            sleep: Box::pin(tokio::time::sleep_until(Instant::now())),
            armed: None,
        }
    }

    fn arm(&mut self, next: Option<Instant>) {
        if next != self.armed {
            self.armed = next;
            if let Some(at) = next {
                self.sleep.as_mut().reset(at);
            }
        }
    }

    fn is_armed(&self) -> bool {
        self.armed.is_some()
    }

    fn disarm(&mut self) {
        self.armed = None;
    }

    async fn wait(&mut self) {
        self.sleep.as_mut().await;
    }
}

pub(crate) async fn dispatch<R: PacketReceive>(
    id: usize,
    mut device: R,
    mut inbox: queue::Receiver<Forwarded>,
    shared: Arc<Shared>,
    link: Link,
    context: IpContext,
    output: queue::Sender<Transmit>,
) -> std::io::Result<()> {
    let registered = context.ingress.link().capabilities[id].set(link);
    debug_assert!(registered.is_ok());
    let pressure = changed(shared.reassembly.pressure());
    let (events, mut pending) = mpsc::unbounded_channel();
    let pool = Pool::shared();
    let limits = shared.limits;
    let routes = crate::routing::RouteCache::new(&context.ingress.ports.router);
    let mut worker = Worker {
        id,
        context,
        shared: shared.clone(),
        limits,
        tcp: HashMap::new(),
        retired_tcp: HashMap::new(),
        remote: None,
        transit: crate::forward::Batch::default(),
        woke_peer: false,
        half_open_tcp: 0,
        intercepted_tcp: 0,
        udp: HashMap::new(),
        output,
        events,
        timers: BTreeMap::new(),
        blocked: BlockedQueue::default(),
        pool: pool.clone(),
        arena: crate::storage::PacketArena::with_pool(pool),
        routes,
        generation: Generation::default(),
        stopping: false,
        stats: Statistics {
            queue: id,
            received_packets: 0,
            received_bytes: 0,
            forwarded_packets: 0,
            processed_packets: 0,
            capacity_drops: 0,
            forwarding_drops: 0,
        },
    };
    let mut decoder = Decoder::new(shared.reassembly.clone());
    let mut buffer = crate::ReceiveBuffer::new(worker.pool.clone());
    debug_assert!(R::BATCH_SIZE > 0);
    let mut rx_frames = Vec::with_capacity(R::BATCH_SIZE);
    let mut turns = 0;
    let mut ingress_skip = 0u8;
    let mut reported_drained = false;

    // Keep a reservation pending across select turns. A different minimum
    // replaces the future, dropping its old capacity waiter immediately.
    let output = worker.output.clone();
    let writable = output.reserve(0);
    let mut requested = None;
    let mut expiry_sleep = ArmedSleep::new();
    let mut tcp_sleep = ArmedSleep::new();
    let updates = changed(worker.routes.subscribe());
    let admission = worker.context.admission.clone();
    let stopping = admission.cancelled();
    let stop = shared.stop.cancelled();
    tokio::pin!(stop, stopping, pressure, updates, writable);

    loop {
        if worker.stopping
            && worker.tcp.is_empty()
            && worker.retired_tcp.is_empty()
            && inbox.is_empty()
            && !reported_drained
        {
            let _ = shared.drained.send(id);
            reported_drained = true;
        }
        turns += 1;
        if turns >= 64 {
            tokio::task::yield_now().await;
            turns = 0;
        }
        expiry_sleep.arm(decoder.deadline());
        tcp_sleep.arm(worker.timers.first_key_value().map(|(&(at, _), _)| at));
        let blocked = worker.blocked.min_bytes();
        if blocked != requested {
            writable.set(output.reserve(blocked.unwrap_or_default()));
            requested = blocked;
        }
        // Prefer draining ready single-consumer flow work over admitting new
        // ingress batches so a post-stall TUN backlog cannot flood reply queues
        // before existing replies drain. Cap consecutive skips so ingress stays live.
        let has_internal_work = !pending.is_empty() || !inbox.is_empty();
        let admit_ingress = !has_internal_work || ingress_skip >= 4;
        if admit_ingress {
            ingress_skip = 0;
        } else {
            ingress_skip += 1;
        }
        let event = tokio::select! {
            _ = &mut stop => {
                worker.abort_all_tcp(Instant::now());
                return Ok(());
            },
            rx = &mut updates => {
                updates.set(changed(rx));
                worker.routes.get();
                continue;
            }
            rx = &mut pressure => {
                pressure.set(changed(rx));
                let now = Instant::now();
                for _ in 0..32 {
                    if !shared.reassembly.needs_headroom(now) { break; }
                    if shared.fragments.discard_oldest_pending(id) { continue; }
                    let Some(binding) = decoder.discard_oldest() else { break; };
                    shared.fragments.settle(&binding, &decoder, now);
                }
                continue;
            },
            _ = &mut stopping, if !worker.stopping => {
                buffer.clear();
                worker.begin_stopping();
                continue;
            },
            () = expiry_sleep.wait(), if expiry_sleep.is_armed() => {
                expiry_sleep.disarm();
                decoder.expire(Instant::now());
                continue;
            },
            Some(first) = pending.recv() => {
                let now = Instant::now();
                // Exclude self-wakes queued while this batch is being processed.
                let limit = pending.len() + 1;
                let events = std::iter::once(first)
                    .chain(std::iter::from_fn(|| pending.try_recv().ok()))
                    .take(limit)
                    .map(|event| worker.handle_event(event, now));
                if drain_flows(events, DriveSource::Runnable, &mut turns) {
                    tokio::task::yield_now().await;
                    turns = 0;
                }
                continue;
            },
            () = tcp_sleep.wait(), if tcp_sleep.is_armed() => {
                tcp_sleep.disarm();
                let now = Instant::now();
                for _ in 0..32 {
                    let Some(entry) = worker.timers.first_entry() else {
                        break;
                    };
                    if entry.key().0 > now {
                        break;
                    }
                    let ((_, generation), flow) = entry.remove_entry();
                    worker.drive(FlowId::Tcp(flow, generation), now, DriveSource::Other);
                    turns += 1;
                }
                continue;
            },
            permit = &mut writable, if requested.is_some() => {
                requested = None;
                drop(permit?);
                let now = Instant::now();
                let retries = std::iter::from_fn(|| {
                    let id = worker.blocked.pop_ready(&worker.output)?;
                    Some(worker.drive(id, now, DriveSource::Blocked))
                });
                if drain_flows(retries, DriveSource::Blocked, &mut turns) {
                    tokio::task::yield_now().await;
                    turns = 0;
                }
                continue;
            },
            Some(forwarded) = inbox.recv() => Input::Forwarded(forwarded),
            read = poll_fn(|cx| device.poll_frames(cx, &mut buffer, &mut rx_frames)), if admit_ingress => Input::ReadBatch(read),
        };

        let now = Instant::now();
        let before_bytes = worker.stats.received_bytes;
        match event {
            Input::Forwarded(forwarded) => {
                let mut processed = worker.forwarded(forwarded, &mut decoder, now)?;
                while processed < 32 {
                    let Ok(next) = inbox.try_recv() else { break };
                    processed += worker.forwarded(next, &mut decoder, now)?;
                }
                turns += processed - 1;
            }
            Input::ReadBatch(result) => {
                debug_assert!(rx_frames.len() <= R::BATCH_SIZE);
                turns += rx_frames.len().saturating_sub(1);
                for frame in rx_frames.drain(..) {
                    worker.frame(frame, &mut decoder, now)?;
                }
                result?;
            }
        }
        let delta_bytes = worker.stats.received_bytes - before_bytes;
        if delta_bytes > 0 {
            worker
                .context
                .ingress
                .link()
                .record_queue_bytes(worker.id, delta_bytes);
        }
        // Never wait for another read to deliver the last segment of a burst.
        worker.flush_transit();
        worker.flush_remote();
        if std::mem::take(&mut worker.woke_peer) {
            yield_to_peer().await;
            turns = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_yields_at_reply_threshold_and_bounds_empty_turns() {
        for source in [DriveSource::Runnable, DriveSource::Blocked] {
            let mut turns = 1;
            let burst = [31, 1, 1].into_iter().map(|produced| DriveOutcome {
                produced,
                blocked: false,
            });
            assert!(drain_flows(burst, source, &mut turns));
            assert_eq!(turns, 2);

            turns = 1;
            assert!(!drain_flows(
                std::iter::repeat(DriveOutcome::default()),
                source,
                &mut turns
            ));
            assert_eq!(turns, MAX_FLOW_TURNS);
        }
    }

    fn udp_id(port: u16) -> FlowId {
        FlowId::Udp(
            FlowKey {
                source: ([192, 0, 2, 1], port).into(),
                destination: ([198, 51, 100, 1], 3478).into(),
            },
            u64::from(port),
        )
    }

    #[test]
    fn blocked_queue_bounds_small_bypasses_of_larger_head() {
        let large = 8_168;
        let small = 176;
        let (output, mut rx) = queue::channel(large + 1024, Transmit::size);
        let fill = output.try_reserve(large).unwrap();
        let mut queue = BlockedQueue::default();
        let head = udp_id(1);
        let _head_tok = queue.insert(head, large);

        // Allow up to MAX_HEAD_BYPASSES smaller reservations when head cannot fit.
        for i in 0..MAX_HEAD_BYPASSES {
            let small_id = udp_id(10 + u16::from(i));
            let _tok = queue.insert(small_id, small);
            assert_eq!(queue.min_bytes(), Some(small));
            assert_eq!(queue.pop_ready(&output), Some(small_id));
        }

        // After MAX_HEAD_BYPASSES, min_bytes switches to head_bytes and smaller
        // entries can no longer bypass head until head fits.
        let extra_small = udp_id(99);
        let _extra_tok = queue.insert(extra_small, small);
        assert_eq!(queue.min_bytes(), Some(large));
        assert_eq!(queue.pop_ready(&output), None);

        // Releasing capacity lets head pop and resets bypass accounting.
        drop(fill);
        let _ = rx.try_recv();
        assert_eq!(queue.pop_ready(&output), Some(head));
        assert_eq!(queue.min_bytes(), Some(small));
        assert_eq!(queue.pop_ready(&output), Some(extra_small));
        assert_eq!(queue.min_bytes(), None);
    }
}
