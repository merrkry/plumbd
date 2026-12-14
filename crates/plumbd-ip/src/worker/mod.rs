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
    stack::{Decision, Handler},
    tcp::Link,
    transmit::Transmit,
};
use ahash::AHashMap as HashMap;
use plumbd_core::{Context as CoreContext, pool::Pool, queue};
use std::{collections::BTreeMap, future::poll_fn, sync::Arc};
use tcp::TcpEntry;
use tokio::{sync::mpsc, time::Instant};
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
            ForwardedPacket::Frame(frame) => frame.allocation_size,
            ForwardedPacket::LocalTcp(batch) => batch.size(),
            ForwardedPacket::Reassembled(packet) => packet.storage_size(),
            ForwardedPacket::Fragments(delivery) => delivery.size(),
        }
    }
}

enum ForwardedPacket {
    Connect(crate::sockets::Connect),
    Frame(crate::Received),
    Reassembled(Packet<'static>),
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

#[derive(Default)]
pub(super) struct BlockedQueue {
    by_seq: BTreeMap<u64, (FlowId, usize)>,
    by_size: BTreeMap<(usize, u64), FlowId>,
    next_seq: u64,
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
            self.by_seq.remove(&seq);
            self.by_size.remove(&(bytes, seq));
        }
    }

    pub fn min_bytes(&self) -> Option<usize> {
        self.by_size.first_key_value().map(|(&(bytes, _), _)| bytes)
    }

    pub fn pop_ready(&mut self, output: &queue::Sender<Transmit>) -> Option<FlowId> {
        let (&head_seq, &(head_id, head_bytes)) = self.by_seq.first_key_value()?;
        #[expect(
            clippy::expect_used,
            reason = "by_seq and by_size always contain the exact same entries"
        )]
        let (&(min_bytes, min_seq), &min_id) = self
            .by_size
            .first_key_value()
            .expect("blocked size index out of sync");
        if head_seq == min_seq || head_bytes == min_bytes || output.try_reserve(head_bytes).is_ok()
        {
            self.by_seq.remove(&head_seq);
            self.by_size.remove(&(head_bytes, head_seq));
            Some(head_id)
        } else {
            self.by_seq.remove(&min_seq);
            self.by_size.remove(&(min_bytes, min_seq));
            Some(min_id)
        }
    }
}

struct Worker {
    id: usize,
    context: IpContext,
    shared: Arc<Shared>,
    limits: FlowLimits,
    tcp: HashMap<TcpKey, TcpEntry>,
    remote: Option<(usize, tcp::Batch)>,
    half_open_tcp: usize,
    udp: HashMap<FlowKey, UdpEntry>,
    udp_transfers: mpsc::UnboundedSender<udp_direct::Transfer>,
    done: mpsc::UnboundedSender<(FlowKey, u64)>,
    output: queue::Sender<Transmit>,
    ready: mpsc::UnboundedSender<FlowId>,
    timers: BTreeMap<(Instant, u64), TcpKey>,
    blocked: BlockedQueue,
    pool: Pool,
    arena: crate::storage::PacketArena,
    generation: u64,
    stopping: bool,
    stats: Statistics,
}

impl Worker {
    fn next_generation(&mut self) -> u64 {
        debug_assert_ne!(
            self.generation,
            u64::MAX,
            "IP connection generation exhausted"
        );
        #[expect(
            clippy::expect_used,
            reason = "generation IDs must never wrap while old completions may still be queued"
        )]
        {
            self.generation = self
                .generation
                .checked_add(1)
                .expect("IP connection generation exhausted");
        }
        self.generation
    }

    fn pop_blocked(&mut self) -> Option<FlowId> {
        let id = self.blocked.pop_ready(&self.output)?;
        match id {
            FlowId::Tcp(flow, generation) => {
                if let Some(entry) = self
                    .tcp
                    .get_mut(&flow)
                    .filter(|e| e.generation == generation)
                {
                    entry.blocked = None;
                }
            }
            FlowId::Udp(flow, generation) => {
                if let Some(entry) = self
                    .udp
                    .get_mut(&flow)
                    .filter(|e| e.generation == generation)
                {
                    entry.blocked = None;
                }
            }
        }
        Some(id)
    }

    fn begin_stopping(&mut self) {
        self.stopping = true;
        self.context.ingress.ports.stop();
        // Connectionless UDP flows close promptly on graceful drain.
        self.clear_udp();
        for entry in self.tcp.values() {
            entry.connection.wake();
        }
        self.pool.trim();
    }

    fn drive(&mut self, id: FlowId, now: Instant, from_runnable: bool) -> bool {
        match id {
            FlowId::Tcp(flow, generation) => {
                self.drive_tcp(flow, generation, now);
                false
            }
            FlowId::Udp(flow, generation) => self.drive_udp(flow, generation, now, from_runnable),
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
            ForwardedPacket::Frame(frame) => self.route(frame, decoder, now)?,
            ForwardedPacket::Reassembled(packet) => self.reassembled(packet, now)?,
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
        self.stats.received_bytes += frame.bytes.len() as u64;
        self.route(frame, decoder, now)
    }

    fn route(
        &mut self,
        mut frame: crate::Received,
        decoder: &mut Decoder,
        now: Instant,
    ) -> std::io::Result<()> {
        let meta = match frame.ip.as_ref() {
            Some(meta) => meta,
            None => {
                let Some(meta) = IpMeta::parse(&frame.bytes) else {
                    return Ok(());
                };
                frame.ip.insert(meta)
            }
        };
        let parsed = meta.bind(&frame.bytes);
        let key = parsed.route();
        // A TCP handshake commits to the selected handler at SYN time.
        if let Some(key @ RouteKey::Flow(..)) = key {
            let owner = self.context.ingress.link().owner(key);
            if owner != self.id {
                self.forward_raw(frame, owner);
                return Ok(());
            }
            if self.active(key) {
                let ingress = &self.context.ingress;
                if !ingress
                    .ports
                    .router
                    .rejects_interception(ingress.index, &meta.ip)
                    && let Some(packet) = parsed.decode(decoder, now)
                {
                    self.packet(packet, Some(&frame), None, false, now)?;
                }
                return Ok(());
            }
        }
        let decision = self.context.ingress.lookup(&meta.ip);
        if matches!(decision, Decision::Reject) {
            return Ok(());
        }

        if let Some(RouteKey::Fragment(key)) = key {
            if !self.needs_transport(&decision) && !self.shared.fragments.may_own(meta) {
                self.raw(frame, &decision);
                return Ok(());
            }
            let owner = self.context.ingress.link().owner(RouteKey::Fragment(key));
            let first_owner = parsed
                .first_route()
                .map(|flow| (self.context.ingress.link().owner(flow), flow));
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
        } else if key.is_some()
            && let Some(packet) = parsed.decode(decoder, now)
        {
            let local = matches!(decision, Decision::Local);
            self.packet(packet, Some(&frame), decision.handler(), local, now)?;
        }
        Ok(())
    }

    fn active(&self, key: RouteKey) -> bool {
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
                if self.context.ingress.forward(*index, self.id, frame) {
                    self.stats.forwarded_packets += 1;
                } else {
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

    fn fragments(
        &mut self,
        mut delivery: crate::fragments::Delivery,
        decoder: &mut Decoder,
        now: Instant,
    ) -> std::io::Result<()> {
        debug_assert_eq!(delivery.owner, self.id);
        if let Some(meta) = &delivery.frame.ip {
            let decision = self.context.ingress.lookup(&meta.ip);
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
            decoder.decode_fragment_with_meta(&frame.bytes, frame.ip.as_ref(), now, binding);
        self.shared.fragments.settle(binding, decoder, now);
        if let Some(packet) = packet {
            self.reassembled(packet, now)?;
        }
        Ok(())
    }

    fn forward_raw(&mut self, frame: crate::Received, owner: usize) {
        debug_assert!(owner < self.context.ingress.link().inboxes.len());
        debug_assert!(frame.bytes.len() <= 65575);
        let Ok(entry) =
            self.context.ingress.link().inboxes[owner].try_reserve(frame.allocation_size)
        else {
            self.stats.forwarding_drops += 1;
            return;
        };
        entry.send(Forwarded {
            packet: ForwardedPacket::Frame(frame),
        });
        self.stats.forwarded_packets += 1;
    }

    fn forward_packet(&mut self, packet: Packet<'_>, owner: usize) {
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
            packet: ForwardedPacket::Reassembled(packet),
        });
        self.stats.forwarded_packets += 1;
    }

    fn reassembled(&mut self, packet: Packet<'_>, now: Instant) -> std::io::Result<()> {
        let decision = self.context.ingress.lookup(&packet.ip);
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
        self.packet(packet, None, decision.handler(), local, now)
    }

    fn packet(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        handler: Option<Handler>,
        local: bool,
        now: Instant,
    ) -> std::io::Result<()> {
        let verified =
            frame.is_some_and(|frame| frame.checksum_verified) && packet.owned_bytes().is_none();
        let processed = match packet.transport() {
            Some(TransportProtocol::Tcp) => {
                self.handle_tcp(packet, frame, verified, handler, local, now)?
            }
            Some(TransportProtocol::Udp) if !self.stopping => {
                self.handle_udp(packet, frame, verified, handler, now)?
            }
            _ => true,
        };
        if processed {
            self.stats.processed_packets += 1;
        }
        Ok(())
    }
}

enum Input {
    Forwarded(Forwarded),
    Read(crate::Received),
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
    let (done, mut completed) = mpsc::unbounded_channel();
    let (udp_transfers, mut transfer_events) = mpsc::unbounded_channel();
    let mut pressure = shared.reassembly.pressure();
    let (ready, mut runnable) = mpsc::unbounded_channel();
    let pool = Pool::shared();
    let limits = shared.limits;
    let mut worker = Worker {
        id,
        context,
        shared: shared.clone(),
        limits,
        tcp: HashMap::new(),
        remote: None,
        half_open_tcp: 0,
        udp: HashMap::new(),
        udp_transfers,
        done,
        output,
        ready,
        timers: BTreeMap::new(),
        blocked: BlockedQueue::default(),
        pool: pool.clone(),
        arena: crate::storage::PacketArena::with_pool(pool),
        generation: 0,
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
    let mut turns = 0;
    let mut reported_drained = false;

    let writable = worker.output.clone();
    let expiry_sleep = tokio::time::sleep_until(Instant::now());
    let tcp_sleep = tokio::time::sleep_until(Instant::now());
    tokio::pin!(expiry_sleep, tcp_sleep);
    let mut armed_expiry: Option<Instant> = None;
    let mut armed_tcp: Option<Instant> = None;

    loop {
        if worker.stopping && worker.tcp.is_empty() && !reported_drained {
            let _ = shared.drained.send(id);
            reported_drained = true;
        }
        turns += 1;
        if turns >= 64 {
            tokio::task::yield_now().await;
            turns = 0;
        }
        let expiry = decoder.deadline();
        if expiry != armed_expiry {
            armed_expiry = expiry;
            if let Some(at) = expiry {
                expiry_sleep.as_mut().reset(at);
            }
        }
        let tcp_deadline = worker.timers.first_key_value().map(|(&(at, _), _)| at);
        if tcp_deadline != armed_tcp {
            armed_tcp = tcp_deadline;
            if let Some(at) = tcp_deadline {
                tcp_sleep.as_mut().reset(at);
            }
        }
        let blocked = worker.blocked.min_bytes();
        let event = tokio::select! {
            _ = shared.stop.cancelled() => {
                worker.abort_all_tcp(Instant::now());
                return Ok(());
            },
            Ok(()) = pressure.changed() => {
                let now = Instant::now();
                for _ in 0..32 {
                    if !shared.reassembly.needs_headroom(now) { break; }
                    if shared.fragments.discard_oldest_pending(id) { continue; }
                    let Some(binding) = decoder.discard_oldest() else { break; };
                    shared.fragments.settle(&binding, &decoder, now);
                }
                continue;
            },
            _ = worker.context.admission.cancelled(), if !worker.stopping => {
                buffer.clear();
                worker.begin_stopping();
                continue;
            },
            Some((flow, generation)) = completed.recv() => {
                if worker.udp.get(&flow).is_some_and(|e| e.generation == generation) {
                    worker.remove_udp(&flow);
                }
                continue;
            },
            () = &mut expiry_sleep, if armed_expiry.is_some() => {
                armed_expiry = None;
                decoder.expire(Instant::now());
                continue;
            },
            Some(transfer) = transfer_events.recv() => {
                worker.install_udp_transfer(transfer);
                for _ in 0..31 {
                    let Ok(next) = transfer_events.try_recv() else {
                        break;
                    };
                    worker.install_udp_transfer(next);
                }
                continue;
            },
            Some(id) = runnable.recv() => {
                let now = Instant::now();
                // One UDP receive batch can fill the output queue; yield only
                // when UDP actually pushed output so outbound-only wakeups stay
                // batched alongside TCP readiness.
                if worker.drive(id, now, true) {
                    tokio::task::yield_now().await;
                } else {
                    for _ in 0..31 {
                        let Ok(next) = runnable.try_recv() else {
                            break;
                        };
                        turns += 1;
                        if worker.drive(next, now, true) {
                            tokio::task::yield_now().await;
                            break;
                        }
                    }
                }
                continue;
            },
            () = &mut tcp_sleep, if armed_tcp.is_some() => {
                armed_tcp = None;
                let now = Instant::now();
                for _ in 0..32 {
                    let Some((&(at, _), _)) = worker.timers.first_key_value() else {
                        break;
                    };
                    if at > now {
                        break;
                    }
                    #[expect(
                        clippy::expect_used,
                        reason = "first_key_value just confirmed the timer map is non-empty"
                    )]
                    let ((_, generation), flow) = worker
                        .timers
                        .pop_first()
                        .expect("expired TCP timer disappeared");
                    worker.drive(FlowId::Tcp(flow, generation), now, false);
                    turns += 1;
                }
                continue;
            },
            permit = writable.reserve(blocked.unwrap_or(0)), if blocked.is_some() => {
                drop(permit?);
                let now = Instant::now();
                if let Some(id) = worker.pop_blocked() {
                    worker.drive(id, now, false);
                    for _ in 0..31 {
                        let Some(min_bytes) = worker.blocked.min_bytes() else {
                            break;
                        };
                        let Ok(permit) = worker.output.try_reserve(min_bytes) else {
                            break;
                        };
                        drop(permit);
                        let Some(next) = worker.pop_blocked() else {
                            break;
                        };
                        worker.drive(next, now, false);
                        turns += 1;
                    }
                }
                continue;
            },
            event = async {
                tokio::select! {
                    Some(forwarded) = inbox.recv() => Ok(Input::Forwarded(forwarded)),
                    len = poll_fn(|cx| device.poll_frame(cx, &mut buffer)) => len.map(Input::Read),
                }
            } => event?,
        };

        let now = Instant::now();
        match event {
            Input::Forwarded(forwarded) => {
                let mut processed = worker.forwarded(forwarded, &mut decoder, now)?;
                while processed < 32 {
                    let Ok(next) = inbox.try_recv() else { break };
                    processed += worker.forwarded(next, &mut decoder, now)?;
                }
                turns += processed - 1;
            }
            Input::Read(frame) => {
                worker.frame(frame, &mut decoder, now)?;
                for _ in 0..31 {
                    let next =
                        poll_fn(|cx| std::task::Poll::Ready(device.poll_frame(cx, &mut buffer)))
                            .await;
                    match next {
                        std::task::Poll::Ready(frame) => {
                            worker.frame(frame?, &mut decoder, now)?;
                            turns += 1;
                        }
                        std::task::Poll::Pending => break,
                    }
                }
            }
        }
        // Never wait for another read to deliver the last segment of a burst.
        worker.flush_remote();
    }
}
