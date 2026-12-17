use super::{BlockedQueue, BlockedToken, DriveSource, Forwarded, ForwardedPacket, Worker};
use crate::{
    endpoint::IpContext,
    packet::{FlowId, FlowKey, Packet, RouteKey, TcpKey},
    sockets::{Connect, Listener, TcpOwner, TcpSocket},
    stack::{Ingress, QueueOwner},
    tcp,
    transmit::Transmit,
};
use bytes::Bytes;
use plumbd_core::{BoxFuture, CancelCause, Endpoint, WorkGuard, queue};
use plumbd_netstack::wire::{IpRepr, TcpControl, TcpRepr};
use std::io;
use tokio::{sync::oneshot, time::Instant};

enum InterceptedPhase {
    Pending(crate::Handler),
    Active { _guard: Option<WorkGuard> },
}

enum LocalPending {
    Listen(Listener),
    Dial(oneshot::Sender<io::Result<plumbd_core::BoxStream>>),
}

enum TcpRole {
    Intercepted {
        _session: crate::fragments::Session,
        blocked: Option<BlockedToken>,
        phase: InterceptedPhase,
    },
    Local {
        _owner: TcpOwner,
        port: Option<TcpSocket>,
        wait: Option<BoxFuture<'static, io::Result<()>>>,
        pending: Option<LocalPending>,
    },
}

impl TcpRole {
    fn emit<'a>(
        &self,
        output: Option<&'a queue::Sender<Transmit>>,
        queue: &BlockedQueue,
    ) -> tcp::Emit<'a> {
        if let Self::Intercepted { blocked, .. } = self
            && (blocked.is_some() || queue.holding_head())
        {
            return tcp::Emit::Defer;
        }
        output.map_or(tcp::Emit::Drop, tcp::Emit::Send)
    }
}

pub(super) struct RetiredTcp {
    pub connection: tcp::Connection,
    _guard: Option<WorkGuard>,
}

pub(super) struct TcpEntry {
    queue_owner: Option<QueueOwner>,
    pub connection: tcp::Connection,
    pub generation: u64,
    pub deadline: Option<Instant>,
    role: TcpRole,
}

impl TcpEntry {
    fn port(&self) -> Option<&TcpSocket> {
        match &self.role {
            TcpRole::Local { port, .. } => port.as_ref(),
            TcpRole::Intercepted { .. } => None,
        }
    }

    fn is_half_open(&self) -> bool {
        match &self.role {
            TcpRole::Intercepted { phase, .. } => matches!(phase, InterceptedPhase::Pending(_)),
            TcpRole::Local { pending, .. } => pending.is_some(),
        }
    }
}

pub(super) struct TcpPacketInput<'a> {
    pub packet: Packet<'a>,
    pub frame: Option<&'a crate::Received>,
    pub verified: bool,
    pub handler: Option<crate::Handler>,
    pub local: bool,
    pub queue_owner: Option<QueueOwner>,
}

struct SegmentInput<'a> {
    key: TcpKey,
    ip: &'a IpRepr,
    repr: TcpRepr<'a>,
    backing: Option<&'a Bytes>,
    handler: Option<crate::Handler>,
    queue_owner: Option<QueueOwner>,
}

fn spawn_tcp_handler(
    context: &IpContext,
    handler: crate::Handler,
    flow: FlowKey,
    stream: tcp::Stream,
) -> Option<WorkGuard> {
    let (session_ctx, session_cancel) = context.work.child();
    let tracking = session_ctx.track().ok()?;
    let fut = handler.handle_tcp(
        &session_ctx,
        plumbd_core::IncomingTcp::accepted(
            Some(flow.source),
            Endpoint::Ip(flow.destination),
            Box::pin(stream),
        ),
    );
    if session_ctx
        .spawn(async move {
            let _cancel_on_drop = session_cancel.cancel_on_drop(CancelCause::Cancelled);
            fut.await;
        })
        .is_err()
    {
        return None;
    }
    Some(tracking)
}

struct TcpPath<'a> {
    index: Option<usize>,
    link: tcp::Link,
    output: Option<&'a queue::Sender<Transmit>>,
}

impl Ingress {
    fn tcp_path(
        &self,
        id: usize,
        key: TcpKey,
        port: Option<&TcpSocket>,
        routes: &mut crate::routing::RouteCache,
    ) -> TcpPath<'_> {
        let index = if key.local {
            port.and_then(|p| p.bound)
                .or_else(|| routes.get().egress(key.flow.source.ip().into()))
        } else {
            Some(self.index)
        };
        let egress = &self.ports.links[index.unwrap_or(self.index)];
        let queue = id % egress.queues.len();
        // Another interface may still be opening its device queues.
        let link = egress.capabilities[queue]
            .get()
            .copied()
            .unwrap_or(tcp::Link {
                mtu: egress.mtu,
                gso: false,
                checksum_offload: false,
                congestion_control: egress.congestion_control,
            });
        TcpPath {
            index,
            link,
            output: index.map(|_| &egress.queues[queue]),
        }
    }
}

impl Worker {
    pub(super) fn abort_all_tcp(&mut self, now: Instant) {
        self.clear_udp();
        for (key, mut entry) in self.tcp.drain() {
            let path = self
                .context
                .ingress
                .tcp_path(self.id, key, entry.port(), &mut self.routes);
            entry.connection.set_link(path.link);
            entry
                .connection
                .abort_and_emit(now, path.output, &mut self.arena);
        }
        for (_, mut retired) in self.retired_tcp.drain() {
            retired
                .connection
                .abort_and_emit(now, None, &mut self.arena);
        }
        self.half_open_tcp = 0;
        self.intercepted_tcp = 0;
        self.timers.clear();
    }

    pub(super) fn remove_tcp(&mut self, key: &TcpKey) -> Option<TcpEntry> {
        let entry = self.tcp.remove(key)?;
        if !key.local {
            debug_assert!(self.intercepted_tcp > 0);
            self.intercepted_tcp -= 1;
        }
        if entry.is_half_open() {
            debug_assert!(self.half_open_tcp > 0);
            self.half_open_tcp -= 1;
        }
        if let Some(at) = entry.deadline {
            self.timers.remove(&(at, entry.generation));
        }
        if let TcpRole::Intercepted { blocked, .. } = &entry.role {
            self.blocked.remove(*blocked);
        }
        Some(entry)
    }

    fn retire_tcp_entry(&mut self, entry: TcpEntry) {
        debug_assert!(!entry.is_half_open());
        let guard = match entry.role {
            TcpRole::Intercepted {
                phase: InterceptedPhase::Active { _guard },
                ..
            } => _guard,
            _ => None,
        };
        self.retired_tcp.insert(
            entry.generation,
            RetiredTcp {
                connection: entry.connection,
                _guard: guard,
            },
        );
    }

    pub(super) fn drive_tcp(
        &mut self,
        key: TcpKey,
        generation: u64,
        now: Instant,
        source: DriveSource,
    ) {
        let contended = self.tcp.len() + self.udp.len() > 1;
        let Some(entry) = self
            .tcp
            .get_mut(&key)
            .filter(|e| e.generation == generation)
        else {
            if let Some(retired) = self.retired_tcp.get_mut(&generation) {
                if source == DriveSource::Runnable {
                    retired.connection.consume_ready();
                }
                let turn = retired.connection.poll(
                    now,
                    self.stopping,
                    false,
                    tcp::Emit::Drop,
                    &mut self.arena,
                );
                if matches!(turn.progress, tcp::Progress::Closed) {
                    self.retired_tcp.remove(&generation);
                }
            }
            return;
        };
        if let Some(at) = entry.deadline.take() {
            self.timers.remove(&(at, generation));
        }
        match &mut entry.role {
            TcpRole::Intercepted { blocked, .. } if source == DriveSource::Blocked => {
                debug_assert!(blocked.is_some());
                *blocked = None;
            }
            TcpRole::Intercepted { .. } => {}
            TcpRole::Local { wait, .. } => *wait = None,
        }
        let path = self
            .context
            .ingress
            .tcp_path(self.id, key, entry.port(), &mut self.routes);
        entry.connection.set_link(path.link);
        if source == DriveSource::Runnable {
            entry.connection.consume_ready();
        }
        if let TcpRole::Local {
            pending: Some(LocalPending::Dial(result)),
            ..
        } = &mut entry.role
        {
            let waker = entry.connection.waker();
            if result
                .poll_closed(&mut std::task::Context::from_waker(&waker))
                .is_ready()
            {
                entry
                    .connection
                    .abort_and_emit(now, path.output, &mut self.arena);
                self.remove_tcp(&key);
                return;
            }
        }
        let emit = entry.role.emit(path.output, &self.blocked);
        let turn = entry
            .connection
            .poll(now, self.stopping, contended, emit, &mut self.arena);
        if !key.local && source != DriveSource::Blocked && turn.emitted {
            self.blocked.note_bypass();
        }

        if let Some(stream) = turn.accepted {
            debug_assert!(entry.is_half_open());
            debug_assert!(self.half_open_tcp > 0);
            self.half_open_tcp -= 1;
            let keep = !matches!(turn.progress, tcp::Progress::Closed);
            match &mut entry.role {
                TcpRole::Intercepted { phase, .. } => {
                    if let InterceptedPhase::Pending(handler) =
                        std::mem::replace(phase, InterceptedPhase::Active { _guard: None })
                        && keep
                    {
                        let tracking = spawn_tcp_handler(&self.context, handler, key.flow, stream);
                        *phase = InterceptedPhase::Active { _guard: tracking };
                    }
                }
                TcpRole::Local { pending, .. } => {
                    if let Some(pending) = pending.take()
                        && keep
                    {
                        match pending {
                            LocalPending::Listen(listener) => {
                                if let Some(tx) = listener.upgrade() {
                                    let _ = tx.try_send((Box::pin(stream), key.flow.source));
                                }
                            }
                            LocalPending::Dial(result) => {
                                let _ = result.send(Ok(Box::pin(stream)));
                            }
                        }
                    }
                }
            }
        }

        if let TcpRole::Intercepted { blocked, .. } = &mut entry.role
            && !matches!(turn.progress, tcp::Progress::Blocked { .. })
        {
            self.blocked.remove(blocked.take());
        }
        entry.deadline = match turn.progress {
            tcp::Progress::Idle(deadline) => deadline,
            tcp::Progress::Blocked { expiry, .. } => expiry,
            _ => None,
        };
        if let Some(at) = entry.deadline {
            self.timers.insert((at, generation), key);
        }
        match turn.progress {
            tcp::Progress::Idle(_) => {
                if entry.connection.is_time_wait()
                    && let Some(owner) = &mut entry.queue_owner
                {
                    owner.mark_idle();
                }
            }
            tcp::Progress::Again => entry.connection.wake(),
            tcp::Progress::Blocked { bytes, .. } => match &mut entry.role {
                TcpRole::Local { port, wait, .. } => {
                    let Some(tx) = path.output.cloned() else {
                        unreachable!()
                    };
                    let router = &self.context.ingress.ports.router;
                    let routed = port.as_ref().and_then(|p| p.bound).is_none();
                    let mut next_wait = router.writable(
                        tx,
                        bytes,
                        routed.then_some(key.flow.source.ip()),
                        path.index,
                    );
                    let waker = entry.connection.waker();
                    if next_wait
                        .as_mut()
                        .poll(&mut std::task::Context::from_waker(&waker))
                        .is_ready()
                    {
                        entry.connection.wake();
                    } else {
                        *wait = Some(next_wait);
                    }
                }
                TcpRole::Intercepted { blocked, .. } => {
                    blocked.get_or_insert_with(|| {
                        self.blocked.insert(FlowId::Tcp(key, generation), bytes)
                    });
                }
            },
            tcp::Progress::Retired => {
                if let Some(entry) = self.remove_tcp(&key) {
                    self.retire_tcp_entry(entry);
                }
            }
            tcp::Progress::Closed => {
                if let Some(entry) = self.remove_tcp(&key)
                    && let TcpRole::Local {
                        _owner,
                        port,
                        pending: Some(LocalPending::Dial(result)),
                        ..
                    } = entry.role
                {
                    let kind = if self.stopping {
                        io::ErrorKind::ConnectionAborted
                    } else if entry.connection.handshake_expired(now) {
                        io::ErrorKind::TimedOut
                    } else {
                        io::ErrorKind::ConnectionRefused
                    };
                    // A caller may immediately bind the failed open's source port.
                    drop(_owner);
                    drop(port);
                    let _ = result.send(Err(kind.into()));
                }
            }
        }
    }

    fn at_tcp_limit(&self) -> bool {
        self.half_open_tcp >= self.limits.max_half_open_tcp
            || self.tcp.len() + self.retired_tcp.len() >= self.limits.max_tcp_flows
    }

    fn insert_tcp(
        &mut self,
        key: TcpKey,
        connection: tcp::Connection,
        generation: u64,
        role: TcpRole,
        queue_owner: Option<QueueOwner>,
    ) {
        debug_assert_eq!(key.local, matches!(role, TcpRole::Local { .. }));
        debug_assert!(!self.tcp.contains_key(&key));
        self.half_open_tcp += 1;
        self.intercepted_tcp += usize::from(!key.local);
        debug_assert_eq!(
            queue_owner.is_some(),
            self.context.ingress.link().is_multi_queue()
        );
        self.tcp.insert(
            key,
            TcpEntry {
                queue_owner,
                connection,
                generation,
                deadline: None,
                role,
            },
        );
    }

    pub(super) fn open_tcp(&mut self, request: Connect, now: Instant) {
        let Connect {
            flow,
            port,
            result,
            queue_owner,
        } = request;
        let key = TcpKey { flow, local: true };
        if self.stopping || result.is_closed() {
            return;
        }
        if self.at_tcp_limit() {
            let _ = result.send(Err(io::ErrorKind::WouldBlock.into()));
            return;
        }
        let ingress = &self.context.ingress;
        let Ok(owner) = ingress.ports.claim_tcp(key.flow, ingress.index) else {
            let _ = result.send(Err(io::ErrorKind::AddrInUse.into()));
            return;
        };
        let generation = self.generation.next();
        let path = self
            .context
            .ingress
            .tcp_path(self.id, key, Some(&port), &mut self.routes);
        if path.output.is_none() {
            let _ = result.send(Err(io::ErrorKind::NetworkUnreachable.into()));
            return;
        }
        match tcp::Connection::new(
            key,
            path.link,
            self.events.clone(),
            generation,
            self.pool.clone(),
            tcp::Open::Active,
        ) {
            Ok(connection) => {
                self.insert_tcp(
                    key,
                    connection,
                    generation,
                    TcpRole::Local {
                        _owner: owner,
                        port: Some(port),
                        wait: None,
                        pending: Some(LocalPending::Dial(result)),
                    },
                    queue_owner,
                );
                self.drive_tcp(key, generation, now, DriveSource::Other);
            }
            Err(error) => {
                let _ = result.send(Err(error));
            }
        }
    }

    pub(super) fn handle_tcp(
        &mut self,
        input: TcpPacketInput<'_>,
        now: Instant,
    ) -> std::io::Result<bool> {
        let TcpPacketInput {
            packet,
            frame,
            verified,
            handler,
            local,
            queue_owner,
        } = input;
        let Some((flow, repr)) = packet.tcp_with_checksum(verified) else {
            return Ok(false);
        };
        let queue_owner = match self.claim_queue_owner(RouteKey::tcp(flow), queue_owner) {
            Ok(owner) => owner,
            Err((owner, assigned)) => {
                self.forward_packet(packet, owner, assigned);
                return Ok(false);
            }
        };
        let key = TcpKey { flow, local };
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.and_then(|frame| frame.as_bytes()));

        // A pending burst already identifies the worker for this tuple.
        // Its recipient still checks the connection before consuming it.
        if local
            && let Some((index, batch)) = &self.remote
            && batch.flow == flow
        {
            self.queue_remote(*index, flow, packet.ip.clone(), repr, backing);
            return Ok(false);
        }

        self.receive_segment(
            SegmentInput {
                key,
                ip: &packet.ip,
                repr,
                backing,
                handler,
                queue_owner,
            },
            now,
        )
    }

    fn receive_segment(&mut self, input: SegmentInput<'_>, now: Instant) -> io::Result<bool> {
        let SegmentInput {
            key,
            ip,
            repr,
            backing,
            handler,
            mut queue_owner,
        } = input;
        // Pin a reused tuple across removal of its old TIME_WAIT entry.
        if repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && queue_owner.is_none()
            && self.context.ingress.link().is_multi_queue()
        {
            let (queue, assigned) = self
                .context
                .ingress
                .link()
                .assign_owner(RouteKey::tcp(key.flow), Some(self.id));
            if queue != self.id {
                // A stale forwarded SYN arrived after the original flow closed.
                self.stats.forwarding_drops += 1;
                return Ok(false);
            }
            queue_owner = assigned;
        }
        if !self.stopping
            && repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && self.tcp.get(&key).is_some_and(|e| e.connection.is_closed())
            && let Some(entry) = self.remove_tcp(&key)
            && entry.connection.needs_retired_drain()
        {
            entry.connection.wake();
            self.retire_tcp_entry(entry);
        }

        let mut initial_sequence = None;
        if !self.stopping
            && repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && self.half_open_tcp < self.limits.max_half_open_tcp
            && let Some(entry) = self.tcp.get(&key).filter(|e| e.connection.is_time_wait())
        {
            self.drive_tcp(key, entry.generation, now, DriveSource::Other);
            initial_sequence = self
                .tcp
                .get(&key)
                .and_then(|entry| entry.connection.reuse_sequence(ip, &repr));
            if initial_sequence.is_some() {
                self.remove_tcp(&key);
            }
        }

        if let Some(entry) = self.tcp.get_mut(&key) {
            let path = self
                .context
                .ingress
                .tcp_path(self.id, key, entry.port(), &mut self.routes);
            entry.connection.set_link(path.link);
            let emit = entry.role.emit(path.output, &self.blocked);
            let emitted = entry.connection.input_owned(
                ip,
                &repr,
                backing.cloned(),
                now,
                emit,
                &mut self.arena,
            );
            if !key.local && emitted {
                self.blocked.note_bypass();
            }
            return Ok(true);
        }

        let ingress = &self.context.ingress;
        let owner = if key.local {
            match ingress.ports.claim_tcp(key.flow, ingress.index) {
                Ok(owner) => Some(owner),
                Err(index) => {
                    self.queue_remote(index, key.flow, ip.clone(), repr, backing);
                    return Ok(false);
                }
            }
        } else {
            None
        };
        let path = self
            .context
            .ingress
            .tcp_path(self.id, key, None, &mut self.routes);
        let Some(output) = path.output else {
            return Ok(false);
        };
        let role = if repr.control == TcpControl::Syn && repr.ack_number.is_none() && !self.stopping
        {
            if let Some(owner) = owner {
                self.context
                    .ingress
                    .ports
                    .listener(key.flow.destination)
                    .map(|listener| TcpRole::Local {
                        _owner: owner,
                        port: None,
                        wait: None,
                        pending: Some(LocalPending::Listen(listener)),
                    })
            } else {
                handler.map(|handler| TcpRole::Intercepted {
                    _session: self
                        .shared
                        .fragments
                        .register(crate::TransportProtocol::Tcp, key.flow),
                    blocked: None,
                    phase: InterceptedPhase::Pending(handler),
                })
            }
        } else {
            None
        };
        let Some(role) = role else {
            if (key.local || !self.blocked.holding_head())
                && repr.control != TcpControl::Rst
                && tcp::reject(&mut self.arena, output, ip, &repr).is_ok()
                && !key.local
            {
                self.blocked.note_bypass();
            }
            return Ok(false);
        };
        if self.at_tcp_limit() {
            self.stats.capacity_drops += 1;
            return Ok(false);
        }

        let generation = self.generation.next();
        let mut connection = tcp::Connection::new(
            key,
            path.link,
            self.events.clone(),
            generation,
            self.pool.clone(),
            tcp::Open::Passive { initial_sequence },
        )?;
        let emit = role.emit(Some(output), &self.blocked);
        let emitted =
            connection.input_owned(ip, &repr, backing.cloned(), now, emit, &mut self.arena);
        if !key.local && emitted {
            self.blocked.note_bypass();
        }
        self.insert_tcp(key, connection, generation, role, queue_owner);
        Ok(true)
    }
}

/// Keep the parsed header separate from its payload across the queue boundary.
struct Segment {
    ip: IpRepr,
    header: TcpRepr<'static>,
    payload: Bytes,
}

impl Segment {
    fn repr(&self) -> TcpRepr<'_> {
        TcpRepr {
            payload: &self.payload,
            ..self.header
        }
    }
}

/// Consecutive segments for one connection share a queue reservation and wakeup.
pub(super) struct Batch {
    flow: FlowKey,
    segments: Vec<Segment>,
    bytes: usize,
}

impl Batch {
    pub(super) fn size(&self) -> usize {
        self.bytes + self.segments.capacity() * size_of::<Segment>()
    }

    fn send(self, tx: &queue::Sender<Forwarded>) -> usize {
        let count = self.segments.len();
        if let Ok(permit) = tx.try_reserve(self.size()) {
            permit.send(Forwarded {
                packet: ForwardedPacket::LocalTcp(self),
            });
            return count;
        }
        // A partial burst may still fit in a congested inbox.
        let mut sent = 0;
        for segment in self.segments {
            let bytes = segment.payload.len();
            if let Ok(permit) = tx.try_reserve(bytes + size_of::<Segment>()) {
                let single = Batch {
                    flow: self.flow,
                    segments: vec![segment],
                    bytes,
                };
                permit.send(Forwarded {
                    packet: ForwardedPacket::LocalTcp(single),
                });
                sent += 1;
            }
        }
        sent
    }
}

impl Worker {
    fn queue_remote(
        &mut self,
        index: usize,
        flow: FlowKey,
        ip: IpRepr,
        repr: TcpRepr<'_>,
        backing: Option<&Bytes>,
    ) {
        if self.remote.as_ref().is_some_and(|(owner, batch)| {
            *owner != index
                || batch.flow != flow
                || batch.segments.len() == 32
                || batch.bytes + repr.payload.len() > 64 * 1024
        }) {
            self.flush_remote();
        }
        let (_, batch) = self.remote.get_or_insert_with(|| {
            (
                index,
                Batch {
                    flow,
                    segments: Vec::new(),
                    bytes: 0,
                },
            )
        });
        let payload = if repr.payload.is_empty() {
            Bytes::new()
        } else {
            crate::storage::tcp_view(backing, repr.payload)
                .unwrap_or_else(|| self.pool.copy(repr.payload))
        };
        batch.bytes += payload.len();
        batch.segments.push(Segment {
            ip,
            header: TcpRepr {
                payload: &[],
                ..repr
            },
            payload,
        });
    }

    pub(super) fn flush_remote(&mut self) {
        let Some((index, batch)) = self.remote.take() else {
            return;
        };
        let link = &self.context.ingress.ports.links[index];
        let route_key = RouteKey::tcp(batch.flow);
        let queue = link
            .lookup_owner(route_key)
            .unwrap_or_else(|| link.owner(route_key));
        let tx = &link.inboxes[queue];
        let total = batch.segments.len();
        let sent = batch.send(tx);
        self.stats.forwarded_packets += sent as u64;
        self.stats.forwarding_drops += (total - sent) as u64;
    }

    pub(super) fn receive_local(&mut self, batch: Batch, now: Instant) -> io::Result<usize> {
        let key = TcpKey {
            flow: batch.flow,
            local: true,
        };
        let count = batch.segments.len();
        debug_assert!(count > 0);
        // Keep SYN and TIME_WAIT transitions on the normal path.
        // Other segments can share the socket and reply path for this burst.
        if batch
            .segments
            .iter()
            .all(|s| s.header.control != TcpControl::Syn)
            && let Some(entry) = self.tcp.get_mut(&key)
        {
            let path = self
                .context
                .ingress
                .tcp_path(self.id, key, entry.port(), &mut self.routes);
            entry.connection.set_link(path.link);
            let emit = path.output.map_or(tcp::Emit::Drop, tcp::Emit::Send);
            for segment in batch.segments {
                entry.connection.input_owned(
                    &segment.ip,
                    &segment.repr(),
                    Some(segment.payload.clone()),
                    now,
                    emit,
                    &mut self.arena,
                );
            }
            self.stats.processed_packets += count as u64;
        } else {
            for segment in batch.segments {
                if self.receive_segment(
                    SegmentInput {
                        key,
                        ip: &segment.ip,
                        repr: segment.repr(),
                        backing: Some(&segment.payload),
                        handler: None,
                        queue_owner: None,
                    },
                    now,
                )? {
                    self.stats.processed_packets += 1;
                }
            }
        }
        Ok(count)
    }
}
