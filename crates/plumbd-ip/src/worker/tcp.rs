use super::{BlockedToken, Forwarded, ForwardedPacket, Worker};
use crate::{
    endpoint::IpContext,
    packet::{FlowId, FlowKey, Packet, RouteKey, TcpKey},
    sockets::{Connect, Listener, TcpOwner, TcpPort},
    stack::Ingress,
    tcp,
    transmit::Transmit,
};
use plumbd_core::{BoxFuture, CancelCause, Endpoint, WorkGuard, queue};
use plumbd_netstack::wire::TcpControl;
use std::io;
use tokio::{sync::oneshot, time::Instant};

enum Pending {
    Proxy(crate::Handler),
    Listen(Listener),
    Dial(oneshot::Sender<io::Result<plumbd_core::BoxStream>>),
}

pub(super) struct TcpEntry {
    _session: Option<crate::fragments::Session>,
    _owner: Option<TcpOwner>,
    wait: Option<BoxFuture<'static, io::Result<()>>>,
    pub connection: tcp::Connection,
    pub generation: u64,
    pub deadline: Option<Instant>,
    pub blocked: Option<BlockedToken>,
    pending: Option<Pending>,
    port: Option<TcpPort>,
    pub _tracking: Option<WorkGuard>,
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
    fn tcp_path(&self, id: usize, key: TcpKey, port: Option<&TcpPort>) -> TcpPath<'_> {
        let index = if key.local {
            port.and_then(|p| p.bound)
                .or_else(|| self.ports.router.egress(key.flow.source.ip()).ok())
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
                .tcp_path(self.id, key, entry.port.as_ref());
            entry.connection.set_link(path.link);
            entry
                .connection
                .abort_and_emit(now, path.output, &mut self.arena);
        }
        self.half_open_tcp = 0;
        self.timers.clear();
    }

    pub(super) fn remove_tcp(&mut self, key: &TcpKey) -> Option<TcpEntry> {
        let entry = self.tcp.remove(key)?;
        if entry.pending.is_some() {
            debug_assert!(self.half_open_tcp > 0);
            self.half_open_tcp -= 1;
        }
        if let Some(at) = entry.deadline {
            self.timers.remove(&(at, entry.generation));
        }
        self.blocked.remove(entry.blocked);
        Some(entry)
    }

    pub(super) fn drive_tcp(&mut self, key: TcpKey, generation: u64, now: Instant) {
        let Some(entry) = self
            .tcp
            .get_mut(&key)
            .filter(|e| e.generation == generation)
        else {
            return;
        };
        if let Some(at) = entry.deadline.take() {
            self.timers.remove(&(at, generation));
        }
        self.blocked.remove(entry.blocked.take());

        entry.wait = None;
        let path = self
            .context
            .ingress
            .tcp_path(self.id, key, entry.port.as_ref());
        entry.connection.set_link(path.link);
        entry.connection.begin_turn();
        if let Some(Pending::Dial(result)) = &mut entry.pending {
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
        let turn = entry
            .connection
            .poll(now, self.stopping, path.output, &mut self.arena);

        if let Some(stream) = turn.accepted {
            debug_assert!(entry.pending.is_some());
            debug_assert!(self.half_open_tcp > 0);
            self.half_open_tcp -= 1;
            if let Some(pending) = entry.pending.take()
                && !matches!(turn.progress, tcp::Progress::Closed)
            {
                match pending {
                    Pending::Proxy(handler) => {
                        entry._tracking =
                            spawn_tcp_handler(&self.context, handler, key.flow, stream)
                    }
                    Pending::Listen(listener) => {
                        if let Some(tx) = listener.upgrade() {
                            let _ = tx.try_send((Box::pin(stream), key.flow.source));
                        }
                    }
                    Pending::Dial(result) => {
                        let _ = result.send(Ok(Box::pin(stream)));
                    }
                }
            }
        }

        match turn.progress {
            tcp::Progress::Idle(deadline) => {
                entry.deadline = deadline;
                if let Some(at) = deadline {
                    self.timers.insert((at, generation), key);
                }
            }
            tcp::Progress::Again => entry.connection.wake(),
            tcp::Progress::Blocked(bytes) if key.local => {
                let Some(tx) = path.output.cloned() else {
                    unreachable!()
                };
                let router = &self.context.ingress.ports.router;
                let routed = entry.port.as_ref().and_then(|p| p.bound).is_none();
                let mut wait = router.writable(
                    tx,
                    bytes,
                    routed.then_some(key.flow.source.ip()),
                    path.index,
                );
                let waker = entry.connection.waker();
                if wait
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(&waker))
                    .is_ready()
                {
                    entry.connection.wake();
                } else {
                    entry.wait = Some(wait);
                }
            }
            tcp::Progress::Blocked(bytes) => {
                entry.blocked = Some(self.blocked.insert(FlowId::Tcp(key, generation), bytes));
            }
            tcp::Progress::Closed => {
                if let Some(entry) = self.remove_tcp(&key)
                    && let Some(Pending::Dial(result)) = entry.pending
                {
                    let kind = if self.stopping {
                        io::ErrorKind::ConnectionAborted
                    } else if entry.connection.handshake_expired(now) {
                        io::ErrorKind::TimedOut
                    } else {
                        io::ErrorKind::ConnectionRefused
                    };
                    // A caller may immediately bind the failed open's source port.
                    drop(entry._owner);
                    drop(entry.port);
                    let _ = result.send(Err(kind.into()));
                }
            }
        }
    }

    fn at_tcp_limit(&self) -> bool {
        self.half_open_tcp >= self.limits.max_half_open_tcp
            || self.tcp.len() >= self.limits.max_tcp_flows
    }

    fn insert_tcp(
        &mut self,
        key: TcpKey,
        connection: tcp::Connection,
        generation: u64,
        pending: Pending,
        port: Option<TcpPort>,
        owner: Option<TcpOwner>,
    ) {
        debug_assert_eq!(key.local, owner.is_some());
        debug_assert!(!self.tcp.contains_key(&key));
        self.half_open_tcp += 1;
        self.tcp.insert(
            key,
            TcpEntry {
                _session: (!key.local).then(|| {
                    self.shared
                        .fragments
                        .register(crate::TransportProtocol::Tcp, key.flow)
                }),
                _owner: owner,
                wait: None,
                connection,
                generation,
                deadline: None,
                blocked: None,
                pending: Some(pending),
                port,
                _tracking: None,
            },
        );
    }

    pub(super) fn open_tcp(&mut self, request: Connect, now: Instant) {
        let Connect { flow, port, result } = request;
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
        let generation = self.next_generation();
        let path = self.context.ingress.tcp_path(self.id, key, Some(&port));
        if path.output.is_none() {
            let _ = result.send(Err(io::ErrorKind::NetworkUnreachable.into()));
            return;
        }
        match tcp::Connection::new(
            key,
            path.link,
            self.ready.clone(),
            generation,
            self.pool.clone(),
            tcp::Open::Active,
        ) {
            Ok(connection) => {
                self.insert_tcp(
                    key,
                    connection,
                    generation,
                    Pending::Dial(result),
                    Some(port),
                    Some(owner),
                );
                self.drive_tcp(key, generation, now);
            }
            Err(error) => {
                let _ = result.send(Err(error));
            }
        }
    }

    pub(super) fn handle_tcp(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        verified: bool,
        handler: Option<crate::Handler>,
        local: bool,
        now: Instant,
    ) -> std::io::Result<bool> {
        let Some((flow, repr)) = packet.tcp_with_checksum(verified) else {
            return Ok(false);
        };
        let ingress = &self.context.ingress;
        let owner = ingress.link().owner(RouteKey::tcp(flow));
        if owner != self.id {
            self.forward_packet(packet, owner);
            return Ok(false);
        }
        let key = TcpKey { flow, local };
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.map(|frame| &frame.bytes));

        if !self.stopping
            && repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && self.tcp.get(&key).is_some_and(|e| e.connection.is_closed())
        {
            self.remove_tcp(&key);
        }

        let mut initial_sequence = None;
        if !self.stopping
            && repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && self.half_open_tcp < self.limits.max_half_open_tcp
            && let Some(entry) = self.tcp.get(&key).filter(|e| e.connection.is_time_wait())
        {
            self.drive_tcp(key, entry.generation, now);
            initial_sequence = self
                .tcp
                .get(&key)
                .and_then(|entry| entry.connection.reuse_sequence(&packet.ip, &repr));
            if initial_sequence.is_some() {
                self.remove_tcp(&key);
            }
        }

        if !self.tcp.contains_key(&key) {
            let ingress = &self.context.ingress;
            let owner = if local {
                match ingress.ports.claim_tcp(key.flow, ingress.index) {
                    Ok(owner) => Some(owner),
                    Err(index) => {
                        let link = &ingress.ports.links[index];
                        let queue = link.owner(RouteKey::tcp(key.flow));
                        let inbox = &link.inboxes[queue];
                        let size = frame
                            .map_or_else(|| packet.storage_size(), |frame| frame.allocation_size);
                        if let Ok(permit) = inbox.try_reserve(size) {
                            let owned = match frame.and_then(|frame| {
                                crate::storage::view(&frame.bytes, &packet.payload)
                            }) {
                                Some(bytes) => Packet {
                                    ip: packet.ip,
                                    payload: crate::packet::Payload::Owned(bytes),
                                },
                                None => packet.into_owned(),
                            };
                            permit.send(Forwarded {
                                packet: ForwardedPacket::LocalTcp(owned),
                            });
                            self.stats.forwarded_packets += 1;
                        } else {
                            self.stats.forwarding_drops += 1;
                        }
                        return Ok(false);
                    }
                }
            } else {
                None
            };
            let path = self.context.ingress.tcp_path(self.id, key, None);
            let Some(output) = path.output else {
                return Ok(false);
            };
            let pending = if local {
                self.context
                    .ingress
                    .ports
                    .listener(key.flow.destination)
                    .map(Pending::Listen)
            } else {
                handler.map(Pending::Proxy)
            };
            let Some(pending) = pending.filter(|_| {
                repr.control == TcpControl::Syn && repr.ack_number.is_none() && !self.stopping
            }) else {
                let _ = tcp::reject(&mut self.arena, output, &packet.ip, &repr);
                return Ok(false);
            };
            let link = path.link;
            if self.at_tcp_limit() {
                self.stats.capacity_drops += 1;
                return Ok(false);
            }

            let generation = self.next_generation();
            let connection = tcp::Connection::new(
                key,
                link,
                self.ready.clone(),
                generation,
                self.pool.clone(),
                tcp::Open::Passive { initial_sequence },
            )?;
            self.insert_tcp(key, connection, generation, pending, None, owner);
        }

        #[expect(
            clippy::expect_used,
            reason = "flow was admitted above and only this worker mutates self.tcp"
        )]
        let entry = self.tcp.get_mut(&key).expect("admitted TCP flow missing");
        let path = self
            .context
            .ingress
            .tcp_path(self.id, key, entry.port.as_ref());
        entry.connection.set_link(path.link);
        entry.connection.input_owned(
            &packet,
            &repr,
            backing.cloned(),
            now,
            path.output,
            &mut self.arena,
        );
        Ok(true)
    }
}
