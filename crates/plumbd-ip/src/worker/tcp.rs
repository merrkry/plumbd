use super::{BlockedToken, Worker};
use crate::{
    endpoint::IpContext,
    packet::{FlowId, FlowKey, Packet, RouteKey},
    sockets::{Connect, Listener, TcpPort},
    tcp,
};
use plumbd_core::{CancelCause, Endpoint, WorkGuard};
use plumbd_netstack::wire::TcpControl;
use std::io;
use tokio::{sync::oneshot, time::Instant};

enum Pending {
    Proxy(crate::Handler),
    Listen(Listener),
    Dial(oneshot::Sender<io::Result<plumbd_core::BoxStream>>),
}

pub(super) struct TcpEntry {
    _session: crate::fragments::Session,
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

impl Worker {
    pub(super) fn remove_tcp(&mut self, flow: &FlowKey) -> Option<TcpEntry> {
        let entry = self.tcp.remove(flow)?;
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

    pub(super) fn drive_tcp(&mut self, flow: FlowKey, generation: u64, now: Instant) {
        let Some(entry) = self
            .tcp
            .get_mut(&flow)
            .filter(|e| e.generation == generation)
        else {
            return;
        };
        if let Some(at) = entry.deadline.take() {
            self.timers.remove(&(at, generation));
        }
        self.blocked.remove(entry.blocked.take());

        entry.connection.begin_turn();
        if let Some(Pending::Dial(result)) = &mut entry.pending {
            let waker = entry.connection.waker();
            if result
                .poll_closed(&mut std::task::Context::from_waker(&waker))
                .is_ready()
            {
                entry
                    .connection
                    .abort_and_emit(now, &self.output, &mut self.arena);
                self.remove_tcp(&flow);
                return;
            }
        }
        let turn = entry
            .connection
            .poll(now, self.stopping, &self.output, &mut self.arena);

        if let Some(stream) = turn.accepted {
            debug_assert!(entry.pending.is_some());
            debug_assert!(self.half_open_tcp > 0);
            self.half_open_tcp -= 1;
            if let Some(pending) = entry.pending.take()
                && !matches!(turn.progress, tcp::Progress::Closed)
            {
                match pending {
                    Pending::Proxy(handler) => {
                        entry._tracking = spawn_tcp_handler(&self.context, handler, flow, stream)
                    }
                    Pending::Listen(listener) => {
                        if let Some(tx) = listener.upgrade() {
                            let _ = tx.try_send((Box::pin(stream), flow.source));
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
                    self.timers.insert((at, generation), flow);
                }
            }
            tcp::Progress::Again => entry.connection.wake(),
            tcp::Progress::Blocked(bytes) => {
                entry.blocked = Some(self.blocked.insert(FlowId::Tcp(flow, generation), bytes));
            }
            tcp::Progress::Closed => {
                if let Some(entry) = self.remove_tcp(&flow)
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
        flow: FlowKey,
        connection: tcp::Connection,
        generation: u64,
        pending: Pending,
        port: Option<TcpPort>,
    ) {
        debug_assert!(!self.tcp.contains_key(&flow));
        self.half_open_tcp += 1;
        self.tcp.insert(
            flow,
            TcpEntry {
                _session: self
                    .shared
                    .fragments
                    .register(crate::TransportProtocol::Tcp, flow),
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
        if self.stopping || result.is_closed() {
            return;
        }
        if self.at_tcp_limit() {
            let _ = result.send(Err(io::ErrorKind::WouldBlock.into()));
            return;
        }
        if self.tcp.contains_key(&flow) {
            let _ = result.send(Err(io::ErrorKind::AddrInUse.into()));
            return;
        }
        let generation = self.next_generation();
        match tcp::Connection::new(
            flow,
            self.link,
            self.ready.clone(),
            generation,
            self.pool.clone(),
            tcp::Open::Active,
        ) {
            Ok(connection) => {
                self.insert_tcp(
                    flow,
                    connection,
                    generation,
                    Pending::Dial(result),
                    Some(port),
                );
                self.drive_tcp(flow, generation, now);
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
        now: Instant,
    ) -> std::io::Result<bool> {
        let Some((flow, repr)) = packet.tcp_with_checksum(verified) else {
            return Ok(false);
        };
        let owner = self.context.ingress.link().owner(RouteKey::tcp(flow));
        if owner != self.id {
            self.forward_packet(packet, owner);
            return Ok(false);
        }
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.map(|frame| &frame.bytes));

        if !self.stopping
            && repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && self
                .tcp
                .get(&flow)
                .is_some_and(|e| e.connection.is_closed())
        {
            self.remove_tcp(&flow);
        }

        let mut initial_sequence = None;
        if !self.stopping
            && repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && self.half_open_tcp < self.limits.max_half_open_tcp
            && let Some(entry) = self.tcp.get(&flow).filter(|e| e.connection.is_time_wait())
        {
            self.drive_tcp(flow, entry.generation, now);
            initial_sequence = self
                .tcp
                .get(&flow)
                .and_then(|entry| entry.connection.reuse_sequence(&packet.ip, &repr));
            if initial_sequence.is_some() {
                self.remove_tcp(&flow);
            }
        }

        if !self.tcp.contains_key(&flow) {
            let pending = handler.map(Pending::Proxy).or_else(|| {
                self.context
                    .ingress
                    .ports
                    .listener(flow.destination)
                    .map(Pending::Listen)
            });
            let Some(pending) = pending else {
                let _ = tcp::reject(&mut self.arena, &self.output, &packet.ip, &repr);
                return Ok(false);
            };
            if repr.control != TcpControl::Syn || repr.ack_number.is_some() || self.stopping {
                let _ = tcp::reject(&mut self.arena, &self.output, &packet.ip, &repr);
                return Ok(false);
            }
            if self.at_tcp_limit() {
                self.stats.capacity_drops += 1;
                return Ok(false);
            }

            let generation = self.next_generation();
            let connection = tcp::Connection::new(
                flow,
                self.link,
                self.ready.clone(),
                generation,
                self.pool.clone(),
                tcp::Open::Passive { initial_sequence },
            )?;
            self.insert_tcp(flow, connection, generation, pending, None);
        }

        #[expect(
            clippy::expect_used,
            reason = "flow was admitted above and only this worker mutates self.tcp"
        )]
        self.tcp
            .get_mut(&flow)
            .expect("admitted TCP flow missing")
            .connection
            .input_owned(
                &packet,
                &repr,
                backing.cloned(),
                now,
                &self.output,
                &mut self.arena,
            );
        Ok(true)
    }
}
