use super::{BlockedToken, Worker};
use crate::{
    endpoint::IpContext,
    packet::{FlowId, FlowKey, Packet, RouteKey},
    tcp,
};
use plumbd_core::{CancelCause, Endpoint, WorkGuard};
use plumbd_netstack::wire::TcpControl;
use tokio::time::Instant;

pub(super) struct TcpEntry {
    _session: crate::fragments::Session,
    pub connection: tcp::Connection,
    pub generation: u64,
    pub deadline: Option<Instant>,
    pub blocked: Option<BlockedToken>,
    pub handler: Option<crate::Handler>,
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
        if entry.handler.is_some() {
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
        let turn = entry
            .connection
            .poll(now, self.stopping, &self.output, &mut self.arena);

        if let Some(stream) = turn.accepted {
            debug_assert!(entry.handler.is_some());
            debug_assert!(self.half_open_tcp > 0);
            let handler = entry.handler.take();
            self.half_open_tcp -= 1;
            if !matches!(turn.progress, tcp::Progress::Closed)
                && let Some(handler) = handler
                && let Some(tracking) = spawn_tcp_handler(&self.context, handler, flow, stream)
            {
                entry._tracking = Some(tracking);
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
                self.remove_tcp(&flow);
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
        let owner = self.shared.owner(RouteKey::tcp(flow));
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
            if repr.control != TcpControl::Syn
                || repr.ack_number.is_some()
                || self.stopping
                || handler.is_none()
            {
                let _ = tcp::reject(&mut self.arena, &self.output, &packet.ip, &repr);
                return Ok(false);
            }
            if self.half_open_tcp >= self.limits.max_half_open_tcp
                || self.tcp.len() >= self.limits.max_tcp_flows
            {
                self.stats.capacity_drops += 1;
                return Ok(false);
            }

            let generation = self.next_generation();
            let mut connection = tcp::Connection::new(
                flow,
                self.link,
                self.ready.clone(),
                generation,
                self.pool.clone(),
            )?;
            if let Some(sequence) = initial_sequence {
                connection.set_initial_sequence(sequence);
            }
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
                    handler,
                    _tracking: None,
                },
            );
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
