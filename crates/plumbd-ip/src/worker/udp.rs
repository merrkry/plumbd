use super::{BlockedToken, DriveOutcome, DriveSource, FlowEvent, Worker, udp_direct};
use crate::{
    packet::{FlowId, FlowKey, Packet, RouteKey},
    stack::QueueOwner,
    transmit::Transmit,
    udp,
};
use bytes::Bytes;
use plumbd_core::{Activity, CancelCause, CancelHandle, Context, Endpoint, UdpFlow, queue};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::{sync::mpsc, time::Instant};

pub(super) enum UdpState {
    Pending(queue::Sender<Bytes>),
    Direct(Box<udp_direct::Direct>),
}

pub(super) struct UdpEntry {
    _session: crate::fragments::Session,
    _queue_owner: Option<QueueOwner>,
    pub state: UdpState,
    pub blocked: Option<BlockedToken>,
    pub activity: Activity,
    pub ctx: Context,
    pub cancel: CancelHandle,
    pub generation: u64,
}

impl Drop for UdpEntry {
    fn drop(&mut self) {
        self.cancel.cancel_with(CancelCause::Draining);
    }
}

pub(super) struct Completion {
    tx: mpsc::UnboundedSender<FlowEvent>,
    flow: FlowKey,
    generation: u64,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self
            .tx
            .send(FlowEvent::UdpClosed(self.flow, self.generation));
    }
}

impl Worker {
    pub(super) fn remove_udp(&mut self, flow: &FlowKey) -> Option<UdpEntry> {
        let entry = self.udp.remove(flow)?;
        self.blocked.remove(entry.blocked);
        Some(entry)
    }

    pub(super) fn clear_udp(&mut self) {
        for (_, entry) in self.udp.drain() {
            self.blocked.remove(entry.blocked);
        }
    }

    pub(super) fn install_udp_transfer(&mut self, transfer: udp_direct::Transfer) {
        if let Some(entry) = self
            .udp
            .get_mut(&transfer.flow)
            .filter(|entry| entry.generation == transfer.generation && !entry.ctx.is_cancelled())
        {
            entry.state = UdpState::Direct(Box::new(udp_direct::Direct::new(
                transfer,
                self.events.clone(),
            )));
        }
    }

    pub(super) fn drive_udp(
        &mut self,
        flow: FlowKey,
        generation: u64,
        now: Instant,
        source: DriveSource,
    ) -> DriveOutcome {
        let Some(entry) = self
            .udp
            .get_mut(&flow)
            .filter(|entry| entry.generation == generation)
        else {
            return DriveOutcome::default();
        };
        let UdpState::Direct(direct) = &mut entry.state else {
            return DriveOutcome::default();
        };
        if source == DriveSource::Runnable {
            direct.consume_ready();
        }
        if entry.ctx.is_cancelled() {
            self.remove_udp(&flow);
            return DriveOutcome::default();
        }
        // Keep blocked output scheduling independent of request-side wakes:
        // flush outbound requests without letting a blocked or competing flow
        // jump ahead of a protected head in BlockedQueue.
        if source == DriveSource::Blocked {
            debug_assert!(entry.blocked.is_some());
            entry.blocked = None;
        } else {
            if entry.blocked.is_some() {
                direct.flush_requests(now);
                return DriveOutcome::default();
            }
            if self.blocked.holding_head() {
                direct.flush_requests(now);
                entry.blocked = Some(
                    self.blocked
                        .insert(FlowId::Udp(flow, generation), direct.next_reply_cost()),
                );
                return DriveOutcome {
                    produced: 0,
                    blocked: true,
                };
            }
        }
        let progress = direct.poll(&self.output, now);
        if source != DriveSource::Blocked && progress.produced > 0 {
            self.blocked.note_bypass();
        }
        match progress.state {
            udp_direct::ProgressState::Idle => {}
            udp_direct::ProgressState::Blocked(bytes) => {
                entry.blocked = Some(self.blocked.insert(FlowId::Udp(flow, generation), bytes));
            }
            udp_direct::ProgressState::Closed => {
                self.remove_udp(&flow);
            }
        }
        DriveOutcome {
            produced: progress.produced,
            blocked: matches!(progress.state, udp_direct::ProgressState::Blocked(_)),
        }
    }

    pub(super) fn handle_udp(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        verified: bool,
        handler: Option<crate::Handler>,
        queue_owner: Option<QueueOwner>,
        now: Instant,
    ) -> std::io::Result<bool> {
        let Some((flow, payload)) = packet.udp_with_checksum(verified) else {
            return Ok(false);
        };
        if self.udp.get(&flow).is_some_and(|e| e.ctx.is_cancelled()) {
            self.remove_udp(&flow);
        }
        let queue_owner = match self.claim_queue_owner(RouteKey::udp(flow), queue_owner) {
            Ok(owner) => owner,
            Err((owner, assigned)) => {
                self.forward_packet(packet, owner, assigned);
                return Ok(false);
            }
        };
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.and_then(|frame| frame.as_bytes()));

        let segment = frame
            .and_then(|frame| frame.udp_segment_size)
            .map(|size| usize::from(size.get()))
            .unwrap_or(payload.len().max(1));
        let slice_bytes = |part: &[u8]| {
            backing
                .and_then(|source| crate::storage::view(source, part))
                .unwrap_or_else(|| self.pool.copy(part))
        };
        let parts = || {
            payload
                .chunks(segment)
                .chain(payload.is_empty().then_some(payload))
        };

        let entry = if self.udp.contains_key(&flow) {
            self.udp.get_mut(&flow)
        } else {
            let Some(handler) = handler else {
                let Some(socket) = self.context.ingress.ports.udp(flow) else {
                    return Ok(false);
                };
                for part in parts() {
                    if socket.try_send((slice_bytes(part), flow.source)).is_err() {
                        self.stats.capacity_drops += 1;
                    }
                }
                return Ok(true);
            };
            if self.udp.len() >= self.limits.max_udp_flows {
                self.stats.capacity_drops += 1;
                return Ok(false);
            }
            let generation = self.generation.next();
            let (flow_ctx, flow_cancel) = self.context.work.child();
            let activity = Activity::default();
            let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let (reply_tx, reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let handed_off = Arc::new(AtomicBool::new(false));
            let output = self.output.clone();
            let (origin, claim) = self.shared.udp_scope.bind(
                flow.source,
                flow.destination,
                move |peer, packet, traffic| {
                    let len = packet.len();
                    if let Some((source, destination)) = udp::reply_flow(flow, peer)
                        && output
                            .try_send(Transmit::Datagrams {
                                source,
                                destination,
                                payload: vec![packet],
                            })
                            .is_ok()
                    {
                        traffic.received(len);
                    }
                },
            );
            let inbound_flow = UdpFlow::new(reply_tx, in_rx)
                .with_origin(origin)
                .with_direct_handoff(Box::new(udp_direct::Handoff {
                    flow,
                    generation,
                    sender: self.events.clone(),
                    activity: activity.clone(),
                    cancel: flow_cancel.clone(),
                    handed_off: handed_off.clone(),
                }));

            let output = self.output.clone();
            let idle_timeout = self.context.udp_idle_timeout;
            let admission = self.context.admission.clone();
            let completion = Completion {
                tx: self.events.clone(),
                flow,
                generation,
            };
            let task_activity = activity.clone();
            let task_cancel = flow_cancel.clone();
            let driver_cancel = flow_cancel.clone();
            let handler_cancel = flow_cancel.clone();
            let flow_ctx_watch = flow_ctx.clone();
            let handler_fut = handler.handle_udp(
                &flow_ctx,
                Some(flow.source),
                Endpoint::Ip(flow.destination),
                inbound_flow,
            );
            if flow_ctx
                .spawn_unaborted(async move {
                    let _claim = claim;
                    let _completion = completion;
                    let _cancel_on_drop = task_cancel.cancel_on_drop(CancelCause::Cancelled);
                    let reply_activity = task_activity.clone();
                    let replies = async {
                        udp_replies(flow, reply_rx, output, reply_activity).await;
                        if handed_off.load(Ordering::Acquire) {
                            std::future::pending::<()>().await;
                        }
                    };
                    let driver = async {
                        tokio::select! {
                            biased;
                            _ = flow_ctx_watch.cancelled() => {}
                            _ = admission.cancelled() => {
                                driver_cancel.cancel_with(CancelCause::Draining);
                            }
                            () = task_activity.until_idle(idle_timeout) => {
                                driver_cancel.cancel_with(CancelCause::DeadlineExceeded);
                            }
                            () = replies => {
                                driver_cancel.cancel_with(CancelCause::Cancelled);
                            }
                        }
                    };
                    let handler_task = async {
                        handler_fut.await;
                        handler_cancel.cancel_with(CancelCause::Cancelled);
                    };
                    tokio::join!(handler_task, driver);
                })
                .is_err()
            {
                return Ok(false);
            }

            debug_assert_eq!(
                queue_owner.is_some(),
                self.context.ingress.link().is_multi_queue()
            );
            Some(
                self.udp.entry(flow).or_insert(UdpEntry {
                    _session: self
                        .shared
                        .fragments
                        .register(crate::TransportProtocol::Udp, flow),
                    _queue_owner: queue_owner,
                    state: UdpState::Pending(in_tx),
                    blocked: None,
                    activity,
                    ctx: flow_ctx,
                    cancel: flow_cancel,
                    generation,
                }),
            )
        };
        let Some(entry) = entry else {
            return Ok(false);
        };

        let mut accepted_any = false;
        for part in parts() {
            match &mut entry.state {
                UdpState::Direct(direct) => {
                    if direct.enqueue(slice_bytes(part), now) {
                        accepted_any = true;
                    } else {
                        self.stats.capacity_drops += 1;
                    }
                }
                UdpState::Pending(packets) => {
                    let Ok(permit) = packets.try_reserve(part.len()) else {
                        self.stats.capacity_drops += 1;
                        if accepted_any {
                            entry.activity.record_at(now);
                        }
                        return Ok(false);
                    };
                    permit.send(slice_bytes(part));
                    accepted_any = true;
                }
            }
        }
        if accepted_any {
            entry.activity.record_at(now);
        }
        Ok(true)
    }
}

async fn udp_replies(
    flow: FlowKey,
    mut replies: queue::Receiver<Bytes>,
    output: queue::Sender<Transmit>,
    activity: Activity,
) {
    let Some((source, destination)) = udp::reply_flow(flow, flow.destination) else {
        return;
    };
    let mut batch = Vec::with_capacity(32);
    while replies.recv_many(&mut batch, 32).await != 0 {
        let mut pending = batch.drain(..).peekable();
        while let Some(first_payload) = pending.next() {
            let mut bytes = Transmit::datagram_size(first_payload.len());
            let mut payload = vec![first_payload];
            while let Some(next) = pending.next_if(|next| {
                bytes + Transmit::datagram_size(next.len()) <= crate::transmit::MAX_UDP_BATCH_COST
            }) {
                bytes += Transmit::datagram_size(next.len());
                payload.push(next);
            }
            if output
                .send(Transmit::Datagrams {
                    source,
                    destination,
                    payload,
                })
                .await
                .is_err()
            {
                return;
            }
            activity.record();
        }
    }
}
