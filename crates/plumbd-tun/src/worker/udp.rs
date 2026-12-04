use super::Worker;
use crate::{
    Result,
    packet::{FlowKey, Packet, RouteKey},
    transmit::Transmit,
    udp,
};
use bytes::Bytes;
use plumbd_core::{Activity, CancelCause, CancelHandle, Context, Endpoint, UdpFlow, queue};
use tokio::sync::mpsc;

pub(super) struct UdpEntry {
    pub packets: queue::Sender<Bytes>,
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
    tx: mpsc::UnboundedSender<(FlowKey, u64)>,
    flow: FlowKey,
    generation: u64,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.tx.send((self.flow, self.generation));
    }
}

impl Worker {
    pub(super) fn remove_udp(&mut self, flow: &FlowKey) -> Option<UdpEntry> {
        self.udp.remove(flow)
    }

    pub(super) fn handle_udp(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        verified: bool,
    ) -> Result<bool> {
        let Some((flow, payload)) = packet.udp_with_checksum(verified) else {
            return Ok(false);
        };
        let owner = self.shared.owner(RouteKey::udp(flow));
        if owner != self.id {
            self.forward_packet(packet, owner);
            return Ok(false);
        }
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.map(|frame| &frame.bytes));

        if self.udp.get(&flow).is_some_and(|e| e.ctx.is_cancelled()) {
            self.remove_udp(&flow);
        }

        if !self.udp.contains_key(&flow) {
            if self.udp.len() >= self.limits.max_udp_flows {
                self.stats.capacity_drops += 1;
                return Ok(false);
            }
            let generation = self.next_generation();
            let (flow_ctx, flow_cancel) = self.context.work.child();
            let activity = Activity::default();
            let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let (reply_tx, reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let inbound_flow = UdpFlow::new(reply_tx, in_rx);

            let handler = self.context.handler.clone();
            let output = self.output.clone();
            let idle_timeout = self.context.udp_idle_timeout;
            let admission = self.context.admission.clone();
            let completion = Completion {
                tx: self.done.clone(),
                flow,
                generation,
            };
            let task_activity = activity.clone();
            let task_cancel = flow_cancel.clone();
            let idle_cancel = flow_cancel.clone();
            let handler_cancel = flow_cancel.clone();
            let reply_cancel = flow_cancel.clone();
            let flow_ctx_watch = flow_ctx.clone();
            let handler_fut = handler.handle_udp(
                &flow_ctx,
                flow.source,
                Endpoint::Ip(flow.destination),
                inbound_flow,
            );
            if flow_ctx
                .spawn_unaborted(async move {
                    let _completion = completion;
                    let _cancel_on_drop = task_cancel.cancel_on_drop(CancelCause::Cancelled);
                    let reply_activity = task_activity.clone();
                    let replies = udp_replies(flow, reply_rx, output, reply_activity);
                    let driver = async {
                        tokio::select! {
                            biased;
                            _ = flow_ctx_watch.cancelled() => {}
                            _ = admission.cancelled() => {
                                idle_cancel.cancel_with(CancelCause::Draining);
                            }
                            () = task_activity.until_idle(idle_timeout) => {
                                idle_cancel.cancel_with(CancelCause::DeadlineExceeded);
                            }
                            () = replies => {
                                reply_cancel.cancel_with(CancelCause::Cancelled);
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

            self.udp.insert(
                flow,
                UdpEntry {
                    packets: in_tx,
                    activity,
                    ctx: flow_ctx,
                    cancel: flow_cancel,
                    generation,
                },
            );
        }

        debug_assert!(self.udp.contains_key(&flow));
        #[expect(
            clippy::expect_used,
            reason = "flow was found or inserted above and only dispatch mutates self.udp"
        )]
        let entry = self.udp.get_mut(&flow).expect("admitted UDP flow");
        let segment = frame
            .and_then(|frame| frame.udp_segment_size)
            .map(|size| usize::from(size.get()))
            .unwrap_or(payload.len().max(1));
        let mut parts = payload.chunks(segment).peekable();
        let mut first = true;
        while first || parts.peek().is_some() {
            first = false;
            let payload = parts.next().unwrap_or(&[]);
            let Ok(permit) = entry.packets.try_reserve(payload.len()) else {
                self.stats.capacity_drops += 1;
                return Ok(false);
            };
            let payload = backing
                .and_then(|source| crate::storage::view(source, payload))
                .unwrap_or_else(|| self.pool.copy(payload));
            permit.send(payload);
            entry.activity.record();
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
            let mut bytes = first_payload.len() + 48;
            let mut payload = vec![first_payload];
            while let Some(next) = pending.peek() {
                if bytes + next.len() + 48 > 65536 {
                    break;
                }
                bytes += next.len() + 48;
                #[expect(
                    clippy::expect_used,
                    reason = "peek found this packet in the local receive batch"
                )]
                payload.push(pending.next().expect("peeked UDP reply"));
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
