use super::{FlowEvent, FlowWake};
use crate::{
    packet::{FlowId, FlowKey},
    transmit::Transmit,
    udp,
};
use bytes::Bytes;
use plumbd_core::{
    Activity, BoxFuture, BoxPacketIo, CancelCause, CancelHandle, TrafficCounters, UdpDirectHandoff,
    is_transient_udp_recv_error, queue,
};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

pub(crate) struct Transfer {
    pub flow: FlowKey,
    pub generation: u64,
    io: BoxPacketIo,
    incoming: queue::Receiver<Bytes>,
    counters: Arc<TrafficCounters>,
    activity: Activity,
    done: oneshot::Sender<()>,
}

pub(super) struct Handoff {
    pub flow: FlowKey,
    pub generation: u64,
    pub sender: mpsc::UnboundedSender<FlowEvent>,
    pub activity: Activity,
    pub cancel: CancelHandle,
    pub handed_off: Arc<AtomicBool>,
}

impl UdpDirectHandoff for Handoff {
    fn take_over(
        self: Box<Self>,
        io: BoxPacketIo,
        incoming: queue::Receiver<Bytes>,
        counters: Arc<TrafficCounters>,
    ) -> BoxFuture<'static, io::Result<()>> {
        self.handed_off.store(true, Ordering::Release);
        let (done, completion) = oneshot::channel();
        let result = self.sender.send(FlowEvent::UdpTransfer(Box::new(Transfer {
            flow: self.flow,
            generation: self.generation,
            io,
            incoming,
            counters,
            activity: self.activity,
            done,
        })));
        let cancel_on_drop = self.cancel.cancel_on_drop(CancelCause::Cancelled);
        Box::pin(async move {
            let _cancel_on_drop = cancel_on_drop;
            result.map_err(|_| io::Error::other("IP worker stopped"))?;
            completion
                .await
                .map_err(|_| io::Error::other("IP UDP transfer stopped"))
        })
    }
}

struct State {
    reply: Option<(SocketAddr, SocketAddr)>,
    io: BoxPacketIo,
    pending: VecDeque<Bytes>,
    received: Vec<Bytes>,
    received_offset: usize,
    bytes: usize,
    send_blocked: bool,
    capacity: queue::Capacity,
    counters: Arc<TrafficCounters>,
    activity: Activity,
    done: Option<oneshot::Sender<()>>,
    ready: Arc<FlowWake>,
}

pub(super) struct Direct {
    waker: Waker,
    state: State,
}

const MAX_REPLY_BATCHES_PER_POLL: usize = 4;
const MAX_REPLY_DATAGRAMS_PER_POLL: usize = 128;

impl Direct {
    pub fn new(mut transfer: Transfer, sender: mpsc::UnboundedSender<FlowEvent>) -> Self {
        let mut pending = VecDeque::new();
        let mut bytes = 0;
        // The worker processes this transfer between input frames. Its old queue
        // has no other producer, so this drain precedes every future arrival.
        while let Ok(packet) = transfer.incoming.try_recv() {
            bytes += cost(&packet);
            pending.push_back(packet);
        }
        let reply = udp::reply_flow(transfer.flow, transfer.flow.destination);
        let ready = Arc::new(FlowWake::new(
            FlowId::Udp(transfer.flow, transfer.generation),
            sender,
        ));
        let waker = Waker::from(ready.clone());
        let direct = Self {
            waker,
            state: State {
                reply,
                io: transfer.io,
                pending,
                received: Vec::new(),
                received_offset: 0,
                bytes,
                send_blocked: false,
                capacity: queue::Capacity::new(queue::INITIAL_BYTES),
                counters: transfer.counters,
                activity: transfer.activity,
                done: Some(transfer.done),
                ready,
            },
        };
        direct.wake();
        direct
    }

    pub fn wake(&self) {
        self.state.ready.wake_by_ref();
    }

    pub fn consume_ready(&self) {
        self.state.ready.consume();
    }

    pub fn enqueue(&mut self, packet: Bytes, now: Instant) -> bool {
        let packet_cost = cost(&packet);
        if self.state.bytes != 0
            && self.state.bytes.saturating_add(packet_cost) > self.state.capacity.target(now)
        {
            // A receive batch can exceed this flow's byte allowance. Submit its
            // current prefix before dropping input that a writable socket accepts,
            // unless an earlier packet in the same batch already hit Pending.
            if !self.state.send_blocked {
                self.state
                    .flush_requests(&mut Context::from_waker(&self.waker), now);
            }
            if self.state.bytes != 0
                && self.state.bytes.saturating_add(packet_cost) > self.state.capacity.target(now)
            {
                return false;
            }
        }
        self.state.bytes += packet_cost;
        self.state.pending.push_back(packet);
        self.wake();
        true
    }

    /// Flush queued outbound requests without consuming output reply capacity.
    pub fn flush_requests(&mut self, now: Instant) {
        let mut cx = Context::from_waker(&self.waker);
        self.state.send_blocked = false;
        self.state.flush_requests(&mut cx, now);
    }

    pub fn next_reply_cost(&self) -> usize {
        self.state
            .received
            .get(self.state.received_offset)
            .map_or(1, |first| Transmit::datagram_size(first.len()))
    }

    /// Retain at most one received batch under output pressure. The worker retries
    /// on output readiness; this flow's send half and other flows remain runnable.
    pub fn poll(&mut self, output: &queue::Sender<Transmit>, now: Instant) -> Progress {
        let mut cx = Context::from_waker(&self.waker);
        self.state.send_blocked = false;
        // Drain replies before flushing outbound requests so a stalled reply
        // backlog is relieved promptly without starving reverse traffic.
        let mut produced = 0;
        let mut batches = 0;
        let mut transient = 0;
        let state = loop {
            if batches == MAX_REPLY_BATCHES_PER_POLL || produced == MAX_REPLY_DATAGRAMS_PER_POLL {
                self.wake();
                break ProgressState::Idle;
            }
            // A retained tail consumes one batch just like a fresh receive.
            if self.state.received.is_empty() {
                match self.state.io.poll_recv(&mut cx, &mut self.state.received) {
                    Poll::Ready(Ok(0)) => break ProgressState::Closed,
                    Poll::Ready(Ok(_)) => transient = 0,
                    Poll::Ready(Err(error)) if is_transient_udp_recv_error(&error) => {
                        tracing::debug!(%error, "transient direct UDP receive error");
                        transient += 1;
                        if transient >= 4 {
                            tracing::warn!(
                                "repeated transient direct UDP receive errors; closing flow"
                            );
                            break ProgressState::Closed;
                        }
                        continue;
                    }
                    Poll::Ready(Err(error)) => {
                        tracing::debug!(%error, "direct UDP receive ended");
                        break ProgressState::Closed;
                    }
                    Poll::Pending => break ProgressState::Idle,
                }
            }
            batches += 1;
            let step =
                self.state
                    .flush_replies(output, now, MAX_REPLY_DATAGRAMS_PER_POLL - produced);
            produced += step.produced;
            if step.state != ProgressState::Idle {
                break step.state;
            }
        };
        if !matches!(state, ProgressState::Closed) {
            self.state.flush_requests(&mut cx, now);
        }
        Progress { produced, state }
    }
}

impl State {
    fn flush_replies(
        &mut self,
        output: &queue::Sender<Transmit>,
        now: Instant,
        limit: usize,
    ) -> Progress {
        let Some((source, destination)) = self.reply else {
            self.received.clear();
            self.received_offset = 0;
            return Progress {
                produced: 0,
                state: ProgressState::Idle,
            };
        };
        let mut rx_bytes = 0u64;
        let mut rx_packets = 0usize;
        let mut state = ProgressState::Idle;
        while rx_packets < limit
            && let Some(first) = self.received.get(self.received_offset)
        {
            let remaining = limit - rx_packets;
            // Keep the native receive batch together through the output queue.
            // Limit descriptors, bytes, and the per-poll datagram budget so a
            // large or GRO batch cannot monopolize the writer or exceed the turn cap.
            let mut count = 1usize;
            let mut batch_cost = Transmit::datagram_size(first.len());
            let mut batch_payload_bytes = first.len() as u64;
            for next in self.received[self.received_offset + 1..]
                .iter()
                .take(remaining.min(64) - 1)
            {
                let next_cost = Transmit::datagram_size(next.len());
                if batch_cost + next_cost > crate::transmit::MAX_UDP_BATCH_COST {
                    break;
                }
                count += 1;
                batch_cost += next_cost;
                batch_payload_bytes += next.len() as u64;
            }
            let permit = loop {
                match output.try_reserve(batch_cost) {
                    Ok(permit) => break Some(permit),
                    Err(queue::Error::Full) if count > 1 => {
                        // Split under backpressure while preserving datagram
                        // boundaries so a large batch never waits for 64 KiB
                        // when a smaller prefix fits.
                        count /= 2;
                        let slice =
                            &self.received[self.received_offset..self.received_offset + count];
                        batch_cost = slice.iter().map(|p| Transmit::datagram_size(p.len())).sum();
                        batch_payload_bytes = slice.iter().map(|p| p.len() as u64).sum();
                    }
                    Err(queue::Error::Full) => {
                        state = ProgressState::Blocked(batch_cost);
                        break None;
                    }
                    Err(queue::Error::Closed) => {
                        state = ProgressState::Closed;
                        break None;
                    }
                }
            };
            let Some(permit) = permit else {
                break;
            };
            let end = self.received_offset + count;
            let payload = self.received[self.received_offset..end]
                .iter_mut()
                .map(std::mem::take)
                .collect();
            permit.send(Transmit::Datagrams {
                source,
                destination,
                payload,
            });
            self.received_offset = end;
            rx_bytes += batch_payload_bytes;
            rx_packets += count;
        }
        if rx_packets > 0 {
            self.counters.add_rx(rx_bytes, rx_packets as u64);
            self.activity.record_at(now);
        }
        if self.received_offset == self.received.len() {
            self.received.clear();
            self.received_offset = 0;
        }
        Progress {
            produced: rx_packets,
            state,
        }
    }

    fn flush_requests(&mut self, cx: &mut Context<'_>, now: Instant) {
        if self.pending.is_empty() {
            return;
        }
        let packets = self.pending.make_contiguous();
        let offered = packets.len().min(32);
        let (count, succeeded) = match self.io.poll_send(cx, &packets[..offered]) {
            Poll::Ready(Ok(count)) => {
                debug_assert!(count > 0 && count <= offered);
                self.send_blocked = false;
                (count, true)
            }
            Poll::Ready(Err(error)) => {
                tracing::debug!(%error, "direct UDP send failed");
                self.send_blocked = false;
                (1, false)
            }
            Poll::Pending => {
                self.send_blocked = true;
                (0, false)
            }
        };
        if count != 0 {
            let mut cost_bytes = 0usize;
            let mut payload_bytes = 0u64;
            for packet in self.pending.drain(..count) {
                cost_bytes += cost(&packet);
                payload_bytes += packet.len() as u64;
            }
            debug_assert!(self.bytes >= cost_bytes);
            self.bytes -= cost_bytes;
            self.capacity.complete(cost_bytes, now);
            if succeeded {
                self.counters.add_tx(payload_bytes, count as u64);
                self.activity.record_at(now);
            }
            if !self.pending.is_empty() {
                self.ready.wake_by_ref();
            }
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ProgressState {
    Idle,
    Blocked(usize),
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Progress {
    pub produced: usize,
    pub state: ProgressState,
}

fn cost(packet: &Bytes) -> usize {
    packet.len() + std::mem::size_of::<Bytes>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::PacketIo;
    use std::sync::atomic::AtomicUsize;

    struct Partial(mpsc::UnboundedSender<u8>);

    impl PacketIo for Partial {
        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            _: &mut Vec<Bytes>,
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_send(&mut self, _: &mut Context<'_>, packets: &[Bytes]) -> Poll<io::Result<usize>> {
            let count = packets.len().min(2);
            for packet in &packets[..count] {
                self.0.send(packet[0]).unwrap();
            }
            Poll::Ready(Ok(count))
        }
    }

    struct Replies {
        sent: mpsc::UnboundedSender<u8>,
        replies: Vec<Bytes>,
    }

    impl PacketIo for Replies {
        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            out: &mut Vec<Bytes>,
        ) -> Poll<io::Result<usize>> {
            if self.replies.is_empty() {
                return Poll::Pending;
            }
            let count = self.replies.len();
            out.append(&mut self.replies);
            Poll::Ready(Ok(count))
        }

        fn poll_send(&mut self, _: &mut Context<'_>, packets: &[Bytes]) -> Poll<io::Result<usize>> {
            for packet in packets {
                self.sent.send(packet[0]).unwrap();
            }
            Poll::Ready(Ok(packets.len()))
        }
    }

    #[tokio::test]
    async fn output_pressure_retains_empty_replies_and_allows_reverse_traffic() {
        let flow = FlowKey {
            source: "192.0.2.2:1000".parse().unwrap(),
            destination: "198.51.100.1:2000".parse().unwrap(),
        };
        let (input, incoming) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        drop(input);
        let (sent, mut sends) = mpsc::unbounded_channel();
        let (done, completion) = oneshot::channel();
        let (ready, _events) = mpsc::unbounded_channel();
        let counters = TrafficCounters::new();
        let mut direct = Direct::new(
            Transfer {
                flow,
                generation: 1,
                io: Box::new(Replies {
                    sent,
                    replies: vec![Bytes::new(), Bytes::from_static(&[3])],
                }),
                incoming,
                counters: counters.clone(),
                activity: Activity::default(),
                done,
            },
            ready,
        );
        let (output, mut packets) = queue::channel(1, Transmit::size);
        output
            .try_send(Transmit::Packet(Bytes::from(vec![0; 40]).into()))
            .unwrap();
        let now = Instant::now();
        assert!(matches!(
            direct.poll(&output, now),
            Progress {
                produced: 0,
                state: ProgressState::Blocked(_)
            }
        ));
        assert!(direct.enqueue(Bytes::from_static(&[9]), now));
        assert!(matches!(
            direct.poll(&output, now),
            Progress {
                produced: 0,
                state: ProgressState::Blocked(_)
            }
        ));
        assert_eq!(sends.recv().await.unwrap(), 9);
        packets.try_recv().unwrap();
        assert_eq!(
            direct.poll(&output, now),
            Progress {
                produced: 2,
                state: ProgressState::Idle
            }
        );
        let Transmit::Datagrams {
            source,
            destination,
            payload,
        } = packets.try_recv().unwrap()
        else {
            panic!("expected datagrams")
        };
        assert_eq!(source, flow.destination);
        assert_eq!(destination, flow.source);
        assert_eq!(payload.len(), 2);
        assert!(payload[0].is_empty());
        assert_eq!(payload[1], [3][..]);
        assert!(packets.try_recv().is_err());

        let snap = counters.snapshot();
        assert_eq!(snap.tx_packets, 1);
        assert_eq!(snap.tx_bytes, 1);
        assert_eq!(snap.rx_packets, 2);
        assert_eq!(snap.rx_bytes, 1);

        drop(direct);
        completion.await.unwrap();
    }

    #[tokio::test]
    async fn new_ingress_follows_prequeued_packets_across_partial_native_sends() {
        for size in [1, 60000] {
            let flow = FlowKey {
                source: "192.0.2.2:1000".parse().unwrap(),
                destination: "198.51.100.1:2000".parse().unwrap(),
            };
            let packet = |byte| Bytes::from(vec![byte; size]);
            let (tx, rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            tx.send(packet(0)).await.unwrap();
            tx.send(packet(1)).await.unwrap();
            let (sent, mut received) = mpsc::unbounded_channel();
            let (done, completion) = oneshot::channel();
            let (ready, _events) = mpsc::unbounded_channel();
            let counters = TrafficCounters::new();
            let mut direct = Direct::new(
                Transfer {
                    flow,
                    generation: 1,
                    io: Box::new(Partial(sent)),
                    incoming: rx,
                    counters: counters.clone(),
                    activity: Activity::default(),
                    done,
                },
                ready,
            );
            let now = Instant::now();
            assert!(direct.enqueue(packet(2), now));
            assert!(direct.enqueue(packet(3), now));
            let (output, _packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
            assert_eq!(
                direct.poll(&output, now),
                Progress {
                    produced: 0,
                    state: ProgressState::Idle
                }
            );
            assert_eq!(
                direct.poll(&output, now),
                Progress {
                    produced: 0,
                    state: ProgressState::Idle
                }
            );
            for byte in 0..4 {
                assert_eq!(received.recv().await.unwrap(), byte);
            }
            let snap = counters.snapshot();
            assert_eq!(snap.tx_packets, 4);
            assert_eq!(snap.tx_bytes, (size * 4) as u64);
            drop(direct);
            completion.await.unwrap();
        }
    }

    struct ErrorIo {
        results: VecDeque<Poll<io::Result<Option<Bytes>>>>,
    }

    impl PacketIo for ErrorIo {
        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            out: &mut Vec<Bytes>,
        ) -> Poll<io::Result<usize>> {
            match self.results.pop_front().unwrap_or(Poll::Pending) {
                Poll::Ready(Ok(Some(packet))) => {
                    out.push(packet);
                    Poll::Ready(Ok(1))
                }
                Poll::Ready(Ok(None)) => Poll::Ready(Ok(0)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        }

        fn poll_send(&mut self, _: &mut Context<'_>, packets: &[Bytes]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(packets.len()))
        }
    }

    #[tokio::test]
    async fn direct_udp_recovers_from_transient_error_and_closes_on_persistent_error() {
        let flow = FlowKey {
            source: "192.0.2.2:1000".parse().unwrap(),
            destination: "198.51.100.1:2000".parse().unwrap(),
        };
        let (tx, rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        drop(tx);
        let (done, _completion) = oneshot::channel();
        let (ready, _events) = mpsc::unbounded_channel();
        let mut direct = Direct::new(
            Transfer {
                flow,
                generation: 1,
                io: Box::new(ErrorIo {
                    results: VecDeque::from([
                        Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
                        Poll::Ready(Ok(Some(Bytes::from_static(b"ok")))),
                        Poll::Pending,
                        Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
                    ]),
                }),
                incoming: rx,
                counters: TrafficCounters::new(),
                activity: Activity::default(),
                done,
            },
            ready,
        );
        let (output, mut packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let now = Instant::now();
        assert_eq!(
            direct.poll(&output, now),
            Progress {
                produced: 1,
                state: ProgressState::Idle
            }
        );
        let Transmit::Datagrams { payload, .. } = packets.try_recv().unwrap() else {
            panic!("expected datagram after transient error")
        };
        assert_eq!(payload, [Bytes::from_static(b"ok")]);
        assert_eq!(
            direct.poll(&output, now),
            Progress {
                produced: 0,
                state: ProgressState::Closed
            }
        );
    }

    #[tokio::test]
    async fn congested_batch_skips_repeated_flush_syscalls_until_polled() {
        struct PendingSend {
            calls: Arc<AtomicUsize>,
        }

        impl PacketIo for PendingSend {
            fn poll_recv(
                &mut self,
                _: &mut Context<'_>,
                _: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_send(&mut self, _: &mut Context<'_>, _: &[Bytes]) -> Poll<io::Result<usize>> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                Poll::Pending
            }
        }

        let flow = FlowKey {
            source: "192.0.2.2:1000".parse().unwrap(),
            destination: "198.51.100.1:2000".parse().unwrap(),
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        drop(tx);
        let (done, _completion) = oneshot::channel();
        let (ready, _events) = mpsc::unbounded_channel();
        let mut direct = Direct::new(
            Transfer {
                flow,
                generation: 1,
                io: Box::new(PendingSend {
                    calls: calls.clone(),
                }),
                incoming: rx,
                counters: TrafficCounters::new(),
                activity: Activity::default(),
                done,
            },
            ready,
        );
        let big = || Bytes::from(vec![7u8; 60000]);
        let now = Instant::now();
        assert!(direct.enqueue(big(), now));
        assert!(direct.enqueue(big(), now));
        for _ in 0..10 {
            assert!(!direct.enqueue(big(), now));
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        let (output, _packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        assert_eq!(
            direct.poll(&output, now),
            Progress {
                produced: 0,
                state: ProgressState::Idle
            }
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn output_capacity_polls_do_not_duplicate_pending_ready_events() {
        let flow = FlowKey {
            source: "192.0.2.2:1000".parse().unwrap(),
            destination: "198.51.100.1:2000".parse().unwrap(),
        };
        let (tx, rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        drop(tx);
        let (sent, _sends) = mpsc::unbounded_channel();
        let (done, _completion) = oneshot::channel();
        let (ready, mut events) = mpsc::unbounded_channel();
        let mut direct = Direct::new(
            Transfer {
                flow,
                generation: 1,
                io: Box::new(Replies {
                    sent,
                    replies: vec![Bytes::from_static(b"a")],
                }),
                incoming: rx,
                counters: TrafficCounters::new(),
                activity: Activity::default(),
                done,
            },
            ready,
        );
        let (output, _packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let now = Instant::now();
        // Direct::new already queued one ready event. Driving without consuming it
        // (as happens on output-capacity wakeups) must not enqueue duplicates.
        for _ in 0..8 {
            let _ = direct.poll(&output, now);
            assert!(direct.enqueue(Bytes::from_static(b"x"), now));
        }
        let mut count = 0;
        while events.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, 1);

        // Once the runnable event is consumed and cleared, a subsequent wake queues again.
        direct.consume_ready();
        direct.wake();
        assert!(events.try_recv().is_ok());
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn direct_udp_drains_replies_within_batch_and_datagram_caps_in_order() {
        struct ScriptedIo {
            reply_batches: VecDeque<Vec<Bytes>>,
            close_when_empty: bool,
            log: Arc<parking_lot::Mutex<Vec<&'static str>>>,
        }

        impl PacketIo for ScriptedIo {
            fn poll_recv(
                &mut self,
                _: &mut Context<'_>,
                out: &mut Vec<Bytes>,
            ) -> Poll<io::Result<usize>> {
                if let Some(batch) = self.reply_batches.pop_front() {
                    self.log.lock().push("recv");
                    let count = batch.len();
                    out.extend(batch);
                    Poll::Ready(Ok(count))
                } else if self.close_when_empty {
                    Poll::Ready(Ok(0))
                } else {
                    Poll::Pending
                }
            }

            fn poll_send(
                &mut self,
                _: &mut Context<'_>,
                packets: &[Bytes],
            ) -> Poll<io::Result<usize>> {
                self.log.lock().push("send");
                Poll::Ready(Ok(packets.len()))
            }
        }

        let flow = FlowKey {
            source: "192.0.2.2:1000".parse().unwrap(),
            destination: "198.51.100.1:2000".parse().unwrap(),
        };
        let make_batch = |start: u8, len: u8| -> Vec<Bytes> {
            (start..start + len)
                .map(|b| Bytes::from(vec![b; 8]))
                .collect()
        };
        let collect_seq = |packets: &mut queue::Receiver<Transmit>| -> Vec<u8> {
            let mut seq = Vec::new();
            while let Ok(Transmit::Datagrams { payload, .. }) = packets.try_recv() {
                seq.extend(payload.into_iter().map(|p| p[0]));
            }
            seq
        };
        let now = Instant::now();

        let setup = |batches: Vec<Vec<Bytes>>, close_when_empty| {
            let (_, incoming) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let (done, _) = oneshot::channel();
            let (ready, mut events) = mpsc::unbounded_channel();
            let log = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let counters = TrafficCounters::new();
            let direct = Direct::new(
                Transfer {
                    flow,
                    generation: 1,
                    io: Box::new(ScriptedIo {
                        reply_batches: batches.into(),
                        close_when_empty,
                        log: log.clone(),
                    }),
                    incoming,
                    counters: counters.clone(),
                    activity: Activity::default(),
                    done,
                },
                ready,
            );
            assert!(events.try_recv().is_ok());
            direct.consume_ready();
            (direct, events, log, counters)
        };

        // A retained tail counts as a batch on the next poll. Stop at
        // either limit, and poll replies before sending queued requests.
        for (sizes, produced, first_log) in [
            (
                &[1u8, 1, 1, 1, 1][..],
                &[4, 1][..],
                &["recv", "recv", "recv", "recv", "send"][..],
            ),
            (
                &[96, 96, 1, 1, 1, 1],
                &[128, 67, 1],
                &["recv", "recv", "send"],
            ),
        ] {
            let mut start = 0;
            let batches = sizes
                .iter()
                .map(|&len| {
                    let batch = make_batch(start, len);
                    start += len;
                    batch
                })
                .collect();
            let (mut direct, mut events, log, _) = setup(batches, false);
            assert!(direct.enqueue(Bytes::from_static(b"req"), now));
            let (output, mut packets) = queue::channel(1024 * 1024, Transmit::size);
            for (i, &count) in produced.iter().enumerate() {
                assert!(events.try_recv().is_ok());
                direct.consume_ready();
                assert_eq!(
                    direct.poll(&output, now),
                    Progress {
                        produced: count,
                        state: ProgressState::Idle
                    }
                );
                if i == 0 {
                    assert_eq!(*log.lock(), first_log);
                }
            }
            assert!(events.try_recv().is_err());
            assert_eq!(collect_seq(&mut packets), (0..start).collect::<Vec<_>>());
        }

        // A fully blocked batch still obeys the datagram cap when resumed.
        {
            let (mut direct, mut events, _, _) = setup(vec![make_batch(0, 160)], false);
            let (output, mut packets) = queue::channel(1024 * 1024, Transmit::size);
            output
                .try_send(Transmit::Packet(Bytes::from(vec![0; 1024 * 1024]).into()))
                .unwrap();
            assert_eq!(
                direct.poll(&output, now),
                Progress {
                    produced: 0,
                    state: ProgressState::Blocked(Transmit::datagram_size(8))
                }
            );
            assert!(packets.try_recv().is_ok());

            assert_eq!(
                direct.poll(&output, now),
                Progress {
                    produced: 128,
                    state: ProgressState::Idle
                }
            );
            assert!(events.try_recv().is_ok());
            direct.consume_ready();

            assert_eq!(
                direct.poll(&output, now),
                Progress {
                    produced: 32,
                    state: ProgressState::Idle
                }
            );
            assert!(events.try_recv().is_err());
            assert_eq!(collect_seq(&mut packets), (0..160).collect::<Vec<_>>());
        }

        // A partially fitting batch accounts for just the prefix sent.
        {
            let payload_len = 8120;
            let batch = (0..8u8)
                .map(|i| Bytes::from(vec![i; payload_len]))
                .collect();
            let (mut direct, _, _, counters) = setup(vec![batch], false);
            let single_cost = Transmit::datagram_size(payload_len);
            let (output, mut packets) = queue::channel(single_cost * 4, Transmit::size);
            // Occupy part of the queue (used != 0) so the full 8-datagram batch (~65 KiB)
            // cannot fit while a smaller prefix still can.
            let hold = output.try_reserve(single_cost * 2).unwrap();
            let first = direct.poll(&output, now);
            assert_eq!(first.state, ProgressState::Blocked(single_cost));
            assert!((1..=2).contains(&first.produced));
            let snap = counters.snapshot();
            assert_eq!(snap.rx_packets, first.produced as u64);
            assert_eq!(snap.rx_bytes, (first.produced * payload_len) as u64);

            let mut seq = collect_seq(&mut packets);
            assert_eq!(seq, (0..first.produced as u8).collect::<Vec<_>>());
            drop(hold);

            while seq.len() < 8 {
                let next = direct.poll(&output, now);
                assert!(next.produced > 0);
                seq.extend(collect_seq(&mut packets));
            }
            assert_eq!(seq, (0..8u8).collect::<Vec<_>>());
            let final_snap = counters.snapshot();
            assert_eq!(final_snap.rx_packets, 8);
            assert_eq!(final_snap.rx_bytes, (8 * payload_len) as u64);
        }

        // EOF immediately after a batch must preserve the produced count.
        {
            let (mut direct, _, _, _) = setup(vec![make_batch(0, 7)], true);
            let (output, mut packets) = queue::channel(1024 * 1024, Transmit::size);
            assert_eq!(
                direct.poll(&output, now),
                Progress {
                    produced: 7,
                    state: ProgressState::Closed
                }
            );
            assert_eq!(collect_seq(&mut packets), (0..7).collect::<Vec<_>>());
        }
    }
}
