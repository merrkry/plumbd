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

pub(super) struct Transfer {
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
    pub sender: mpsc::UnboundedSender<Transfer>,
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
        let result = self.sender.send(Transfer {
            flow: self.flow,
            generation: self.generation,
            io,
            incoming,
            counters,
            activity: self.activity,
            done,
        });
        let cancel_on_drop = self.cancel.cancel_on_drop(CancelCause::Cancelled);
        Box::pin(async move {
            let _cancel_on_drop = cancel_on_drop;
            result.map_err(|_| io::Error::other("TUN worker stopped"))?;
            completion
                .await
                .map_err(|_| io::Error::other("TUN UDP transfer stopped"))
        })
    }
}

struct Ready {
    id: FlowId,
    sender: mpsc::UnboundedSender<FlowId>,
    queued: AtomicBool,
}

impl Wake for Ready {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            let _ = self.sender.send(self.id);
        }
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
    ready: Arc<Ready>,
}

pub(super) struct Direct {
    waker: Waker,
    state: State,
}

impl Direct {
    pub fn new(mut transfer: Transfer, sender: mpsc::UnboundedSender<FlowId>) -> Self {
        let mut pending = VecDeque::new();
        let mut bytes = 0;
        // The worker processes this transfer between input frames. Its old queue
        // has no other producer, so this drain precedes every future arrival.
        while let Ok(packet) = transfer.incoming.try_recv() {
            bytes += cost(&packet);
            pending.push_back(packet);
        }
        let reply = udp::reply_flow(transfer.flow, transfer.flow.destination);
        let ready = Arc::new(Ready {
            id: FlowId::Udp(transfer.flow, transfer.generation),
            sender,
            queued: AtomicBool::new(false),
        });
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

    /// Clear the deduplication flag when the worker consumes a ready event from
    /// its runnable queue, not when driving this flow via output-capacity wakeups.
    pub fn clear_queued(&self) {
        self.state.ready.queued.store(false, Ordering::Release);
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

    /// Retain at most one received batch under output pressure. The worker retries
    /// on output readiness; this flow's send half and other flows remain runnable.
    pub fn poll(&mut self, output: &queue::Sender<Transmit>, now: Instant) -> Progress {
        let mut cx = Context::from_waker(&self.waker);
        self.state.send_blocked = false;
        self.state.flush_requests(&mut cx, now);
        let mut produced = false;
        match self.state.flush_replies(output, now) {
            Progress::Idle { produced: flushed } => produced |= flushed,
            blocked => return blocked,
        }
        for _ in 0..4 {
            match self.state.io.poll_recv(&mut cx, &mut self.state.received) {
                Poll::Ready(Ok(0)) => return Progress::Closed,
                Poll::Ready(Ok(_)) => {
                    let progress = self.state.flush_replies(output, now);
                    if let Progress::Idle { produced: flushed } = progress {
                        self.wake();
                        return Progress::Idle {
                            produced: produced || flushed,
                        };
                    }
                    return progress;
                }
                Poll::Ready(Err(error)) if is_transient_udp_recv_error(&error) => {
                    tracing::debug!(%error, "transient direct UDP receive error");
                    continue;
                }
                Poll::Ready(Err(error)) => {
                    tracing::debug!(%error, "direct UDP receive ended");
                    return Progress::Closed;
                }
                Poll::Pending => return Progress::Idle { produced },
            }
        }
        tracing::warn!("repeated transient direct UDP receive errors; closing flow");
        Progress::Closed
    }
}

impl State {
    fn flush_replies(&mut self, output: &queue::Sender<Transmit>, now: Instant) -> Progress {
        let Some((source, destination)) = self.reply else {
            self.received.clear();
            self.received_offset = 0;
            return Progress::Idle { produced: false };
        };
        let mut completed = false;
        let mut rx_bytes = 0u64;
        let mut rx_packets = 0u64;
        let mut blocked = None;
        while let Some(first) = self.received.get(self.received_offset) {
            // Keep the native receive batch together through the output queue.
            // Limit both descriptors and bytes so a GRO batch cannot monopolize
            // the writer or turn one queue reservation into unbounded storage.
            let mut count = 1usize;
            let mut batch_cost = first.len() + 48;
            let mut batch_payload_bytes = first.len() as u64;
            for next in self.received[self.received_offset + 1..].iter().take(63) {
                let next_cost = next.len() + 48;
                if batch_cost + next_cost > 65536 {
                    break;
                }
                count += 1;
                batch_cost += next_cost;
                batch_payload_bytes += next.len() as u64;
            }
            let permit = match output.try_reserve(batch_cost) {
                Ok(permit) => permit,
                Err(queue::Error::Full) => {
                    blocked = Some(Progress::Blocked(batch_cost));
                    break;
                }
                Err(queue::Error::Closed) => {
                    blocked = Some(Progress::Closed);
                    break;
                }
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
            rx_packets += count as u64;
            completed = true;
        }
        if completed {
            self.counters.add_rx(rx_bytes, rx_packets);
            self.activity.record_at(now);
        }
        if self.received_offset == self.received.len() {
            self.received.clear();
            self.received_offset = 0;
        }
        blocked.unwrap_or(Progress::Idle {
            produced: completed,
        })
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

pub(super) enum Progress {
    Idle { produced: bool },
    Blocked(usize),
    Closed,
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
            .try_send(Transmit::Packet(vec![0; 40].into()))
            .unwrap();
        let now = Instant::now();
        assert!(matches!(direct.poll(&output, now), Progress::Blocked(_)));
        assert!(direct.enqueue(Bytes::from_static(&[9]), now));
        assert!(matches!(direct.poll(&output, now), Progress::Blocked(_)));
        assert_eq!(sends.recv().await.unwrap(), 9);
        packets.try_recv().unwrap();
        assert!(matches!(
            direct.poll(&output, now),
            Progress::Idle { produced: true }
        ));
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
            assert!(matches!(
                direct.poll(&output, now),
                Progress::Idle { produced: false }
            ));
            assert!(matches!(
                direct.poll(&output, now),
                Progress::Idle { produced: false }
            ));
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
        assert!(matches!(
            direct.poll(&output, now),
            Progress::Idle { produced: true }
        ));
        let Transmit::Datagrams { payload, .. } = packets.try_recv().unwrap() else {
            panic!("expected datagram after transient error")
        };
        assert_eq!(payload, [Bytes::from_static(b"ok")]);
        assert!(matches!(direct.poll(&output, now), Progress::Closed));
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
        assert!(matches!(
            direct.poll(&output, now),
            Progress::Idle { produced: false }
        ));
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
        direct.clear_queued();
        direct.wake();
        assert!(events.try_recv().is_ok());
        assert!(events.try_recv().is_err());
    }
}
