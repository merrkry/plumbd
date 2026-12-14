//! TCP state belongs to the receive worker. Stream handles exchange immutable
//! payload blocks and consumption notifications without locking the socket.

mod direct;
mod emit;
mod storage;
mod stream;

pub(crate) use stream::Stream;

use crate::{
    packet::{FlowId, TcpKey},
    storage::PacketArena,
    transmit::Transmit,
};
use bytes::Bytes;
use crossbeam_queue::SegQueue;
use futures_util::task::AtomicWaker;
use plumbd_core::{
    pool::Pool,
    queue::{self, Capacity},
};
use plumbd_netstack::{
    socket::{
        PollAt,
        tcp::{self, State},
    },
    wire::*,
};
use std::result::Result;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Context,
    time::Duration,
};
use storage::{Counters, Storage};
use tokio::{sync::mpsc, time::Instant};

const INITIAL: usize = 128 * 1024;
const MAX_WINDOW: usize = (u16::MAX as usize) << 7;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub(crate) struct Link {
    pub mtu: usize,
    pub gso: bool,
    pub checksum_offload: bool,
    pub congestion_control: plumbd_core::TcpCongestionControl,
}

struct Shared {
    attachment: SegQueue<direct::Attachment>,
    incoming: SegQueue<Bytes>,
    outgoing: SegQueue<Bytes>,
    rx: Arc<Counters>,
    tx: Arc<Counters>,
    reader: AtomicWaker,
    writer: AtomicWaker,
    eof: AtomicBool,
    finish: AtomicBool,
    abort: AtomicBool,
    reset: AtomicBool,
    retired: AtomicBool,
    queued: AtomicBool,
    ready: mpsc::UnboundedSender<FlowId>,
    id: FlowId,
    pool: Pool,
}

impl std::task::Wake for Shared {
    fn wake(self: Arc<Self>) {
        Shared::wake(&self);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        Shared::wake(self);
    }
}

impl Shared {
    pub(super) fn wake(&self) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            let _ = self.ready.send(self.id);
        }
    }
}

pub(super) fn reset_error() -> io::Error {
    io::ErrorKind::ConnectionReset.into()
}

struct Host {
    now: plumbd_netstack::time::Instant,
    mtu: usize,
    local: IpAddress,
    gso: bool,
    initial_sequence: Option<TcpSeqNumber>,
}

impl tcp::TcpContext for Host {
    fn now(&self) -> plumbd_netstack::time::Instant {
        self.now
    }

    fn random_u32(&mut self) -> u32 {
        self.initial_sequence
            .take()
            .map_or_else(rand::random, |sequence| sequence.0 as u32)
    }

    fn ip_mtu(&self) -> usize {
        self.mtu
    }

    fn segmentation_caps(&self) -> plumbd_netstack::phy::SegmentationCapabilities {
        let capacity = if self.gso {
            std::num::NonZeroUsize::new(65535)
        } else {
            None
        };
        let mut caps = plumbd_netstack::phy::SegmentationCapabilities::default();
        caps.tcpv4 = capacity;
        caps.tcpv6 = capacity;
        caps
    }

    fn has_ip_addr(&self, address: IpAddress) -> bool {
        address == self.local
    }

    fn get_source_address(&self, _: &IpAddress) -> Option<IpAddress> {
        Some(self.local)
    }
}

pub(crate) enum Open {
    Active,
    Passive {
        initial_sequence: Option<TcpSeqNumber>,
    },
}

pub(crate) struct Connection {
    socket: tcp::Socket<Storage>,
    shared: Arc<Shared>,
    admitted: bool,
    host: Host,
    checksum_offload: bool,
    epoch: Instant,
    started: bool,
    rx_capacity: Capacity,
    tx_capacity: Capacity,
    tx_wake_pending: bool,
    closed_normally: bool,
    direct: Option<direct::Direct>,
    handed_over: bool,
}

pub(crate) enum Progress {
    Idle(Option<Instant>),
    Again,
    Blocked(usize),
    Closed,
}

pub(crate) struct Turn {
    pub progress: Progress,
    /// Delivered once to the listener, proxy handler or dialer after the handshake.
    pub accepted: Option<Stream>,
}

impl Connection {
    pub fn new(
        key: TcpKey,
        link: Link,
        ready: mpsc::UnboundedSender<FlowId>,
        generation: u64,
        pool: Pool,
        open: Open,
    ) -> io::Result<Self> {
        let flow = key.flow;
        let rx_counters = Counters::new(INITIAL);
        let tx_counters = Counters::new(INITIAL);
        let shared = Arc::new(Shared {
            attachment: SegQueue::new(),
            incoming: SegQueue::new(),
            outgoing: SegQueue::new(),
            rx: rx_counters.clone(),
            tx: tx_counters.clone(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
            eof: AtomicBool::new(false),
            finish: AtomicBool::new(false),
            abort: AtomicBool::new(false),
            reset: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            queued: AtomicBool::new(false),
            ready,
            id: FlowId::Tcp(key, generation),
            pool: pool.clone(),
        });
        let rx = Storage::rx(pool.clone(), rx_counters);
        let tx = Storage::tx(pool, tx_counters);
        let mut socket = tcp::Socket::with_buffers(rx, tx);
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(match link.congestion_control {
            plumbd_core::TcpCongestionControl::None => tcp::CongestionControl::None,
            plumbd_core::TcpCongestionControl::Cubic => tcp::CongestionControl::Cubic,
        });
        socket.set_timeout(Some(plumbd_netstack::time::Duration::from_secs(120)));
        socket.set_keep_alive(Some(plumbd_netstack::time::Duration::from_secs(45)));
        socket.set_min_rto(plumbd_netstack::time::Duration::from_millis(200));
        socket.set_initial_rto(plumbd_netstack::time::Duration::from_millis(200));
        let mut host = Host {
            now: plumbd_netstack::time::Instant::ZERO,
            mtu: link.mtu,
            gso: link.gso,
            local: flow.destination.ip().into(),
            initial_sequence: None,
        };
        let local = IpEndpoint::new(host.local, flow.destination.port());
        match open {
            Open::Active => {
                let remote = IpEndpoint::new(flow.source.ip().into(), flow.source.port());
                socket
                    .connect(&mut host, remote, local)
                    .map_err(io::Error::other)?;
            }
            Open::Passive { initial_sequence } => {
                socket.listen(local).map_err(io::Error::other)?;
                host.initial_sequence = initial_sequence;
            }
        }
        Ok(Self {
            socket,
            shared,
            admitted: false,
            host,
            checksum_offload: link.checksum_offload,
            epoch: Instant::now(),
            started: false,
            rx_capacity: Capacity::new(INITIAL),
            tx_capacity: Capacity::new(INITIAL),
            tx_wake_pending: false,
            closed_normally: false,
            direct: None,
            handed_over: false,
        })
    }

    pub fn waker(&self) -> std::task::Waker {
        self.shared.clone().into()
    }

    pub fn wake(&self) {
        self.shared.wake();
    }

    pub fn handshake_expired(&self, now: Instant) -> bool {
        !self.admitted && now >= self.epoch + HANDSHAKE_TIMEOUT
    }

    pub fn is_time_wait(&self) -> bool {
        self.socket.state() == State::TimeWait
    }

    pub fn set_link(&mut self, link: Link) {
        self.host.mtu = link.mtu;
        self.host.gso = link.gso;
        self.checksum_offload = link.checksum_offload;
    }

    pub fn is_closed(&self) -> bool {
        self.socket.state() == State::Closed
    }

    /// Abort an in-flight connection during forced teardown, releasing any
    /// attached direct relay and attempting to queue a single RST segment.
    pub fn abort_and_emit(
        &mut self,
        now: Instant,
        output: Option<&queue::Sender<Transmit>>,
        arena: &mut PacketArena,
    ) {
        if let Some(direct) = self.direct.take() {
            direct.finish(Err(reset_error()));
        }
        if matches!(
            self.socket.state(),
            State::Closed | State::Listen | State::TimeWait
        ) {
            return;
        }
        self.refresh(now);
        self.socket.abort();
        let Some(output) = output else { return };
        let checksum_offload = self.checksum_offload;
        let _ = self.socket.dispatch_scattered(
            &mut self.host,
            |_, meta, (ip, repr), storage, range| {
                emit::emit_scattered(
                    arena,
                    output,
                    ip,
                    repr,
                    emit::Offload::for_packet(meta.segmentation_offload_size, checksum_offload),
                    storage.as_tx(),
                    range,
                )
            },
        );
    }

    pub fn reuse_sequence(&self, ip: &IpRepr, repr: &TcpRepr<'_>) -> Option<TcpSeqNumber> {
        if self.direct.is_some()
            || !self.admitted
            || (!self.handed_over && !self.shared.eof.load(Ordering::Acquire))
        {
            return None;
        }
        self.socket.time_wait_reuse(ip, repr)
    }

    pub fn begin_turn(&self) {
        self.shared.queued.store(false, Ordering::Release);
    }

    fn refresh(&mut self, now: Instant) {
        self.host.now = plumbd_netstack::time::Instant::from_micros(
            now.saturating_duration_since(self.epoch).as_micros() as i64,
        );
        if self.shared.rx.released.load(Ordering::Relaxed) != 0 {
            let released = self.shared.rx.released.swap(0, Ordering::AcqRel);
            self.rx_capacity.complete(released, now);
        }
        if self.shared.tx.released.load(Ordering::Relaxed) != 0 {
            let released = self.shared.tx.released.swap(0, Ordering::AcqRel);
            self.tx_capacity.complete(released, now);
            if released != 0 {
                self.tx_wake_pending = true;
            }
        }
        let rx_target = self.rx_capacity.target(now).min(MAX_WINDOW);
        if rx_target != self.shared.rx.target.load(Ordering::Relaxed) {
            self.shared.rx.target.store(rx_target, Ordering::Release);
        }
        let tx_target = self.tx_capacity.target(now).min(MAX_WINDOW);
        let prev_tx_target = self.shared.tx.target.load(Ordering::Relaxed);
        if tx_target != prev_tx_target {
            self.shared.tx.target.store(tx_target, Ordering::Release);
            if tx_target > prev_tx_target {
                self.tx_wake_pending = true;
            }
        }
    }

    pub fn input(
        &mut self,
        ip: &IpRepr,
        repr: &TcpRepr<'_>,
        now: Instant,
        output: Option<&queue::Sender<Transmit>>,
        arena: &mut PacketArena,
    ) {
        self.refresh(now);
        if !self.socket.accepts(&mut self.host, ip, repr) {
            return;
        }
        let previous = self.socket.state();
        if let Some((ip, repr)) = self.socket.process(&mut self.host, ip, repr)
            && let Some(output) = output
        {
            let _ = emit::emit(arena, output, ip, repr);
        }
        if self.socket.state() == State::TimeWait
            || (previous == State::LastAck
                && self.socket.state() == State::Closed
                && repr.control != TcpControl::Rst)
        {
            self.closed_normally = true;
        }
        if self.socket.state() == State::SynReceived {
            self.started = true;
        }
        if self.started && self.socket.state() == State::Listen {
            self.socket.abort();
        }
        self.wake();
    }

    pub fn input_owned(
        &mut self,
        packet: &crate::packet::Packet<'_>,
        repr: &TcpRepr<'_>,
        source: Option<Bytes>,
        now: Instant,
        output: Option<&queue::Sender<Transmit>>,
        arena: &mut PacketArena,
    ) {
        self.socket
            .receive_context(|storage| storage.as_rx_mut().source = source);
        self.input(&packet.ip, repr, now, output, arena);
        self.socket
            .receive_context(|storage| storage.as_rx_mut().source = None);
    }

    pub fn poll(
        &mut self,
        now: Instant,
        stopping: bool,
        output: Option<&queue::Sender<Transmit>>,
        arena: &mut PacketArena,
    ) -> Turn {
        self.refresh(now);
        if self.shared.abort.load(Ordering::Acquire)
            || (!self.admitted && stopping)
            || self.handshake_expired(now)
        {
            self.socket.abort();
        }
        if !self.handed_over
            && let Some(attachment) = self.shared.attachment.pop()
        {
            self.handed_over = true;
            self.tx_wake_pending = false;
            let waker = std::task::Waker::from(self.shared.clone());
            self.direct = Some(direct::Direct::new(attachment, waker));
        }
        if let Some(direct) = &mut self.direct {
            let result = if self.socket.state() == State::Closed && !self.closed_normally {
                Err(reset_error())
            } else {
                direct.poll(&mut self.socket, &self.shared)
            };
            if !matches!(result, Ok(false)) {
                #[expect(
                    clippy::expect_used,
                    reason = "direct state remains installed throughout its synchronous poll"
                )]
                let direct = self.direct.take().expect("active direct transfer");
                if result.is_err() {
                    self.socket.abort();
                }
                direct.finish(result.map(|_| ()));
            }
        }
        let mut accepted = None;
        if !self.handed_over {
            if matches!(self.socket.state(), State::Established | State::CloseWait) {
                if !self.admitted {
                    self.admitted = true;
                    accepted = Some(Stream::new(self.shared.clone()));
                }
                for _ in 0..32 {
                    let Some(bytes) = self.shared.outgoing.pop() else {
                        break;
                    };
                    if self
                        .socket
                        .send_buffer(|buffer| {
                            let n = buffer.as_tx_mut().push(bytes);
                            (n, ())
                        })
                        .is_err()
                    {
                        self.socket.abort();
                        break;
                    }
                }
                if self.shared.finish.load(Ordering::Acquire) && self.shared.outgoing.is_empty() {
                    self.socket.close();
                }
            }
            if self.socket.can_recv() {
                let shared = &self.shared;
                let _ = self.socket.recv_buffer(|buffer| {
                    let rx = buffer.as_rx_mut();
                    let mut count = 0;
                    for _ in 0..32 {
                        let Some(bytes) = rx.take() else {
                            break;
                        };
                        count += bytes.len();
                        shared
                            .rx
                            .outstanding
                            .fetch_add(bytes.len(), Ordering::Release);
                        shared.incoming.push(bytes);
                    }
                    (count, ())
                });
                self.shared.reader.wake();
            }
            if self.admitted
                && !self.socket.may_recv()
                && (self.socket.state() != State::Closed || self.closed_normally)
            {
                self.shared.eof.store(true, Ordering::Release);
                self.shared.reader.wake();
            }
            let closed = self.socket.state() == State::Closed;
            if closed && !self.closed_normally {
                self.shared.reset.store(true, Ordering::Release);
                self.shared.reader.wake();
            }
            if self.tx_wake_pending || closed {
                self.tx_wake_pending = false;
                self.shared.writer.wake();
            }
        }
        if self.socket.state() == State::TimeWait && stopping && self.direct.is_none() {
            self.closed_normally = true;
            return Turn {
                progress: Progress::Closed,
                accepted,
            };
        }
        let checksum_offload = self.checksum_offload;
        for _ in 0..32 {
            let mut sent = false;
            let result = self.socket.dispatch_scattered(
                &mut self.host,
                |_, meta, (ip, repr), storage, range| {
                    // A missing route loses this segment. TCP can retransmit
                    // after the route returns without changing its endpoints.
                    let Some(output) = output else { return Ok(()) };
                    let result = emit::emit_scattered(
                        arena,
                        output,
                        ip,
                        repr,
                        emit::Offload::for_packet(meta.segmentation_offload_size, checksum_offload),
                        storage.as_tx(),
                        range,
                    );
                    sent = result.is_ok();
                    result
                },
            );
            match result {
                Err((queue::Error::Full, bytes)) => {
                    return Turn {
                        progress: Progress::Blocked(bytes),
                        accepted,
                    };
                }
                Err((queue::Error::Closed, _)) => {
                    return Turn {
                        progress: Progress::Closed,
                        accepted,
                    };
                }
                Ok(()) => {}
            }
            if self.socket.state() == State::Closed {
                return Turn {
                    progress: Progress::Closed,
                    accepted,
                };
            }
            if !sent {
                break;
            }
        }
        if !self.handed_over && (self.socket.can_recv() || !self.shared.outgoing.is_empty()) {
            return Turn {
                progress: Progress::Again,
                accepted,
            };
        }
        let deadline = match self.socket.poll_at(&mut self.host) {
            PollAt::Now => {
                return Turn {
                    progress: Progress::Again,
                    accepted,
                };
            }
            PollAt::Time(at) => {
                Some(self.epoch + Duration::from_micros(at.total_micros().max(0) as u64))
            }
            PollAt::Ingress => None,
        };
        let deadline = if !self.admitted {
            Some(deadline.map_or(self.epoch + HANDSHAKE_TIMEOUT, |at| {
                at.min(self.epoch + HANDSHAKE_TIMEOUT)
            }))
        } else {
            deadline
        };
        Turn {
            progress: Progress::Idle(deadline),
            accepted,
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if !self.closed_normally {
            self.shared.reset.store(true, Ordering::Release);
        }
        self.shared.retired.store(true, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
        while let Some(attachment) = self.shared.attachment.pop() {
            drop(attachment);
        }
        self.shared.reader.wake();
        self.shared.writer.wake();
    }
}

pub(crate) fn reject(
    arena: &mut PacketArena,
    output: &queue::Sender<Transmit>,
    ip: &IpRepr,
    repr: &TcpRepr<'_>,
) -> Result<(), queue::Error> {
    if repr.control == TcpControl::Rst {
        return Ok(());
    }
    let (ip, repr) = tcp::Socket::<tcp::SocketBuffer>::rst_reply(ip, repr);
    emit::emit(arena, output, ip, repr).map_err(|(error, _)| error)
}
