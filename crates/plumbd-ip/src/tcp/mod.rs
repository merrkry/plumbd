//! TCP state belongs to the receive worker. Stream handles exchange immutable
//! payload blocks and consumption notifications without locking the socket.

mod direct;
mod emit;
mod storage;
mod stream;
mod window;

pub(crate) use stream::Stream;

use crate::{
    packet::{FlowId, TcpKey},
    storage::PacketArena,
    transmit::Transmit,
    worker::{FlowEvent, FlowWake},
};
use bytes::Bytes;
use futures_util::task::AtomicWaker;
use parking_lot::Mutex;
use plumbd_core::{
    CancelCause, TcpOperation, TcpRelayError, TcpRelayResult, TcpSide, pool::Pool, queue,
};
use plumbd_netstack::{
    socket::{
        PollAt,
        tcp::{self, State},
    },
    wire::*,
};
use std::collections::VecDeque;
use std::result::Result;
use std::{
    io,
    sync::{
        Arc, LazyLock, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::Context,
    time::Duration,
};
use storage::{Counters, Storage};
use tokio::{sync::mpsc, time::Instant};
use window::Window;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

// Separate the sequence spaces of different four-tuples with a keyed
// digest. Reopening the same tuple advances the clock even after port reuse.
fn initial_sequence(flow: crate::packet::FlowKey) -> u32 {
    static KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
    static EPOCH: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    let mut hash = blake3::Hasher::new_keyed(&KEY);
    for addr in [flow.source, flow.destination] {
        match addr.ip() {
            std::net::IpAddr::V4(ip) => hash.update(&ip.octets()),
            std::net::IpAddr::V6(ip) => hash.update(&ip.octets()),
        };
        hash.update(&addr.port().to_be_bytes());
    }
    let mut prefix = [0; 4];
    prefix.copy_from_slice(&hash.finalize().as_bytes()[..4]);
    // 64 ns per tick, with TCP sequence number wraparound.
    u32::from_be_bytes(prefix).wrapping_add((EPOCH.elapsed().as_nanos() / 64) as u32)
}

#[derive(Clone, Copy)]
pub(crate) struct Link {
    pub mtu: usize,
    pub gso: bool,
    pub checksum_offload: bool,
    pub congestion_control: plumbd_core::TcpCongestionControl,
}

/// Keep the first chunk inline. Only additional chunks need a heap
/// allocation, which can be released when the connection enters TIME_WAIT.
struct SmallQueueInner<T> {
    head: Option<T>,
    tail: VecDeque<T>,
}

struct SmallQueue<T> {
    inner: Mutex<SmallQueueInner<T>>,
    non_empty: AtomicBool,
}

impl<T> SmallQueue<T> {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SmallQueueInner {
                head: None,
                tail: VecDeque::new(),
            }),
            non_empty: AtomicBool::new(false),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        !self.non_empty.load(Ordering::Acquire)
    }

    #[inline]
    fn push(&self, item: T) {
        let mut inner = self.inner.lock();
        if inner.head.is_none() {
            inner.head = Some(item);
        } else {
            inner.tail.push_back(item);
        }
        self.non_empty.store(true, Ordering::Release);
    }

    #[inline]
    fn pop(&self) -> Option<T> {
        if !self.non_empty.load(Ordering::Acquire) {
            return None;
        }
        let mut inner = self.inner.lock();
        let item = inner.head.take()?;
        inner.head = inner.tail.pop_front();
        if inner.head.is_none() {
            self.non_empty.store(false, Ordering::Release);
        }
        Some(item)
    }

    fn release_memory(&self) {
        let mut inner = self.inner.lock();
        if inner.head.is_none() && inner.tail.is_empty() {
            inner.tail = VecDeque::new();
            self.non_empty.store(false, Ordering::Release);
        }
    }
}

struct Shared {
    attachment: Mutex<Option<direct::Attachment>>,
    has_attachment: AtomicBool,
    incoming: SmallQueue<Bytes>,
    outgoing: SmallQueue<Bytes>,
    rx: Arc<Counters>,
    tx: Arc<Counters>,
    reader: AtomicWaker,
    writer: AtomicWaker,
    eof: AtomicBool,
    finish: AtomicBool,
    abort: AtomicBool,
    failure: OnceLock<Failure>,
    retired: AtomicBool,
    ready: FlowWake,
    pool: Pool,
}

#[derive(Clone, Copy)]
enum Failure {
    LocalAbort,
    Io(io::ErrorKind),
}

impl From<Failure> for io::Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::LocalAbort => {
                Self::new(io::ErrorKind::ConnectionAborted, CancelCause::Aborted)
            }
            Failure::Io(kind) => kind.into(),
        }
    }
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
        self.ready.schedule();
    }

    fn relay_error(&self) -> TcpRelayError {
        match self.failure.get() {
            Some(Failure::LocalAbort) => TcpRelayError::Cancelled(CancelCause::Aborted),
            None | Some(Failure::Io(io::ErrorKind::ConnectionAborted)) => {
                TcpSide::Unknown.error(TcpOperation::Unknown, io::ErrorKind::ConnectionAborted)
            }
            Some(&Failure::Io(kind)) => TcpSide::Client.error(TcpOperation::Unknown, kind),
        }
    }

    fn abort_stream(&self) {
        let _ = self
            .failure
            .set(Failure::Io(io::ErrorKind::ConnectionAborted));
    }
}

struct Host {
    now: plumbd_netstack::time::Instant,
    mtu: usize,
    local: IpAddress,
    flow: crate::packet::FlowKey,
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
            .map_or_else(|| initial_sequence(self.flow), |sequence| sequence.0 as u32)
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

enum Attachment {
    Handshaking,
    Stream,
    Direct(direct::Direct),
    DirectClosed,
}

impl Attachment {
    fn is_admitted(&self) -> bool {
        !matches!(self, Self::Handshaking)
    }

    fn is_handed_over(&self) -> bool {
        matches!(self, Self::Direct(_) | Self::DirectClosed)
    }

    fn is_direct_active(&self) -> bool {
        matches!(self, Self::Direct(_))
    }
}

pub(crate) struct Connection {
    socket: tcp::Socket<Storage>,
    shared: Arc<Shared>,
    attachment: Attachment,
    host: Host,
    checksum_offload: bool,
    epoch: Instant,
    started: bool,
    rx_window: Window,
    tx_window: Window,
    tx_wake_pending: bool,
    closed_normally: bool,
    pending_reply: Option<(IpRepr, TcpRepr<'static>)>,
}

pub(crate) enum Progress {
    Idle(Option<Instant>),
    Again,
    Blocked {
        bytes: usize,
        expiry: Option<Instant>,
    },
    /// The TCP socket closed normally, while an attached direct relay is still
    /// flushing staged payload or shutting down its peer.
    Retired,
    Closed,
}

#[derive(Clone, Copy)]
pub(crate) enum Emit<'a> {
    Send(&'a queue::Sender<Transmit>),
    Defer,
    Drop,
}

pub(crate) struct Turn {
    pub progress: Progress,
    /// Delivered once to the listener, proxy handler or dialer after the handshake.
    pub accepted: Option<Stream>,
    pub emitted: bool,
}

impl Connection {
    pub fn new(
        key: TcpKey,
        link: Link,
        ready: mpsc::UnboundedSender<FlowEvent>,
        generation: u64,
        pool: Pool,
        open: Open,
    ) -> io::Result<Self> {
        let flow = key.flow;
        let rx_counters = Counters::new(queue::INITIAL_BYTES);
        let tx_counters = Counters::new(queue::INITIAL_BYTES);
        let shared = Arc::new(Shared {
            attachment: Mutex::new(None),
            has_attachment: AtomicBool::new(false),
            incoming: SmallQueue::new(),
            outgoing: SmallQueue::new(),
            rx: rx_counters.clone(),
            tx: tx_counters.clone(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
            eof: AtomicBool::new(false),
            finish: AtomicBool::new(false),
            abort: AtomicBool::new(false),
            failure: OnceLock::new(),
            retired: AtomicBool::new(false),
            ready: FlowWake::new(FlowId::Tcp(key, generation), ready),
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
            flow,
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
        let epoch = Instant::now();
        Ok(Self {
            socket,
            shared,
            attachment: Attachment::Handshaking,
            host,
            checksum_offload: link.checksum_offload,
            epoch,
            started: false,
            rx_window: Window::new(epoch),
            tx_window: Window::new(epoch),
            tx_wake_pending: false,
            closed_normally: false,
            pending_reply: None,
        })
    }

    pub fn waker(&self) -> std::task::Waker {
        self.shared.clone().into()
    }

    pub fn wake(&self) {
        self.shared.wake();
    }

    pub fn handshake_expired(&self, now: Instant) -> bool {
        !self.attachment.is_admitted() && now >= self.epoch + HANDSHAKE_TIMEOUT
    }

    fn expiry_deadline(&self, now: Instant) -> Option<Instant> {
        let socket = self
            .socket
            .expiry_at()
            .map(|at| self.epoch + Duration::from_micros(at.total_micros().max(0) as u64));
        let handshake = (!self.attachment.is_admitted()).then_some(self.epoch + HANDSHAKE_TIMEOUT);
        match (socket, handshake) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
        .filter(|&at| at > now)
    }

    fn blocked_progress(&mut self, bytes: usize, now: Instant) -> Progress {
        // Keep draining buffered RX chunks into Stream while output stays
        // blocked or deferred so acknowledged data and EOF are never stalled
        // behind output pressure or TIME-WAIT retirement.
        if !self.attachment.is_handed_over() && self.socket.can_recv() {
            self.wake();
        }
        Progress::Blocked {
            bytes,
            expiry: self.expiry_deadline(now),
        }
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

    pub fn needs_retired_drain(&self) -> bool {
        self.socket.state() == State::Closed
            && self.closed_normally
            && (self.attachment.is_direct_active()
                || (!self.attachment.is_handed_over()
                    && self.shared.has_attachment.load(Ordering::Acquire)))
    }

    /// Abort an in-flight connection during forced teardown, releasing any
    /// attached direct relay and attempting to queue a single RST segment.
    pub fn abort_and_emit(
        &mut self,
        now: Instant,
        output: Option<&queue::Sender<Transmit>>,
        arena: &mut PacketArena,
    ) {
        let _ = self.shared.failure.set(Failure::LocalAbort);
        if let Attachment::Direct(direct) =
            std::mem::replace(&mut self.attachment, Attachment::DirectClosed)
        {
            direct.finish(Err(self.shared.relay_error()));
        }
        if matches!(
            self.socket.state(),
            State::Closed | State::Listen | State::TimeWait
        ) {
            return;
        }
        self.refresh(now);
        self.socket.abort();
        if let Some(output) = output {
            self.send_reset(output, arena);
        }
    }

    fn send_reset(&mut self, output: &queue::Sender<Transmit>, arena: &mut PacketArena) -> bool {
        debug_assert!(self.is_closed());
        let mut sent = false;
        let checksum_offload = self.checksum_offload;
        let _ = self.socket.dispatch_scattered(
            &mut self.host,
            |_, meta, (ip, repr), storage, range| {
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
        sent
    }

    pub fn reuse_sequence(&self, ip: &IpRepr, repr: &TcpRepr<'_>) -> Option<TcpSeqNumber> {
        let reusable = match &self.attachment {
            Attachment::Handshaking | Attachment::Direct(_) => false,
            Attachment::Stream => self.shared.eof.load(Ordering::Acquire),
            Attachment::DirectClosed => true,
        };
        if !reusable {
            return None;
        }
        self.socket.time_wait_reuse(ip, repr)
    }

    pub fn consume_ready(&self) {
        self.shared.ready.consume();
    }

    fn refresh(&mut self, now: Instant) {
        self.host.now = plumbd_netstack::time::Instant::from_micros(
            now.saturating_duration_since(self.epoch).as_micros() as i64,
        );
        let rtt = self.socket.smoothed_rtt().into();
        self.rx_window.update(now, rtt, &self.shared.rx);
        self.tx_wake_pending |= self.tx_window.update(now, rtt, &self.shared.tx);
    }

    pub fn input(
        &mut self,
        ip: &IpRepr,
        repr: &TcpRepr<'_>,
        now: Instant,
        emit: Emit<'_>,
        arena: &mut PacketArena,
    ) -> bool {
        self.refresh(now);
        if !self.socket.accepts(&mut self.host, ip, repr) {
            return false;
        }
        let previous = self.socket.state();
        let mut emitted = false;
        if let Some(reply) = self.socket.process(&mut self.host, ip, repr) {
            self.pending_reply = Some(reply);
            emitted = self.flush_reply(emit, arena).unwrap_or(false);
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
        if self.socket.state() == State::Closed {
            if repr.control == TcpControl::Rst && !self.closed_normally {
                let _ = self
                    .shared
                    .failure
                    .set(Failure::Io(io::ErrorKind::ConnectionReset));
            }
            self.pending_reply = None;
        }
        self.wake();
        emitted
    }

    // A newer immediate reply supersedes any deferred ACK. Keep it only
    // while the output queue can still become writable.
    fn flush_reply(
        &mut self,
        emit: Emit<'_>,
        arena: &mut PacketArena,
    ) -> Result<bool, (queue::Error, usize)> {
        let Some((ip, repr)) = self.pending_reply.take() else {
            return Ok(false);
        };
        let result = match emit {
            Emit::Send(output) => emit::emit(arena, output, ip.clone(), repr),
            Emit::Defer => Err((queue::Error::Full, 1)),
            Emit::Drop => return Ok(false),
        };
        if matches!(result, Err((queue::Error::Full, _))) {
            self.pending_reply = Some((ip, repr));
        }
        result.map(|()| true)
    }

    pub fn input_owned(
        &mut self,
        ip: &IpRepr,
        repr: &TcpRepr<'_>,
        source: Option<Bytes>,
        now: Instant,
        emit: Emit<'_>,
        arena: &mut PacketArena,
    ) -> bool {
        self.socket
            .receive_context(|storage| storage.as_rx_mut().source = source);
        let emitted = self.input(ip, repr, now, emit, arena);
        self.socket
            .receive_context(|storage| storage.as_rx_mut().source = None);
        emitted
    }

    fn drain_stream_rx(&mut self, limit: usize) {
        if !self.socket.can_recv() {
            return;
        }
        let shared = &self.shared;
        let _ = self.socket.recv_buffer(|buffer| {
            let rx = buffer.as_rx_mut();
            let mut count = 0;
            for _ in 0..limit {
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

    pub fn poll(
        &mut self,
        now: Instant,
        stopping: bool,
        contended: bool,
        emit: Emit<'_>,
        arena: &mut PacketArena,
    ) -> Turn {
        self.refresh(now);
        let aborted = self.shared.abort.load(Ordering::Acquire);
        let expired = self.handshake_expired(now) || self.socket.is_timed_out(self.host.now);
        if expired {
            let _ = self
                .shared
                .failure
                .set(Failure::Io(io::ErrorKind::TimedOut));
        }
        if aborted || (!self.attachment.is_admitted() && stopping) || expired {
            self.pending_reply = None;
            self.closed_normally = false;
            self.socket.abort();
        }
        if !self.attachment.is_handed_over()
            && self.shared.has_attachment.load(Ordering::Acquire)
            && let Some(attachment) = self.shared.attachment.lock().take()
        {
            self.shared.has_attachment.store(false, Ordering::Release);
            self.tx_wake_pending = false;
            let waker = std::task::Waker::from(self.shared.clone());
            self.attachment = Attachment::Direct(direct::Direct::new(attachment, waker));
        }
        if let Attachment::Direct(direct) = &mut self.attachment {
            let result = if self.socket.state() == State::Closed && !self.closed_normally {
                Err(self.shared.relay_error())
            } else {
                direct.poll(&mut self.socket, &self.shared)
            };
            if !matches!(result, Ok(false))
                && let Attachment::Direct(direct) =
                    std::mem::replace(&mut self.attachment, Attachment::DirectClosed)
            {
                if result.is_err() {
                    self.socket.abort();
                }
                direct.finish(result.map(|_| ()));
            }
        }
        let mut accepted = None;
        if !self.attachment.is_handed_over() {
            if matches!(self.socket.state(), State::Established | State::CloseWait) {
                if !self.attachment.is_admitted() {
                    self.attachment = Attachment::Stream;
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
            self.drain_stream_rx(32);
            if self.attachment.is_admitted()
                && !self.socket.may_recv()
                && (self.socket.state() != State::Closed || self.closed_normally)
            {
                self.shared.eof.store(true, Ordering::Release);
                self.shared.reader.wake();
            }
            let closed = self.socket.state() == State::Closed;
            if closed && !self.closed_normally {
                self.shared.abort_stream();
                self.shared.reader.wake();
            }
            if self.tx_wake_pending || closed {
                self.tx_wake_pending = false;
                self.shared.writer.wake();
            }
        }
        if self.socket.state() == State::Closed {
            self.pending_reply = None;
        }
        let checksum_offload = self.checksum_offload;
        const MAX_EMIT_BYTES_PER_TURN: usize = 256 * 1024;
        let mut emitted_bytes = 0usize;
        if expired {
            let emitted = matches!(emit, Emit::Send(output) if self.send_reset(output, arena));
            return Turn {
                progress: Progress::Closed,
                accepted,
                emitted,
            };
        }
        let mut emitted = match self.flush_reply(emit, arena) {
            Ok(sent) => sent,
            Err((error, bytes)) => {
                let progress = match error {
                    queue::Error::Full => {
                        self.socket.start_timeout(self.host.now);
                        self.blocked_progress(bytes, now)
                    }
                    queue::Error::Closed => Progress::Closed,
                };
                return Turn {
                    progress,
                    accepted,
                    emitted: false,
                };
            }
        };
        for _ in 0..32 {
            let mut sent = false;
            let mut seg_bytes = 0usize;
            let result = self.socket.dispatch_scattered(
                &mut self.host,
                |_, meta, (ip, repr), storage, range| {
                    // A missing route loses this segment. TCP can retransmit
                    // after the route returns without changing its endpoints.
                    let output = match emit {
                        Emit::Send(output) => output,
                        Emit::Defer => return Err((queue::Error::Full, 1)),
                        Emit::Drop => return Ok(()),
                    };
                    seg_bytes = range.len();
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
                        progress: self.blocked_progress(bytes, now),
                        accepted,
                        emitted,
                    };
                }
                Err((queue::Error::Closed, _)) => {
                    return Turn {
                        progress: Progress::Closed,
                        accepted,
                        emitted,
                    };
                }
                Ok(()) => {}
            }
            emitted |= sent;
            // During drain we can skip the TIME_WAIT interval once the final
            // ACK is queued and all received payload has drained to the stream.
            // Detach a normally retired socket into retired relay draining when
            // an active Direct relay still has staged payload or peer shutdown.
            if self.socket.state() == State::Closed {
                if !self.attachment.is_handed_over() {
                    if self.closed_normally {
                        self.drain_stream_rx(usize::MAX);
                        if self.attachment.is_admitted() {
                            self.shared.eof.store(true, Ordering::Release);
                            self.shared.reader.wake();
                        }
                    } else {
                        self.shared.abort_stream();
                        self.shared.reader.wake();
                    }
                    self.tx_wake_pending = false;
                    self.shared.writer.wake();
                }
                let progress = if self.closed_normally && self.attachment.is_direct_active() {
                    Progress::Retired
                } else {
                    Progress::Closed
                };
                return Turn {
                    progress,
                    accepted,
                    emitted,
                };
            }
            if stopping
                && self.socket.state() == State::TimeWait
                && !self.attachment.is_direct_active()
                && !self.socket.can_recv()
            {
                return Turn {
                    progress: Progress::Closed,
                    accepted,
                    emitted,
                };
            }
            if !sent {
                break;
            }
            emitted_bytes += seg_bytes;
            if contended && emitted_bytes >= MAX_EMIT_BYTES_PER_TURN {
                return Turn {
                    progress: Progress::Again,
                    accepted,
                    emitted,
                };
            }
        }
        if !self.attachment.is_handed_over()
            && (self.socket.can_recv() || !self.shared.outgoing.is_empty())
        {
            return Turn {
                progress: Progress::Again,
                accepted,
                emitted,
            };
        }
        if self.socket.state() == State::TimeWait
            && !self.attachment.is_direct_active()
            && !self.socket.can_recv()
            && self.shared.outgoing.is_empty()
        {
            // Release heap buffers while waiting out TIME_WAIT under high churn,
            // preserving any unread data still queued in `incoming` for `Stream`.
            self.socket
                .receive_context(|storage| storage.as_rx_mut().release_memory());
            self.socket
                .send_context(|storage| storage.as_tx_mut().release_memory());
            if self.shared.incoming.is_empty() {
                self.shared.incoming.release_memory();
            }
            self.shared.outgoing.release_memory();
        }
        let deadline = match self.socket.poll_at(&mut self.host) {
            PollAt::Now => {
                return Turn {
                    progress: Progress::Again,
                    accepted,
                    emitted,
                };
            }
            PollAt::Time(at) => {
                Some(self.epoch + Duration::from_micros(at.total_micros().max(0) as u64))
            }
            PollAt::Ingress => None,
        };
        let deadline = if !self.attachment.is_admitted() {
            Some(deadline.map_or(self.epoch + HANDSHAKE_TIMEOUT, |at| {
                at.min(self.epoch + HANDSHAKE_TIMEOUT)
            }))
        } else {
            deadline
        };
        Turn {
            progress: Progress::Idle(deadline),
            accepted,
            emitted,
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if !self.closed_normally {
            self.shared.abort_stream();
        }
        if let Attachment::Direct(direct) =
            std::mem::replace(&mut self.attachment, Attachment::DirectClosed)
        {
            direct.finish(Err(self.shared.relay_error()));
        }
        self.shared.retired.store(true, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
        if let Some(attachment) = self.shared.attachment.lock().take() {
            attachment.finish(Err(self.shared.relay_error()));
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
    let (ip, repr) = tcp::rst_reply(ip, repr);
    emit::emit(arena, output, ip, repr).map_err(|(error, _)| error)
}

#[cfg(test)]
mod tests;
