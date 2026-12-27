use crate::{
    IpMeta, TransportProtocol, storage,
    transmit::Transmit,
    udp,
    worker::{self, Shared},
};
use bytes::Bytes;
use plumbd_core::{
    CancelCause, Context as CoreContext, TcpCongestionControl, WorkGuard, pool, queue,
};
use plumbd_netstack::wire::TCP_HEADER_LEN;
use std::{
    future::poll_fn,
    io,
    num::NonZeroU16,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinSet};
use tracing::Instrument;

/// Owned frames can be forwarded in place. Local sockets can freeze them
/// into shared views without copying the payload.
#[derive(Debug)]
pub enum PacketData {
    Bytes(Bytes),
    Owned(pool::Lease),
    /// Exclusive storage supplied by a protocol implementation.
    Mutable(pool::PacketBuffer),
}

impl PacketData {
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Owned(buf) => buf.as_ref(),
            Self::Mutable(buf) => buf.as_ref(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn as_bytes(&self) -> Option<&Bytes> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            Self::Owned(_) | Self::Mutable(_) => None,
        }
    }

    /// Let local sockets retain payload slices without copying the packet.
    #[inline]
    pub(crate) fn prepare_for_socket(&mut self, meta: &IpMeta) {
        debug_assert!(!meta.is_fragment());
        if matches!(self, Self::Bytes(_)) {
            return;
        }
        if meta.transport() == Some(TransportProtocol::Tcp) {
            // TCP options can only reduce the payload. Avoid allocating a
            // shared owner when even this upper bound is too small to retain.
            let max_payload = meta.ip.payload_len().saturating_sub(TCP_HEADER_LEN);
            if max_payload < storage::min_tcp_view_len(self.len()) {
                return;
            }
        }
        let owned = std::mem::replace(self, Self::Bytes(Bytes::new()));
        *self = Self::Bytes(owned.into_bytes());
    }

    #[inline]
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Owned(buf) => Bytes::from_owner(buf),
            Self::Mutable(buf) => buf.into_inner().freeze(),
        }
    }

    #[inline]
    pub fn allocation_size(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Owned(buf) => buf.capacity(),
            Self::Mutable(buf) => buf.capacity(),
        }
    }
}

impl From<Bytes> for PacketData {
    #[inline]
    fn from(bytes: Bytes) -> Self {
        Self::Bytes(bytes)
    }
}

impl From<pool::Lease> for PacketData {
    #[inline]
    fn from(buf: pool::Lease) -> Self {
        Self::Owned(buf)
    }
}

impl AsRef<[u8]> for PacketData {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Default idle lifetime for IP UDP flows when unspecified.
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Execution context passed into an IP inbound runner.
#[derive(Clone)]
pub(crate) struct IpContext {
    /// Cancels when graceful drain begins (stop admitting new flows, close UDP,
    /// drain active TCP).
    pub admission: CoreContext,
    /// Cancels on abort or drain timeout; tracks spawned session tasks.
    pub work: CoreContext,
    pub ingress: crate::stack::Ingress,
    pub udp_idle_timeout: Duration,
    pub congestion_control: TcpCongestionControl,
}

/// A queue has one receive owner. Implementations preserve packet boundaries
/// and register the supplied waker on `Poll::Pending`.
pub trait PacketReceive: Send {
    /// Upper bound for one turn before the worker checks other events.
    const BATCH_SIZE: usize = 32;

    /// Append ready frames up to the packet or byte budget. On error the
    /// caller still processes all frames appended before the failing read.
    fn poll_frames(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
        out: &mut Vec<Received>,
    ) -> Poll<io::Result<()>>;
}

/// Devices that read one frame per operation share the bounded read loop.
pub trait SinglePacketReceive: Send {
    /// Transfer a frame's backing storage, preserving offload metadata when available.
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>>;
}

impl<R: SinglePacketReceive> PacketReceive for R {
    fn poll_frames(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
        out: &mut Vec<Received>,
    ) -> Poll<io::Result<()>> {
        let mut bytes = 0;
        for i in 0..Self::BATCH_SIZE {
            match self.poll_frame(cx, buffer) {
                Poll::Ready(frame) => {
                    let frame = frame?;
                    bytes += frame.as_slice().len();
                    out.push(frame);
                    if bytes >= 256 * 1024 {
                        break;
                    }
                }
                Poll::Pending if i == 0 => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
pub struct ReceiveBuffer {
    pool: pool::Pool,
    lease: Option<pool::Lease>,
}

impl ReceiveBuffer {
    pub(crate) fn new(pool: pool::Pool) -> Self {
        Self { pool, lease: None }
    }

    /// Reuse the current allocation across reads, including readiness retries.
    pub fn prepare(&mut self, length: usize) -> &mut [u8] {
        if self
            .lease
            .as_ref()
            .is_some_and(|lease| lease.as_ref().len() < length)
        {
            self.lease = None;
        }
        let lease = self.lease.get_or_insert_with(|| self.pool.acquire(length));
        &mut lease.as_mut()[..length]
    }

    pub(crate) fn clear(&mut self) {
        self.lease = None;
    }

    /// Compact small frames so an entire maximum-size RX block is not
    /// pinned by each small packet queued downstream.
    pub fn publish(&mut self, range: std::ops::Range<usize>) -> pool::Lease {
        #[expect(
            clippy::expect_used,
            reason = "publish follows a successful read into prepare"
        )]
        let mut lease = self.lease.take().expect("receive lease");
        if range.len() < lease.capacity() / 4 {
            let mut compact = self.pool.acquire(range.len());
            compact.as_mut().copy_from_slice(&lease.as_ref()[range]);
            self.lease = Some(lease);
            compact
        } else {
            lease.retain_range(range);
            lease
        }
    }
}

/// Offload assertions are accepted only from the device implementation. Ordinary
/// packet readers leave offload metadata unset and receive full validation.
pub struct Received {
    pub data: PacketData,
    /// Retained backing allocation, including capacity outside this view.
    pub allocation_size: usize,
    pub checksum_verified: bool,
    /// TCP payload size per segment before receive coalescing.
    pub tcp_segment_size: Option<NonZeroU16>,
    /// UDP L4 segmentation, never IP fragmentation. Each slice is one datagram.
    pub udp_segment_size: Option<NonZeroU16>,
    /// If supplied, this must describe the IP header in `data`.
    pub ip: Option<crate::packet::IpMeta>,
}

impl Received {
    pub fn new(bytes: Bytes, allocation_size: usize) -> Self {
        Self::from_data(PacketData::Bytes(bytes), allocation_size)
    }

    pub fn from_data(data: PacketData, allocation_size: usize) -> Self {
        debug_assert!(allocation_size >= data.allocation_size());
        Self {
            data,
            allocation_size,
            checksum_verified: false,
            tcp_segment_size: None,
            udp_segment_size: None,
            ip: None,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.data.as_slice()
    }

    #[inline]
    pub fn as_bytes(&self) -> Option<&Bytes> {
        self.data.as_bytes()
    }

    #[inline]
    pub fn into_bytes(self) -> Bytes {
        self.data.into_bytes()
    }
}

/// Header lengths and segmentation size for TCP transmit offload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpOffload {
    pub ip_header_len: u8,
    pub tcp_header_len: u8,
    pub is_ipv6: bool,
    pub segment_size: Option<NonZeroU16>,
}

/// A queue has one transmit owner, independent of its receive owner.
pub trait PacketSend: Send {
    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;

    /// Flush device-generated traffic before waiting for more IP packets.
    /// Devices that can generate traffic independently (e.g. handshake replies)
    /// must also arrange to wake this task when new traffic arrives.
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn tcp_checksum(&self) -> bool {
        false
    }

    fn tcp_gso(&self) -> bool {
        false
    }

    fn udp_checksum(&self) -> bool {
        false
    }

    fn udp_gso(&self) -> bool {
        false
    }

    /// Assemble scatter/gather output when the device can move whole
    /// packets in batches but cannot write vectors directly.
    fn batch_packet_vectors(&self) -> bool {
        false
    }

    fn send_udp_segments(
        &mut self,
        _header: &[u8],
        _payload: &[Bytes],
        _segment_size: u16,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }

    fn send_tcp_segments(
        &mut self,
        _header: &[u8],
        _payload: &[Bytes],
        _offload: TcpOffload,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }

    fn send_packets(
        &mut self,
        packets: &mut Vec<PacketData>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            for (index, packet) in packets.drain(..).enumerate() {
                let slice = packet.as_slice();
                let len = poll_fn(|cx| self.poll_send(cx, slice)).await?;
                if len != slice.len() {
                    return Err(io::Error::other("partial IP packet write"));
                }
                if (index + 1).is_multiple_of(64) {
                    tokio::task::yield_now().await;
                }
            }
            Ok(())
        }
    }

    fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let total = header.len()
                + payload
                    .iter()
                    .map(|part| part.as_ref().len())
                    .sum::<usize>();
            let mut packet = Vec::with_capacity(total);
            packet.extend_from_slice(header);
            for part in payload {
                packet.extend_from_slice(part.as_ref());
            }
            let len = poll_fn(|cx| self.poll_send(cx, &packet)).await?;
            if len != packet.len() {
                return Err(io::Error::other("partial IP packet write"));
            }
            Ok(())
        }
    }
}

#[derive(Default)]
struct WorkerRuntimes {
    runtimes: Vec<tokio::runtime::Runtime>,
}

impl WorkerRuntimes {
    fn spawn<F>(
        &mut self,
        workers: &mut JoinSet<io::Result<()>>,
        id: usize,
        dedicated: bool,
        work: F,
    ) -> io::Result<()>
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        if dedicated {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name(format!("ip-queue-{id}"))
                .enable_all()
                .build()?;
            workers.spawn_on(work, runtime.handle());
            self.runtimes.push(runtime);
            return Ok(());
        }
        workers.spawn(work);
        Ok(())
    }
}

impl Drop for WorkerRuntimes {
    fn drop(&mut self) {
        for runtime in self.runtimes.drain(..) {
            runtime.shutdown_background();
        }
    }
}

// JoinSet aborts asynchronously on drop. Keep the task and guard in one
// argument so the device drops first even if the task is never polled.
async fn tracked<F: Future>((task, _guard): (F, WorkGuard)) -> F::Output {
    task.await
}

pub fn validate_runtime_params(
    mtu: usize,
    udp_idle_timeout: Duration,
    queue_count: usize,
) -> Result<(), &'static str> {
    if !(1280..=65535).contains(&mtu) {
        return Err("IP MTU must be between 1280 and 65535");
    }
    if udp_idle_timeout.is_zero() {
        return Err("UDP idle timeout must be positive");
    }
    if queue_count == 0 {
        return Err("An IP interface needs at least one queue");
    }
    Ok(())
}

pub(crate) async fn run_workers<R, W, Q>(
    queues: Vec<Q>,
    mtu: usize,
    context: IpContext,
    dedicated: bool,
    inputs: Vec<crate::stack::Inputs>,
) -> io::Result<()>
where
    R: PacketReceive + 'static,
    W: PacketSend + 'static,
    Q: FnOnce() -> io::Result<(R, W)> + Send + 'static,
{
    // Isolate local failures to this IP inbound's child context.
    let (local_work, local_cancel) = context.work.child();
    let _local_cancel_on_drop = local_cancel.clone().cancel_on_drop(CancelCause::Cancelled);
    let local_context = IpContext {
        work: local_work.clone(),
        ..context
    };

    let (stop_ctx, stop_cancel) = CoreContext::root();
    let (drained, mut drains) = mpsc::unbounded_channel();
    let reassembly = crate::packet::ReassemblyLimits::default();
    let shared = Arc::new(Shared {
        udp_scope: Default::default(),
        drained,
        fragments: crate::fragments::Routes::new(queues.len(), reassembly.clone()),
        reassembly,
        limits: worker::FlowLimits::for_workers(queues.len()),
        stop: stop_ctx,
    });
    let encoder = udp::Encoder::new(mtu, queues.len());
    let mut workers: JoinSet<io::Result<()>> = JoinSet::new();
    let mut runtimes = WorkerRuntimes::default();
    let count = queues.len();

    for (id, (open, crate::stack::Inputs { inbox, packets })) in
        queues.into_iter().zip(inputs).enumerate()
    {
        let (Ok(worker_guard), Ok(tx_guard)) = (local_work.track(), local_work.track()) else {
            break;
        };
        let output = local_context.ingress.output(id);
        let state = shared.clone();
        let worker_ctx = local_context.clone();
        let congestion_control = local_context.congestion_control;
        let encoder = encoder.clone();
        let work = async move {
            let (read, write) = open()?;
            let gso = write.tcp_gso();
            let checksum_offload = write.tcp_checksum() || gso;
            let dispatch_fut = worker::dispatch(
                id,
                read,
                inbox,
                state,
                crate::tcp::Link {
                    mtu,
                    gso,
                    checksum_offload,
                    congestion_control,
                },
                worker_ctx,
                output,
            );
            // Spawn transmit as its own task even on dedicated single-thread
            // runtimes so TX wakeups never re-poll `dispatch`'s select loop.
            // Dropping the set aborts TX if dispatch fails or is cancelled.
            let mut tx = JoinSet::new();
            tx.spawn(tracked((transmit(id, write, packets, encoder), tx_guard)));
            let sent = async {
                tx.join_next()
                    .await
                    .ok_or_else(|| io::Error::other("missing IP transmitter"))?
                    .map_err(io::Error::other)?
            };
            tokio::try_join!(dispatch_fut, sent)?;
            Ok(())
        }
        .in_current_span();
        runtimes.spawn(&mut workers, id, dedicated, tracked((work, worker_guard)))?;
    }

    let drained = local_context.ingress.drained.clone();
    drop(local_context);
    let result = async {
        let mut remaining = count;
        // An idle interface may still carry packets for another worker's socket.
        let all_drained = drained.wait();
        tokio::pin!(all_drained);
        loop {
            tokio::select! {
                biased;
                _ = local_work.cancelled() => return Ok(()),
                Some(_) = drains.recv(), if remaining > 0 => remaining -= 1,
                _ = &mut all_drained, if remaining == 0 => break,
                () = shared.fragments.expire() => {},
                result = workers.join_next() => {
                    match result {
                        Some(Ok(Ok(()))) => {
                            return Err(io::Error::other("IP worker stopped before shutdown"));
                        }
                        Some(Ok(Err(error))) => return Err(error),
                        Some(Err(join_err)) => {
                            return Err(io::Error::other(format!("IP worker panicked: {join_err}")));
                        }
                        None => return Err(io::Error::other("IP has no workers")),
                    }
                }
            }
        }
        shared.udp_scope.close();
        stop_cancel.cancel();
        loop {
            let result = tokio::select! {
                biased;
                _ = local_work.cancelled() => return Ok(()),
                result = workers.join_next() => result,
            };
            match result {
                Some(Ok(res)) => res?,
                Some(Err(join_err)) => {
                    return Err(io::Error::other(format!("IP worker panicked: {join_err}")));
                }
                None => break,
            }
        }
        Ok(())
    }
    .await;

    shared.udp_scope.close();
    stop_cancel.cancel();
    // Give workers a bounded OS I/O flush window to emit RST segments for any
    // aborted TCP flows before forcefully aborting wedged device tasks.
    let _ = tokio::time::timeout(Duration::from_millis(200), async {
        while workers.join_next().await.is_some() {}
    })
    .await;
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    if result.is_err() || local_work.is_cancelled() {
        local_cancel.cancel_with(CancelCause::Aborted);
    }
    local_work.wait().await;
    drop(runtimes);
    result
}

const TX_BATCH: usize = 64;

/// Plain packets can move as a group. Flush them before a vectored or
/// offloaded write to preserve packet order across representation changes.
struct Transmitter<W> {
    device: W,
    pool: pool::Pool,
    packets: Vec<PacketData>,
    sent_packets: u64,
    sent_bytes: u64,
}

impl<W: PacketSend> Transmitter<W> {
    async fn flush(&mut self) -> io::Result<()> {
        if self.packets.is_empty() {
            return Ok(());
        }
        self.sent_packets += self.packets.len() as u64;
        self.sent_bytes += self.packets.iter().map(|p| p.len() as u64).sum::<u64>();
        self.device.send_packets(&mut self.packets).await?;
        self.packets.clear();
        Ok(())
    }

    async fn push(&mut self, packet: PacketData) -> io::Result<()> {
        self.packets.push(packet);
        if self.packets.len() == TX_BATCH {
            self.flush().await?;
        }
        Ok(())
    }

    async fn vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> io::Result<()> {
        let total = header.len()
            + payload
                .iter()
                .map(|part| part.as_ref().len())
                .sum::<usize>();
        if self.device.batch_packet_vectors() {
            let mut packet = self.pool.acquire(total);
            let mut dst = packet.as_mut();
            for bytes in std::iter::once(header).chain(payload.iter().map(AsRef::as_ref)) {
                let (head, rest) = dst.split_at_mut(bytes.len());
                head.copy_from_slice(bytes);
                dst = rest;
            }
            return self.push(packet.into()).await;
        }
        self.flush().await?;
        self.device.send_packet_vectors(header, payload).await?;
        self.sent_packets += 1;
        self.sent_bytes += total as u64;
        Ok(())
    }

    async fn datagrams(
        &mut self,
        encoder: &udp::Encoder,
        source: std::net::SocketAddr,
        destination: std::net::SocketAddr,
        mut payload: &[Bytes],
    ) -> io::Result<()> {
        let gso = self.device.udp_gso();
        let checksum = self.device.udp_checksum() || gso;
        let max_total = udp::max_payload(source);
        let mut frames = 0;
        while let Some((first, rest)) = payload.split_first() {
            let size = first.len();
            if checksum && size > 0 && encoder.can_offload(source, destination, size) {
                let mut count = 1;
                let mut total = size;
                if gso {
                    for next in rest.iter().take(TX_BATCH - 1) {
                        if next.is_empty() || next.len() > size || total + next.len() > max_total {
                            break;
                        }
                        total += next.len();
                        count += 1;
                        if next.len() < size {
                            break;
                        }
                    }
                }
                #[expect(
                    clippy::expect_used,
                    reason = "can_offload and the aggregate size limit validate this header"
                )]
                let header = encoder
                    .header(source, destination, size, total)
                    .expect("validated UDP aggregate");
                let head = header.as_slice();
                self.flush().await?;
                self.device
                    .send_udp_segments(head, &payload[..count], size as u16)
                    .await?;
                self.sent_packets += count as u64;
                self.sent_bytes += (head.len() * count + total) as u64;
                payload = &payload[count..];
                frames += count;
            } else {
                if let Some(parts) = encoder.frames(source, destination, first) {
                    let guard = if let Some(lock) = encoder.ipv4_write_lock(&parts) {
                        self.flush().await?;
                        Some(lock.lock().await)
                    } else {
                        None
                    };
                    for (header, body) in parts {
                        self.vectors(header.as_slice(), &[body]).await?;
                        frames += 1;
                    }
                    if guard.is_some() {
                        self.flush().await?;
                    }
                }
                payload = rest;
            }
            if frames >= TX_BATCH {
                tokio::task::yield_now().await;
                frames = 0;
            }
        }
        Ok(())
    }
}

async fn transmit<W: PacketSend>(
    id: usize,
    device: W,
    mut input: queue::Receiver<Transmit>,
    encoder: udp::Encoder,
) -> io::Result<()> {
    let mut items = Vec::with_capacity(TX_BATCH);
    let mut tx = Transmitter {
        device,
        pool: pool::Pool::shared(),
        packets: Vec::with_capacity(TX_BATCH),
        sent_packets: 0,
        sent_bytes: 0,
    };
    loop {
        let count = poll_fn(|cx| {
            std::task::ready!(tx.device.poll_flush(cx))?;
            input
                .poll_recv_many(cx, &mut items, TX_BATCH)
                .map(Ok::<_, io::Error>)
        })
        .await?;
        if count == 0 {
            // A final reply can race the last IP sender dropping.
            poll_fn(|cx| tx.device.poll_flush(cx)).await?;
            break;
        }
        for item in items.drain(..) {
            match item {
                Transmit::Packet(packet) | Transmit::Forwarded { packet, .. } => {
                    tx.push(packet).await?
                }
                Transmit::PacketVectors { packet, payload } => {
                    tx.vectors(&packet, &payload).await?
                }
                Transmit::TcpOffload {
                    packet,
                    payload,
                    offload,
                } => {
                    tx.flush().await?;
                    tx.device
                        .send_tcp_segments(&packet, &payload, offload)
                        .await?;
                    tx.sent_packets += 1;
                    tx.sent_bytes +=
                        packet.len() as u64 + payload.iter().map(|p| p.len() as u64).sum::<u64>();
                }
                Transmit::Datagrams {
                    source,
                    destination,
                    payload,
                } => {
                    tx.datagrams(&encoder, source, destination, &payload)
                        .await?
                }
            }
        }
        tx.flush().await?;
        if count == TX_BATCH {
            tokio::task::yield_now().await;
        }
    }
    tracing::debug!(
        queue = id,
        sent_packets = tx.sent_packets,
        sent_bytes = tx.sent_bytes,
        "IP transmit worker stopped"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Decoder;
    use std::net::SocketAddr;
    use tokio::time::Instant;

    #[tokio::test]
    async fn batch_reports_an_error_without_losing_earlier_frames() {
        struct ShortRead(bool);
        impl SinglePacketReceive for ShortRead {
            fn poll_frame(
                &mut self,
                _: &mut Context<'_>,
                _: &mut ReceiveBuffer,
            ) -> Poll<io::Result<Received>> {
                if std::mem::take(&mut self.0) {
                    Poll::Ready(Ok(Received::new(Bytes::from_static(b"first"), 5)))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                }
            }
        }
        let mut reader = ShortRead(true);
        let mut buffer = ReceiveBuffer::default();
        let mut frames = Vec::new();
        let error = poll_fn(|cx| reader.poll_frames(cx, &mut buffer, &mut frames))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].as_slice(), b"first");
    }

    struct Sink(mpsc::Sender<Vec<u8>>);
    impl PacketSend for Sink {
        fn poll_send(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            self.0.try_send(bytes.to_vec()).unwrap();
            Poll::Ready(Ok(bytes.len()))
        }
    }

    #[tokio::test]
    async fn udp_replies_share_packetization_and_preserve_complete_datagrams() {
        let source: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let destination = "192.0.2.2:12345".parse().unwrap();
        let (output0, packets0) = queue::channel(1, Transmit::size);
        let (output1, packets1) = queue::channel(1, Transmit::size);
        let (sink, mut received) = mpsc::channel(16);
        let encoder = udp::Encoder::new(1280, 2);
        let writer0 = transmit(0, Sink(sink.clone()), packets0, encoder.clone());
        let writer1 = transmit(1, Sink(sink), packets1, encoder);
        let producer = async {
            for (port, output) in [(443, output0), (8443, output1)] {
                let source = SocketAddr::new(source.ip(), port);
                output
                    .send(Transmit::Datagrams {
                        source,
                        destination,
                        payload: vec![
                            Bytes::new(),
                            vec![7; 2500].into(),
                            vec![3; 17].into(),
                            vec![9; 2500].into(),
                        ],
                    })
                    .await
                    .unwrap();
            }
        };
        let (result0, result1, _) = tokio::join!(writer0, writer1, producer);
        result0.unwrap();
        result1.unwrap();
        let mut ids = std::collections::HashSet::new();
        let mut decoder = Decoder::default();
        let mut complete = Vec::new();
        while let Ok(packet) = received.try_recv() {
            let header = plumbd_netstack::wire::Ipv4Packet::new_checked(&packet).unwrap();
            if header.frag_offset() == 0 && header.more_frags() {
                assert!(ids.insert(header.ident()));
            }
            if let Some(packet) = decoder.decode(&packet, Instant::now()) {
                complete.push(packet.into_owned());
            }
        }
        assert_eq!(complete.len(), 8);
        for port in [443, 8443] {
            let payloads: Vec<_> = complete
                .iter()
                .map(|packet| packet.udp().unwrap())
                .filter(|(flow, _)| flow.source.port() == port)
                .map(|(_, payload)| payload.to_vec())
                .collect();
            assert_eq!(
                payloads,
                [vec![], vec![7; 2500], vec![3; 17], vec![9; 2500]]
            );
        }
    }

    #[tokio::test]
    async fn concurrent_writers_keep_ipv4_fragments_together() {
        // Yield between every device write, including the middle of a datagram.
        struct SlowSink(mpsc::Sender<Vec<u8>>);
        impl PacketSend for SlowSink {
            fn poll_send(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                unreachable!()
            }
            async fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
                &mut self,
                header: &[u8],
                _: &[T],
            ) -> io::Result<()> {
                self.0.send(header.to_vec()).await.unwrap();
                Ok(())
            }
        }

        let encoder = udp::Encoder::new(1280, 2);
        let (sink, mut rx) = mpsc::channel(1);
        let writer = |index, port| {
            let (output, packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
            output
                .try_send(Transmit::Datagrams {
                    source: SocketAddr::from(([198, 51, 100, 1], port)),
                    destination: SocketAddr::from(([192, 0, 2, 2], 12345)),
                    payload: vec![vec![7; 4000].into()],
                })
                .unwrap();
            transmit(index, SlowSink(sink.clone()), packets, encoder.clone())
        };
        let (a, b) = (writer(0, 443), writer(1, 8443));
        drop(sink);
        let collect = async {
            let mut ids = Vec::new();
            while let Some(header) = rx.recv().await {
                ids.push(plumbd_netstack::wire::Ipv4Packet::new_unchecked(header).ident());
            }
            ids
        };
        let (a, b, mut ids) = tokio::join!(a, b, collect);
        a.unwrap();
        b.unwrap();
        assert_eq!(ids.len(), 8);
        ids.dedup();
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn published_views_exclude_device_headers_and_retain_their_allocation_charge() {
        let mut buffer = ReceiveBuffer::default();
        buffer.prepare(65585)[10..1034].fill(3);
        let compact = buffer.publish(10..1034);
        assert_eq!(compact.capacity(), 1024);
        buffer.prepare(65585)[10..30010].fill(4);
        let large = buffer.publish(10..30010);
        assert_eq!(large.capacity(), 65600);
        assert_eq!(large.as_ref(), &[4; 30000]);
        assert_eq!(compact.as_ref(), &[3; 1024]);
    }

    #[tokio::test]
    async fn udp_offload_supports_single_checksum_and_shorter_gso_tail() {
        struct OffloadSink {
            gso: bool,
            calls: mpsc::UnboundedSender<(usize, Vec<usize>, u16)>,
        }
        impl PacketSend for OffloadSink {
            fn poll_send(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(bytes.len()))
            }
            fn udp_checksum(&self) -> bool {
                true
            }
            fn udp_gso(&self) -> bool {
                self.gso
            }
            async fn send_udp_segments(
                &mut self,
                header: &[u8],
                payload: &[Bytes],
                segment_size: u16,
            ) -> io::Result<()> {
                let lens = payload.iter().map(Bytes::len).collect();
                self.calls.send((header.len(), lens, segment_size)).unwrap();
                Ok(())
            }
        }

        let source: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let destination: SocketAddr = "192.0.2.2:12345".parse().unwrap();
        let encoder = udp::Encoder::new(1500, 1);

        let (output, rx) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let (tx_calls, mut calls) = mpsc::unbounded_channel();
        let writer = transmit(
            0,
            OffloadSink {
                gso: false,
                calls: tx_calls,
            },
            rx,
            encoder.clone(),
        );
        output
            .send(Transmit::Datagrams {
                source,
                destination,
                payload: vec![vec![1; 200].into(), vec![2; 200].into()],
            })
            .await
            .unwrap();
        drop(output);
        writer.await.unwrap();
        assert_eq!(calls.try_recv().unwrap(), (28, vec![200], 200));
        assert_eq!(calls.try_recv().unwrap(), (28, vec![200], 200));
        assert!(calls.try_recv().is_err());

        let (output, rx) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let (tx_calls, mut calls) = mpsc::unbounded_channel();
        let writer = transmit(
            0,
            OffloadSink {
                gso: true,
                calls: tx_calls,
            },
            rx,
            encoder,
        );
        output
            .send(Transmit::Datagrams {
                source,
                destination,
                payload: vec![
                    vec![1; 1000].into(),
                    vec![2; 1000].into(),
                    vec![3; 400].into(),
                    vec![4; 1000].into(),
                ],
            })
            .await
            .unwrap();
        drop(output);
        writer.await.unwrap();
        assert_eq!(calls.try_recv().unwrap(), (28, vec![1000, 1000, 400], 1000));
        assert_eq!(calls.try_recv().unwrap(), (28, vec![1000], 1000));
        assert!(calls.try_recv().is_err());
    }
}
