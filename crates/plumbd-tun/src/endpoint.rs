use crate::{
    Result, TunError,
    transmit::Transmit,
    udp,
    worker::{self, Shared},
};
use ahash::RandomState;
use bytes::Bytes;
use plumbd_core::{
    BoxFuture, CancelCause, Context as CoreContext, InboundHandler, TunCongestionControl, pool,
    queue,
};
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

/// Default idle lifetime for TUN UDP flows when unspecified.
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Execution context passed into a TUN inbound runner.
#[derive(Clone)]
pub struct TunContext {
    /// Cancels when graceful drain begins (stop admitting new flows, close UDP,
    /// drain active TCP).
    pub admission: CoreContext,
    /// Cancels on abort or drain timeout; tracks spawned session tasks.
    pub work: CoreContext,
    pub handler: Arc<dyn InboundHandler>,
    pub udp_idle_timeout: Duration,
    pub congestion_control: TunCongestionControl,
}

/// A queue has one receive owner. Implementations preserve packet boundaries
/// and register the supplied waker on `Poll::Pending`.
pub trait PacketReceive: Send {
    /// Transfer a frame's backing storage, preserving offload metadata when available.
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>>;
}

#[derive(Default)]
pub struct ReceiveBuffer {
    #[cfg(any(unix, test))]
    pub(crate) pool: pool::Pool,
    pub(crate) lease: Option<pool::Lease>,
}

impl ReceiveBuffer {
    pub(crate) fn clear(&mut self) {
        self.lease = None;
    }

    #[cfg(any(unix, test))]
    pub(crate) fn publish_range(&mut self, range: std::ops::Range<usize>) -> (Bytes, usize) {
        #[expect(
            clippy::expect_used,
            reason = "receive paths install lease before publishing a completed receive"
        )]
        let lease = self.lease.take().expect("receive lease");
        debug_assert!(range.start <= range.end && range.end <= lease.as_ref().len());

        let payload_len = range.end - range.start;
        let allocation_size = lease.capacity();
        let compact = if allocation_size > 65536 {
            payload_len < allocation_size / 4
        } else {
            payload_len <= allocation_size / 2
        };
        if compact {
            let bytes = self.pool.copy(&lease.as_ref()[range]);
            self.lease = Some(lease);
            let compacted_size = if payload_len == 0 {
                0
            } else {
                payload_len.max(256).next_power_of_two()
            };
            (bytes, compacted_size)
        } else {
            let bytes = lease.freeze(range.end);
            let bytes = if range.start == 0 {
                bytes
            } else {
                bytes.slice(range.start..range.end)
            };
            (bytes, allocation_size)
        }
    }
}

/// Offload assertions are accepted only from the device implementation. Ordinary
/// packet readers leave both metadata fields unset and receive full validation.
pub struct Received {
    pub bytes: Bytes,
    /// Retained backing allocation, including capacity outside this view.
    pub allocation_size: usize,
    pub checksum_verified: bool,
    /// UDP L4 segmentation, never IP fragmentation. Each slice is one datagram.
    pub udp_segment_size: Option<NonZeroU16>,
    pub(crate) ip: Option<crate::packet::IpMeta>,
}

impl Received {
    pub fn new(bytes: Bytes, allocation_size: usize) -> Self {
        Self {
            bytes,
            allocation_size,
            checksum_verified: false,
            udp_segment_size: None,
            ip: None,
        }
    }
}

/// Precomputed header geometry for TCP checksum and GSO offload so the Linux
/// transmitter does not re-parse emitted IP/TCP headers per frame.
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
                return Err(io::Error::other("partial TUN packet write"));
            }
            Ok(())
        }
    }
}

/// Monomorphized custom TUN queue runner for embedded harnesses and rootless tests.
pub struct CustomTun {
    name: String,
    udp_idle_timeout: Option<Duration>,
    congestion_control: plumbd_core::TunCongestionControl,
    runner: Box<dyn FnOnce(TunContext) -> BoxFuture<'static, Result<()>> + Send>,
}

impl CustomTun {
    pub fn new<R, W>(
        name: impl Into<String>,
        mtu: u16,
        udp_idle_timeout: Option<Duration>,
        queues: Vec<(R, W)>,
    ) -> Result<Self>
    where
        R: PacketReceive + 'static,
        W: PacketSend + 'static,
    {
        let mtu_usize = usize::from(mtu);
        crate::validate_runtime_params(
            mtu_usize,
            udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT),
            queues.len(),
        )?;
        Ok(Self {
            name: name.into(),
            udp_idle_timeout,
            congestion_control: plumbd_core::TunCongestionControl::default(),
            runner: Box::new(move |context| Box::pin(run(queues, mtu_usize, context))),
        })
    }

    pub fn with_congestion_control(
        mut self,
        congestion_control: plumbd_core::TunCongestionControl,
    ) -> Self {
        self.congestion_control = congestion_control;
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn udp_idle_timeout(&self) -> Option<Duration> {
        self.udp_idle_timeout
    }

    pub fn congestion_control(&self) -> plumbd_core::TunCongestionControl {
        self.congestion_control
    }

    pub fn into_future(self, context: TunContext) -> BoxFuture<'static, Result<()>> {
        (self.runner)(context)
    }
}

#[derive(Default)]
struct WorkerRuntimes {
    #[cfg(target_os = "linux")]
    runtimes: Vec<tokio::runtime::Runtime>,
}

impl WorkerRuntimes {
    fn spawn<F>(
        &mut self,
        workers: &mut JoinSet<Result<()>>,
        id: usize,
        dedicated: bool,
        work: F,
    ) -> Result<()>
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        #[cfg(target_os = "linux")]
        if dedicated {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name(format!("tun-queue-{id}"))
                .enable_all()
                .build()?;
            workers.spawn_on(work, runtime.handle());
            self.runtimes.push(runtime);
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (id, dedicated);
        workers.spawn(work);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for WorkerRuntimes {
    fn drop(&mut self) {
        for runtime in self.runtimes.drain(..) {
            runtime.shutdown_background();
        }
    }
}

/// Own queue workers until TCP drains or cancellation stops device I/O.
/// Queue membership stays fixed so established flow ownership cannot migrate.
pub async fn run<R: PacketReceive + 'static, W: PacketSend + 'static>(
    queues: Vec<(R, W)>,
    mtu: usize,
    context: TunContext,
) -> Result<()> {
    run_workers(
        queues.into_iter().map(|queue| move || Ok(queue)).collect(),
        mtu,
        context,
        false,
    )
    .await
}

/// Open each queue inside its owning runtime so its readiness driver and native
/// connections stay on that worker. Portable callers can use the current runtime.
pub(crate) async fn run_workers<R, W, Q>(
    queues: Vec<Q>,
    mtu: usize,
    context: TunContext,
    dedicated: bool,
) -> Result<()>
where
    R: PacketReceive + 'static,
    W: PacketSend + 'static,
    Q: FnOnce() -> io::Result<(R, W)> + Send + 'static,
{
    crate::validate_runtime_params(mtu, context.udp_idle_timeout, queues.len())?;

    // Isolate local failures to this TUN inbound's child context.
    let (local_work, local_cancel) = context.work.child();
    let _local_cancel_on_drop = local_cancel.clone().cancel_on_drop(CancelCause::Cancelled);
    let local_context = TunContext {
        admission: context.admission.clone(),
        work: local_work.clone(),
        handler: context.handler.clone(),
        udp_idle_timeout: context.udp_idle_timeout,
        congestion_control: context.congestion_control,
    };

    let (stop_ctx, stop_cancel) = CoreContext::root();
    let (inboxes, receivers): (Vec<_>, Vec<_>) = (0..queues.len())
        .map(|_| queue::channel(crate::reassembly::DEFAULT_BYTES, worker::Forwarded::size))
        .unzip();
    let (drained, mut drains) = mpsc::unbounded_channel();
    let reassembly = crate::packet::ReassemblyLimits::default();
    let shared = Arc::new(Shared {
        udp_scope: Default::default(),
        drained,
        // Per-endpoint randomized hash resists flow-pinning HashDoS onto a single worker.
        hash: RandomState::new(),
        inboxes,
        fragments: crate::fragments::Routes::new(queues.len(), reassembly.clone()),
        reassembly,
        limits: worker::FlowLimits::for_workers(queues.len()),
        stop: stop_ctx,
    });
    let encoder = udp::Encoder::new(mtu);
    let mut workers: JoinSet<Result<()>> = JoinSet::new();
    let mut runtimes = WorkerRuntimes::default();
    let count = queues.len();

    for (id, (open, inbox)) in queues.into_iter().zip(receivers).enumerate() {
        let (output, packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let state = shared.clone();
        let worker_ctx = local_context.clone();
        let congestion_control = local_context.congestion_control;
        let encoder = encoder.clone();
        let work = async move {
            let (read, write) = open().map_err(TunError::Io)?;
            let gso = write.tcp_gso();
            let checksum_offload = write.tcp_checksum() || gso;
            tokio::try_join!(
                worker::dispatch(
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
                ),
                transmit(id, write, packets, encoder),
            )?;
            Ok(())
        }
        .in_current_span();
        runtimes.spawn(&mut workers, id, dedicated, work)?;
    }

    let result = async {
        let mut remaining = count;
        while remaining > 0 {
            tokio::select! {
                biased;
                _ = local_work.cancelled() => return Ok(()),
                Some(_) = drains.recv() => remaining -= 1,
                () = shared.fragments.expire() => {},
                result = workers.join_next() => {
                    match result {
                        Some(Ok(Ok(()))) => {
                            return Err(TunError::Runtime("TUN worker stopped before shutdown".into()));
                        }
                        Some(Ok(Err(error))) => return Err(error),
                        Some(Err(join_err)) => {
                            return Err(TunError::Runtime(format!("TUN worker panicked: {join_err}")));
                        }
                        None => return Err(TunError::Runtime("TUN has no workers".into())),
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
                    return Err(TunError::Runtime(format!("TUN worker panicked: {join_err}")));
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

async fn flush_packets<W: PacketSend>(
    device: &mut W,
    packets: &mut Vec<Bytes>,
    sent_packets: &mut u64,
    sent_bytes: &mut u64,
) -> io::Result<()> {
    if packets.is_empty() {
        return Ok(());
    }
    for (index, packet) in packets.iter().enumerate() {
        let len = poll_fn(|cx| device.poll_send(cx, packet)).await?;
        if len != packet.len() {
            return Err(io::Error::other("partial TUN packet write"));
        }
        if (index + 1).is_multiple_of(64) {
            tokio::task::yield_now().await;
        }
    }
    *sent_packets += packets.len() as u64;
    *sent_bytes += packets.iter().map(|p| p.len() as u64).sum::<u64>();
    packets.clear();
    Ok(())
}

async fn transmit<W: PacketSend>(
    id: usize,
    mut device: W,
    mut input: queue::Receiver<Transmit>,
    encoder: udp::Encoder,
) -> Result<()> {
    let mut items = Vec::with_capacity(64);
    let mut packets = Vec::with_capacity(64);
    let mut parts = Vec::with_capacity(64);
    let mut sent_packets = 0u64;
    let mut sent_bytes = 0u64;

    while input.recv_many(&mut items, 64).await != 0 {
        let batch_len = items.len();
        for item in items.drain(..) {
            match item {
                Transmit::Packet(packet) => packets.push(packet),
                Transmit::PacketVectors { packet, payload } => {
                    flush_packets(
                        &mut device,
                        &mut packets,
                        &mut sent_packets,
                        &mut sent_bytes,
                    )
                    .await?;
                    device.send_packet_vectors(&packet, &payload).await?;
                    sent_packets += 1;
                    sent_bytes +=
                        packet.len() as u64 + payload.iter().map(|p| p.len() as u64).sum::<u64>();
                }
                Transmit::TcpOffload {
                    packet,
                    payload,
                    offload,
                } => {
                    flush_packets(
                        &mut device,
                        &mut packets,
                        &mut sent_packets,
                        &mut sent_bytes,
                    )
                    .await?;
                    device.send_tcp_segments(&packet, &payload, offload).await?;
                    sent_packets += 1;
                    sent_bytes +=
                        packet.len() as u64 + payload.iter().map(|p| p.len() as u64).sum::<u64>();
                }
                Transmit::Datagrams {
                    source,
                    destination,
                    payload,
                } => {
                    let udp_gso = device.udp_gso();
                    let udp_checksum = device.udp_checksum() || udp_gso;
                    let max_total = if source.is_ipv4() { 65507 } else { 65527 };
                    let mut pending = payload.into_iter().peekable();
                    let mut frames_since_yield = 0usize;
                    while let Some(payload) = pending.next() {
                        let size = payload.len();
                        if udp_checksum
                            && size != 0
                            && encoder.can_offload(source, destination, size)
                        {
                            debug_assert!(parts.is_empty());
                            let mut total = size;
                            parts.push(payload);
                            if udp_gso {
                                while parts.len() < 64 {
                                    let Some(next) = pending.peek() else {
                                        break;
                                    };
                                    let next_len = next.len();
                                    if next_len == 0
                                        || next_len > size
                                        || total + next_len > max_total
                                    {
                                        break;
                                    }
                                    #[expect(
                                        clippy::expect_used,
                                        reason = "peek found a payload in this local iterator"
                                    )]
                                    parts.push(pending.next().expect("peeked UDP payload"));
                                    total += next_len;
                                    if next_len < size {
                                        break;
                                    }
                                }
                            }
                            #[expect(
                                clippy::expect_used,
                                reason = "batch loop stops before exceeding the address-family UDP payload limit"
                            )]
                            let header = encoder
                                .header(source, destination, size, total)
                                .expect("validated UDP aggregate");
                            let head = header.as_slice();
                            flush_packets(
                                &mut device,
                                &mut packets,
                                &mut sent_packets,
                                &mut sent_bytes,
                            )
                            .await?;
                            device.send_udp_segments(head, &parts, size as u16).await?;
                            sent_packets += parts.len() as u64;
                            sent_bytes += (head.len() * parts.len() + total) as u64;
                            parts.clear();
                            continue;
                        }
                        if let Some(frames) = encoder.frames(source, destination, &payload) {
                            flush_packets(
                                &mut device,
                                &mut packets,
                                &mut sent_packets,
                                &mut sent_bytes,
                            )
                            .await?;
                            for (header, body) in frames {
                                let head = header.as_slice();
                                device.send_packet_vectors(head, &[body]).await?;
                                sent_packets += 1;
                                sent_bytes += (head.len() + body.len()) as u64;
                                frames_since_yield += 1;
                                if frames_since_yield >= 64 {
                                    tokio::task::yield_now().await;
                                    frames_since_yield = 0;
                                }
                            }
                        }
                    }
                }
            }
        }
        flush_packets(
            &mut device,
            &mut packets,
            &mut sent_packets,
            &mut sent_bytes,
        )
        .await?;
        if batch_len == 64 {
            tokio::task::yield_now().await;
        }
    }
    tracing::debug!(
        queue = id,
        sent_packets,
        sent_bytes,
        "TUN transmit worker stopped"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Decoder;
    use std::net::SocketAddr;
    use tokio::time::Instant;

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
        let encoder = udp::Encoder::new(1280);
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

    #[test]
    fn receive_buffer_publish_range_reports_virtio_class_and_compacts_payload_only() {
        let mut buffer = ReceiveBuffer::default();
        let lease = buffer.pool.acquire(65585);
        assert_eq!(lease.capacity(), 65600);
        buffer.lease = Some(lease);
        let (compact, size) = buffer.publish_range(10..1034);
        assert_eq!(compact.len(), 1024);
        assert_eq!(size, 1024);
        assert!(buffer.lease.is_some());

        let (frozen, size) = buffer.publish_range(10..30010);
        assert_eq!(frozen.len(), 30000);
        assert_eq!(size, 65600);
        assert!(buffer.lease.is_none());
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
        let encoder = udp::Encoder::new(1500);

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
