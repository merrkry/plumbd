use crate::{
    Datagram, Device, ReceiveBatch, WireGuard, WireGuardConfig, WireGuardControl,
    control::{Input, Port},
};
use gotatun_packet::Packet;
use plumbd_core::{
    Context, is_transient_udp_recv_error,
    pool::PacketBuffer,
    server::{DatagramSocket, RecvMeta, RecvSlot},
};
use plumbd_ip::{IpInterface, PacketData, PacketReceive, PacketSend, ReceiveBuffer, Received};
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    ops::Range,
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};
use tokio::{sync::mpsc, time};

const QUEUE_PACKETS: usize = 256;
const BATCH: usize = 64;

/// Validate the interface now and claim its bound UDP socket at stack startup.
pub fn bind<S>(
    config: WireGuardConfig,
    local: SocketAddr,
    open: impl FnOnce(&Context) -> io::Result<S> + Send + 'static,
) -> Result<WireGuard, String>
where
    S: AsRef<dyn DatagramSocket> + Send + Sync + 'static,
{
    let device = Device::new(config.private_key, config.peers, local, config.mtu)?;
    let (input, incoming) = mpsc::channel(QUEUE_PACKETS);
    let port = Arc::new(Port {
        admission: Default::default(),
        input,
    });
    let control = WireGuardControl(Arc::downgrade(&port));
    let interface = IpInterface::open(config.name, config.mtu, move |admission, work| {
        let socket = open(work)?;
        let started = port.admission.set(admission.clone());
        debug_assert!(started.is_ok());
        Ok(split(device, socket, port, incoming))
    });
    Ok(WireGuard { interface, control })
}

struct Link<S> {
    socket: S,
    device: Device,
}

struct Receiver<S> {
    link: Arc<Link<S>>,
    _port: Arc<Port>,
    controls: mpsc::Receiver<Input>,
    timer: Option<time::Interval>,
    batches: u8,
    replies: mpsc::Sender<Datagram>,
    rx: Datagrams,
    batch: ReceiveBatch,
}

struct Sender<S> {
    link: Arc<Link<S>>,
    replies: mpsc::Receiver<Datagram>,
    pending: Vec<Datagram>,
    plaintext: Vec<(usize, Packet)>,
    sent: usize,
    gso: bool,
}

fn split<S: AsRef<dyn DatagramSocket>>(
    device: Device,
    socket: S,
    port: Arc<Port>,
    controls: mpsc::Receiver<Input>,
) -> (Receiver<S>, Sender<S>) {
    let _ = socket.as_ref().enable_gro();
    let link = Arc::new(Link { socket, device });
    // Handshakes and timers can generate traffic without any IP output.
    let (replies, incoming) = mpsc::channel(QUEUE_PACKETS);
    let rx = Receiver {
        link: link.clone(),
        _port: port,
        controls,
        timer: None,
        batches: 0,
        replies,
        rx: Datagrams::new(),
        batch: ReceiveBatch::default(),
    };
    let tx = Sender {
        link,
        replies: incoming,
        pending: Vec::with_capacity(BATCH),
        plaintext: Vec::with_capacity(BATCH),
        sent: 0,
        gso: true,
    };
    (rx, tx)
}

// Leave unprocessed GRO segments in their receive slots between IP polls.
struct Datagrams {
    buffers: Vec<RecvSlot>,
    slots: Range<usize>,
    offset: usize,
}

impl Datagrams {
    fn new() -> Self {
        Self {
            buffers: (0..BATCH).map(|_| RecvSlot::new(65536)).collect(),
            slots: 0..0,
            offset: 0,
        }
    }

    fn next(&mut self) -> Option<(SocketAddr, &[u8])> {
        while !self.slots.is_empty() {
            let slot = &self.buffers[self.slots.start];
            if let Some(RecvMeta {
                len,
                segment_size,
                peer,
            }) = slot.meta
                && len != 0
            {
                let start = self.offset;
                let end = if segment_size == 0 {
                    len
                } else {
                    len.min(start + usize::from(segment_size))
                };
                if end < len {
                    self.offset = end;
                } else {
                    self.offset = 0;
                    self.slots.start += 1;
                }
                return Some((peer, &slot.buffer[start..end]));
            }
            self.slots.start += 1;
        }
        None
    }
}

impl<S: AsRef<dyn DatagramSocket>> Receiver<S> {
    fn poll_control(&mut self, cx: &mut TaskContext<'_>) {
        while let Poll::Ready(Some(event)) = self.controls.poll_recv(cx) {
            match event {
                Input::Peers(reply) => {
                    let _ = reply.send(self.link.device.peer_snapshots());
                }
                Input::UpdateEndpoint {
                    key,
                    endpoint,
                    reply,
                } => {
                    let _ = reply.send(self.link.device.update_endpoint(key, endpoint));
                }
            }
        }
        let timer = self.timer.get_or_insert_with(|| {
            let mut timer = time::interval(Duration::from_millis(250));
            timer.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
            timer
        });
        if timer.poll_tick(cx).is_ready() {
            self.link.device.tick(|packet| {
                let _ = self.replies.try_send(packet);
            });
            // Register the next deadline on the next poll. Process at most
            // one timer pass even on an interface with many peers.
            cx.waker().wake_by_ref();
        }
    }
}

impl<S: AsRef<dyn DatagramSocket> + Send + Sync> PacketReceive for Receiver<S> {
    const BATCH_SIZE: usize = BATCH;

    fn poll_frames(
        &mut self,
        cx: &mut TaskContext<'_>,
        _: &mut ReceiveBuffer,
        out: &mut Vec<Received>,
    ) -> Poll<io::Result<()>> {
        // Under continuous load, bound the gap between control polls. When
        // going idle always register both the control and timer wakers.
        if self.batches == 0 || !self.controls.is_empty() {
            self.poll_control(cx);
        }
        self.batches = (self.batches + 1) % 64;
        if self.rx.slots.is_empty() {
            let socket = self.link.socket.as_ref();
            match socket.poll_recv_batch(cx, &mut self.rx.buffers) {
                Poll::Pending => {
                    self.poll_control(cx);
                    return Poll::Pending;
                }
                Poll::Ready(Ok(count)) => {
                    debug_assert!((1..=self.rx.buffers.len()).contains(&count));
                    self.rx.slots = 0..count;
                }
                Poll::Ready(Err(err))
                    if is_transient_udp_recv_error(&err)
                        || err.kind() == io::ErrorKind::Interrupted => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        let before = out.len();
        let mut total = 0;
        let datagrams = std::iter::from_fn(|| {
            if total >= 256 * 1024 {
                return None;
            }
            let (peer, bytes) = self.rx.next()?;
            total += bytes.len();
            Some((peer, copy_packet(bytes)))
        })
        .take(BATCH);
        self.link.device.incoming(
            datagrams,
            &mut self.batch,
            |reply| {
                let _ = self.replies.try_send(reply);
            },
            out,
        );
        if out.len() > before {
            Poll::Ready(Ok(()))
        } else {
            // Handshakes or invalid datagrams may consume an entire poll budget.
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

impl<S: AsRef<dyn DatagramSocket>> Sender<S> {
    fn poll_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let socket = self.link.socket.as_ref();
        debug_assert!(self.pending.len() <= BATCH);
        // A short write accepts a prefix. Keep it across polls and recycle
        // only after the remaining datagrams have been accounted for.
        while self.sent < self.pending.len() {
            let packets = &self.pending[self.sent..];
            let mut batch = [(&[][..], packets[0].0); BATCH];
            for (slot, (peer, packet)) in batch.iter_mut().zip(packets) {
                *slot = (packet.as_ref(), *peer);
            }
            let sent =
                match ready!(socket.poll_send_batch(cx, &batch[..packets.len()], &mut self.gso)) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(sent) => sent,
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotConnected
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::WriteZero
                        ) =>
                    {
                        return Poll::Ready(Err(err));
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    // A route, policy or path MTU failure applies to the first datagram.
                    Err(_) => 1,
                };
            debug_assert!(sent <= packets.len());
            self.sent += sent;
        }
        self.sent = 0;
        recycle(self.pending.drain(..).map(|(_, packet)| packet));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsRef<dyn DatagramSocket> + Send + Sync> PacketSend for Sender<S> {
    fn poll_flush(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_pending(cx))?;
            match self.replies.poll_recv_many(cx, &mut self.pending, BATCH) {
                // A spent Tokio budget can defer even a queued reply.
                Poll::Pending if !self.replies.is_empty() => return Poll::Pending,
                Poll::Pending | Poll::Ready(0) => return Poll::Ready(Ok(())),
                Poll::Ready(_) => {}
            }
        }
    }

    fn poll_send(&mut self, cx: &mut TaskContext<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.poll_pending(cx))?;
        self.link.device.outgoing(
            std::iter::once(copy_packet(bytes)),
            &mut self.plaintext,
            &mut self.pending,
        );
        Poll::Ready(Ok(bytes.len()))
    }

    fn batch_packet_vectors(&self) -> bool {
        true
    }

    async fn send_packets(&mut self, packets: &mut Vec<PacketData>) -> io::Result<()> {
        poll_fn(|cx| self.poll_pending(cx)).await?;
        let mut packets = packets.drain(..);
        while packets.len() > 0 {
            self.link.device.outgoing(
                packets.by_ref().take(BATCH).map(plaintext),
                &mut self.plaintext,
                &mut self.pending,
            );
            poll_fn(|cx| self.poll_pending(cx)).await?;
        }
        Ok(())
    }
}

// A forwarded IP packet can retain its original writable storage across
// both tunnels. For shared or pooled input, leave room for GotaTun padding.
fn plaintext(packet: PacketData) -> Packet {
    let packet = match packet {
        PacketData::Mutable(buf) => return Packet::from_bytes(buf.into_inner()),
        PacketData::Bytes(bytes) => match bytes.try_into_mut() {
            Ok(buf) => return Packet::from_bytes(buf),
            Err(bytes) => PacketData::Bytes(bytes),
        },
        owned => owned,
    };
    copy_packet(packet.as_slice())
}

fn recycle(packets: impl Iterator<Item = Packet>) {
    for mut packet in packets {
        let buf = std::mem::take(packet.buf_mut());
        let size = buf.capacity();
        drop(PacketBuffer::new(buf, size));
    }
}

fn copy_packet(bytes: &[u8]) -> Packet {
    Packet::from_bytes(PacketBuffer::copy(bytes))
}

#[test]
fn forwarding_keeps_an_exclusive_buffer_and_preserves_shared_input() {
    use bytes::{Bytes, BytesMut};
    let data = BytesMut::from(&b"payload"[..]);
    let ptr = data.as_ptr();
    let packet = plaintext(PacketData::Mutable(data.into()));
    assert_eq!(packet.as_ptr(), ptr);
    assert_eq!(packet.as_ref(), b"payload");

    let shared = Bytes::from_static(b"payload");
    let mut copy = plaintext(shared.clone().into());
    copy.buf_mut()[0] = b'P';
    assert_eq!(shared.as_ref(), b"payload");
    assert_eq!(copy.as_ref(), b"Payload");
}

#[test]
fn recycled_datagram_exposes_only_the_new_payload() {
    // A full-size transport datagram need not be a multiple of 16.
    let previous = Packet::copy_from(&[0x55_u8; 1532][..]);
    let ptr = previous.as_ptr();
    recycle(std::iter::once(previous));
    let packet = copy_packet(&[0x42; 1532]);
    assert_eq!(packet.as_ptr(), ptr);
    assert_eq!(packet.as_ref(), [0x42; 1532]);
    recycle(std::iter::once(packet));
    let packet = copy_packet(&[0x77; 300]);
    assert_eq!(packet.as_ptr(), ptr);
    assert_eq!(packet.as_ref(), [0x77; 300]);
}

#[test]
fn gro_keeps_the_tail_across_reads_and_skips_invalid_slots() {
    let a = SocketAddr::from(([127, 0, 0, 1], 1000));
    let b = SocketAddr::from(([127, 0, 0, 1], 1001));
    let mut rx = Datagrams::new();
    rx.slots = 0..4;
    rx.buffers[0].meta = Some(RecvMeta {
        len: 8,
        segment_size: 3,
        peer: a,
    });
    rx.buffers[0].buffer[..8].copy_from_slice(b"abcdefgh");
    rx.buffers[1].meta = None;
    rx.buffers[2].meta = Some(RecvMeta {
        len: 0,
        segment_size: 0,
        peer: a,
    });
    rx.buffers[3].meta = Some(RecvMeta {
        len: 3,
        segment_size: 0,
        peer: b,
    });
    rx.buffers[3].buffer[..3].copy_from_slice(b"xyz");
    assert_eq!(rx.next(), Some((a, &b"abc"[..])));
    assert_eq!(rx.next(), Some((a, &b"def"[..])));
    assert_eq!(rx.next(), Some((a, &b"gh"[..])));
    assert_eq!(rx.next(), Some((b, &b"xyz"[..])));
    assert!(rx.next().is_none());
    assert!(rx.slots.is_empty());
}
