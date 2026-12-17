//! Normalize Linux virtio frames before the common IP validation path.

use bytes::Bytes;
use plumbd_ip::{
    IpMeta, PacketData, PacketSend, ReceiveBuffer, Received, SinglePacketReceive, TcpOffload,
    TransportProtocol, verify_tcp,
};
use plumbd_netstack::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket, checksum,
};
use std::{
    io::{self, IoSlice},
    num::NonZeroU16,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tun_rs::{
    AsyncDevice, SyncDevice, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
};

const MAX_IP_PACKET: usize = 65575;
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;
const RX_BUF_LEN: usize = MAX_IP_PACKET + VIRTIO_NET_HDR_LEN;
const ZERO_VIRTIO_HDR: [u8; VIRTIO_NET_HDR_LEN] = [0; VIRTIO_NET_HDR_LEN];

struct OffloadMetadata {
    checksum_verified: bool,
    tcp_segment_size: Option<NonZeroU16>,
    udp_segment_size: Option<NonZeroU16>,
    ip: Option<IpMeta>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Capabilities {
    pub tcp_gso: bool,
    pub udp_gso: bool,
}

impl Capabilities {
    fn from_device(device: &SyncDevice) -> Self {
        Self {
            tcp_gso: device.tcp_gso(),
            udp_gso: device.udp_gso(),
        }
    }
}

pub(crate) struct Receiver {
    device: Arc<AsyncDevice>,
}

pub(crate) struct Sender {
    device: Arc<AsyncDevice>,
    caps: Capabilities,
}

pub(crate) fn tcp_offload_header(offload: TcpOffload) -> io::Result<[u8; VIRTIO_NET_HDR_LEN]> {
    let (gso_type, gso_size) = match offload.segment_size {
        Some(size) => (
            if offload.is_ipv6 {
                VIRTIO_NET_HDR_GSO_TCPV6
            } else {
                VIRTIO_NET_HDR_GSO_TCPV4
            },
            size.get(),
        ),
        None => (0, 0),
    };
    let mut bytes = [0; VIRTIO_NET_HDR_LEN];
    VirtioNetHdr {
        flags: 1, // VIRTIO_NET_HDR_F_NEEDS_CSUM
        gso_type,
        hdr_len: u16::from(offload.ip_header_len) + u16::from(offload.tcp_header_len),
        gso_size,
        csum_start: u16::from(offload.ip_header_len),
        csum_offset: 16,
    }
    .encode(&mut bytes)?;
    Ok(bytes)
}

fn split(device: AsyncDevice, caps: Capabilities) -> (Receiver, Sender) {
    let device = Arc::new(device);
    (
        Receiver {
            device: device.clone(),
        },
        Sender { device, caps },
    )
}

pub(crate) fn queues(
    device: SyncDevice,
) -> io::Result<Vec<impl FnOnce() -> io::Result<(Receiver, Sender)> + Send>> {
    let count = match std::thread::available_parallelism() {
        Ok(count) => count.get(),
        Err(error) => {
            tracing::warn!(%error, "failed to determine available CPUs; using one TUN queue");
            1
        }
    };
    let mut queues = Vec::with_capacity(count);
    for _ in 1..count {
        queues.push(device.try_clone()?);
    }
    queues.insert(0, device);
    Ok(queues
        .into_iter()
        .map(move |device| {
            move || {
                let caps = Capabilities::from_device(&device);
                Ok(split(AsyncDevice::new(device)?, caps))
            }
        })
        .collect())
}

impl SinglePacketReceive for Receiver {
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>> {
        loop {
            let bytes = buffer.prepare(RX_BUF_LEN);
            let frame_end = ready!(self.device.poll_recv(cx, bytes))?;
            let metadata = match normalize(&mut bytes[..frame_end]) {
                Ok(metadata) => metadata,
                Err(error) => {
                    tracing::debug!(%error, "dropped unsupported offloaded TUN frame");
                    continue;
                }
            };
            let buf = buffer.publish(VIRTIO_NET_HDR_LEN..frame_end);
            let allocation_size = buf.capacity();
            return Poll::Ready(Ok(Received {
                allocation_size,
                data: PacketData::Owned(buf),
                checksum_verified: metadata.checksum_verified,
                tcp_segment_size: metadata.tcp_segment_size,
                udp_segment_size: metadata.udp_segment_size,
                ip: metadata.ip,
            }));
        }
    }
}

impl PacketSend for Sender {
    fn tcp_checksum(&self) -> bool {
        true
    }

    fn tcp_gso(&self) -> bool {
        self.caps.tcp_gso
    }

    fn udp_checksum(&self) -> bool {
        true
    }

    fn udp_gso(&self) -> bool {
        self.caps.udp_gso
    }

    async fn send_udp_segments(
        &mut self,
        header: &[u8],
        payload: &[Bytes],
        size: u16,
    ) -> io::Result<()> {
        debug_assert!(payload.len() <= 1 || self.caps.udp_gso);
        let ip_len = match header.first().map(|b| b >> 4) {
            Some(4) => 20,
            Some(6) => 40,
            _ => return Err(invalid("invalid UDP IP version")),
        };
        let mut virtio = [0; VIRTIO_NET_HDR_LEN];
        VirtioNetHdr {
            flags: 1,
            gso_type: if payload.len() > 1 {
                VIRTIO_NET_HDR_GSO_UDP_L4
            } else {
                0
            },
            hdr_len: ip_len + 8,
            gso_size: if payload.len() > 1 { size } else { 0 },
            csum_start: ip_len,
            csum_offset: 6,
        }
        .encode(&mut virtio)?;
        send_vectors(&self.device, &virtio, header, payload).await
    }

    async fn send_tcp_segments(
        &mut self,
        header: &[u8],
        payload: &[Bytes],
        offload: TcpOffload,
    ) -> io::Result<()> {
        debug_assert!(offload.segment_size.is_none() || self.caps.tcp_gso);
        let virtio = tcp_offload_header(offload)?;
        send_vectors(&self.device, &virtio, header, payload).await
    }

    async fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> io::Result<()> {
        let virtio = [0; VIRTIO_NET_HDR_LEN];
        send_vectors(&self.device, &virtio, header, payload).await
    }

    async fn send_packets(&mut self, packets: &mut Vec<PacketData>) -> io::Result<()> {
        let mut i = 0;
        let len = packets.len();
        while i < len {
            if self.caps.tcp_gso
                && i + 1 < len
                && let Some(run) = TcpRun::build(&packets[i..])
            {
                run.write(&self.device, &packets[i..]).await?;
                i += run.count;
                continue;
            }
            let slice = packets[i].as_slice();
            write_vectors(
                &self.device,
                &[IoSlice::new(&ZERO_VIRTIO_HDR), IoSlice::new(slice)],
            )
            .await?;
            i += 1;
        }
        packets.clear();
        Ok(())
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.device.poll_writable(cx))?;
            match self
                .device
                .try_send_vectored(&[IoSlice::new(&ZERO_VIRTIO_HDR), IoSlice::new(bytes)])
            {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => {
                    return Poll::Ready(result.and_then(|len| {
                        len.checked_sub(VIRTIO_NET_HDR_LEN)
                            .ok_or_else(|| invalid("short virtio write"))
                    }));
                }
            }
        }
    }
}

const MAX_SEGMENTS: usize = 64;
const FIN_PSH: u8 = 0x01 | 0x08;
const ACK: u8 = 0x10;

struct Segment<'a> {
    ip: &'a [u8],
    tcp: TcpPacket<&'a [u8]>,
    src: IpAddress,
    dst: IpAddress,
}

impl<'a> Segment<'a> {
    // Limit aggregation to plain IP headers and exact packet lengths so
    // writev can borrow each payload without reparsing or copying it.
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (len, src, dst) = match bytes.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(bytes).ok()?;
                if ip.header_len() != 20
                    || usize::from(ip.total_len()) != bytes.len()
                    || ip.next_header() != IpProtocol::Tcp
                    || ip.more_frags()
                    || ip.frag_offset() != 0
                    || !ip.verify_checksum()
                {
                    return None;
                }
                (20, ip.src_addr().into(), ip.dst_addr().into())
            }
            6 => {
                let ip = Ipv6Packet::new_checked(bytes).ok()?;
                if ip.total_len() != bytes.len() || ip.next_header() != IpProtocol::Tcp {
                    return None;
                }
                (40, ip.src_addr().into(), ip.dst_addr().into())
            }
            _ => return None,
        };
        let (ip, payload) = bytes.split_at(len);
        let tcp = TcpPacket::new_checked(payload).ok()?;
        // Only combine established data. Leave unusual flag combinations
        // to the receiving stack as separate segments.
        if tcp.payload().is_empty() || payload[13] & !FIN_PSH != ACK {
            return None;
        }
        Some(Self { ip, tcp, src, dst })
    }

    fn header(&self) -> &[u8] {
        &self.tcp.as_ref()[..usize::from(self.tcp.header_len())]
    }

    fn compatible(&self, next: &Self, index: usize) -> bool {
        let (a, b) = (self.ip, next.ip);
        if a.len() != b.len() {
            return false;
        }
        if a.len() == 40 {
            if a[..4] != b[..4] || a[6..] != b[6..] {
                return false;
            }
        } else {
            // Fragmentable IPv4 datagrams require consecutive IDs.
            if a[..2] != b[..2] || a[6..10] != b[6..10] || a[12..] != b[12..] {
                return false;
            }
            if a[6] & 0x40 == 0
                && u16::from_be_bytes([a[4], a[5]]).wrapping_add(index as u16)
                    != u16::from_be_bytes([b[4], b[5]])
            {
                return false;
            }
        }
        // Only sequence number, checksum and final FIN/PSH can differ.
        let (a, b) = (self.header(), next.header());
        a[..4] == b[..4] && a[8..13] == b[8..13] && a[14..16] == b[14..16] && a[18..] == b[18..]
    }
}

/// Consecutive verified segments represented by one virtio GSO header.
struct TcpRun {
    header: [u8; 40 + 60],
    offload: TcpOffload,
    count: usize,
}

impl TcpRun {
    fn build(packets: &[PacketData]) -> Option<Self> {
        let bytes = packets.first()?.as_slice();
        let first = Segment::parse(bytes)?;
        let mut flags = first.header()[13];
        if flags & FIN_PSH != 0 {
            return None;
        }
        let mss = first.tcp.payload().len();
        let mut count = 1;
        let mut total = bytes.len();
        let header_len = total - mss;
        for packet in packets.iter().take(MAX_SEGMENTS).skip(1) {
            let Some(next) = Segment::parse(packet.as_slice()) else {
                break;
            };
            let size = next.tcp.payload().len();
            if size > mss
                || total + size > usize::from(u16::MAX)
                || first.tcp.seq_number() + (total - header_len) != next.tcp.seq_number()
                || !first.compatible(&next, count)
            {
                break;
            }
            // Offload replaces checksums. Never repair corrupt input by merging it.
            if count == 1 && !verify_tcp(&first.tcp, &first.src, &first.dst) {
                return None;
            }
            if !verify_tcp(&next.tcp, &next.src, &next.dst) {
                break;
            }
            count += 1;
            total += size;
            flags = next.header()[13];
            if size < mss || flags & FIN_PSH != 0 {
                break;
            }
        }
        if count < 2 {
            return None;
        }

        let mut header = [0; 40 + 60];
        header[..header_len].copy_from_slice(&bytes[..header_len]);
        let (ip, tcp) = header.split_at_mut(first.ip.len());
        let tcp_len = total - ip.len();
        let is_ipv6 = ip.len() == 40;
        if is_ipv6 {
            Ipv6Packet::new_unchecked(ip).set_payload_len(tcp_len as u16);
        } else {
            let mut ip = Ipv4Packet::new_unchecked(ip);
            ip.set_total_len(total as u16);
            ip.fill_checksum();
        }
        tcp[13] = flags;
        let seed = checksum::pseudo_header(&first.src, &first.dst, IpProtocol::Tcp, tcp_len as u32);
        tcp[16..18].copy_from_slice(&seed.to_be_bytes());
        let offload = TcpOffload {
            ip_header_len: first.ip.len() as u8,
            tcp_header_len: first.tcp.header_len(),
            is_ipv6,
            segment_size: NonZeroU16::new(mss as u16),
        };
        Some(Self {
            header,
            offload,
            count,
        })
    }

    async fn write(&self, device: &AsyncDevice, packets: &[PacketData]) -> io::Result<()> {
        let virtio = tcp_offload_header(self.offload)?;
        let len = usize::from(self.offload.ip_header_len + self.offload.tcp_header_len);
        let mut slices = [IoSlice::new(&[]); MAX_SEGMENTS + 2];
        slices[0] = IoSlice::new(&virtio);
        slices[1] = IoSlice::new(&self.header[..len]);
        for (slot, packet) in slices[2..].iter_mut().zip(&packets[..self.count]) {
            *slot = IoSlice::new(&packet.as_slice()[len..]);
        }
        write_vectors(device, &slices[..self.count + 2]).await
    }
}

async fn write_vectors(device: &AsyncDevice, vectors: &[IoSlice<'_>]) -> io::Result<()> {
    let expected: usize = vectors.iter().map(|v| v.len()).sum();
    loop {
        std::future::poll_fn(|cx| device.poll_writable(cx)).await?;
        match device.try_send_vectored(vectors) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => {
                if result? != expected {
                    return Err(invalid("partial TUN offload write"));
                }
                return Ok(());
            }
        }
    }
}

async fn send_vectors<T: AsRef<[u8]>>(
    device: &AsyncDevice,
    virtio: &[u8],
    header: &[u8],
    payload: &[T],
) -> io::Result<()> {
    if payload.len() <= 6 {
        let mut stack = [IoSlice::new(&[]); 8];
        stack[0] = IoSlice::new(virtio);
        stack[1] = IoSlice::new(header);
        let mut count = 2;
        for part in payload {
            let slice = part.as_ref();
            if !slice.is_empty() {
                stack[count] = IoSlice::new(slice);
                count += 1;
            }
        }
        return write_vectors(device, &stack[..count]).await;
    }
    send_vectors_many(device, virtio, header, payload).await
}

#[inline(never)]
async fn send_vectors_many<T: AsRef<[u8]>>(
    device: &AsyncDevice,
    virtio: &[u8],
    header: &[u8],
    payload: &[T],
) -> io::Result<()> {
    let mut stack = [IoSlice::new(&[]); 66];
    let mut heap = Vec::new();
    let vectors: &[IoSlice<'_>] = if payload.len() <= 64 {
        stack[0] = IoSlice::new(virtio);
        stack[1] = IoSlice::new(header);
        let mut count = 2;
        for part in payload {
            let slice = part.as_ref();
            if !slice.is_empty() {
                stack[count] = IoSlice::new(slice);
                count += 1;
            }
        }
        &stack[..count]
    } else {
        heap.reserve(payload.len() + 2);
        heap.push(IoSlice::new(virtio));
        heap.push(IoSlice::new(header));
        for part in payload {
            let slice = part.as_ref();
            if !slice.is_empty() {
                heap.push(IoSlice::new(slice));
            }
        }
        &heap
    };
    write_vectors(device, vectors).await
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn normalize(frame: &mut [u8]) -> io::Result<OffloadMetadata> {
    let header = VirtioNetHdr::decode(frame)?;
    let packet = &mut frame[VIRTIO_NET_HDR_LEN..];
    let gso = header.gso_type != 0;
    let needs_csum = header.flags & 1 != 0;
    let verified = header.flags & 3 != 0;
    if !gso && !verified {
        return Ok(OffloadMetadata {
            checksum_verified: false,
            tcp_segment_size: None,
            udp_segment_size: None,
            ip: None,
        });
    }
    let gso_size = if gso {
        if !verified {
            return Err(invalid("invalid GSO checksum or segment size"));
        }
        Some(
            NonZeroU16::new(header.gso_size)
                .ok_or_else(|| invalid("invalid GSO checksum or segment size"))?,
        )
    } else {
        None
    };
    let is_v6 = match packet.first().map(|b| b >> 4) {
        Some(4) => false,
        Some(6) => true,
        _ => return Err(invalid("invalid offload IP version")),
    };
    if gso {
        if is_v6 {
            let length = packet
                .len()
                .checked_sub(40)
                .filter(|n| *n <= 65535)
                .ok_or_else(|| invalid("invalid GSO IPv6 size"))?;
            Ipv6Packet::new_unchecked(&mut *packet).set_payload_len(length as u16);
        } else {
            let length =
                u16::try_from(packet.len()).map_err(|_| invalid("invalid GSO IPv4 size"))?;
            if packet.len() < 20 {
                return Err(invalid("short GSO IPv4 header"));
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || header_len > packet.len() {
                return Err(invalid("short GSO IPv4 header"));
            }
            let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
            ip.set_total_len(length);
            ip.fill_checksum();
            Ipv4Packet::new_checked(&*packet).map_err(|_| invalid("short GSO IPv4 header"))?;
        }
    }
    let (protocol, meta) = {
        let Some(parsed) = IpMeta::parse(packet) else {
            if !gso && !needs_csum {
                return Ok(OffloadMetadata {
                    checksum_verified: false,
                    tcp_segment_size: None,
                    udp_segment_size: None,
                    ip: None,
                });
            }
            return Err(invalid("invalid offload IP header"));
        };
        if parsed.is_fragment() {
            if !gso && !needs_csum {
                return Ok(OffloadMetadata {
                    checksum_verified: false,
                    tcp_segment_size: None,
                    udp_segment_size: None,
                    ip: Some(parsed),
                });
            }
            return Err(invalid("fragmented offload frame"));
        }
        let Some(protocol) = parsed.transport() else {
            if !gso && !needs_csum {
                return Ok(OffloadMetadata {
                    checksum_verified: false,
                    tcp_segment_size: None,
                    udp_segment_size: None,
                    ip: Some(parsed),
                });
            }
            return Err(invalid("unsupported offload transport"));
        };
        (protocol, parsed)
    };
    let start = meta.payload_offset();
    if (gso || needs_csum)
        && (usize::from(header.csum_start) != start
            || header.csum_offset != protocol.checksum_offset())
    {
        return Err(invalid(
            "offload checksum metadata does not match transport",
        ));
    }
    if protocol == TransportProtocol::Tcp {
        TcpPacket::new_checked(&packet[start..])
            .map_err(|_| invalid("short offload TCP header"))?;
        if gso
            && (header.gso_type & !VIRTIO_NET_HDR_GSO_ECN)
                != if is_v6 {
                    VIRTIO_NET_HDR_GSO_TCPV6
                } else {
                    VIRTIO_NET_HDR_GSO_TCPV4
                }
        {
            return Err(invalid("GSO type does not match TCP"));
        }
        return Ok(OffloadMetadata {
            checksum_verified: true,
            tcp_segment_size: gso_size,
            udp_segment_size: None,
            ip: Some(meta),
        });
    }
    let length =
        u16::try_from(packet.len() - start).map_err(|_| invalid("invalid offload UDP size"))?;
    if gso {
        if header.gso_type != VIRTIO_NET_HDR_GSO_UDP_L4 {
            return Err(invalid("GSO type does not match UDP"));
        }
        if packet.len() - start < 8 {
            return Err(invalid("short offload UDP header"));
        }
        UdpPacket::new_unchecked(&mut packet[start..]).set_len(length);
    }
    UdpPacket::new_checked(&packet[start..]).map_err(|_| invalid("short offload UDP header"))?;
    Ok(OffloadMetadata {
        checksum_verified: true,
        tcp_segment_size: None,
        udp_segment_size: gso_size,
        ip: Some(meta),
    })
}

#[test]
fn normalizes_tcp_and_udp_gso_and_rejects_malformed_frames() {
    use plumbd_netstack::{
        phy::ChecksumCapabilities,
        wire::{IpProtocol, Ipv4Address, Ipv4Repr},
    };

    // Valid IPv4 TCP GSO frame with zeroed IP total_len (kernel sets 0 for GSO > 64K or partial).
    let mut tcp_seg = vec![0u8; 40 + 3000];
    Ipv4Repr {
        src_addr: Ipv4Address::new(192, 0, 2, 2),
        dst_addr: Ipv4Address::new(198, 51, 100, 1),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_seg.len() - 20,
        hop_limit: 64,
    }
    .emit(
        &mut Ipv4Packet::new_unchecked(&mut tcp_seg[..20]),
        &ChecksumCapabilities::default(),
    );
    TcpPacket::new_unchecked(&mut tcp_seg[20..]).set_header_len(20);
    let mut frame = vec![0u8; VIRTIO_NET_HDR_LEN + tcp_seg.len()];
    VirtioNetHdr {
        flags: 1,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1460,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode(&mut frame[..VIRTIO_NET_HDR_LEN])
    .unwrap();
    frame[VIRTIO_NET_HDR_LEN..].copy_from_slice(&tcp_seg);
    Ipv4Packet::new_unchecked(&mut frame[VIRTIO_NET_HDR_LEN..]).set_total_len(0);

    let meta = normalize(&mut frame).unwrap();
    assert!(meta.checksum_verified);
    assert!(meta.udp_segment_size.is_none());
    assert_eq!(meta.ip.unwrap().transport(), Some(TransportProtocol::Tcp));
    let ip = Ipv4Packet::new_checked(&frame[VIRTIO_NET_HDR_LEN..]).unwrap();
    assert_eq!(usize::from(ip.total_len()), tcp_seg.len());

    // Valid IPv4 UDP L4 GSO frame.
    let udp_payload = vec![0x77; 2000];
    let mut udp_pkt = vec![0u8; 28 + udp_payload.len()];
    let ip_repr = Ipv4Repr {
        src_addr: Ipv4Address::new(192, 0, 2, 2),
        dst_addr: Ipv4Address::new(198, 51, 100, 1),
        next_header: IpProtocol::Udp,
        payload_len: 8 + udp_payload.len(),
        hop_limit: 64,
    };
    ip_repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut udp_pkt[..20]),
        &ChecksumCapabilities::default(),
    );
    let mut udp_hdr = UdpPacket::new_unchecked(&mut udp_pkt[20..]);
    udp_hdr.set_src_port(12345);
    udp_hdr.set_dst_port(53);
    udp_hdr.set_len(0);
    udp_pkt[28..].copy_from_slice(&udp_payload);

    let mut udp_frame = vec![0u8; VIRTIO_NET_HDR_LEN + udp_pkt.len()];
    VirtioNetHdr {
        flags: 1,
        gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: 28,
        gso_size: 1000,
        csum_start: 20,
        csum_offset: 6,
    }
    .encode(&mut udp_frame[..VIRTIO_NET_HDR_LEN])
    .unwrap();
    udp_frame[VIRTIO_NET_HDR_LEN..].copy_from_slice(&udp_pkt);
    let meta = normalize(&mut udp_frame).unwrap();
    assert!(meta.checksum_verified);
    assert_eq!(meta.udp_segment_size.unwrap().get(), 1000);
    assert_eq!(meta.ip.unwrap().transport(), Some(TransportProtocol::Udp));

    // Mismatched GSO type (TCP GSO on UDP packet) must be rejected.
    VirtioNetHdr {
        flags: 1,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 28,
        gso_size: 1000,
        csum_start: 20,
        csum_offset: 6,
    }
    .encode(&mut udp_frame[..VIRTIO_NET_HDR_LEN])
    .unwrap();
    assert!(normalize(&mut udp_frame).is_err());
}

#[test]
fn tcp_run_stops_before_gaps_corruption_and_after_a_short_fin() {
    use plumbd_netstack::wire::TcpSeqNumber;
    for ip_len in [20, 40] {
        let segment = |seq: i32, len: usize, flags: u8, corrupt: bool| -> PacketData {
            let mut data = vec![0; ip_len + 20 + len];
            let (header, payload) = data.split_at_mut(ip_len);
            let (src, dst) = if ip_len == 20 {
                let mut ip = Ipv4Packet::new_unchecked(header);
                ip.set_version(4);
                ip.set_header_len(20);
                ip.set_total_len((40 + len) as u16);
                ip.set_dont_frag(true);
                ip.set_next_header(IpProtocol::Tcp);
                ip.set_hop_limit(64);
                ip.fill_checksum();
                (ip.src_addr().into(), ip.dst_addr().into())
            } else {
                let mut ip = Ipv6Packet::new_unchecked(header);
                ip.set_version(6);
                ip.set_payload_len((20 + len) as u16);
                ip.set_next_header(IpProtocol::Tcp);
                ip.set_hop_limit(64);
                (ip.src_addr().into(), ip.dst_addr().into())
            };
            payload[13] = flags;
            let mut tcp = TcpPacket::new_unchecked(payload);
            tcp.set_header_len(20);
            tcp.set_seq_number(TcpSeqNumber(seq));
            tcp.fill_checksum(&src, &dst);
            if corrupt {
                data[ip_len + 20] ^= 1;
            }
            Bytes::from(data).into()
        };
        let pair = [
            segment(-64, 64, ACK, false),
            segment(0, 7, ACK | 1, false),
            segment(7, 64, ACK, false),
        ];
        let run = TcpRun::build(&pair).unwrap();
        assert_eq!(run.count, 2);
        assert_eq!(run.offload.segment_size, NonZeroU16::new(64));
        assert_eq!(run.header[ip_len + 13], ACK | 1);
        assert_eq!(run.offload.is_ipv6, ip_len == 40);
        if ip_len == 40 {
            assert_eq!(Ipv6Packet::new_unchecked(&run.header).payload_len(), 91);
        } else {
            let ip = Ipv4Packet::new_unchecked(&run.header);
            assert_eq!(ip.total_len(), 111);
            assert!(ip.verify_checksum());
        }
        for tail in [
            segment(65, 64, ACK, false),
            segment(64, 64, ACK, true),
            segment(64, 64, ACK | 2, false),
        ] {
            assert!(TcpRun::build(&[segment(0, 64, ACK, false), tail]).is_none());
        }
        assert!(TcpRun::build(&[segment(0, 64, ACK, true), segment(64, 64, ACK, false)]).is_none());
        assert!(TcpRun::build(&[segment(0, 64, 0, false), segment(64, 64, 0, false)]).is_none());
    }
}
