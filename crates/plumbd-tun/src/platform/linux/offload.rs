//! Normalize Linux virtio frames before the common IP validation path.

use crate::{
    PacketReceive, PacketSend, ReceiveBuffer, Received, TcpOffload,
    packet::{self, IpMeta, TransportProtocol},
};
use bytes::Bytes;
use plumbd_netstack::wire::{Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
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

pub(crate) struct OffloadMetadata {
    pub checksum_verified: bool,
    pub udp_segment_size: Option<NonZeroU16>,
    pub ip: Option<IpMeta>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Capabilities {
    pub vnet_hdr: bool,
    pub tcp_gso: bool,
    pub udp_gso: bool,
}

impl Capabilities {
    fn from_device(device: &SyncDevice, vnet_hdr: bool) -> Self {
        Self {
            vnet_hdr,
            tcp_gso: vnet_hdr && device.tcp_gso(),
            udp_gso: vnet_hdr && device.udp_gso(),
        }
    }
}

pub(crate) struct Receiver {
    device: Arc<AsyncDevice>,
    mtu: usize,
    vnet_hdr: bool,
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

fn split(device: AsyncDevice, mtu: usize, caps: Capabilities) -> (Receiver, Sender) {
    let device = Arc::new(device);
    (
        Receiver {
            device: device.clone(),
            mtu,
            vnet_hdr: caps.vnet_hdr,
        },
        Sender { device, caps },
    )
}

pub(crate) fn queues(
    device: SyncDevice,
    mtu: usize,
    vnet_hdr: bool,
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
                let caps = Capabilities::from_device(&device, vnet_hdr);
                Ok(split(AsyncDevice::new(device)?, mtu, caps))
            }
        })
        .collect())
}

impl PacketReceive for Receiver {
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>> {
        let vnet_hdr = self.vnet_hdr;
        let length = if vnet_hdr {
            MAX_IP_PACKET + VIRTIO_NET_HDR_LEN
        } else {
            self.mtu
        };
        loop {
            let lease = buffer
                .lease
                .get_or_insert_with(|| buffer.pool.acquire(length));
            let len = ready!(self.device.poll_recv(cx, lease.as_mut()))?;
            let metadata = if vnet_hdr {
                match normalize(&mut lease.as_mut()[..len]) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        tracing::debug!(%error, "dropped unsupported offloaded TUN frame");
                        continue;
                    }
                }
            } else {
                OffloadMetadata {
                    checksum_verified: false,
                    udp_segment_size: None,
                    ip: None,
                }
            };
            let range = if vnet_hdr {
                VIRTIO_NET_HDR_LEN..len
            } else {
                0..len
            };
            let (bytes, allocation_size) = buffer.publish_range(range);
            return Poll::Ready(Ok(Received {
                allocation_size,
                bytes,
                checksum_verified: metadata.checksum_verified,
                udp_segment_size: metadata.udp_segment_size,
                ip: metadata.ip,
            }));
        }
    }
}

impl PacketSend for Sender {
    fn tcp_checksum(&self) -> bool {
        self.caps.vnet_hdr
    }

    fn tcp_gso(&self) -> bool {
        self.caps.tcp_gso
    }

    fn udp_checksum(&self) -> bool {
        self.caps.vnet_hdr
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
        debug_assert!(self.caps.vnet_hdr && (payload.len() <= 1 || self.caps.udp_gso));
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
        send_vectors(&self.device, Some(&virtio), header, payload).await
    }

    async fn send_tcp_segments(
        &mut self,
        header: &[u8],
        payload: &[Bytes],
        offload: TcpOffload,
    ) -> io::Result<()> {
        debug_assert!(self.caps.vnet_hdr && (offload.segment_size.is_none() || self.caps.tcp_gso));
        let virtio = tcp_offload_header(offload)?;
        send_vectors(&self.device, Some(&virtio), header, payload).await
    }

    async fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> io::Result<()> {
        if self.caps.vnet_hdr {
            let virtio = [0; VIRTIO_NET_HDR_LEN];
            send_vectors(&self.device, Some(&virtio), header, payload).await
        } else {
            send_vectors(&self.device, None, header, payload).await
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if !self.caps.vnet_hdr {
            return self.device.poll_send(cx, bytes);
        }
        let header = [0; VIRTIO_NET_HDR_LEN];
        loop {
            ready!(self.device.poll_writable(cx))?;
            match self
                .device
                .try_send_vectored(&[IoSlice::new(&header), IoSlice::new(bytes)])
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
    virtio: Option<&[u8]>,
    header: &[u8],
    payload: &[T],
) -> io::Result<()> {
    if payload.len() <= 6 {
        let mut stack = [IoSlice::new(&[]); 8];
        let mut count = 0;
        if let Some(virtio) = virtio {
            stack[count] = IoSlice::new(virtio);
            count += 1;
        }
        stack[count] = IoSlice::new(header);
        count += 1;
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
    virtio: Option<&[u8]>,
    header: &[u8],
    payload: &[T],
) -> io::Result<()> {
    let mut stack = [IoSlice::new(&[]); 66];
    let mut heap = Vec::new();
    let vectors: &[IoSlice<'_>] = if payload.len() <= 64 {
        let mut count = 0;
        if let Some(virtio) = virtio {
            stack[count] = IoSlice::new(virtio);
            count += 1;
        }
        stack[count] = IoSlice::new(header);
        count += 1;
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
        if let Some(virtio) = virtio {
            heap.push(IoSlice::new(virtio));
        }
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

pub(crate) fn normalize(frame: &mut [u8]) -> io::Result<OffloadMetadata> {
    let header = VirtioNetHdr::decode(frame)?;
    let packet = &mut frame[VIRTIO_NET_HDR_LEN..];
    let gso = header.gso_type != 0;
    let needs_csum = header.flags & 1 != 0;
    let verified = header.flags & 3 != 0;
    if !gso && !verified {
        return Ok(OffloadMetadata {
            checksum_verified: false,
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
        let Some(parsed) = packet::parse(packet) else {
            if !gso && !needs_csum {
                return Ok(OffloadMetadata {
                    checksum_verified: false,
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
                    udp_segment_size: None,
                    ip: Some(parsed.meta(packet)),
                });
            }
            return Err(invalid("fragmented offload frame"));
        }
        let Some(protocol) = parsed.transport() else {
            if !gso && !needs_csum {
                return Ok(OffloadMetadata {
                    checksum_verified: false,
                    udp_segment_size: None,
                    ip: Some(parsed.meta(packet)),
                });
            }
            return Err(invalid("unsupported offload transport"));
        };
        (protocol, parsed.meta(packet))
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
        udp_segment_size: gso_size,
        ip: Some(meta),
    })
}
