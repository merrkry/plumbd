//! Forward IP packets without decoding their transport or reassembling fragments.
//! Linux TUN can supply multiple transport segments as one offloaded frame.
//! Restore individual checksummed packets before handing them to any egress.

use crate::{PacketData, Received, checksum, transmit::Transmit};
use bytes::BytesMut;
use plumbd_core::{pool::Pool, queue};
use plumbd_netstack::wire::{IpProtocol, IpRepr, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};

/// Adjacent frames for one egress share a reservation. The worker flushes
/// before changing targets, emitting GSO segments, or awaiting more work.
#[derive(Default)]
pub(crate) struct Batch {
    target: usize,
    packets: Vec<Transmit>,
    bytes: usize,
}

impl Batch {
    pub fn target(&self) -> Option<usize> {
        (!self.packets.is_empty()).then_some(self.target)
    }

    pub fn full(&self) -> bool {
        self.packets.len() >= 64
    }

    pub fn push(&mut self, index: usize, frame: Received, mtu: usize) -> bool {
        debug_assert!(self.target().is_none_or(|target| target == index) && !self.full());
        let Some(item) = single(frame, mtu) else {
            return false;
        };
        self.target = index;
        self.bytes = self.bytes.saturating_add(item.size());
        self.packets.push(item);
        true
    }

    /// Return the number sent, number dropped, and whether a reader needed waking.
    pub fn flush(&mut self, output: &queue::Sender<Transmit>) -> (usize, usize, bool) {
        let bytes = std::mem::take(&mut self.bytes);
        let count = self.packets.len();
        if let Ok(mut permit) = output.try_reserve_many(count, bytes) {
            for packet in self.packets.drain(..) {
                permit.push(packet);
            }
            return (count, 0, permit.commit());
        }
        // Preserve per-packet admission under backpressure. A smaller
        // datagram after an oversized one may still fit.
        let mut sent = 0;
        for packet in self.packets.drain(..) {
            if output.try_send(packet).is_ok() {
                sent += 1;
            }
        }
        (sent, count - sent, false)
    }
}

fn single(frame: Received, mtu: usize) -> Option<Transmit> {
    let meta = frame.ip?;
    let ip = &meta.ip;
    let start = meta.payload_offset();
    let total_len = meta.packet_len();
    if ip.hop_limit() <= 1 || total_len > mtu {
        return None;
    }
    let needs_l4_csum = frame.checksum_verified && !meta.is_fragment();
    let (packet, retained) = match frame.data {
        PacketData::Owned(mut buf) => {
            buf.retain_range(0..total_len);
            prepare_single(buf.as_mut(), ip, start, needs_l4_csum);
            (PacketData::Owned(buf), frame.allocation_size)
        }
        PacketData::Mutable(mut buf) => {
            prepare_single(buf.truncate(total_len), ip, start, needs_l4_csum);
            (PacketData::Mutable(buf), frame.allocation_size)
        }
        PacketData::Bytes(mut bytes) => {
            bytes.truncate(total_len);
            // Keep charging any prefix of a unique slice. Copying a
            // shared slice releases the allocation it came from.
            let (mut buf, retained) = match bytes.try_into_mut() {
                Ok(buf) => (buf, frame.allocation_size),
                Err(bytes) => (BytesMut::from(&bytes[..]), 0),
            };
            prepare_single(&mut buf, ip, start, needs_l4_csum);
            (PacketData::Mutable(buf.into()), retained)
        }
    };
    Some(Transmit::Forwarded {
        allocation_size: retained.max(packet.allocation_size()),
        packet,
    })
}

pub(crate) fn segments(
    frame: Received,
    size: std::num::NonZeroU16,
    mtu: usize,
    output: &queue::Sender<Transmit>,
    pool: &Pool,
) -> bool {
    let Some(meta) = frame.ip else { return false };
    let ip = &meta.ip;
    if ip.hop_limit() <= 1 {
        return false;
    }
    let start = meta.payload_offset();
    let total_len = meta.packet_len();
    let size = usize::from(size.get());
    let tcp = frame.tcp_segment_size.is_some();
    let frame_slice = &frame.data.as_slice()[..total_len];
    let header = if tcp {
        let Ok(packet) = TcpPacket::new_checked(&frame_slice[start..]) else {
            return false;
        };
        start + usize::from(packet.header_len())
    } else {
        start + 8
    };
    if header >= frame_slice.len() || header + size.min(frame_slice.len() - header) > mtu {
        return false;
    }
    let data = &frame_slice[header..];
    let count = data.len().div_ceil(size);
    let is_v4 = matches!(ip, IpRepr::Ipv4(_));
    let base_ident = if is_v4 {
        Ipv4Packet::new_unchecked(frame_slice).ident()
    } else {
        0
    };
    let next_hop = ip.hop_limit() - 1;

    // Every segment except the last retains the same storage. A failed
    // reservation falls back to the prefix that fits under backpressure.
    let last = data.len() - (count - 1) * size;
    let bytes =
        (count - 1) * Pool::allocation_size(header + size) + Pool::allocation_size(header + last);
    let mut batch = output.try_reserve_many(count, bytes).ok();
    for (index, chunk) in data.chunks(size).enumerate() {
        let packet_len = header + chunk.len();
        let mut buf = pool.acquire(packet_len);
        let packet = buf.as_mut();
        packet[..header].copy_from_slice(&frame_slice[..header]);
        packet[header..].copy_from_slice(chunk);

        if tcp {
            let mut segment = TcpPacket::new_unchecked(&mut packet[start..]);
            segment.set_seq_number(segment.seq_number() + index * size);
            if index != 0 {
                segment.set_cwr(false);
            }
            if index + 1 < count {
                segment.set_fin(false);
                segment.set_psh(false);
            }
        } else {
            UdpPacket::new_unchecked(&mut packet[start..]).set_len((chunk.len() + 8) as u16);
        }

        match ip {
            IpRepr::Ipv4(_) => {
                let mut ipv4 = Ipv4Packet::new_unchecked(&mut *packet);
                ipv4.set_total_len(packet_len as u16);
                ipv4.set_ident(base_ident.wrapping_add(index as u16));
                ipv4.set_hop_limit(next_hop);
                checksum::fill_ipv4_header(&mut packet[..start]);
            }
            IpRepr::Ipv6(_) => {
                let mut ipv6 = Ipv6Packet::new_unchecked(&mut *packet);
                ipv6.set_payload_len((packet_len - 40) as u16);
                ipv6.set_hop_limit(next_hop);
            }
        }
        fill_l4_checksum(&mut packet[start..], ip);
        let item = Transmit::Forwarded {
            allocation_size: buf.capacity(),
            packet: PacketData::Owned(buf),
        };
        if let Some(batch) = &mut batch {
            batch.push(item);
        } else if output.try_send(item).is_err() {
            return false;
        }
    }
    true
}

#[inline]
fn prepare_single(bytes: &mut [u8], ip: &IpRepr, start: usize, needs_l4_checksum: bool) {
    match ip {
        IpRepr::Ipv4(_) => {
            // Length and ident are unchanged for non-GSO packets; update TTL + checksum in O(1).
            checksum::ipv4_decrement_ttl(bytes);
        }
        IpRepr::Ipv6(_) => {
            bytes[7] = ip.hop_limit() - 1;
        }
    }
    if needs_l4_checksum {
        fill_l4_checksum(&mut bytes[start..], ip);
    }
}

#[inline]
fn fill_l4_checksum(payload: &mut [u8], ip: &IpRepr) {
    match ip.next_header() {
        IpProtocol::Tcp => {
            if let Ok(mut tcp) = TcpPacket::new_checked(payload) {
                checksum::fill_tcp(&mut tcp, &ip.src_addr(), &ip.dst_addr());
            }
        }
        IpProtocol::Udp => {
            if let Ok(mut udp) = UdpPacket::new_checked(payload) {
                checksum::fill_udp(&mut udp, &ip.src_addr(), &ip.dst_addr());
            }
        }
        _ => {}
    }
}
