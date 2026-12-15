//! Forward IP packets without decoding their transport or reassembling fragments.
//! Linux TUN can supply multiple transport segments as one offloaded frame.
//! Restore individual checksummed packets before handing them to any egress.

use crate::{Received, transmit::Transmit};
use bytes::BytesMut;
use plumbd_core::queue;
use plumbd_netstack::wire::{IpProtocol, IpRepr, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};

pub(crate) fn send(frame: Received, mtu: usize, output: &queue::Sender<Transmit>) -> bool {
    let Some(meta) = frame.ip else { return false };
    let ip = &meta.ip;
    if ip.hop_limit() <= 1 {
        return false;
    }
    let start = meta.payload_offset();
    let mut bytes = frame.bytes;
    bytes.truncate(start + ip.payload_len());
    let size = frame.tcp_segment_size.or(frame.udp_segment_size);
    let Some(size) = size else {
        if bytes.len() > mtu {
            return false;
        }
        // A unique slice can retain storage before its start. A copy releases
        // the input allocation and only needs its own capacity on the queue.
        let (mut bytes, retained) = match bytes.try_into_mut() {
            Ok(bytes) => (bytes, frame.allocation_size),
            Err(bytes) => (BytesMut::from(&bytes[..]), 0),
        };
        prepare(
            &mut bytes,
            ip,
            start,
            frame.checksum_verified && !meta.is_fragment(),
            0,
        );
        return enqueue(output, bytes, retained);
    };

    let size = usize::from(size.get());
    let tcp = frame.tcp_segment_size.is_some();
    let header = if tcp {
        let Ok(packet) = TcpPacket::new_checked(&bytes[start..]) else {
            return false;
        };
        start + usize::from(packet.header_len())
    } else {
        start + 8
    };
    if header >= bytes.len() || header + size.min(bytes.len() - header) > mtu {
        return false;
    }
    let data = &bytes[header..];
    for (index, chunk) in data.chunks(size).enumerate() {
        let mut packet = BytesMut::with_capacity(header + chunk.len());
        packet.extend_from_slice(&bytes[..header]);
        packet.extend_from_slice(chunk);
        if tcp {
            let mut segment = TcpPacket::new_unchecked(&mut packet[start..]);
            segment.set_seq_number(segment.seq_number() + index * size);
            if index != 0 {
                segment.set_cwr(false);
            }
            if (index + 1) * size < data.len() {
                segment.set_fin(false);
                segment.set_psh(false);
            }
        } else {
            UdpPacket::new_unchecked(&mut packet[start..]).set_len((chunk.len() + 8) as u16);
        }
        prepare(&mut packet, ip, start, true, index as u16);
        if !enqueue(output, packet, 0) {
            return false;
        }
    }
    true
}

fn enqueue(output: &queue::Sender<Transmit>, packet: BytesMut, retained: usize) -> bool {
    output
        .try_send(Transmit::Forwarded {
            allocation_size: retained.max(packet.capacity()),
            packet: packet.freeze(),
        })
        .is_ok()
}

fn prepare(bytes: &mut [u8], ip: &IpRepr, start: usize, checksum: bool, index: u16) {
    let len = bytes.len();
    match ip {
        IpRepr::Ipv4(_) => {
            let mut packet = Ipv4Packet::new_unchecked(&mut *bytes);
            packet.set_total_len(len as u16);
            packet.set_ident(packet.ident().wrapping_add(index));
            packet.set_hop_limit(ip.hop_limit() - 1);
            packet.fill_checksum();
        }
        IpRepr::Ipv6(_) => {
            let mut packet = Ipv6Packet::new_unchecked(&mut *bytes);
            packet.set_payload_len((len - 40) as u16);
            packet.set_hop_limit(ip.hop_limit() - 1);
        }
    }
    if checksum {
        let payload = &mut bytes[start..];
        match ip.next_header() {
            IpProtocol::Tcp => {
                if let Ok(mut tcp) = TcpPacket::new_checked(payload) {
                    tcp.fill_checksum(&ip.src_addr(), &ip.dst_addr());
                }
            }
            IpProtocol::Udp => {
                if let Ok(mut udp) = UdpPacket::new_checked(payload) {
                    udp.fill_checksum(&ip.src_addr(), &ip.dst_addr());
                }
            }
            _ => {}
        }
    }
}
