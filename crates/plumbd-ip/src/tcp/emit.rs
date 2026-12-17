use super::storage::TxStorage;
use crate::{TcpOffload, storage::PacketArena, transmit::Transmit};
use bytes::Bytes;
use plumbd_core::queue;
use plumbd_netstack::{phy::ChecksumCapabilities, wire::*};
use std::{num::NonZeroU16, result::Result};

#[derive(Clone, Copy)]
pub(super) enum Offload {
    None,
    Checksum,
    Gso(NonZeroU16),
}

impl Offload {
    pub fn for_packet(segment_size: Option<NonZeroU16>, checksum_offload: bool) -> Self {
        if let Some(size) = segment_size {
            Self::Gso(size)
        } else if checksum_offload {
            Self::Checksum
        } else {
            Self::None
        }
    }

    fn segment_size(self) -> Option<NonZeroU16> {
        match self {
            Self::Gso(size) => Some(size),
            Self::None | Self::Checksum => None,
        }
    }

    fn uses_checksum_offload(self) -> bool {
        !matches!(self, Self::None)
    }
}

pub(super) fn emit_scattered(
    arena: &mut PacketArena,
    output: &queue::Sender<Transmit>,
    ip: IpRepr,
    repr: TcpRepr<'_>,
    offload: Offload,
    storage: &TxStorage,
    range: std::ops::Range<usize>,
) -> Result<(), (queue::Error, usize)> {
    let segment_size = offload.segment_size();
    if range.is_empty() {
        debug_assert!(segment_size.is_none());
        return emit(arena, output, ip, repr);
    }
    let count = (segment_size.is_some() || ip.buffer_len() > 4096)
        .then(|| storage.segment_count(range.clone()))
        .filter(|&n| segment_size.is_some() || n <= 64);
    let offload_checksum = offload.uses_checksum_offload();
    let ip_header_len = ip.header_len();
    let tcp_header_len = repr.header_len();
    let header_len = ip_header_len + tcp_header_len;
    let cost = if let Some(count) = count {
        crate::storage::charge(header_len) + range.len() + count * std::mem::size_of::<Bytes>()
    } else {
        crate::storage::charge(ip.buffer_len())
    };
    let permit = output.try_reserve(cost).map_err(|e| (e, cost))?;
    let parts = count.map(|count| storage.segments(range.clone(), count));
    let len = if parts.is_some() {
        header_len
    } else {
        ip.buffer_len()
    };
    let is_ipv6 = matches!(ip, IpRepr::Ipv6(_));
    let (_, packet) = arena.encode(len, |bytes| {
        ip.emit(
            &mut bytes[..ip_header_len],
            &ChecksumCapabilities::default(),
        );
        let tcp = &mut bytes[ip_header_len..];
        let mut checksums = ChecksumCapabilities::default();
        checksums.tcp = plumbd_netstack::phy::Checksum::Rx;
        repr.emit(
            &mut TcpPacket::new_unchecked(&mut *tcp),
            &ip.src_addr(),
            &ip.dst_addr(),
            &checksums,
        );
        if parts.is_none() {
            storage.copy_range(range.clone(), &mut tcp[tcp_header_len..]);
        }
        if offload_checksum {
            let seed = checksum::pseudo_header(
                &ip.src_addr(),
                &ip.dst_addr(),
                IpProtocol::Tcp,
                ip.payload_len() as u32,
            );
            TcpPacket::new_unchecked(tcp).set_checksum(seed);
        } else if let Some(parts) = &parts {
            crate::checksum::fill_tcp_parts(
                &mut TcpPacket::new_unchecked(tcp),
                parts,
                &ip.src_addr(),
                &ip.dst_addr(),
            );
        } else {
            crate::checksum::fill_tcp(
                &mut TcpPacket::new_unchecked(tcp),
                &ip.src_addr(),
                &ip.dst_addr(),
            );
        }
    });
    permit.send(if offload_checksum {
        debug_assert!(
            ip_header_len <= usize::from(u8::MAX) && tcp_header_len <= usize::from(u8::MAX)
        );
        Transmit::TcpOffload {
            packet,
            payload: parts.unwrap_or_default(),
            offload: TcpOffload {
                ip_header_len: ip_header_len as u8,
                tcp_header_len: tcp_header_len as u8,
                is_ipv6,
                segment_size,
            },
        }
    } else if let Some(payload) = parts {
        Transmit::PacketVectors { packet, payload }
    } else {
        Transmit::Packet(packet.into())
    });
    Ok(())
}

pub(super) fn emit(
    arena: &mut PacketArena,
    output: &queue::Sender<Transmit>,
    ip: IpRepr,
    repr: TcpRepr<'_>,
) -> Result<(), (queue::Error, usize)> {
    let cost = crate::storage::charge(ip.buffer_len());
    let permit = output.try_reserve(cost).map_err(|error| (error, cost))?;
    let (_, packet) = arena.encode(ip.buffer_len(), |bytes| {
        let (header, payload) = bytes.split_at_mut(ip.header_len());
        ip.emit(header, &ChecksumCapabilities::default());
        let mut checksums = ChecksumCapabilities::default();
        checksums.tcp = plumbd_netstack::phy::Checksum::Rx;
        let mut tcp = TcpPacket::new_unchecked(&mut *payload);
        repr.emit(&mut tcp, &ip.src_addr(), &ip.dst_addr(), &checksums);
        crate::checksum::fill_tcp(&mut tcp, &ip.src_addr(), &ip.dst_addr());
    });
    permit.send(Transmit::Packet(packet.into()));
    Ok(())
}
