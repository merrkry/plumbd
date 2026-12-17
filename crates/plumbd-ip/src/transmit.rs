use crate::{PacketData, TcpOffload, storage};
use bytes::Bytes;
use std::net::SocketAddr;

/// TCP already produced an IP packet. UDP is packetized by the endpoint so
/// all associations share the same fragment identification state.
#[derive(Debug)]
pub(crate) enum Transmit {
    Packet(PacketData),
    /// Forwarded packets retain individual buffers outside the TCP packet arena.
    Forwarded {
        packet: PacketData,
        allocation_size: usize,
    },
    PacketVectors {
        packet: Bytes,
        payload: Vec<Bytes>,
    },
    TcpOffload {
        packet: Bytes,
        payload: Vec<Bytes>,
        offload: TcpOffload,
    },
    Datagrams {
        source: SocketAddr,
        destination: SocketAddr,
        payload: Vec<Bytes>,
    },
}

pub(crate) const MAX_UDP_BATCH_COST: usize = 65536;

impl Transmit {
    pub fn datagram_size(len: usize) -> usize {
        len + 48
    }

    pub(crate) fn size(&self) -> usize {
        match self {
            Self::Packet(packet) => storage::charge(packet.len()),
            Self::Forwarded {
                packet,
                allocation_size,
            } => {
                debug_assert!(packet.len() <= *allocation_size);
                *allocation_size
            }
            Self::PacketVectors { packet, payload }
            | Self::TcpOffload {
                packet, payload, ..
            } => {
                let payload_len: usize = payload.iter().map(Bytes::len).sum();
                storage::charge(packet.len())
                    + payload_len
                    + payload.len() * std::mem::size_of::<Bytes>()
            }
            Self::Datagrams { payload, .. } => {
                payload.iter().map(|p| Self::datagram_size(p.len())).sum()
            }
        }
    }
}
