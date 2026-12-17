use crate::packet::FlowKey;
#[cfg(test)]
use bytes::Bytes;
use plumbd_netstack::{phy::ChecksumCapabilities, wire::*};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
};

pub(crate) fn max_payload(addr: SocketAddr) -> usize {
    if addr.is_ipv4() { 65507 } else { 65527 }
}

struct Fragments {
    ipv4_writes: Option<tokio::sync::Mutex<()>>,
    ipv4: AtomicU16,
    ipv6: AtomicU32,
}

/// Fixed stack buffer for one packet's IP (+ optional IPv6 fragment + UDP) header.
/// Maximum length is 40 (IPv6) + 8 (IPv6 fragment) + 8 (UDP) = 56 bytes.
pub(crate) struct FrameHeader {
    bytes: [u8; 56],
    len: usize,
}

impl FrameHeader {
    pub fn as_slice(&self) -> &[u8] {
        debug_assert!(self.len <= self.bytes.len());
        &self.bytes[..self.len]
    }
}

enum FragmentKind {
    Ipv4 { repr: Ipv4Repr, id: u16 },
    Ipv6 { repr: Ipv6Repr, id: u32 },
}

enum FramePlan {
    Single {
        ip: IpRepr,
        emitted: bool,
    },
    Fragments {
        kind: FragmentKind,
        chunk_size: usize,
        index: usize,
        count: usize,
    },
}

pub(crate) struct Frames<'a> {
    udp_header: [u8; 8],
    payload: &'a [u8],
    plan: FramePlan,
}

impl<'a> Iterator for Frames<'a> {
    type Item = (FrameHeader, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let total = 8 + self.payload.len();
        match &mut self.plan {
            FramePlan::Single { ip, emitted } => {
                if *emitted {
                    return None;
                }
                *emitted = true;
                let ip_len = ip.header_len();
                let mut bytes = [0u8; 56];
                ip.emit(&mut bytes[..ip_len], &ChecksumCapabilities::default());
                bytes[ip_len..ip_len + 8].copy_from_slice(&self.udp_header);
                Some((
                    FrameHeader {
                        bytes,
                        len: ip_len + 8,
                    },
                    self.payload,
                ))
            }
            FramePlan::Fragments {
                kind,
                chunk_size,
                index,
                count,
            } => {
                if *index >= *count {
                    return None;
                }
                let current = *index;
                *index += 1;
                let offset = current * *chunk_size;
                let len = (total - offset).min(*chunk_size);
                let more = current + 1 < *count;
                let mut bytes = [0u8; 56];
                let ip_prefix = match kind {
                    FragmentKind::Ipv4 { repr, id } => {
                        repr.payload_len = len;
                        debug_assert!(offset <= 0xfff8 && offset.is_multiple_of(8));
                        let mut ipv4 = Ipv4Packet::new_unchecked(&mut bytes[..20]);
                        repr.emit(&mut ipv4, &ChecksumCapabilities::ignored());
                        ipv4.set_ident(*id);
                        ipv4.set_dont_frag(false);
                        ipv4.set_more_frags(more);
                        ipv4.set_frag_offset(offset as u16);
                        ipv4.fill_checksum();
                        20
                    }
                    FragmentKind::Ipv6 { repr, id } => {
                        repr.next_header = IpProtocol::Ipv6Frag;
                        repr.payload_len = len + 8;
                        debug_assert!(offset / 8 <= 0x1fff && offset.is_multiple_of(8));
                        repr.emit(&mut Ipv6Packet::new_unchecked(&mut bytes[..40]));
                        bytes[40] = u8::from(IpProtocol::Udp);
                        Ipv6FragmentRepr {
                            frag_offset: (offset / 8) as u16,
                            more_frags: more,
                            ident: *id,
                        }
                        .emit(&mut Ipv6FragmentHeader::new_unchecked(&mut bytes[42..48]));
                        48
                    }
                };
                if offset == 0 {
                    debug_assert!(len >= 8 && len - 8 <= self.payload.len());
                    bytes[ip_prefix..ip_prefix + 8].copy_from_slice(&self.udp_header);
                    Some((
                        FrameHeader {
                            bytes,
                            len: ip_prefix + 8,
                        },
                        &self.payload[..len - 8],
                    ))
                } else {
                    let start = offset - 8;
                    debug_assert!(start + len <= self.payload.len());
                    Some((
                        FrameHeader {
                            bytes,
                            len: ip_prefix,
                        },
                        &self.payload[start..start + len],
                    ))
                }
            }
        }
    }
}

/// Writers on an interface share fragment identifiers and IPv4 write ordering.
#[derive(Clone)]
pub(crate) struct Encoder {
    mtu: usize,
    fragments: Arc<Fragments>,
}

impl Encoder {
    pub fn new(mtu: usize, queues: usize) -> Self {
        debug_assert!(queues > 0);
        debug_assert!((1280..=65535).contains(&mtu));
        Self {
            mtu,
            fragments: Arc::new(Fragments {
                ipv4_writes: (queues > 1).then(Default::default),
                ipv4: AtomicU16::new(rand::random()),
                ipv6: AtomicU32::new(rand::random()),
            }),
        }
    }

    /// Linux can discard partial IPv4 reassemblies when other fragments
    /// from the same source get too far ahead (ipfrag_max_dist). Keep each
    /// datagram together across queues, including device readiness waits.
    pub fn ipv4_write_lock(&self, frames: &Frames<'_>) -> Option<&tokio::sync::Mutex<()>> {
        match frames.plan {
            FramePlan::Fragments {
                kind: FragmentKind::Ipv4 { .. },
                ..
            } => self.fragments.ipv4_writes.as_ref(),
            _ => None,
        }
    }

    pub fn can_offload(&self, source: SocketAddr, destination: SocketAddr, size: usize) -> bool {
        source.is_ipv4() == destination.is_ipv4()
            && source.port() != 0
            && size + if source.is_ipv4() { 28 } else { 48 } <= self.mtu
    }

    /// Header for a checksum-offloaded UDP aggregate. Individual datagrams must
    /// fit the link MTU; IP fragmentation remains the ordinary encoder's job.
    pub fn header(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        size: usize,
        total: usize,
    ) -> Option<FrameHeader> {
        let ip_len = if source.is_ipv4() { 20 } else { 40 };
        if !self.can_offload(source, destination, size) || total > max_payload(source) {
            return None;
        }
        let ip = IpRepr::new(
            source.ip().into(),
            destination.ip().into(),
            IpProtocol::Udp,
            8 + total,
            64,
        );
        let len = ip_len + 8;
        let mut bytes = [0u8; 56];
        ip.emit(&mut bytes[..ip_len], &ChecksumCapabilities::default());
        let mut udp = UdpPacket::new_unchecked(&mut bytes[ip_len..len]);
        udp.set_src_port(source.port());
        udp.set_dst_port(destination.port());
        udp.set_len((8 + total) as u16);
        udp.set_checksum(checksum::pseudo_header(
            &ip.src_addr(),
            &ip.dst_addr(),
            IpProtocol::Udp,
            (8 + total) as u32,
        ));
        Some(FrameHeader { bytes, len })
    }

    /// Produce wire frames as stack headers paired with borrowed payload slices
    /// so callers with vectored I/O can transmit without copying the payload.
    pub fn frames<'a>(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &'a [u8],
    ) -> Option<Frames<'a>> {
        if source.is_ipv4() != destination.is_ipv4()
            || source.port() == 0
            || payload.len() > max_payload(source)
        {
            return None;
        }

        let source_ip = source.ip().into();
        let destination_ip = destination.ip().into();
        let length = 8 + payload.len();
        let ip = IpRepr::new(source_ip, destination_ip, IpProtocol::Udp, length, 64);

        let mut udp_header = [0u8; 8];
        let mut transport = UdpPacket::new_unchecked(&mut udp_header);
        transport.set_src_port(source.port());
        transport.set_dst_port(destination.port());
        transport.set_len(length as u16);
        let sum = !checksum::combine(&[
            checksum::pseudo_header(&source_ip, &destination_ip, IpProtocol::Udp, length as u32),
            crate::checksum::data(transport.as_ref()),
            crate::checksum::data(payload),
        ]);
        transport.set_checksum(if sum == 0 { 0xffff } else { sum });

        let plan = if ip.buffer_len() <= self.mtu {
            FramePlan::Single { ip, emitted: false }
        } else if let IpRepr::Ipv4(repr) = ip {
            let chunk_size = (self.mtu - 20) / 8 * 8;
            let id = self.fragments.ipv4.fetch_add(1, Ordering::Relaxed);
            FramePlan::Fragments {
                kind: FragmentKind::Ipv4 { repr, id },
                chunk_size,
                index: 0,
                count: length.div_ceil(chunk_size),
            }
        } else {
            debug_assert!(source.is_ipv6() && destination.is_ipv6());
            let IpRepr::Ipv6(repr) = ip else {
                unreachable!()
            };
            let chunk_size = (self.mtu - 48) / 8 * 8;
            debug_assert!(chunk_size > 0 && chunk_size.is_multiple_of(8));
            let id = self.fragments.ipv6.fetch_add(1, Ordering::Relaxed);
            FramePlan::Fragments {
                kind: FragmentKind::Ipv6 { repr, id },
                chunk_size,
                index: 0,
                count: length.div_ceil(chunk_size),
            }
        };

        Some(Frames {
            udp_header,
            payload,
            plan,
        })
    }

    #[cfg(test)]
    pub fn encode(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Option<Vec<Bytes>> {
        let frames = self.frames(source, destination, payload)?;
        Some(
            frames
                .map(|(header, body)| {
                    let head = header.as_slice();
                    let mut out = Vec::with_capacity(head.len() + body.len());
                    out.extend_from_slice(head);
                    out.extend_from_slice(body);
                    Bytes::from(out)
                })
                .collect(),
        )
    }
}

pub(crate) fn reply_flow(flow: FlowKey, source: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
    (source.is_ipv4() == flow.source.is_ipv4() && crate::packet::unicast(source.ip().into()))
        .then_some((source, flow.source))
}
