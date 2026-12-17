//! Validate and normalize IP before allocating transport state. Reassembly is
//! shared by TCP and UDP, including fragmented initial SYNs.

mod decoder;

pub(crate) use crate::reassembly::Limits as ReassemblyLimits;
pub(crate) use decoder::{Decoder, REASSEMBLY_LIFETIME};

use bytes::Bytes;
use plumbd_netstack::{phy::ChecksumCapabilities, wire::*};
use std::{net::SocketAddr, ops::Deref, sync::Arc};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    fn from_ip(protocol: IpProtocol) -> Option<Self> {
        match protocol {
            IpProtocol::Tcp => Some(Self::Tcp),
            IpProtocol::Udp => Some(Self::Udp),
            _ => None,
        }
    }

    pub fn checksum_offset(self) -> u16 {
        match self {
            Self::Tcp => 16,
            Self::Udp => 6,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FlowKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct TcpKey {
    pub flow: FlowKey,
    pub local: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum FlowId {
    Tcp(TcpKey, u64),
    Udp(FlowKey, u64),
}

#[derive(Debug)]
pub(crate) enum Payload<'a> {
    Borrowed(&'a [u8]),
    Owned(Bytes),
}

impl PartialEq for Payload<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for Payload<'_> {}

impl From<Vec<u8>> for Payload<'_> {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Owned(Bytes::from(bytes))
    }
}

impl Deref for Payload<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

impl AsRef<[u8]> for Payload<'_> {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

pub(crate) struct Packet<'a> {
    pub ip: IpRepr,
    pub payload: Payload<'a>,
}

impl Packet<'_> {
    pub fn route(&self) -> Option<RouteKey> {
        flow_route(&self.ip, &self.payload)
    }

    pub fn into_owned(self) -> Packet<'static> {
        let payload = match self.payload {
            Payload::Borrowed(bytes) => Payload::Owned(Bytes::copy_from_slice(bytes)),
            Payload::Owned(bytes) => Payload::Owned(bytes),
        };
        Packet {
            ip: self.ip,
            payload,
        }
    }

    pub fn owned_bytes(&self) -> Option<&Bytes> {
        match &self.payload {
            Payload::Owned(bytes) => Some(bytes),
            Payload::Borrowed(_) => None,
        }
    }

    pub fn transport(&self) -> Option<TransportProtocol> {
        TransportProtocol::from_ip(self.ip.next_header())
    }

    pub fn storage_size(&self) -> usize {
        self.ip.header_len() + self.payload.len()
    }

    #[cfg(test)]
    pub fn tcp(&self) -> Option<(FlowKey, TcpRepr<'_>)> {
        self.tcp_with_checksum(false)
    }

    pub fn tcp_with_checksum(&self, verified: bool) -> Option<(FlowKey, TcpRepr<'_>)> {
        let packet = TcpPacket::new_checked(&self.payload[..]).ok()?;
        if !verified
            && !crate::checksum::verify_tcp(&packet, &self.ip.src_addr(), &self.ip.dst_addr())
        {
            return None;
        }
        let repr = TcpRepr::parse(
            &packet,
            &self.ip.src_addr(),
            &self.ip.dst_addr(),
            &no_transport_checksum(),
        )
        .ok()?;
        Some((self.flow(repr.src_port, repr.dst_port)?, repr))
    }

    #[cfg(test)]
    pub fn udp(&self) -> Option<(FlowKey, &[u8])> {
        self.udp_with_checksum(false)
    }

    pub fn udp_with_checksum(&self, verified: bool) -> Option<(FlowKey, &[u8])> {
        let packet = UdpPacket::new_checked(&self.payload[..]).ok()?;
        if !verified
            && !crate::checksum::verify_udp(&packet, &self.ip.src_addr(), &self.ip.dst_addr())
        {
            return None;
        }
        UdpRepr::parse(
            &packet,
            &self.ip.src_addr(),
            &self.ip.dst_addr(),
            &no_transport_checksum(),
        )
        .ok()?;
        Some((
            self.flow(packet.src_port(), packet.dst_port())?,
            packet.payload(),
        ))
    }

    fn flow(&self, source: u16, destination: u16) -> Option<FlowKey> {
        (destination != 0).then(|| FlowKey {
            source: SocketAddr::new(self.ip.src_addr().into(), source),
            destination: SocketAddr::new(self.ip.dst_addr().into(), destination),
        })
    }
}

fn no_transport_checksum() -> ChecksumCapabilities {
    let mut caps = ChecksumCapabilities::default();
    caps.tcp = plumbd_netstack::phy::Checksum::None;
    caps.udp = plumbd_netstack::phy::Checksum::None;
    caps
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FragmentKey {
    ipv4_protocol: Option<IpProtocol>,
    source: IpAddress,
    destination: IpAddress,
    id: u32,
}

impl FragmentKey {
    pub fn is_ipv4(&self) -> bool {
        self.ipv4_protocol.is_some()
    }

    pub fn is_ipv6(&self) -> bool {
        self.ipv4_protocol.is_none()
    }
}

#[derive(Clone, Copy)]
pub(super) struct Fragment {
    pub id: u32,
    pub offset: u16,
    pub more: bool,
    pub prefix_len: u16,
}

/// Owned IP header metadata cached alongside `Received` so ingress does not
/// repeat full IP parsing across offload normalization, worker routing, and
/// cross-queue forwarding.
#[derive(Clone)]
pub struct IpMeta {
    pub(crate) ip: IpRepr,
    payload_offset: u16,
    pub(crate) fragment: Option<Fragment>,
}

impl IpMeta {
    /// Validate the IP header once at the device and reuse it at ingress.
    pub fn parse(data: &[u8]) -> Option<Self> {
        Some(parse(data)?.meta(data))
    }

    pub fn source(&self) -> std::net::IpAddr {
        self.ip.src_addr().into()
    }

    /// Length of the IP packet without link or tunnel padding.
    pub fn packet_len(&self) -> usize {
        self.payload_offset() + self.ip.payload_len()
    }

    pub fn is_fragment(&self) -> bool {
        self.fragment.is_some()
    }

    pub fn transport(&self) -> Option<TransportProtocol> {
        TransportProtocol::from_ip(self.ip.next_header())
    }

    pub fn payload_offset(&self) -> usize {
        usize::from(self.payload_offset)
    }

    pub(crate) fn bind<'a>(&self, data: &'a [u8]) -> Parsed<'a> {
        let start = usize::from(self.payload_offset);
        let end = self.packet_len();
        debug_assert!(end <= data.len());
        Parsed {
            ip: self.ip.clone(),
            payload: &data[start..end],
            fragment: self.fragment,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum RouteKey {
    Flow(TransportProtocol, FlowKey),
    Fragment(FragmentKey),
}

impl RouteKey {
    pub fn tcp(flow: FlowKey) -> Self {
        Self::Flow(TransportProtocol::Tcp, flow)
    }

    pub fn udp(flow: FlowKey) -> Self {
        Self::Flow(TransportProtocol::Udp, flow)
    }
}

pub(crate) struct Parsed<'a> {
    ip: IpRepr,
    payload: &'a [u8],
    fragment: Option<Fragment>,
}

impl<'a> Parsed<'a> {
    pub fn transport(&self) -> Option<TransportProtocol> {
        TransportProtocol::from_ip(self.ip.next_header())
    }

    pub fn is_supported_transport(&self) -> bool {
        self.transport().is_some()
    }

    fn meta(&self, data: &[u8]) -> IpMeta {
        let offset = self.payload.as_ptr() as usize - data.as_ptr() as usize;
        debug_assert!(offset <= usize::from(u16::MAX));
        IpMeta {
            ip: self.ip.clone(),
            payload_offset: offset as u16,
            fragment: self.fragment,
        }
    }

    pub fn route(&self) -> Option<RouteKey> {
        if let Some(key) = self.fragment_key() {
            if key.is_ipv4() && !self.is_supported_transport() {
                return None;
            }
            return Some(RouteKey::Fragment(key));
        }
        self.first_route()
    }

    pub(super) fn fragment_key(&self) -> Option<FragmentKey> {
        self.fragment.map(|fragment| FragmentKey {
            ipv4_protocol: matches!(self.ip, IpRepr::Ipv4(_)).then_some(self.ip.next_header()),
            source: self.ip.src_addr(),
            destination: self.ip.dst_addr(),
            id: fragment.id,
        })
    }

    /// Ports select a worker only; transport validation still follows reassembly.
    pub fn first_route(&self) -> Option<RouteKey> {
        if self.fragment.is_some_and(|fragment| fragment.offset != 0) {
            return None;
        }
        flow_route(&self.ip, self.payload)
    }

    pub fn decode(self, decoder: &mut Decoder, now: Instant) -> Option<Packet<'a>> {
        self.decode_with(decoder, now, None)
    }

    pub(super) fn decode_with(
        self,
        decoder: &mut Decoder,
        now: Instant,
        binding: Option<&Arc<crate::fragments::Binding>>,
    ) -> Option<Packet<'a>> {
        let fragment_key = self.fragment_key();
        let mut ip = self.ip;
        let payload = if let Some(fragment) = self.fragment {
            let key = fragment_key?;
            Payload::Owned(decoder.reassemble(
                key,
                ip.next_header(),
                fragment,
                self.payload,
                now,
                binding,
            )?)
        } else {
            Payload::Borrowed(self.payload)
        };
        ip.set_payload_len(payload.len());
        Some(Packet { ip, payload })
    }
}

fn flow_route(ip: &IpRepr, payload: &[u8]) -> Option<RouteKey> {
    let protocol = TransportProtocol::from_ip(ip.next_header())?;
    let ports = payload.get(..4)?;
    debug_assert!(ports.len() == 4);
    let source = u16::from_be_bytes([ports[0], ports[1]]);
    let destination = u16::from_be_bytes([ports[2], ports[3]]);
    (destination != 0).then(|| {
        RouteKey::Flow(
            protocol,
            FlowKey {
                source: SocketAddr::new(ip.src_addr().into(), source),
                destination: SocketAddr::new(ip.dst_addr().into(), destination),
            },
        )
    })
}

pub(crate) fn parse(data: &[u8]) -> Option<Parsed<'_>> {
    data.first()?;
    let (ip, payload, fragment) = match IpVersion::of_packet(data).ok()? {
        IpVersion::Ipv4 => {
            let packet = Ipv4Packet::new_checked(data).ok()?;
            if packet.version() != 4 || !packet.verify_checksum() {
                return None;
            }
            let repr = Ipv4Repr {
                src_addr: packet.src_addr(),
                dst_addr: packet.dst_addr(),
                next_header: packet.next_header(),
                payload_len: packet.payload().len(),
                hop_limit: packet.hop_limit(),
            };
            debug_assert!((20..=data.len()).contains(&usize::from(packet.header_len())));
            if !ipv4_options(&data[20..packet.header_len() as usize]) {
                return None;
            }
            let header_len = usize::from(packet.header_len());
            let fragment = (packet.more_frags() || packet.frag_offset() != 0).then_some((
                u32::from(packet.ident()),
                packet.frag_offset(),
                packet.more_frags(),
            ));
            if let Some((_, offset, more)) = fragment
                && (packet.payload().is_empty()
                    || usize::from(offset) + packet.payload().len() > 65535 - header_len
                    || (more && !packet.payload().len().is_multiple_of(8)))
            {
                return None;
            }
            (
                IpRepr::Ipv4(repr),
                packet.payload(),
                fragment.map(|(id, offset, more)| Fragment {
                    id,
                    offset,
                    more,
                    prefix_len: u16::from(packet.header_len()),
                }),
            )
        }
        IpVersion::Ipv6 => {
            let packet = Ipv6Packet::new_checked(data).ok()?;
            let mut repr = Ipv6Repr::parse(&packet).ok()?;
            let (protocol, payload, fragment) =
                ipv6_extensions(repr.next_header, packet.payload())?;
            repr.next_header = protocol;
            repr.payload_len = payload.len();
            (IpRepr::Ipv6(repr), payload, fragment)
        }
    };

    if !unicast(ip.src_addr()) || !unicast(ip.dst_addr()) || ip.hop_limit() == 0 {
        return None;
    }
    Some(Parsed {
        ip,
        payload,
        fragment,
    })
}

pub fn unicast(address: IpAddress) -> bool {
    match address {
        IpAddress::Ipv4(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 240
        }
        IpAddress::Ipv6(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn ipv4_options(mut options: &[u8]) -> bool {
    while let Some(&kind) = options.first() {
        match kind {
            0 => return true,
            1 => options = &options[1..],
            // Loose and strict source route options.
            131 | 137 => return false,
            _ => {
                let Some(&len) = options.get(1) else {
                    return false;
                };
                if len < 2 || usize::from(len) > options.len() {
                    return false;
                }
                options = &options[usize::from(len)..];
            }
        }
    }
    true
}

fn ipv6_extensions(
    mut protocol: IpProtocol,
    mut payload: &[u8],
) -> Option<(IpProtocol, &[u8], Option<Fragment>)> {
    let initial_len = payload.len();

    for index in 0..8 {
        match protocol {
            IpProtocol::HopByHop | IpProtocol::Ipv6Opts => {
                if protocol == IpProtocol::HopByHop && index != 0 {
                    return None;
                }
                let header = Ipv6ExtHeader::new_checked(payload).ok()?;
                let repr = Ipv6ExtHeaderRepr::parse(&header).ok()?;
                for option in Ipv6OptionsIterator::new(repr.data) {
                    if let Ipv6OptionRepr::Unknown { type_, .. } = option.ok()?
                        && Ipv6OptionFailureType::from(type_) != Ipv6OptionFailureType::Skip
                    {
                        return None;
                    }
                }
                protocol = repr.next_header;
                debug_assert!(repr.header_len() + repr.data.len() <= payload.len());
                payload = &payload[repr.header_len() + repr.data.len()..];
            }
            IpProtocol::Ipv6Frag => {
                let header = payload.get(..8)?;
                debug_assert!(payload.len() >= 8);
                let fragment = Ipv6FragmentHeader::new_checked(&header[2..]).ok()?;
                let fragment = Ipv6FragmentRepr::parse(&fragment).ok()?;
                protocol = IpProtocol::from(header[0]);
                let offset = fragment.frag_offset * 8;
                let more = fragment.more_frags;
                let id = fragment.ident;
                let prefix_len = u16::try_from(initial_len - payload.len()).ok()?;
                let data = &payload[8..];
                let fragment = (offset != 0 || more).then_some(Fragment {
                    id,
                    offset,
                    more,
                    prefix_len,
                });
                if fragment.is_some()
                    && (data.is_empty()
                        || usize::from(offset) + data.len() > 65535 - usize::from(prefix_len)
                        || (more && !data.len().is_multiple_of(8)))
                {
                    return None;
                }
                return Some((protocol, data, fragment));
            }
            IpProtocol::Ipv6Route => return None,
            _ => return Some((protocol, payload, None)),
        }
    }
    None
}

// RFC 7112: the first IPv6 fragment must contain the complete transport header.
pub(super) fn complete_transport_header(protocol: IpProtocol, data: &[u8]) -> bool {
    match protocol {
        IpProtocol::Tcp => TcpPacket::new_checked(data).is_ok(),
        IpProtocol::Udp | IpProtocol::Icmpv6 => data.len() >= 8,
        _ => false,
    }
}
