//! RFC 1071 Internet checksum with runtime-dispatched SIMD.

use fearless_simd::{Level, Simd, dispatch, prelude::*};
use plumbd_netstack::wire::{
    IpAddress, IpProtocol, TcpPacket, UdpPacket, checksum as net_checksum,
};
use std::sync::LazyLock;

const SIMD_THRESHOLD: usize = 64;
static LEVEL: LazyLock<Level> = LazyLock::new(Level::new);

/// Compute an RFC 1071 one's-complement sum (without final bitwise complement),
/// matching `plumbd_netstack::wire::checksum::data`.
pub(crate) fn data(bytes: &[u8]) -> u16 {
    if bytes.len() < SIMD_THRESHOLD {
        return data_scalar(bytes);
    }
    dispatch!(*LEVEL, simd => data_simd(simd, bytes))
}

/// Verify the checksum of a complete TCP segment before applying offload.
pub fn verify_tcp(packet: &TcpPacket<&[u8]>, src: &IpAddress, dst: &IpAddress) -> bool {
    let bytes = packet.as_ref();
    net_checksum::combine(&[
        net_checksum::pseudo_header(src, dst, IpProtocol::Tcp, bytes.len() as u32),
        data(bytes),
    ]) == 0xffff
}

/// Recompute the IPv4 header checksum in place for a valid IPv4 header slice.
#[inline]
pub(crate) fn fill_ipv4_header(header: &mut [u8]) {
    debug_assert!(header.len() >= 20 && header.len().is_multiple_of(4));
    header[10] = 0;
    header[11] = 0;
    let sum = !data_scalar(header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
}

pub(crate) fn fill_tcp(packet: &mut TcpPacket<&mut [u8]>, src: &IpAddress, dst: &IpAddress) {
    packet.set_checksum(0);
    let bytes = packet.as_ref();
    let sum = !net_checksum::combine(&[
        net_checksum::pseudo_header(src, dst, IpProtocol::Tcp, bytes.len() as u32),
        data(bytes),
    ]);
    packet.set_checksum(sum);
}

/// Fill a TCP header checksum whose payload remains split across `Bytes` slices.
pub(crate) fn fill_tcp_parts(
    header: &mut TcpPacket<&mut [u8]>,
    payload: &[bytes::Bytes],
    src: &IpAddress,
    dst: &IpAddress,
) {
    header.set_checksum(0);
    let header_bytes = header.as_ref();
    let payload_len: usize = payload.iter().map(bytes::Bytes::len).sum();
    let total_len = header_bytes.len() + payload_len;
    let mut sum = combine_u16(
        net_checksum::pseudo_header(src, dst, IpProtocol::Tcp, total_len as u32),
        data(header_bytes),
    );
    let mut odd = header_bytes.len() & 1 != 0;
    for part in payload {
        if part.is_empty() {
            continue;
        }
        let part_sum = data(part);
        sum = combine_u16(sum, if odd { part_sum.swap_bytes() } else { part_sum });
        odd ^= part.len() & 1 != 0;
    }
    header.set_checksum(!sum);
}

#[inline(always)]
fn combine_u16(a: u16, b: u16) -> u16 {
    let sum = u32::from(a) + u32::from(b);
    let sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

pub(crate) fn fill_udp(packet: &mut UdpPacket<&mut [u8]>, src: &IpAddress, dst: &IpAddress) {
    packet.set_checksum(0);
    let len = usize::from(packet.len());
    debug_assert!(len <= packet.as_ref().len());
    let bytes = &packet.as_ref()[..len];
    let sum = !net_checksum::combine(&[
        net_checksum::pseudo_header(src, dst, IpProtocol::Udp, len as u32),
        data(bytes),
    ]);
    packet.set_checksum(if sum == 0 { 0xffff } else { sum });
}

/// Decrement an IPv4 packet's TTL by 1 and update its header checksum
/// incrementally per RFC 1624 equation 4 without rescanning the header.
#[inline]
pub(crate) fn ipv4_decrement_ttl(packet: &mut [u8]) {
    debug_assert!(packet.len() >= 20 && packet[8] > 1);
    let old_word = u16::from_be_bytes([packet[8], packet[9]]);
    packet[8] -= 1;
    let new_word = u16::from_be_bytes([packet[8], packet[9]]);
    let old_csum = u16::from_be_bytes([packet[10], packet[11]]);
    let sum =
        (!u32::from(old_csum) & 0xffff) + (!u32::from(old_word) & 0xffff) + u32::from(new_word);
    let sum = (sum & 0xffff) + (sum >> 16);
    let new_csum = !(((sum & 0xffff) + (sum >> 16)) as u16);
    packet[10..12].copy_from_slice(&new_csum.to_be_bytes());
}

pub(crate) fn verify_udp(packet: &UdpPacket<&[u8]>, src: &IpAddress, dst: &IpAddress) -> bool {
    if packet.checksum() == 0 {
        // RFC 8200 section 8.1 forbids a zero checksum for ordinary UDP over IPv6.
        return matches!(src, IpAddress::Ipv4(_));
    }
    let len = usize::from(packet.len());
    debug_assert!(len <= packet.as_ref().len());
    let bytes = &packet.as_ref()[..len];
    net_checksum::combine(&[
        net_checksum::pseudo_header(src, dst, IpProtocol::Udp, len as u32),
        data(bytes),
    ]) == 0xffff
}

fn data_scalar(bytes: &[u8]) -> u16 {
    let mut sum = 0u64;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_ne_bytes(*chunk);
        sum = fold_add(sum, (word & 0xffff_ffff) + (word >> 32));
    }
    fold(fold_add(sum, tail_sum(rem)))
}

fn data_simd<S: Simd>(simd: S, bytes: &[u8]) -> u16 {
    simd.vectorize(
        #[inline(always)]
        || {
            let width = S::u8s::LEN;
            let mut acc0 = S::u64s::splat(simd, 0);
            let mut acc1 = S::u64s::splat(simd, 0);

            let mut chunks = bytes.chunks_exact(width * 2);
            for chunk in &mut chunks {
                let (a, b) = chunk.split_at(width);
                let va = S::u8s::from_slice(simd, a).bitcast::<S::u32s>();
                let vb = S::u8s::from_slice(simd, b).bitcast::<S::u32s>();
                acc0 += va.pairwise_widening_add();
                acc1 += vb.pairwise_widening_add();
            }

            let mut rem = chunks.remainder();
            if let Some((head, tail)) = rem.split_at_checked(width) {
                let v = S::u8s::from_slice(simd, head).bitcast::<S::u32s>();
                acc0 += v.pairwise_widening_add();
                rem = tail;
            }

            let mut sum = 0u64;
            for &lane in acc0.as_slice() {
                sum = fold_add(sum, lane);
            }
            for &lane in acc1.as_slice() {
                sum = fold_add(sum, lane);
            }
            fold(fold_add(sum, tail_sum(rem)))
        },
    )
}

#[inline(always)]
fn tail_sum(rem: &[u8]) -> u64 {
    let mut sum = 0u64;
    let (chunks, mut rem) = rem.as_chunks::<4>();
    for chunk in chunks {
        sum += u32::from_ne_bytes(*chunk) as u64;
    }
    if rem.len() >= 2 {
        sum += u16::from_ne_bytes([rem[0], rem[1]]) as u64;
        rem = &rem[2..];
    }
    if let Some(&byte) = rem.first() {
        sum += u16::from_ne_bytes([byte, 0]) as u64;
    }
    sum
}

#[inline(always)]
fn fold_add(a: u64, b: u64) -> u64 {
    let (sum, carry) = a.overflowing_add(b);
    sum + u64::from(carry)
}

#[inline(always)]
fn fold(acc: u64) -> u16 {
    let sum = (acc & 0xffff_ffff) + (acc >> 32);
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = (sum & 0xffff) + (sum >> 16);
    u16::to_be(((sum & 0xffff) + (sum >> 16)) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_netstack_across_lengths_alignments_and_carry_patterns() {
        let mut pattern = Vec::with_capacity(65600);
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..65600 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            pattern.push((state >> 56) as u8);
        }

        for len in (0..=260).chain([511, 512, 1400, 1401, 8192, 60000, 65535]) {
            assert_eq!(
                data(&pattern[..len]),
                net_checksum::data(&pattern[..len]),
                "len={len}"
            );
        }

        for offset in 1..=64 {
            let slice = &pattern[offset..offset + 1403];
            assert_eq!(data(slice), net_checksum::data(slice), "offset={offset}");
        }

        for fill in [0x00u8, 0xff, 0x80, 0x7f] {
            let buf = vec![fill; 65535];
            assert_eq!(data(&buf), net_checksum::data(&buf), "fill={fill:#x}");
            assert_eq!(
                data(&buf[..65534]),
                net_checksum::data(&buf[..65534]),
                "fill={fill:#x} even"
            );
        }
    }

    #[test]
    fn fill_tcp_parts_matches_contiguous_across_odd_and_even_splits() {
        let src = IpAddress::v4(192, 0, 2, 2);
        let dst = IpAddress::v4(198, 18, 0, 1);
        let mut payload = vec![0u8; 4099];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = ((i * 73 + 19) & 0xff) as u8;
        }
        let header_template = [
            0x30, 0x39, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18,
            0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        ];
        for splits in [
            &[1usize, 2, 3, 65, 137, 513, 1401][..],
            &[0, 1, 0, 1, 1, 1, 128, 7][..],
            &[64, 128, 256, 512][..],
            &[4099][..],
        ] {
            let mut parts = Vec::new();
            let mut offset = 0;
            for &len in splits {
                let end = (offset + len).min(payload.len());
                parts.push(bytes::Bytes::copy_from_slice(&payload[offset..end]));
                offset = end;
            }
            if offset < payload.len() {
                parts.push(bytes::Bytes::copy_from_slice(&payload[offset..]));
            }

            let mut contiguous = Vec::with_capacity(header_template.len() + payload.len());
            contiguous.extend_from_slice(&header_template);
            contiguous.extend_from_slice(&payload);
            let mut expected = TcpPacket::new_unchecked(contiguous.as_mut_slice());
            fill_tcp(&mut expected, &src, &dst);
            let expected_sum = expected.checksum();

            let mut header = header_template;
            let mut actual = TcpPacket::new_unchecked(header.as_mut_slice());
            fill_tcp_parts(&mut actual, &parts, &src, &dst);
            assert_eq!(actual.checksum(), expected_sum, "splits={splits:?}");
        }
    }

    #[test]
    fn ipv4_decrement_ttl_matches_full_header_checksum() {
        use plumbd_netstack::wire::Ipv4Packet;
        for ttl in [2u8, 3, 16, 64, 128, 255] {
            for proto in [6u8, 17, 1, 47, 255] {
                for ident in [0u16, 1, 0x1234, 0xfffe, 0xffff] {
                    let mut fast = [
                        0x45,
                        0x00,
                        0x05,
                        0xdc,
                        (ident >> 8) as u8,
                        ident as u8,
                        0x40,
                        0x00,
                        ttl,
                        proto,
                        0x00,
                        0x00,
                        192,
                        0,
                        2,
                        1,
                        198,
                        51,
                        100,
                        2,
                    ];
                    Ipv4Packet::new_unchecked(&mut fast).fill_checksum();
                    let mut slow = fast;
                    ipv4_decrement_ttl(&mut fast);
                    let mut slow_pkt = Ipv4Packet::new_unchecked(&mut slow);
                    slow_pkt.set_hop_limit(ttl - 1);
                    slow_pkt.fill_checksum();
                    assert_eq!(fast, slow, "ttl={ttl} proto={proto} ident={ident:#x}");
                }
            }
        }
    }

    #[test]
    fn fill_udp_matches_netstack() {
        let src4 = [192, 0, 2, 10];
        let dst4 = [198, 51, 100, 20];
        let src_ip4 = IpAddress::Ipv4(src4.into());
        let dst_ip4 = IpAddress::Ipv4(dst4.into());

        let mut fast = vec![0u8; 8 + 1379];
        for (i, b) in fast[8..].iter_mut().enumerate() {
            *b = (i.wrapping_mul(37) ^ 0x5a) as u8;
        }
        let udp_len = fast.len() as u16;
        UdpPacket::new_unchecked(&mut fast).set_src_port(12345);
        UdpPacket::new_unchecked(&mut fast).set_dst_port(53);
        UdpPacket::new_unchecked(&mut fast).set_len(udp_len);
        let mut slow = fast.clone();
        fill_udp(&mut UdpPacket::new_unchecked(&mut fast), &src_ip4, &dst_ip4);
        UdpPacket::new_unchecked(&mut slow).fill_checksum(&src_ip4, &dst_ip4);
        assert_eq!(fast, slow);
        assert!(verify_udp(
            &UdpPacket::new_unchecked(&fast),
            &src_ip4,
            &dst_ip4
        ));
    }
}
