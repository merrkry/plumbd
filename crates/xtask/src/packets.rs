//! Raw `AF_PACKET` malformed packet injector for TUN hardening verification.
#![cfg(target_os = "linux")]

use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeMap,
    ffi::CString,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const UDP_SRC_PORT: u16 = 22222;
const TCP_SRC_PORT: u16 = 22224;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;

fn checksum_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_header(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload_len: u16,
    bad_cksum: bool,
) -> [u8; 20] {
    let total_len = 20u16.saturating_add(payload_len);
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45;
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[8] = 64;
    hdr[9] = proto;
    hdr[12..16].copy_from_slice(&src.octets());
    hdr[16..20].copy_from_slice(&dst.octets());
    let mut cksum = finish_checksum(checksum_sum(&hdr));
    if bad_cksum {
        cksum ^= 0xFFFF;
    }
    hdr[10..12].copy_from_slice(&cksum.to_be_bytes());
    hdr
}

fn ipv6_header(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload_len: u16) -> [u8; 40] {
    let mut hdr = [0u8; 40];
    hdr[0] = 0x60;
    hdr[4..6].copy_from_slice(&payload_len.to_be_bytes());
    hdr[6] = next_header;
    hdr[7] = 64;
    hdr[8..24].copy_from_slice(&src.octets());
    hdr[24..40].copy_from_slice(&dst.octets());
    hdr
}

fn transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&s.octets());
            pseudo[4..8].copy_from_slice(&d.octets());
            pseudo[9] = proto;
            pseudo[10..12].copy_from_slice(&(segment.len() as u16).to_be_bytes());
            checksum_sum(&pseudo)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s.octets());
            pseudo[16..32].copy_from_slice(&d.octets());
            pseudo[32..36].copy_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo[39] = proto;
            checksum_sum(&pseudo)
        }
        _ => 0,
    };
    sum += checksum_sum(segment);
    finish_checksum(sum)
}

#[derive(Default)]
struct UdpMutation {
    override_len: Option<u16>,
    corrupt_cksum: bool,
    force_zero_cksum: bool,
    bad_ip_cksum: bool,
}

fn build_udp_packet(
    src: IpAddr,
    dst: IpAddr,
    dst_port: u16,
    payload: &[u8],
    mutation: UdpMutation,
) -> Vec<u8> {
    let real_len = (8 + payload.len()) as u16;
    let wire_len = mutation.override_len.unwrap_or(real_len);
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&UDP_SRC_PORT.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&wire_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);

    let cksum = if mutation.force_zero_cksum {
        0u16
    } else {
        let mut c = transport_checksum(src, dst, 17, &udp);
        if c == 0 {
            c = 0xFFFF;
        }
        if mutation.corrupt_cksum {
            c ^= 0xFFFF;
        }
        c
    };
    udp[6..8].copy_from_slice(&cksum.to_be_bytes());

    let mut pkt = Vec::new();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pkt.extend_from_slice(&ipv4_header(
                s,
                d,
                17,
                udp.len() as u16,
                mutation.bad_ip_cksum,
            ));
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pkt.extend_from_slice(&ipv6_header(s, d, 17, udp.len() as u16));
        }
        _ => {}
    }
    pkt.extend_from_slice(&udp);
    pkt
}

fn build_tcp_packet(
    src: IpAddr,
    dst: IpAddr,
    dst_port: u16,
    data_offset_words: u8,
    flags: u8,
    seq: u32,
) -> Vec<u8> {
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&TCP_SRC_PORT.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = data_offset_words << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    let cksum = transport_checksum(src, dst, 6, &tcp);
    tcp[16..18].copy_from_slice(&cksum.to_be_bytes());

    let mut pkt = Vec::new();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pkt.extend_from_slice(&ipv4_header(s, d, 6, tcp.len() as u16, false));
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pkt.extend_from_slice(&ipv6_header(s, d, 6, tcp.len() as u16));
        }
        _ => {}
    }
    pkt.extend_from_slice(&tcp);
    pkt
}

fn build_ipv6_overlapping_fragments(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    dst_port: u16,
    ident: u32,
) -> Vec<Vec<u8>> {
    // Build a valid UDP payload of 1024 bytes starting with "INVALID-overlap".
    let mut body = b"INVALID-overlap".to_vec();
    body.resize(1024, b'X');
    let mut udp = Vec::with_capacity(8 + body.len());
    udp.extend_from_slice(&UDP_SRC_PORT.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(&body);
    let mut cksum = transport_checksum(IpAddr::V6(src), IpAddr::V6(dst), 17, &udp);
    if cksum == 0 {
        cksum = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&cksum.to_be_bytes());

    // Three overlapping fragments per RFC 5722: [0..512), [256..768), [768..end).
    let slices: &[(usize, usize, bool)] =
        &[(0, 512, true), (256, 768, true), (768, udp.len(), false)];
    let mut out = Vec::with_capacity(slices.len());
    for &(start, end, more) in slices {
        let frag_data = &udp[start..end];
        let mut frag_hdr = [0u8; 8];
        frag_hdr[0] = 17; // Next header = UDP
        let off_flags = ((start as u16) & 0xFFF8) | u16::from(more);
        frag_hdr[2..4].copy_from_slice(&off_flags.to_be_bytes());
        frag_hdr[4..8].copy_from_slice(&ident.to_be_bytes());

        let mut pkt = Vec::with_capacity(40 + 8 + frag_data.len());
        pkt.extend_from_slice(&ipv6_header(src, dst, 44, (8 + frag_data.len()) as u16));
        pkt.extend_from_slice(&frag_hdr);
        pkt.extend_from_slice(frag_data);
        out.push(pkt);
    }
    out
}

fn send_raw(fd: &OwnedFd, ifindex: i32, eth_proto: u16, packet: &[u8]) -> Result<()> {
    // SAFETY: `sockaddr_ll` is a plain C struct where zeroed bytes are valid.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = eth_proto.to_be();
    addr.sll_ifindex = ifindex;

    // SAFETY: `fd` is a valid AF_PACKET socket, `packet` and `addr` remain live
    // for the duration of this synchronous `sendto` syscall.
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&addr as *const libc::sockaddr_ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("AF_PACKET sendto failed");
    }
    Ok(())
}

/// Background raw packet injector that feeds malformed IPv4/IPv6 packets and a
/// valid `CONTROL` positive-control datagram into a live TUN interface.
pub struct PacketInjector {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<BTreeMap<&'static str, u64>>>>,
}

impl PacketInjector {
    pub fn start(dev: &str, src: IpAddr, dst: IpAddr, dst_port: u16) -> Result<Self> {
        let c_dev = CString::new(dev).context("invalid device name")?;
        // SAFETY: `c_dev` is a valid NUL-terminated string.
        let ifindex = unsafe { libc::if_nametoindex(c_dev.as_ptr()) };
        if ifindex == 0 {
            bail!("interface `{dev}` not found for AF_PACKET injection");
        }
        let ifindex = i32::try_from(ifindex).context("ifindex overflow")?;

        // SAFETY: creating a raw AF_PACKET socket requires no memory invariants.
        let raw_fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0) };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open AF_PACKET socket (requires CAP_NET_RAW)");
        }
        // SAFETY: `raw_fd` is a freshly created, unowned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let eth_proto = if src.is_ipv4() { ETH_P_IP } else { ETH_P_IPV6 };

        let handle = thread::spawn(move || {
            let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
            let mut seq = 0u64;
            while !stop_flag.load(Ordering::Relaxed) {
                seq += 1;

                // 1. Bad UDP checksum.
                let bad_cksum = build_udp_packet(
                    src,
                    dst,
                    dst_port,
                    format!("INVALID-checksum-{seq}").as_bytes(),
                    UdpMutation {
                        corrupt_cksum: true,
                        ..Default::default()
                    },
                );
                send_raw(&fd, ifindex, eth_proto, &bad_cksum)?;
                *counts.entry("udp-checksum").or_insert(0) += 1;

                // 2. UDP header length < 8.
                let short_udp = build_udp_packet(
                    src,
                    dst,
                    dst_port,
                    format!("INVALID-length-{seq}").as_bytes(),
                    UdpMutation {
                        override_len: Some(7),
                        ..Default::default()
                    },
                );
                send_raw(&fd, ifindex, eth_proto, &short_udp)?;
                *counts.entry("udp-length").or_insert(0) += 1;

                match (src, dst) {
                    (IpAddr::V4(_), IpAddr::V4(_)) => {
                        // 3. Bad IPv4 header checksum.
                        let bad_ip = build_udp_packet(
                            src,
                            dst,
                            dst_port,
                            format!("INVALID-ipcksum-{seq}").as_bytes(),
                            UdpMutation {
                                bad_ip_cksum: true,
                                ..Default::default()
                            },
                        );
                        send_raw(&fd, ifindex, eth_proto, &bad_ip)?;
                        *counts.entry("ipv4-checksum").or_insert(0) += 1;
                    }
                    (IpAddr::V6(s6), IpAddr::V6(d6)) => {
                        // 3. IPv6 zero UDP checksum (forbidden by RFC 8200).
                        let zero_udp = build_udp_packet(
                            src,
                            dst,
                            dst_port,
                            format!("INVALID-zero-udp-{seq}").as_bytes(),
                            UdpMutation {
                                force_zero_cksum: true,
                                ..Default::default()
                            },
                        );
                        send_raw(&fd, ifindex, eth_proto, &zero_udp)?;
                        *counts.entry("ipv6-zero-udp-checksum").or_insert(0) += 1;

                        // 4. Overlapping IPv6 fragments (RFC 5722).
                        for frag in build_ipv6_overlapping_fragments(s6, d6, dst_port, seq as u32) {
                            send_raw(&fd, ifindex, eth_proto, &frag)?;
                        }
                        *counts.entry("ipv6-overlap").or_insert(0) += 1;
                    }
                    _ => {}
                }

                // 5. Invalid TCP SYN+FIN flags.
                let syn_fin = build_tcp_packet(src, dst, dst_port, 5, 0x03, seq as u32);
                send_raw(&fd, ifindex, eth_proto, &syn_fin)?;
                *counts.entry("tcp-flags").or_insert(0) += 1;

                // 6. Invalid TCP data offset (< 5 words).
                let bad_off = build_tcp_packet(src, dst, dst_port, 4, 0x02, seq as u32);
                send_raw(&fd, ifindex, eth_proto, &bad_off)?;
                *counts.entry("tcp-offset").or_insert(0) += 1;

                // 7. Truncated headers.
                let valid_base =
                    build_udp_packet(src, dst, dst_port, b"INVALID-trunc", UdpMutation::default());
                for len in [1usize, 8, 19, 39] {
                    if len < valid_base.len() {
                        send_raw(&fd, ifindex, eth_proto, &valid_base[..len])?;
                        *counts.entry("truncated-header").or_insert(0) += 1;
                    }
                }

                // 8. Valid CONTROL positive-control datagram proving packets traverse TUN.
                let control = build_udp_packet(
                    src,
                    dst,
                    dst_port,
                    format!("CONTROL{seq}").as_bytes(),
                    UdpMutation::default(),
                );
                send_raw(&fd, ifindex, eth_proto, &control)?;
                *counts.entry("positive-control").or_insert(0) += 1;

                thread::sleep(Duration::from_millis(100));
            }
            Ok(counts)
        });

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(mut self) -> Result<BTreeMap<&'static str, u64>> {
        self.stop.store(true, Ordering::Relaxed);
        let Some(handle) = self.handle.take() else {
            return Ok(BTreeMap::new());
        };
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("packet injector thread panicked"))?
    }
}

impl Drop for PacketInjector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
