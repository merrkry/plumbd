//! Linux batched UDP I/O (`UDP_SEGMENT` GSO, `sendmmsg`, `UDP_GRO`, `recvmmsg`)
//! for connected flows, shared mappings, and addressed datagram transports.

use crate::server::{RecvMeta, RecvSlot};
use socket2::{SockAddr, SockAddrStorage};
use std::{io, mem::MaybeUninit, net::SocketAddr, os::fd::AsRawFd};
use tokio::net::UdpSocket;

const MAX_BATCH: usize = 64;

const MAX_IPV4_UDP_PAYLOAD: usize = 65507;
const MAX_IPV6_UDP_PAYLOAD: usize = 65527;

pub(crate) fn prepare_socket(socket: &UdpSocket) -> io::Result<()> {
    // Linux reports twice the requested socket buffer size. Allow room for
    // bursts of up to 64 full-size UDP frames without shrinking larger buffers.
    const TARGET: usize = MAX_BATCH * 65536;
    let sock = socket2::SockRef::from(socket);
    if sock.send_buffer_size().is_ok_and(|size| size / 2 < TARGET) {
        let _ = sock.set_send_buffer_size(TARGET);
    }
    if sock.recv_buffer_size().is_ok_and(|size| size / 2 < TARGET) {
        let _ = sock.set_recv_buffer_size(TARGET);
    }
    enable_gro(socket)
}

/// Request UDP Generic Receive Offload without changing socket buffer limits.
pub fn enable_gro(socket: &UdpSocket) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let enabled: libc::c_int = 1;
    // SAFETY: `setsockopt` reads one initialized `c_int` and retains no pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_UDP,
            libc::UDP_GRO,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Receive a batch of UDP messages. The returned prefix includes skipped
/// messages with missing metadata, so the caller can consume a whole batch.
pub fn try_recv_batch<B: AsMut<[u8]>>(
    socket: &UdpSocket,
    slots: &mut [RecvSlot<B>],
) -> io::Result<usize> {
    let count = slots.len().min(MAX_BATCH);
    if count == 0 {
        return Ok(0);
    }
    let mut headers = [MaybeUninit::<libc::mmsghdr>::uninit(); MAX_BATCH];
    let mut vectors = [MaybeUninit::<libc::iovec>::uninit(); MAX_BATCH];
    let mut names = [MaybeUninit::<libc::sockaddr_in6>::uninit(); MAX_BATCH];
    let mut controls = [MaybeUninit::<[usize; 8]>::uninit(); MAX_BATCH];

    for (index, slot) in slots.iter_mut().take(count).enumerate() {
        let bytes = slot.buffer.as_mut();
        let iov = vectors[index].write(libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        });
        // SAFETY: Zeroed `mmsghdr` initializes any platform padding fields safely.
        let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
        hdr.msg_hdr.msg_name = names[index].as_mut_ptr().cast();
        hdr.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in6>() as _;
        hdr.msg_hdr.msg_iov = iov;
        hdr.msg_hdr.msg_iovlen = 1;
        hdr.msg_hdr.msg_control = controls[index].as_mut_ptr().cast();
        hdr.msg_hdr.msg_controllen = size_of::<[usize; 8]>() as _;
        headers[index].write(hdr);
    }

    // SAFETY: All `count` descriptors are initialized and point to distinct
    // writable slots, `names`, and `controls` entries valid for `recvmmsg`.
    let n = unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr().cast(),
            count as u32,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let received = n as usize;
    for index in 0..received {
        // SAFETY: `index < received <= count`, so `headers[index]` was initialized above.
        let entry = unsafe { headers[index].assume_init_ref() };
        if entry.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            slots[index].meta = None;
            continue;
        }
        // A UDP source fits in sockaddr_in6 on Linux. Only expand the
        // addresses actually returned by recvmmsg into socket2 storage.
        const { assert!(size_of::<libc::sockaddr_in>() <= size_of::<libc::sockaddr_in6>()) };
        let len = entry.msg_hdr.msg_namelen as usize;
        if len != size_of::<libc::sockaddr_in>() && len != size_of::<libc::sockaddr_in6>() {
            slots[index].meta = None;
            continue;
        }
        let mut name = SockAddrStorage::zeroed();
        // SAFETY: An IPv4 or IPv6 UDP socket returned a complete address of
        // this length. The remaining bytes of the larger storage stay zero.
        let addr = unsafe {
            std::ptr::copy_nonoverlapping(
                names[index].as_ptr().cast::<u8>(),
                std::ptr::from_mut(&mut name).cast(),
                len,
            );
            SockAddr::new(name, entry.msg_hdr.msg_namelen)
        };
        let Some(peer) = addr.as_socket() else {
            slots[index].meta = None;
            continue;
        };
        let mut segment_size = 0u16;
        let mut valid = true;
        // SAFETY: Kernel wrote within `controls[index]` up to `msg_controllen`.
        // `CMSG_NXTHDR` validates bounds against `msg_controllen`.
        unsafe {
            let message = &entry.msg_hdr;
            let mut control = libc::CMSG_FIRSTHDR(message);
            while !control.is_null() {
                if (*control).cmsg_level == libc::SOL_UDP && (*control).cmsg_type == libc::UDP_GRO {
                    let cmsg_len = (*control).cmsg_len as usize;
                    if cmsg_len >= libc::CMSG_LEN(4) as usize {
                        let size = std::ptr::read_unaligned(libc::CMSG_DATA(control).cast::<u32>());
                        if size == 0 || size > u16::MAX as u32 {
                            valid = false;
                        } else {
                            segment_size = size as u16;
                        }
                    } else if cmsg_len >= libc::CMSG_LEN(2) as usize {
                        let size = std::ptr::read_unaligned(libc::CMSG_DATA(control).cast::<u16>());
                        if size == 0 {
                            valid = false;
                        } else {
                            segment_size = size;
                        }
                    } else {
                        valid = false;
                    }
                }
                control = libc::CMSG_NXTHDR(message, control);
            }
        }
        slots[index].meta = valid.then_some(RecvMeta {
            len: entry.msg_len as usize,
            segment_size,
            peer,
        });
    }
    Ok(received)
}

/// A connected socket can omit the destination on each send. Its address
/// family still determines how many UDP payload bytes fit in one aggregate.
#[derive(Clone, Copy, PartialEq)]
enum Destination {
    Connected { ipv4: bool },
    Peer(SocketAddr),
}

impl Destination {
    fn max_payload(self) -> usize {
        let ipv4 = match self {
            Self::Connected { ipv4 } => ipv4,
            Self::Peer(peer) => peer.is_ipv4(),
        };
        if ipv4 {
            MAX_IPV4_UDP_PAYLOAD
        } else {
            MAX_IPV6_UDP_PAYLOAD
        }
    }
}

/// Batch state for a flow sending to one connected or explicitly named peer.
pub struct Sender {
    ipv4: bool,
    gso: bool,
}

impl Sender {
    pub fn new(ipv4: bool) -> Self {
        Self { ipv4, gso: true }
    }

    /// Return the number of datagrams accepted, which may be a prefix.
    pub fn send(
        &mut self,
        socket: &UdpSocket,
        packets: &[bytes::Bytes],
        target: Option<SocketAddr>,
    ) -> io::Result<usize> {
        let destination = target.map_or(
            Destination::Connected { ipv4: self.ipv4 },
            Destination::Peer,
        );
        send_batch(socket, packets.len(), &mut self.gso, |i| {
            (&packets[i], destination)
        })
    }
}

pub(crate) fn try_send_batch(
    socket: &UdpSocket,
    packets: &[(&[u8], SocketAddr)],
    gso: &mut bool,
) -> io::Result<usize> {
    send_batch(socket, packets.len(), gso, |i| {
        (packets[i].0, Destination::Peer(packets[i].1))
    })
}

// One kernel message may describe several equal-size datagrams followed
// by a short tail. Never aggregate an empty datagram or cross a peer boundary.
fn send_batch<'a>(
    socket: &UdpSocket,
    count: usize,
    gso: &mut bool,
    packet: impl Fn(usize) -> (&'a [u8], Destination),
) -> io::Result<usize> {
    let count = count.min(MAX_BATCH);
    if count == 0 {
        return Ok(0);
    }
    let mut aggregate = *gso;
    loop {
        let mut headers = [MaybeUninit::<libc::mmsghdr>::uninit(); MAX_BATCH];
        let mut vectors = [MaybeUninit::<libc::iovec>::uninit(); MAX_BATCH];
        let mut addrs = [const { MaybeUninit::<SockAddr>::uninit() }; MAX_BATCH];
        let mut controls = [MaybeUninit::<[usize; 4]>::uninit(); MAX_BATCH];
        let mut ends = [0; MAX_BATCH];
        let mut messages = 0;
        let mut remaining = &mut vectors[..count];
        let mut packets = (0..count).map(&packet).peekable();
        while let Some((first, target)) = packets.next() {
            let size = first.len();
            let max = target.max_payload();
            let mut total = size;
            remaining[0].write(vector(first));
            let mut n = 1;
            if aggregate && size != 0 {
                while let Some((payload, _)) = packets.next_if(|(payload, dest)| {
                    *dest == target
                        && !payload.is_empty()
                        && payload.len() <= size
                        && total + payload.len() <= max
                }) {
                    remaining[n].write(vector(payload));
                    total += payload.len();
                    n += 1;
                    if payload.len() < size {
                        break;
                    }
                }
            }

            let (group, rest) = remaining.split_at_mut(n);
            remaining = rest;
            // SAFETY: Zeroing supplies null pointers for optional fields.
            let entry = headers[messages].write(unsafe { std::mem::zeroed() });
            let msg = &mut entry.msg_hdr;
            if let Destination::Peer(peer) = target {
                let addr = addrs[messages].write(SockAddr::from(peer));
                msg.msg_name = addr.as_ptr().cast_mut().cast();
                msg.msg_namelen = addr.len();
            }
            msg.msg_iov = group.as_mut_ptr().cast();
            msg.msg_iovlen = n as _;
            if n > 1 {
                debug_assert!(size <= max);
                set_segment_size(msg, controls[messages].write([0; 4]), size as u16);
            }
            ends[messages] = count - remaining.len();
            messages += 1;
        }

        // SAFETY: The first `messages` headers are initialized and reference
        // live addresses, controls and disjoint, initialized iovec slices.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                headers.as_mut_ptr().cast(),
                messages as u32,
                (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as _,
            )
        };
        if sent > 0 {
            // sendmmsg reports messages. The caller advances by datagrams.
            return Ok(ends[sent as usize - 1]);
        }
        if sent == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let error = io::Error::last_os_error();
        if ends[0] == 1 {
            return Err(error);
        }
        // Nothing was accepted. Retry without GSO for this burst on PMTU
        // errors, or for this socket on kernels that reject UDP_SEGMENT.
        match error.raw_os_error() {
            Some(libc::EINVAL | libc::EIO | libc::ENOPROTOOPT) => *gso = false,
            Some(libc::EMSGSIZE) => {}
            _ => return Err(error),
        }
        aggregate = false;
    }
}

fn vector(payload: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    }
}

fn set_segment_size(msg: &mut libc::msghdr, control: &mut [usize; 4], size: u16) {
    // SAFETY: CMSG_SPACE performs size arithmetic only.
    let len = unsafe { libc::CMSG_SPACE(2) } as usize;
    assert!(len <= size_of_val(control));
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = len as _;
    // SAFETY: usize alignment and the checked space above accommodate
    // one Linux cmsghdr and a two-byte UDP_SEGMENT option.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(msg);
        assert!(!header.is_null());
        (*header).cmsg_level = libc::SOL_UDP;
        (*header).cmsg_type = libc::UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<u16>(), size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::DatagramSocket;
    use bytes::Bytes;
    use std::future::poll_fn;
    use tokio::io::Interest;

    #[tokio::test]
    async fn batch_preserves_short_tails_empty_datagrams_and_destinations() -> io::Result<()> {
        let sender = UdpSocket::bind("127.0.0.1:0").await?;
        let rx = UdpSocket::bind("127.0.0.1:0").await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let dest = rx.local_addr()?;
        let socket: &dyn DatagramSocket = &sender;
        let receiver: &dyn DatagramSocket = &rx;
        let _ = receiver.enable_gro();
        let mut slots = [RecvSlot::new(4096), RecvSlot::new(4096)];
        for mut gso in [true, false] {
            let packets: [(&[u8], _); 5] = [
                (&[1; 512], dest),
                (&[2; 512], dest),
                (&[3; 7], dest),
                (b"other", other.local_addr()?),
                (&[], dest),
            ];
            let mut sent = 0;
            while sent < packets.len() {
                let n =
                    poll_fn(|cx| socket.poll_send_batch(cx, &packets[sent..], &mut gso)).await?;
                assert!((1..=packets.len() - sent).contains(&n));
                sent += n;
            }
            let mut actual = Vec::new();
            while actual.len() < 4 {
                let n = poll_fn(|cx| receiver.poll_recv_batch(cx, &mut slots)).await?;
                for slot in &slots[..n] {
                    let info = slot.meta.unwrap();
                    assert_eq!(info.peer, sender.local_addr()?);
                    let bytes = &slot.buffer[..info.len];
                    if info.segment_size == 0 {
                        actual.push(bytes.to_vec());
                    } else {
                        actual.extend(
                            bytes
                                .chunks(usize::from(info.segment_size))
                                .map(<[u8]>::to_vec),
                        );
                    }
                }
            }
            assert_eq!(actual, [vec![1; 512], vec![2; 512], vec![3; 7], vec![]]);
            let mut data = [0; 8];
            let (len, peer) = other.recv_from(&mut data).await?;
            assert_eq!(&data[..len], b"other");
            assert_eq!(peer, sender.local_addr()?);
        }
        sender.send_to(b"too long", dest).await?;
        let mut short = [RecvSlot::new(2)];
        short[0].meta = slots[0].meta;
        assert_eq!(
            poll_fn(|cx| receiver.poll_recv_batch(cx, &mut short)).await?,
            1
        );
        assert!(short[0].meta.is_none());
        Ok(())
    }
    #[tokio::test]
    async fn gso_and_gro_preserve_payloads_across_ipv4_and_ipv6() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            for (gro, shared) in [(false, false), (true, false), (false, true), (true, true)] {
                let a = UdpSocket::bind(address).await.unwrap();
                let b = UdpSocket::bind(address).await.unwrap();
                let target = shared.then(|| b.local_addr().unwrap());
                if !shared {
                    a.connect(b.local_addr().unwrap()).await.unwrap();
                    b.connect(a.local_addr().unwrap()).await.unwrap();
                }
                if gro {
                    let _ = enable_gro(&b);
                }
                let packets: Vec<Bytes> = (0..32u8).map(|i| Bytes::from(vec![i; 1024])).collect();
                let mut sender = Sender::new(b.local_addr().unwrap().is_ipv4());
                let sent = a
                    .async_io(Interest::WRITABLE, || sender.send(&a, &packets, target))
                    .await
                    .unwrap();
                assert_eq!(sent, 32);

                let mut buffers: Vec<_> = (0..32).map(|_| RecvSlot::new(65536)).collect();
                let mut received = Vec::new();
                while received.len() < packets.len() {
                    let count = b
                        .async_io(Interest::READABLE, || try_recv_batch(&b, &mut buffers))
                        .await
                        .unwrap();
                    for slot in &buffers[..count] {
                        let meta = slot.meta.unwrap();
                        assert_eq!(meta.peer, a.local_addr().unwrap());
                        let bytes = &slot.buffer[..meta.len];
                        let size = if meta.segment_size == 0 {
                            bytes.len()
                        } else {
                            usize::from(meta.segment_size)
                        };
                        received.extend(bytes.chunks(size).map(Bytes::copy_from_slice));
                    }
                }
                assert_eq!(received, packets);
            }
        }
    }

    #[tokio::test]
    async fn send_mmsg_preserves_empty_datagrams_and_reports_oversized_suffix() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let a = UdpSocket::bind(address).await.unwrap();
            let b = UdpSocket::bind(address).await.unwrap();
            a.connect(b.local_addr().unwrap()).await.unwrap();
            b.connect(a.local_addr().unwrap()).await.unwrap();
            // The first two groups each use one kernel message when GSO is
            // available. The error must still leave a prefix of six datagrams.
            let packets = [
                Bytes::from(vec![1; 1472]),
                Bytes::from(vec![2; 7]),
                Bytes::from(vec![3; 1024]),
                Bytes::from(vec![4; 1024]),
                Bytes::new(),
                Bytes::from(vec![5; 64000]),
                Bytes::from(vec![6; 65536]),
                Bytes::from(vec![7; 1]),
            ];
            let mut sender = Sender::new(b.local_addr().unwrap().is_ipv4());
            let sent = a
                .async_io(Interest::WRITABLE, || sender.send(&a, &packets, None))
                .await
                .unwrap();
            assert_eq!(sent, 6);
            assert!(sender.send(&a, &packets[sent..], None).is_err());
            assert_eq!(sender.send(&a, &packets[sent + 1..], None).unwrap(), 1);

            let mut buffers: Vec<_> = (0..4).map(|_| RecvSlot::new(65536)).collect();
            let mut received = Vec::new();
            while received.len() < sent + 1 {
                let count = b
                    .async_io(Interest::READABLE, || try_recv_batch(&b, &mut buffers))
                    .await
                    .unwrap();
                for slot in &buffers[..count] {
                    received.push(Bytes::copy_from_slice(
                        &slot.buffer[..slot.meta.unwrap().len],
                    ));
                }
            }
            assert_eq!(&received[..sent], &packets[..sent]);
            assert_eq!(&received[sent..], &packets[sent + 1..]);
        }
    }
}
