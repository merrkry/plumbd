//! Linux batched UDP I/O (`UDP_SEGMENT` GSO, `sendmmsg`, `UDP_GRO`, `recvmmsg`)
//! operating directly on connected or shared sockets and `Bytes` payloads.

use bytes::Bytes;
use plumbd_core::pool::Lease;
use socket2::{SockAddr, SockAddrStorage};
use std::{io, net::SocketAddr, os::fd::AsRawFd};
use tokio::net::UdpSocket;

pub(crate) const MAX_BATCH: usize = 32;

const MAX_IPV4_UDP_PAYLOAD: usize = 65507;
const MAX_IPV6_UDP_PAYLOAD: usize = 65527;

pub(crate) struct Sender {
    gso: bool,
    max_gso_payload: usize,
}

impl Sender {
    pub(crate) fn new(is_ipv4: bool) -> Self {
        Self {
            gso: true,
            max_gso_payload: if is_ipv4 {
                MAX_IPV4_UDP_PAYLOAD
            } else {
                MAX_IPV6_UDP_PAYLOAD
            },
        }
    }

    pub(crate) fn send(
        &mut self,
        socket: &UdpSocket,
        packets: &[Bytes],
        target: Option<SocketAddr>,
    ) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        let target = target.map(SockAddr::from);
        let packets = &packets[..packets.len().min(MAX_BATCH)];
        if self.gso && packets.len() > 1 && !packets[0].is_empty() {
            let size = packets[0].len();
            let max_count = self.max_gso_payload / size;
            if max_count > 1 {
                let count = packets
                    .iter()
                    .take(max_count)
                    .take_while(|payload| payload.len() == size)
                    .count();
                if count > 1 {
                    match send_gso(socket, &packets[..count], size as u16, target.as_ref()) {
                        Ok(()) => return Ok(count),
                        Err(error)
                            if matches!(
                                error.raw_os_error(),
                                Some(libc::EINVAL | libc::EIO | libc::ENOPROTOOPT)
                            ) =>
                        {
                            // Kernel/route does not support UDP_SEGMENT; fall back
                            // cleanly and remember for subsequent sends on this socket.
                            self.gso = false;
                        }
                        Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {
                            // Single oversized aggregate (e.g. PMTU limit): fall back
                            // for this burst without disabling GSO permanently.
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        send_mmsg(socket, packets, target.as_ref())
    }
}

fn send_gso(
    socket: &UdpSocket,
    packets: &[Bytes],
    size: u16,
    target: Option<&SockAddr>,
) -> io::Result<()> {
    assert!(!packets.is_empty() && packets.len() <= MAX_BATCH);
    let mut vectors = std::array::from_fn::<_, MAX_BATCH, _>(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    for (vector, payload) in vectors.iter_mut().zip(packets) {
        *vector = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
    }

    // SAFETY: A zeroed `msghdr` is valid. `[usize; 8]` is aligned for `cmsghdr`
    // and larger than `CMSG_SPACE(sizeof(u16))` on all supported Linux ABIs.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut control = [0usize; 8];
    if let Some(addr) = target {
        message.msg_name = addr.as_ptr().cast_mut().cast();
        message.msg_namelen = addr.len();
    }
    message.msg_iov = vectors.as_mut_ptr();
    message.msg_iovlen = packets.len() as _;
    message.msg_control = control.as_mut_ptr().cast();
    // SAFETY: `CMSG_SPACE` performs size arithmetic only.
    message.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
    debug_assert!(message.msg_controllen as usize <= std::mem::size_of_val(&control));

    // SAFETY: Control storage is properly aligned and sized for one `u16`
    // `UDP_SEGMENT` option, and all `packets.len()` payload slices stay live
    // across this synchronous nonblocking `sendmsg` call.
    let sent = unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        assert!(
            !header.is_null(),
            "control buffer too small for UDP_SEGMENT"
        );
        (*header).cmsg_level = libc::SOL_UDP;
        (*header).cmsg_type = libc::UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<u16>(), size);
        libc::sendmsg(
            socket.as_raw_fd(),
            &message,
            (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as _,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    debug_assert_eq!(sent as usize, packets.iter().map(Bytes::len).sum::<usize>());
    Ok(())
}

fn send_mmsg(
    socket: &UdpSocket,
    packets: &[Bytes],
    target: Option<&SockAddr>,
) -> io::Result<usize> {
    assert!(!packets.is_empty() && packets.len() <= MAX_BATCH);
    // SAFETY: Zeroed `mmsghdr` entries are valid; every iovec points to an
    // immutable `Bytes` slice live for this synchronous syscall.
    let mut headers: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
    let mut vectors = std::array::from_fn::<_, MAX_BATCH, _>(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    for (index, payload) in packets.iter().enumerate() {
        if let Some(addr) = target {
            headers[index].msg_hdr.msg_name = addr.as_ptr().cast_mut().cast();
            headers[index].msg_hdr.msg_namelen = addr.len();
        }
        vectors[index] = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        headers[index].msg_hdr.msg_iov = &mut vectors[index];
        headers[index].msg_hdr.msg_iovlen = 1;
    }

    // SAFETY: The optional destination, `headers` and
    // `vectors` stay live across `sendmmsg`.
    let n = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            packets.len() as u32,
            (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as _,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

pub(crate) fn enable_gro(socket: &UdpSocket) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    // SAFETY: `setsockopt` reads one initialized `c_int` and retains no pointer.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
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

pub(crate) fn receive(
    socket: &UdpSocket,
    buffers: &mut [Lease],
    lengths: &mut [usize; MAX_BATCH],
    segments: &mut [u16; MAX_BATCH],
    mut sources: Option<&mut [SocketAddr; MAX_BATCH]>,
) -> io::Result<usize> {
    debug_assert!(!buffers.is_empty() && buffers.len() <= MAX_BATCH);
    // SAFETY: Zeroed `mmsghdr` entries are valid. Each `Lease` is
    // exclusively borrowed for this synchronous nonblocking `recvmmsg`.
    let mut headers: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
    let mut vectors = std::array::from_fn::<_, MAX_BATCH, _>(|_| libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });
    let mut names = std::array::from_fn::<_, MAX_BATCH, _>(|_| SockAddrStorage::zeroed());
    let mut controls = [[0usize; 8]; MAX_BATCH];
    for (index, buffer) in buffers.iter_mut().enumerate() {
        if sources.is_some() {
            headers[index].msg_hdr.msg_name = std::ptr::from_mut(&mut names[index]).cast();
            headers[index].msg_hdr.msg_namelen = size_of::<SockAddrStorage>() as _;
        }
        let bytes = buffer.as_mut();
        vectors[index] = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        headers[index].msg_hdr.msg_iov = &mut vectors[index];
        headers[index].msg_hdr.msg_iovlen = 1;
        headers[index].msg_hdr.msg_control = controls[index].as_mut_ptr().cast();
        headers[index].msg_hdr.msg_controllen = std::mem::size_of_val(&controls[index]) as _;
    }

    // SAFETY: All `buffers.len()` descriptors point to distinct writable leases
    // and `controls` arrays live for the duration of `recvmmsg`.
    let n = unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            buffers.len() as u32,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    for (index, name) in names.into_iter().take(n as usize).enumerate() {
        if let Some(addrs) = sources.as_mut() {
            // SAFETY: recvmmsg filled one aligned sockaddr_storage for each
            // received message on this IPv4 or IPv6 UDP socket.
            let addr = unsafe { SockAddr::new(name, headers[index].msg_hdr.msg_namelen) };
            let Some(source) = addr.as_socket() else {
                lengths[index] = usize::MAX;
                continue;
            };
            addrs[index] = source;
        }
        segments[index] = 0;
        lengths[index] =
            if headers[index].msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                usize::MAX
            } else {
                headers[index].msg_len as usize
            };
        // SAFETY: Kernel wrote within the provided aligned `controls[index]`
        // buffer; `CMSG_NXTHDR` validates bounds against `msg_controllen`.
        unsafe {
            let message = &headers[index].msg_hdr;
            let mut control = libc::CMSG_FIRSTHDR(message);
            while !control.is_null() {
                if (*control).cmsg_level == libc::SOL_UDP && (*control).cmsg_type == libc::UDP_GRO {
                    if (*control).cmsg_len as usize >= libc::CMSG_LEN(4) as usize {
                        let size = std::ptr::read_unaligned(libc::CMSG_DATA(control).cast::<u32>());
                        if size == 0 || size > u16::MAX as u32 {
                            lengths[index] = usize::MAX;
                        } else {
                            segments[index] = size as u16;
                        }
                    } else {
                        lengths[index] = usize::MAX;
                    }
                }
                control = libc::CMSG_NXTHDR(message, control);
            }
        }
    }
    Ok(n as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::pool::Pool;
    use tokio::io::Interest;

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

                let pool = Pool::default();
                let mut buffers: Vec<_> = (0..32).map(|_| pool.acquire(65536)).collect();
                let mut lengths = [0; MAX_BATCH];
                let mut segments = [0; MAX_BATCH];
                let mut sources = [b.local_addr().unwrap(); MAX_BATCH];
                let mut received = Vec::new();
                while received.len() < packets.len() {
                    let count = b
                        .async_io(Interest::READABLE, || {
                            receive(
                                &b,
                                &mut buffers,
                                &mut lengths,
                                &mut segments,
                                shared.then_some(&mut sources),
                            )
                        })
                        .await
                        .unwrap();
                    if shared {
                        assert!(
                            sources[..count]
                                .iter()
                                .all(|s| *s == a.local_addr().unwrap())
                        );
                    }
                    for i in 0..count {
                        let bytes = &buffers[i].as_ref()[..lengths[i]];
                        let size = if segments[i] == 0 {
                            bytes.len()
                        } else {
                            usize::from(segments[i])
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
            let packets = [
                Bytes::new(),
                Bytes::from(vec![1u8; 1472]),
                Bytes::from(vec![2u8; 64000]),
                Bytes::from(vec![3u8; 65536]),
                Bytes::from(vec![4u8; 1]),
            ];
            let sent = a
                .async_io(Interest::WRITABLE, || send_mmsg(&a, &packets, None))
                .await
                .unwrap();
            assert_eq!(sent, 3);
            assert!(send_mmsg(&a, &packets[sent..], None).is_err());
            assert_eq!(send_mmsg(&a, &packets[sent + 1..], None).unwrap(), 1);

            let pool = Pool::default();
            let mut buffers: Vec<_> = (0..4).map(|_| pool.acquire(65536)).collect();
            let mut lengths = [0; MAX_BATCH];
            let mut segments = [0; MAX_BATCH];
            let mut received = Vec::new();
            while received.len() < 4 {
                let count = b
                    .async_io(Interest::READABLE, || {
                        receive(&b, &mut buffers, &mut lengths, &mut segments, None)
                    })
                    .await
                    .unwrap();
                for i in 0..count {
                    received.push(Bytes::copy_from_slice(&buffers[i].as_ref()[..lengths[i]]));
                }
            }
            assert_eq!(
                received,
                vec![
                    packets[0].clone(),
                    packets[1].clone(),
                    packets[2].clone(),
                    packets[4].clone(),
                ]
            );
        }
    }
}
