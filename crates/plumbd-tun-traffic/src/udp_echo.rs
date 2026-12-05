//! Batched UDP echo with an explicit socket buffer, independent of host defaults.
use anyhow::{Result, ensure};
use std::{
    io,
    mem::{MaybeUninit, size_of},
    os::fd::AsRawFd,
};
use tokio::{
    io::Interest,
    net::UdpSocket,
    sync::{oneshot, watch},
    task::JoinHandle,
};

pub fn receive_buffer(socket: &UdpSocket, requested: u32) -> io::Result<u32> {
    let mut bytes = libc::c_int::try_from(requested).map_err(io::Error::other)?;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    if requested != 0 {
        // SAFETY: The live socket owns the fd; setsockopt copies this integer
        // synchronously. This changes only the benchmark server's socket.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&bytes as *const libc::c_int).cast(),
                length,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
    }

    // SAFETY: The writable integer and length have the size required by
    // SO_RCVBUF. Both remain live during this synchronous getsockopt call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut bytes as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    debug_assert_eq!(length as usize, size_of::<libc::c_int>());
    u32::try_from(bytes).map_err(io::Error::other)
}

struct Batch {
    buffers: Vec<Vec<u8>>,
    peers: Vec<MaybeUninit<libc::sockaddr_storage>>,
    peer_lengths: Vec<libc::socklen_t>,
    lengths: Vec<usize>,
    vectors: Vec<libc::iovec>,
    messages: Vec<libc::mmsghdr>,
}

// SAFETY: `Batch` is exclusively owned by one echo task. The raw pointers in
// `vectors` and `messages` are refreshed from `&mut self` before every
// synchronous `recvmmsg`/`sendmmsg` syscall and are never dereferenced across
// await points.
unsafe impl Send for Batch {}

impl Batch {
    fn new(count: usize) -> Self {
        let vectors = vec![
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            };
            count
        ];
        let messages = (0..count)
            .map(|_| {
                // SAFETY: Every field of `libc::mmsghdr` and `libc::msghdr` (including
                // private padding fields on musl) is a C integer or pointer for which
                // all-zero bytes are a valid representation.
                let mut message: libc::mmsghdr = unsafe { MaybeUninit::zeroed().assume_init() };
                message.msg_hdr.msg_iovlen = 1;
                message
            })
            .collect();
        Self {
            buffers: (0..count).map(|_| vec![0; 65536]).collect(),
            peers: (0..count).map(|_| MaybeUninit::uninit()).collect(),
            peer_lengths: vec![0; count],
            lengths: vec![0; count],
            vectors,
            messages,
        }
    }

    fn prepare(&mut self, offset: usize, count: usize, receive: bool) {
        debug_assert!(offset + count <= self.buffers.len());
        let vectors_ptr = self.vectors.as_mut_ptr();
        for index in 0..count {
            let slot = offset + index;
            self.vectors[index] = libc::iovec {
                iov_base: self.buffers[slot].as_mut_ptr().cast(),
                iov_len: if receive {
                    self.buffers[slot].len()
                } else {
                    self.lengths[slot]
                },
            };
            let msg = &mut self.messages[index];
            msg.msg_len = 0;
            msg.msg_hdr.msg_flags = 0;
            msg.msg_hdr.msg_name = self.peers[slot].as_mut_ptr().cast();
            msg.msg_hdr.msg_namelen = if receive {
                size_of::<libc::sockaddr_storage>() as _
            } else {
                self.peer_lengths[slot]
            };
            // SAFETY: `index < count <= self.vectors.len()` and `self.vectors`
            // is never resized after construction.
            msg.msg_hdr.msg_iov = unsafe { vectors_ptr.add(index) };
            msg.msg_hdr.msg_iovlen = 1;
        }
    }

    fn receive(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        let count = self.buffers.len();
        self.prepare(0, count, true);
        // SAFETY: Each message points to a distinct writable payload and peer
        // buffer. All iovecs and messages remain live throughout this synchronous
        // call. MSG_DONTWAIT and a null timeout keep the syscall nonblocking.
        let received = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                self.messages.as_mut_ptr(),
                count as u32,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        debug_assert!(received as usize <= count);
        for (index, message) in self.messages.iter().enumerate().take(received as usize) {
            if message.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                return Err(io::Error::other("truncated batched UDP echo"));
            }
            debug_assert!(message.msg_len as usize <= self.buffers[index].len());
            debug_assert!(
                message.msg_hdr.msg_namelen as usize <= size_of::<libc::sockaddr_storage>()
            );
            self.lengths[index] = message.msg_len as usize;
            self.peer_lengths[index] = message.msg_hdr.msg_namelen;
        }
        Ok(received as usize)
    }

    fn send(&mut self, socket: &UdpSocket, offset: usize, count: usize) -> io::Result<usize> {
        self.prepare(offset, count, false);
        // SAFETY: The previous receive initialized each payload and sockaddr
        // prefix to the recorded lengths. No receive can replace them until the
        // caller finishes sending this batch. All descriptor arrays belong to self.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                self.messages.as_mut_ptr(),
                count as u32,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent == 0 {
            return Err(io::Error::other("batched UDP echo made no progress"));
        }
        debug_assert!(sent as usize <= count);
        for (index, message) in self.messages.iter().enumerate().take(sent as usize) {
            debug_assert_eq!(message.msg_len as usize, self.lengths[offset + index]);
        }
        Ok(sent as usize)
    }
}

pub fn serve(
    socket: UdpSocket,
    mut stopping: oneshot::Receiver<()>,
    count: usize,
    positive_controls: watch::Sender<u64>,
) -> JoinHandle<Result<u64>> {
    tokio::spawn(async move {
        ensure!(
            (1..=32).contains(&count),
            "UDP echo batch must be in 1..=32"
        );
        let mut batch = Batch::new(count);
        let mut controls = 0;
        let mut batches = 0u32;
        loop {
            let received = tokio::select! {
                _ = &mut stopping => return Ok(controls),
                received = socket.async_io(Interest::READABLE, || batch.receive(&socket)) => received?,
            };
            let previous = controls;
            for index in 0..received {
                let bytes = &batch.buffers[index][..batch.lengths[index]];
                ensure!(
                    !bytes.starts_with(b"INVALID"),
                    "malformed datagram reached outbound"
                );
                controls += u64::from(bytes.starts_with(b"CONTROL"));
            }

            let mut offset = 0;
            while offset < received {
                offset += socket
                    .async_io(Interest::WRITABLE, || {
                        batch.send(&socket, offset, received - offset)
                    })
                    .await?;
            }
            if controls != previous {
                positive_controls.send_replace(controls);
            }
            batches = batches.wrapping_add(1);
            if batches.is_multiple_of(16) {
                tokio::task::yield_now().await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn echo_preserves_peers_and_datagram_boundaries() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let socket = UdpSocket::bind(address).await.unwrap();
            let peer = socket.local_addr().unwrap();
            let a = UdpSocket::bind(address).await.unwrap();
            let b = UdpSocket::bind(address).await.unwrap();
            let (stop, stopping) = oneshot::channel();
            let (controls_tx, _controls_rx) = watch::channel(0);
            let server = serve(socket, stopping, 32, controls_tx);
            a.send_to(b"", peer).await.unwrap();
            b.send_to(&vec![42; 60000], peer).await.unwrap();
            let mut bytes = vec![0; 65536];
            let n = tokio::time::timeout(Duration::from_secs(5), a.recv(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 0);
            let n = tokio::time::timeout(Duration::from_secs(5), b.recv(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes[..n], vec![42; 60000]);
            stop.send(()).unwrap();
            assert_eq!(server.await.unwrap().unwrap(), 0);
        }
    }
}
