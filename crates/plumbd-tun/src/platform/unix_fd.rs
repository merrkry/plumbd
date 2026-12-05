//! External Unix file descriptor TUN adapter (e.g. Android `VpnService` fd or
//! rootless `socketpair` test harness).
//!
//! Keeps `Arc<OwnedFd>` alive without taking exclusive ownership so the caller's
//! descriptor remains open and reusable across engine restarts after `AsyncFd`
//! deregisters on shutdown.

use crate::{BoundTun, PacketReceive, PacketSend, ReceiveBuffer, Received, Result, TunContext};
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::{Errno, read, write, writev},
};
use std::{
    io::{self, IoSlice},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::unix::AsyncFd;

struct SharedFd(Arc<OwnedFd>);

impl AsFd for SharedFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for SharedFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

struct ExternalReceiver {
    fd: Arc<AsyncFd<SharedFd>>,
}

struct ExternalSender {
    fd: Arc<AsyncFd<SharedFd>>,
}

impl PacketReceive for ExternalReceiver {
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>> {
        loop {
            let mut guard = ready!(self.fd.poll_read_ready(cx))?;
            let lease = buffer
                .lease
                .get_or_insert_with(|| buffer.pool.acquire(65535));
            match read(&*self.fd.get_ref().0, lease.as_mut()) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "external TUN fd closed",
                    )));
                }
                Ok(len) => {
                    let (bytes, allocation_size) = buffer.publish_range(0..len);
                    return Poll::Ready(Ok(Received::new(bytes, allocation_size)));
                }
                Err(Errno::AGAIN | Errno::INTR) => {
                    guard.clear_ready();
                }
                Err(error) => {
                    return Poll::Ready(Err(io::Error::from(error)));
                }
            }
        }
    }
}

impl PacketSend for ExternalSender {
    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.fd.poll_write_ready(cx))?;
            match write(&*self.fd.get_ref().0, bytes) {
                Ok(len) => return Poll::Ready(Ok(len)),
                Err(Errno::AGAIN | Errno::INTR) => {
                    guard.clear_ready();
                }
                Err(error) => return Poll::Ready(Err(io::Error::from(error))),
            }
        }
    }

    async fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> io::Result<()> {
        let mut stack = [IoSlice::new(&[]); 16];
        let mut heap = Vec::new();
        let slices: &[IoSlice<'_>] = if payload.len() < stack.len() {
            stack[0] = IoSlice::new(header);
            let mut count = 1;
            for part in payload {
                let slice = part.as_ref();
                if !slice.is_empty() {
                    stack[count] = IoSlice::new(slice);
                    count += 1;
                }
            }
            &stack[..count]
        } else {
            heap.reserve(payload.len() + 1);
            heap.push(IoSlice::new(header));
            for part in payload {
                let slice = part.as_ref();
                if !slice.is_empty() {
                    heap.push(IoSlice::new(slice));
                }
            }
            &heap
        };

        let expected: usize = slices.iter().map(|s| s.len()).sum();
        loop {
            let mut guard = std::future::poll_fn(|cx| self.fd.poll_write_ready(cx)).await?;
            match writev(&*self.fd.get_ref().0, slices) {
                Ok(len) if len == expected => return Ok(()),
                Ok(_) => return Err(io::Error::other("partial external TUN write")),
                Err(Errno::AGAIN | Errno::INTR) => {
                    guard.clear_ready();
                }
                Err(error) => return Err(io::Error::from(error)),
            }
        }
    }
}

/// Bind a single-queue TUN runner to an externally owned Unix file descriptor.
/// Runs on the caller's Tokio runtime and never closes `fd` when stopped.
pub fn bind_external_fd(
    name: String,
    mtu: usize,
    fd: Arc<OwnedFd>,
    context: TunContext,
) -> Result<BoundTun> {
    crate::validate_runtime_params(mtu, context.udp_idle_timeout, 1)?;
    let flags = fcntl_getfl(&*fd).map_err(io::Error::from)?;
    if !flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(&*fd, flags | OFlags::NONBLOCK).map_err(io::Error::from)?;
    }

    // Register with the caller's Tokio I/O driver before returning so descriptors
    // that pass `fcntl` but cannot be monitored (e.g. regular files on Linux epoll)
    // fail creation immediately rather than after the inbound is committed.
    //
    // SAFETY: `SharedFd` holds an `Arc<OwnedFd>`, so the underlying file
    // descriptor is valid, stays open and refers to the same open file
    // description for the entire lifetime of the `AsyncFd`, and `as_raw_fd`
    // always returns the same descriptor.
    let async_fd = Arc::new(unsafe { AsyncFd::register(SharedFd(fd)) }.map_err(io::Error::from)?);

    let open = move || {
        Ok((
            ExternalReceiver {
                fd: async_fd.clone(),
            },
            ExternalSender { fd: async_fd },
        ))
    };

    Ok(BoundTun {
        name,
        run: Box::pin(crate::endpoint::run_workers(
            vec![open],
            mtu,
            context,
            false,
        )),
    })
}
