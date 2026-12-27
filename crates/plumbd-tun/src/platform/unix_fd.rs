//! External Unix file descriptor TUN adapter (e.g. Android `VpnService` fd or
//! rootless `socketpair` test harness).
//!
//! Keeps `Arc<OwnedFd>` alive without taking exclusive ownership so the caller's
//! descriptor remains open and reusable across engine restarts after `AsyncFd`
//! deregisters on shutdown.

use crate::Result;
use plumbd_ip::{IpInterface, PacketSend, ReceiveBuffer, Received, SinglePacketReceive};
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::{read, retry_on_intr, write, writev},
};
use std::{
    io::{self, IoSlice},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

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

fn poll_io<'a>(
    mut poll_ready: impl FnMut() -> Poll<io::Result<AsyncFdReadyGuard<'a, SharedFd>>>,
    mut op: impl FnMut(&SharedFd) -> rustix::io::Result<usize>,
) -> Poll<io::Result<usize>> {
    loop {
        let mut guard = ready!(poll_ready())?;
        if let Ok(result) =
            guard.try_io(|fd| retry_on_intr(|| op(fd.get_ref())).map_err(Into::into))
        {
            return Poll::Ready(result);
        }
    }
}

impl SinglePacketReceive for ExternalReceiver {
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>> {
        let len = ready!(poll_io(
            || self.fd.poll_read_ready(cx),
            |fd| read(fd, buffer.prepare(65535)),
        ))?;
        if len == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "external TUN fd closed",
            )));
        }
        let buf = buffer.publish(0..len);
        let size = buf.capacity();
        Poll::Ready(Ok(Received::from_data(buf.into(), size)))
    }
}

impl PacketSend for ExternalSender {
    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        poll_io(|| self.fd.poll_write_ready(cx), |fd| write(fd, bytes))
    }

    async fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> io::Result<()> {
        let mut stack = [IoSlice::new(&[]); 16];
        let heap;
        let slices: &[IoSlice<'_>] = if payload.len() < stack.len() {
            let count = crate::platform::pack_io_slices(&[header], payload, &mut stack);
            &stack[..count]
        } else {
            heap = crate::platform::pack_io_slices_heap(&[header], payload);
            &heap
        };

        let expected: usize = slices.iter().map(|s| s.len()).sum();
        let len = std::future::poll_fn(|cx| {
            poll_io(|| self.fd.poll_write_ready(cx), |fd| writev(fd, slices))
        })
        .await?;
        if len != expected {
            return Err(io::Error::other("partial external TUN write"));
        }
        Ok(())
    }
}

fn register(fd: Arc<OwnedFd>) -> io::Result<AsyncFd<SharedFd>> {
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
    unsafe { AsyncFd::register(SharedFd(fd)) }.map_err(io::Error::from)
}

/// Bind a single-queue TUN runner to an externally owned Unix file descriptor.
/// Runs on the caller's Tokio runtime and never closes `fd` when stopped.
pub fn bind_external_fd(name: String, mtu: u16, fd: Arc<OwnedFd>) -> Result<IpInterface> {
    let async_fd = Arc::new(register(fd)?);
    let queue = (
        ExternalReceiver {
            fd: async_fd.clone(),
        },
        ExternalSender { fd: async_fd },
    );
    Ok(IpInterface::new(name, mtu, vec![queue]))
}

#[tokio::test]
async fn interrupted_io_retries_without_another_readiness_edge() {
    let (device, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let fd = register(Arc::new(device.into())).unwrap();
    peer.send(b"data").unwrap();
    drop(fd.readable().await.unwrap());

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut bytes = [0; 4];
    let mut interrupted = true;
    let read = poll_io(
        || fd.poll_read_ready(&mut cx),
        |fd| {
            if std::mem::take(&mut interrupted) {
                return Err(rustix::io::Errno::INTR);
            }
            read(fd, &mut bytes[..])
        },
    );
    assert!(matches!(read, Poll::Ready(Ok(4))), "{read:?}");
    assert_eq!(&bytes, b"data");
}
