//! Salamander UDP obfuscation (`[salt: 8B][payload XOR BLAKE2b-256(pwd || salt)]`)
//! and `quinn::AsyncUdpSocket` adapters for carrier chaining and non-GRO server mode.

use blake2::{Blake2b, Digest, digest::consts::U32};
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{UdpFlow, UdpFlowReceiver, UdpFlowSender};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use rand::RngExt;
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
};
use tokio::sync::Notify;

/// Sticky one-shot signal used by [`CarrierUdpSocket`] to notify the session
/// watcher without lost wakeups.
#[derive(Default)]
pub(crate) struct ClosedSignal {
    closed: AtomicBool,
    notify: Notify,
}

impl ClosedSignal {
    pub(crate) fn signal(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    pub(crate) async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

const SALT_LEN: usize = 8;

/// Compute the 32-byte Salamander keystream mask: `BLAKE2b-256(password || salt)`.
pub(crate) fn salamander_mask(password: &[u8], salt: &[u8; SALT_LEN]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(password);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut mask = [0u8; 32];
    mask.copy_from_slice(&digest);
    mask
}

fn xor_with_mask(data: &mut [u8], mask: &[u8; 32]) {
    let (chunks, rem) = data.as_chunks_mut::<32>();
    for chunk in chunks {
        for (b, m) in chunk.iter_mut().zip(mask) {
            *b ^= *m;
        }
    }
    for (b, m) in rem.iter_mut().zip(mask) {
        *b ^= *m;
    }
}

pub(crate) fn obfuscate_into(password: &[u8], plain: &[u8], out: &mut Vec<u8>) {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill(&mut salt);
    let mask = salamander_mask(password, &salt);
    out.clear();
    out.reserve(SALT_LEN + plain.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(plain);
    xor_with_mask(&mut out[SALT_LEN..], &mask);
}

pub(crate) fn deobfuscate_in_place(password: &[u8], buf: &mut [u8]) -> Option<usize> {
    if buf.len() < SALT_LEN {
        return None;
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&buf[..SALT_LEN]);
    let mask = salamander_mask(password, &salt);
    let plain_len = buf.len() - SALT_LEN;
    xor_with_mask(&mut buf[SALT_LEN..], &mask);
    buf.copy_within(SALT_LEN.., 0);
    Some(plain_len)
}

/// `quinn::AsyncUdpSocket` wrapper applying Salamander XOR obfuscation to every packet.
pub(crate) struct SalamanderSocket<S> {
    inner: Arc<S>,
    password: Arc<[u8]>,
    send_scratch: Mutex<Vec<u8>>,
}

impl<S> fmt::Debug for SalamanderSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderSocket").finish()
    }
}

impl<S: AsyncUdpSocket> SalamanderSocket<S> {
    pub(crate) fn wrap(inner: S, password: &str) -> Self {
        Self {
            inner: Arc::new(inner),
            password: Arc::from(password.as_bytes()),
            send_scratch: Mutex::new(Vec::with_capacity(2048)),
        }
    }
}

impl<S: AsyncUdpSocket> AsyncUdpSocket for SalamanderSocket<S> {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // Salamander never uses GSO segmentation; each datagram gets a fresh salt.
        let mut scratch = self.send_scratch.lock();
        let stride = transmit.segment_size.unwrap_or(transmit.contents.len());
        if stride == 0 {
            obfuscate_into(&self.password, transmit.contents, &mut scratch);
            let obfs = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &scratch,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            return self.inner.try_send(&obfs);
        }
        for chunk in transmit.contents.chunks(stride) {
            obfuscate_into(&self.password, chunk, &mut scratch);
            let obfs = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &scratch,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&obfs)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(count)) => {
                    let mut kept = 0usize;
                    for i in 0..count {
                        let m = meta[i];
                        let len = m.len;
                        if len < SALT_LEN || len > bufs[i].len() || m.stride < len {
                            continue;
                        }
                        if let Some(plain_len) =
                            deobfuscate_in_place(&self.password, &mut bufs[i][..len])
                        {
                            if kept != i {
                                let (left, right) = bufs.split_at_mut(i);
                                left[kept][..plain_len].copy_from_slice(&right[0][..plain_len]);
                            }
                            meta[kept] = RecvMeta {
                                len: plain_len,
                                stride: plain_len,
                                ..m
                            };
                            kept += 1;
                        }
                    }
                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                    // All packets in this batch were invalid; poll again.
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Server-side non-GRO `tokio::net::UdpSocket` adapter for Salamander obfuscation
/// (GRO packet aggregation is incompatible with per-packet Salamander salts).
#[cfg(feature = "server")]
#[derive(Debug)]
pub(crate) struct NativeUdpSocket {
    socket: tokio::net::UdpSocket,
    local: SocketAddr,
}

#[cfg(feature = "server")]
impl NativeUdpSocket {
    pub(crate) fn new(socket: tokio::net::UdpSocket) -> io::Result<Self> {
        let local = socket.local_addr()?;
        Ok(Self { socket, local })
    }
}

#[cfg(feature = "server")]
impl AsyncUdpSocket for NativeUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        #[derive(Debug)]
        struct NativePoller(Arc<NativeUdpSocket>);
        impl UdpPoller for NativePoller {
            fn poll_writable(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                self.0.socket.poll_send_ready(cx)
            }
        }
        Box::pin(NativePoller(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        match self
            .socket
            .try_send_to(transmit.contents, transmit.destination)
        {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Err(err),
            // Swallow transient per-packet send errors (EPERM, ENETUNREACH, EMSGSIZE, etc.)
            // matching quinn-udp so a single unreachable peer never kills the server driver.
            Err(_) => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(first_buf) = bufs.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        loop {
            let mut rbuf = tokio::io::ReadBuf::new(first_buf);
            match self.socket.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err))
                    if plumbd_proto::is_transient_udp_recv_error(&err)
                        || err.kind() == io::ErrorKind::ConnectionAborted =>
                {
                    continue;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(addr)) => {
                    let len = rbuf.filled().len();
                    meta[0] = RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

/// Bridges a [`plumbd_core::UdpFlow`] carrier into a [`quinn::AsyncUdpSocket`] so
/// Hysteria 2 clients can run directly over `SystemOutbound` or chained through
/// SOCKS5 / Shadowsocks 2022 UDP carriers.
pub(crate) struct CarrierUdpSocket {
    tx: UdpFlowSender,
    rx: Mutex<UdpFlowReceiver>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    on_closed: Arc<ClosedSignal>,
}

impl fmt::Debug for CarrierUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierUdpSocket")
            .field("remote_addr", &self.remote_addr)
            .finish()
    }
}

impl CarrierUdpSocket {
    pub(crate) fn new(
        flow: UdpFlow,
        remote_addr: SocketAddr,
        on_closed: Arc<ClosedSignal>,
    ) -> Self {
        let (tx, rx) = flow.split();
        let local_ip = if remote_addr.is_ipv6() {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let local_addr = SocketAddr::new(local_ip, 0);
        Self {
            tx,
            rx: Mutex::new(rx),
            remote_addr,
            local_addr,
            on_closed,
        }
    }
}

impl AsyncUdpSocket for CarrierUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        #[derive(Debug)]
        struct ReadyPoller;
        impl UdpPoller for ReadyPoller {
            fn poll_writable(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let stride = transmit.segment_size.unwrap_or(transmit.contents.len());
        if stride == 0 {
            if self
                .tx
                .try_send(Bytes::copy_from_slice(transmit.contents))
                .is_err()
                && self.tx.is_closed()
            {
                // Signal closure asynchronously rather than returning a fatal error to Quinn
                // (which would kill ConnectionDriver without closing the Connection).
                self.on_closed.signal();
            }
            return Ok(());
        }
        for chunk in transmit.contents.chunks(stride) {
            if self.tx.try_send(Bytes::copy_from_slice(chunk)).is_err() && self.tx.is_closed() {
                self.on_closed.signal();
                break;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(first_buf) = bufs.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        let mut rx = self.rx.lock();
        loop {
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // Notify the session watcher to close `quinn::Connection` explicitly,
                    // keeping EndpointDriver alive until `connection.close()` completes.
                    self.on_closed.signal();
                    return Poll::Pending;
                }
                Poll::Ready(Some(pkt)) => {
                    if pkt.len() > first_buf.len() {
                        continue;
                    }
                    first_buf[..pkt.len()].copy_from_slice(&pkt);
                    meta[0] = RecvMeta {
                        addr: self.remote_addr,
                        len: pkt.len(),
                        stride: pkt.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_mask_matches_reference_test_vector_and_round_trips() {
        let mask = salamander_mask(b"password", b"12345678");
        assert_eq!(
            mask,
            [
                197, 90, 225, 129, 19, 195, 33, 34, 35, 16, 153, 70, 35, 109, 78, 144, 55, 146, 88,
                207, 10, 97, 201, 97, 20, 120, 18, 38, 105, 109, 106, 208
            ]
        );

        let plain = b"hello hysteria2 salamander payload!";
        let mut wire = Vec::new();
        obfuscate_into(b"password", plain, &mut wire);
        assert_eq!(wire.len(), SALT_LEN + plain.len());
        let plain_len = deobfuscate_in_place(b"password", &mut wire).unwrap();
        assert_eq!(&wire[..plain_len], plain);
        assert!(deobfuscate_in_place(b"password", &mut [0u8; 4]).is_none());
    }
}
