use bytes::Bytes;
use plumbd_core::{
    AnyDialer, BoxFuture, BoxStream, ConnMeta, Context, CoreError, Endpoint, PacketIo,
    PlatformHost, Result, SocketHints, TcpConn, TcpDialer, UdpConn, UdpDialer, UdpFlow,
    pool::{Lease, Pool},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    cell::RefCell,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

thread_local! {
    // Synchronous UDP receive scratch shared by sockets on one executor thread.
    // Bounded to at most 32 maximum datagrams regardless of idle flow count.
    static UDP_RECEIVE_SCRATCH: RefCell<Vec<Lease>> = const { RefCell::new(Vec::new()) };
}

struct NativeUdp {
    socket: UdpSocket,
    pool: Pool,
    batch: usize,
    #[cfg(target_os = "linux")]
    sender: crate::udp_batch::Sender,
}

impl NativeUdp {
    fn new(socket: UdpSocket, is_ipv4: bool) -> Self {
        #[cfg(target_os = "linux")]
        if let Err(error) = crate::udp_batch::enable_gro(&socket) {
            tracing::debug!(%error, "UDP GRO unavailable");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = is_ipv4;
        Self {
            socket,
            pool: Pool::shared(),
            batch: 1,
            #[cfg(target_os = "linux")]
            sender: crate::udp_batch::Sender::new(is_ipv4),
        }
    }

    fn receive(
        &self,
        buffers: &mut Vec<Lease>,
        out: &mut Vec<Bytes>,
    ) -> io::Result<(usize, usize)> {
        debug_assert!((1..=32).contains(&self.batch));
        while buffers.len() < self.batch {
            buffers.push(self.pool.acquire(65536));
        }
        let buffers = &mut buffers[..self.batch];
        let mut lengths = [0usize; 32];
        #[cfg(target_os = "linux")]
        let mut segments = [0u16; 32];
        #[cfg(not(target_os = "linux"))]
        let segments = [0u16; 32];

        #[cfg(target_os = "linux")]
        let count = self.socket.try_io(Interest::READABLE, || {
            crate::udp_batch::receive(&self.socket, buffers, &mut lengths, &mut segments)
        })?;
        #[cfg(not(target_os = "linux"))]
        let count = self.socket.try_recv(buffers[0].as_mut()).map(|n| {
            lengths[0] = n;
            1
        })?;

        let before = out.len();
        for (i, buffer) in buffers.iter_mut().enumerate().take(count) {
            let length = lengths[i];
            if length == usize::MAX {
                continue;
            }
            // Compact-copy datagrams using at most half of a 64 KiB receive lease
            // so queued replies never pin disproportionately large scratch slabs.
            let payload = if length > 32768 {
                std::mem::replace(buffer, self.pool.acquire(65536)).freeze(length)
            } else {
                self.pool.copy(&buffer.as_ref()[..length])
            };
            let size = if segments[i] == 0 {
                length.max(1)
            } else {
                usize::from(segments[i])
            };
            let mut offset = 0;
            loop {
                let end = (offset + size).min(length);
                out.push(if offset == 0 && end == length {
                    payload.clone()
                } else {
                    payload.slice(offset..end)
                });
                if end == length {
                    break;
                }
                offset = end;
            }
        }
        Ok((count, out.len() - before))
    }
}

impl PacketIo for NativeUdp {
    fn poll_send(
        &mut self,
        cx: &mut TaskContext<'_>,
        packets: &[Bytes],
    ) -> Poll<io::Result<usize>> {
        if packets.is_empty() {
            return Poll::Ready(Ok(0));
        }
        #[cfg(target_os = "linux")]
        let packets = &packets[..packets.len().min(crate::udp_batch::MAX_BATCH)];
        #[cfg(not(target_os = "linux"))]
        let packets = &packets[..1];
        loop {
            ready!(self.socket.poll_send_ready(cx))?;
            #[cfg(target_os = "linux")]
            let result = self.socket.try_io(Interest::WRITABLE, || {
                self.sender.send(&self.socket, packets)
            });
            #[cfg(not(target_os = "linux"))]
            let result = self.socket.try_send(&packets[0]).map(|_| 1);
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.socket.poll_recv_ready(cx))?;
            let result = UDP_RECEIVE_SCRATCH.with_borrow_mut(|buffers| self.receive(buffers, out));
            let (count, datagrams) = match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => result?,
            };
            let messages = if count == self.batch {
                (count * 2).min(32)
            } else {
                count.max(1)
            };
            self.batch = if cfg!(target_os = "linux") {
                messages.min((32 * count / datagrams.max(1)).max(1))
            } else {
                1
            };
            if datagrams != 0 {
                return Poll::Ready(Ok(datagrams));
            }
        }
    }
}

/// Direct IP-only host network outbound with cross-platform socket protection
/// hooks and batched Linux UDP (`recvmmsg` / `sendmmsg` / GRO / GSO).
pub(crate) struct SystemOutbound {
    platform: Arc<dyn PlatformHost>,
    hints: SocketHints,
}

impl SystemOutbound {
    pub(crate) fn new(platform: Arc<dyn PlatformHost>, hints: SocketHints) -> Self {
        Self { platform, hints }
    }
}

impl TcpDialer<SocketAddr> for SystemOutbound {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, Result<TcpConn>> {
        if let Some(cause) = ctx.cause() {
            return Box::pin(async move { Err(CoreError::Cancelled(cause)) });
        }
        let platform = self.platform.clone();
        let hints = self.hints.clone();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(Endpoint::Ip(addr)),
            remote_addr: Some(addr),
        };
        Box::pin(async move {
            Ok(TcpConn::lazy(meta, move |dial_ctx, _conn_ctx| {
                Box::pin(async move {
                    let stream = dial_tcp_socket(&platform, &hints, &dial_ctx, addr).await?;
                    Ok((Box::pin(stream) as BoxStream, Some(addr)))
                })
            }))
        })
    }
}

impl UdpDialer<SocketAddr> for SystemOutbound {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, Result<UdpConn>> {
        if let Some(cause) = ctx.cause() {
            return Box::pin(async move { Err(CoreError::Cancelled(cause)) });
        }
        let platform = self.platform.clone();
        let hints = self.hints.clone();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(Endpoint::Ip(addr)),
            remote_addr: Some(addr),
        };
        Box::pin(async move {
            Ok(UdpConn::lazy(meta, move |dial_ctx, conn_ctx| {
                Box::pin(async move {
                    let socket = dial_ctx
                        .run(open_udp_socket(&platform, &hints, addr))
                        .await
                        .map_err(CoreError::Cancelled)??;
                    let flow =
                        UdpFlow::from_packet_io(&conn_ctx, NativeUdp::new(socket, addr.is_ipv4()))?;
                    Ok((flow, Some(addr)))
                })
            }))
        })
    }
}

impl AnyDialer for SystemOutbound {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }
}

async fn dial_tcp_socket(
    platform: &Arc<dyn PlatformHost>,
    hints: &SocketHints,
    ctx: &Context,
    addr: SocketAddr,
) -> Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let raw = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    raw.set_nonblocking(true)?;
    raw.set_tcp_nodelay(true)?;
    platform.configure_socket(&raw, hints)?;

    let socket = TcpSocket::from_std_stream(raw.into());
    let stream = ctx
        .run(socket.connect(addr))
        .await
        .map_err(CoreError::Cancelled)??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn open_udp_socket(
    platform: &Arc<dyn PlatformHost>,
    hints: &SocketHints,
    addr: SocketAddr,
) -> Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let bind_addr: SocketAddr = match addr {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => ([0; 16], 0).into(),
    };
    let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    raw.set_nonblocking(true)?;
    platform.configure_socket(&raw, hints)?;
    raw.bind(&bind_addr.into())?;

    let socket = UdpSocket::from_std(raw.into())?;
    socket.connect(addr).await?;
    Ok(socket)
}
