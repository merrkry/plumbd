use bytes::Bytes;
use plumbd_core::{
    AnyDialer, BoxFuture, BoxStream, ConnMeta, Context, CoreError, Endpoint, PacketIo,
    PlatformHost, Result, SocketHints, TcpConn, TcpDialer, UdpConn, UdpDialer, UdpFlow,
    pool::{Lease, Pool},
    udp_mapping::{Mapping, Registration, Replies, UdpMappings},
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

struct SharedSocket {
    socket: Arc<UdpSocket>,
    reader: tokio::task::AbortHandle,
}

impl Drop for SharedSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl SharedSocket {
    fn new(socket: UdpSocket, mapping: &Arc<Mapping<Self>>) -> Self {
        let socket = Arc::new(socket);
        // Keep the socket and the return path alive only during a poll. The
        // pool can then revoke an idle mapping even with the reader parked.
        let weak = Arc::downgrade(mapping);
        let source = Arc::downgrade(&socket);
        let mut receiver = Receiver::new();
        let reader = tokio::spawn(std::future::poll_fn(move |cx| {
            let (Some(mapping), Some(socket)) = (weak.upgrade(), source.upgrade()) else {
                return Poll::Ready(());
            };
            match receiver.poll_recv(cx, &socket, Delivery::Shared(&mapping.replies)) {
                Poll::Ready(Err(err)) => {
                    tracing::debug!(%err, "UDP mapping reader stopped");
                    mapping.close();
                    Poll::Ready(())
                }
                Poll::Ready(Ok(_)) => unreachable!("shared replies are dispatched in place"),
                Poll::Pending => Poll::Pending,
            }
        }))
        .abort_handle();
        Self { socket, reader }
    }
}

struct RoutedSocket {
    peer: SocketAddr,
    route: Registration<SharedSocket>,
    incoming: plumbd_core::queue::Receiver<Bytes>,
    writable: Option<BoxFuture<'static, io::Result<()>>>,
}

struct NativeUdp {
    socket: Arc<UdpSocket>,
    routed: Option<RoutedSocket>,
    receiver: Receiver,
    #[cfg(target_os = "linux")]
    sender: crate::udp_batch::Sender,
}

impl NativeUdp {
    fn new(socket: Arc<UdpSocket>, is_ipv4: bool, routed: Option<RoutedSocket>) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = is_ipv4;
        Self {
            socket,
            routed,
            receiver: Receiver::new(),
            #[cfg(target_os = "linux")]
            sender: crate::udp_batch::Sender::new(is_ipv4),
        }
    }
}

enum Delivery<'a> {
    Private(&'a mut Vec<Bytes>),
    Shared(&'a Replies),
}

struct Receiver {
    pool: Pool,
    batch: usize,
}

impl Receiver {
    fn new() -> Self {
        Self {
            pool: Pool::shared(),
            batch: 1,
        }
    }

    fn receive(
        &self,
        socket: &UdpSocket,
        delivery: &mut Delivery<'_>,
        buffers: &mut Vec<Lease>,
    ) -> io::Result<(usize, usize)> {
        debug_assert!((1..=32).contains(&self.batch));
        while buffers.len() < self.batch {
            buffers.push(self.pool.acquire(65536));
        }
        let buffers = &mut buffers[..self.batch];
        let mut lengths = [0usize; 32];
        let mut sources = [SocketAddr::from(([0; 4], 0)); 32];
        #[cfg(target_os = "linux")]
        let mut segments = [0u16; 32];
        #[cfg(not(target_os = "linux"))]
        let segments = [0u16; 32];

        #[cfg(target_os = "linux")]
        let count = socket.try_io(Interest::READABLE, || {
            crate::udp_batch::receive(
                socket,
                buffers,
                &mut lengths,
                &mut segments,
                matches!(delivery, Delivery::Shared(_)).then_some(&mut sources),
            )
        })?;
        #[cfg(not(target_os = "linux"))]
        let count = socket
            .try_recv_from(buffers[0].as_mut())
            .map(|(n, source)| {
                sources[0] = source;
                lengths[0] = n;
                1
            })?;

        let mut datagrams = 0;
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
                let packet = if offset == 0 && end == length {
                    payload.clone()
                } else {
                    payload.slice(offset..end)
                };
                datagrams += 1;
                match delivery {
                    Delivery::Shared(replies) => replies.deliver(sources[i], packet),
                    Delivery::Private(out) => out.push(packet),
                }
                if end == length {
                    break;
                }
                offset = end;
            }
        }
        Ok((count, datagrams))
    }

    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        socket: &UdpSocket,
        mut delivery: Delivery<'_>,
    ) -> Poll<io::Result<usize>> {
        for _ in 0..32 {
            ready!(socket.poll_recv_ready(cx))?;
            let result = UDP_RECEIVE_SCRATCH
                .with_borrow_mut(|buffers| self.receive(socket, &mut delivery, buffers));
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
            if datagrams != 0 && matches!(delivery, Delivery::Private(_)) {
                return Poll::Ready(Ok(datagrams));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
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
            if let Some(routed) = &mut self.routed {
                if let Some(wait) = &mut routed.writable {
                    ready!(wait.as_mut().poll(cx))?;
                    routed.writable = None;
                }
            } else {
                ready!(self.socket.poll_send_ready(cx))?;
            }
            let target = self.routed.as_ref().map(|r| r.peer);
            #[cfg(target_os = "linux")]
            let result = self.socket.try_io(Interest::WRITABLE, || {
                self.sender.send(&self.socket, packets, target)
            });
            #[cfg(not(target_os = "linux"))]
            let result = match target {
                Some(addr) => self.socket.try_send_to(&packets[0], addr),
                None => self.socket.try_send(&packets[0]),
            }
            .map(|_| 1);
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // writable() supports simultaneous waiters on a shared socket.
                    if let Some(routed) = &mut self.routed {
                        let socket = self.socket.clone();
                        routed.writable = Some(Box::pin(async move { socket.writable().await }));
                    }
                }
                Ok(n) => {
                    if let Some(routed) = &self.routed {
                        let bytes = packets[..n].iter().map(Bytes::len).sum();
                        routed.route.mapping.replies.traffic.sent(bytes, n);
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        if let Some(routed) = &mut self.routed {
            return routed.incoming.poll_recv_many(cx, out, 32).map(Ok);
        }
        self.receiver
            .poll_recv(cx, &self.socket, Delivery::Private(out))
    }
}

/// Direct IP-only host network outbound with cross-platform socket protection
/// hooks and batched Linux UDP (`recvmmsg` / `sendmmsg` / GRO / GSO).
pub(crate) struct SystemOutbound {
    platform: Arc<dyn PlatformHost>,
    hints: SocketHints,
    mappings: Arc<UdpMappings<SharedSocket>>,
}

impl SystemOutbound {
    pub(crate) fn new(platform: Arc<dyn PlatformHost>, hints: SocketHints) -> Self {
        Self {
            platform,
            hints,
            mappings: Arc::default(),
        }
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
        let mappings = self.mappings.clone();
        Box::pin(async move {
            Ok(UdpConn::lazy_routed(
                meta,
                move |dial_ctx, conn_ctx, origin| {
                    Box::pin(async move {
                        let (socket, routed) = if let Some(origin) = origin {
                            let (route, incoming) = mappings.register(origin, addr)?;
                            let mapping = &route.mapping;
                            let shared = mapping
                                .transport
                                .get_or_try_init(|| async {
                                    let socket = bind_udp_socket(&platform, &hints, addr)?;
                                    Ok::<_, CoreError>(SharedSocket::new(socket, mapping))
                                })
                                .await?;
                            let socket = shared.socket.clone();
                            let routed = RoutedSocket {
                                peer: addr,
                                route,
                                incoming,
                                writable: None,
                            };
                            (socket, Some(routed))
                        } else {
                            let socket = bind_udp_socket(&platform, &hints, addr)?;
                            dial_ctx
                                .run(socket.connect(addr))
                                .await
                                .map_err(CoreError::Cancelled)??;
                            (Arc::new(socket), None)
                        };
                        let flow = UdpFlow::from_packet_io(
                            &conn_ctx,
                            NativeUdp::new(socket, addr.is_ipv4(), routed),
                        )?;
                        Ok((flow, Some(addr)))
                    })
                },
            ))
        })
    }
}

impl AnyDialer for SystemOutbound {
    fn connection_pool(&self) -> Option<Arc<dyn plumbd_core::ConnectionPool>> {
        Some(self.mappings.clone())
    }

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

fn bind_udp_socket(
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
    if addr.is_ipv6() && addr.ip().to_canonical().is_ipv6() {
        raw.set_only_v6(true)?;
    }
    platform.configure_socket(&raw, hints)?;
    raw.bind(&bind_addr.into())?;

    let socket = UdpSocket::from_std(raw.into())?;
    #[cfg(target_os = "linux")]
    if let Err(error) = crate::udp_batch::enable_gro(&socket) {
        tracing::debug!(%error, "UDP GRO unavailable");
    }
    Ok(socket)
}
