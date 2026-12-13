use bytes::Bytes;
use plumbd_core::{
    AnyDialer, BoxFuture, BoxStream, ConnMeta, Context, CoreError, Endpoint, PacketIo,
    PlatformHost, Result, SocketHints, TcpConn, TcpDialer, UdpConn, UdpDialer, UdpFlow,
    pool::{Lease, Pool},
    udp_mapping::{Registration, UdpMappings},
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
    reader: Arc<tokio::sync::Mutex<()>>,
}

type Reader = tokio::sync::OwnedMutexGuard<()>;

struct RoutedSocket {
    peer: SocketAddr,
    route: Registration<SharedSocket>,
    incoming: plumbd_core::queue::Receiver<Bytes>,
    reader: Arc<tokio::sync::Mutex<()>>,
    waiting: Option<BoxFuture<'static, Reader>>,
    reading: Option<Reader>,
    writable: Option<BoxFuture<'static, io::Result<()>>>,
}

impl RoutedSocket {
    // Tokio keeps one poll_recv_ready waker per socket. Hold the read
    // permit across Pending, then yield it after a batch or on flow drop.
    fn poll_reader(&mut self, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.reading.is_none() {
            if self.waiting.is_none()
                && let Ok(permit) = self.reader.clone().try_lock_owned()
            {
                self.reading = Some(permit);
                return Poll::Ready(());
            }
            let waiting = self
                .waiting
                .get_or_insert_with(|| Box::pin(self.reader.clone().lock_owned()));
            self.reading = Some(ready!(waiting.as_mut().poll(cx)));
            self.waiting = None;
        }
        Poll::Ready(())
    }
}

struct NativeUdp {
    socket: Arc<UdpSocket>,
    routed: Option<RoutedSocket>,
    pool: Pool,
    batch: usize,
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
        let mut sources = [SocketAddr::from(([0; 4], 0)); 32];
        #[cfg(target_os = "linux")]
        let mut segments = [0u16; 32];
        #[cfg(not(target_os = "linux"))]
        let segments = [0u16; 32];

        #[cfg(target_os = "linux")]
        let count = self.socket.try_io(Interest::READABLE, || {
            crate::udp_batch::receive(
                &self.socket,
                buffers,
                &mut lengths,
                &mut segments,
                self.routed.as_ref().map(|_| &mut sources),
            )
        })?;
        #[cfg(not(target_os = "linux"))]
        let count = self
            .socket
            .try_recv_from(buffers[0].as_mut())
            .map(|(n, source)| {
                sources[0] = source;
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
                let packet = if offset == 0 && end == length {
                    payload.clone()
                } else {
                    payload.slice(offset..end)
                };
                if let Some(route) = &self.routed
                    && sources[i] != route.peer
                {
                    route.route.mapping.replies.deliver(sources[i], packet);
                } else {
                    out.push(packet);
                }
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
                result => return Poll::Ready(result),
            }
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        for _ in 0..32 {
            if let Some(routed) = &mut self.routed {
                // Check the queue after acquiring the permit: the preceding
                // reader may have just forwarded an older packet to this flow.
                let reader = routed.poll_reader(cx);
                if let Poll::Ready(n) = routed.incoming.poll_recv_many(cx, out, 32) {
                    // A queued reply may block on its consumer. Pass any
                    // pending read permit on to another runnable destination.
                    routed.waiting = None;
                    routed.reading = None;
                    return Poll::Ready(Ok(n));
                }
                ready!(reader);
            }
            ready!(self.socket.poll_recv_ready(cx))?;
            let result = UDP_RECEIVE_SCRATCH.with_borrow_mut(|buffers| self.receive(buffers, out));
            if let Some(routed) = &mut self.routed {
                routed.reading = None;
            }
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
        cx.waker().wake_by_ref();
        Poll::Pending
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
                            let mapping = mappings.acquire(origin, addr);
                            let shared = mapping
                                .transport
                                .get_or_try_init(|| async {
                                    let socket = bind_udp_socket(&platform, &hints, addr)?;
                                    Ok::<_, CoreError>(SharedSocket {
                                        socket: Arc::new(socket),
                                        reader: Arc::new(tokio::sync::Mutex::new(())),
                                    })
                                })
                                .await?;
                            let (route, incoming) = mapping.register(addr);
                            let routed = RoutedSocket {
                                peer: addr,
                                route,
                                incoming,
                                reader: shared.reader.clone(),
                                waiting: None,
                                reading: None,
                                writable: None,
                            };
                            (shared.socket.clone(), Some(routed))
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
