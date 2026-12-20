use bytes::Bytes;
use plumbd_core::{
    AnyDialer, BoxFuture, BoxStream, ConnMeta, Context, CoreError, Endpoint, PacketIo,
    PlatformHost, Result, SocketHints, TcpConn, TcpDialer, UdpConn, UdpDialer, UdpFlow,
    pool::{Lease, Pool},
    server::RecvSlot,
    udp_mapping::{Mapping, Registration, Replies, UdpMappings},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    cell::RefCell,
    collections::VecDeque,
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
    static UDP_RECEIVE_SCRATCH: RefCell<Vec<RecvSlot<Lease>>> = const { RefCell::new(Vec::new()) };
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
        let reader = tokio::spawn(async move {
            let mut receiver = Receiver::new();
            loop {
                let more = std::future::poll_fn(|cx| {
                    let (Some(mapping), Some(socket)) = (weak.upgrade(), source.upgrade()) else {
                        return Poll::Ready(false);
                    };
                    match receiver.poll_recv(cx, &socket, Delivery::Shared(&mapping.replies)) {
                        Poll::Ready(Ok(_)) => Poll::Ready(true),
                        Poll::Ready(Err(err)) => {
                            tracing::debug!(%err, "UDP mapping reader stopped");
                            mapping.close();
                            Poll::Ready(false)
                        }
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await;
                if !more {
                    return;
                }
                // Defer to the IP workers before pulling another shared batch from
                // the kernel socket so a post-stall burst stays in SO_RCVBUF rather
                // than overflowing the per-route reply queue via LIFO re-entry.
                tokio::task::yield_now().await;
            }
        })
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
    sender: plumbd_core::udp_batch::Sender,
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
            sender: plumbd_core::udp_batch::Sender::new(is_ipv4),
        }
    }
}

enum Delivery<'a> {
    Private(&'a mut Vec<Bytes>),
    Shared(&'a Replies),
}

// Yield shared UDP readers once half the initial per-route queue budget (or
// 32 datagrams) has been dispatched so large datagrams and GRO bursts stay in
// kernel SO_RCVBUF while consumers drain instead of overflowing the queue.
// Exception: a single datagram whose accounted cost exceeds SHARED_YIELD_BYTES
// (e.g. a max-size 65,507-byte IPv4 UDP payload) is still delivered when it is
// the first datagram of the turn so datagram boundaries and progress are
// preserved, and the reader yields immediately after.
const SHARED_YIELD_DATAGRAMS: usize = 32;
const SHARED_YIELD_BYTES: usize = plumbd_core::queue::INITIAL_BYTES / 2;
const SHARED_DATAGRAM_OVERHEAD: usize = size_of::<(Bytes, usize)>();

#[derive(Default)]
struct SharedTurnBudget {
    delivered: usize,
    bytes: usize,
    max_msg_bytes: usize,
}

impl SharedTurnBudget {
    fn try_deliver(&mut self, replies: &Replies, peer: SocketAddr, packet: Bytes) -> Option<Bytes> {
        let cost = packet.len() + SHARED_DATAGRAM_OVERHEAD;
        if self.delivered != 0
            && (self.delivered >= SHARED_YIELD_DATAGRAMS || self.bytes + cost > SHARED_YIELD_BYTES)
        {
            return Some(packet);
        }
        replies.deliver(peer, packet);
        self.delivered += 1;
        self.bytes += cost;
        self.max_msg_bytes = self.max_msg_bytes.max(cost);
        None
    }

    fn exhausted(&self) -> bool {
        self.delivered >= SHARED_YIELD_DATAGRAMS || self.bytes >= SHARED_YIELD_BYTES
    }

    fn next_batch_limit(&self, current_batch: usize) -> Option<usize> {
        if self.exhausted() {
            return None;
        }
        let remaining = SHARED_YIELD_BYTES - self.bytes;
        let byte_limit = remaining
            .checked_div(self.max_msg_bytes)
            .unwrap_or(current_batch);
        let limit = current_batch
            .min(SHARED_YIELD_DATAGRAMS - self.delivered)
            .min(byte_limit);
        (limit > 0).then_some(limit)
    }
}

struct Receiver {
    pool: Pool,
    batch: usize,
    staged: VecDeque<(SocketAddr, Bytes)>,
}

impl Receiver {
    fn new() -> Self {
        Self {
            pool: Pool::shared(),
            batch: 1,
            staged: VecDeque::new(),
        }
    }

    fn process_received(
        &mut self,
        buffers: &mut [RecvSlot<Lease>],
        delivery: &mut Delivery<'_>,
        turn: &mut SharedTurnBudget,
    ) -> (usize, usize) {
        let mut datagrams = 0usize;
        let mut bytes = 0usize;
        for slot in buffers {
            let Some(meta) = slot.meta else {
                continue;
            };
            let length = meta.len;
            let buffer = &mut slot.buffer;
            // Compact-copy datagrams using at most half of a 64 KiB receive lease
            // so queued replies never pin disproportionately large scratch slabs.
            let mut payload = if length > 32768 {
                std::mem::replace(buffer, self.pool.acquire(65536)).freeze(length)
            } else {
                self.pool.copy(&buffer.as_ref()[..length])
            };
            let size = if meta.segment_size == 0 {
                length
            } else {
                usize::from(meta.segment_size)
            };
            loop {
                // A full split transfers the remaining buffer, even for an empty datagram.
                let packet = payload.split_to(size.min(payload.len()));
                datagrams += 1;
                bytes += packet.len() + SHARED_DATAGRAM_OVERHEAD;
                match delivery {
                    Delivery::Shared(replies) => {
                        if self.staged.is_empty() {
                            if let Some(packet) = turn.try_deliver(replies, meta.peer, packet) {
                                self.staged.push_back((meta.peer, packet));
                            }
                        } else {
                            self.staged.push_back((meta.peer, packet));
                        }
                    }
                    Delivery::Private(out) => out.push(packet),
                }
                if payload.is_empty() {
                    break;
                }
            }
        }
        (datagrams, bytes)
    }

    fn drain_staged(&mut self, replies: &Replies, turn: &mut SharedTurnBudget) -> bool {
        while let Some((peer, packet)) = self.staged.pop_front() {
            if let Some(packet) = turn.try_deliver(replies, peer, packet) {
                self.staged.push_front((peer, packet));
                return true;
            }
        }
        turn.exhausted()
    }

    fn receive(
        &mut self,
        socket: &UdpSocket,
        delivery: &mut Delivery<'_>,
        buffers: &mut Vec<RecvSlot<Lease>>,
        limit: usize,
        turn: &mut SharedTurnBudget,
    ) -> io::Result<(usize, usize, usize)> {
        debug_assert!((1..=32).contains(&limit));
        while buffers.len() < limit {
            buffers.push(RecvSlot {
                buffer: self.pool.acquire(65536),
                meta: None,
            });
        }
        let buffers = &mut buffers[..limit];
        #[cfg(target_os = "linux")]
        let count = socket.try_io(Interest::READABLE, || {
            plumbd_core::udp_batch::try_recv_batch(socket, buffers)
        })?;
        #[cfg(not(target_os = "linux"))]
        let count = {
            let (len, peer) = socket.try_recv_from(buffers[0].buffer.as_mut())?;
            buffers[0].meta = Some(plumbd_core::server::RecvMeta {
                len,
                segment_size: 0,
                peer,
            });
            1
        };

        let (datagrams, bytes) = self.process_received(&mut buffers[..count], delivery, turn);
        Ok((count, datagrams, bytes))
    }

    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        socket: &UdpSocket,
        mut delivery: Delivery<'_>,
    ) -> Poll<io::Result<usize>> {
        let mut turn = SharedTurnBudget::default();
        if let Delivery::Shared(replies) = &delivery
            && self.drain_staged(replies, &mut turn)
        {
            return Poll::Ready(Ok(turn.delivered));
        }
        for _ in 0..32 {
            let limit = if matches!(delivery, Delivery::Shared(_)) {
                let Some(limit) = turn.next_batch_limit(self.batch) else {
                    return Poll::Ready(Ok(turn.delivered));
                };
                limit
            } else {
                self.batch
            };
            match socket.poll_recv_ready(cx) {
                Poll::Ready(res) => res?,
                Poll::Pending if turn.delivered > 0 => return Poll::Ready(Ok(turn.delivered)),
                Poll::Pending => return Poll::Pending,
            }
            let result = UDP_RECEIVE_SCRATCH.with_borrow_mut(|buffers| {
                self.receive(socket, &mut delivery, buffers, limit, &mut turn)
            });
            let (count, datagrams, bytes) = match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                // A shared reader has no single peer to terminate on an ICMP error.
                Err(error)
                    if matches!(delivery, Delivery::Shared(_))
                        && plumbd_core::is_transient_udp_recv_error(&error) =>
                {
                    continue;
                }
                result => result?,
            };
            let messages = if count == limit {
                (count * 2).min(32)
            } else {
                count.max(1)
            };
            let avg_msg_bytes = (bytes / count.max(1)).max(1);
            turn.max_msg_bytes = turn.max_msg_bytes.max(avg_msg_bytes);
            self.batch = if cfg!(target_os = "linux") {
                let mut next = messages.min((32 * count / datagrams.max(1)).max(1));
                if matches!(delivery, Delivery::Shared(_)) {
                    next = next.min((SHARED_YIELD_BYTES / avg_msg_bytes).max(1));
                }
                next.clamp(1, 32)
            } else {
                1
            };
            if datagrams != 0 && matches!(delivery, Delivery::Private(_)) {
                return Poll::Ready(Ok(datagrams));
            }
            if !self.staged.is_empty() || turn.exhausted() {
                return Poll::Ready(Ok(turn.delivered));
            }
        }
        if matches!(delivery, Delivery::Shared(_)) {
            return Poll::Ready(Ok(turn.delivered));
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
        let packets = &packets[..packets.len().min(32)];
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
            return routed.incoming.poll_recv_many(cx, out, 128).map(Ok);
        }
        self.receiver
            .poll_recv(cx, &self.socket, Delivery::Private(out))
    }
}

/// Host networking. Socket hints apply only to outbound sockets.
pub struct System<'a>(pub(crate) &'a Arc<crate::EngineInner>);

impl System<'_> {
    pub fn outbound(&self) -> crate::Result<crate::Outbound> {
        self.outbound_with_hints(SocketHints::default())
    }

    pub fn outbound_with_hints(&self, hints: SocketHints) -> crate::Result<crate::Outbound> {
        self.0.create_outbound(crate::OutboundSpec::Custom {
            dialer: Arc::new(SystemOutbound::new(self.0.platform.clone(), hints)),
        })
    }
}

/// IP-only host network outbound with cross-platform socket protection
/// hooks and batched Linux UDP (`recvmmsg` / `sendmmsg` / GRO / GSO).
struct SystemOutbound {
    platform: Arc<dyn PlatformHost>,
    hints: SocketHints,
    mappings: Arc<UdpMappings<SharedSocket>>,
}

impl SystemOutbound {
    fn new(platform: Arc<dyn PlatformHost>, hints: SocketHints) -> Self {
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
                                .transport(|| async {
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
    let raw = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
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
    let bind_addr: SocketAddr = match addr {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => ([0; 16], 0).into(),
    };
    let raw = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    raw.set_nonblocking(true)?;
    if addr.is_ipv6() && addr.ip().to_canonical().is_ipv6() {
        raw.set_only_v6(true)?;
    }
    platform.configure_socket(&raw, hints)?;
    raw.bind(&bind_addr.into())?;

    let socket = UdpSocket::from_std(raw.into())?;
    #[cfg(target_os = "linux")]
    if let Err(error) = plumbd_core::udp_batch::enable_gro(&socket) {
        tracing::debug!(%error, "UDP GRO unavailable");
    }
    Ok(socket)
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;
    use plumbd_core::udp_mapping::UdpScope;
    use std::{future::poll_fn, os::fd::AsRawFd, time::Duration};

    #[tokio::test]
    async fn shared_socket_survives_peer_errors() {
        tokio::time::timeout(Duration::from_secs(5), peer_errors())
            .await
            .unwrap();
    }

    async fn peer_errors() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = b.local_addr().unwrap();
        // Keep the port allocated but reject traffic from our socket.
        b.connect(target).await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mapped = socket.local_addr().unwrap();
        // Request delivery of ICMP errors even on an unconnected Linux socket.
        let enabled: libc::c_int = 1;
        // SAFETY: setsockopt copies the initialized integer during this call.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVERR,
                std::ptr::from_ref(&enabled).cast(),
                size_of_val(&enabled) as _,
            )
        };
        assert_eq!(rc, 0);
        let scope = UdpScope::default();
        let pool = Arc::new(UdpMappings::<SharedSocket>::default());
        let client = "192.0.2.1:42000".parse().unwrap();
        let register = |peer| {
            let (origin, claim) = scope.bind(client, peer, |_, _, _| unreachable!());
            let (route, incoming) = pool.register(origin, peer).unwrap();
            (claim, route, incoming)
        };
        let (_a, route, mut replies) = register(a.local_addr().unwrap());
        let (_b, other, incoming) = register(target);
        assert!(Arc::ptr_eq(&route.mapping, &other.mapping));
        socket
            .send_to(b"before", a.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0; 32];
        assert_eq!(a.recv_from(&mut buf).await.unwrap(), (6, mapped));
        assert_eq!(&buf[..6], b"before");

        // Start the reader with a port-unreachable error pending, before
        // any successful reads can hide it in a recvmmsg batch.
        socket.send_to(b"unreachable", target).await.unwrap();
        socket.ready(Interest::ERROR).await.unwrap();
        let shared = route
            .mapping
            .transport(|| async { Ok(SharedSocket::new(socket, &route.mapping)) })
            .await
            .unwrap();
        a.send_to(b"still here", mapped).await.unwrap();
        assert_eq!(replies.recv().await.as_deref(), Some(&b"still here"[..]));

        let mut sender = NativeUdp::new(
            shared.socket.clone(),
            true,
            Some(RoutedSocket {
                peer: target,
                route: other,
                incoming,
                writable: None,
            }),
        );
        let oversized = [Bytes::from(vec![0; 65508])];
        let error = poll_fn(|cx| sender.poll_send(cx, &oversized))
            .await
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EMSGSIZE));
        drop(sender);
        assert_eq!(shared.socket.local_addr().unwrap(), mapped);
        shared
            .socket
            .send_to(b"after", a.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(a.recv_from(&mut buf).await.unwrap(), (5, mapped));
        assert_eq!(&buf[..5], b"after");
        a.send_to(b"ok", mapped).await.unwrap();
        assert_eq!(replies.recv().await.as_deref(), Some(&b"ok"[..]));
    }

    #[tokio::test]
    async fn shared_socket_burst_preserves_order_and_isolates_full_destination() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let blocked_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let healthy_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket2::SockRef::from(&socket)
                .set_recv_buffer_size(2 * 1024 * 1024)
                .unwrap();
            let mapped = socket.local_addr().unwrap();
            let scope = UdpScope::default();
            let pool = Arc::new(UdpMappings::<SharedSocket>::default());
            let client = "192.0.2.1:42001".parse().unwrap();
            let register = |peer| {
                let (origin, claim) = scope.bind(client, peer, |_, _, _| {
                    unreachable!("unexpected alternate peer")
                });
                let (route, incoming) = pool.register(origin, peer).unwrap();
                (claim, route, incoming)
            };
            let (_c1, blocked_route, _blocked_incoming) =
                register(blocked_peer.local_addr().unwrap());
            let (_c2, healthy_route, healthy_incoming) =
                register(healthy_peer.local_addr().unwrap());
            assert!(Arc::ptr_eq(&blocked_route.mapping, &healthy_route.mapping));
            let shared = healthy_route
                .mapping
                .transport(|| async { Ok(SharedSocket::new(socket, &healthy_route.mapping)) })
                .await
                .unwrap();

            // Overflow blocked_peer's 128 KiB queue (>105 x 1200 B) without draining it.
            let filler = vec![0xaa; 1200];
            for _ in 0..140 {
                blocked_peer.send_to(&filler, mapped).await.unwrap();
            }
            // A probe on healthy_peer proves the reader stays unblocked despite blocked_peer.
            let mut udp = NativeUdp::new(
                shared.socket.clone(),
                true,
                Some(RoutedSocket {
                    peer: healthy_peer.local_addr().unwrap(),
                    route: healthy_route,
                    incoming: healthy_incoming,
                    writable: None,
                }),
            );
            healthy_peer.send_to(b"probe", mapped).await.unwrap();
            let mut probe = Vec::new();
            let n = poll_fn(|cx| udp.poll_recv(cx, &mut probe)).await.unwrap();
            assert_eq!(n, 1);
            assert_eq!(&probe[0][..], b"probe");

            // Now burst both normal (120 x 1200 B) and jumbo (20 x 8120 B) payloads
            // (>128 KiB per-route queue each while fitting typical Linux default
            // socket buffers after kernel doubling); byte- and count-bounded
            // cooperative yields preserve every datagram in exact FIFO order.
            for (payload_len, total) in [(1200usize, 120usize), (8120usize, 20usize)] {
                let mut buf = vec![0u8; payload_len];
                for i in 0..total {
                    buf[..4].copy_from_slice(&(i as u32).to_be_bytes());
                    healthy_peer.send_to(&buf, mapped).await.unwrap();
                }
                let mut received = Vec::with_capacity(total);
                while received.len() < total {
                    let n = poll_fn(|cx| udp.poll_recv(cx, &mut received))
                        .await
                        .unwrap();
                    assert!(n > 0);
                }
                assert_eq!(received.len(), total);
                let seq: Vec<u32> = received
                    .iter()
                    .map(|b| u32::from_be_bytes(b[..4].try_into().unwrap()))
                    .collect();
                assert_eq!(seq, (0..total as u32).collect::<Vec<_>>());
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn private_receiver_keeps_empty_datagrams_and_short_gro_tails() {
        let mut receiver = Receiver::new();
        let peer = "198.51.100.10:5000".parse().unwrap();
        let mut slots =
            [(b"".as_slice(), 0), (b"abcdefg", 3), (b"xy", 0)].map(|(data, segment_size)| {
                let mut buffer = receiver.pool.acquire(65536);
                buffer.as_mut()[..data.len()].copy_from_slice(data);
                RecvSlot {
                    buffer,
                    meta: Some(plumbd_core::server::RecvMeta {
                        len: data.len(),
                        segment_size,
                        peer,
                    }),
                }
            });
        let mut out = Vec::new();
        let stats = receiver.process_received(
            &mut slots,
            &mut Delivery::Private(&mut out),
            &mut SharedTurnBudget::default(),
        );
        for slot in &mut slots {
            slot.buffer.as_mut().fill(0);
        }
        assert_eq!(stats, (5, 9 + 5 * SHARED_DATAGRAM_OVERHEAD));
        assert_eq!(out, [b"".as_slice(), b"abc", b"def", b"g", b"xy"]);
    }

    #[tokio::test]
    async fn shared_receiver_bounds_gro_count_and_size_jump_per_turn() {
        let peer: SocketAddr = "198.51.100.10:5000".parse().unwrap();
        let scope = UdpScope::default();
        let pool = Arc::new(UdpMappings::<SharedSocket>::default());
        let (origin, _claim) = scope.bind("192.0.2.1:42002".parse().unwrap(), peer, |_, _, _| {
            unreachable!("unexpected alternate peer")
        });
        let (route, mut incoming) = pool.register(origin, peer).unwrap();
        let replies = &route.mapping.replies;

        // A GRO batch crosses the count limit. Jumbo batches cross the
        // byte limit. A maximum-sized datagram must still make progress.
        for (slots, segments, len, first) in [(1, 48, 512, 32), (12, 1, 8120, 8), (2, 1, 65_507, 1)]
        {
            let mut receiver = Receiver::new();
            let mut buffers = (0..slots)
                .map(|i| {
                    let mut buffer = receiver.pool.acquire(65536);
                    for j in 0..segments {
                        let seq = (i * segments + j) as u32;
                        buffer.as_mut()[j * len..j * len + 4].copy_from_slice(&seq.to_be_bytes());
                    }
                    RecvSlot {
                        buffer,
                        meta: Some(plumbd_core::server::RecvMeta {
                            len: segments * len,
                            segment_size: if segments > 1 { len as u16 } else { 0 },
                            peer,
                        }),
                    }
                })
                .collect::<Vec<_>>();
            let total = slots * segments;
            let mut turn = SharedTurnBudget::default();
            let (count, _) =
                receiver.process_received(&mut buffers, &mut Delivery::Shared(replies), &mut turn);
            assert_eq!(count, total);
            assert_eq!(turn.delivered, first);
            assert_eq!(receiver.staged.len(), total - first);
            assert!(turn.bytes <= SHARED_YIELD_BYTES || first == 1);
            let mut check = |range: std::ops::Range<usize>| {
                for seq in range {
                    let packet = incoming.try_recv().unwrap();
                    assert_eq!(packet.len(), len);
                    assert_eq!(packet[..4], (seq as u32).to_be_bytes());
                }
                assert!(incoming.try_recv().is_err());
            };
            check(0..first);
            let mut next = SharedTurnBudget::default();
            assert_eq!(receiver.drain_staged(replies, &mut next), len == 65_507);
            assert_eq!(next.delivered, total - first);
            assert!(receiver.staged.is_empty());
            check(first..total);
        }
    }

    #[tokio::test]
    async fn shared_receiver_limits_jumbo_bursts_on_loopback() {
        let scope = UdpScope::default();
        let pool = Arc::new(UdpMappings::<SharedSocket>::default());
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket2::SockRef::from(&sock)
            .set_recv_buffer_size(2 * 1024 * 1024)
            .unwrap();
        let dst = sock.local_addr().unwrap();
        let src = sender.local_addr().unwrap();
        let (origin, _claim) = scope.bind("192.0.2.1:42003".parse().unwrap(), src, |_, _, _| {
            unreachable!("unexpected alternate peer")
        });
        let (route, mut incoming) = pool.register(origin, src).unwrap();

        let mut receiver = Receiver::new();
        receiver.batch = 32;
        // 12 jumbo datagrams exceed a single 64 KiB byte-capped turn (8 datagrams)
        // while staying within even an undoubled 212 KiB socket receive buffer.
        const JUMBO_BURST: usize = 12;
        let mut buf = vec![0u8; 8120];
        for i in 0..JUMBO_BURST as u32 {
            buf[..4].copy_from_slice(&i.to_be_bytes());
            sender.send_to(&buf, dst).await.unwrap();
        }
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while got.len() < JUMBO_BURST {
                let n = poll_fn(|cx| {
                    receiver.poll_recv(cx, &sock, Delivery::Shared(&route.mapping.replies))
                })
                .await
                .unwrap();
                assert!((1..=8).contains(&n), "turn delivered {n} jumbo datagrams");
                while let Ok(pkt) = incoming.try_recv() {
                    got.push(u32::from_be_bytes(pkt[..4].try_into().unwrap()));
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got, (0..JUMBO_BURST as u32).collect::<Vec<_>>());
    }
}
