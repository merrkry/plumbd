//! Bound transport resources. Only the owner can choose how to use a port.
use crate::{
    DatagramSocket, EngineError, EngineInner, EnginePhase, Handle, Inbound, IpStack, Result,
    Server, SocketId, StreamInput, System, Transports, inbound::BoundInput,
};
use parking_lot::Mutex;
use plumbd_core::{
    BoxStream, ConnMeta, CoreError, Endpoint, Graceful, PlatformHost, ScopedIo, TcpConn,
    server::StreamListener,
};
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
    task::{Context, Poll, ready},
};
use tokio::{io::ReadBuf, net, sync::Mutex as AsyncMutex};

pub(crate) enum BoundTcp {
    Native(net::TcpSocket),
    Stack(plumbd_ip::TcpSocket),
}

impl BoundTcp {
    pub(crate) fn listen(self) -> io::Result<TcpInput> {
        match self {
            Self::Native(socket) => {
                let listener = socket.listen(128)?;
                // Enable reuse only once listening so idle reservations are
                // exclusive but accepted streams can finish in TIME_WAIT.
                #[cfg(unix)]
                socket2::SockRef::from(&listener).set_reuse_address(true)?;
                Ok(TcpInput::Native(listener))
            }
            Self::Stack(socket) => socket.listen().map(TcpInput::Stack),
        }
    }

    async fn connect(
        self,
        peer: SocketAddr,
        platform: &dyn PlatformHost,
    ) -> plumbd_core::Result<BoxStream> {
        match self {
            Self::Native(socket) => {
                platform.configure_socket(&socket2::SockRef::from(&socket), &Default::default())?;
                let stream = socket.connect(peer).await?;
                stream.set_nodelay(true)?;
                Ok(Box::pin(stream))
            }
            Self::Stack(socket) => socket.connect(peer).await.map_err(CoreError::Io),
        }
    }
}

pub(crate) enum TcpInput {
    Native(net::TcpListener),
    Stack(plumbd_ip::TcpListener),
}

impl StreamListener for TcpInput {
    fn poll_accept_stream(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<StreamInput>>> {
        match self {
            Self::Native(socket) => socket.poll_accept_stream(cx),
            Self::Stack(socket) => socket.poll_accept_stream(cx),
        }
    }
}

pub(crate) enum DatagramInput {
    Native(net::UdpSocket),
    Supplied(Arc<dyn DatagramSocket>),
}

impl DatagramInput {
    fn configure(&self, engine: &Weak<EngineInner>) -> plumbd_core::Result<()> {
        if let Self::Native(socket) = self {
            let engine = engine.upgrade().ok_or(CoreError::Closed)?;
            engine
                .platform
                .configure_socket(&socket2::SockRef::from(socket), &Default::default())?;
        }
        Ok(())
    }

    fn as_socket(&self) -> &dyn DatagramSocket {
        match self {
            Self::Native(socket) => socket,
            Self::Supplied(socket) => socket.as_ref(),
        }
    }

    pub(crate) fn socket(self) -> Arc<dyn DatagramSocket> {
        match self {
            Self::Native(socket) => Arc::new(socket),
            Self::Supplied(socket) => socket,
        }
    }
}

// The registry owns the actual socket so shutdown can close even an idle
// descriptor. The stack's cancellation scope never owns its interfaces.
struct Socket<T> {
    engine: Weak<EngineInner>,
    stack: Option<Graceful>,
    address: SocketAddr,
    resource: Handle<SocketId, Mutex<Option<T>>>,
}

impl<T: Send + 'static> Socket<T> {
    fn new(
        engine: &Arc<EngineInner>,
        stack: Option<&Graceful>,
        address: SocketAddr,
        socket: T,
    ) -> Result<Self> {
        Ok(Self {
            engine: Arc::downgrade(engine),
            stack: stack.cloned(),
            address,
            resource: engine.registry.socket(stack, socket)?,
        })
    }

    fn engine(&self) -> Result<Arc<EngineInner>> {
        self.engine.upgrade().ok_or(EngineError::Stopped)
    }

    fn take(&self) -> Result<T> {
        self.resource
            .get()?
            .lock()
            .take()
            .ok_or(EngineError::Closed)
    }

    // Join an active poll through the release of its socket reference, but
    // never hold either across Pending. A parked caller need not poll again.
    async fn io<R, D>(
        &self,
        direction: &AsyncMutex<D>,
        mut poll: impl FnMut(&mut T, &mut D, &mut Context<'_>) -> Poll<Result<R>>,
    ) -> Result<R> {
        let scope = self.resource.graceful();
        scope
            .admission()
            .run(async {
                // The underlying poll methods register one waker per direction.
                let mut state = direction.lock().await;
                poll_fn(|cx| {
                    let _work = scope.try_admit().map_err(|_| EngineError::Closed)?;
                    let resource = self.resource.get()?;
                    let mut slot = resource.lock();
                    let socket = slot.as_mut().ok_or(EngineError::Closed)?;
                    poll(socket, &mut state, cx)
                })
                .await
            })
            .await
            .map_err(|_| EngineError::Closed)?
    }
}

/// A reserved TCP port. Neither a passive nor an active handshake has started.
pub struct TcpSocket(Socket<BoundTcp>);

impl TcpSocket {
    pub fn id(&self) -> SocketId {
        self.0.resource.id()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.0.address
    }

    /// Start listening immediately and let the caller drive acceptance.
    pub fn listen(self) -> Result<TcpListener> {
        let listener = self.0.take()?.listen().map_err(CoreError::Io)?;
        Socket::new(
            &self.0.engine()?,
            self.0.stack.as_ref(),
            self.local_addr(),
            listener,
        )
        .map(|socket| TcpListener {
            socket,
            incoming: AsyncMutex::new(()),
        })
    }

    /// Reserve the local port for this connection. The first establishment
    /// attempt selects a route and starts the handshake.
    pub fn prepare_connect(self, peer: SocketAddr) -> Result<TcpConn> {
        if self.local_addr().is_ipv4() != peer.is_ipv4() || peer.port() == 0 {
            return Err(CoreError::Io(io::ErrorKind::InvalidInput.into()).into());
        }
        let engine = self.0.engine()?;
        let platform = engine.platform.clone();
        let (lease, slot) = self.0.resource.into_connection()?;
        let meta = ConnMeta {
            target: Some(Endpoint::Ip(peer)),
            remote_addr: Some(peer),
            resource_id: None,
        };
        let conn = TcpConn::lazy(meta, move |dial, _| {
            Box::pin(async move {
                let socket = slot
                    .upgrade()
                    .and_then(|slot| slot.lock().take())
                    .ok_or(CoreError::Closed)?;
                let stream = dial.run(socket.connect(peer, platform.as_ref())).await??;
                Ok((stream, Some(peer)))
            })
        })
        .with_lease(lease);
        Ok(engine.registry.dials.track_tcp(conn))
    }

    /// Transfer the reservation. The first successful serve starts listening.
    pub fn into_inbound(self) -> Result<Inbound> {
        self.0.engine()?.register_input(
            self.local_addr(),
            BoundInput::Tcp(self.0.take()?),
            self.0.stack.as_ref(),
        )
    }
}

/// A TCP listener with no protocol service attached.
pub struct TcpListener {
    socket: Socket<TcpInput>,
    incoming: AsyncMutex<()>,
}

impl TcpListener {
    pub fn id(&self) -> SocketId {
        self.socket.resource.id()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.socket.address
    }

    pub async fn accept(&self) -> Result<StreamInput> {
        self.socket
            .io(&self.incoming, |listener, (), cx| {
                let mut input = ready!(listener.poll_accept_stream(cx))
                    .map_err(CoreError::Io)?
                    .ok_or(EngineError::Closed)?;
                let engine = self.socket.engine()?;
                let work = self
                    .socket
                    .stack
                    .as_ref()
                    .map_or(engine.root.ctx(), Graceful::work);
                input.stream = Box::pin(ScopedIo::new(work, input.stream)?);
                Poll::Ready(Ok(input))
            })
            .await
    }
}

/// An addressed UDP socket. A sender need not have been a previous destination.
pub struct UdpSocket {
    socket: Socket<DatagramInput>,
    reader: AsyncMutex<()>,
    // Protect the host socket once, before its first outgoing datagram.
    writer: AsyncMutex<bool>,
}

impl UdpSocket {
    pub fn id(&self) -> SocketId {
        self.socket.resource.id()
    }

    fn new(socket: Socket<DatagramInput>) -> Self {
        Self {
            socket,
            reader: AsyncMutex::new(()),
            writer: AsyncMutex::new(false),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.socket.address
    }

    pub async fn recv_from(&self, bytes: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut buf = ReadBuf::new(bytes);
        let peer = self
            .socket
            .io(&self.reader, |socket, (), cx| {
                socket
                    .as_socket()
                    .poll_recv_from(cx, &mut buf)
                    .map_err(|e| CoreError::Io(e).into())
            })
            .await?;
        Ok((buf.filled().len(), peer))
    }

    pub async fn send_to(&self, bytes: &[u8], peer: SocketAddr) -> Result<usize> {
        self.socket
            .io(&self.writer, |socket, configured, cx| {
                if !*configured {
                    socket.configure(&self.socket.engine)?;
                    if !self.socket.resource.is_admitting() {
                        return Poll::Ready(Err(EngineError::Closed));
                    }
                    *configured = true;
                }
                socket
                    .as_socket()
                    .poll_send_to(cx, bytes, peer)
                    .map_err(|e| CoreError::Io(e).into())
            })
            .await
    }

    pub fn into_inbound(self) -> Result<Inbound> {
        self.socket.engine()?.register_input(
            self.local_addr(),
            BoundInput::Udp(self.socket.take()?),
            self.socket.stack.as_ref(),
        )
    }
}

/// TCP and UDP bound together at one address on one stack.
pub struct TcpUdpSockets {
    tcp: Socket<BoundTcp>,
    udp: Socket<DatagramInput>,
}

impl TcpUdpSockets {
    /// TCP and UDP registrations, in transport order.
    pub fn ids(&self) -> (SocketId, SocketId) {
        (self.tcp.resource.id(), self.udp.resource.id())
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.tcp.address
    }

    pub fn into_inbound(self) -> Result<Inbound> {
        self.tcp.engine()?.register_input(
            self.local_addr(),
            BoundInput::Both(self.tcp.take()?, self.udp.take()?),
            self.tcp.stack.as_ref(),
        )
    }
}

macro_rules! socket_helpers {
    () => {
        /// Port zero selects one port for both transports. A failed UDP bind
        /// releases the TCP reservation before returning.
        pub fn bind_both(&self, address: SocketAddr) -> Result<TcpUdpSockets> {
            // An ephemeral TCP port can be taken on UDP. Retry only that
            // collision and keep the search bounded if UDP ports run out.
            let mut retries = if address.port() == 0 { 7 } else { 0 };
            loop {
                let tcp = self.bind_tcp(address)?;
                let udp = match self.bind_udp(tcp.local_addr()) {
                    Err(EngineError::Core(CoreError::Io(e)))
                        if e.kind() == io::ErrorKind::AddrInUse && retries > 0 =>
                    {
                        retries -= 1;
                        continue;
                    }
                    result => result?,
                };
                debug_assert_eq!(tcp.local_addr(), udp.local_addr());
                return Ok(TcpUdpSockets {
                    tcp: tcp.0,
                    udp: udp.socket,
                });
            }
        }

        /// Bind the transports required by the server and start serving.
        pub fn listen(&self, address: SocketAddr, server: Server) -> Result<Inbound> {
            let inbound = match server.transports() {
                Transports::Tcp => self.bind_tcp(address)?.into_inbound()?,
                Transports::Udp => self.bind_udp(address)?.into_inbound()?,
                Transports::Both => self.bind_both(address)?.into_inbound()?,
            };
            inbound.serve(server)?;
            Ok(inbound)
        }
    };
}

impl System<'_> {
    /// Reserve a host TCP port without listening or starting a connection.
    pub fn bind_tcp(&self, address: SocketAddr) -> Result<TcpSocket> {
        let socket = self.bind_socket(address, socket2::Type::STREAM)?;
        let socket = net::TcpSocket::from_std_stream(socket.into());
        let local = socket.local_addr().map_err(CoreError::Io)?;
        Socket::new(self.0, None, local, BoundTcp::Native(socket)).map(TcpSocket)
    }

    /// Bind a host UDP socket that can send to and receive from any peer.
    pub fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket> {
        let socket = self.bind_socket(address, socket2::Type::DGRAM)?;
        let socket = net::UdpSocket::from_std(socket.into()).map_err(CoreError::Io)?;
        let local = socket.local_addr().map_err(CoreError::Io)?;
        Socket::new(self.0, None, local, DatagramInput::Native(socket)).map(UdpSocket::new)
    }

    fn bind_socket(&self, address: SocketAddr, ty: socket2::Type) -> Result<socket2::Socket> {
        if *self.0.phase.borrow() != EnginePhase::Running {
            return Err(EngineError::Stopped);
        }
        let socket = socket2::Socket::new(socket2::Domain::for_address(address), ty, None)
            .map_err(CoreError::Io)?;
        socket.set_nonblocking(true).map_err(CoreError::Io)?;
        let addr = socket2::SockAddr::from(address);
        match socket.bind(&addr) {
            Ok(()) => {}
            #[cfg(unix)]
            Err(error)
                if ty == socket2::Type::STREAM && error.kind() == io::ErrorKind::AddrInUse =>
            {
                // A previous listener can have connections in TIME_WAIT.
                // Keep reuse disabled on an idle reservation so another
                // bind cannot share its port before listen.
                socket.set_reuse_address(true).map_err(CoreError::Io)?;
                socket.bind(&addr).map_err(CoreError::Io)?;
                socket.set_reuse_address(false).map_err(CoreError::Io)?;
            }
            Err(error) => return Err(CoreError::Io(error).into()),
        }
        Ok(socket)
    }

    socket_helpers!();
}

impl IpStack {
    /// Reserve a TCP port on a local address without starting a handshake.
    pub fn bind_tcp(&self, address: SocketAddr) -> Result<TcpSocket> {
        let stack = self.get()?;
        let socket = stack.sockets.bind_tcp(address).map_err(CoreError::Io)?;
        Socket::new(
            &stack.engine()?,
            Some(self.graceful()),
            socket.local_addr(),
            BoundTcp::Stack(socket),
        )
        .map(TcpSocket)
    }

    /// Bind an addressed UDP socket. Each send follows the stack's current routes.
    pub fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket> {
        let stack = self.get()?;
        let socket = stack.sockets.bind_udp(address).map_err(CoreError::Io)?;
        let local = socket.local_addr().map_err(CoreError::Io)?;
        Socket::new(
            &stack.engine()?,
            Some(self.graceful()),
            local,
            DatagramInput::Supplied(socket),
        )
        .map(UdpSocket::new)
    }

    socket_helpers!();
}

#[cfg(any(feature = "wireguard", feature = "tailscale"))]
mod transport;
#[cfg(feature = "tailscale")]
pub use transport::TailscaleDataPlane;

#[cfg(all(test, any(feature = "wireguard", feature = "tailscale")))]
mod tests;
