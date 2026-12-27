//! Stack-local ports. All flow keys use the direction of incoming packets,
//! including replies to active opens.
use crate::{
    packet::{FlowKey, RouteKey},
    stack::Egress,
    worker::Forwarded,
};
use ahash::AHashMap;
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, BoxFuture, BoxStream, ConnMeta, Context, CoreError, Endpoint, TcpConn, TcpDialer,
    UdpConn, UdpDialer, UdpFlow, queue,
    server::{DatagramSocket, StreamInput, StreamListener},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
    task::{Context as TaskContext, Poll, ready},
};
use tokio::sync::oneshot;

mod udp;
use udp::{Connected, UdpBinding, UdpSocket};

type Accepted = (BoxStream, SocketAddr);
pub(crate) type Listener = Weak<queue::Sender<Accepted>>;
type Datagram = (Bytes, SocketAddr);

#[derive(Default)]
struct Bindings {
    // A reserved port only has a sender while listening. An active open
    // keeps its reservation until the TCP state (including TIME_WAIT) expires.
    tcp: AHashMap<SocketAddr, Option<Arc<queue::Sender<Accepted>>>>,
    udp: AHashMap<SocketAddr, Arc<UdpBinding>>,
}

impl Drop for Bindings {
    fn drop(&mut self) {
        // Unaccepted streams must not keep the receive workers draining forever.
        for tx in self.tcp.values().flatten() {
            tx.close_handle().close();
        }
    }
}

fn allocate<T>(
    table: &mut AHashMap<SocketAddr, T>,
    mut addr: SocketAddr,
    value: T,
) -> io::Result<SocketAddr> {
    // Only the address and port appear on the virtual wire.
    if addr != SocketAddr::new(addr.ip(), addr.port()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if addr.port() == 0 {
        let start = rand::random::<u16>();
        for offset in 0..16384 {
            addr.set_port(49152 | start.wrapping_add(offset));
            if !table.contains_key(&addr) {
                break;
            }
        }
    }
    if table.contains_key(&addr) {
        return Err(io::ErrorKind::AddrInUse.into());
    }
    table.insert(addr, value);
    Ok(addr)
}

fn valid_peer(peer: SocketAddr) -> bool {
    peer.port() != 0
        && crate::unicast(peer.ip().into())
        && peer == SocketAddr::new(peer.ip(), peer.port())
}

fn closed() -> io::Error {
    io::ErrorKind::NotConnected.into()
}

pub(crate) struct Ports {
    pub links: Vec<Egress>,
    pub router: crate::Router,
    tcp_owners: Arc<Mutex<AHashMap<FlowKey, usize>>>,
    bindings: Mutex<Option<Bindings>>,
}

impl Ports {
    pub fn new(links: Vec<Egress>, router: crate::Router) -> Self {
        Self {
            links,
            router,
            tcp_owners: Default::default(),
            bindings: Mutex::new(Some(Bindings::default())),
        }
    }

    pub fn stop(&self) {
        let bindings = self.bindings.lock().take();
        drop(bindings);
    }

    /// Keep processing on the queue that opened the connection. Only a
    /// miss on the receiving worker needs to consult this stack-wide index.
    pub fn claim_tcp(&self, flow: FlowKey, index: usize) -> Result<TcpOwner, usize> {
        let mut owners = self.tcp_owners.lock();
        if let Some(&owner) = owners.get(&flow) {
            return Err(owner);
        }
        owners.insert(flow, index);
        Ok(TcpOwner {
            flow,
            owners: self.tcp_owners.clone(),
        })
    }

    pub fn listener(&self, addr: SocketAddr) -> Option<Listener> {
        let guard = self.bindings.lock();
        Some(Arc::downgrade(guard.as_ref()?.tcp.get(&addr)?.as_ref()?))
    }

    pub fn udp(&self, flow: FlowKey) -> Option<queue::Sender<Datagram>> {
        let guard = self.bindings.lock();
        let binding = guard.as_ref()?.udp.get(&flow.destination)?;
        if binding.peer.is_some_and(|peer| peer != flow.source) {
            return None;
        }
        Some(binding.incoming.clone())
    }
}

/// A handle to one stack's address and port space.
#[derive(Clone)]
pub struct IpSockets(Weak<Ports>);

impl IpSockets {
    pub(crate) fn new(ports: &Arc<Ports>) -> Self {
        Self(Arc::downgrade(ports))
    }

    fn ports(&self) -> io::Result<Arc<Ports>> {
        self.0.upgrade().ok_or_else(closed)
    }

    fn unbind<T>(&self, remove: impl FnOnce(&mut Bindings) -> Option<T>) {
        if let Ok(ports) = self.ports() {
            let binding = ports.bindings.lock().as_mut().and_then(remove);
            // Closing a queue can wake a task that needs the port table.
            drop(binding);
        }
    }

    fn link(&self, ip: IpAddr) -> io::Result<usize> {
        self.ports()?
            .router
            .owner(ip)
            .ok_or(io::ErrorKind::AddrNotAvailable.into())
    }

    /// Choose an egress explicitly. The first configured address of the
    /// destination family supplies the source unless overridden.
    pub fn dialer(&self, interface: crate::InterfaceId) -> io::Result<IpDialer> {
        let index = self
            .ports()?
            .router
            .index(interface)
            .ok_or(io::ErrorKind::NotFound)?;
        Ok(IpDialer {
            sockets: self.clone(),
            index: Some(index),
            source: None,
        })
    }

    /// Select the source at open and route subsequent sends to the current egress.
    pub fn routed_dialer(&self) -> IpDialer {
        IpDialer {
            sockets: self.clone(),
            index: None,
            source: None,
        }
    }

    /// Reserve an exact local address without accepting connections.
    /// Port zero requests an ephemeral port.
    pub fn bind_tcp(&self, addr: SocketAddr) -> io::Result<TcpSocket> {
        self.link(addr.ip())?;
        self.reserve_tcp(addr)
    }

    fn reserve_tcp(&self, addr: SocketAddr) -> io::Result<TcpSocket> {
        let ports = self.ports()?;
        let mut guard = ports.bindings.lock();
        let local = allocate(&mut guard.as_mut().ok_or_else(closed)?.tcp, addr, None)?;
        Ok(TcpSocket {
            bound: None,
            sockets: self.clone(),
            local,
        })
    }

    /// Bind an addressed socket for a server or a multi-destination client.
    /// Each send follows the current route to its destination.
    pub fn bind_udp(&self, addr: SocketAddr) -> io::Result<Arc<dyn DatagramSocket>> {
        self.link(addr.ip())?;
        Ok(Arc::new(self.udp(None, addr, None)?))
    }

    fn udp(
        &self,
        bound: Option<usize>,
        addr: SocketAddr,
        peer: Option<SocketAddr>,
    ) -> io::Result<UdpSocket> {
        let ports = self.ports()?;
        let (tx, rx) = queue::channel(queue::INITIAL_BYTES, |(data, _): &Datagram| data.len());
        let binding = Arc::new(UdpBinding::new(peer, bound, tx));
        let weak = Arc::downgrade(&binding);
        let mut guard = ports.bindings.lock();
        let local = allocate(&mut guard.as_mut().ok_or_else(closed)?.udp, addr, binding)?;
        Ok(UdpSocket {
            binding: weak,
            sockets: self.clone(),
            local,
            incoming: Mutex::new(rx),
        })
    }
}

pub(crate) struct TcpOwner {
    flow: FlowKey,
    owners: Arc<Mutex<AHashMap<FlowKey, usize>>>,
}

impl Drop for TcpOwner {
    fn drop(&mut self) {
        let removed = self.owners.lock().remove(&self.flow);
        debug_assert!(removed.is_some());
    }
}

/// A TCP reservation. Listening and connecting consume it exclusively.
pub struct TcpSocket {
    sockets: IpSockets,
    local: SocketAddr,
    pub(crate) bound: Option<usize>,
}

impl TcpSocket {
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn listen(self) -> io::Result<TcpListener> {
        let ports = self.sockets.ports()?;
        let mut guard = ports.bindings.lock();
        let slot = guard
            .as_mut()
            .and_then(|b| b.tcp.get_mut(&self.local))
            .ok_or_else(closed)?;
        debug_assert!(slot.is_none());
        let (tx, incoming) = queue::channel(128 * std::mem::size_of::<(Accepted, usize)>(), |_| 0);
        *slot = Some(Arc::new(tx));
        Ok(TcpListener {
            port: self,
            incoming,
        })
    }

    /// Open using this reservation and the route in effect at connect time.
    pub async fn connect(self, peer: SocketAddr) -> io::Result<BoxStream> {
        let (index, _) = self
            .sockets
            .routed_dialer()
            .with_source(self.local.ip())?
            .local(peer)?;
        self.open(index, peer).await
    }

    async fn open(self, index: usize, peer: SocketAddr) -> io::Result<BoxStream> {
        let flow = FlowKey {
            source: peer,
            destination: self.local,
        };
        let (inbox, queue_owner) = {
            let ports = self.sockets.ports()?;
            let link = &ports.links[index];
            let (owner, queue_owner) = link.assign_owner(RouteKey::tcp(flow), None);
            (link.inboxes[owner].clone(), queue_owner)
        };
        let (result, rx) = oneshot::channel();
        inbox
            .send(Forwarded::connect(Connect {
                flow,
                port: self,
                result,
                queue_owner,
            }))
            .await
            .map_err(|_| closed())?;
        rx.await.map_err(|_| closed())?
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        self.sockets
            .unbind(|bindings| bindings.tcp.remove(&self.local));
    }
}

pub struct TcpListener {
    port: TcpSocket,
    incoming: queue::Receiver<Accepted>,
}

impl TcpListener {
    pub fn local_addr(&self) -> SocketAddr {
        self.port.local
    }

    pub async fn accept(&mut self) -> io::Result<StreamInput> {
        std::future::poll_fn(|cx| self.poll_accept_stream(cx))
            .await?
            .ok_or_else(closed)
    }
}

impl StreamListener for TcpListener {
    fn poll_accept_stream(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<Option<StreamInput>>> {
        let Some((stream, peer)) = ready!(self.incoming.poll_recv(cx)) else {
            return Poll::Ready(Ok(None));
        };
        let sockets = self.port.sockets.clone();
        Poll::Ready(Ok(Some(StreamInput {
            stream,
            local: Some(self.port.local),
            peer: Some(peer),
            bind_udp: Some(Box::new(move |addr| {
                Box::pin(async move { sockets.bind_udp(addr) })
            })),
        })))
    }
}

pub(crate) struct Connect {
    pub flow: FlowKey,
    pub port: TcpSocket,
    pub result: oneshot::Sender<io::Result<BoxStream>>,
    pub queue_owner: Option<crate::stack::QueueOwner>,
}

#[derive(Clone)]
pub struct IpDialer {
    sockets: IpSockets,
    index: Option<usize>,
    source: Option<IpAddr>,
}

impl IpDialer {
    /// Select a stack address, constrained to the bound interface if present.
    pub fn with_source(mut self, address: IpAddr) -> io::Result<Self> {
        let ports = self.sockets.ports()?;
        let valid = match self.index {
            Some(index) => ports.router.has_address(index, address),
            None => ports.router.owner(address).is_some(),
        };
        if !valid {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        self.source = Some(address);
        Ok(self)
    }

    fn local(&self, peer: SocketAddr) -> io::Result<(usize, SocketAddr)> {
        if !valid_peer(peer) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let ports = self.sockets.ports()?;
        let (index, source) = ports.router.select(self.index, peer.ip(), self.source)?;
        Ok((index, SocketAddr::new(source, 0)))
    }

    /// Open a TCP stream through the selected interface.
    pub async fn connect(&self, peer: SocketAddr) -> io::Result<BoxStream> {
        let (index, local) = self.local(peer)?;
        let mut port = self.sockets.reserve_tcp(local)?;
        port.bound = self.index;
        port.open(index, peer).await
    }
}

fn meta(addr: SocketAddr) -> ConnMeta {
    ConnMeta {
        resource_id: None,
        target: Some(Endpoint::Ip(addr)),
        remote_addr: Some(addr),
    }
}

impl TcpDialer<SocketAddr> for IpDialer {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        let dialer = self.clone();
        Box::pin(async move {
            if let Some(cause) = ctx.cause() {
                return Err(CoreError::Cancelled(cause));
            }
            Ok(TcpConn::lazy(meta(addr), move |dial, _| {
                Box::pin(async move {
                    let stream = dial
                        .run(dialer.connect(addr))
                        .await
                        .map_err(CoreError::Cancelled)??;
                    Ok((stream, Some(addr)))
                })
            }))
        })
    }
}

impl UdpDialer<SocketAddr> for IpDialer {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        let dialer = self.clone();
        Box::pin(async move {
            if let Some(cause) = ctx.cause() {
                return Err(CoreError::Cancelled(cause));
            }
            Ok(UdpConn::lazy(meta(addr), move |_, conn| {
                Box::pin(async move {
                    let (_, local) = dialer.local(addr)?;
                    let socket = dialer.sockets.udp(dialer.index, local, Some(addr))?;
                    let flow = UdpFlow::from_packet_io(&conn, Connected(socket, addr))?;
                    Ok((flow, Some(addr)))
                })
            }))
        })
    }
}

impl AnyDialer for IpDialer {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }
    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }
}

#[test]
fn closing_sockets_releases_the_port_table_before_waking_waiters() {
    struct Probe {
        ports: Arc<Ports>,
        unlocked: Mutex<Vec<bool>>,
    }

    impl std::task::Wake for Probe {
        fn wake(self: Arc<Self>) {
            // A synchronous waker can immediately attempt to bind another port.
            self.unlocked
                .lock()
                .push(self.ports.bindings.try_lock().is_some());
        }
    }

    let probe = Arc::new(Probe {
        ports: Arc::new(Ports::new(Vec::new(), crate::Router::new(Arc::new([])))),
        unlocked: Mutex::default(),
    });
    let sockets = IpSockets::new(&probe.ports);
    let waker = std::task::Waker::from(probe.clone());
    let mut cx = TaskContext::from_waker(&waker);
    let local = "127.0.0.1:8080".parse().unwrap();
    let mut listener = sockets.reserve_tcp(local).unwrap().listen().unwrap();
    assert!(listener.poll_accept_stream(&mut cx).is_pending());
    drop(listener);
    let udp = sockets.udp(None, local, None).unwrap();
    let mut buf = [0; 1];
    assert!(
        udp.poll_recv_from(&mut cx, &mut tokio::io::ReadBuf::new(&mut buf))
            .is_pending()
    );
    drop(udp);
    assert_eq!(*probe.unlocked.lock(), [true, true]);
}
