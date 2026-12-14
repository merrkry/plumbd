//! Guests can transfer connections or lend them to a handler. The native
//! datapath can relay them without copying bytes through the component.
use crate::{
    PolicyState,
    bindings::{endpoint_to_wit, types, wit_engine as wit},
    dispatch::Delivery,
};
use plumbd_core::{
    AnyDialer, BoxFuture, ConnMeta, ConnState, Context, CoreError, DomainEndpoint, Endpoint,
    ResolveEvent, ResolveSender, ResolveStream, Resolver, TcpConn, TcpDialer, UdpConn, UdpDialer,
    server::BindDatagram,
};
use plumbd_engine::{Outcome, StreamInput, Transports};
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
};
use tokio::sync::{Mutex, mpsc, oneshot};
use wasmtime::component::{Accessor, HasSelf, Resource};

pub(crate) type Result<T> = std::result::Result<T, types::EngineError>;

pub(crate) fn state(value: ConnState) -> wit::ConnectionState {
    match value {
        ConnState::Lazy => wit::ConnectionState::Lazy,
        ConnState::Established => wit::ConnectionState::Established,
        ConnState::Closed => wit::ConnectionState::Closed,
    }
}

pub(crate) fn transports(value: types::Transports) -> Transports {
    match value {
        types::Transports::Tcp => Transports::Tcp,
        types::Transports::Udp => Transports::Udp,
        types::Transports::Both => Transports::Both,
    }
}

impl wit::HostServer for PolicyState {
    fn drop(&mut self, resource: Resource<plumbd_engine::Server>) -> wasmtime::Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }

    fn transports(
        &mut self,
        resource: Resource<plumbd_engine::Server>,
    ) -> wasmtime::Result<types::Transports> {
        Ok(match self.table.get(&resource)?.transports() {
            Transports::Tcp => types::Transports::Tcp,
            Transports::Udp => types::Transports::Udp,
            Transports::Both => types::Transports::Both,
        })
    }
}

/// The component can re-enter the host while a handler is suspended. Take
/// an exclusive guard outside the store and fail a competing borrow promptly
/// instead of waiting for a callback that may itself depend on this call.
pub struct Stored<C> {
    conn: Arc<Mutex<C>>,
    // The Rust SDK borrows exclusively, but WIT also permits shared queries.
    during_call: Option<Box<wit::ConnectionInfo>>,
    relay: Option<Box<Relay>>,
}

// Guest-supplied addresses alone cannot grant permission to bind a relay.
struct Relay {
    local: SocketAddr,
    peer: SocketAddr,
    bind: BindDatagram,
}

pub(crate) trait ConnectionInfo {
    fn info(&self) -> wit::ConnectionInfo;
}

pub type StoredTcp = Stored<TcpConn>;
pub type StoredUdp = Stored<UdpConn>;

impl<C> Stored<C> {
    fn new(conn: C) -> Self {
        Self {
            conn: Arc::new(Mutex::new(conn)),
            during_call: None,
            relay: None,
        }
    }

    pub(crate) fn get_mut(&mut self) -> Result<&mut C> {
        Arc::get_mut(&mut self.conn)
            .map(Mutex::get_mut)
            .ok_or_else(|| types::EngineError::Other("connection is borrowed".into()))
    }

    fn into_conn(self) -> Result<C> {
        Arc::try_unwrap(self.conn)
            .map(Mutex::into_inner)
            .map_err(|_| types::EngineError::Other("connection is borrowed".into()))
    }
}

impl PolicyState {
    pub(crate) fn push_accepted(&mut self, input: StreamInput) -> Result<wit::StreamInput> {
        let meta = ConnMeta {
            remote_addr: input.peer,
            ..ConnMeta::default()
        };
        let mut stored = Stored::new(TcpConn::established(input.stream, meta));
        if let (Some(local), Some(peer), Some(bind)) = (input.local, input.peer, input.bind_udp) {
            stored.relay = Some(Box::new(Relay { local, peer, bind }));
        }
        Ok(wit::StreamInput {
            stream: self.push(stored)?,
            local: input.local.map(Into::into),
            peer: input.peer.map(Into::into),
        })
    }

    pub(crate) fn take_stream(
        &mut self,
        stream: Resource<StoredTcp>,
        local: Option<SocketAddr>,
        peer: Option<SocketAddr>,
    ) -> Result<(TcpConn, Option<BindDatagram>)> {
        let mut stored = self.take(stream)?;
        let bind = stored
            .relay
            .take()
            .filter(|relay| Some(relay.local) == local && Some(relay.peer) == peer)
            .map(|relay| relay.bind);
        Ok((stored.into_conn()?, bind))
    }

    pub(crate) fn push_conn<C: Send + 'static>(&mut self, conn: C) -> Result<Resource<Stored<C>>> {
        self.push(Stored::new(conn))
    }

    pub(crate) fn take_conn<C: Send + 'static>(&mut self, r: Resource<Stored<C>>) -> Result<C> {
        self.take(r)?.into_conn()
    }

    pub(crate) fn borrow_conn<C: ConnectionInfo + Send + 'static>(
        &mut self,
        r: &Resource<Stored<C>>,
    ) -> Result<tokio::sync::OwnedMutexGuard<C>> {
        let stored = self
            .table
            .get_mut(r)
            .map_err(|e| types::EngineError::Closed(e.to_string()))?;
        let guard = stored
            .conn
            .clone()
            .try_lock_owned()
            .map_err(|_| types::EngineError::Other("connection is borrowed".into()))?;
        stored.during_call = Some(Box::new(guard.info()));
        Ok(guard)
    }
}

macro_rules! connection {
    ($host:ident,$ty:ty) => {
        impl ConnectionInfo for $ty {
            fn info(&self) -> wit::ConnectionInfo {
                wit::ConnectionInfo {
                    state: state(self.state()),
                    outbound_id: self.resource_id().map(|raw| types::OutboundId { raw }),
                    target: self.target().map(endpoint_to_wit),
                    remote_address: self.remote_addr().map(Into::into),
                }
            }
        }

        impl wit::$host for PolicyState {
            fn drop(&mut self, resource: Resource<Stored<$ty>>) -> wasmtime::Result<()> {
                self.table.delete(resource)?;
                Ok(())
            }
            fn info(
                &mut self,
                resource: Resource<Stored<$ty>>,
            ) -> wasmtime::Result<wit::ConnectionInfo> {
                let stored = self.table.get(&resource)?;
                match stored.conn.try_lock() {
                    Ok(conn) => Ok(conn.info()),
                    Err(busy) => Ok(stored.during_call.as_deref().ok_or(busy)?.clone()),
                }
            }
        }
    };
}
connection!(HostTcpConnection, TcpConn);
connection!(HostUdpConnection, UdpConn);

pub(crate) enum Peer {
    Tcp(TcpConn),
    Udp(UdpConn),
}

impl Peer {
    pub fn tcp(self) -> plumbd_core::Result<TcpConn> {
        match self {
            Self::Tcp(c) => Ok(c),
            _ => Err(CoreError::InvalidTarget("expected TCP connection".into())),
        }
    }

    pub fn udp(self) -> plumbd_core::Result<UdpConn> {
        match self {
            Self::Udp(c) => Ok(c),
            _ => Err(CoreError::InvalidTarget("expected UDP connection".into())),
        }
    }
}

impl PolicyState {
    pub(crate) fn take<T: Send + 'static>(&mut self, resource: Resource<T>) -> Result<T> {
        self.table
            .delete(resource)
            .map_err(|e| types::EngineError::Closed(e.to_string()))
    }

    pub(crate) fn take_peer(&mut self, conn: wit::Connection) -> Result<Peer> {
        match conn {
            wit::Connection::Tcp(c) => self.take_conn(c).map(Peer::Tcp),
            wit::Connection::Udp(c) => self.take_conn(c).map(Peer::Udp),
        }
    }

    pub(crate) fn take_dns(&mut self, target: wit::DnsTarget) -> Result<plumbd_engine::DnsTarget> {
        match target {
            wit::DnsTarget::Forward(c) => self.take(c).map(plumbd_engine::DnsTarget::Forward),
            wit::DnsTarget::Handler(h) => self.take(h).map(plumbd_engine::DnsTarget::Handler),
        }
    }

    pub(crate) fn take_decision(&mut self, value: wit::Outcome) -> Result<Outcome<Peer>> {
        Ok(match value {
            wit::Outcome::Relay(c) => Outcome::Relay(self.take_peer(c)?),
            wit::Outcome::HijackDns(t) => Outcome::HijackDns(self.take_dns(t)?),
            wit::Outcome::Reject => Outcome::Reject,
            wit::Outcome::Drop => Outcome::Drop,
        })
    }

    pub(crate) fn put_peer(&mut self, conn: Peer) -> Result<wit::Connection> {
        match conn {
            Peer::Tcp(c) => self.push_conn(c).map(wit::Connection::Tcp),
            Peer::Udp(c) => self.push_conn(c).map(wit::Connection::Udp),
        }
    }

    pub(crate) fn put_decision<C>(
        &mut self,
        value: Outcome<C>,
        wrap: fn(C) -> Peer,
    ) -> Result<wit::Outcome> {
        Ok(match value {
            Outcome::Relay(c) => wit::Outcome::Relay(self.put_peer(wrap(c))?),
            Outcome::Reject => wit::Outcome::Reject,
            Outcome::Drop => wit::Outcome::Drop,
            Outcome::HijackDns(t) => wit::Outcome::HijackDns(match t {
                plumbd_engine::DnsTarget::Forward(c) => wit::DnsTarget::Forward(self.push(c)?),
                plumbd_engine::DnsTarget::Handler(h) => wit::DnsTarget::Handler(self.push(h)?),
            }),
        })
    }
}

pub struct DialRequest {
    pub(crate) ctx: Context,
    pub(crate) reply: oneshot::Sender<plumbd_core::Result<Peer>>,
}

pub(crate) struct Dial {
    protocol: types::TransportProtocol,
    destination: types::Endpoint,
    request: DialRequest,
}

impl Delivery for Dial {
    type Item = wit::Dial;
    fn deliver(self, state: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>> {
        if self.request.reply.is_closed() {
            return Ok(None);
        }
        Ok(Some(wit::Dial {
            protocol: self.protocol,
            destination: self.destination,
            request: state.table.push(self.request)?,
        }))
    }
}

// Cancelling a native future also cancels guest work when its parent context
// remains alive, including a losing Happy Eyeballs attempt.
pub(crate) async fn dial(
    tx: &mpsc::Sender<Dial>,
    ctx: &Context,
    protocol: types::TransportProtocol,
    target: &Endpoint,
) -> plumbd_core::Result<Peer> {
    let (ctx, cancel) = ctx.child();
    let _guard = cancel.cancel_on_drop(plumbd_core::CancelCause::Cancelled);
    let (reply, result) = oneshot::channel();
    tx.send(Dial {
        protocol,
        destination: endpoint_to_wit(target),
        request: DialRequest { ctx, reply },
    })
    .await
    .map_err(|_| CoreError::Closed)?;
    result.await.map_err(|_| CoreError::Closed)?
}

pub(crate) struct Dialer {
    pub caps: wit::Capabilities,
    pub tx: mpsc::Sender<Dial>,
}

macro_rules! dialer {
    ($trait:ident,$method:ident,$target:ty,$peer:ty,$proto:ident,$unwrap:ident) => {
        impl $trait<$target> for Dialer {
            fn $method<'a>(
                &'a self,
                ctx: &'a Context,
                target: &'a $target,
            ) -> BoxFuture<'a, plumbd_core::Result<$peer>> {
                let target: Endpoint = target.to_owned().into();
                Box::pin(async move {
                    dial(&self.tx, ctx, types::TransportProtocol::$proto, &target)
                        .await?
                        .$unwrap()
                })
            }
        }
    };
}
dialer!(TcpDialer, dial_tcp, SocketAddr, TcpConn, Tcp, tcp);
dialer!(TcpDialer, dial_tcp, DomainEndpoint, TcpConn, Tcp, tcp);
dialer!(UdpDialer, dial_udp, SocketAddr, UdpConn, Udp, udp);
dialer!(UdpDialer, dial_udp, DomainEndpoint, UdpConn, Udp, udp);

impl AnyDialer for Dialer {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        self.caps
            .contains(wit::Capabilities::IP_TCP)
            .then_some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        self.caps
            .contains(wit::Capabilities::DOMAIN_TCP)
            .then_some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        self.caps
            .contains(wit::Capabilities::IP_UDP)
            .then_some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        self.caps
            .contains(wit::Capabilities::DOMAIN_UDP)
            .then_some(self)
    }
}

pub struct Lookup {
    ctx: Context,
    sender: ResolveSender,
}

pub(crate) struct Resolve {
    host: String,
    request: Lookup,
}

impl Delivery for Resolve {
    type Item = wit::ResolveRequest;
    fn deliver(self, state: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>> {
        if self.request.ctx.is_cancelled() {
            return Ok(None);
        }
        Ok(Some(wit::ResolveRequest {
            host: self.host,
            request: state.table.push(self.request)?,
        }))
    }
}

pub(crate) struct GuestResolver(pub mpsc::Sender<Resolve>);
impl Resolver for GuestResolver {
    fn resolve(&self, parent: &Context, host: &str) -> ResolveStream {
        let (ctx, sender, stream) = ResolveStream::scoped_channel(parent, 1);
        let request = Resolve {
            host: host.to_owned(),
            request: Lookup {
                ctx: ctx.clone(),
                sender,
            },
        };
        let tx = self.0.clone();
        let _task = ctx.spawn(async move {
            if let Err(e) = tx.send(request).await {
                e.0.request.sender.send_error("resolver closed").await;
            }
        });
        stream
    }
}

pub type Resolution = Arc<Mutex<ResolveStream>>;
impl wit::HostResolution for PolicyState {
    fn drop(&mut self, r: Resource<Resolution>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }
}

impl wit::HostResolutionWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn next(
        accessor: &Accessor<PolicyState, Self>,
        r: Resource<Resolution>,
    ) -> Option<wit::ResolveEvent> {
        let stream = accessor
            .with(|mut store| store.get().table.get(&r).cloned())
            .ok()?;
        let event = stream.lock().await.next().await?;
        Some(match event {
            ResolveEvent::Addresses(ips) => {
                wit::ResolveEvent::Addresses(ips.into_iter().map(Into::into).collect())
            }
            ResolveEvent::Error(s) => wit::ResolveEvent::Error(s),
        })
    }
}

macro_rules! callback {
    ($name:ty, $host:ident, $store:ident, $($method:item)*) => {
        impl wit::$host for PolicyState {
            fn drop(&mut self, r: Resource<$name>) -> wasmtime::Result<()> {
                self.table.delete(r)?;
                Ok(())
            }
        }

        impl wit::$store<PolicyState> for HasSelf<PolicyState> {
            async fn cancelled(
                accessor: &Accessor<PolicyState, Self>,
                r: Resource<$name>,
            ) -> wasmtime::Result<()> {
                let ctx = accessor.with(|mut store| {
                    store.get().table.get(&r).map(|v| v.ctx.clone())
                })?;
                ctx.cancelled().await;
                Ok(())
            }

            $($method)*
        }
    };
}

callback!(DialRequest, HostDialRequest, HostDialRequestWithStore,);
callback!(
    crate::dns::DnsRequest,
    HostDnsRequest,
    HostDnsRequestWithStore,
);
callback!(
    Lookup,
    HostLookup,
    HostLookupWithStore,
    async fn emit(
        accessor: &Accessor<PolicyState, Self>,
        r: Resource<Lookup>,
        event: wit::ResolveEvent,
    ) -> Result<()> {
        let tx = accessor
            .with(|mut store| store.get().table.get(&r).map(|v| v.sender.clone()))
            .map_err(|_| types::EngineError::Closed("lookup finished".into()))?;
        let sent = match event {
            wit::ResolveEvent::Addresses(batch) => {
                tx.send_addresses(batch.into_iter().map(Into::into).collect())
                    .await
            }
            wit::ResolveEvent::Error(msg) => tx.send_error(msg).await,
        };
        if sent {
            Ok(())
        } else {
            Err(types::EngineError::Closed("lookup finished".into()))
        }
    }
);

/// Supply one addressed peer to a native datagram server. Like a shared UDP
/// socket, a full receive queue can lose a reply.
pub(crate) struct FlowSocket {
    peer: SocketAddr,
    local: SocketAddr,
    tx: plumbd_core::UdpFlowSender,
    rx: std::sync::Mutex<plumbd_core::UdpFlowReceiver>,
}

impl FlowSocket {
    pub fn new(flow: plumbd_core::UdpFlow, peer: SocketAddr, local: SocketAddr) -> Self {
        let (tx, rx) = flow.split();
        Self {
            peer,
            local,
            tx,
            rx: std::sync::Mutex::new(rx),
        }
    }
}

impl plumbd_engine::DatagramSocket for FlowSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn poll_recv_from(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let mut rx = self
            .rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let data = ready!(rx.poll_recv(cx)).ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.put_slice(&data[..data.len().min(buf.remaining())]);
        Poll::Ready(Ok(self.peer))
    }

    fn try_send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        if peer != self.peer {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.tx
            .try_send(bytes::Bytes::copy_from_slice(data))
            .map_err(|err| match err {
                plumbd_core::queue::Error::Full => io::ErrorKind::WouldBlock,
                plumbd_core::queue::Error::Closed => io::ErrorKind::BrokenPipe,
            })?;
        Ok(data.len())
    }

    fn poll_send_to(
        &self,
        _: &mut TaskContext<'_>,
        data: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.try_send_to(data, peer))
    }
}
