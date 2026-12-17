use crate::{DomainEndpoint, engine, spawn_local, types};
use std::{future::Future, net::SocketAddr, pin::pin, rc::Rc};
use wit_bindgen::{StreamReader, StreamResult};
type Result<T> = std::result::Result<T, types::EngineError>;

pub(crate) fn dispatch<T: 'static>(requests: StreamReader<T>, callback: impl AsyncFn(T) + 'static) {
    dispatch_batch(
        requests,
        async move |item| {
            callback(item).await;
            None::<()>
        },
        |_| {},
    );
}

/// Poll each callback once in the reader. A suspended callback owns its
/// pinned future and finishes independently, even after registration ends.
pub(crate) fn dispatch_batch<T: 'static, R: 'static>(
    mut requests: StreamReader<T>,
    callback: impl AsyncFn(T) -> Option<R> + 'static,
    respond: fn(Vec<R>),
) {
    let callback = Rc::new(callback);
    spawn_local(async move {
        let mut buf = Vec::with_capacity(32);
        loop {
            let (status, returned) = requests.read(buf).await;
            buf = returned;
            let mut replies = Vec::with_capacity(buf.len());
            for item in buf.drain(..) {
                let callback = callback.clone();
                let mut work = Box::pin(async move { callback(item).await });
                match std::future::poll_fn(|cx| std::task::Poll::Ready(work.as_mut().poll(cx)))
                    .await
                {
                    std::task::Poll::Ready(reply) => replies.extend(reply),
                    std::task::Poll::Pending => {
                        spawn_local(async move {
                            if let Some(reply) = work.await {
                                respond(vec![reply]);
                            }
                        });
                    }
                }
            }
            if !replies.is_empty() {
                respond(replies);
            }
            if matches!(status, StreamResult::Dropped) {
                break;
            }
        }
    });
}

/// Poll work first so synchronous decisions need no host cancellation listener.
pub(crate) async fn until_cancelled<T>(
    work: impl Future<Output = T>,
    cancelled: impl AsyncFnOnce(),
) -> Option<T> {
    use futures_util::future::{Either, select};
    let work = pin!(work);
    let cancel = pin!(async { cancelled().await });
    match select(work, cancel).await {
        Either::Left((value, _)) => Some(value),
        Either::Right(_) => None,
    }
}

pub use engine::{TcpConnection, UdpConnection};

type Dial<T, C> = Box<dyn Fn(T) -> std::pin::Pin<Box<dyn Future<Output = Result<C>>>>>;

fn callback<T: 'static, C: 'static>(f: impl AsyncFn(T) -> Result<C> + 'static) -> Dial<T, C> {
    let f = Rc::new(f);
    Box::new(move |target| {
        let f = f.clone();
        Box::pin(async move { f(target).await })
    })
}

/// Register the supported target and transport combinations as one outbound.
/// Each callback returns the matching opaque connection type.
#[derive(Default)]
pub struct Dialer {
    ip_tcp: Option<Dial<std::net::SocketAddr, engine::TcpConnection>>,
    domain_tcp: Option<Dial<DomainEndpoint, engine::TcpConnection>>,
    ip_udp: Option<Dial<std::net::SocketAddr, engine::UdpConnection>>,
    domain_udp: Option<Dial<DomainEndpoint, engine::UdpConnection>>,
}

impl Dialer {
    pub fn ip_tcp(
        mut self,
        f: impl AsyncFn(std::net::SocketAddr) -> Result<engine::TcpConnection> + 'static,
    ) -> Self {
        self.ip_tcp = Some(callback(f));
        self
    }

    pub fn ip_udp(
        mut self,
        f: impl AsyncFn(std::net::SocketAddr) -> Result<engine::UdpConnection> + 'static,
    ) -> Self {
        self.ip_udp = Some(callback(f));
        self
    }

    pub fn domain_tcp(
        mut self,
        f: impl AsyncFn(DomainEndpoint) -> Result<engine::TcpConnection> + 'static,
    ) -> Self {
        self.domain_tcp = Some(callback(f));
        self
    }

    pub fn domain_udp(
        mut self,
        f: impl AsyncFn(DomainEndpoint) -> Result<engine::UdpConnection> + 'static,
    ) -> Self {
        self.domain_udp = Some(callback(f));
        self
    }

    pub fn register(self) -> Result<types::Outbound> {
        use engine::Capabilities;
        let mut caps = Capabilities::empty();
        caps.set(Capabilities::IP_TCP, self.ip_tcp.is_some());
        caps.set(Capabilities::IP_UDP, self.ip_udp.is_some());
        caps.set(Capabilities::DOMAIN_TCP, self.domain_tcp.is_some());
        caps.set(Capabilities::DOMAIN_UDP, self.domain_udp.is_some());
        let registration = engine::register_dialer(caps)?;
        dispatch(registration.requests, async move |call| {
            let work = self.dial(call.protocol, call.destination);
            let req = &call.request;
            if let Some(result) = until_cancelled(work, || req.cancelled()).await {
                engine::finish_dial(call.request, result);
            }
        });
        Ok(registration.handle)
    }

    async fn dial(
        &self,
        protocol: types::TransportProtocol,
        destination: types::Endpoint,
    ) -> Result<engine::Connection> {
        use types::{HostAddr, TransportProtocol};
        let unsupported = || types::EngineError::InvalidConfig("unsupported dial target".into());
        let port = destination.port;
        match destination.host {
            HostAddr::Ip(ip) => {
                let addr = SocketAddr::new(ip.into(), port);
                match protocol {
                    TransportProtocol::Tcp => self.ip_tcp.as_ref().ok_or_else(unsupported)?(addr)
                        .await
                        .map(engine::Connection::Tcp),
                    TransportProtocol::Udp => self.ip_udp.as_ref().ok_or_else(unsupported)?(addr)
                        .await
                        .map(engine::Connection::Udp),
                }
            }
            HostAddr::Domain(host) => {
                let target = DomainEndpoint { host, port };
                match protocol {
                    TransportProtocol::Tcp => {
                        self.domain_tcp.as_ref().ok_or_else(unsupported)?(target)
                            .await
                            .map(engine::Connection::Tcp)
                    }
                    TransportProtocol::Udp => {
                        self.domain_udp.as_ref().ok_or_else(unsupported)?(target)
                            .await
                            .map(engine::Connection::Udp)
                    }
                }
            }
        }
    }
}

fn opener<T: 'static>(
    mut requests: StreamReader<engine::Dial>,
    open: impl AsyncFnOnce(types::Endpoint) -> Result<T> + 'static,
    wrap: fn(T) -> engine::Connection,
) {
    spawn_local(async move {
        if let Some(engine::Dial {
            destination,
            request,
            ..
        }) = requests.next().await
            && let Some(result) = until_cancelled(open(destination), || request.cancelled()).await
        {
            engine::finish_dial(request, result.map(wrap));
        }
    });
}

/// The host network stack.
pub struct System;

pub fn system() -> System {
    System
}

impl System {
    /// Use [types::Outbound::with_resolver] to dial domain targets as well.
    pub fn outbound(&self) -> Result<types::Outbound> {
        self.outbound_with_hints(&crate::default_socket_hints())
    }

    pub fn outbound_with_hints(&self, hints: &types::SocketHints) -> Result<types::Outbound> {
        engine::system_outbound(hints)
    }
}

impl types::Outbound {
    /// Return a handle which may defer establishing the transport.
    pub async fn prepare_tcp(&self, destination: types::Endpoint) -> Result<TcpConnection> {
        engine::prepare_tcp(self, destination).await
    }

    pub async fn prepare_udp(&self, destination: types::Endpoint) -> Result<UdpConnection> {
        engine::prepare_udp(self, destination).await
    }

    pub async fn connect_tcp(&self, destination: types::Endpoint) -> Result<TcpConnection> {
        self.prepare_tcp(destination).await?.establish().await
    }

    pub async fn connect_udp(&self, destination: types::Endpoint) -> Result<UdpConnection> {
        self.prepare_udp(destination).await?.establish().await
    }
}

impl TcpConnection {
    pub fn lazy(
        target: types::Endpoint,
        open: impl AsyncFnOnce(types::Endpoint) -> Result<Self> + 'static,
    ) -> Result<Self> {
        let lazy = engine::lazy_tcp(&target)?;
        opener(lazy.requests, open, engine::Connection::Tcp);
        Ok(lazy.conn)
    }

    pub async fn establish(self) -> Result<Self> {
        engine::establish_tcp(self).await
    }

    pub async fn into_io(self) -> Result<engine::TcpIo> {
        engine::into_tcp_io(self).await
    }
}

impl UdpConnection {
    pub fn lazy(
        target: types::Endpoint,
        open: impl AsyncFnOnce(types::Endpoint) -> Result<Self> + 'static,
    ) -> Result<Self> {
        let lazy = engine::lazy_udp(&target)?;
        opener(lazy.requests, open, engine::Connection::Udp);
        Ok(lazy.conn)
    }

    pub async fn establish(self) -> Result<Self> {
        engine::establish_udp(self).await
    }

    pub async fn into_io(self) -> Result<engine::UdpIo> {
        engine::into_udp_io(self).await
    }
}

pub struct StreamInput {
    pub stream: TcpConnection,
    pub peer: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
}

impl From<TcpConnection> for StreamInput {
    fn from(stream: TcpConnection) -> Self {
        Self {
            stream,
            peer: None,
            local: None,
        }
    }
}

impl engine::Server {
    /// Drive one stream through the protocol, optionally supplying transport metadata.
    pub async fn serve_stream(&self, input: impl Into<StreamInput>) -> Result<()> {
        let StreamInput {
            stream,
            peer,
            local,
        } = input.into();
        engine::serve_stream(
            self,
            engine::StreamInput {
                stream,
                peer: peer.map(Into::into),
                local: local.map(Into::into),
            },
        )
        .await
    }
}

impl From<SocketAddr> for types::SocketAddress {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(a) => Self::Ipv4((u32::from(*a.ip()), a.port())),
            SocketAddr::V6(a) => {
                let ip = u128::from(*a.ip());
                Self::Ipv6(types::Ipv6SocketAddress {
                    address: ((ip >> 64) as u64, ip as u64),
                    port: a.port(),
                    flow_info: a.flowinfo(),
                    scope_id: a.scope_id(),
                })
            }
        }
    }
}

impl From<types::SocketAddress> for SocketAddr {
    fn from(addr: types::SocketAddress) -> Self {
        match addr {
            types::SocketAddress::Ipv4((ip, port)) => {
                Self::new(std::net::Ipv4Addr::from(ip).into(), port)
            }
            types::SocketAddress::Ipv6(a) => {
                let ip = u128::from(a.address.0) << 64 | u128::from(a.address.1);
                Self::V6(std::net::SocketAddrV6::new(
                    ip.into(),
                    a.port,
                    a.flow_info,
                    a.scope_id,
                ))
            }
        }
    }
}
