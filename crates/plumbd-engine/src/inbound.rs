//! An input owns the transport. Each accepted connection or flow takes a
//! snapshot of the service, so replacement never changes a live handshake.
use crate::{
    DatagramSocket, DnsTarget, Engine, EngineError, EnginePhase, HandlerBinding, Inbound,
    InboundAddress, InboundId, Protocol, Result, StreamInput, Transports, TunSource, direct,
    proto::EngineInboundHandler, resources::Call, tun,
};
use parking_lot::{Mutex, RwLock};
#[cfg(any(
    feature = "http-inbound",
    feature = "socks5-inbound",
    feature = "ss2022-inbound",
    feature = "anytls-inbound",
    feature = "vless-inbound"
))]
use plumbd_core::server::StreamServer;
use plumbd_core::{
    BoxFuture, Context, CoreError, Endpoint, Graceful, InboundHandler, IncomingTcp, UdpFlow,
    server::accept_tcp,
};
use plumbd_dns::{Responder, server::listener};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::{TcpListener, UdpSocket};

/// A prepared protocol and its policy. Clones share protocol state, including
/// replay protection. Preparation neither binds a socket nor starts a task.
#[derive(Clone)]
pub struct Server {
    transports: Transports,
    attach: Arc<Attach>,
}

type Attach = dyn Fn(&Source) -> Result<Service> + Send + Sync;

struct Source {
    sessions: Arc<crate::sessions::SessionRegistry>,
    id: Option<InboundId>,
    graceful: Graceful,
}

impl Source {
    fn handler(&self, handlers: HandlerBinding) -> Arc<EngineInboundHandler> {
        Arc::new(EngineInboundHandler {
            sessions: self.sessions.clone(),
            inbound_id: self.id,
            handlers,
            graceful: self.graceful.clone(),
        })
    }
}

enum Service {
    Direct(Arc<EngineInboundHandler>, Endpoint, Duration),
    Dns(Arc<listener::Server>),
    #[cfg(feature = "http-inbound")]
    Http(
        Arc<plumbd_proto::http::server::Server>,
        Arc<EngineInboundHandler>,
    ),
    #[cfg(feature = "socks5-inbound")]
    Socks5(
        Arc<plumbd_proto::socks5::server::Server>,
        Arc<EngineInboundHandler>,
    ),
    #[cfg(feature = "vless-inbound")]
    Vless(plumbd_vless::server::Server, Arc<dyn InboundHandler>),
    #[cfg(feature = "anytls-inbound")]
    AnyTls(Arc<plumbd_anytls::server::Server>, Arc<dyn InboundHandler>),
    #[cfg(feature = "ss2022-inbound")]
    Shadowsocks2022(Arc<plumbd_ss2022::server::UdpService>),
    #[cfg(feature = "hysteria2-inbound")]
    Hysteria2(
        Arc<plumbd_hysteria2::server::Server>,
        Arc<EngineInboundHandler>,
    ),
}

impl Server {
    pub fn new(protocol: Protocol, handlers: impl Into<HandlerBinding>) -> Result<Self> {
        let handlers = handlers.into();
        handlers.get()?.require(protocol.transports())?;
        let prepare = move |source: &Source| {
            handlers.get()?;
            Ok::<_, EngineError>(source.handler(handlers.clone()))
        };
        Ok(match protocol {
            Protocol::Direct {
                destination,
                transports,
                udp_idle_timeout,
            } => {
                let idle = udp_idle_timeout
                    .unwrap_or(Duration::from_secs(60))
                    .min(plumbd_proto::MAX_IDLE_TIMEOUT);
                if idle.is_zero() {
                    return Err(EngineError::InvalidConfig(
                        "direct UDP idle timeout must be positive".into(),
                    ));
                }
                Self {
                    transports,
                    attach: Arc::new(move |source| {
                        Ok(Service::Direct(prepare(source)?, destination.clone(), idle))
                    }),
                }
            }
            #[cfg(feature = "http-inbound")]
            Protocol::Http { credentials } => {
                let server = Arc::new(plumbd_proto::http::server::Server::new(credentials));
                Self {
                    transports: Transports::Tcp,
                    attach: Arc::new(move |source| {
                        Ok(Service::Http(server.clone(), prepare(source)?))
                    }),
                }
            }
            #[cfg(feature = "socks5-inbound")]
            Protocol::Socks5 {
                credentials,
                udp_idle_timeout,
            } => {
                use plumbd_proto::socks5::server;
                let server = Arc::new(
                    server::Server::new(
                        credentials,
                        udp_idle_timeout.unwrap_or(server::DEFAULT_UDP_IDLE_TIMEOUT),
                    )
                    .map_err(crate::map_proto_error)?,
                );
                Self {
                    transports: Transports::Tcp,
                    attach: Arc::new(move |source| {
                        Ok(Service::Socks5(server.clone(), prepare(source)?))
                    }),
                }
            }
            #[cfg(feature = "vless-inbound")]
            Protocol::Vless { config } => {
                let prepared = Arc::new(
                    plumbd_vless::server::Prepared::new(config).map_err(crate::map_proto_error)?,
                );
                Self {
                    transports: Transports::Tcp,
                    attach: Arc::new(move |source| {
                        Ok(Service::Vless(
                            prepared.attach(source.graceful.work()),
                            prepare(source)?,
                        ))
                    }),
                }
            }
            #[cfg(feature = "anytls-inbound")]
            Protocol::AnyTls { config } => {
                use plumbd_proto::uot::{SingUotV2, UotServer};
                let server = Arc::new(
                    plumbd_anytls::server::Server::new(config).map_err(crate::map_anytls_error)?,
                );
                Self {
                    transports: Transports::Tcp,
                    attach: Arc::new(move |source| {
                        Ok(Service::AnyTls(
                            server.clone(),
                            SingUotV2.wrap(prepare(source)?),
                        ))
                    }),
                }
            }
            #[cfg(feature = "ss2022-inbound")]
            Protocol::Shadowsocks2022 { config } => {
                use plumbd_ss2022::server::{Server, UdpService};
                let server = Arc::new(Server::new(config).map_err(crate::map_ss2022_error)?);
                Self {
                    transports: Transports::Both,
                    attach: Arc::new(move |source| {
                        Ok(Service::Shadowsocks2022(Arc::new(UdpService {
                            server: server.clone(),
                            handler: prepare(source)?,
                        })))
                    }),
                }
            }
            #[cfg(feature = "hysteria2-inbound")]
            Protocol::Hysteria2 { config } => {
                let server = Arc::new(
                    plumbd_hysteria2::server::Server::new(config)
                        .map_err(crate::map_hysteria2_error)?,
                );
                Self {
                    transports: Transports::Udp,
                    attach: Arc::new(move |source| {
                        Ok(Service::Hysteria2(server.clone(), prepare(source)?))
                    }),
                }
            }
        })
    }

    pub fn dns(transports: Transports, target: DnsTarget) -> Result<Self> {
        if !target.graceful().is_admitting() {
            return Err(EngineError::Closed);
        }
        let server = Arc::new(listener::Server::new(Arc::new(Responder::new(Arc::new(
            target.clone(),
        )))));
        Ok(Self {
            transports,
            attach: Arc::new(move |_| {
                if !target.graceful().is_admitting() {
                    return Err(EngineError::Closed);
                }
                Ok(Service::Dns(server.clone()))
            }),
        })
    }

    /// The sockets this protocol needs, which can differ from the sessions
    /// delivered to policy. For example SOCKS5 negotiates UDP over TCP.
    pub fn transports(&self) -> Transports {
        self.transports
    }
}

impl Service {
    async fn stream(&self, ctx: &Context, admission: &Context, input: StreamInput) {
        match self {
            Self::Direct(handler, destination, _) => {
                handler
                    .handle_tcp_session(
                        ctx,
                        IncomingTcp::accepted(input.peer, destination.clone(), input.stream),
                    )
                    .await
            }
            Self::Dns(server) => server.serve(ctx, admission, input.stream).await,
            #[cfg(feature = "http-inbound")]
            Self::Http(server, handler) => {
                server.serve(ctx, admission, input, handler.clone()).await
            }
            #[cfg(feature = "socks5-inbound")]
            Self::Socks5(server, handler) => {
                server.serve(ctx, admission, input, handler.clone()).await
            }
            #[cfg(feature = "vless-inbound")]
            Self::Vless(server, handler) => {
                server.serve(ctx, admission, input, handler.clone()).await
            }
            #[cfg(feature = "anytls-inbound")]
            Self::AnyTls(server, handler) => {
                server.serve(ctx, admission, input, handler.clone()).await
            }
            #[cfg(feature = "ss2022-inbound")]
            Self::Shadowsocks2022(service) => {
                service
                    .server
                    .serve(ctx, admission, input, service.handler.clone())
                    .await
            }
            #[cfg(feature = "hysteria2-inbound")]
            Self::Hysteria2(..) => unreachable!("QUIC only accepts UDP"),
        }
    }

    // The running packet loop owns peer state and the transport framing.
    fn compatible_udp(&self, next: &Self) -> bool {
        match (self, next) {
            (Self::Direct(..), Self::Direct(..)) | (Self::Dns(_), Self::Dns(_)) => true,
            #[cfg(feature = "ss2022-inbound")]
            (Self::Shadowsocks2022(_), Self::Shadowsocks2022(_)) => true,
            #[cfg(feature = "hysteria2-inbound")]
            (Self::Hysteria2(old, _), Self::Hysteria2(new, _)) => old.same_framing(new),
            _ => false,
        }
    }
}

enum DatagramInput {
    Native(UdpSocket),
    Supplied(Arc<dyn DatagramSocket>),
}

impl DatagramInput {
    fn socket(self) -> Arc<dyn DatagramSocket> {
        match self {
            Self::Native(socket) => Arc::new(socket),
            Self::Supplied(socket) => socket,
        }
    }
}

type Selection = Arc<RwLock<Arc<Service>>>;

fn start_udp(
    socket: DatagramInput,
    graceful: &Graceful,
    initial: &Service,
    selection: Selection,
) -> Result<()> {
    match initial {
        Service::Direct(..) => direct::serve_udp(socket.socket(), graceful, move || {
            let current = selection.read();
            let Service::Direct(handler, dest, idle) = current.as_ref() else {
                unreachable!()
            };
            (handler.clone(), dest.clone(), *idle)
        }),
        Service::Dns(_) => listener::serve_udp(socket.socket(), graceful, move || {
            let current = selection.read();
            let Service::Dns(server) = current.as_ref() else {
                unreachable!()
            };
            server.clone()
        })
        .map_err(crate::map_dns_error),
        #[cfg(feature = "ss2022-inbound")]
        Service::Shadowsocks2022(_) => {
            plumbd_ss2022::server::serve_udp(socket.socket(), graceful, move || {
                let current = selection.read();
                let Service::Shadowsocks2022(service) = current.as_ref() else {
                    unreachable!()
                };
                service.clone()
            })
            .map_err(crate::map_ss2022_error)
        }
        #[cfg(feature = "hysteria2-inbound")]
        Service::Hysteria2(server, _) => {
            let DatagramInput::Native(socket) = socket else {
                return Err(incompatible());
            };
            let endpoint = server
                .endpoint(socket)
                .map_err(crate::map_hysteria2_error)?;
            plumbd_hysteria2::server::serve(endpoint, graceful, move || {
                let current = selection.read();
                let Service::Hysteria2(server, handler) = current.as_ref() else {
                    unreachable!()
                };
                (server.clone(), handler.clone())
            })
            .map_err(crate::map_hysteria2_error)
        }
        #[cfg(any(
            feature = "http-inbound",
            feature = "socks5-inbound",
            feature = "anytls-inbound",
            feature = "vless-inbound"
        ))]
        _ => Err(incompatible()),
    }
}

fn incompatible() -> EngineError {
    EngineError::InvalidConfig(
        "server is incompatible with the bound input or active datagram protocol".into(),
    )
}

enum State {
    Bound {
        tcp: Option<TcpListener>,
        udp: Option<DatagramInput>,
    },
    Serving(Selection),
    Tun {
        run: Option<tun::Run>,
        handler: Arc<TunHandler>,
    },
    Closed,
}

pub struct Listener {
    pub(crate) address: InboundAddress,
    source: Source,
    transports: Option<Transports>,
    state: Mutex<State>,
}

#[derive(Default)]
struct TunHandler(RwLock<Option<Arc<EngineInboundHandler>>>);

impl InboundHandler for TunHandler {
    fn handle_tcp(&self, ctx: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
        let guard = self.0.read();
        let Some(handler) = guard.as_ref() else {
            unreachable!()
        };
        handler.handle_tcp(ctx, request)
    }
    fn handle_udp(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        let guard = self.0.read();
        let Some(handler) = guard.as_ref() else {
            unreachable!()
        };
        handler.handle_udp(ctx, source, destination, flow)
    }
}

impl Inbound {
    /// Start accepting traffic, or change the service for subsequent accepts.
    /// TCP snapshots the service per connection, direct UDP per peer, DNS UDP
    /// per query, Shadowsocks per association and QUIC per connection. Live UDP
    /// loops require the same protocol and QUIC socket framing on replacement.
    pub fn serve(&self, server: Server) -> Result<()> {
        let graceful = self.graceful();
        let _work = graceful.work().track().map_err(|_| EngineError::Closed)?;
        let listener = self.get()?;
        if listener.transports != Some(server.transports) {
            return Err(incompatible());
        }
        let next = Arc::new((server.attach)(&listener.source)?);
        let mut state = listener.state.lock();
        match &*state {
            State::Serving(selection) => {
                if server.transports.udp() && !selection.read().compatible_udp(&next) {
                    return Err(incompatible());
                }
                let old = std::mem::replace(&mut *selection.write(), next);
                drop(state);
                drop(old);
                return Ok(());
            }
            #[cfg(feature = "hysteria2-inbound")]
            State::Bound {
                udp: Some(DatagramInput::Supplied(_)),
                ..
            } if matches!(&*next, Service::Hysteria2(..)) => return Err(incompatible()),
            State::Bound { .. } => {}
            State::Tun { .. } | State::Closed => return Err(incompatible()),
        }
        let State::Bound { tcp, udp } = std::mem::replace(&mut *state, State::Closed) else {
            unreachable!()
        };
        let selection = Arc::new(RwLock::new(next.clone()));
        if let Some(socket) = udp {
            start_udp(socket, graceful, &next, selection.clone())?;
        }
        if let Some(tcp) = tcp {
            let current = selection.clone();
            accept_tcp(tcp, graceful, move |ctx, admission, input| {
                let service = current.read().clone();
                async move { service.stream(&ctx, &admission, input).await }
            })
            .map_err(|_| EngineError::Closed)?;
        }
        *state = State::Serving(selection);
        Ok(())
    }

    /// Start the bound device or change the policy for newly emitted flows.
    pub fn serve_tun(&self, handlers: impl Into<HandlerBinding>) -> Result<()> {
        let _work = self
            .graceful()
            .work()
            .track()
            .map_err(|_| EngineError::Closed)?;
        let listener = self.get()?;
        let handlers = handlers.into();
        handlers.get()?.require(Transports::Both)?;
        let next = listener.source.handler(handlers);
        let mut state = listener.state.lock();
        let State::Tun { run, handler } = &mut *state else {
            return Err(incompatible());
        };
        let old = handler.0.write().replace(next);
        if let Some(run) = run.take() {
            self.graceful()
                .work()
                .spawn_unaborted(async move {
                    if let Err(error) = run.await {
                        tracing::warn!(%error,"TUN inbound stopped with error");
                    }
                })
                .map_err(|_| EngineError::Closed)?;
        }
        drop(state);
        drop(old);
        Ok(())
    }
}

impl Engine {
    pub(crate) fn internal_call(&self, ctx: &Context) -> Result<Call> {
        let call = Call::new(&self.inner.internal, ctx)?;
        if self.phase() != EnginePhase::Running || !self.inner.internal.is_admitting() {
            return Err(EngineError::Stopped);
        }
        Ok(call)
    }

    /// Drive a protocol on an existing stream without a listener. The supplied
    /// addresses describe the transport. Session metadata has no inbound ID.
    pub async fn serve_stream(
        &self,
        ctx: &Context,
        server: &Server,
        input: StreamInput,
    ) -> Result<()> {
        if !server.transports.tcp() {
            return Err(incompatible());
        }
        let call = self.internal_call(ctx)?;
        let source = Source {
            sessions: self.inner.sessions.clone(),
            id: None,
            graceful: self.inner.internal.clone(),
        };
        let service = (server.attach)(&source)?;
        call.ctx
            .run(service.stream(&call.ctx, source.graceful.admission(), input))
            .await
            .map_err(CoreError::Cancelled)?;
        Ok(())
    }

    fn register_input(
        &self,
        address: InboundAddress,
        graceful: Graceful,
        transports: Option<Transports>,
        state: State,
    ) -> Result<(Inbound, InboundAddress)> {
        let id = self.inner.registry.alloc_inbound_id()?;
        let listener = Listener {
            address: address.clone(),
            source: Source {
                sessions: self.inner.sessions.clone(),
                id: Some(id),
                graceful: graceful.clone(),
            },
            transports,
            state: Mutex::new(state),
        };
        let handle = self.inner.registry.commit_inbound(id, graceful, listener)?;
        Ok((handle, address))
    }

    /// Reserve a port. The OS may queue traffic, but Plumbd accepts nothing
    /// until [Inbound::serve]. Drain closes admission and waits for accepted
    /// work. TCP releases its listener when acceptance stops. Shared datagram
    /// endpoints and devices can remain in use until their flows finish.
    pub async fn bind_socket(
        &self,
        mut listen: SocketAddr,
        transports: Transports,
    ) -> Result<(Inbound, InboundAddress)> {
        let mut tcp = None;
        let mut udp = None;
        if transports.tcp() {
            let socket = TcpListener::bind(listen).await.map_err(CoreError::Io)?;
            listen = socket.local_addr().map_err(CoreError::Io)?;
            tcp = Some(socket);
        }
        if transports.udp() {
            let socket = UdpSocket::bind(listen).await.map_err(CoreError::Io)?;
            listen = socket.local_addr().map_err(CoreError::Io)?;
            udp = Some(DatagramInput::Native(socket));
        }
        self.register_input(
            InboundAddress::Socket(listen),
            Graceful::new(&self.inner.root),
            Some(transports),
            State::Bound { tcp, udp },
        )
    }

    /// Supply an addressed datagram source for a UDP-only server. QUIC takes
    /// its own endpoint via plumbd_hysteria2 to preserve native batching.
    pub fn bind_datagrams(
        &self,
        socket: Arc<dyn DatagramSocket>,
    ) -> Result<(Inbound, InboundAddress)> {
        let address = socket.local_addr().map_err(CoreError::Io)?;
        self.register_input(
            InboundAddress::Socket(address),
            Graceful::new(&self.inner.root),
            Some(Transports::Udp),
            State::Bound {
                tcp: None,
                udp: Some(DatagramInput::Supplied(socket)),
            },
        )
    }

    pub fn bind_tun(&self, source: TunSource) -> Result<(Inbound, InboundAddress)> {
        let graceful = Graceful::new(&self.inner.root);
        let handler = Arc::new(TunHandler::default());
        let (name, run) = tun::bind(source, &self.inner, &graceful, handler.clone())?;
        self.register_input(
            InboundAddress::Tun(name),
            graceful,
            None,
            State::Tun {
                run: Some(run),
                handler,
            },
        )
    }

    pub async fn listen(
        &self,
        listen: SocketAddr,
        protocol: Protocol,
        handlers: impl Into<HandlerBinding>,
    ) -> Result<(Inbound, InboundAddress)> {
        self.listen_with(listen, Server::new(protocol, handlers)?)
            .await
    }

    pub async fn listen_dns(
        &self,
        listen: SocketAddr,
        transports: Transports,
        target: DnsTarget,
    ) -> Result<(Inbound, InboundAddress)> {
        self.listen_with(listen, Server::dns(transports, target)?)
            .await
    }

    async fn listen_with(
        &self,
        listen: SocketAddr,
        server: Server,
    ) -> Result<(Inbound, InboundAddress)> {
        let (handle, address) = self.bind_socket(listen, server.transports).await?;
        handle.serve(server)?;
        Ok((handle, address))
    }

    pub fn open_tun(
        &self,
        source: TunSource,
        handlers: impl Into<HandlerBinding>,
    ) -> Result<(Inbound, InboundAddress)> {
        let handlers = handlers.into();
        handlers.get()?.require(Transports::Both)?;
        let (handle, address) = self.bind_tun(source)?;
        handle.serve_tun(handlers)?;
        Ok((handle, address))
    }
}
