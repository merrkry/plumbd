//! An input owns the transport. Each accepted connection or flow takes a
//! snapshot of the service, so replacement never changes a live handshake.
use crate::{
    DatagramSocket, DnsTarget, Engine, EngineError, EngineInner, EnginePhase, HandlerBinding,
    Inbound, InboundId, Protocol, Result, SessionOrigin, StreamInput, Transports, direct,
    dispatch::EngineInboundHandler,
    resources::Call,
    socket::{BoundTcp, DatagramInput},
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
use plumbd_core::{Context, CoreError, Endpoint, Graceful, IncomingTcp, server::accept_tcp};
use plumbd_dns::{Responder, server::listener};
use std::{net::SocketAddr, sync::Arc, time::Duration};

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
            origin: self.id.map(SessionOrigin::Inbound),
            handlers,
            graceful: self.graceful.clone(),
        })
    }
}

#[cfg(any(
    feature = "http-inbound",
    feature = "socks5-inbound",
    feature = "vless-inbound",
    feature = "anytls-inbound"
))]
trait DynStreamService: Send + Sync {
    fn serve<'a>(
        &'a self,
        ctx: &'a Context,
        admission: &'a Context,
        input: StreamInput,
    ) -> plumbd_core::BoxFuture<'a, ()>;
}

#[cfg(any(
    feature = "http-inbound",
    feature = "socks5-inbound",
    feature = "vless-inbound",
    feature = "anytls-inbound"
))]
struct BoundStream<S> {
    server: Arc<S>,
    handler: Arc<dyn plumbd_core::InboundHandler>,
}

#[cfg(any(
    feature = "http-inbound",
    feature = "socks5-inbound",
    feature = "vless-inbound",
    feature = "anytls-inbound"
))]
impl<S: StreamServer + Send + Sync> DynStreamService for BoundStream<S> {
    fn serve<'a>(
        &'a self,
        ctx: &'a Context,
        admission: &'a Context,
        input: StreamInput,
    ) -> plumbd_core::BoxFuture<'a, ()> {
        Box::pin(
            self.server
                .serve(ctx, admission, input, self.handler.clone()),
        )
    }
}

#[cfg(any(
    feature = "http-inbound",
    feature = "socks5-inbound",
    feature = "vless-inbound",
    feature = "anytls-inbound"
))]
fn stream_service<S: StreamServer + Send + Sync + 'static>(
    server: Arc<S>,
    handler: Arc<dyn plumbd_core::InboundHandler>,
) -> Service {
    Service::Stream(Arc::new(BoundStream { server, handler }))
}

enum Service {
    Direct(Arc<EngineInboundHandler>, Endpoint, Duration),
    Dns(Arc<listener::Server>),
    #[cfg(any(
        feature = "http-inbound",
        feature = "socks5-inbound",
        feature = "vless-inbound",
        feature = "anytls-inbound"
    ))]
    Stream(Arc<dyn DynStreamService>),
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
                        Ok(stream_service(server.clone(), prepare(source)?))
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
                        Ok(stream_service(server.clone(), prepare(source)?))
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
                        Ok(stream_service(
                            Arc::new(prepared.attach(source.graceful.work())),
                            prepare(source)?,
                        ))
                    }),
                }
            }
            #[cfg(feature = "anytls-inbound")]
            Protocol::AnyTls { config } => {
                use plumbd_proto::uot::{SingUotV2, UotServer};
                let server = Arc::new(
                    plumbd_anytls::server::Server::new(config).map_err(crate::map_proto_error)?,
                );
                Self {
                    transports: Transports::Tcp,
                    attach: Arc::new(move |source| {
                        Ok(stream_service(
                            server.clone(),
                            SingUotV2.wrap(prepare(source)?),
                        ))
                    }),
                }
            }
            #[cfg(feature = "ss2022-inbound")]
            Protocol::Shadowsocks2022 { config } => {
                use plumbd_ss2022::server::{Server, UdpService};
                let server = Arc::new(Server::new(config).map_err(crate::map_proto_error)?);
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
                        .map_err(crate::map_proto_error)?,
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
            #[cfg(any(
                feature = "http-inbound",
                feature = "socks5-inbound",
                feature = "vless-inbound",
                feature = "anytls-inbound"
            ))]
            Self::Stream(service) => service.serve(ctx, admission, input).await,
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
            .map_err(crate::map_proto_error)
        }
        #[cfg(feature = "hysteria2-inbound")]
        Service::Hysteria2(server, _) => {
            let DatagramInput::Native(socket) = socket else {
                return Err(incompatible());
            };
            let endpoint = server.endpoint(socket).map_err(crate::map_proto_error)?;
            plumbd_hysteria2::server::serve(endpoint, graceful, move || {
                let current = selection.read();
                let Service::Hysteria2(server, handler) = current.as_ref() else {
                    unreachable!()
                };
                (server.clone(), handler.clone())
            })
            .map_err(crate::map_proto_error)
        }
        #[cfg(any(
            feature = "http-inbound",
            feature = "socks5-inbound",
            feature = "anytls-inbound",
            feature = "vless-inbound"
        ))]
        Service::Stream(_) => Err(incompatible()),
    }
}

fn incompatible() -> EngineError {
    EngineError::InvalidConfig(
        "server is incompatible with the bound input or active datagram protocol".into(),
    )
}

pub(crate) enum BoundInput {
    Tcp(BoundTcp),
    Udp(DatagramInput),
    Both(BoundTcp, DatagramInput),
}

impl BoundInput {
    fn transports(&self) -> Transports {
        match self {
            Self::Tcp(_) => Transports::Tcp,
            Self::Udp(_) => Transports::Udp,
            Self::Both(..) => Transports::Both,
        }
    }

    fn supports(&self, service: &Service) -> bool {
        #[cfg(feature = "hysteria2-inbound")]
        if matches!(service, Service::Hysteria2(..)) {
            return matches!(self, Self::Udp(DatagramInput::Native(_)));
        }
        let _ = service;
        true
    }
}

enum State {
    Bound(BoundInput),
    Serving(Selection),
    Closed,
}

impl State {
    fn serve(
        &mut self,
        next: Arc<Service>,
        graceful: &Graceful,
        has_udp: bool,
    ) -> Result<Option<Arc<Service>>> {
        match self {
            Self::Serving(selection) => {
                if has_udp && !selection.read().compatible_udp(&next) {
                    return Err(incompatible());
                }
                Ok(Some(std::mem::replace(&mut *selection.write(), next)))
            }
            Self::Closed => Err(EngineError::Closed),
            Self::Bound(input) => {
                if !input.supports(&next) {
                    return Err(incompatible());
                }
                if !graceful.is_admitting() {
                    return Err(EngineError::Closed);
                }
                let Self::Bound(input) = std::mem::replace(self, Self::Closed) else {
                    unreachable!()
                };
                let (tcp, udp) = match input {
                    BoundInput::Tcp(tcp) => (Some(tcp), None),
                    BoundInput::Udp(udp) => (None, Some(udp)),
                    BoundInput::Both(tcp, udp) => (Some(tcp), Some(udp)),
                };
                let tcp = tcp
                    .map(BoundTcp::listen)
                    .transpose()
                    .map_err(CoreError::Io)?;
                let selection = Arc::new(RwLock::new(next.clone()));
                if let Some(tcp) = tcp {
                    let current = selection.clone();
                    accept_tcp(tcp, graceful, move |ctx, admission, input| {
                        let service = current.read().clone();
                        async move { service.stream(&ctx, &admission, input).await }
                    })
                    .map_err(|_| EngineError::Closed)?;
                }
                if let Some(socket) = udp {
                    start_udp(socket, graceful, &next, selection.clone())?;
                }
                *self = Self::Serving(selection);
                Ok(None)
            }
        }
    }
}

pub struct Listener {
    pub(crate) address: SocketAddr,
    source: Source,
    transports: Transports,
    state: Mutex<State>,
}

impl Inbound {
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.get()?.address)
    }

    /// Start accepting traffic, or change the service for subsequent accepts.
    /// TCP snapshots the service per connection, direct UDP per peer, DNS UDP
    /// per query, Shadowsocks per association and QUIC per connection. Live UDP
    /// loops require the same protocol and QUIC socket framing on replacement.
    pub fn serve(&self, server: Server) -> Result<()> {
        let graceful = self.graceful();
        let _work = graceful.work().track().map_err(|_| EngineError::Closed)?;
        let listener = self.get()?;
        if listener.transports != server.transports {
            return Err(incompatible());
        }
        let next = Arc::new((server.attach)(&listener.source)?);
        let replaced = listener
            .state
            .lock()
            .serve(next, graceful, server.transports.udp())?;
        drop(replaced);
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
}

impl EngineInner {
    pub(crate) fn register_input(
        &self,
        address: SocketAddr,
        input: BoundInput,
        stack: Option<&Graceful>,
    ) -> Result<Inbound> {
        let transports = input.transports();
        self.registry.inbound(stack, |id, graceful| Listener {
            address,
            source: Source {
                sessions: self.sessions.clone(),
                id: Some(id),
                graceful,
            },
            transports,
            state: Mutex::new(State::Bound(input)),
        })
    }
}

impl Engine {
    /// Supply an addressed datagram source for a UDP-only server. QUIC takes
    /// its own endpoint via plumbd_hysteria2 to preserve native batching.
    pub fn bind_datagrams(&self, socket: Arc<dyn DatagramSocket>) -> Result<Inbound> {
        let address = socket.local_addr().map_err(CoreError::Io)?;
        self.inner.register_input(
            address,
            BoundInput::Udp(DatagramInput::Supplied(socket)),
            None,
        )
    }
}
