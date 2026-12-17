use crate::{
    TcpConnection, UdpConnection, engine,
    network::{dispatch_batch, until_cancelled},
    types,
};
use std::net::SocketAddr;

pub use types::SessionInfo;
type Result<T> = std::result::Result<T, types::EngineError>;

pub enum Outcome<C> {
    /// The host dials via this outbound after the callback returns. Use
    /// `prepare_tcp` or `prepare_udp` and `Relay` to handle preparation errors
    /// in the guest.
    RelayVia(types::Outbound, types::Endpoint),
    Relay(C),
    HijackDns(engine::DnsTarget),
    Reject,
    Drop,
}

impl<C> Outcome<C> {
    /// Dispatch this session to a DNS handler, retaining the caller's handle.
    pub fn hijack_dns(handler: &types::DnsHandler) -> Self {
        Self::HijackDns(engine::DnsTarget::Handler(handler.clone()))
    }
}

impl<C: Connection> Outcome<C> {
    fn into_wire(self) -> engine::RouteDecision {
        engine::RouteDecision::Complete(match self {
            Self::RelayVia(outbound, destination) => {
                return engine::RouteDecision::Relay((outbound, destination));
            }
            Self::Relay(c) => engine::Outcome::Relay(c.into_connection()),
            Self::HijackDns(dns) => engine::Outcome::HijackDns(dns),
            Self::Reject => engine::Outcome::Reject,
            Self::Drop => engine::Outcome::Drop,
        })
    }
}

/// A transport and the destination requested over it. The source is only
/// present when the caller has transport metadata.
pub struct Request<C> {
    pub input: C,
    pub destination: types::Endpoint,
    pub source: Option<SocketAddr>,
}

impl<C> Request<C> {
    pub fn new(input: C, destination: types::Endpoint) -> Self {
        Self {
            input,
            destination,
            source: None,
        }
    }
}

/// A callback can inspect the input for the duration of this invocation.
pub type IncomingRequest<'a> = Request<&'a engine::Incoming>;

/// The transport determines the type of connection a handler can relay.
pub trait Connection: wire::Transport {}
impl Connection for TcpConnection {}
impl Connection for UdpConnection {}

pub(crate) mod wire {
    use super::{Result, TcpConnection, UdpConnection, engine, types};

    pub trait Transport: Sized {
        fn as_input(&self) -> engine::RequestInput<'_>;
        fn into_connection(self) -> engine::Connection;
        fn from_relay(conn: engine::Connection) -> Result<Self>;
    }

    impl Transport for TcpConnection {
        fn as_input(&self) -> engine::RequestInput<'_> {
            engine::RequestInput::Tcp(self)
        }

        fn into_connection(self) -> engine::Connection {
            engine::Connection::Tcp(self)
        }

        fn from_relay(conn: engine::Connection) -> Result<Self> {
            match conn {
                engine::Connection::Tcp(c) => Ok(c),
                _ => Err(types::EngineError::Other("expected TCP relay".into())),
            }
        }
    }

    impl Transport for UdpConnection {
        fn as_input(&self) -> engine::RequestInput<'_> {
            engine::RequestInput::Udp(self)
        }

        fn into_connection(self) -> engine::Connection {
            engine::Connection::Udp(self)
        }

        fn from_relay(conn: engine::Connection) -> Result<Self> {
            match conn {
                engine::Connection::Udp(c) => Ok(c),
                _ => Err(types::EngineError::Other("expected UDP relay".into())),
            }
        }
    }
}

impl types::SessionHandler {
    /// Build a configuration that intercepts incoming traffic on every interface.
    pub fn intercept_all(&self) -> Result<types::IpRouting> {
        let config = engine::new_ip_routing()?;
        config.replace_rules(&[types::IpRule {
            origin: types::IpOrigin::All,
            destination: None,
            action: types::IpAction::Intercept(self),
        }])?;
        Ok(config)
    }

    /// Borrow an established input for one decision. On return or cancellation,
    /// the request still owns the input, including any bytes replayed by sniffing.
    pub async fn decide<C: Connection>(&self, request: &mut Request<C>) -> Result<Outcome<C>> {
        let wire = engine::Request {
            input: request.input.as_input(),
            source: request.source.map(Into::into),
            destination: request.destination.clone(),
        };
        Ok(match engine::decide(self, wire).await? {
            engine::Outcome::Relay(c) => Outcome::Relay(C::from_relay(c)?),
            engine::Outcome::HijackDns(dns) => Outcome::HijackDns(dns),
            engine::Outcome::Reject => Outcome::Reject,
            engine::Outcome::Drop => Outcome::Drop,
        })
    }
}

/// Delegate dialing to the host using the request's current destination.
pub fn relay<C: Connection>(
    outbound: &types::Outbound,
    request: IncomingRequest<'_>,
) -> Outcome<C> {
    Outcome::RelayVia(outbound.clone(), request.destination)
}

impl engine::Incoming {
    /// Accept a pending TCP request before inspecting its payload. Once the
    /// success reply is sent, rejection can only close the stream. Accepted
    /// streams and UDP flows are inspected directly.
    pub async fn accept_and_sniff(
        &self,
        config: types::SniffConfig,
    ) -> Result<Option<types::SniffInfo>> {
        if self.state() == engine::ConnectionState::Lazy {
            self.accept().await?;
        }
        self.sniff(config).await
    }
}

fn register_handler(
    protocols: types::Transports,
    callback: impl AsyncFn(SessionInfo, IncomingRequest<'_>) -> Result<engine::RouteDecision> + 'static,
) -> Result<types::SessionHandler> {
    let registration = engine::register_handler(protocols)?;
    dispatch_batch(
        registration.requests,
        async move |call| {
            let request = Request {
                input: &call.input,
                destination: call.destination,
                source: call.source.map(Into::into),
            };
            let decision = callback(call.info, request);
            let input = &call.input;
            let decision = until_cancelled(decision, || input.cancelled()).await?;
            Some(engine::RouteReply {
                request: call.input,
                decision,
            })
        },
        engine::respond_batch,
    );
    Ok(registration.handle)
}

pub fn tcp_handler(
    callback: impl AsyncFn(SessionInfo, IncomingRequest<'_>) -> Result<Outcome<TcpConnection>> + 'static,
) -> Result<types::SessionHandler> {
    register_handler(types::Transports::Tcp, async move |info, request| {
        Ok(callback(info, request).await?.into_wire())
    })
}

pub fn udp_handler(
    callback: impl AsyncFn(SessionInfo, IncomingRequest<'_>) -> Result<Outcome<UdpConnection>> + 'static,
) -> Result<types::SessionHandler> {
    register_handler(types::Transports::Udp, async move |info, request| {
        Ok(callback(info, request).await?.into_wire())
    })
}

/// Register both transports under a single handler lifetime.
pub fn handler(
    tcp: impl AsyncFn(SessionInfo, IncomingRequest<'_>) -> Result<Outcome<TcpConnection>> + 'static,
    udp: impl AsyncFn(SessionInfo, IncomingRequest<'_>) -> Result<Outcome<UdpConnection>> + 'static,
) -> Result<types::SessionHandler> {
    register_handler(
        types::Transports::Both,
        async move |info, request| match info.protocol {
            types::TransportProtocol::Tcp => Ok(tcp(info, request).await?.into_wire()),
            types::TransportProtocol::Udp => Ok(udp(info, request).await?.into_wire()),
        },
    )
}

/// Relay TCP and UDP sessions to their original destinations. The host
/// applies this fixed decision without calling back into the guest.
pub fn relay_handler(outbound: types::Outbound) -> Result<types::SessionHandler> {
    engine::create_relay_handler(outbound)
}
