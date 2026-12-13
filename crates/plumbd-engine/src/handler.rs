//! Per-inbound policy callbacks. The engine retains the incoming side while
//! the handler chooses a peer, so returning ends the borrow before handoff.

use crate::{
    DnsTarget, EngineError, Outbound, Result, SessionInfo, SniffConfig, SniffInfo, Transports,
};
use plumbd_core::{
    BoxFuture, ConnState, Context, CoreError, Endpoint, IncomingTcp, TcpConn, UdpConn, UdpFlow,
};
use plumbd_proto::sniff;
use std::sync::Arc;

/// The datapath takes ownership of the selected connection after the callback returns.
pub enum Outcome<C> {
    /// Accept pending TCP, establish a lazy peer, then relay both directions.
    Relay(C),
    /// Serve DNS queries over this stream or datagram flow.
    HijackDns(DnsTarget),
    /// Send a pending protocol refusal, or close an accepted stream or UDP flow.
    Reject,
    /// Discard TCP input silently until EOF or drain. End a UDP flow without replying.
    Drop,
}

pub trait TcpHandler: Send + Sync + 'static {
    fn handle_tcp<'a>(&'a self, session: TcpSession<'a>)
    -> BoxFuture<'a, Result<Outcome<TcpConn>>>;
}

pub trait UdpHandler: Send + Sync + 'static {
    fn handle_udp<'a>(&'a self, session: UdpSession<'a>)
    -> BoxFuture<'a, Result<Outcome<UdpConn>>>;
}

#[derive(Clone)]
pub enum Handlers {
    Tcp(Arc<dyn TcpHandler>),
    Udp(Arc<dyn UdpHandler>),
    Both {
        tcp: Arc<dyn TcpHandler>,
        udp: Arc<dyn UdpHandler>,
    },
}

impl Handlers {
    pub fn shared<T: TcpHandler + UdpHandler>(handler: Arc<T>) -> Self {
        Self::Both {
            tcp: handler.clone(),
            udp: handler,
        }
    }

    pub(crate) fn require(&self, transports: Transports) -> Result<()> {
        if transports.tcp() {
            self.tcp()?;
        }
        if transports.udp() {
            self.udp()?;
        }
        Ok(())
    }

    pub(crate) fn tcp(&self) -> Result<&dyn TcpHandler> {
        match self {
            Self::Tcp(tcp) | Self::Both { tcp, .. } => Ok(tcp.as_ref()),
            Self::Udp(_) => Err(EngineError::InvalidConfig(
                "inbound requires a TCP handler".into(),
            )),
        }
    }

    pub(crate) fn udp(&self) -> Result<&dyn UdpHandler> {
        match self {
            Self::Udp(udp) | Self::Both { udp, .. } => Ok(udp.as_ref()),
            Self::Tcp(_) => Err(EngineError::InvalidConfig(
                "inbound requires a UDP handler".into(),
            )),
        }
    }
}

#[derive(Clone)]
pub enum HandlerBinding {
    Inline(Arc<Handlers>),
    Registered(crate::Handler),
}

impl HandlerBinding {
    pub(crate) fn get(&self) -> Result<Arc<Handlers>> {
        match self {
            Self::Inline(handlers) => Ok(handlers.clone()),
            Self::Registered(handler) => handler.get(),
        }
    }

    pub(crate) fn acquire(
        &self,
        parent: &Context,
    ) -> Result<(Arc<Handlers>, Option<crate::resources::Call>)> {
        match self {
            Self::Inline(handlers) => Ok((handlers.clone(), None)),
            Self::Registered(handler) => {
                let (handlers, call) = handler.call(parent)?;
                Ok((handlers, Some(call)))
            }
        }
    }
}

impl From<Handlers> for HandlerBinding {
    fn from(value: Handlers) -> Self {
        Self::Inline(Arc::new(value))
    }
}

impl From<crate::Handler> for HandlerBinding {
    fn from(value: crate::Handler) -> Self {
        Self::Registered(value)
    }
}

/// The incoming transport is borrowed for this call. Its context cancels on
/// return. A successful dial yields an owned handle that can be saved or relayed.
pub struct Session<'a, C> {
    pub info: &'a SessionInfo,
    pub ctx: &'a Context,
    pub(crate) incoming: &'a mut C,
}

pub type TcpSession<'a> = Session<'a, IncomingTcp>;
pub type UdpSession<'a> = Session<'a, UdpFlow>;

impl TcpSession<'_> {
    pub fn state(&self) -> ConnState {
        self.incoming.state()
    }

    /// Send the success reply if pending. Already accepted streams are unchanged.
    pub async fn accept(&mut self) -> Result<()> {
        self.incoming.accept(self.ctx).await?;
        Ok(())
    }

    /// Inspect an accepted stream. A pending request requires explicit acceptance.
    pub async fn sniff(&mut self, config: &SniffConfig) -> Result<Option<SniffInfo>> {
        let ctx = self.ctx;
        if self.state() == ConnState::Lazy {
            return Err(EngineError::NotAccepted);
        }
        sniff::tcp(ctx, config, &mut self.incoming.inspect()?.stream)
            .await
            .map_err(|e| CoreError::Io(e).into())
    }

    pub fn dial<'a>(
        &'a self,
        target: &'a Outbound,
        destination: &'a Endpoint,
    ) -> impl Future<Output = Result<TcpConn>> + Send + 'a {
        target.dial_tcp(self.ctx, destination)
    }
}

impl UdpSession<'_> {
    pub fn affinity(&self) -> Option<plumbd_core::udp_mapping::UdpAffinity> {
        self.incoming.affinity()
    }

    pub async fn sniff(&mut self, config: &SniffConfig) -> Result<Option<SniffInfo>> {
        Ok(sniff::udp(self.ctx, config, self.incoming).await)
    }

    pub fn dial<'a>(
        &'a self,
        target: &'a Outbound,
        destination: &'a Endpoint,
    ) -> impl Future<Output = Result<UdpConn>> + Send + 'a {
        target.dial_udp(self.ctx, destination)
    }
}

/// Forward over one outbound, optionally overriding the requested endpoint.
#[derive(Clone)]
pub struct Forward {
    pub outbound: Outbound,
    pub destination: Option<Endpoint>,
}

impl Forward {
    pub fn new(outbound: Outbound) -> Self {
        Self {
            outbound,
            destination: None,
        }
    }
}

impl From<Forward> for HandlerBinding {
    fn from(value: Forward) -> Self {
        Handlers::shared(Arc::new(value)).into()
    }
}

impl TcpHandler for Forward {
    fn handle_tcp<'a>(
        &'a self,
        session: TcpSession<'a>,
    ) -> BoxFuture<'a, Result<Outcome<TcpConn>>> {
        Box::pin(async move {
            let target = self
                .destination
                .as_ref()
                .unwrap_or(&session.info.destination);
            Ok(Outcome::Relay(session.dial(&self.outbound, target).await?))
        })
    }
}

impl UdpHandler for Forward {
    fn handle_udp<'a>(
        &'a self,
        session: UdpSession<'a>,
    ) -> BoxFuture<'a, Result<Outcome<UdpConn>>> {
        Box::pin(async move {
            let target = self
                .destination
                .as_ref()
                .unwrap_or(&session.info.destination);
            Ok(Outcome::Relay(session.dial(&self.outbound, target).await?))
        })
    }
}
