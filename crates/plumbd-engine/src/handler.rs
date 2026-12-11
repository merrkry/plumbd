//! Per-inbound policy callbacks. The engine retains the incoming side while
//! the handler chooses a peer, so returning ends the borrow before handoff.

use crate::{
    DnsTarget, EngineError, EngineInner, OutboundTarget, Result, SessionInfo, SniffConfig,
    SniffInfo,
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
pub struct Handlers {
    pub(crate) tcp: Arc<dyn TcpHandler>,
    pub(crate) udp: Option<Arc<dyn UdpHandler>>,
}

impl Handlers {
    pub fn tcp(tcp: Arc<dyn TcpHandler>) -> Self {
        Self { tcp, udp: None }
    }

    pub fn with_udp(mut self, udp: Arc<dyn UdpHandler>) -> Self {
        self.udp = Some(udp);
        self
    }

    pub fn both<T: TcpHandler + UdpHandler>(handler: Arc<T>) -> Self {
        Self::tcp(handler.clone()).with_udp(handler)
    }
}

pub enum HandlerBinding {
    Inline(Handlers),
    Registered(crate::HandlerId),
}

impl From<Handlers> for HandlerBinding {
    fn from(value: Handlers) -> Self {
        Self::Inline(value)
    }
}

impl From<crate::HandlerId> for HandlerBinding {
    fn from(value: crate::HandlerId) -> Self {
        Self::Registered(value)
    }
}

/// The incoming transport is borrowed for this call. Its context cancels on
/// return. A successful dial yields an owned handle that can be saved or relayed.
pub struct Session<'a, C> {
    pub info: &'a SessionInfo,
    pub ctx: &'a Context,
    pub(crate) incoming: &'a mut C,
    pub(crate) engine: &'a EngineInner,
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
            return Err(EngineError::Policy(
                "accept the TCP request before sniffing".into(),
            ));
        }
        sniff::tcp(ctx, config, &mut self.incoming.inspect()?.stream)
            .await
            .map_err(|e| CoreError::Io(e).into())
    }

    pub fn dial<'a>(
        &'a self,
        target: OutboundTarget,
        destination: &'a Endpoint,
    ) -> impl Future<Output = Result<TcpConn>> + Send + 'a {
        self.engine
            .dial_tcp_via(self.ctx, target, destination, crate::DialScope::Operation)
    }
}

impl UdpSession<'_> {
    pub async fn sniff(&mut self, config: &SniffConfig) -> Result<Option<SniffInfo>> {
        Ok(sniff::udp(self.ctx, config, self.incoming).await)
    }

    pub fn dial<'a>(
        &'a self,
        target: OutboundTarget,
        destination: &'a Endpoint,
    ) -> impl Future<Output = Result<UdpConn>> + Send + 'a {
        self.engine
            .dial_udp_via(self.ctx, target, destination, crate::DialScope::Operation)
    }
}

/// Forward over one outbound or slot, optionally overriding the requested endpoint.
#[derive(Clone)]
pub struct Forward {
    pub outbound: OutboundTarget,
    pub destination: Option<Endpoint>,
}

impl Forward {
    pub fn new(outbound: OutboundTarget) -> Self {
        Self {
            outbound,
            destination: None,
        }
    }
}

impl From<Forward> for HandlerBinding {
    fn from(value: Forward) -> Self {
        Self::Inline(Handlers::both(Arc::new(value)))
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
            Ok(Outcome::Relay(session.dial(self.outbound, target).await?))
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
            Ok(Outcome::Relay(session.dial(self.outbound, target).await?))
        })
    }
}
