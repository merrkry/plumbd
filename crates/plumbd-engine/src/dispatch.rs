use crate::{
    DnsTarget, EngineError, HandlerBinding, Handlers, OutboundId, Outcome, Result, SessionInfo,
    SessionOrigin,
    handler::Session,
    sessions::{SessionGuard, SessionRegistry},
};
use plumbd_core::{
    BoxFuture, CancelCause, CancelGuard, CancelHandle, CancelOnDrop, Context, CoreError, Endpoint,
    Graceful, InboundHandler, IncomingTcp, TrafficCounters, TransportProtocol, UdpFlow, WorkGuard,
    relay_tcp_boxed, relay_udp_flow,
};
use plumbd_dns::{Responder, server::listener};
use std::{net::SocketAddr, num::NonZeroU64, sync::Arc};
use tracing::Instrument;

/// Unified [`InboundHandler`] shared by IP-stack interception and socket protocol inbounds.
#[derive(Clone)]
pub(crate) struct EngineInboundHandler {
    pub(crate) sessions: Arc<SessionRegistry>,
    pub(crate) origin: Option<SessionOrigin>,
    pub(crate) handlers: HandlerBinding,
    pub(crate) graceful: Graceful,
}

impl InboundHandler for EngineInboundHandler {
    fn handle_tcp(&self, ctx: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
        let handler = self.clone();
        let ctx = ctx.clone();
        Box::pin(async move { handler.handle_tcp_session(&ctx, request).await })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        let handler = self.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            handler
                .handle_udp_flow_session(&ctx, source, destination, flow)
                .await
        })
    }
}

struct Active {
    info: SessionInfo,
    counters: Arc<TrafficCounters>,
    ctx: Context,
    registration: SessionGuard,
    cancel: CancelHandle,
    _cancel: CancelOnDrop,
}

impl Active {
    fn routed(&self, id: Option<u64>, target: Option<&Endpoint>) {
        if let Some(id) = id.and_then(NonZeroU64::new) {
            self.registration.set_routed(
                OutboundId::from_raw(id),
                target.unwrap_or(&self.info.destination).clone(),
            );
        }
    }

    fn link_peer(&self, lease: Option<&Context>) -> Option<CancelGuard> {
        lease.map(|peer| peer.link_cancel(self.cancel.clone()))
    }
}

struct DnsSession {
    responder: Arc<Responder>,
    admission: Context,
    _link: CancelGuard,
    _inbound: CancelGuard,
    _work: WorkGuard,
}

impl EngineInboundHandler {
    fn begin(
        &self,
        parent: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        protocol: TransportProtocol,
    ) -> Active {
        let (ctx, cancel) = parent.child();
        let info = SessionInfo {
            id: self.sessions.next_id(),
            origin: self.origin,
            source,
            destination,
            protocol,
        };
        let counters = TrafficCounters::new();
        let registration = self
            .sessions
            .register(&info, counters.clone(), cancel.clone());
        Active {
            info,
            counters,
            ctx,
            registration,
            cancel: cancel.clone(),
            _cancel: cancel.cancel_on_drop(CancelCause::Cancelled),
        }
    }

    fn dns(&self, session: &Active, target: DnsTarget) -> Result<DnsSession> {
        let graceful = target.graceful();
        let work = graceful.work().track().map_err(CoreError::Cancelled)?;
        if !graceful.is_admitting() {
            return Err(EngineError::Closed);
        }
        let (admission, cancel) = graceful.admission().child();
        Ok(DnsSession {
            admission,
            _inbound: self.graceful.admission().link_cancel(cancel),
            _link: graceful.work().link_cancel(session.cancel.clone()),
            responder: Arc::new(Responder::new(Arc::new(target))),
            _work: work,
        })
    }

    async fn route<C, O, F>(
        &self,
        session: &Active,
        incoming: &mut C,
        invoke: F,
    ) -> Result<Outcome<O>>
    where
        F: for<'a> FnOnce(
            &'a Handlers,
            Session<'a, C>,
        ) -> Result<BoxFuture<'a, Result<Outcome<O>>>>,
    {
        let (call, cancel) = session.ctx.child();
        let _guard = cancel.cancel_on_drop(CancelCause::Cancelled);
        let (handlers, resource) = self.handlers.acquire(&call)?;
        let call = resource.as_ref().map_or(&call, |r| &r.ctx);
        let fut = invoke(
            &handlers,
            Session {
                ctx: call,
                info: &session.info,
                incoming,
            },
        )?;
        call.run(fut).await.map_err(CoreError::Cancelled)?
    }

    pub(crate) async fn handle_tcp_session(&self, parent: &Context, incoming: IncomingTcp) {
        let source = incoming.source();
        let destination = incoming.destination().clone();
        let session = self.begin(parent, source, destination, TransportProtocol::Tcp);
        let span = tracing::debug_span!("session", session_id = session.info.id.get(), origin = ?self.origin, protocol = "tcp", ?source, destination = %session.info.destination);
        async {
            if let Err(error) = self.tcp(&session, incoming).await {
                tracing::debug!(%error, "TCP session ended");
            }
        }
        .instrument(span)
        .await;
    }

    async fn route_tcp(
        &self,
        session: &Active,
        incoming: &mut IncomingTcp,
    ) -> Result<Outcome<plumbd_core::TcpConn>> {
        self.route(session, incoming, |handlers, sess| {
            Ok(handlers.tcp()?.handle_tcp(sess))
        })
        .await
    }

    async fn tcp(&self, session: &Active, mut incoming: IncomingTcp) -> Result<()> {
        let ctx = &session.ctx;
        let outcome = self.route_tcp(session, &mut incoming).await?;
        match outcome {
            Outcome::Relay(conn) => {
                session.routed(conn.resource_id(), conn.target());
                let _link = session.link_peer(conn.lease_ctx());
                let client = incoming.into_datapath(ctx).await?;
                let peer = conn.into_datapath(ctx).await?;
                relay_tcp_boxed(ctx, client, peer, &session.counters).await?;
            }
            Outcome::Reject => incoming.reject(ctx).await?,
            Outcome::Drop => {
                tokio::select! {
                    _ = self.graceful.admission().cancelled() => {},
                    result = incoming.discard(ctx) => result?,
                }
            }
            Outcome::HijackDns(target) => {
                let dns = self.dns(session, target)?;
                let stream = incoming.into_datapath(ctx).await?;
                listener::serve_tcp(
                    ctx,
                    &dns.admission,
                    stream,
                    dns.responder,
                    Some(session.counters.clone()),
                )
                .await;
            }
        }
        Ok(())
    }

    pub(crate) async fn handle_udp_flow_session(
        &self,
        parent: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        flow: UdpFlow,
    ) {
        let session = self.begin(parent, source, destination, TransportProtocol::Udp);
        let span = tracing::debug_span!("session", session_id = session.info.id.get(), origin = ?self.origin, protocol = "udp", ?source, destination = %session.info.destination);
        async {
            if let Err(error) = self.udp(&session, flow).await {
                tracing::debug!(%error, "UDP session ended");
            }
        }
        .instrument(span)
        .await;
    }

    async fn route_udp(
        &self,
        session: &Active,
        flow: &mut UdpFlow,
    ) -> Result<Outcome<plumbd_core::UdpConn>> {
        self.route(session, flow, |handlers, sess| {
            Ok(handlers.udp()?.handle_udp(sess))
        })
        .await
    }

    async fn udp(&self, session: &Active, mut flow: UdpFlow) -> Result<()> {
        let ctx = &session.ctx;
        let outcome = self.route_udp(session, &mut flow).await?;
        match outcome {
            Outcome::Relay(conn) => {
                session.routed(conn.resource_id(), conn.target());
                let _link = session.link_peer(conn.lease_ctx());
                let peer = conn
                    .into_relay(ctx, &session.info.destination, &mut flow)
                    .await?;
                relay_udp_flow(ctx, flow, peer, &session.counters).await?;
            }
            Outcome::Reject | Outcome::Drop => {}
            Outcome::HijackDns(target) => {
                let dns = self.dns(session, target)?;
                ctx.run(async {
                    loop {
                        let query = tokio::select! {
                            biased;
                            _ = dns.admission.cancelled() => break,
                            packet = flow.recv() => match packet { Some(packet) => packet, None => break },
                        };
                        session.counters.add_tx(query.len() as u64, 1);
                        let (query_ctx, cancel) = ctx.child();
                        let _guard = cancel.cancel_on_drop(CancelCause::Cancelled);
                        if let Some(reply) = dns.responder.respond(&query_ctx, &query, false).await {
                            let len = reply.len();
                            if flow.send(reply.into()).await.is_err() { break; }
                            session.counters.add_rx(len as u64, 1);
                        }
                    }
                }).await.map_err(CoreError::Cancelled)?;
            }
        }
        Ok(())
    }
}

impl crate::Engine {
    /// Invoke only the TCP policy callback. The caller retains the incoming stream
    /// and decides how to apply the returned outcome.
    pub async fn handle_tcp(
        &self,
        ctx: &Context,
        handlers: impl Into<HandlerBinding>,
        incoming: &mut IncomingTcp,
    ) -> Result<Outcome<plumbd_core::TcpConn>> {
        let call = self.internal_call(ctx)?;
        let handler = self.internal_handler(handlers.into());
        let session = handler.begin(
            &call.ctx,
            incoming.source(),
            incoming.destination().clone(),
            TransportProtocol::Tcp,
        );
        handler.route_tcp(&session, incoming).await
    }

    /// Invoke only the UDP policy callback on an existing addressed flow.
    pub async fn handle_udp(
        &self,
        ctx: &Context,
        handlers: impl Into<HandlerBinding>,
        source: Option<SocketAddr>,
        destination: Endpoint,
        flow: &mut UdpFlow,
    ) -> Result<Outcome<plumbd_core::UdpConn>> {
        let call = self.internal_call(ctx)?;
        let handler = self.internal_handler(handlers.into());
        let session = handler.begin(&call.ctx, source, destination, TransportProtocol::Udp);
        handler.route_udp(&session, flow).await
    }

    fn internal_handler(&self, handlers: HandlerBinding) -> EngineInboundHandler {
        EngineInboundHandler {
            sessions: self.inner.sessions.clone(),
            origin: None,
            handlers,
            graceful: self.inner.internal.clone(),
        }
    }
}
