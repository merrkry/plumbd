use crate::{DnsTarget, SessionOrigin, sessions::SessionRegistry};
use plumbd_core::{BoxFuture, Context, CoreError, Endpoint, Graceful, InboundHandler, UdpFlow};
use plumbd_dns::{DnsError, DnsHandler, DnsHandlerResult};
use std::{net::SocketAddr, sync::Arc};

/// Unified [`InboundHandler`] shared by TUN and every socket protocol inbound.
#[derive(Clone)]
pub(crate) struct EngineInboundHandler {
    pub(crate) sessions: Arc<SessionRegistry>,
    pub(crate) origin: Option<SessionOrigin>,
    pub(crate) handlers: crate::HandlerBinding,
    pub(crate) graceful: Graceful,
}

impl InboundHandler for EngineInboundHandler {
    fn handle_tcp(
        &self,
        ctx: &Context,
        request: plumbd_core::IncomingTcp,
    ) -> BoxFuture<'static, ()> {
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

impl DnsTarget {
    pub(crate) fn graceful(&self) -> &Graceful {
        match self {
            Self::Forward(client) => client.graceful(),
            Self::Handler(handler) => handler.graceful(),
        }
    }
}

impl DnsHandler for DnsTarget {
    fn handle<'a>(
        &'a self,
        ctx: &'a Context,
        query: plumbd_dns::Message,
    ) -> BoxFuture<'a, plumbd_dns::Result<DnsHandlerResult>> {
        Box::pin(async move {
            let closed = |_| DnsError::Core(CoreError::Closed);
            match self {
                Self::Forward(client) => {
                    let (client, call) = client.call(ctx).map_err(closed)?;
                    let reply = call
                        .ctx
                        .run(client.exchange_message(&call.ctx, query))
                        .await
                        .map_err(CoreError::Cancelled)??;
                    Ok(DnsHandlerResult::Reply(reply))
                }
                Self::Handler(handler) => {
                    let (handler, call) = handler.call(ctx).map_err(closed)?;
                    call.ctx
                        .run(handler.handle(&call.ctx, query))
                        .await
                        .map_err(CoreError::Cancelled)?
                }
            }
        })
    }
}
