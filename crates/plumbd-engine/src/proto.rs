#[cfg(any(feature = "http-inbound", feature = "socks5-inbound"))]
use crate::map_proto_error;
use crate::{DnsTarget, EngineInner, Inbound, InboundAddress, InboundId, Result, map_dns_error};
use plumbd_core::{BoxFuture, Context, CoreError, Endpoint, Graceful, InboundHandler, UdpFlow};
use plumbd_dns::{
    DnsError, DnsHandler, DnsHandlerResult,
    server::{Responder, listener},
};
#[cfg(any(feature = "http-inbound", feature = "socks5-inbound"))]
use plumbd_proto::Credentials;
#[cfg(feature = "http-inbound")]
use plumbd_proto::http;
#[cfg(feature = "socks5-inbound")]
use plumbd_proto::socks5;
#[cfg(feature = "socks5-inbound")]
use std::time::Duration;
use std::{net::SocketAddr, sync::Arc};

/// Unified [`InboundHandler`] shared by TUN and every socket protocol inbound.
#[derive(Clone)]
pub(crate) struct EngineInboundHandler {
    pub(crate) engine: Arc<EngineInner>,
    pub(crate) inbound_id: InboundId,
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
        source: SocketAddr,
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

#[cfg(any(
    feature = "http-inbound",
    feature = "socks5-inbound",
    feature = "ss2022-inbound",
    feature = "anytls-inbound",
    feature = "hysteria2-inbound"
))]
async fn spawn_socket_inbound<F, Fut>(
    binding: &Arc<EngineInboundHandler>,
    spawn_fn: F,
) -> Result<(Inbound, InboundAddress)>
where
    F: FnOnce(Graceful, Arc<dyn InboundHandler>) -> Fut,
    Fut: std::future::Future<Output = Result<SocketAddr>>,
{
    let engine = &binding.engine;
    let inbound_id = binding.inbound_id;
    let graceful = binding.graceful.clone();
    let handler = binding.clone();
    let bound = spawn_fn(graceful.clone(), handler).await?;
    let address = InboundAddress::Socket(bound);
    match engine
        .registry
        .commit_inbound(inbound_id, graceful.clone(), address.clone())
    {
        Ok(inbound) => Ok((inbound, address)),
        Err(err) => {
            graceful.abort().await;
            Err(err)
        }
    }
}

#[cfg(feature = "http-inbound")]
pub(crate) async fn spawn_http_inbound(
    binding: &Arc<EngineInboundHandler>,
    listen: SocketAddr,
    credentials: Option<Credentials>,
) -> Result<(Inbound, InboundAddress)> {
    spawn_socket_inbound(binding, move |graceful, handler| async move {
        http::server::spawn(listen, credentials, graceful, handler)
            .await
            .map_err(map_proto_error)
    })
    .await
}

#[cfg(feature = "socks5-inbound")]
pub(crate) async fn spawn_socks5_inbound(
    binding: &Arc<EngineInboundHandler>,
    listen: SocketAddr,
    credentials: Option<Credentials>,
    udp_idle_timeout: Option<Duration>,
) -> Result<(Inbound, InboundAddress)> {
    let idle = udp_idle_timeout.unwrap_or(socks5::server::DEFAULT_UDP_IDLE_TIMEOUT);
    spawn_socket_inbound(binding, move |graceful, handler| async move {
        socks5::server::spawn(listen, credentials, idle, graceful, handler)
            .await
            .map_err(map_proto_error)
    })
    .await
}

#[cfg(feature = "ss2022-inbound")]
pub(crate) async fn spawn_ss2022_inbound(
    binding: &Arc<EngineInboundHandler>,
    listen: SocketAddr,
    config: plumbd_ss2022::server::ServerConfig,
) -> Result<(Inbound, InboundAddress)> {
    spawn_socket_inbound(binding, move |graceful, handler| async move {
        plumbd_ss2022::server::spawn(listen, config, graceful, handler)
            .await
            .map_err(crate::map_ss2022_error)
    })
    .await
}

#[cfg(feature = "anytls-inbound")]
pub(crate) async fn spawn_anytls_inbound(
    binding: &Arc<EngineInboundHandler>,
    listen: SocketAddr,
    config: plumbd_anytls::server::AnyTlsServerConfig,
) -> Result<(Inbound, InboundAddress)> {
    spawn_socket_inbound(binding, move |graceful, handler| async move {
        plumbd_anytls::server::spawn(listen, config, graceful, handler)
            .await
            .map_err(crate::map_anytls_error)
    })
    .await
}

#[cfg(feature = "hysteria2-inbound")]
pub(crate) async fn spawn_hysteria2_inbound(
    binding: &Arc<EngineInboundHandler>,
    listen: SocketAddr,
    config: plumbd_hysteria2::server::Hysteria2ServerConfig,
) -> Result<(Inbound, InboundAddress)> {
    spawn_socket_inbound(binding, move |graceful, handler| async move {
        plumbd_hysteria2::server::spawn(listen, config, graceful, handler)
            .await
            .map_err(crate::map_hysteria2_error)
    })
    .await
}

pub(crate) async fn spawn_dns_inbound(
    engine: &Arc<EngineInner>,
    listen: SocketAddr,
    udp: bool,
    tcp: bool,
    target: crate::DnsTarget,
) -> Result<(Inbound, InboundAddress)> {
    if !target.graceful().is_admitting() {
        return Err(crate::EngineError::Closed);
    }
    let inbound_id = engine.registry.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let responder = Arc::new(Responder::new(Arc::new(target)));
    let bound = listener::spawn(listen, udp, tcp, graceful.clone(), responder)
        .await
        .map_err(map_dns_error)?;
    let address = InboundAddress::Socket(bound);
    match engine
        .registry
        .commit_inbound(inbound_id, graceful.clone(), address.clone())
    {
        Ok(inbound) => Ok((inbound, address)),
        Err(err) => {
            graceful.abort().await;
            Err(err)
        }
    }
}
