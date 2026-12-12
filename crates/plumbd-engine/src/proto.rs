#[cfg(any(feature = "http-inbound", feature = "socks5-inbound"))]
use crate::map_proto_error;
use crate::{
    DnsResolverId, EngineError, EngineInner, InboundAddress, InboundId, ResourceId, Result,
    map_dns_error,
};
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
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
};

/// Unified [`InboundHandler`] shared by TUN and every socket protocol inbound.
#[derive(Clone)]
pub(crate) struct EngineInboundHandler {
    pub(crate) engine: Arc<EngineInner>,
    pub(crate) inbound_id: InboundId,
    pub(crate) handlers: crate::Handlers,
    pub(crate) graceful: Graceful,
    pub(crate) dependency: Option<crate::HandlerId>,
}

impl EngineInboundHandler {
    pub(crate) fn dependencies(&self) -> Vec<ResourceId> {
        self.dependency.into_iter().map(ResourceId::from).collect()
    }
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

struct EngineDnsHandler {
    engine: Weak<EngineInner>,
    resolver: DnsResolverId,
}

impl DnsHandler for EngineDnsHandler {
    fn handle<'a>(
        &'a self,
        ctx: &'a Context,
        query: plumbd_dns::Message,
    ) -> BoxFuture<'a, plumbd_dns::Result<DnsHandlerResult>> {
        Box::pin(async move {
            let engine = self
                .engine
                .upgrade()
                .ok_or(DnsError::Core(CoreError::Closed))?;
            let reply = engine
                .exchange_dns_message(ctx, self.resolver, query)
                .await
                .map_err(|err| match err {
                    EngineError::Core(c) => DnsError::Core(c),
                    EngineError::Closed | EngineError::Stopped => DnsError::Core(CoreError::Closed),
                    other => DnsError::Protocol(other.to_string()),
                })?;
            Ok(DnsHandlerResult::Reply(reply))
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
) -> Result<(InboundId, InboundAddress)>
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
    if let Err(err) = engine.graph.commit_inbound(
        inbound_id,
        graceful.clone(),
        address.clone(),
        binding.dependencies(),
    ) {
        graceful.abort().await;
        return Err(err);
    }
    Ok((inbound_id, address))
}

#[cfg(feature = "http-inbound")]
pub(crate) async fn spawn_http_inbound(
    binding: &Arc<EngineInboundHandler>,
    listen: SocketAddr,
    credentials: Option<Credentials>,
) -> Result<(InboundId, InboundAddress)> {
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
) -> Result<(InboundId, InboundAddress)> {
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
) -> Result<(InboundId, InboundAddress)> {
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
) -> Result<(InboundId, InboundAddress)> {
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
) -> Result<(InboundId, InboundAddress)> {
    spawn_socket_inbound(binding, move |graceful, handler| async move {
        plumbd_hysteria2::server::spawn(listen, config, graceful, handler)
            .await
            .map_err(crate::map_hysteria2_error)
    })
    .await
}

pub(crate) fn dns_target(
    engine: &Arc<EngineInner>,
    target: crate::DnsTarget,
) -> Result<(Arc<dyn DnsHandler>, Graceful, ResourceId)> {
    match target {
        crate::DnsTarget::Forward(resolver) => Ok((
            Arc::new(EngineDnsHandler {
                engine: Arc::downgrade(engine),
                resolver,
            }),
            engine.graph.resolver_lifetime(resolver)?,
            resolver.into(),
        )),
        crate::DnsTarget::Handler(id) => {
            let (handler, graceful) = engine.dns_handler(id)?;
            Ok((handler, graceful, id.into()))
        }
    }
}

pub(crate) async fn spawn_dns_inbound(
    engine: &Arc<EngineInner>,
    listen: SocketAddr,
    udp: bool,
    tcp: bool,
    target: crate::DnsTarget,
) -> Result<(InboundId, InboundAddress)> {
    let (handler, _, dependency) = dns_target(engine, target)?;
    let inbound_id = engine.graph.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let responder = Arc::new(Responder::new(handler));
    let bound = listener::spawn(listen, udp, tcp, graceful.clone(), responder)
        .await
        .map_err(map_dns_error)?;
    let address = InboundAddress::Socket(bound);
    if let Err(err) = engine.graph.commit_inbound(
        inbound_id,
        graceful.clone(),
        address.clone(),
        vec![dependency],
    ) {
        graceful.abort().await;
        return Err(err);
    }
    Ok((inbound_id, address))
}
