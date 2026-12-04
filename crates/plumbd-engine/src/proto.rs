use crate::{
    DnsResolverId, EngineError, EngineInner, InboundAddress, InboundId, ResourceId, Result,
};
use plumbd_core::{BoxFuture, BoxStream, Context, CoreError, Endpoint, Graceful, UdpFlow};
use plumbd_dns::{
    DnsError, DnsHandler, DnsHandlerResult,
    server::{Responder, listener},
};
use plumbd_proto::{Credentials, InboundHandler, ProtoError, http, sniff::SniffConfig, socks5};
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

struct EngineProtoHandler {
    engine: Arc<EngineInner>,
    inbound_id: InboundId,
    sniff: Option<SniffConfig>,
}

impl InboundHandler for EngineProtoHandler {
    fn handle_tcp(
        &self,
        ctx: &Context,
        source: SocketAddr,
        destination: Endpoint,
        stream: BoxStream,
    ) -> BoxFuture<'static, ()> {
        let engine = self.engine.clone();
        let inbound_id = self.inbound_id;
        let sniff = self.sniff.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            engine
                .handle_tcp_session(inbound_id, &ctx, source, destination, sniff, stream)
                .await;
        })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        source: SocketAddr,
        destination: Endpoint,
        flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        let engine = self.engine.clone();
        let inbound_id = self.inbound_id;
        let sniff = self.sniff.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            engine
                .handle_udp_flow_session(inbound_id, &ctx, source, destination, sniff, flow)
                .await;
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

fn map_proto_error(error: ProtoError) -> EngineError {
    match error {
        ProtoError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        ProtoError::Core(c) => EngineError::Core(c),
        ProtoError::Io(io) => EngineError::Core(CoreError::Io(io)),
        other => EngineError::Core(CoreError::Io(std::io::Error::other(other.to_string()))),
    }
}

fn map_dns_error(error: DnsError) -> EngineError {
    match error {
        DnsError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        DnsError::Core(c) => EngineError::Core(c),
        DnsError::Io(io) => EngineError::Core(CoreError::Io(io)),
        other => EngineError::Core(CoreError::Io(std::io::Error::other(other.to_string()))),
    }
}

async fn spawn_socket_inbound<F, Fut>(
    engine: &Arc<EngineInner>,
    sniff: Option<SniffConfig>,
    spawn_fn: F,
) -> Result<(InboundId, InboundAddress)>
where
    F: FnOnce(Graceful, Arc<dyn InboundHandler>) -> Fut,
    Fut: std::future::Future<Output = Result<SocketAddr>>,
{
    let inbound_id = engine.graph.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let handler: Arc<dyn InboundHandler> = Arc::new(EngineProtoHandler {
        engine: engine.clone(),
        inbound_id,
        sniff,
    });
    let bound = spawn_fn(graceful.clone(), handler).await?;
    let address = InboundAddress::Socket(bound);
    if let Err(err) =
        engine
            .graph
            .commit_inbound(inbound_id, graceful.clone(), address.clone(), Vec::new())
    {
        graceful.abort().await;
        return Err(err);
    }
    Ok((inbound_id, address))
}

pub(crate) async fn spawn_http_inbound(
    engine: &Arc<EngineInner>,
    listen: SocketAddr,
    credentials: Option<Credentials>,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, InboundAddress)> {
    spawn_socket_inbound(engine, sniff, move |graceful, handler| async move {
        http::server::spawn(listen, credentials, graceful, handler)
            .await
            .map_err(map_proto_error)
    })
    .await
}

pub(crate) async fn spawn_socks5_inbound(
    engine: &Arc<EngineInner>,
    listen: SocketAddr,
    credentials: Option<Credentials>,
    udp_idle_timeout: Option<Duration>,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, InboundAddress)> {
    let idle = udp_idle_timeout.unwrap_or(socks5::server::DEFAULT_UDP_IDLE_TIMEOUT);
    spawn_socket_inbound(engine, sniff, move |graceful, handler| async move {
        socks5::server::spawn(listen, credentials, idle, graceful, handler)
            .await
            .map_err(map_proto_error)
    })
    .await
}

pub(crate) async fn spawn_ss2022_inbound(
    engine: &Arc<EngineInner>,
    listen: SocketAddr,
    config: plumbd_ss2022::server::ServerConfig,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, InboundAddress)> {
    spawn_socket_inbound(engine, sniff, move |graceful, handler| async move {
        plumbd_ss2022::server::spawn(listen, config, graceful, handler)
            .await
            .map_err(crate::map_ss2022_error)
    })
    .await
}

pub(crate) async fn spawn_anytls_inbound(
    engine: &Arc<EngineInner>,
    listen: SocketAddr,
    config: plumbd_anytls::server::AnyTlsServerConfig,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, InboundAddress)> {
    spawn_socket_inbound(engine, sniff, move |graceful, handler| async move {
        plumbd_anytls::server::spawn(listen, config, graceful, handler)
            .await
            .map_err(crate::map_anytls_error)
    })
    .await
}

pub(crate) async fn spawn_hysteria2_inbound(
    engine: &Arc<EngineInner>,
    listen: SocketAddr,
    config: plumbd_hysteria2::server::Hysteria2ServerConfig,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, InboundAddress)> {
    spawn_socket_inbound(engine, sniff, move |graceful, handler| async move {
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
    resolver: DnsResolverId,
) -> Result<(InboundId, InboundAddress)> {
    // Validate the resolver is live before binding listening sockets.
    let _ = engine.graph.acquire_resolver(resolver, &engine.root)?;

    let inbound_id = engine.graph.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let responder = Arc::new(Responder::new(Arc::new(EngineDnsHandler {
        engine: Arc::downgrade(engine),
        resolver,
    })));
    let bound = listener::spawn(listen, udp, tcp, graceful.clone(), responder)
        .await
        .map_err(map_dns_error)?;
    let address = InboundAddress::Socket(bound);
    if let Err(err) = engine.graph.commit_inbound(
        inbound_id,
        graceful.clone(),
        address.clone(),
        vec![ResourceId::from(resolver)],
    ) {
        graceful.abort().await;
        return Err(err);
    }
    Ok((inbound_id, address))
}
