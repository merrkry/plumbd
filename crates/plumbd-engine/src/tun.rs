use crate::{EngineError, EngineInner, InboundAddress, InboundId, Result};
use plumbd_core::{
    BoxFuture, BoxStream, CancelHandle, Context, CoreError, Endpoint, Graceful, TunConfig, UdpFlow,
};
use plumbd_proto::sniff::SniffConfig;
use plumbd_tun::{CustomTun, DEFAULT_UDP_IDLE_TIMEOUT, TunContext, TunError, TunHandler};
use std::{net::SocketAddr, sync::Arc};

struct EngineTunHandler {
    engine: Arc<EngineInner>,
    inbound_id: InboundId,
    sniff: Option<SniffConfig>,
}

impl TunHandler for EngineTunHandler {
    fn handle_tcp(
        &self,
        ctx: &Context,
        cancel: CancelHandle,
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
                .handle_tcp_session_scoped(
                    inbound_id,
                    ctx,
                    cancel,
                    source,
                    destination,
                    sniff,
                    stream,
                )
                .await;
        })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        cancel: CancelHandle,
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
                .handle_udp_flow_session_scoped(
                    inbound_id,
                    ctx,
                    cancel,
                    source,
                    destination,
                    sniff,
                    flow,
                )
                .await;
        })
    }
}

fn map_tun_error(error: TunError) -> EngineError {
    match error {
        TunError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        TunError::Unsupported(msg) => EngineError::Core(CoreError::Unsupported(msg)),
        TunError::Platform(err) => EngineError::Core(err),
        TunError::Io(io) => EngineError::Core(CoreError::Io(io)),
        TunError::Runtime(msg) => EngineError::Core(CoreError::Io(std::io::Error::other(msg))),
    }
}

fn prepare_tun_inbound(
    engine: &Arc<EngineInner>,
    udp_idle_timeout: std::time::Duration,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, Graceful, TunContext)> {
    let inbound_id = engine.graph.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let handler: Arc<dyn TunHandler> = Arc::new(EngineTunHandler {
        engine: engine.clone(),
        inbound_id,
        sniff,
    });
    let tun_ctx = TunContext {
        admission: graceful.admission().clone(),
        work: graceful.work().clone(),
        handler,
        udp_idle_timeout,
    };
    Ok((inbound_id, graceful, tun_ctx))
}

fn commit_and_spawn_tun(
    engine: &Arc<EngineInner>,
    inbound_id: InboundId,
    graceful: Graceful,
    name: String,
    run: BoxFuture<'static, plumbd_tun::Result<()>>,
) -> Result<(InboundId, InboundAddress)> {
    let address = InboundAddress::Tun(name);
    engine
        .graph
        .commit_inbound(inbound_id, graceful.clone(), address.clone(), Vec::new())?;
    graceful
        .work()
        .spawn_unaborted(async move {
            if let Err(error) = run.await {
                tracing::warn!(%error, inbound_id = inbound_id.get(), "TUN inbound stopped with error");
            }
        })
        .map_err(|_| EngineError::Stopped)?;
    Ok((inbound_id, address))
}

pub(crate) async fn spawn_tun_inbound(
    engine: &Arc<EngineInner>,
    config: TunConfig,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = config.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let (inbound_id, graceful, tun_ctx) = prepare_tun_inbound(engine, udp_idle_timeout, sniff)?;
    let bound = plumbd_tun::bind(config, &*engine.platform, tun_ctx).map_err(map_tun_error)?;
    commit_and_spawn_tun(engine, inbound_id, graceful, bound.name, bound.run)
}

pub(crate) async fn spawn_custom_tun_inbound(
    engine: &Arc<EngineInner>,
    custom: CustomTun,
    sniff: Option<SniffConfig>,
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = custom
        .udp_idle_timeout()
        .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let (inbound_id, graceful, tun_ctx) = prepare_tun_inbound(engine, udp_idle_timeout, sniff)?;
    let name = custom.name().to_owned();
    let run = custom.into_future(tun_ctx);
    commit_and_spawn_tun(engine, inbound_id, graceful, name, run)
}
