use crate::{
    EngineError, EngineInner, InboundAddress, InboundId, Result, proto::EngineInboundHandler,
};
use plumbd_core::{CoreError, Graceful, InboundHandler, TunConfig, TunCongestionControl};
use plumbd_tun::{CustomTun, DEFAULT_UDP_IDLE_TIMEOUT, TunContext, TunError};
use std::sync::Arc;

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
    congestion_control: TunCongestionControl,
) -> Result<(InboundId, Graceful, TunContext)> {
    let inbound_id = engine.graph.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let handler: Arc<dyn InboundHandler> = Arc::new(EngineInboundHandler {
        engine: engine.clone(),
        inbound_id,
    });
    let tun_ctx = TunContext {
        admission: graceful.admission().clone(),
        work: graceful.work().clone(),
        handler,
        udp_idle_timeout,
        congestion_control,
    };
    Ok((inbound_id, graceful, tun_ctx))
}

fn commit_and_spawn_tun(
    engine: &Arc<EngineInner>,
    inbound_id: InboundId,
    graceful: Graceful,
    name: String,
    run: plumbd_core::BoxFuture<'static, plumbd_tun::Result<()>>,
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
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = config.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let (inbound_id, graceful, tun_ctx) =
        prepare_tun_inbound(engine, udp_idle_timeout, config.congestion_control)?;
    let bound = plumbd_tun::bind(config, &*engine.platform, tun_ctx).map_err(map_tun_error)?;
    commit_and_spawn_tun(engine, inbound_id, graceful, bound.name, bound.run)
}

pub(crate) async fn spawn_custom_tun_inbound(
    engine: &Arc<EngineInner>,
    custom: CustomTun,
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = custom
        .udp_idle_timeout()
        .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let (inbound_id, graceful, tun_ctx) =
        prepare_tun_inbound(engine, udp_idle_timeout, TunCongestionControl::default())?;
    let name = custom.name().to_owned();
    let run = custom.into_future(tun_ctx);
    commit_and_spawn_tun(engine, inbound_id, graceful, name, run)
}
