use crate::{EngineError, InboundAddress, InboundId, Result, proto::EngineInboundHandler};
use plumbd_core::{CoreError, TunConfig, TunCongestionControl};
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
    binding: &Arc<EngineInboundHandler>,
    udp_idle_timeout: std::time::Duration,
    congestion_control: TunCongestionControl,
) -> TunContext {
    TunContext {
        admission: binding.graceful.admission().clone(),
        work: binding.graceful.work().clone(),
        handler: binding.clone(),
        udp_idle_timeout,
        congestion_control,
    }
}

fn commit_and_spawn_tun(
    binding: &Arc<EngineInboundHandler>,
    name: String,
    run: plumbd_core::BoxFuture<'static, plumbd_tun::Result<()>>,
) -> Result<(InboundId, InboundAddress)> {
    let inbound_id = binding.inbound_id;
    let graceful = &binding.graceful;
    let address = InboundAddress::Tun(name);
    binding.engine.graph.commit_inbound(
        inbound_id,
        graceful.clone(),
        address.clone(),
        binding.dependencies(),
    )?;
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
    binding: &Arc<EngineInboundHandler>,
    config: TunConfig,
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = config.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let tun_ctx = prepare_tun_inbound(binding, udp_idle_timeout, config.congestion_control);
    let bound =
        plumbd_tun::bind(config, &*binding.engine.platform, tun_ctx).map_err(map_tun_error)?;
    commit_and_spawn_tun(binding, bound.name, bound.run)
}

pub(crate) async fn spawn_custom_tun_inbound(
    binding: &Arc<EngineInboundHandler>,
    custom: CustomTun,
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = custom
        .udp_idle_timeout()
        .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let tun_ctx = prepare_tun_inbound(binding, udp_idle_timeout, custom.congestion_control());
    let name = custom.name().to_owned();
    let run = custom.into_future(tun_ctx);
    commit_and_spawn_tun(binding, name, run)
}
