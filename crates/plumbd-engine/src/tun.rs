use crate::{EngineError, EngineInner, Result, TunSource};
use plumbd_core::{BoxFuture, CoreError, Graceful, InboundHandler};
use plumbd_tun::{DEFAULT_UDP_IDLE_TIMEOUT, TunContext, TunError};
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

pub(crate) type Run = BoxFuture<'static, plumbd_tun::Result<()>>;

pub(crate) fn bind(
    source: TunSource,
    engine: &EngineInner,
    graceful: &Graceful,
    handler: Arc<dyn InboundHandler>,
) -> Result<(String, Run)> {
    let (timeout, congestion_control) = match &source {
        TunSource::System(config) => (config.udp_idle_timeout, config.congestion_control),
        TunSource::Custom(tun) => (tun.udp_idle_timeout(), tun.congestion_control()),
    };
    let context = TunContext {
        admission: graceful.admission().clone(),
        work: graceful.work().clone(),
        handler,
        udp_idle_timeout: timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT),
        congestion_control,
    };
    match source {
        TunSource::System(config) => {
            let bound =
                plumbd_tun::bind(config, &*engine.platform, context).map_err(map_tun_error)?;
            Ok((bound.name, bound.run))
        }
        TunSource::Custom(tun) => Ok((tun.name().to_owned(), tun.into_future(context))),
    }
}
