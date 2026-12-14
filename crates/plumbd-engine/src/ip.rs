use crate::{EngineError, EngineInner, IpSource, Result};
use plumbd_core::CoreError;
use plumbd_ip::IpStack;
use plumbd_tun::TunError;

fn map_tun_error(error: TunError) -> EngineError {
    match error {
        TunError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        TunError::Unsupported(msg) => EngineError::Core(CoreError::Unsupported(msg)),
        TunError::Platform(err) => EngineError::Core(err),
        TunError::Io(io) => EngineError::Core(CoreError::Io(io)),
    }
}

pub(crate) fn bind(sources: Vec<IpSource>, engine: &EngineInner) -> Result<(Vec<String>, IpStack)> {
    let mut links = Vec::with_capacity(sources.len());
    for source in sources {
        links.push(match source {
            IpSource::Tun(config) => {
                plumbd_tun::bind(config, &*engine.platform).map_err(map_tun_error)?
            }
            IpSource::Custom(link) => link,
        });
    }
    let names = links.iter().map(|link| link.name().to_owned()).collect();
    Ok((
        names,
        IpStack::new(links).map_err(EngineError::InvalidConfig)?,
    ))
}
