use crate::{EngineError, EngineInner, InboundAddress, InboundId, Result};
use plumbd_core::{
    BoxFuture, BoxStream, Context, CoreError, Endpoint, Graceful, TunConfig, UdpFlow,
};
use plumbd_tun::{CustomTun, DEFAULT_UDP_IDLE_TIMEOUT, TunContext, TunError, TunHandler};
use std::{net::SocketAddr, sync::Arc};

struct EngineTunHandler {
    engine: Arc<EngineInner>,
    inbound_id: InboundId,
}

impl TunHandler for EngineTunHandler {
    fn handle_tcp(
        &self,
        ctx: &Context,
        source: SocketAddr,
        destination: Endpoint,
        stream: BoxStream,
    ) -> BoxFuture<'static, ()> {
        let engine = self.engine.clone();
        let inbound_id = self.inbound_id;
        let ctx = ctx.clone();
        Box::pin(async move {
            engine
                .handle_tcp_session(inbound_id, &ctx, source, destination, stream)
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
        let ctx = ctx.clone();
        Box::pin(async move {
            engine
                .handle_udp_flow_session(inbound_id, &ctx, source, destination, flow)
                .await;
        })
    }
}

fn map_tun_error(error: TunError) -> EngineError {
    match error {
        TunError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        TunError::Unsupported(msg) => EngineError::Core(CoreError::Unsupported(msg)),
        TunError::Io(io) => EngineError::Core(CoreError::Io(io)),
        TunError::Runtime(msg) => EngineError::InvalidConfig(msg),
    }
}

pub(crate) async fn spawn_tun_inbound(
    engine: &Arc<EngineInner>,
    config: TunConfig,
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = config.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    let inbound_id = engine.graph.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let handler: Arc<dyn TunHandler> = Arc::new(EngineTunHandler {
        engine: engine.clone(),
        inbound_id,
    });
    let tun_ctx = TunContext {
        admission: graceful.admission().clone(),
        work: graceful.work().clone(),
        handler,
        udp_idle_timeout,
    };

    let bound = plumbd_tun::bind(config, &*engine.platform, tun_ctx).map_err(map_tun_error)?;
    let address = InboundAddress::Tun(bound.name);
    engine
        .graph
        .commit_inbound(inbound_id, graceful.clone(), address.clone())?;

    let run = bound.run;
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

pub(crate) async fn spawn_custom_tun_inbound(
    engine: &Arc<EngineInner>,
    custom: CustomTun,
) -> Result<(InboundId, InboundAddress)> {
    let udp_idle_timeout = custom.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    if !(1280..=65535).contains(&custom.mtu) {
        return Err(EngineError::InvalidConfig(
            "TUN MTU must be between 1280 and 65535".into(),
        ));
    }
    if udp_idle_timeout.is_zero() {
        return Err(EngineError::InvalidConfig(
            "UDP idle timeout must be positive".into(),
        ));
    }

    let inbound_id = engine.graph.alloc_inbound_id()?;
    let graceful = Graceful::new(&engine.root);
    let handler: Arc<dyn TunHandler> = Arc::new(EngineTunHandler {
        engine: engine.clone(),
        inbound_id,
    });
    let tun_ctx = TunContext {
        admission: graceful.admission().clone(),
        work: graceful.work().clone(),
        handler,
        udp_idle_timeout,
    };
    let address = InboundAddress::Tun(custom.name.clone());
    engine
        .graph
        .commit_inbound(inbound_id, graceful.clone(), address.clone())?;

    let run = custom.into_future(tun_ctx);
    graceful
        .work()
        .spawn_unaborted(async move {
            if let Err(error) = run.await {
                tracing::warn!(%error, inbound_id = inbound_id.get(), "custom TUN inbound stopped with error");
            }
        })
        .map_err(|_| EngineError::Stopped)?;

    Ok((inbound_id, address))
}
