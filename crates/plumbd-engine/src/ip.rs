use crate::{
    Engine, EngineError, EngineInner, InterfaceId, IpAction, IpInterface, IpStackId, Result,
    Routing, SessionOrigin, Tier, Transports, proto::EngineInboundHandler, resources::Handle,
    sessions::SessionRegistry,
};
use parking_lot::Mutex;
use plumbd_core::{CoreError, TunConfig};
use plumbd_ip::Router;
use plumbd_tun::TunError;
use std::sync::{Arc, Weak};

fn map_tun_error(error: TunError) -> EngineError {
    match error {
        TunError::InvalidConfig(msg) => EngineError::InvalidConfig(msg),
        TunError::Unsupported(msg) => EngineError::Core(CoreError::Unsupported(msg)),
        TunError::Platform(err) => EngineError::Core(err),
        TunError::Io(io) => EngineError::Core(CoreError::Io(io)),
    }
}

/// Owns the interfaces until startup. Dropping the builder releases them.
pub struct IpStackBuilder {
    engine: Weak<EngineInner>,
    interfaces: Vec<IpInterface>,
}

pub struct Stack {
    router: Router,
    routing: Mutex<Routing>,
    sessions: Arc<SessionRegistry>,
}

pub type IpStack = Handle<IpStackId, Stack>;

impl Engine {
    /// Configure the host side of a TUN device. Its userspace side starts unnumbered.
    pub fn create_tun(&self, config: TunConfig) -> Result<IpInterface> {
        if self.phase() != crate::EnginePhase::Running {
            return Err(EngineError::Stopped);
        }
        plumbd_tun::bind(config, &*self.inner.platform).map_err(map_tun_error)
    }

    pub fn ip_stack(&self) -> IpStackBuilder {
        IpStackBuilder {
            engine: Arc::downgrade(&self.inner),
            interfaces: Vec::new(),
        }
    }
}

impl IpStackBuilder {
    /// Transfer the interface to this stack and return its stack-scoped reference.
    pub fn attach(&mut self, interface: IpInterface) -> Result<InterfaceId> {
        let id = interface.id();
        if self.interfaces.iter().any(|i| i.name() == interface.name()) {
            return Err(EngineError::InvalidConfig(
                "duplicate IP interface name".into(),
            ));
        }
        self.interfaces.push(interface);
        Ok(id)
    }

    /// Publish the initial routes before accepting any packets.
    pub fn start(self, routing: Routing) -> Result<IpStack> {
        let engine = self.engine.upgrade().ok_or(EngineError::Stopped)?;
        let stack = plumbd_ip::IpStack::new(self.interfaces).map_err(EngineError::InvalidConfig)?;
        let control = Stack {
            router: stack.router(),
            routing: Mutex::default(),
            sessions: engine.sessions.clone(),
        };
        let handle =
            engine
                .registry
                .register(IpStackId::from_raw, Arc::new(control), Tier::EntryPoint)?;
        handle.apply(routing)?;
        let graceful = handle.graceful();
        let run = stack.run(graceful.admission().clone(), graceful.work().clone());
        graceful
            .work()
            .spawn_unaborted(async move {
                if let Err(error) = run.await {
                    tracing::warn!(%error, "IP stack stopped with error");
                }
            })
            .map_err(|_| EngineError::Closed)?;
        Ok(handle)
    }
}

impl IpStack {
    /// Return an independent, editable snapshot of the explicit configuration.
    pub fn routing(&self) -> Result<Routing> {
        Ok(self.get()?.routing.lock().clone())
    }

    /// Publish the complete configuration or leave the active snapshot unchanged.
    pub fn apply(&self, routing: Routing) -> Result<()> {
        let _work = self
            .graceful()
            .work()
            .track()
            .map_err(|_| EngineError::Closed)?;
        let stack = self.get()?;
        for rule in routing.rules() {
            if let IpAction::Intercept(handlers) = &rule.action {
                handlers.get()?.require(Transports::Both)?;
            }
        }
        let mut current = stack.routing.lock();
        stack
            .router
            .apply_with(&routing, |handlers, interface| {
                Arc::new(EngineInboundHandler {
                    sessions: stack.sessions.clone(),
                    origin: Some(SessionOrigin::Intercept {
                        stack: self.id(),
                        interface,
                    }),
                    handlers: handlers.clone(),
                    graceful: self.graceful().clone(),
                })
            })
            .map_err(EngineError::InvalidConfig)?;
        let old = std::mem::replace(&mut *current, routing);
        drop(current);
        drop(old);
        Ok(())
    }
}
