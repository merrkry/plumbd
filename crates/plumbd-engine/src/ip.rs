use crate::{
    Engine, EngineError, EngineInner, InterfaceId, IpAction, IpCidr, IpInterface, IpRoute,
    IpStackId, Result, SessionOrigin, Tier, Transports, proto::EngineInboundHandler,
    resources::Handle, sessions::SessionRegistry,
};
use plumbd_core::{CoreError, TunConfig};
use plumbd_ip::{Action, Handler, Route, Router};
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

    pub fn add_address(&mut self, id: InterfaceId, address: IpCidr) -> Result<()> {
        self.interfaces
            .iter_mut()
            .find(|i| i.id() == id)
            .ok_or_else(|| EngineError::InvalidConfig("unknown IP interface".into()))?
            .add_address(address)
            .map_err(EngineError::InvalidConfig)
    }

    /// Publish the initial routes before accepting any packets.
    pub fn start(self, routes: Vec<IpRoute>) -> Result<IpStack> {
        let engine = self.engine.upgrade().ok_or(EngineError::Stopped)?;
        let stack = plumbd_ip::IpStack::new(self.interfaces).map_err(EngineError::InvalidConfig)?;
        let control = Stack {
            router: stack.router(),
            sessions: engine.sessions.clone(),
        };
        let handle =
            engine
                .registry
                .register(IpStackId::from_raw, Arc::new(control), Tier::EntryPoint)?;
        handle.replace_routes(routes)?;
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
    pub fn add_address(&self, id: InterfaceId, address: IpCidr) -> Result<()> {
        let _work = self
            .graceful()
            .work()
            .track()
            .map_err(|_| EngineError::Closed)?;
        self.get()?
            .router
            .add_address(id, address)
            .map_err(EngineError::InvalidConfig)
    }

    /// Compile wildcard interceptions for each ingress so sessions retain their
    /// actual origin even after a route replacement.
    pub fn replace_routes(&self, routes: Vec<IpRoute>) -> Result<()> {
        let _work = self
            .graceful()
            .work()
            .track()
            .map_err(|_| EngineError::Closed)?;
        let stack = self.get()?;
        let mut rules = Vec::with_capacity(routes.len());
        for route in routes {
            let IpRoute {
                ingress,
                destination,
                action,
            } = route;
            let action = match action {
                IpAction::Local => Action::Local,
                IpAction::Drop => Action::Drop,
                IpAction::Forward(id) => Action::Forward(id),
                IpAction::Intercept(handlers) => {
                    handlers.get()?.require(Transports::Both)?;
                    let bind = |interface| {
                        Arc::new(EngineInboundHandler {
                            sessions: stack.sessions.clone(),
                            origin: Some(SessionOrigin::Intercept {
                                stack: self.id(),
                                interface,
                            }),
                            handlers: handlers.clone(),
                            graceful: self.graceful().clone(),
                        }) as Handler
                    };
                    if let Some(id) = ingress {
                        Action::Intercept(bind(id))
                    } else {
                        rules.extend(stack.router.interfaces().map(|id| Route {
                            ingress: Some(id),
                            destination,
                            action: Action::Intercept(bind(id)),
                        }));
                        continue;
                    }
                }
            };
            rules.push(Route {
                ingress,
                destination,
                action,
            });
        }
        stack
            .router
            .replace(rules)
            .map_err(EngineError::InvalidConfig)
    }
}
