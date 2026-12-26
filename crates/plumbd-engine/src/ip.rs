use crate::{
    Engine, EngineError, EngineInner, InterfaceId, IpAction, IpInterface, IpStackId, Outbound,
    Result, Routing, SessionOrigin, Tier, Transports,
    dispatch::EngineInboundHandler,
    resources::{Handle, WeakHandle},
    sessions::SessionRegistry,
};
use parking_lot::Mutex;
use plumbd_core::{
    BoxFuture, Context, CoreError, Endpoint, Graceful, InboundHandler, IncomingTcp, TunConfig,
    UdpFlow, WorkGuard,
};
use plumbd_ip::{Attachable, IpSockets, Router};
use plumbd_tun::TunError;
use std::{
    net::SocketAddr,
    ops::Deref,
    sync::{Arc, OnceLock, Weak},
};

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
    owner: Arc<OnceLock<WeakHandle<IpStackId, Stack>>>,
}

pub struct Stack {
    pub(crate) statistics: plumbd_ip::IpStatistics,
    engine: Weak<EngineInner>,
    pub(crate) sockets: IpSockets,
    router: Router,
    routing: Mutex<Routing>,
    sessions: Arc<SessionRegistry>,
    intercept: Graceful,
}

/// The owner of a running userspace network stack. Dropping the last handle
/// drains the stack, including its listeners and outbounds. Keep a handle
/// for as long as those services should accept new work.
#[derive(Clone, Debug)]
#[must_use = "dropping the last handle starts a drain"]
pub struct IpStack {
    handle: Handle<IpStackId, Stack>,
    statistics: plumbd_ip::IpStatistics,
}

impl Deref for IpStack {
    type Target = Handle<IpStackId, Stack>;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

/// A control handle for an interface whose packet I/O belongs to one stack.
/// Device-specific methods are available through dereferencing. Use `as_ref`
/// to share just the device control without access to the stack's dialer.
/// Keeping either handle does not keep the stack running.
pub struct Attached<I: Attachable = IpInterface> {
    id: InterfaceId,
    owner: Arc<OnceLock<WeakHandle<IpStackId, Stack>>>,
    control: I::Control,
}

impl<I: Attachable> Clone for Attached<I>
where
    I::Control: Clone,
{
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            owner: self.owner.clone(),
            control: self.control.clone(),
        }
    }
}

impl<I: Attachable> Attached<I> {
    pub fn id(&self) -> InterfaceId {
        self.id
    }

    /// Force this egress, bypassing originated rules and tables, including drops.
    /// Replies still pass the stack's ingress rules and source validation.
    pub fn outbound(&self) -> Result<Outbound> {
        let stack = self.owner.get().ok_or(EngineError::Closed)?.upgrade()?;
        let state = stack.get()?;
        let dialer = state.sockets.dialer(self.id).map_err(CoreError::Io)?;
        state
            .engine()?
            .registry
            .stack_outbound(stack.graceful(), dialer)
    }
}

impl<I: Attachable> AsRef<I::Control> for Attached<I> {
    fn as_ref(&self) -> &I::Control {
        &self.control
    }
}

impl<I: Attachable> Deref for Attached<I> {
    type Target = I::Control;

    fn deref(&self) -> &Self::Target {
        &self.control
    }
}

impl<I: Attachable> From<&Attached<I>> for InterfaceId {
    fn from(link: &Attached<I>) -> Self {
        link.id()
    }
}

impl Stack {
    pub(crate) fn engine(&self) -> Result<Arc<EngineInner>> {
        self.engine.upgrade().ok_or(EngineError::Stopped)
    }
}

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
            owner: Arc::default(),
        }
    }
}

impl IpStackBuilder {
    /// Transfer packet I/O to this stack. The returned handle can configure routes
    /// immediately and create outbounds once startup succeeds.
    ///
    /// ```compile_fail,E0382
    /// # use plumbd_engine::{IpStackBuilder, IpInterface};
    /// # fn attach(first: &mut IpStackBuilder, second: &mut IpStackBuilder, link: IpInterface) {
    /// first.attach(link).unwrap();
    /// second.attach(link).unwrap();
    /// # }
    /// ```
    pub fn attach<I: Attachable>(&mut self, interface: I) -> Result<Attached<I>> {
        let (interface, control) = interface.into_parts();
        let id = interface.id();
        if self.interfaces.iter().any(|i| i.name() == interface.name()) {
            return Err(EngineError::InvalidConfig(
                "duplicate IP interface name".into(),
            ));
        }
        self.interfaces.push(interface);
        Ok(Attached {
            id,
            owner: self.owner.clone(),
            control,
        })
    }

    /// Publish the initial routes before accepting any packets.
    pub fn start(self, routing: Routing) -> Result<IpStack> {
        let engine = self.engine.upgrade().ok_or(EngineError::Stopped)?;
        let stack = plumbd_ip::IpStack::new(self.interfaces).map_err(EngineError::InvalidConfig)?;
        // Draining entry points stops interception while the stack can
        // still serve outbound calls.
        let intercept = Graceful::new(engine.internal.work());
        let statistics = stack.statistics();
        let control = Stack {
            statistics: statistics.clone(),
            intercept: intercept.clone(),
            engine: self.engine,
            sockets: stack.sockets(),
            router: stack.router(),
            routing: Mutex::default(),
            sessions: engine.sessions.clone(),
        };
        let handle =
            engine
                .registry
                .register(IpStackId::from_raw, Arc::new(control), Tier::Network)?;
        let handle = IpStack { handle, statistics };
        handle.apply(routing)?;
        let graceful = handle.graceful();
        let inputs = intercept.clone();
        let engine_drain = engine
            .internal
            .admission()
            .after_cancel(move |_| inputs.begin_drain());
        let stack_drain = graceful
            .admission()
            .after_cancel(move |_| intercept.begin_drain());
        let run = stack
            .start(graceful.admission().clone(), graceful.work().clone())
            .map_err(CoreError::Io)?;
        let stopped = handle.downgrade();
        graceful
            .work()
            .spawn_unaborted(async move {
                let _drain = (engine_drain, stack_drain);
                if let Err(error) = run.await {
                    tracing::warn!(%error, "IP stack stopped with error");
                    if let Ok(stack) = stopped.upgrade() {
                        stack.retire_when_idle();
                    }
                }
            })
            .map_err(|_| EngineError::Closed)?;
        let published = self.owner.set(handle.downgrade());
        debug_assert!(published.is_ok());
        Ok(handle)
    }
}

impl IpStack {
    /// Clone this view to sample the workers without keeping the stack alive.
    /// The final values remain available after drain or abort.
    pub fn statistics(&self) -> &plumbd_ip::IpStatistics {
        &self.statistics
    }

    /// Dial IP addresses using the stack's current rules for locally generated traffic.
    pub fn outbound(&self) -> Result<Outbound> {
        let stack = self.get()?;
        stack
            .engine()?
            .registry
            .stack_outbound(self.graceful(), stack.sockets.routed_dialer())
    }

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
                Arc::new(Intercept(EngineInboundHandler {
                    sessions: stack.sessions.clone(),
                    origin: Some(SessionOrigin::Intercept {
                        stack: self.id(),
                        interface,
                    }),
                    handlers: handlers.clone(),
                    graceful: stack.intercept.clone(),
                }))
            })
            .map_err(EngineError::InvalidConfig)?;
        let old = std::mem::replace(&mut *current, routing);
        drop(current);
        drop(old);
        Ok(())
    }
}

// Track only the intercepted sessions as entry points. The stack also drives
// local sockets, which can be shared by an outbound, a pool or a listener.
struct Intercept(EngineInboundHandler);

impl Intercept {
    fn admit(&self) -> Option<WorkGuard> {
        let work = self.0.graceful.work().track().ok()?;
        self.0.graceful.is_admitting().then_some(work)
    }
}

impl InboundHandler for Intercept {
    fn handle_tcp(&self, ctx: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
        let Some(work) = self.admit() else {
            return Box::pin(std::future::ready(()));
        };
        let handler = self.0.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            let _work = work;
            handler.handle_tcp_session(&ctx, request).await;
        })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        let Some(work) = self.admit() else {
            return Box::pin(std::future::ready(()));
        };
        let handler = self.0.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            let _work = work;
            tokio::select! {
                _ = handler.graceful.admission().cancelled() => {},
                () = handler.handle_udp_flow_session(&ctx, source, destination, flow) => {},
            }
        })
    }
}
