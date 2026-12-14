//! An IP stack owns its interfaces and local addresses. Only the routing table
//! changes after startup. Intercepted traffic replies through its ingress link.

use crate::{
    DEFAULT_UDP_IDLE_TIMEOUT, IpContext, PacketReceive, PacketSend, Received,
    endpoint::{run_workers, validate_runtime_params},
    sockets::{IpSockets, Ports},
    transmit::Transmit,
    unicast,
    worker::Forwarded,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use parking_lot::RwLock;
use plumbd_core::{BoxFuture, Context, InboundHandler, TcpCongestionControl, queue};
use plumbd_netstack::wire::{IpAddress, IpCidr};
use std::{io, net::IpAddr, sync::Arc, time::Duration};

pub type Handler = Arc<dyn InboundHandler>;

/// Match in declaration order. An omitted ingress or destination matches all.
/// Unmatched traffic is dropped.
#[derive(Clone)]
pub struct Route<H> {
    pub ingress: Option<String>,
    pub destination: Option<IpCidr>,
    pub action: Action<H>,
}

#[derive(Clone)]
pub enum Action<H> {
    Local,
    Intercept(H),
    Forward(String),
    Drop,
}

impl<H> Route<H> {
    pub fn intercept_all(handler: impl Into<H>) -> Self {
        Self::all(Action::Intercept(handler.into()))
    }

    pub fn try_map_handler<U, E>(self, map: impl FnOnce(H) -> Result<U, E>) -> Result<Route<U>, E> {
        Ok(Route {
            ingress: self.ingress,
            destination: self.destination,
            action: match self.action {
                Action::Local => Action::Local,
                Action::Intercept(handler) => Action::Intercept(map(handler)?),
                Action::Forward(name) => Action::Forward(name),
                Action::Drop => Action::Drop,
            },
        })
    }

    pub fn all(action: Action<H>) -> Self {
        Self {
            ingress: None,
            destination: None,
            action,
        }
    }
}

pub(crate) struct Inputs {
    pub packets: queue::Receiver<Transmit>,
    pub inbox: queue::Receiver<Forwarded>,
}

type Runner = Box<dyn FnOnce(IpContext, Vec<Inputs>) -> BoxFuture<'static, io::Result<()>> + Send>;

pub struct IpInterface {
    name: String,
    mtu: usize,
    queues: usize,
    pub addresses: Vec<IpAddr>,
    pub udp_idle_timeout: Duration,
    pub congestion_control: TcpCongestionControl,
    run: Runner,
}

impl IpInterface {
    pub fn new<R: PacketReceive + 'static, W: PacketSend + 'static>(
        name: impl Into<String>,
        mtu: u16,
        queues: Vec<(R, W)>,
    ) -> Self {
        Self::from_queues(
            name.into(),
            mtu,
            queues.into_iter().map(|queue| move || Ok(queue)).collect(),
            false,
        )
    }

    /// Open each queue inside its own runtime so the readiness driver and
    /// session work run on the same thread.
    pub fn dedicated<R, W, Q>(name: String, mtu: u16, queues: Vec<Q>) -> Self
    where
        R: PacketReceive + 'static,
        W: PacketSend + 'static,
        Q: FnOnce() -> io::Result<(R, W)> + Send + 'static,
    {
        Self::from_queues(name, mtu, queues, true)
    }

    fn from_queues<R, W, Q>(name: String, mtu: u16, queues: Vec<Q>, dedicated: bool) -> Self
    where
        R: PacketReceive + 'static,
        W: PacketSend + 'static,
        Q: FnOnce() -> io::Result<(R, W)> + Send + 'static,
    {
        let mtu = usize::from(mtu);
        Self {
            name,
            mtu,
            queues: queues.len(),
            addresses: Vec::new(),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            congestion_control: TcpCongestionControl::default(),
            run: Box::new(move |context, packets| {
                Box::pin(run_workers(queues, mtu, context, dedicated, packets))
            }),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

#[derive(Clone)]
pub(crate) enum Decision {
    Local,
    Intercept(Handler),
    Forward(usize),
    Drop,
}

impl Decision {
    pub fn handler(self) -> Option<Handler> {
        match self {
            Self::Intercept(handler) => Some(handler),
            _ => None,
        }
    }
}

struct Rule {
    ingress: Option<usize>,
    destination: Option<IpCidr>,
    decision: Decision,
}

#[derive(Clone)]
pub struct Router {
    names: Arc<[String]>,
    addresses: Arc<[IpAddress]>,
    rules: Arc<RwLock<Vec<Rule>>>,
}

impl Router {
    /// Resolve every interface before publishing. Failed updates leave the old table intact.
    pub fn replace(&self, routes: Vec<Route<Handler>>) -> Result<(), String> {
        let index = |name: String| {
            self.names
                .iter()
                .position(|n| n == &name)
                .ok_or_else(|| format!("unknown IP interface {name}"))
        };
        let mut rules = Vec::with_capacity(routes.len());
        for route in routes {
            let ingress = route.ingress.map(index).transpose()?;
            let decision = match route.action {
                Action::Local => Decision::Local,
                Action::Intercept(handler) => Decision::Intercept(handler),
                Action::Forward(name) => Decision::Forward(index(name)?),
                Action::Drop => Decision::Drop,
            };
            rules.push(Rule {
                ingress,
                destination: route.destination,
                decision,
            });
        }
        let old = std::mem::replace(&mut *self.rules.write(), rules);
        drop(old);
        Ok(())
    }

    fn lookup(&self, ingress: usize, destination: IpAddress) -> Decision {
        for rule in self.rules.read().iter() {
            if rule.ingress.is_some_and(|id| id != ingress)
                || rule
                    .destination
                    .is_some_and(|prefix| !prefix.contains_addr(&destination))
            {
                continue;
            }
            return match &rule.decision {
                Decision::Local if !self.addresses.contains(&destination) => Decision::Drop,
                decision => decision.clone(),
            };
        }
        Decision::Drop
    }
}

pub struct IpStack {
    interfaces: Vec<IpInterface>,
    inputs: Vec<Vec<Inputs>>,
    ports: Arc<Ports>,
    router: Router,
    local: Option<queue::Sender<Received>>,
}

pub(crate) struct Egress {
    pub name: String,
    pub addresses: Vec<IpAddr>,
    hash: ahash::RandomState,
    pub inboxes: Vec<queue::Sender<Forwarded>>,
    mtu: usize,
    pub queues: Vec<queue::Sender<Transmit>>,
}

impl Egress {
    fn new(link: &IpInterface) -> (Self, Vec<Inputs>) {
        let mut queues = Vec::new();
        let mut inboxes = Vec::new();
        let inputs = (0..link.queues)
            .map(|_| {
                let (output, packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
                let (sender, inbox) =
                    queue::channel(crate::reassembly::DEFAULT_BYTES, Forwarded::size);
                queues.push(output);
                inboxes.push(sender);
                Inputs { packets, inbox }
            })
            .collect();
        (
            Self {
                name: link.name.clone(),
                addresses: link.addresses.clone(),
                hash: ahash::RandomState::new(),
                inboxes,
                mtu: link.mtu,
                queues,
            },
            inputs,
        )
    }

    // Active opens and received segments must reach the same TCP state.
    pub fn owner(&self, key: crate::packet::RouteKey) -> usize {
        debug_assert!(!self.inboxes.is_empty());
        (self.hash.hash_one(key) as usize) % self.inboxes.len()
    }
}

#[derive(Clone)]
pub(crate) struct Ingress {
    index: usize,
    router: Router,
    pub ports: Arc<Ports>,
    pub local: Option<queue::Sender<Received>>,
}

impl Ingress {
    pub fn lookup(&self, destination: IpAddress) -> Decision {
        self.router.lookup(self.index, destination)
    }

    pub fn link(&self) -> &Egress {
        &self.ports.links[self.index]
    }

    pub fn output(&self, id: usize) -> queue::Sender<Transmit> {
        self.link().queues[id].clone()
    }

    pub fn forward(&self, index: usize, id: usize, frame: Received) -> bool {
        let target = &self.ports.links[index];
        crate::forward::send(frame, target.mtu, &target.queues[id % target.queues.len()])
    }
}

impl IpStack {
    pub fn new(interfaces: Vec<IpInterface>) -> Result<Self, String> {
        if interfaces.is_empty() {
            return Err("an IP stack needs at least one interface".into());
        }
        let mut names = Vec::new();
        let mut addresses = Vec::new();
        for interface in &interfaces {
            validate_runtime_params(interface.mtu, interface.udp_idle_timeout, interface.queues)?;
            if interface.name.is_empty() || names.contains(&interface.name) {
                return Err("IP interface names must be nonempty and unique within a stack".into());
            }
            names.push(interface.name.clone());
            for &address in &interface.addresses {
                if !unicast(address.into()) {
                    return Err("local IP address must be unicast".into());
                }
                addresses.push(IpAddress::from(address));
            }
        }
        let (links, inputs) = interfaces.iter().map(Egress::new).unzip();
        Ok(Self {
            inputs,
            ports: Arc::new(Ports::new(links)),
            interfaces,
            router: Router {
                names: names.into(),
                addresses: addresses.into(),
                rules: Default::default(),
            },
            local: None,
        })
    }

    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Bind ports before or after starting the stack. Handles do not keep it alive.
    pub fn sockets(&self) -> IpSockets {
        IpSockets::new(&self.ports)
    }

    /// Deliver Local packets to a raw consumer instead of local TCP and UDP sockets.
    pub fn deliver_local_to(&mut self, receiver: queue::Sender<Received>) {
        self.local = Some(receiver);
    }

    pub async fn run(self, admission: Context, work: Context) -> io::Result<()> {
        let (work, cancel) = work.child();
        let mut tasks = FuturesUnordered::new();
        for (index, (interface, inputs)) in self.interfaces.into_iter().zip(self.inputs).enumerate()
        {
            let ingress = Ingress {
                index,
                router: self.router.clone(),
                ports: self.ports.clone(),
                local: self.local.clone(),
            };
            let context = IpContext {
                admission: admission.clone(),
                work: work.clone(),
                ingress,
                udp_idle_timeout: interface.udp_idle_timeout,
                congestion_control: interface.congestion_control,
            };
            tasks.push((interface.run)(context, inputs));
        }
        // Only receive workers retain senders, so transmitters drain on shutdown.
        drop(self.ports);
        let mut result = Ok(());
        while let Some(done) = tasks.next().await {
            if done.is_err() && result.is_ok() {
                result = done;
                cancel.cancel_with(plumbd_core::CancelCause::Aborted);
            }
        }
        result
    }
}
