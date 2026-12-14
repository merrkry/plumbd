//! An IP stack owns its interfaces and local addresses. Intercepted
//! traffic replies through its ingress link.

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
use std::{
    io,
    net::IpAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

pub type Handler = Arc<dyn InboundHandler>;

/// Match in declaration order. An omitted ingress or destination matches all.
/// Unmatched traffic is dropped.
#[derive(Clone)]
pub struct Route<H> {
    pub ingress: Option<InterfaceId>,
    pub destination: Option<IpCidr>,
    pub action: Action<H>,
}

#[derive(Clone)]
pub enum Action<H> {
    Local,
    Intercept(H),
    Forward(InterfaceId),
    Drop,
}

impl<H> Route<H> {
    pub fn intercept_all(handler: impl Into<H>) -> Self {
        Self::all(Action::Intercept(handler.into()))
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

/// Identity of one interface. Only the stack that owns it can use it in a route.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct InterfaceId(NonZeroU64);

impl InterfaceId {
    pub fn from_raw(id: NonZeroU64) -> Self {
        Self(id)
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }

    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1));
        let Some(id) = id.ok().and_then(NonZeroU64::new) else {
            panic!("IP interface IDs exhausted");
        };
        Self(id)
    }
}

struct InterfaceAddresses {
    id: InterfaceId,
    prefixes: RwLock<Vec<IpCidr>>,
}

impl InterfaceAddresses {
    fn contains(&self, address: IpAddress) -> bool {
        self.prefixes.read().iter().any(|a| a.address() == address)
    }

    fn add(&self, address: IpCidr) -> Result<(), String> {
        if !unicast(address.address()) {
            return Err("local IP address must be unicast".into());
        }
        let mut prefixes = self.prefixes.write();
        if prefixes.iter().any(|a| a.address() == address.address()) {
            return Err("duplicate local IP address on interface".into());
        }
        prefixes.push(address);
        Ok(())
    }
}

pub struct IpInterface {
    name: String,
    mtu: usize,
    queues: usize,
    addresses: Arc<InterfaceAddresses>,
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
            addresses: Arc::new(InterfaceAddresses {
                id: InterfaceId::next(),
                prefixes: RwLock::default(),
            }),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            congestion_control: TcpCongestionControl::default(),
            run: Box::new(move |context, packets| {
                Box::pin(run_workers(queues, mtu, context, dedicated, packets))
            }),
        }
    }

    pub fn id(&self) -> InterfaceId {
        self.addresses.id
    }

    pub fn add_address(&mut self, address: IpCidr) -> Result<(), String> {
        self.addresses.add(address)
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
    interfaces: Arc<[Arc<InterfaceAddresses>]>,
    rules: Arc<RwLock<Vec<Rule>>>,
}

impl Router {
    pub fn interfaces(&self) -> impl Iterator<Item = InterfaceId> + '_ {
        self.interfaces.iter().map(|link| link.id)
    }

    fn index(&self, id: InterfaceId) -> Result<usize, String> {
        self.interfaces()
            .position(|i| i == id)
            .ok_or_else(|| format!("unknown IP interface {}", id.get()))
    }

    pub fn add_address(&self, id: InterfaceId, address: IpCidr) -> Result<(), String> {
        self.interfaces[self.index(id)?].add(address)
    }

    /// Resolve every interface before publishing. Failed updates leave the old table intact.
    pub fn replace(&self, routes: Vec<Route<Handler>>) -> Result<(), String> {
        let mut rules = Vec::with_capacity(routes.len());
        for route in routes {
            let ingress = route.ingress.map(|id| self.index(id)).transpose()?;
            let decision = match route.action {
                Action::Local => Decision::Local,
                Action::Intercept(handler) => Decision::Intercept(handler),
                Action::Forward(id) => Decision::Forward(self.index(id)?),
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
                Decision::Local
                    if !self
                        .interfaces
                        .iter()
                        .any(|link| link.contains(destination)) =>
                {
                    Decision::Drop
                }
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
    addresses: Arc<InterfaceAddresses>,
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
                addresses: link.addresses.clone(),
                hash: ahash::RandomState::new(),
                inboxes,
                mtu: link.mtu,
                queues,
            },
            inputs,
        )
    }

    pub fn id(&self) -> InterfaceId {
        self.addresses.id
    }

    pub fn has_address(&self, ip: IpAddr) -> bool {
        self.addresses.contains(ip.into())
    }

    pub fn source(&self, peer: IpAddr, preferred: Option<IpAddr>) -> Option<IpAddr> {
        self.addresses
            .prefixes
            .read()
            .iter()
            .map(|a| IpAddr::from(a.address()))
            .find(|ip| ip.is_ipv4() == peer.is_ipv4() && preferred.is_none_or(|addr| addr == *ip))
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
        let mut names = std::collections::HashSet::new();
        for interface in &interfaces {
            validate_runtime_params(interface.mtu, interface.udp_idle_timeout, interface.queues)?;
            if interface.name.is_empty() || !names.insert(&interface.name) {
                return Err("IP interface names must be nonempty and unique within a stack".into());
            }
        }
        let attached = interfaces.iter().map(|i| i.addresses.clone()).collect();
        let (links, inputs) = interfaces.iter().map(Egress::new).unzip();
        Ok(Self {
            inputs,
            ports: Arc::new(Ports::new(links)),
            interfaces,
            router: Router {
                interfaces: attached,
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
