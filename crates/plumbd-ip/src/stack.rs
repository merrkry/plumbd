//! An IP stack owns its interfaces and local addresses. Intercepted
//! traffic replies through its ingress link.

use crate::{
    DEFAULT_UDP_IDLE_TIMEOUT, IpContext, PacketReceive, PacketSend, Received, Router,
    endpoint::{run_workers, validate_runtime_params},
    sockets::{IpSockets, Ports},
    transmit::Transmit,
    worker::Forwarded,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use plumbd_core::{BoxFuture, Context, InboundHandler, TcpCongestionControl, queue};
use plumbd_netstack::wire::IpRepr;
use std::{
    io,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

pub type Handler = Arc<dyn InboundHandler>;

pub(crate) struct Inputs {
    pub packets: queue::Receiver<Transmit>,
    pub inbox: queue::Receiver<Forwarded>,
}

type Runner = Box<dyn FnOnce(IpContext, Vec<Inputs>) -> BoxFuture<'static, io::Result<()>> + Send>;
type Driver =
    Box<dyn FnOnce(&Context, &Context) -> io::Result<BoxFuture<'static, io::Result<()>>> + Send>;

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

/// Split a device into the packet I/O owned by the stack and the operations
/// available to its caller after attachment. A control must not keep I/O alive.
pub trait Attachable {
    type Control;

    fn into_parts(self) -> (IpInterface, Self::Control);
}

impl Attachable for IpInterface {
    type Control = ();

    fn into_parts(self) -> (IpInterface, ()) {
        (self, ())
    }
}

pub struct IpInterface {
    name: String,
    mtu: usize,
    queues: usize,
    id: InterfaceId,
    pub udp_idle_timeout: Duration,
    pub congestion_control: TcpCongestionControl,
    run: Runner,
    driver: Option<Driver>,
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

    /// Run a packet protocol alongside the interface workers. Startup claims
    /// its transport synchronously. Admission closes to new control requests
    /// on drain. Work continues until the last worker closes its sender or
    /// the stack aborts.
    pub fn driven<F>(
        name: impl Into<String>,
        mtu: u16,
        capacity: usize,
        start: impl FnOnce(&Context, &Context, crate::memory::Interface) -> io::Result<F>
        + Send
        + 'static,
    ) -> Self
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let (worker, packets) = crate::memory::pair(capacity);
        let mut interface = Self::new(name, mtu, vec![worker]);
        interface.driver = Some(Box::new(move |admission, work| {
            let run = start(admission, work, packets)?;
            let work = work.clone();
            Ok(Box::pin(
                async move { work.run(run).await.unwrap_or(Ok(())) },
            ))
        }));
        interface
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
            id: InterfaceId::next(),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            congestion_control: TcpCongestionControl::default(),
            driver: None,
            run: Box::new(move |context, packets| {
                Box::pin(run_workers(queues, mtu, context, dedicated, packets))
            }),
        }
    }

    pub fn id(&self) -> InterfaceId {
        self.id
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
    /// No matching rule. Existing intercepted sessions retain their handler.
    Drop,
    /// Explicit policy denial or failed source validation, including live traffic.
    Reject,
}

impl Decision {
    pub fn handler(self) -> Option<Handler> {
        match self {
            Self::Intercept(handler) => Some(handler),
            _ => None,
        }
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
    hash: ahash::RandomState,
    pub inboxes: Vec<queue::Sender<Forwarded>>,
    pub mtu: usize,
    pub congestion_control: TcpCongestionControl,
    pub capabilities: Vec<std::sync::OnceLock<crate::tcp::Link>>,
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
                hash: ahash::RandomState::new(),
                inboxes,
                mtu: link.mtu,
                congestion_control: link.congestion_control,
                capabilities: (0..link.queues).map(|_| Default::default()).collect(),
                queues,
            },
            inputs,
        )
    }

    // Active opens and received segments must reach the same TCP state.
    pub fn owner(&self, key: crate::packet::RouteKey) -> usize {
        if self.inboxes.len() == 1 {
            return 0;
        }
        debug_assert!(!self.inboxes.is_empty());
        (self.hash.hash_one(key) as usize) % self.inboxes.len()
    }
}

#[derive(Clone)]
pub(crate) struct Ingress {
    pub index: usize,
    pub drained: Arc<tokio::sync::Barrier>,
    pub ports: Arc<Ports>,
    pub local: Option<queue::Sender<Received>>,
}

impl Ingress {
    pub fn lookup(&self, ip: &IpRepr) -> Decision {
        self.ports
            .router
            .ingress(self.index, ip.src_addr(), ip.dst_addr())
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
        let router = Router::new(interfaces.iter().map(IpInterface::id).collect());
        let (links, inputs) = interfaces.iter().map(Egress::new).unzip();
        Ok(Self {
            inputs,
            ports: Arc::new(Ports::new(links, router.clone())),
            interfaces,
            router,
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

    pub fn start(
        self,
        admission: Context,
        work: Context,
    ) -> io::Result<impl Future<Output = io::Result<()>> + Send + 'static> {
        let (work, cancel) = work.child();
        let mut tasks = FuturesUnordered::new();
        let drained = Arc::new(tokio::sync::Barrier::new(self.interfaces.len()));
        for (index, (interface, inputs)) in self.interfaces.into_iter().zip(self.inputs).enumerate()
        {
            if let Some(start) = interface.driver {
                tasks.push(start(&admission, &work)?);
            }
            let ingress = Ingress {
                index,
                drained: drained.clone(),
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
        Ok(async move {
            let mut result = Ok(());
            while let Some(done) = tasks.next().await {
                if done.is_err() && result.is_ok() {
                    result = done;
                    cancel.cancel_with(plumbd_core::CancelCause::Aborted);
                }
            }
            result
        })
    }
}
