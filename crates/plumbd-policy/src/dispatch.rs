//! Each registration delivers requests on its own stream. Only the native handler
//! borrows the session. The guest owns the reply handle until it responds or
//! abandons the request.

use crate::{
    PolicyState,
    bindings::{
        endpoint_to_wit, map_engine_error, session_info_to_wit, sniff_config_from_wit,
        sniff_info_to_wit, types, wit_engine,
    },
    network::Peer,
};
use parking_lot::Mutex;
use plumbd_core::{
    BoxFuture, ConnState, Endpoint,
    udp_mapping::{UdpAffinity, UdpMapping},
};
use plumbd_engine::{
    EngineError, Handlers, Outbound, Outcome, SessionInfo, SniffConfig, SniffInfo, TcpHandler,
    TcpSession, UdpHandler, UdpSession,
};
use std::{
    future::poll_fn,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context as TaskContext, Poll, Waker},
};
use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::Instant,
};
use wasmtime::{
    StoreContextMut,
    component::{
        Accessor, Destination, HasSelf, Resource, StreamProducer, StreamResult, VecBuffer,
    },
};

pub(crate) const REQUEST_BUFFER: usize = 128;

/// Cumulative WASI route counts and wall-clock microseconds per program.
/// Capacity wait covers full queues, delivery covers enqueue to host delivery,
/// and reply covers delivery to guest response, including guest I/O.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DispatchMetrics {
    pub started: u64,
    pub queued: u64,
    pub queue_full: u64,
    /// Completed waits, including cancellation and queue closure.
    pub capacity_wait_us: u64,
    pub delivered: u64,
    pub delivery_us: u64,
    pub replies: u64,
    pub reply_us: u64,
    pub cancelled: u64,
    pub batches: u64,
    pub largest_batch: u64,
}

#[derive(Default)]
pub(crate) struct Counters {
    started: AtomicU64,
    queued: AtomicU64,
    queue_full: AtomicU64,
    capacity_wait_us: AtomicU64,
    delivered: AtomicU64,
    delivery_us: AtomicU64,
    replies: AtomicU64,
    reply_us: AtomicU64,
    cancelled: AtomicU64,
    batches: AtomicU64,
    largest_batch: AtomicU64,
}

impl Counters {
    pub(crate) fn reply(&self, request: &Request) {
        self.replies.fetch_add(1, Relaxed);
        self.reply_us
            .fetch_add(request.since.elapsed().as_micros() as u64, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> DispatchMetrics {
        DispatchMetrics {
            started: self.started.load(Relaxed),
            queued: self.queued.load(Relaxed),
            queue_full: self.queue_full.load(Relaxed),
            capacity_wait_us: self.capacity_wait_us.load(Relaxed),
            delivered: self.delivered.load(Relaxed),
            delivery_us: self.delivery_us.load(Relaxed),
            replies: self.replies.load(Relaxed),
            reply_us: self.reply_us.load(Relaxed),
            cancelled: self.cancelled.load(Relaxed),
            batches: self.batches.load(Relaxed),
            largest_batch: self.largest_batch.load(Relaxed),
        }
    }
}

struct CapacityWait<'a> {
    since: Instant,
    total: &'a AtomicU64,
}

impl Drop for CapacityWait<'_> {
    fn drop(&mut self) {
        self.total
            .fetch_add(self.since.elapsed().as_micros() as u64, Relaxed);
    }
}

struct Pending<'a> {
    stats: &'a Counters,
    finished: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.stats.cancelled.fetch_add(1, Relaxed);
        }
    }
}

pub(crate) fn channel(
    protocols: types::Transports,
    stats: Arc<Counters>,
) -> (Handlers, Requests<RouteRequest>) {
    // Only queued requests occupy capacity. A callback can start another
    // request on the same inbound while its own decision is pending.
    let (tx, rx) = mpsc::channel(REQUEST_BUFFER);
    let policy = Arc::new(WasiPolicy { tx, stats });
    let handlers = match protocols {
        types::Transports::Tcp => Handlers::Tcp(policy),
        types::Transports::Udp => Handlers::Udp(policy),
        types::Transports::Both => Handlers::shared(policy),
    };
    (handlers, Requests(rx))
}

#[expect(
    clippy::large_enum_variant,
    reason = "inline decision avoids heap-boxing every WASI route reply"
)]
pub(crate) enum RouteReply {
    Complete(Outcome<Peer>),
    Relay {
        outbound: Outbound,
        destination: Endpoint,
    },
}

#[expect(
    clippy::large_enum_variant,
    reason = "a route returns its decision on the stack"
)]
enum RouteEvent {
    Reply(plumbd_engine::Result<RouteReply>),
    Inspect(Command),
}

#[expect(
    clippy::large_enum_variant,
    reason = "route decisions live inline in the single Exchange allocation"
)]
enum ExchangePhase {
    Open { command: Option<Command> },
    Decided(plumbd_engine::Result<RouteReply>),
    Closed,
}

struct State {
    connection: ConnState,
    phase: ExchangePhase,
    route_waker: Option<Waker>,
    guest_waiters: usize,
}

struct GuestWaiterGuard<'a>(&'a Exchange);

impl Drop for GuestWaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.state.lock().guest_waiters -= 1;
    }
}

impl State {
    fn is_closed(&self) -> bool {
        matches!(self.phase, ExchangePhase::Closed)
    }

    #[cfg(all(test, feature = "http-inbound"))]
    fn has_command(&self) -> bool {
        matches!(self.phase, ExchangePhase::Open { command: Some(_) })
    }

    fn take_reply(&mut self) -> Option<plumbd_engine::Result<RouteReply>> {
        match std::mem::replace(&mut self.phase, ExchangePhase::Closed) {
            ExchangePhase::Decided(reply) => Some(reply),
            other => {
                self.phase = other;
                None
            }
        }
    }

    fn take_event(&mut self) -> Option<RouteEvent> {
        match std::mem::replace(&mut self.phase, ExchangePhase::Closed) {
            ExchangePhase::Decided(reply) => Some(RouteEvent::Reply(reply)),
            ExchangePhase::Open { mut command } => {
                let event = command.take().map(RouteEvent::Inspect);
                self.phase = ExchangePhase::Open { command };
                event
            }
            ExchangePhase::Closed => None,
        }
    }

    fn set_reply(&mut self, reply: plumbd_engine::Result<RouteReply>) -> Option<Command> {
        match std::mem::replace(&mut self.phase, ExchangePhase::Closed) {
            ExchangePhase::Open { command } => {
                self.phase = ExchangePhase::Decided(reply);
                command
            }
            other => {
                self.phase = other;
                None
            }
        }
    }
}

// Only the route future borrows the session. One shared allocation holds
// both directions of the exchange, including the optional inspection slot.
struct Exchange {
    state: Mutex<State>,
    changed: Notify,
}

impl Exchange {
    fn new(connection: ConnState) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                connection,
                phase: ExchangePhase::Open { command: None },
                route_waker: None,
                guest_waiters: 0,
            }),
            changed: Notify::new(),
        })
    }

    fn finish_reply(&self, reply: plumbd_engine::Result<RouteReply>) {
        let (cancelled, waker, notify_guests) = {
            let mut state = self.state.lock();
            let cancelled = state.set_reply(reply);
            (cancelled, state.route_waker.take(), state.guest_waiters > 0)
        };
        drop(cancelled);
        if let Some(waker) = waker {
            waker.wake();
        }
        if notify_guests {
            self.changed.notify_waiters();
        }
    }

    // Create the listener before checking state. notify_waiters covers
    // concurrent guest operations, including those waiting for the same slot.
    async fn wait<T>(&self, mut check: impl FnMut(&mut State) -> Option<T>) -> T {
        {
            let mut state = self.state.lock();
            if let Some(value) = check(&mut state) {
                return value;
            }
            state.guest_waiters += 1;
        }
        let _guard = GuestWaiterGuard(self);
        loop {
            let changed = self.changed.notified();
            if let Some(value) = check(&mut self.state.lock()) {
                return value;
            }
            changed.await;
        }
    }

    async fn wait_route<T>(&self, mut check: impl FnMut(&mut State) -> Option<T>) -> T {
        poll_fn(|cx| {
            let mut state = self.state.lock();
            if let Some(value) = check(&mut state) {
                return Poll::Ready(value);
            }
            if !state
                .route_waker
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
            {
                state.route_waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }

    async fn send_command(&self, command: Command) -> Result<(), ()> {
        let mut command = Some(command);
        let waker = self
            .wait(|state| match &mut state.phase {
                ExchangePhase::Open {
                    command: slot @ None,
                } => {
                    *slot = command.take();
                    Some(Ok(state.route_waker.take()))
                }
                ExchangePhase::Open { command: Some(_) } => None,
                ExchangePhase::Decided(_) | ExchangePhase::Closed => Some(Err(())),
            })
            .await?;
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }

    async fn decide(&self, incoming: &mut Incoming<'_, '_>) -> plumbd_engine::Result<RouteReply> {
        loop {
            // A plain decision uses a single inline waker without touching Notify.
            // During inspection the reply must still interrupt a blocked sniff or accept.
            let (event, notify_guests) = self
                .wait_route(|state| {
                    let event = state.take_event()?;
                    Some((event, state.guest_waiters > 0))
                })
                .await;
            let command = match event {
                RouteEvent::Reply(reply) => return reply,
                RouteEvent::Inspect(command) => command,
            };
            if notify_guests {
                self.changed.notify_waiters();
            }
            tokio::select! {
                biased;
                reply = self.wait_route(State::take_reply) => return reply,
                () = incoming.execute(command, self) => {}
            }
        }
    }
}

struct Route(Arc<Exchange>);

impl Drop for Route {
    fn drop(&mut self) {
        // The guest may still have operations borrowing the incoming handle.
        if Arc::get_mut(&mut self.0).is_none() {
            let (prev, stale_waker, notify_guests) = {
                let mut state = self.0.state.lock();
                let prev = std::mem::replace(&mut state.phase, ExchangePhase::Closed);
                (prev, state.route_waker.take(), state.guest_waiters > 0)
            };
            drop(prev);
            drop(stale_waker);
            if notify_guests {
                self.0.changed.notify_waiters();
            }
        }
    }
}

pub(crate) struct RouteRequest {
    info: types::SessionInfo,
    source: Option<types::SocketAddress>,
    destination: types::Endpoint,
    request: Request,
}

pub struct Request {
    // Reuse the enqueue timestamp for the guest reply interval after delivery.
    since: Instant,
    affinity: Option<UdpAffinity>,
    shared: Arc<Exchange>,
    responded: bool,
}

impl Request {
    pub(crate) fn respond(mut self, reply: plumbd_engine::Result<RouteReply>) {
        self.responded = true;
        self.shared.finish_reply(reply);
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        if !self.responded {
            self.shared.finish_reply(Err(EngineError::Closed));
        }
    }
}

enum Command {
    Accept(oneshot::Sender<plumbd_engine::Result<()>>),
    Sniff {
        config: SniffConfig,
        reply: oneshot::Sender<plumbd_engine::Result<Option<SniffInfo>>>,
    },
}

struct WasiPolicy {
    stats: Arc<Counters>,
    tx: mpsc::Sender<RouteRequest>,
}

enum Incoming<'a, 'b> {
    Tcp(&'a mut TcpSession<'b>),
    Udp(&'a mut UdpSession<'b>),
}

impl Incoming<'_, '_> {
    async fn execute(&mut self, command: Command, shared: &Exchange) {
        match command {
            Command::Accept(reply) => {
                let value = match self {
                    Self::Tcp(session) => {
                        let result = session.accept().await;
                        shared.state.lock().connection = session.state();
                        result
                    }
                    Self::Udp(_) => Err(EngineError::Policy("only TCP supports accept".into())),
                };
                let _ = reply.send(value);
            }
            Command::Sniff { config, mut reply } => {
                let inspect = async {
                    match self {
                        Self::Tcp(session) => session.sniff(&config).await,
                        Self::Udp(session) => session.sniff(&config).await,
                    }
                };
                tokio::select! {
                    () = reply.closed() => {},
                    value = inspect => { let _ = reply.send(value); }
                }
            }
        }
    }

    async fn relay(
        self,
        outbound: &Outbound,
        destination: &Endpoint,
    ) -> plumbd_engine::Result<Outcome<Peer>> {
        match self {
            Self::Tcp(session) => Ok(Outcome::Relay(Peer::Tcp(
                session.dial(outbound, destination).await?,
            ))),
            Self::Udp(session) => Ok(Outcome::Relay(Peer::Udp(
                session.dial(outbound, destination).await?,
            ))),
        }
    }
}

impl WasiPolicy {
    async fn route(
        &self,
        info: &SessionInfo,
        mut incoming: Incoming<'_, '_>,
    ) -> plumbd_engine::Result<Outcome<Peer>> {
        let initial_state = match &incoming {
            Incoming::Tcp(session) => session.state(),
            Incoming::Udp(_) => ConnState::Established,
        };
        let stats = &self.stats;
        stats.started.fetch_add(1, Relaxed);
        let mut pending = Pending {
            stats,
            finished: false,
        };
        let permit = match self.tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                stats.queue_full.fetch_add(1, Relaxed);
                let _wait = CapacityWait {
                    since: Instant::now(),
                    total: &stats.capacity_wait_us,
                };
                self.tx.reserve().await.map_err(|_| EngineError::Closed)?
            }
            Err(mpsc::error::TrySendError::Closed(())) => return Err(EngineError::Closed),
        };
        let route = Route(Exchange::new(initial_state));
        stats.queued.fetch_add(1, Relaxed);
        permit.send(RouteRequest {
            info: session_info_to_wit(info),
            source: info.source.map(Into::into),
            destination: endpoint_to_wit(&info.destination),
            request: Request {
                affinity: match &incoming {
                    Incoming::Tcp(_) => None,
                    Incoming::Udp(session) => session.affinity(),
                },
                shared: route.0.clone(),
                since: Instant::now(),
                responded: false,
            },
        });

        // Release guest borrows before a potentially recursive dial.
        let reply = route.0.decide(&mut incoming).await;
        drop(route);
        pending.finished = true;
        match reply? {
            RouteReply::Complete(outcome) => Ok(outcome),
            RouteReply::Relay {
                outbound,
                destination,
            } => incoming.relay(&outbound, &destination).await,
        }
    }
}

impl TcpHandler for WasiPolicy {
    fn handle_tcp<'a>(
        &'a self,
        mut session: TcpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
        Box::pin(async move {
            match self
                .route(session.info, Incoming::Tcp(&mut session))
                .await?
            {
                Outcome::Relay(peer) => Ok(Outcome::Relay(peer.tcp()?)),
                Outcome::Reject => Ok(Outcome::Reject),
                Outcome::Drop => Ok(Outcome::Drop),
                Outcome::HijackDns(target) => Ok(Outcome::HijackDns(target)),
            }
        })
    }
}

impl UdpHandler for WasiPolicy {
    fn handle_udp<'a>(
        &'a self,
        mut session: UdpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::UdpConn>>> {
        Box::pin(async move {
            match self
                .route(session.info, Incoming::Udp(&mut session))
                .await?
            {
                Outcome::Relay(peer) => Ok(Outcome::Relay(peer.udp()?)),
                Outcome::Reject => Ok(Outcome::Reject),
                Outcome::Drop => Ok(Outcome::Drop),
                Outcome::HijackDns(target) => Ok(Outcome::HijackDns(target)),
            }
        })
    }
}

pub(crate) trait Delivery: Send + 'static {
    type Item: Send + Sync + 'static;
    fn batch(_state: &PolicyState, _len: usize) {}
    fn deliver(self, state: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>>;
}

impl Delivery for RouteRequest {
    type Item = wit_engine::RouteRequest;
    fn batch(state: &PolicyState, len: usize) {
        state.dispatch.batches.fetch_add(1, Relaxed);
        state.dispatch.largest_batch.fetch_max(len as u64, Relaxed);
    }
    fn deliver(mut self, state: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>> {
        if self.request.shared.state.lock().is_closed() {
            return Ok(None);
        }
        let stats = &state.dispatch;
        let delivered = Instant::now();
        let enqueued = std::mem::replace(&mut self.request.since, delivered);
        let input = state.table.push(self.request)?;
        stats.delivered.fetch_add(1, Relaxed);
        stats.delivery_us.fetch_add(
            delivered.duration_since(enqueued).as_micros() as u64,
            Relaxed,
        );
        Ok(Some(wit_engine::RouteRequest {
            info: self.info,
            input,
            source: self.source,
            destination: self.destination,
        }))
    }
}

impl Delivery for types::SessionEvent {
    type Item = Self;
    fn deliver(self, _: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>> {
        Ok(Some(self))
    }
}

impl Delivery for types::LifecycleEvent {
    type Item = Self;
    fn deliver(self, _: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>> {
        Ok(Some(self))
    }
}

pub(crate) struct Requests<T>(pub mpsc::Receiver<T>);

impl<T: Delivery> StreamProducer<PolicyState> for Requests<T> {
    type Item = T::Item;
    type Buffer = VecBuffer<Self::Item>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        mut store: StoreContextMut<'a, PolicyState>,
        mut dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let limit = dst.remaining(&mut store)?.unwrap_or(32).min(32);
        if limit == 0 {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let first = loop {
            match self.0.poll_recv(cx) {
                Poll::Ready(Some(item)) => {
                    if let Some(value) = item.deliver(store.data_mut())? {
                        break value;
                    }
                }
                Poll::Ready(None) => return Poll::Ready(Ok(StreamResult::Dropped)),
                Poll::Pending if finish => return Poll::Ready(Ok(StreamResult::Cancelled)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // The first item is already out of the queue. Round up so that a
        // growing batch can double without skipping past 32 slots.
        let ready = self.0.len() + 1;
        let mut batch = Vec::with_capacity(ready.next_power_of_two().min(limit));
        batch.push(first);
        while batch.len() < limit {
            match self.0.try_recv() {
                Ok(item) => {
                    if let Some(value) = item.deliver(store.data_mut())? {
                        batch.push(value);
                    }
                }
                Err(_) => break,
            }
        }
        T::batch(store.data(), batch.len());
        dst.set_buffer(batch.into());
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl wit_engine::HostUdpMapping for PolicyState {
    fn outbound_id(
        &mut self,
        mapping: Resource<UdpMapping>,
    ) -> wasmtime::Result<types::OutboundId> {
        Ok(types::OutboundId {
            raw: self.table.get(&mapping)?.outbound_id(),
        })
    }

    fn traffic(
        &mut self,
        mapping: Resource<UdpMapping>,
    ) -> wasmtime::Result<wit_engine::UdpTraffic> {
        let t = self.table.get(&mapping)?.traffic();
        Ok(wit_engine::UdpTraffic {
            tx_bytes: t.tx_bytes,
            rx_bytes: t.rx_bytes,
            tx_packets: t.tx_packets,
            rx_packets: t.rx_packets,
        })
    }

    fn drop(&mut self, mapping: Resource<UdpMapping>) -> wasmtime::Result<()> {
        self.table.delete(mapping)?;
        Ok(())
    }
}

impl wit_engine::HostUdpAffinity for PolicyState {
    fn id(&mut self, affinity: Resource<UdpAffinity>) -> wasmtime::Result<u64> {
        Ok(self.table.get(&affinity)?.id())
    }

    fn duplicate(
        &mut self,
        affinity: Resource<UdpAffinity>,
    ) -> wasmtime::Result<Resource<UdpAffinity>> {
        let observer = self.table.get(&affinity)?.clone();
        Ok(self.table.push(observer)?)
    }

    fn mapping(
        &mut self,
        affinity: Resource<UdpAffinity>,
        target: Resource<plumbd_engine::Outbound>,
    ) -> wasmtime::Result<Option<Resource<UdpMapping>>> {
        let id = self.table.get(&target)?.id();
        let mapping = self.table.get(&affinity)?.mapping(id.get());
        Ok(mapping.map(|m| self.table.push(m)).transpose()?)
    }

    fn mappings(
        &mut self,
        affinity: Resource<UdpAffinity>,
    ) -> wasmtime::Result<Vec<Resource<UdpMapping>>> {
        let mappings = self.table.get(&affinity)?.mappings();
        mappings
            .into_iter()
            .map(|m| Ok(self.table.push(m)?))
            .collect()
    }

    fn drop(&mut self, affinity: Resource<UdpAffinity>) -> wasmtime::Result<()> {
        self.table.delete(affinity)?;
        Ok(())
    }
}

impl wit_engine::HostUdpAffinityWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn closed(
        accessor: &Accessor<PolicyState, Self>,
        affinity: Resource<UdpAffinity>,
    ) -> wasmtime::Result<()> {
        let observer = accessor.with(|mut store| store.get().table.get(&affinity).cloned())?;
        observer.closed().await;
        Ok(())
    }
}

impl wit_engine::HostIncoming for PolicyState {
    fn affinity(
        &mut self,
        request: Resource<Request>,
    ) -> wasmtime::Result<Option<Resource<UdpAffinity>>> {
        let observer = self.table.get(&request)?.affinity.clone();
        Ok(observer.map(|a| self.table.push(a)).transpose()?)
    }

    fn state(
        &mut self,
        request: Resource<Request>,
    ) -> wasmtime::Result<wit_engine::ConnectionState> {
        Ok(self
            .table
            .get(&request)?
            .shared
            .state
            .lock()
            .connection
            .into())
    }

    fn drop(&mut self, request: Resource<Request>) -> wasmtime::Result<()> {
        self.table.delete(request)?;
        Ok(())
    }
}

async fn send_request_command<T>(
    accessor: &Accessor<PolicyState, HasSelf<PolicyState>>,
    request: &Resource<Request>,
    build: impl FnOnce(oneshot::Sender<plumbd_engine::Result<T>>) -> Command,
) -> Result<T, types::EngineError> {
    let closed = || types::EngineError::Closed("route finished".into());
    let shared = accessor
        .with(|mut store| store.get().table.get(request).map(|r| r.shared.clone()))
        .map_err(|_| closed())?;
    let (reply, result) = oneshot::channel();
    shared
        .send_command(build(reply))
        .await
        .map_err(|()| closed())?;
    result
        .await
        .map_err(|_| closed())?
        .map_err(map_engine_error)
}

impl wit_engine::HostIncomingWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn cancelled(
        accessor: &Accessor<PolicyState, Self>,
        request: Resource<Request>,
    ) -> wasmtime::Result<()> {
        let shared =
            accessor.with(|mut store| store.get().table.get(&request).map(|r| r.shared.clone()))?;
        shared.wait(|state| state.is_closed().then_some(())).await;
        Ok(())
    }

    async fn accept(
        accessor: &Accessor<PolicyState, Self>,
        request: Resource<Request>,
    ) -> Result<(), types::EngineError> {
        send_request_command(accessor, &request, Command::Accept).await
    }

    async fn sniff(
        accessor: &Accessor<PolicyState, Self>,
        request: Resource<Request>,
        config: types::SniffConfig,
    ) -> Result<Option<types::SniffInfo>, types::EngineError> {
        let config = sniff_config_from_wit(config);
        let sniffed =
            send_request_command(accessor, &request, |reply| Command::Sniff { config, reply })
                .await?;
        Ok(sniffed.as_ref().map(sniff_info_to_wit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{Context, DefaultPlatformHost, Endpoint, IncomingTcp};
    use plumbd_engine::Engine;

    #[tokio::test]
    async fn cancelling_a_route_releases_queued_and_waiting_commands() {
        let shared = Exchange::new(ConnState::Established);
        let route = Route(shared.clone());
        let (first, queued) = oneshot::channel();
        shared.send_command(Command::Accept(first)).await.unwrap();
        let (next, waiting) = oneshot::channel();
        {
            let send = shared.send_command(Command::Accept(next));
            tokio::pin!(send);
            let mut cx = TaskContext::from_waker(std::task::Waker::noop());
            assert!(send.as_mut().poll(&mut cx).is_pending());
            drop(route);
            assert!(send.await.is_err());
        }
        assert!(queued.await.is_err());
        assert!(waiting.await.is_err());
        assert_eq!(shared.state.lock().guest_waiters, 0);
    }

    #[tokio::test]
    async fn route_reply_wakes_inline_waiter_and_drop_clears_stale_waker() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Wake;

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        // 1. Reply wakes the inline route_waker and delivers the decision.
        let shared = Exchange::new(ConnState::Established);
        let route = Route(shared.clone());
        let req = Request {
            affinity: None,
            shared: shared.clone(),
            since: Instant::now(),
            responded: false,
        };

        let route_wakes = Arc::new(CountWake(AtomicUsize::new(0)));
        let route_waker = Waker::from(route_wakes.clone());
        let route_wait = shared.wait_route(State::take_event);
        tokio::pin!(route_wait);

        let mut route_cx = TaskContext::from_waker(&route_waker);
        assert!(route_wait.as_mut().poll(&mut route_cx).is_pending());
        assert_eq!(route_wakes.0.load(Ordering::Relaxed), 0);

        req.respond(Ok(RouteReply::Complete(Outcome::Reject)));
        assert_eq!(route_wakes.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            route_wait.await,
            RouteEvent::Reply(Ok(RouteReply::Complete(Outcome::Reject)))
        ));
        drop(route);

        // 2. Dropping a cancelled Route while guest holds Request releases
        //    route_waker and wakes a guest waiting on cancellation.
        let shared = Exchange::new(ConnState::Established);
        let route = Route(shared.clone());
        let _held_request = Request {
            affinity: None,
            shared: shared.clone(),
            since: Instant::now(),
            responded: false,
        };
        let cancel_wakes = Arc::new(CountWake(AtomicUsize::new(0)));
        let cancel_waker = Waker::from(cancel_wakes.clone());
        let guest_wakes = Arc::new(CountWake(AtomicUsize::new(0)));
        let guest_waker = Waker::from(guest_wakes.clone());
        let guest_wait = shared.wait(|state| state.is_closed().then_some(()));
        tokio::pin!(guest_wait);
        {
            let wait = shared.wait_route(State::take_event);
            tokio::pin!(wait);
            let mut cx = TaskContext::from_waker(&cancel_waker);
            assert!(wait.as_mut().poll(&mut cx).is_pending());
        }
        let mut guest_cx = TaskContext::from_waker(&guest_waker);
        assert!(guest_wait.as_mut().poll(&mut guest_cx).is_pending());
        drop(cancel_waker);
        assert_eq!(Arc::strong_count(&cancel_wakes), 2);
        assert_eq!(shared.state.lock().guest_waiters, 1);
        assert_eq!(guest_wakes.0.load(Ordering::Relaxed), 0);

        drop(route);
        assert_eq!(Arc::strong_count(&cancel_wakes), 1);
        assert!(shared.state.lock().route_waker.is_none());
        assert_eq!(guest_wakes.0.load(Ordering::Relaxed), 1);
        guest_wait.await;
        assert_eq!(shared.state.lock().guest_waiters, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_dispatches_count_waiters_even_before_enqueue() {
        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let stats = Arc::<Counters>::default();
        let (handlers, requests) = channel(types::Transports::Tcp, stats.clone());
        let (ctx, _cancel) = Context::root();
        let (_peer, io) = tokio::io::duplex(1);
        let mut input = IncomingTcp::accepted(
            None,
            Endpoint::Ip("192.0.2.2:1080".parse().unwrap()),
            Box::pin(io),
        );
        let mut cx = TaskContext::from_waker(Waker::noop());
        // Leave cancelled requests queued until the next call needs a permit.
        for _ in 0..REQUEST_BUFFER {
            let call = engine.handle_tcp(&ctx, handlers.clone(), &mut input);
            assert!(std::pin::pin!(call).poll(&mut cx).is_pending());
        }
        {
            let waiting = engine.handle_tcp(&ctx, handlers.clone(), &mut input);
            tokio::pin!(waiting);
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            tokio::time::advance(std::time::Duration::from_micros(37)).await;
        }
        let m = stats.snapshot();
        assert_eq!(m.capacity_wait_us, 37);
        assert_eq!(m.queued, REQUEST_BUFFER as u64);
        assert_eq!((m.started, m.cancelled), (m.queued + 1, m.queued + 1));
        assert_eq!((m.queue_full, m.delivered, m.replies), (1, 0, 0));

        let waiting = engine.handle_tcp(&ctx, handlers, &mut input);
        tokio::pin!(waiting);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        tokio::time::advance(std::time::Duration::from_micros(11)).await;
        drop(requests);
        assert!(matches!(waiting.await, Err(EngineError::Closed)));
        assert_eq!(stats.snapshot().capacity_wait_us, 48);
    }

    #[tokio::test]
    async fn abandoning_a_request_releases_the_borrow_and_keeps_the_handler_live() {
        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let (handlers, Requests(mut requests)) = channel(types::Transports::Tcp, Arc::default());
        let (ctx, _cancel) = Context::root();
        let (_peer, io) = tokio::io::duplex(1);
        let source = "192.0.2.1:4321".parse().unwrap();
        let target = Endpoint::Ip("192.0.2.2:1080".parse().unwrap());
        let mut incoming = IncomingTcp::accepted(Some(source), target, Box::pin(io));

        let (first, ()) = tokio::join!(
            engine.handle_tcp(&ctx, handlers.clone(), &mut incoming),
            async { drop(requests.recv().await.unwrap()) },
        );
        assert!(matches!(first, Err(EngineError::Closed)));

        let (second, ()) = tokio::join!(engine.handle_tcp(&ctx, handlers, &mut incoming), async {
            requests
                .recv()
                .await
                .unwrap()
                .request
                .respond(Ok(RouteReply::Complete(Outcome::Reject)))
        },);
        assert!(matches!(second, Ok(Outcome::Reject)));
        assert!(requests.recv().await.is_none());
        engine.abort().await;
    }

    #[cfg(feature = "http-inbound")]
    #[tokio::test]
    async fn route_reply_cancels_pending_guest_sniff_before_relay() {
        use plumbd_engine::Protocol;
        use std::time::Duration;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };

        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let system = engine.system().outbound().unwrap();
        let (handlers, Requests(mut routes)) = channel(types::Transports::Tcp, Arc::default());
        let server =
            plumbd_engine::Server::new(Protocol::Http { credentials: None }, handlers).unwrap();
        let inbound = engine
            .system()
            .listen("127.0.0.1:0".parse().unwrap(), server)
            .unwrap();
        let addr = inbound.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let route = routes.recv().await.unwrap();
        let shared = route.request.shared.clone();
        assert_eq!(shared.state.lock().connection, ConnState::Lazy);
        let (reply, rejected) = oneshot::channel();
        assert!(
            shared
                .send_command(Command::Sniff {
                    config: SniffConfig::default(),
                    reply
                })
                .await
                .is_ok()
        );
        assert!(matches!(
            rejected.await.unwrap(),
            Err(EngineError::NotAccepted)
        ));
        assert_eq!(shared.state.lock().connection, ConnState::Lazy);
        let (accept, accepted) = oneshot::channel();
        assert!(shared.send_command(Command::Accept(accept)).await.is_ok());
        accepted.await.unwrap().unwrap();
        assert_eq!(shared.state.lock().connection, ConnState::Established);
        let (reply, result) = oneshot::channel();
        let config = SniffConfig {
            timeout: Duration::from_secs(30),
            ..SniffConfig::default()
        };
        assert!(
            shared
                .send_command(Command::Sniff { config, reply })
                .await
                .is_ok()
        );

        // Wait for the handler to take the sniff command before handing off.
        shared
            .wait(|state| (!state.has_command()).then_some(()))
            .await;
        let success = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut response = vec![0; success.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, success);
        let (ctx, _cancel) = Context::root();
        let peer = system.dial_tcp(&ctx, &Endpoint::Ip(origin)).await.unwrap();
        route
            .request
            .respond(Ok(RouteReply::Complete(Outcome::Relay(Peer::Tcp(peer)))));
        assert!(result.await.is_err());
        assert!(shared.state.lock().is_closed());
        let (mut upstream, _) = listener.accept().await.unwrap();
        upstream.write_all(b"banner").await.unwrap();
        let mut banner = [0; 6];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
        engine.abort().await;
    }
}
