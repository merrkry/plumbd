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
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::sync::{Notify, mpsc, oneshot};
use wasmtime::{
    StoreContextMut,
    component::{
        Accessor, Destination, HasSelf, Resource, StreamProducer, StreamResult, VecBuffer,
    },
};

pub(crate) const REQUEST_BUFFER: usize = 128;

pub(crate) fn channel(protocols: types::Transports) -> (Handlers, Requests<RouteRequest>) {
    // Only queued requests occupy capacity. A callback can start another
    // request on the same inbound while its own decision is pending.
    let (tx, rx) = mpsc::channel(REQUEST_BUFFER);
    let policy = Arc::new(WasiPolicy { tx });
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
    Forward {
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
            }),
            changed: Notify::new(),
        })
    }

    // Create the listener before checking state. notify_waiters covers
    // concurrent guest operations, including those waiting for the same slot.
    async fn wait<T>(&self, mut check: impl FnMut(&mut State) -> Option<T>) -> T {
        loop {
            let changed = self.changed.notified();
            if let Some(value) = check(&mut self.state.lock()) {
                return value;
            }
            changed.await;
        }
    }

    async fn send_command(&self, command: Command) -> Result<(), ()> {
        let mut command = Some(command);
        self.wait(|state| match &mut state.phase {
            ExchangePhase::Open {
                command: slot @ None,
            } => {
                *slot = command.take();
                Some(Ok(()))
            }
            ExchangePhase::Open { command: Some(_) } => None,
            ExchangePhase::Decided(_) | ExchangePhase::Closed => Some(Err(())),
        })
        .await?;
        self.changed.notify_waiters();
        Ok(())
    }

    async fn decide(&self, incoming: &mut Incoming<'_, '_>) -> plumbd_engine::Result<RouteReply> {
        loop {
            // A plain decision needs only one listener. During inspection the
            // reply must still be able to interrupt a blocked sniff or accept.
            let event = self.wait(State::take_event).await;
            let command = match event {
                RouteEvent::Reply(reply) => return reply,
                RouteEvent::Inspect(command) => command,
            };
            self.changed.notify_waiters();
            tokio::select! {
                biased;
                reply = self.wait(State::take_reply) => return reply,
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
            let prev = std::mem::replace(&mut self.0.state.lock().phase, ExchangePhase::Closed);
            drop(prev);
            self.0.changed.notify_waiters();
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
    affinity: Option<UdpAffinity>,
    shared: Arc<Exchange>,
    responded: bool,
}

impl Request {
    pub(crate) fn respond(mut self, reply: plumbd_engine::Result<RouteReply>) {
        let cancelled = self.shared.state.lock().set_reply(reply);
        drop(cancelled);
        self.responded = true;
        self.shared.changed.notify_waiters();
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        if !self.responded {
            let cancelled = self.shared.state.lock().set_reply(Err(EngineError::Closed));
            drop(cancelled);
            self.shared.changed.notify_waiters();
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

    async fn forward(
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
        let permit = match self.tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                self.tx.reserve().await.map_err(|_| EngineError::Closed)?
            }
            Err(mpsc::error::TrySendError::Closed(())) => return Err(EngineError::Closed),
        };
        let route = Route(Exchange::new(initial_state));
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
                responded: false,
            },
        });

        // Release guest borrows before a potentially recursive dial.
        let reply = route.0.decide(&mut incoming).await;
        drop(route);
        match reply? {
            RouteReply::Complete(outcome) => Ok(outcome),
            RouteReply::Forward {
                outbound,
                destination,
            } => incoming.forward(&outbound, &destination).await,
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
    fn deliver(self, state: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>>;
}

impl Delivery for RouteRequest {
    type Item = wit_engine::RouteRequest;
    fn deliver(self, state: &mut PolicyState) -> wasmtime::Result<Option<Self::Item>> {
        if self.request.shared.state.lock().is_closed() {
            return Ok(None);
        }
        Ok(Some(wit_engine::RouteRequest {
            info: self.info,
            input: state.table.push(self.request)?,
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
        let mut batch = Vec::with_capacity(limit);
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
    }

    #[tokio::test]
    async fn abandoning_a_request_releases_the_borrow_and_keeps_the_handler_live() {
        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let (handlers, Requests(mut requests)) = channel(types::Transports::Tcp);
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
        let (handlers, Requests(mut routes)) = channel(types::Transports::Tcp);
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
