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
use plumbd_core::{
    BoxFuture, ConnState,
    udp_mapping::{UdpAffinity, UdpMapping},
};
use plumbd_engine::{
    EngineError, Handlers, Outcome, SessionInfo, SniffConfig, SniffInfo, TcpHandler, TcpSession,
    UdpHandler, UdpSession,
};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::sync::{mpsc, oneshot, watch};
use wasmtime::{
    StoreContextMut,
    component::{
        Accessor, Destination, HasSelf, Resource, StreamProducer, StreamResult, VecBuffer,
    },
};

pub(crate) const REQUEST_BUFFER: usize = 32;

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

pub(crate) struct RouteRequest {
    info: types::SessionInfo,
    source: Option<types::SocketAddress>,
    destination: types::Endpoint,
    request: Request,
}

pub struct Request {
    affinity: Option<UdpAffinity>,
    reply_tx: oneshot::Sender<plumbd_engine::Result<Outcome<Peer>>>,
    commands: mpsc::Sender<Command>,
    state: watch::Receiver<ConnState>,
}

impl Request {
    pub(crate) fn respond(self, result: plumbd_engine::Result<Outcome<Peer>>) {
        let _ = self.reply_tx.send(result);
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
    async fn execute(&mut self, command: Command, state: &watch::Sender<ConnState>) {
        match command {
            Command::Accept(reply) => {
                let value = match self {
                    Self::Tcp(session) => {
                        let result = session.accept().await;
                        state.send_replace(session.state());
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
}

impl WasiPolicy {
    async fn route(
        &self,
        info: &SessionInfo,
        mut incoming: Incoming<'_, '_>,
    ) -> plumbd_engine::Result<Outcome<Peer>> {
        let (reply_tx, mut reply_rx) = oneshot::channel();
        let (updates, state) = watch::channel(match &incoming {
            Incoming::Tcp(session) => session.state(),
            Incoming::Udp(_) => ConnState::Established,
        });
        let (commands, mut rx) = mpsc::channel(1);
        self.tx
            .send(RouteRequest {
                info: session_info_to_wit(info),
                source: info.source.map(Into::into),
                destination: endpoint_to_wit(&info.destination),
                request: Request {
                    affinity: match &incoming {
                        Incoming::Tcp(_) => None,
                        Incoming::Udp(session) => session.affinity(),
                    },
                    reply_tx,
                    commands,
                    state,
                },
            })
            .await
            .map_err(|_| EngineError::Closed)?;

        // The guest may outlive its route. Borrow the incoming connection only
        // inside this future so cancellation restores any buffered payload.
        let inspect = async {
            while let Some(command) = rx.recv().await {
                incoming.execute(command, &updates).await;
            }
        };
        tokio::select! {
            result = &mut reply_rx => result.map_err(|_| EngineError::Closed)?,
            () = inspect => reply_rx.await.map_err(|_| EngineError::Closed)?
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
        if self.request.reply_tx.is_closed() {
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
        if dst.remaining(&mut store)? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        loop {
            match self.0.poll_recv(cx) {
                Poll::Ready(Some(item)) => {
                    let Some(value) = item.deliver(store.data_mut())? else {
                        continue;
                    };
                    dst.set_buffer(vec![value].into());
                    return Poll::Ready(Ok(StreamResult::Completed));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(StreamResult::Dropped)),
                Poll::Pending if finish => return Poll::Ready(Ok(StreamResult::Cancelled)),
                Poll::Pending => return Poll::Pending,
            }
        }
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
        Ok(crate::network::state(
            *self.table.get(&request)?.state.borrow(),
        ))
    }

    fn drop(&mut self, request: Resource<Request>) -> wasmtime::Result<()> {
        self.table.delete(request)?;
        Ok(())
    }
}

impl wit_engine::HostIncomingWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn cancelled(
        accessor: &Accessor<PolicyState, Self>,
        request: Resource<Request>,
    ) -> wasmtime::Result<()> {
        // Only the native route holds the receiver. Its drop signals
        // cancellation even if the guest never requested a sniff.
        let tx = accessor
            .with(|mut store| store.get().table.get(&request).map(|r| r.commands.clone()))?;
        tx.closed().await;
        Ok(())
    }

    async fn accept(
        accessor: &Accessor<PolicyState, Self>,
        request: Resource<Request>,
    ) -> Result<(), types::EngineError> {
        let closed = |_| types::EngineError::Closed("route finished".into());
        let tx = accessor
            .with(|mut store| store.get().table.get(&request).map(|r| r.commands.clone()))
            .map_err(closed)?;
        let (reply, result) = oneshot::channel();
        tx.send(Command::Accept(reply))
            .await
            .map_err(|_| types::EngineError::Closed("route finished".into()))?;
        result
            .await
            .map_err(|_| types::EngineError::Closed("route finished".into()))?
            .map_err(map_engine_error)
    }

    async fn sniff(
        accessor: &Accessor<PolicyState, Self>,
        request: Resource<Request>,
        config: types::SniffConfig,
    ) -> Result<Option<types::SniffInfo>, types::EngineError> {
        let config = sniff_config_from_wit(config);
        let tx = accessor
            .with(|mut store| store.get().table.get(&request).map(|r| r.commands.clone()))
            .map_err(|_| types::EngineError::Closed("route finished".into()))?;
        let (reply, result) = oneshot::channel();
        tx.send(Command::Sniff { config, reply })
            .await
            .map_err(|_| types::EngineError::Closed("route finished".into()))?;
        let sniffed = result
            .await
            .map_err(|_| types::EngineError::Closed("route finished".into()))?
            .map_err(map_engine_error)?;
        Ok(sniffed.as_ref().map(sniff_info_to_wit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{Context, DefaultPlatformHost, Endpoint, IncomingTcp};
    use plumbd_engine::Engine;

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
                .respond(Ok(Outcome::Reject))
        },);
        assert!(matches!(second, Ok(Outcome::Reject)));
        assert!(requests.recv().await.is_none());
        engine.abort().await;
    }

    #[cfg(feature = "http-inbound")]
    #[tokio::test]
    async fn route_reply_cancels_pending_guest_sniff_before_relay() {
        use plumbd_core::SocketHints;
        use plumbd_engine::{InboundAddress, OutboundSpec, Protocol};
        use std::time::Duration;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };

        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let system = engine
            .create_outbound(OutboundSpec::System {
                hints: SocketHints::default(),
            })
            .unwrap();
        let (handlers, Requests(mut routes)) = channel(types::Transports::Tcp);
        let (_inbound, InboundAddress::Socket(addr)) = engine
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                Protocol::Http { credentials: None },
                handlers,
            )
            .await
            .unwrap()
        else {
            panic!("expected HTTP socket")
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let route = routes.recv().await.unwrap();
        let sniff = route.request.commands;
        assert_eq!(*route.request.state.borrow(), ConnState::Lazy);
        let (reply, rejected) = oneshot::channel();
        assert!(
            sniff
                .send(Command::Sniff {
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
        assert_eq!(*route.request.state.borrow(), ConnState::Lazy);
        let (accept, accepted) = oneshot::channel();
        assert!(sniff.send(Command::Accept(accept)).await.is_ok());
        accepted.await.unwrap().unwrap();
        assert_eq!(*route.request.state.borrow(), ConnState::Established);
        let (reply, result) = oneshot::channel();
        let config = SniffConfig {
            timeout: Duration::from_secs(30),
            ..SniffConfig::default()
        };
        assert!(sniff.send(Command::Sniff { config, reply }).await.is_ok());

        // Wait for the handler to take the sniff command before handing off.
        drop(sniff.reserve().await.unwrap());
        let success = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut response = vec![0; success.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, success);
        let (ctx, _cancel) = Context::root();
        let peer = system.dial_tcp(&ctx, &Endpoint::Ip(origin)).await.unwrap();
        assert!(
            route
                .request
                .reply_tx
                .send(Ok(Outcome::Relay(Peer::Tcp(peer))))
                .is_ok()
        );
        assert!(result.await.is_err());
        assert!(sniff.is_closed());
        let (mut upstream, _) = listener.accept().await.unwrap();
        upstream.write_all(b"banner").await.unwrap();
        let mut banner = [0; 6];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
        engine.abort().await;
    }
}
