//! Each inbound delivers requests on its own stream. Only the native handler
//! borrows the session. The guest owns the reply handle until it responds or
//! abandons the request.

use crate::{
    PolicyState,
    bindings::{
        map_engine_error, session_info_to_wit, sniff_config_from_wit, sniff_info_to_wit, types,
        wit_engine,
    },
};
use plumbd_core::BoxFuture;
use plumbd_engine::{
    EngineError, Forward, Handlers, Outcome, SessionInfo, SniffConfig, SniffInfo, TcpHandler,
    TcpSession, UdpHandler, UdpSession,
};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::sync::{mpsc, oneshot};
use wasmtime::{
    StoreContextMut,
    component::{
        Accessor, Destination, HasSelf, Resource, StreamProducer, StreamResult, VecBuffer,
    },
};

pub(crate) fn channel() -> (Handlers, Requests) {
    // Only queued requests occupy capacity. A callback can start another
    // request on the same inbound while its own decision is pending.
    let (tx, rx) = mpsc::channel(32);
    (Handlers::shared(Arc::new(WasiPolicy { tx })), Requests(rx))
}

struct RouteRequest {
    info: types::SessionInfo,
    request: Request,
}

pub struct Request {
    reply_tx: oneshot::Sender<plumbd_engine::Result<Option<Forward>>>,
    sniff: mpsc::Sender<SniffRequest>,
}

impl Request {
    pub(crate) fn respond(self, result: plumbd_engine::Result<Option<Forward>>) {
        let _ = self.reply_tx.send(result);
    }
}

struct SniffRequest {
    config: SniffConfig,
    reply: oneshot::Sender<plumbd_engine::Result<Option<SniffInfo>>>,
}

struct WasiPolicy {
    tx: mpsc::Sender<RouteRequest>,
}

enum Incoming<'a, 'b> {
    Tcp(&'a mut TcpSession<'b>),
    Udp(&'a mut UdpSession<'b>),
}

impl Incoming<'_, '_> {
    async fn sniff(&mut self, config: &SniffConfig) -> plumbd_engine::Result<Option<SniffInfo>> {
        match self {
            Self::Tcp(session) => {
                session.accept().await?;
                session.sniff(config).await
            }
            Self::Udp(session) => session.sniff(config).await,
        }
    }
}

impl WasiPolicy {
    async fn route(
        &self,
        info: &SessionInfo,
        mut incoming: Incoming<'_, '_>,
    ) -> plumbd_engine::Result<Option<Forward>> {
        let (reply_tx, mut reply_rx) = oneshot::channel();
        let (sniff, mut rx) = mpsc::channel(1);
        self.tx
            .send(RouteRequest {
                info: session_info_to_wit(info),
                request: Request { reply_tx, sniff },
            })
            .await
            .map_err(|_| EngineError::Closed)?;

        // The guest may outlive its route. Borrow the incoming connection only
        // inside this future so cancellation restores any buffered payload.
        let inspect = async {
            while let Some(SniffRequest { config, mut reply }) = rx.recv().await {
                tokio::select! {
                    () = reply.closed() => {},
                    value = incoming.sniff(&config) => { let _ = reply.send(value); }
                }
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
                Some(forward) => forward.handle_tcp(session).await,
                None => Ok(Outcome::Reject),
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
                Some(forward) => forward.handle_udp(session).await,
                None => Ok(Outcome::Reject),
            }
        })
    }
}

pub(crate) struct Requests(mpsc::Receiver<RouteRequest>);

impl StreamProducer<PolicyState> for Requests {
    type Item = wit_engine::RouteRequest;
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
                Poll::Ready(Some(RouteRequest { info, request })) => {
                    if request.reply_tx.is_closed() {
                        continue;
                    }
                    let request = store.data_mut().table.push(request)?;
                    dst.set_buffer(vec![wit_engine::RouteRequest { info, request }].into());
                    return Poll::Ready(Ok(StreamResult::Completed));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(StreamResult::Dropped)),
                Poll::Pending if finish => return Poll::Ready(Ok(StreamResult::Cancelled)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl wit_engine::HostIncoming for PolicyState {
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
        let tx =
            accessor.with(|mut store| store.get().table.get(&request).map(|r| r.sniff.clone()))?;
        tx.closed().await;
        Ok(())
    }

    async fn sniff(
        accessor: &Accessor<PolicyState, Self>,
        request: Resource<Request>,
        config: types::SniffConfig,
    ) -> Result<Option<types::SniffInfo>, types::EngineError> {
        let config = sniff_config_from_wit(config);
        let tx = accessor
            .with(|mut store| store.get().table.get(&request).map(|r| r.sniff.clone()))
            .map_err(|_| types::EngineError::Closed("route finished".into()))?;
        let (reply, result) = oneshot::channel();
        tx.send(SniffRequest { config, reply })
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
        let (handlers, Requests(mut requests)) = channel();
        let (ctx, _cancel) = Context::root();
        let (_peer, io) = tokio::io::duplex(1);
        let source = "192.0.2.1:4321".parse().unwrap();
        let target = Endpoint::Ip("192.0.2.2:1080".parse().unwrap());
        let mut incoming = IncomingTcp::accepted(source, target, Box::pin(io));

        let (first, ()) = tokio::join!(
            engine.handle_tcp(&ctx, handlers.clone(), &mut incoming),
            async { drop(requests.recv().await.unwrap()) },
        );
        assert!(matches!(first, Err(EngineError::Closed)));

        let (second, ()) = tokio::join!(engine.handle_tcp(&ctx, handlers, &mut incoming), async {
            requests.recv().await.unwrap().request.respond(Ok(None))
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
        let (handlers, Requests(mut routes)) = channel();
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
        let sniff = route.request.sniff;
        let (reply, result) = oneshot::channel();
        let config = SniffConfig {
            timeout: Duration::from_secs(30),
            ..SniffConfig::default()
        };
        assert!(sniff.send(SniffRequest { config, reply }).await.is_ok());

        // The success reply proves the guest's sniff is active. The client
        // sends no payload, so only completing the route can release it.
        let success = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut response = vec![0; success.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, success);
        assert!(
            route
                .request
                .reply_tx
                .send(Ok(Some(Forward::new(system))))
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
