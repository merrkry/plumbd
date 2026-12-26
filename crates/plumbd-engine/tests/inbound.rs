#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert expected results"
)]

use plumbd_core::{
    BoxFuture, Context, DefaultPlatformHost, Endpoint, IncomingTcp, TcpConn, UdpConn, UdpFlow,
};
use plumbd_engine::{
    Engine, EngineEvent, Handlers, Outcome, Result, Server, SessionDecision, SessionEnd,
    TcpHandler, TcpSession, Transports, UdpHandler, UdpSession,
};
use plumbd_engine::{Protocol, StreamInput};
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
#[cfg(all(feature = "http-inbound", feature = "socks5-inbound"))]
use tokio::net::{TcpListener, TcpStream};

struct Reject;

impl TcpHandler for Reject {
    fn handle_tcp<'a>(&'a self, _: TcpSession<'a>) -> BoxFuture<'a, Result<Outcome<TcpConn>>> {
        Box::pin(async { Ok(Outcome::Reject) })
    }
}
impl UdpHandler for Reject {
    fn handle_udp<'a>(&'a self, _: UdpSession<'a>) -> BoxFuture<'a, Result<Outcome<UdpConn>>> {
        Box::pin(async { Ok(Outcome::Reject) })
    }
}

fn peer() -> SocketAddr {
    "192.0.2.1:4321".parse().unwrap()
}
fn local() -> SocketAddr {
    "192.0.2.2:1080".parse().unwrap()
}

#[tokio::test]
async fn direct_calls_borrow_inputs_and_report_no_listener() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let handler = engine
        .create_handler(Handlers::shared(Arc::new(Reject)))
        .unwrap();
    let mut events = engine.subscribe_events();
    let (ctx, _cancel) = Context::root();
    let (mut client, stream) = duplex(1);
    let mut incoming = IncomingTcp::accepted(Some(peer()), Endpoint::Ip(local()), Box::pin(stream));
    let outcome = engine
        .handle_tcp(&ctx, handler.clone(), &mut incoming)
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Reject));
    let mut stream = incoming.into_datapath(&ctx).await.unwrap();
    client.write_u8(42).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 42);
    let (mut sender, mut flow) = UdpFlow::pair(1024);
    let outcome = engine
        .handle_udp(
            &ctx,
            handler.clone(),
            Some(peer()),
            Endpoint::Ip(local()),
            &mut flow,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Reject));
    sender.send("still open".into()).await.unwrap();
    assert_eq!(flow.recv().await.unwrap(), "still open");
    for _ in 0..2 {
        let EngineEvent::SessionOpened(open) = events.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(open.origin, None);
        assert_eq!(open.source, Some(peer()));
        assert_eq!(open.destination, Endpoint::Ip(local()));
        let EngineEvent::SessionDecided(decided) = events.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(decided.id, open.id);
        assert_eq!(decided.decision, Some(SessionDecision::Reject));
        let EngineEvent::SessionClosed(closed) = events.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(closed.id, open.id);
        assert_eq!(closed.end, Some(SessionEnd::Returned));
        assert!(closed.elapsed_us >= closed.decision_us.unwrap());
    }
    let stats = engine.metrics();
    assert_eq!(
        (stats.opened, stats.reject, stats.returned, stats.active),
        (2, 2, 2, 0)
    );
    handler.drain(None).await;
    assert!(matches!(
        engine
            .handle_udp(
                &ctx,
                handler,
                Some(peer()),
                Endpoint::Ip(local()),
                &mut flow
            )
            .await,
        Err(plumbd_engine::EngineError::Closed)
    ));
    assert!(matches!(
        events.try_recv(),
        Ok(EngineEvent::SessionOpened(_))
    ));
    let EngineEvent::SessionClosed(failure) = events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(failure.decision, None);
    assert_eq!(failure.stage, plumbd_engine::SessionStage::Deciding);
    assert_eq!(failure.end, Some(SessionEnd::Closed));
    assert_eq!(engine.metrics().failed, 1);
}

#[tokio::test]
async fn lazy_tcp_reset_reports_establishment_and_the_rewritten_target() {
    use plumbd_core::{ConnMeta, CoreError, TcpOperation, TcpSide};
    use std::io::ErrorKind;

    struct Reset;
    impl TcpHandler for Reset {
        fn handle_tcp<'a>(&'a self, _: TcpSession<'a>) -> BoxFuture<'a, Result<Outcome<TcpConn>>> {
            Box::pin(async {
                let conn = TcpConn::lazy(ConnMeta::default(), |_, _| {
                    Box::pin(async { Err(CoreError::Io(ErrorKind::ConnectionReset.into())) })
                });
                Ok(Outcome::Relay(conn.with_target(Endpoint::Ip(peer()))))
            })
        }
    }

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let mut events = engine.subscribe_events();
    let server = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(local()),
            transports: Transports::Tcp,
            udp_idle_timeout: None,
        },
        Handlers::Tcp(Arc::new(Reset)),
    )
    .unwrap();
    let (_client, stream) = duplex(1);
    engine
        .serve_stream(
            &Context::root().0,
            &server,
            StreamInput::new(Box::pin(stream)),
        )
        .await
        .unwrap();
    assert!(matches!(
        events.try_recv(),
        Ok(EngineEvent::SessionOpened(_))
    ));
    assert!(matches!(
        events.try_recv(),
        Ok(EngineEvent::SessionDecided(_))
    ));
    let EngineEvent::SessionClosed(closed) = events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(closed.destination, Endpoint::Ip(local()));
    assert_eq!(closed.target, Some(Endpoint::Ip(peer())));
    assert_eq!(closed.stage, plumbd_engine::SessionStage::Establishing);
    assert_eq!(
        closed.end,
        Some(SessionEnd::TcpRelayError {
            side: TcpSide::Upstream,
            operation: TcpOperation::Establish,
            kind: ErrorKind::ConnectionReset,
        })
    );
    assert_eq!(engine.metrics().failed, 1);
}

#[cfg(feature = "socks5-inbound")]
fn socks() -> Server {
    Server::new(
        Protocol::Socks5 {
            credentials: None,
            udp_idle_timeout: None,
        },
        Handlers::shared(Arc::new(Reject)),
    )
    .unwrap()
}

#[cfg(feature = "socks5-inbound")]
const CONNECT: &[u8] = &[5, 1, 0, 1, 192, 0, 2, 3, 0, 80];

#[cfg(feature = "socks5-inbound")]
#[tokio::test]
async fn cancel_socks_during_partial_read_and_blocked_write() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let server = socks();
    for greeting in [&[5][..], &[5, 1, 0]] {
        let (ctx, cancel) = Context::root();
        let (mut client, stream) = duplex(1);
        let mut serving =
            std::pin::pin!(engine.serve_stream(&ctx, &server, StreamInput::new(Box::pin(stream))));
        // A single poll consumes the queued byte, then blocks on the next
        // read or on writing the second byte of the method selection.
        for byte in greeting {
            client.write_u8(*byte).await.unwrap();
            tokio::select! {
                biased;
                result = &mut serving => panic!("premature exit: {result:?}"),
                () = std::future::ready(()) => {}
            }
        }
        cancel.cancel();
        assert!(matches!(
            serving.await,
            Err(plumbd_engine::EngineError::Core(
                plumbd_core::CoreError::Cancelled(_)
            ))
        ));
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        if greeting.len() == 1 {
            assert!(reply.is_empty())
        } else {
            assert_eq!(reply, [5]);
        }
    }
    assert!(engine.sessions().is_empty());
    assert_eq!(engine.resource_count(), 0);
    engine.drain(None).await;
}

#[cfg(feature = "socks5-inbound")]
#[tokio::test]
async fn memory_socks_without_addresses_has_no_source_and_replies_with_unspecified_bind() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let mut events = engine.subscribe_events();
    let (ctx, _cancel) = Context::root();
    let (mut client, stream) = duplex(64);
    client.write_all(&[5, 1, 0]).await.unwrap();
    client.write_all(CONNECT).await.unwrap();
    engine
        .serve_stream(&ctx, &socks(), StreamInput::new(Box::pin(stream)))
        .await
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
    let EngineEvent::SessionOpened(open) = events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(open.source, None);
    assert_eq!(
        open.destination,
        Endpoint::Ip("192.0.2.3:80".parse().unwrap())
    );
}

#[cfg(feature = "socks5-inbound")]
#[tokio::test]
async fn memory_socks_uses_transport_addresses_and_requires_an_explicit_udp_source() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let mut events = engine.subscribe_events();
    let (ctx, _cancel) = Context::root();
    let server = socks();
    for (command, expected) in [(1, 2), (3, 7)] {
        let (mut client, stream) = duplex(1);
        let mut input = StreamInput::new(Box::pin(stream));
        input.peer = Some(peer());
        input.local = Some(local());
        let client_io = async {
            client.write_all(&[5, 1, 0]).await.unwrap();
            assert_eq!(client.read_u16().await.unwrap(), 0x0500);
            let mut request = CONNECT.to_vec();
            request[1] = command;
            client.write_all(&request).await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, [5, expected, 0, 1, 192, 0, 2, 2, 4, 56]);
        };
        let (result, ()) = tokio::join!(engine.serve_stream(&ctx, &server, input), client_io);
        result.unwrap();
    }
    let EngineEvent::SessionOpened(open) = events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(open.source, Some(peer()));
    assert_eq!(
        open.destination,
        Endpoint::Ip("192.0.2.3:80".parse().unwrap())
    );
    assert_eq!(open.origin, None);
    let EngineEvent::SessionDecided(decided) = events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(decided.id, open.id);
    assert_eq!(decided.decision, Some(SessionDecision::Reject));
    let EngineEvent::SessionClosed(closed) = events.try_recv().unwrap() else {
        panic!()
    };
    assert_eq!(closed.id, open.id);
    assert_eq!(closed.end, Some(SessionEnd::Completed));
    assert!(closed.elapsed_us >= closed.decision_us.unwrap());
    assert!(events.is_empty());
}

#[cfg(all(feature = "http-inbound", feature = "socks5-inbound"))]
#[tokio::test]
async fn switch_protocol_on_bound_port_mid_handshake() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let tcp = engine
        .system()
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let addr = tcp.local_addr();
    assert!(engine.system().bind_tcp(addr).is_err());
    let inbound = tcp.into_inbound().unwrap();
    assert_eq!(inbound.local_addr().unwrap(), addr);
    assert_eq!(
        TcpStream::connect(addr).await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    assert!(TcpListener::bind(addr).await.is_err());
    let incompatible = Server::new(
        Protocol::Raw {
            destination: Endpoint::Ip(local()),
            transports: Transports::Udp,
            udp_idle_timeout: None,
        },
        Handlers::Udp(Arc::new(Reject)),
    )
    .unwrap();
    assert!(inbound.serve(incompatible.clone()).is_err());
    assert_eq!(
        TcpStream::connect(addr).await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    inbound.serve(socks()).unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(client.read_u16().await.unwrap(), 0x0500);
    inbound
        .serve(
            Server::new(
                Protocol::Http { credentials: None },
                Handlers::Tcp(Arc::new(Reject)),
            )
            .unwrap(),
        )
        .unwrap();
    assert!(inbound.serve(incompatible).is_err());
    let mut next = TcpStream::connect(addr).await.unwrap();
    next.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut reply = String::new();
    next.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 403"));
    client.write_all(CONNECT).await.unwrap();
    assert_eq!(client.read_u16().await.unwrap(), 0x0502);
    inbound.drain(None).await;
    assert!(inbound.serve(socks()).is_err());
    let rebound = engine.system().bind_tcp(addr).unwrap();
    assert!(engine.system().bind_tcp(addr).is_err());
    drop(rebound);
    let _rebound = TcpListener::bind(addr).await.unwrap();
}

#[tokio::test]
async fn memory_dns_selects_a_handler_per_datagram_and_preserves_peer_addresses() {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RecordType},
        serialize::binary::{BinDecodable, BinEncodable},
    };
    use plumbd_dns::{DnsHandler, DnsHandlerResult};
    use plumbd_engine::{DatagramSocket, DnsTarget};
    use std::{
        io,
        task::{Context as TaskContext, Poll, ready},
    };
    use tokio::{io::ReadBuf, sync::mpsc};

    type Packet = (SocketAddr, Vec<u8>);
    struct MemorySocket {
        requests: parking_lot::Mutex<mpsc::UnboundedReceiver<Packet>>,
        replies: mpsc::UnboundedSender<Packet>,
    }
    impl DatagramSocket for MemorySocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(local())
        }
        fn poll_recv_from(
            &self,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<SocketAddr>> {
            let (source, packet) = ready!(self.requests.lock().poll_recv(cx)).unwrap();
            buf.put_slice(&packet);
            Poll::Ready(Ok(source))
        }
        fn try_send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
            self.replies.send((peer, data.to_vec())).unwrap();
            Ok(data.len())
        }
        fn poll_send_to(
            &self,
            _: &mut TaskContext<'_>,
            data: &[u8],
            peer: SocketAddr,
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(self.try_send_to(data, peer))
        }
    }

    struct Answer(ResponseCode);
    impl DnsHandler for Answer {
        fn handle<'a>(
            &'a self,
            _: &'a Context,
            query: Message,
        ) -> BoxFuture<'a, plumbd_dns::Result<DnsHandlerResult>> {
            Box::pin(async move {
                let mut reply = Message::error_msg(0, OpCode::Query, self.0);
                reply.queries = query.queries;
                Ok(DnsHandlerResult::Reply(reply))
            })
        }
    }

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (tx, requests) = mpsc::unbounded_channel();
    let (replies, mut rx) = mpsc::unbounded_channel();
    let socket = Arc::new(MemorySocket {
        requests: parking_lot::Mutex::new(requests),
        replies,
    });
    let inbound = engine.bind_datagrams(socket).unwrap();
    assert_eq!(inbound.local_addr().unwrap(), local());
    let mut query = Message::new(42, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_utf8("example.org.").unwrap(),
        RecordType::A,
    ));
    for code in [ResponseCode::Refused, ResponseCode::NXDomain] {
        let target = DnsTarget::Handler(engine.create_dns_handler(Arc::new(Answer(code))).unwrap());
        inbound
            .serve(Server::dns(Transports::Udp, target).unwrap())
            .unwrap();
        tx.send((peer(), query.to_bytes().unwrap())).unwrap();
        let (to, bytes) = rx.recv().await.unwrap();
        assert_eq!(to, peer());
        let reply = Message::from_bytes(&bytes).unwrap();
        assert_eq!(reply.metadata.id, 42);
        assert_eq!(reply.metadata.response_code, code);
    }
    inbound.drain(None).await;
    assert!(tx.is_closed());
    assert_eq!(engine.resource_count(), 0);
}

#[cfg(feature = "socks5-inbound")]
#[tokio::test]
async fn drain_interrupts_a_pending_socks_udp_endpoint_request() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let server = socks();
    let (ctx, _cancel) = Context::root();
    let (mut client, stream) = duplex(32);
    let mut input = StreamInput::new(Box::pin(stream));
    input.peer = Some(peer());
    input.local = Some(local());
    let (started, binding) = tokio::sync::oneshot::channel();
    input.bind_udp = Some(Box::new(move |addr| {
        Box::pin(async move {
            assert_eq!(addr, SocketAddr::new(local().ip(), 0));
            started.send(()).unwrap();
            std::future::pending().await
        })
    }));
    client
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let (result, outcome) = tokio::join!(engine.serve_stream(&ctx, &server, input), async {
        binding.await.unwrap();
        engine.drain(None).await
    });
    result.unwrap();
    assert_eq!(outcome, plumbd_core::ShutdownOutcome::Drained);
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, [5, 0]);
}
