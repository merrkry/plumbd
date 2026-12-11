#![cfg(all(
    feature = "http-inbound",
    feature = "http-outbound",
    feature = "socks5-inbound",
    feature = "socks5-outbound"
))]
#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert expected results with unwrap"
)]

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
    serialize::binary::{BinDecodable, BinEncodable},
};
use plumbd_core::{
    BoxFuture, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome, SocketHints,
};
use plumbd_dns::{DnsHandler, DnsHandlerResult, Responder, server::listener};
use plumbd_engine::{
    Credentials, DnsConfig, DnsResolverSpec, DnsUpstream, Engine, EngineError, InboundAddress,
    InboundSpec, OutboundSpec, OutboundTarget, Policy, ResourceId, RouteDecision, SessionInfo,
    SniffConfig, SniffProtocol,
};
use plumbd_proto::tls;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn spawn_tcp_tagged_echo(tag: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut out = Vec::with_capacity(tag.len() + n);
                    out.extend_from_slice(tag);
                    out.extend_from_slice(&buf[..n]);
                    if stream.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_udp_tagged_echo(tag: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let mut out = Vec::with_capacity(tag.len() + n);
            out.extend_from_slice(tag);
            out.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&out, peer).await;
        }
    });
    (addr, task)
}

fn test_cert_pair(host: &str) -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
    (
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    )
}

#[tokio::test]
async fn chained_http_and_socks5_inbounds_and_outbounds_with_auth_and_drain() {
    let (tcp_echo, tcp_task) = spawn_tcp_tagged_echo(b"TCP:").await;
    let (udp_echo, udp_task) = spawn_udp_tagged_echo(b"UDP:").await;

    struct RouteTo(parking_lot::Mutex<Option<OutboundTarget>>);
    impl Policy for RouteTo {
        fn route<'a>(
            &'a self,
            _ctx: &'a Context,
            _info: SessionInfo,
        ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
            let target = *self.0.lock();
            Box::pin(async move {
                Ok(match target {
                    Some(outbound) => RouteDecision::forward(outbound),
                    None => RouteDecision::Reject,
                })
            })
        }
    }

    // Backend engine exposing authenticated HTTP CONNECT and SOCKS5 servers.
    let backend_policy = Arc::new(RouteTo(parking_lot::Mutex::new(None)));
    let backend = Arc::new(Engine::new(
        backend_policy.clone(),
        Arc::new(DefaultPlatformHost),
    ));
    let backend_sys = backend
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    *backend_policy.0.lock() = Some(OutboundTarget::Direct(backend_sys));

    let http_creds = Credentials {
        username: "http-u".into(),
        password: "http-p".into(),
    };
    let socks_creds = Credentials {
        username: "socks-u".into(),
        password: "socks-p".into(),
    };

    let (_, InboundAddress::Socket(http_server_addr)) = backend
        .create_inbound(InboundSpec::Http {
            listen: "127.0.0.1:0".parse().unwrap(),
            credentials: Some(http_creds.clone()),
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };
    let (_, InboundAddress::Socket(socks_server_addr)) = backend
        .create_inbound(InboundSpec::Socks5 {
            listen: "127.0.0.1:0".parse().unwrap(),
            credentials: Some(socks_creds.clone()),
            udp_idle_timeout: Some(Duration::from_secs(30)),
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    // Frontend engine chaining:
    // - TCP traffic: Frontend SOCKS5 inbound -> SOCKS5 outbound -> HTTP outbound -> System -> backend HTTP -> backend SOCKS5 -> echo!
    // - UDP traffic: Frontend Direct UDP inbound -> SOCKS5 outbound -> System -> backend SOCKS5 -> echo!
    struct FrontendPolicy {
        tcp_out: parking_lot::Mutex<Option<OutboundTarget>>,
        udp_out: parking_lot::Mutex<Option<OutboundTarget>>,
    }
    impl Policy for FrontendPolicy {
        fn route<'a>(
            &'a self,
            _ctx: &'a Context,
            info: SessionInfo,
        ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
            let out = match info.protocol {
                plumbd_core::TransportProtocol::Tcp => *self.tcp_out.lock(),
                plumbd_core::TransportProtocol::Udp => *self.udp_out.lock(),
            };
            Box::pin(async move {
                Ok(match out {
                    Some(outbound) => RouteDecision::forward(outbound),
                    None => RouteDecision::Reject,
                })
            })
        }
    }

    let front_policy = Arc::new(FrontendPolicy {
        tcp_out: parking_lot::Mutex::new(None),
        udp_out: parking_lot::Mutex::new(None),
    });
    let front = Arc::new(Engine::new(
        front_policy.clone(),
        Arc::new(DefaultPlatformHost),
    ));
    let front_sys = front
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let http_out = front
        .create_outbound(OutboundSpec::Http {
            server: Endpoint::Ip(http_server_addr),
            credentials: Some(http_creds),
            carrier: front_sys,
        })
        .unwrap();
    let chained_socks_out = front
        .create_outbound(OutboundSpec::Socks5 {
            server: Endpoint::Ip(socks_server_addr),
            credentials: Some(socks_creds.clone()),
            carrier: http_out,
        })
        .unwrap();
    let direct_socks_out = front
        .create_outbound(OutboundSpec::Socks5 {
            server: Endpoint::Ip(socks_server_addr),
            credentials: Some(socks_creds),
            carrier: front_sys,
        })
        .unwrap();
    *front_policy.tcp_out.lock() = Some(OutboundTarget::Direct(chained_socks_out));
    *front_policy.udp_out.lock() = Some(OutboundTarget::Direct(direct_socks_out));

    // Dependency protection: cannot close http_out while chained_socks_out depends on it.
    let err = front
        .drain_resource(ResourceId::from(http_out), Some(Duration::from_secs(1)))
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::HasDependents(1)));

    let (_, InboundAddress::Socket(front_http_addr)) = front
        .create_inbound(InboundSpec::Http {
            listen: "127.0.0.1:0".parse().unwrap(),
            credentials: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };
    let (_, InboundAddress::Socket(front_udp_addr)) = front
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip(udp_echo),
            udp: true,
            udp_idle_timeout: Some(Duration::from_secs(30)),
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    // 1. TCP through front HTTP -> chained SOCKS5 -> HTTP -> backend HTTP -> backend SOCKS5 -> echo!
    let mut client = TcpStream::connect(front_http_addr).await.unwrap();
    let req = format!("CONNECT {tcp_echo} HTTP/1.1\r\nHost: {tcp_echo}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 256];
    let n = client.read(&mut resp_buf).await.unwrap();
    assert!(std::str::from_utf8(&resp_buf[..n]).unwrap().contains("200"));
    client.write_all(b"chained-ok").await.unwrap();
    let mut echo_buf = [0u8; 64];
    let n = client.read(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf[..n], b"TCP:chained-ok");
    drop(client);

    // 2. UDP through front Direct UDP -> SOCKS5 UDP ASSOCIATE -> backend SOCKS5 -> echo!
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_client
        .send_to(b"dgram-ok", front_udp_addr)
        .await
        .unwrap();
    let mut dgram_buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp_client.recv_from(&mut dgram_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&dgram_buf[..n], b"UDP:dgram-ok");

    assert_eq!(
        front.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(
        backend.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(front.resource_count(), 0);
    assert_eq!(backend.resource_count(), 0);

    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn sniff_routes_tls_and_quic_sessions_by_sni_with_lossless_replay() {
    let (cert_pem, key_pem) = test_cert_pair("sniff.internal");

    // 1. TLS echo server
    let server_tls = Arc::new(tls::server_config(&cert_pem, &key_pem, Vec::new()).unwrap());
    let tls_acceptor = TlsAcceptor::from(server_tls);
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_target = tls_listener.local_addr().unwrap();
    let tls_server_task = tokio::spawn(async move {
        if let Ok((stream, _)) = tls_listener.accept().await
            && let Ok(mut tls_stream) = tls_acceptor.accept(stream).await
        {
            let mut buf = [0u8; 64];
            if let Ok(n) = tls_stream.read(&mut buf).await {
                let _ = tls_stream.write_all(&buf[..n]).await;
                let _ = tls_stream.shutdown().await;
            }
        }
    });

    // 2. QUIC echo server
    let mut quic_tls =
        tls::server_config(&cert_pem, &key_pem, vec![b"test-quic".to_vec()]).unwrap();
    quic_tls.max_early_data_size = 0;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(quic_tls).unwrap();
    let quic_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let quic_ep = quinn::Endpoint::server(quic_server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let quic_target = quic_ep.local_addr().unwrap();
    let quic_server_task = tokio::spawn(async move {
        if let Some(incoming) = quic_ep.accept().await
            && let Ok(conn) = incoming.await
            && let Ok((mut send, mut recv)) = conn.accept_bi().await
        {
            let data = recv.read_to_end(1024).await.unwrap();
            let _ = send.write_all(&data).await;
            let _ = send.finish();
            let _ = conn.closed().await;
        }
    });

    // Policy awaits `engine.sniff_session` on demand and rewrites the dummy destination
    // to the real TLS/QUIC backend!
    struct SniffRouter {
        engine: parking_lot::Mutex<Option<std::sync::Weak<Engine>>>,
        outbound: parking_lot::Mutex<Option<OutboundTarget>>,
        tls_target: SocketAddr,
        quic_target: SocketAddr,
    }
    impl Policy for SniffRouter {
        fn route<'a>(
            &'a self,
            ctx: &'a Context,
            info: SessionInfo,
        ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
            let engine = self.engine.lock().as_ref().and_then(|w| w.upgrade());
            let outbound = *self.outbound.lock();
            let tls_target = self.tls_target;
            let quic_target = self.quic_target;
            Box::pin(async move {
                let (Some(engine), Some(outbound)) = (engine, outbound) else {
                    return Ok(RouteDecision::Reject);
                };
                let sniffed = engine
                    .sniff_session(ctx, info.id, SniffConfig::default())
                    .await?;
                match sniffed {
                    Some(ref s)
                        if s.protocol == SniffProtocol::Tls
                            && s.domain.as_deref() == Some("sniff.internal") =>
                    {
                        Ok(RouteDecision::Forward {
                            outbound,
                            destination: Some(Endpoint::Ip(tls_target)),
                        })
                    }
                    Some(ref s)
                        if s.protocol == SniffProtocol::Quic
                            && s.domain.as_deref() == Some("sniff.internal") =>
                    {
                        Ok(RouteDecision::Forward {
                            outbound,
                            destination: Some(Endpoint::Ip(quic_target)),
                        })
                    }
                    _ => Ok(RouteDecision::Reject),
                }
            })
        }
    }

    let policy = Arc::new(SniffRouter {
        engine: parking_lot::Mutex::new(None),
        outbound: parking_lot::Mutex::new(None),
        tls_target,
        quic_target,
    });
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));
    *policy.engine.lock() = Some(Arc::downgrade(&engine));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    *policy.outbound.lock() = Some(OutboundTarget::Direct(sys_out));

    // Direct TCP+UDP inbound pointing to unreachable dummy port 9; only sniffed SNI routes cleanly!
    let (_, InboundAddress::Socket(inbound_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
            udp: true,
            udp_idle_timeout: Some(Duration::from_secs(10)),
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    // Test 1: TLS over Direct inbound
    let client_tls = Arc::new(tls::client_config(Some(&cert_pem), Vec::new()).unwrap());
    let connector = TlsConnector::from(client_tls);
    let tcp = TcpStream::connect(inbound_addr).await.unwrap();
    let sni = tls::server_name(Some("sniff.internal"), &Endpoint::Ip(inbound_addr)).unwrap();
    let mut tls_client = connector.connect(sni, tcp).await.unwrap();
    tls_client.write_all(b"tls-hello").await.unwrap();
    let mut buf = [0u8; 32];
    let n = tls_client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"tls-hello");
    drop(tls_client);

    // Test 2: QUIC over Direct UDP inbound
    let quic_client_tls = tls::client_config(Some(&cert_pem), vec![b"test-quic".to_vec()]).unwrap();
    let quic_client_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(quic_client_tls).unwrap();
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client_crypto)));
    let conn = client_ep
        .connect(inbound_addr, "sniff.internal")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"quic-hello").await.unwrap();
    send.finish().unwrap();
    let reply = recv.read_to_end(1024).await.unwrap();
    assert_eq!(reply, b"quic-hello");
    conn.close(0u32.into(), b"done");
    client_ep.wait_idle().await;

    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    tls_server_task.abort();
    quic_server_task.abort();
}

#[tokio::test]
async fn dns_resolver_inbound_and_system_outbound_domain_resolution_drain_in_order() {
    let (echo_addr, echo_task) = spawn_tcp_tagged_echo(b"DNS:").await;

    // Upstream authoritative test DNS server resolving `app.local.` -> 127.0.0.1.
    struct TestAuthoritative;
    impl DnsHandler for TestAuthoritative {
        fn handle<'a>(
            &'a self,
            _ctx: &'a Context,
            query: Message,
        ) -> BoxFuture<'a, plumbd_dns::Result<DnsHandlerResult>> {
            Box::pin(async move {
                let q = &query.queries[0];
                let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
                reply.metadata.recursion_desired = query.metadata.recursion_desired;
                reply.metadata.recursion_available = true;
                reply.add_query(q.clone());
                if q.query_type() == RecordType::A {
                    reply.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                Ok(DnsHandlerResult::Reply(reply))
            })
        }
    }

    let (root, root_cancel) = Context::root();
    let auth_graceful = plumbd_core::Graceful::new(&root);
    let upstream_dns_addr = listener::spawn(
        "127.0.0.1:0".parse().unwrap(),
        true,
        true,
        auth_graceful.clone(),
        Arc::new(Responder::new(Arc::new(TestAuthoritative))),
    )
    .await
    .unwrap();

    struct ForwardPolicy(parking_lot::Mutex<Option<OutboundTarget>>);
    impl Policy for ForwardPolicy {
        fn route<'a>(
            &'a self,
            _ctx: &'a Context,
            _info: SessionInfo,
        ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
            let out = *self.0.lock();
            Box::pin(async move {
                Ok(match out {
                    Some(outbound) => RouteDecision::forward(outbound),
                    None => RouteDecision::Reject,
                })
            })
        }
    }

    let policy = Arc::new(ForwardPolicy(parking_lot::Mutex::new(None)));
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));

    // Acyclic chain: bootstrap System -> TCP-muxed DnsResolver -> Resolve(resolver + bootstrap_sys) + Dns inbound.
    let bootstrap_sys = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let resolver = engine
        .create_dns_resolver(DnsResolverSpec {
            config: DnsConfig::new(DnsUpstream::Tcp {
                server: Endpoint::Ip(upstream_dns_addr),
            }),
            carrier: bootstrap_sys,
        })
        .unwrap();
    let app_resolve = engine
        .create_outbound(OutboundSpec::Resolve {
            resolver,
            carrier: bootstrap_sys,
        })
        .unwrap();
    *policy.0.lock() = Some(OutboundTarget::Direct(app_resolve));

    let (_, InboundAddress::Socket(dns_listen_addr)) = engine
        .create_inbound(InboundSpec::Dns {
            listen: "127.0.0.1:0".parse().unwrap(),
            udp: true,
            tcp: true,
            resolver,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    // Dependency guard: resolver has 2 dependents (`app_sys` + `Dns` inbound).
    let err = engine
        .drain_resource(ResourceId::from(resolver), Some(Duration::from_secs(1)))
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::HasDependents(2)));

    // 1. Direct `Engine::resolve_ips` works.
    let ips = engine
        .resolve_ips(&root, resolver, "app.local")
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    // 2. Standalone DNS inbound answers UDP queries cleanly.
    let mut query = Message::new(0x4242, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    let mut name = Name::from_utf8("app.local").unwrap();
    name.set_fqdn(true);
    query.add_query(Query::query(name, RecordType::A));
    let wire = query.to_bytes().unwrap();

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_udp.send_to(&wire, dns_listen_addr).await.unwrap();
    let mut resp_buf = [0u8; 512];
    let (n, _) = client_udp.recv_from(&mut resp_buf).await.unwrap();
    let resp = Message::from_bytes(&resp_buf[..n]).unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(resp.answers.len(), 1);

    // 3. `SystemOutbound` with custom `DnsResolverId` resolves domain target + dials TCP!
    let (_, InboundAddress::Socket(direct_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Domain {
                host: "app.local".into(),
                port: echo_addr.port(),
            },
            udp: false,
            udp_idle_timeout: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    let mut tcp = TcpStream::connect(direct_addr).await.unwrap();
    tcp.write_all(b"via-custom-dns").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"DNS:via-custom-dns");
    drop(tcp);

    // 3b. Bare `SystemOutbound` must reject domain targets with InvalidTarget
    //     (no implicit OS lookup_host fallback).
    let err = engine
        .dial_tcp_via(
            &root,
            OutboundTarget::Direct(bootstrap_sys),
            &Endpoint::Domain {
                host: "app.local".into(),
                port: echo_addr.port(),
            },
        )
        .await
        .err()
        .expect("SystemOutbound must reject domain target");
    assert!(
        matches!(
            err,
            EngineError::Core(plumbd_core::CoreError::InvalidTarget(_))
        ),
        "unexpected error: {err:?}"
    );

    // 3c. Construction-time carrier validation: domain DNS upstream over bare
    //     IP-only System outbound must fail immediately at creation.
    let bad_dns = engine
        .create_dns_resolver(DnsResolverSpec {
            config: DnsConfig::new(DnsUpstream::Tcp {
                server: Endpoint::domain("dns.invalid", 53),
            }),
            carrier: bootstrap_sys,
        })
        .unwrap_err();
    assert!(
        matches!(
            bad_dns,
            EngineError::Core(plumbd_core::CoreError::InvalidTarget(_))
        ),
        "expected InvalidTarget for domain DNS upstream over IP-only System, got {bad_dns:?}"
    );

    // 4. Full graceful drain tears down Dns inbound -> app_resolve -> TCP-muxed DnsResolver -> bootstrap_sys cleanly!
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(engine.resource_count(), 0);

    root_cancel.cancel();
    auth_graceful.abort().await;
    echo_task.abort();
}

#[tokio::test]
async fn cancelled_sniff_session_preserves_stream_for_forwarding() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut sock, _) = echo_listener.accept().await.unwrap();
        let mut received = Vec::new();
        sock.read_to_end(&mut received).await.unwrap();
        sock.write_all(&received).await.unwrap();
        let _ = sock.shutdown().await;
    });

    let (sniff_cancelled_tx, sniff_cancelled_rx) = tokio::sync::oneshot::channel();
    struct CancelSniffPolicy {
        engine: parking_lot::Mutex<Option<std::sync::Weak<Engine>>>,
        outbound: parking_lot::Mutex<Option<OutboundTarget>>,
        sniff_cancelled: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        target: SocketAddr,
    }
    impl Policy for CancelSniffPolicy {
        fn route<'a>(
            &'a self,
            ctx: &'a Context,
            info: SessionInfo,
        ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
            let engine = self.engine.lock().as_ref().and_then(|w| w.upgrade());
            let outbound = *self.outbound.lock();
            let sniff_cancelled = self.sniff_cancelled.lock().take();
            let target = self.target;
            Box::pin(async move {
                let (Some(engine), Some(outbound)) = (engine, outbound) else {
                    return Ok(RouteDecision::Reject);
                };
                // Poll `sniff_session` until it acquires the transport lock and parks
                // awaiting more HTTP header bytes, then drop it mid-flight without
                // relying on a fixed sleep.
                {
                    let mut sniff_fut = std::pin::pin!(engine.sniff_session(
                        ctx,
                        info.id,
                        SniffConfig {
                            timeout: Duration::from_secs(10),
                            ..SniffConfig::default()
                        },
                    ));
                    tokio::select! {
                        biased;
                        res = &mut sniff_fut => {
                            panic!("incomplete HTTP sniff should remain pending, got {res:?}");
                        }
                        _ = tokio::task::yield_now() => {}
                    }
                }
                if let Some(tx) = sniff_cancelled {
                    let _ = tx.send(());
                }
                Ok(RouteDecision::Forward {
                    outbound,
                    destination: Some(Endpoint::Ip(target)),
                })
            })
        }
    }

    let policy = Arc::new(CancelSniffPolicy {
        engine: parking_lot::Mutex::new(None),
        outbound: parking_lot::Mutex::new(None),
        sniff_cancelled: parking_lot::Mutex::new(Some(sniff_cancelled_tx)),
        target: echo_addr,
    });
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));
    *policy.engine.lock() = Some(Arc::downgrade(&engine));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    *policy.outbound.lock() = Some(OutboundTarget::Direct(sys_out));

    let (_, InboundAddress::Socket(inbound_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
            udp: false,
            udp_idle_timeout: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    let payload = b"GET /incomplete HTTP/1.1\r\nHost: cancel.local\r\n\r\nbody";
    let mut client = TcpStream::connect(inbound_addr).await.unwrap();
    client.write_all(&payload[..12]).await.unwrap();
    // Wait until the policy has cancelled `sniff_session` and returned `Forward`.
    sniff_cancelled_rx.await.unwrap();
    client.write_all(&payload[12..]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);

    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    echo_task.await.unwrap();
}

#[tokio::test]
async fn sniff_session_outliving_route_is_cancelled_immediately() {
    // Server-speaks-first protocol: client sends nothing until the server banner arrives.
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut sock, _) = server_listener.accept().await.unwrap();
        sock.write_all(b"SSH-2.0-plumbd-test\r\n").await.unwrap();
        let _ = sock.shutdown().await;
    });

    let (sniff_started_tx, sniff_started_rx) = tokio::sync::oneshot::channel();
    let (sniff_done_tx, sniff_done_rx) = tokio::sync::oneshot::channel();
    let (long_ctx, _long_cancel) = Context::root();
    struct DetachedSniffPolicy {
        engine: parking_lot::Mutex<Option<std::sync::Weak<Engine>>>,
        outbound: parking_lot::Mutex<Option<OutboundTarget>>,
        target: SocketAddr,
        long_ctx: Context,
        sniff_started: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        sniff_done: parking_lot::Mutex<
            Option<
                tokio::sync::oneshot::Sender<
                    plumbd_engine::Result<Option<plumbd_engine::SniffInfo>>,
                >,
            >,
        >,
    }
    impl Policy for DetachedSniffPolicy {
        fn route<'a>(
            &'a self,
            _ctx: &'a Context,
            info: SessionInfo,
        ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
            let engine = self.engine.lock().as_ref().and_then(|w| w.upgrade());
            let outbound = *self.outbound.lock();
            let target = self.target;
            let long_ctx = self.long_ctx.clone();
            let started_tx = self.sniff_started.lock().take();
            let done_tx = self.sniff_done.lock().take();
            Box::pin(async move {
                let (Some(engine), Some(outbound)) = (engine, outbound) else {
                    return Ok(RouteDecision::Reject);
                };
                // Start a 30s sniff using a long-lived caller context (like a WASI
                // guest's `driver_ctx`), poll it past `pending_sniff` lookup and
                // `slot.transport.lock()` so it is parked on `stream.read()`, then
                // detach it into a background task and return `Forward` immediately.
                let eng = engine.clone();
                let sid = info.id;
                let mut sniff_fut = Box::pin(async move {
                    eng.sniff_session(
                        &long_ctx,
                        sid,
                        SniffConfig {
                            timeout: Duration::from_secs(30),
                            ..SniffConfig::default()
                        },
                    )
                    .await
                });
                tokio::select! {
                    biased;
                    res = &mut sniff_fut => {
                        panic!("server-speaks-first sniff should remain pending, got {res:?}");
                    }
                    _ = tokio::task::yield_now() => {}
                }
                if let Some(tx) = started_tx {
                    let _ = tx.send(());
                }
                tokio::spawn(async move {
                    let res = sniff_fut.await;
                    if let Some(tx) = done_tx {
                        let _ = tx.send(res);
                    }
                });
                Ok(RouteDecision::Forward {
                    outbound,
                    destination: Some(Endpoint::Ip(target)),
                })
            })
        }
    }

    let policy = Arc::new(DetachedSniffPolicy {
        engine: parking_lot::Mutex::new(None),
        outbound: parking_lot::Mutex::new(None),
        target: server_addr,
        long_ctx,
        sniff_started: parking_lot::Mutex::new(Some(sniff_started_tx)),
        sniff_done: parking_lot::Mutex::new(Some(sniff_done_tx)),
    });
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));
    *policy.engine.lock() = Some(Arc::downgrade(&engine));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    *policy.outbound.lock() = Some(OutboundTarget::Direct(sys_out));

    let (_, InboundAddress::Socket(inbound_addr)) = engine
        .create_inbound(InboundSpec::Direct {
            listen: "127.0.0.1:0".parse().unwrap(),
            destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
            udp: false,
            udp_idle_timeout: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    let mut client = TcpStream::connect(inbound_addr).await.unwrap();
    sniff_started_rx.await.unwrap();
    // Forwarding must proceed immediately instead of blocking on the 30s sniff timeout.
    let mut banner = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut banner))
        .await
        .expect("forwarding must not stall on a detached sniff_session")
        .unwrap();
    assert_eq!(banner, b"SSH-2.0-plumbd-test\r\n");
    drop(client);

    let sniff_res = tokio::time::timeout(Duration::from_secs(2), sniff_done_rx)
        .await
        .expect("detached sniff_session must finish promptly once route returns")
        .unwrap();
    assert!(
        sniff_res.is_err(),
        "detached sniff_session should be cancelled or rejected after route ends, got {sniff_res:?}"
    );

    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    server_task.await.unwrap();
}
