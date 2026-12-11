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
    Credentials, DnsConfig, DnsResolverSpec, DnsUpstream, Engine, EngineError, Forward, Handlers,
    InboundAddress, InboundSpec, OutboundSpec, OutboundTarget, Outcome, ResourceId, SniffConfig,
    SniffProtocol, TcpHandler, TcpSession, UdpHandler, UdpSession,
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

    let backend = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let backend_sys = backend
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();

    let http_creds = Credentials {
        username: "http-u".into(),
        password: "http-p".into(),
    };
    let socks_creds = Credentials {
        username: "socks-u".into(),
        password: "socks-p".into(),
    };

    let (_, InboundAddress::Socket(http_server_addr)) = backend
        .create_inbound(
            InboundSpec::Http {
                listen: "127.0.0.1:0".parse().unwrap(),
                credentials: Some(http_creds.clone()),
            },
            Forward::new(OutboundTarget::Direct(backend_sys)),
        )
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };
    let (_, InboundAddress::Socket(socks_server_addr)) = backend
        .create_inbound(
            InboundSpec::Socks5 {
                listen: "127.0.0.1:0".parse().unwrap(),
                credentials: Some(socks_creds.clone()),
                udp_idle_timeout: Some(Duration::from_secs(30)),
            },
            Forward::new(OutboundTarget::Direct(backend_sys)),
        )
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    // Frontend engine chaining:
    // - TCP traffic: Frontend SOCKS5 inbound -> SOCKS5 outbound -> HTTP outbound -> System -> backend HTTP -> backend SOCKS5 -> echo!
    // - UDP traffic: Frontend Direct UDP inbound -> SOCKS5 outbound -> System -> backend SOCKS5 -> echo!
    let front = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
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

    // Dependency protection: cannot close http_out while chained_socks_out depends on it.
    let err = front
        .drain_resource(ResourceId::from(http_out), Some(Duration::from_secs(1)))
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::HasDependents(1)));

    let (_, InboundAddress::Socket(front_http_addr)) = front
        .create_inbound(
            InboundSpec::Http {
                listen: "127.0.0.1:0".parse().unwrap(),
                credentials: None,
            },
            Forward::new(OutboundTarget::Direct(chained_socks_out)),
        )
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };
    let (_, InboundAddress::Socket(front_udp_addr)) = front
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip(udp_echo),
                udp: true,
                udp_idle_timeout: Some(Duration::from_secs(30)),
            },
            Handlers::tcp(Arc::new(Forward::new(OutboundTarget::Direct(
                chained_socks_out,
            ))))
            .with_udp(Arc::new(Forward::new(OutboundTarget::Direct(
                direct_socks_out,
            )))),
        )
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

    struct SniffRouter {
        outbound: OutboundTarget,
        tls_target: SocketAddr,
        quic_target: SocketAddr,
    }
    impl TcpHandler for SniffRouter {
        fn handle_tcp<'a>(
            &'a self,
            mut session: TcpSession<'a>,
        ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
            Box::pin(async move {
                let info = session.sniff(&SniffConfig::default()).await?;
                if info.is_some_and(|s| {
                    s.protocol == SniffProtocol::Tls
                        && s.domain.as_deref() == Some("sniff.internal")
                }) {
                    Ok(Outcome::Relay(
                        session
                            .dial(self.outbound, &Endpoint::Ip(self.tls_target))
                            .await?,
                    ))
                } else {
                    Ok(Outcome::Reject)
                }
            })
        }
    }
    impl UdpHandler for SniffRouter {
        fn handle_udp<'a>(
            &'a self,
            mut session: UdpSession<'a>,
        ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::UdpConn>>> {
            Box::pin(async move {
                let info = session.sniff(&SniffConfig::default()).await?;
                if info.is_some_and(|s| {
                    s.protocol == SniffProtocol::Quic
                        && s.domain.as_deref() == Some("sniff.internal")
                }) {
                    Ok(Outcome::Relay(
                        session
                            .dial(self.outbound, &Endpoint::Ip(self.quic_target))
                            .await?,
                    ))
                } else {
                    Ok(Outcome::Reject)
                }
            })
        }
    }
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();

    // Direct TCP+UDP inbound pointing to unreachable dummy port 9; only sniffed SNI routes cleanly!
    let (_, InboundAddress::Socket(inbound_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
                udp: true,
                udp_idle_timeout: Some(Duration::from_secs(10)),
            },
            Handlers::both(Arc::new(SniffRouter {
                outbound: OutboundTarget::Direct(sys_out),
                tls_target,
                quic_target,
            })),
        )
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

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));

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

    let (_, InboundAddress::Socket(dns_listen_addr)) = engine
        .create_dns_inbound(
            "127.0.0.1:0".parse().unwrap(),
            true,
            true,
            plumbd_engine::DnsTarget::Forward(resolver),
        )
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

    // Forward through the same resolver on both entry points.
    let mut query = Message::new(0x4242, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    let mut name = Name::from_utf8("app.local").unwrap();
    name.set_fqdn(true);
    query.add_query(Query::query(name, RecordType::A));
    let wire = query.to_bytes().unwrap();

    let intercepted = intercept_dns(&engine, plumbd_engine::DnsTarget::Forward(resolver)).await;
    for addr in [dns_listen_addr, intercepted] {
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp.send_to(&wire, addr).await.unwrap();
        let mut resp_buf = [0u8; 512];
        let (n, _) = client_udp.recv_from(&mut resp_buf).await.unwrap();
        let resp = Message::from_bytes(&resp_buf[..n]).unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        send_dns(&mut tcp, &wire).await;
        let reply = receive_dns(&mut tcp).await;
        assert_eq!(reply.metadata.id, query.metadata.id);
        assert_eq!(reply.answers.len(), 1);
    }

    // 3. `SystemOutbound` with custom `DnsResolverId` resolves domain target + dials TCP!
    let (_, InboundAddress::Socket(direct_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Domain {
                    host: "app.local".into(),
                    port: echo_addr.port(),
                },
                udp: false,
                udp_idle_timeout: None,
            },
            Forward::new(OutboundTarget::Direct(app_resolve)),
        )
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
    struct CancelSniff {
        outbound: OutboundTarget,
        sniff_cancelled: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        target: SocketAddr,
    }
    impl TcpHandler for CancelSniff {
        fn handle_tcp<'a>(
            &'a self,
            mut session: TcpSession<'a>,
        ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
            Box::pin(async move {
                {
                    let cfg = SniffConfig::default();
                    let mut sniff_fut = std::pin::pin!(session.sniff(&cfg));
                    tokio::select! {
                        biased;
                        res=&mut sniff_fut=>panic!("incomplete HTTP sniff should remain pending, got {res:?}"),
                        _=tokio::task::yield_now()=>{}
                    }
                }
                self.sniff_cancelled
                    .lock()
                    .take()
                    .unwrap()
                    .send(())
                    .unwrap();
                Ok(Outcome::Relay(
                    session
                        .dial(self.outbound, &Endpoint::Ip(self.target))
                        .await?,
                ))
            })
        }
    }
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();

    let (_, InboundAddress::Socket(inbound_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
                udp: false,
                udp_idle_timeout: None,
            },
            Handlers::tcp(Arc::new(CancelSniff {
                outbound: OutboundTarget::Direct(sys_out),
                target: echo_addr,
                sniff_cancelled: parking_lot::Mutex::new(Some(sniff_cancelled_tx)),
            })),
        )
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    let payload = b"GET /incomplete HTTP/1.1\r\nHost: cancel.local\r\n\r\nbody";
    let mut client = TcpStream::connect(inbound_addr).await.unwrap();
    client.write_all(&payload[..12]).await.unwrap();
    // Wait for the handler to drop the pending sniff.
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
async fn lazy_relay_reads_server_banner_without_client_payload() {
    // Server-speaks-first protocol: client sends nothing until the server banner arrives.
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut sock, _) = server_listener.accept().await.unwrap();
        sock.write_all(b"SSH-2.0-plumbd-test\r\n").await.unwrap();
        let _ = sock.shutdown().await;
    });

    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let sys_out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();

    let (_, InboundAddress::Socket(inbound_addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip("127.0.0.1:9".parse().unwrap()),
                udp: false,
                udp_idle_timeout: None,
            },
            Forward {
                outbound: OutboundTarget::Direct(sys_out),
                destination: Some(Endpoint::Ip(server_addr)),
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected socket address");
    };

    let mut client = TcpStream::connect(inbound_addr).await.unwrap();
    let mut banner = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut banner))
        .await
        .expect("the server banner must arrive before the first client write")
        .unwrap();
    assert_eq!(banner, b"SSH-2.0-plumbd-test\r\n");
    drop(client);

    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    server_task.await.unwrap();
}

struct Deny;
impl TcpHandler for Deny {
    fn handle_tcp<'a>(
        &'a self,
        mut session: TcpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
        Box::pin(async move {
            assert_eq!(session.state(), plumbd_core::ConnState::Lazy);
            assert!(session.sniff(&SniffConfig::default()).await.is_err());
            Ok(Outcome::Reject)
        })
    }
}

impl UdpHandler for Deny {
    fn handle_udp<'a>(
        &'a self,
        _: UdpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::UdpConn>>> {
        Box::pin(async { Ok(Outcome::Reject) })
    }
}

#[tokio::test]
async fn shared_handler_refuses_pending_connects_with_protocol_errors() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let handler = engine
        .create_handler(Handlers::both(Arc::new(Deny)), vec![])
        .unwrap();
    let listen = "127.0.0.1:0".parse().unwrap();
    let (_, InboundAddress::Socket(http)) = engine
        .create_inbound(
            InboundSpec::Http {
                listen,
                credentials: None,
            },
            handler,
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    let (_, InboundAddress::Socket(socks)) = engine
        .create_inbound(
            InboundSpec::Socks5 {
                listen,
                credentials: None,
                udp_idle_timeout: None,
            },
            handler,
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        engine.abort_resource(handler.into()).await,
        Err(EngineError::HasDependents(2))
    ));

    let mut client = TcpStream::connect(http).await.unwrap();
    client
        .write_all(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));

    let mut client = TcpStream::connect(socks).await.unwrap();
    client
        .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    reply.clear();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(&reply[..6], &[5, 0, 5, 2, 0, 1]);
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
}

#[tokio::test]
async fn established_peer_survives_handler_return_and_connect_read_ahead_is_replayed_once() {
    struct Inspect(OutboundTarget, tokio::sync::mpsc::Sender<Context>);
    impl TcpHandler for Inspect {
        fn handle_tcp<'a>(
            &'a self,
            mut session: TcpSession<'a>,
        ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
            Box::pin(async move {
                let mut peer = session.dial(self.0, &session.info.destination).await?;
                peer.establish(session.ctx).await?;
                assert_eq!(session.state(), plumbd_core::ConnState::Lazy);
                session.accept().await?;
                session.accept().await?;
                let sniff = session.sniff(&SniffConfig::default()).await?.unwrap();
                assert_eq!(sniff.domain.as_deref(), Some("origin.test"));
                self.1.send(session.ctx.clone()).await.unwrap();
                Ok(Outcome::Relay(peer))
            })
        }
    }

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let sys = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let (_, InboundAddress::Socket(http)) = engine
        .create_inbound(
            InboundSpec::Http {
                listen: "127.0.0.1:0".parse().unwrap(),
                credentials: None,
            },
            Handlers::tcp(Arc::new(Inspect(OutboundTarget::Direct(sys), tx))),
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(http).await.unwrap();
    let payload = "GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n";
    client
        .write_all(
            format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n{payload}").as_bytes(),
        )
        .await
        .unwrap();
    let (mut upstream, _) = listener.accept().await.unwrap();
    let call = rx.recv().await.unwrap();
    call.cancelled().await;
    call.wait().await;
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    upstream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload.as_bytes());
    upstream.write_all(b"reply").await.unwrap();
    upstream.shutdown().await.unwrap();
    received.clear();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(
        received,
        b"HTTP/1.1 200 Connection Established\r\n\r\nreply"
    );
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
}

#[tokio::test]
async fn silent_drop_keeps_pending_connect_open_until_drain() {
    struct Silent(tokio::sync::mpsc::Sender<Context>);
    impl TcpHandler for Silent {
        fn handle_tcp<'a>(
            &'a self,
            session: TcpSession<'a>,
        ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
            Box::pin(async move {
                self.0.send(session.ctx.clone()).await.unwrap();
                Ok(Outcome::Drop)
            })
        }
    }
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let (_, InboundAddress::Socket(http)) = engine
        .create_inbound(
            InboundSpec::Http {
                listen: "127.0.0.1:0".parse().unwrap(),
                credentials: None,
            },
            Handlers::tcp(Arc::new(Silent(tx))),
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut client = TcpStream::connect(http).await.unwrap();
    client
        .write_all(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
        .await
        .unwrap();
    rx.recv().await.unwrap().cancelled().await;
    assert_eq!(engine.sessions().len(), 1);
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}

struct Intercept(plumbd_engine::DnsTarget);

impl TcpHandler for Intercept {
    fn handle_tcp<'a>(
        &'a self,
        _: TcpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
        Box::pin(async move { Ok(Outcome::HijackDns(self.0)) })
    }
}

impl UdpHandler for Intercept {
    fn handle_udp<'a>(
        &'a self,
        _: UdpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::UdpConn>>> {
        Box::pin(async move { Ok(Outcome::HijackDns(self.0)) })
    }
}

async fn intercept_dns(engine: &Engine, target: plumbd_engine::DnsTarget) -> SocketAddr {
    let dependency = match target {
        plumbd_engine::DnsTarget::Handler(id) => ResourceId::from(id),
        plumbd_engine::DnsTarget::Forward(id) => ResourceId::from(id),
    };
    let handler = engine
        .create_handler(
            Handlers::both(Arc::new(Intercept(target))),
            vec![dependency],
        )
        .unwrap();
    let (_, InboundAddress::Socket(addr)) = engine
        .create_inbound(
            InboundSpec::Direct {
                listen: "127.0.0.1:0".parse().unwrap(),
                destination: Endpoint::Ip("192.0.2.1:53".parse().unwrap()),
                udp: true,
                udp_idle_timeout: None,
            },
            handler,
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    addr
}

async fn send_dns(tcp: &mut TcpStream, wire: &[u8]) {
    tcp.write_u16(u16::try_from(wire.len()).unwrap())
        .await
        .unwrap();
    tcp.write_all(wire).await.unwrap();
}

async fn receive_dns(tcp: &mut TcpStream) -> Message {
    let mut reply = vec![0; usize::from(tcp.read_u16().await.unwrap())];
    tcp.read_exact(&mut reply).await.unwrap();
    Message::from_bytes(&reply).unwrap()
}

#[tokio::test]
async fn registered_dns_handler_replies_and_drops_on_standalone_and_intercepted_tcp_and_udp() {
    struct Filter(tokio::sync::mpsc::Sender<()>);
    impl DnsHandler for Filter {
        fn handle<'a>(
            &'a self,
            _: &'a Context,
            query: Message,
        ) -> BoxFuture<'a, plumbd_dns::Result<DnsHandlerResult>> {
            Box::pin(async move {
                if query.metadata.id == 1 {
                    self.0.send(()).await.unwrap();
                    return Ok(DnsHandlerResult::Drop);
                }
                let mut reply = Message::error_msg(0, OpCode::Query, ResponseCode::Refused);
                reply.queries = query.queries;
                Ok(DnsHandlerResult::Reply(reply))
            })
        }
    }

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (tx, mut dropped) = tokio::sync::mpsc::channel(1);
    let id = engine
        .create_dns_handler(Arc::new(Filter(tx)), vec![])
        .unwrap();
    let target = plumbd_engine::DnsTarget::Handler(id);
    let (_, InboundAddress::Socket(standalone)) = engine
        .create_dns_inbound("127.0.0.1:0".parse().unwrap(), true, true, target)
        .await
        .unwrap()
    else {
        panic!()
    };
    let intercepted = intercept_dns(&engine, target).await;
    assert!(matches!(
        engine.abort_resource(id.into()).await,
        Err(EngineError::HasDependents(2))
    ));
    let mut query = Message::new(1, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_utf8("example.org.").unwrap(),
        RecordType::A,
    ));
    let silent = query.to_bytes().unwrap();
    query.metadata.id = 2;
    let answer = query.to_bytes().unwrap();
    let check = |reply: Message| {
        assert_eq!(reply.metadata.id, 2);
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert_eq!(reply.queries, query.queries);
    };
    for addr in [standalone, intercepted] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(addr).await.unwrap();
        socket.send(&silent).await.unwrap();
        dropped.recv().await.unwrap();
        socket.send(&answer).await.unwrap();
        let mut buf = [0; 512];
        let n = socket.recv(&mut buf).await.unwrap();
        check(Message::from_bytes(&buf[..n]).unwrap());

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        send_dns(&mut tcp, &silent).await;
        dropped.recv().await.unwrap();
        send_dns(&mut tcp, &answer).await;
        tcp.shutdown().await.unwrap();
        check(receive_dns(&mut tcp).await);
        assert_eq!(tcp.read(&mut buf).await.unwrap(), 0);
    }
    let mut idle = TcpStream::connect(intercepted).await.unwrap();
    send_dns(&mut idle, &answer).await;
    check(receive_dns(&mut idle).await);
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(engine.resource_count(), 0);
}
