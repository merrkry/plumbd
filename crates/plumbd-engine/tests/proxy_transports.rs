#![cfg(all(
    feature = "socks5-inbound",
    feature = "socks5-outbound",
    feature = "ss2022-inbound",
    feature = "ss2022-outbound",
    feature = "anytls-inbound",
    feature = "anytls-outbound",
    feature = "hysteria2-inbound",
    feature = "hysteria2-outbound"
))]
#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert expected results with unwrap"
)]

mod common;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::Bytes;
use common::{self_signed_cert, spawn_tcp_echo, spawn_udp_echo};
use plumbd_core::{BoxFuture, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome};
use plumbd_engine::{
    AnyTlsClientConfig, AnyTlsServerConfig, Engine, Handlers, Hysteria2ClientConfig,
    Hysteria2ServerConfig, OutboundSpec, Outcome, Protocol, Relay, Result, Server, SniffConfig,
    SniffProtocol, Ss2022Method, Ss2022ServerConfig, Ss2022User, TcpHandler, TcpSession,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
};

struct Sniffing {
    relay: Relay,
    observed_sniff: Mutex<Vec<Option<String>>>,
}

impl TcpHandler for Sniffing {
    fn handle_tcp<'a>(
        &'a self,
        mut session: TcpSession<'a>,
    ) -> BoxFuture<'a, Result<Outcome<plumbd_core::TcpConn>>> {
        Box::pin(async move {
            let sniffed = session
                .sniff(&SniffConfig {
                    protocols: vec![SniffProtocol::Http],
                    timeout: Duration::from_secs(2),
                })
                .await?;
            self.observed_sniff
                .lock()
                .unwrap()
                .push(sniffed.and_then(|s| s.domain));
            self.relay.handle_tcp(session).await
        })
    }
}

/// Exercise the same connectors as an address-preserving relay, including when there
/// is no policy route left to receive the alternate reply.
async fn check_udp_mapping(outbound: &plumbd_engine::Outbound, ctx: &Context) {
    use plumbd_core::{UdpFlow, udp_mapping::UdpScope};
    let scope = UdpScope::default();
    let (tx, mut replies) = tokio::sync::mpsc::unbounded_channel();
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let open = async |socket: &UdpSocket| {
        let target = socket.local_addr().unwrap();
        let reply = tx.clone();
        let dest = Endpoint::Ip(target);
        let (mut inbound, claim) = scope.bind_association(
            42,
            &dest,
            UdpFlow::pair(1024).0,
            move |peer, packet, traffic| {
                traffic.received(packet.len());
                reply.send((peer, packet)).unwrap();
            },
        );
        let affinity = inbound.affinity().unwrap();
        let conn = outbound.dial_udp(ctx, &dest).await.unwrap();
        let mut flow = conn.into_relay(ctx, &dest, &mut inbound).await.unwrap();
        flow.send(Bytes::from_static(b"open")).await.unwrap();
        let mut buf = [0; 8];
        let (n, mapped) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"open");
        (mapped, affinity, (claim, flow))
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let ((mapped, affinity, first), (other, second_affinity, second)) =
            tokio::join!(open(&a), open(&b));
        assert_eq!(affinity.id(), second_affinity.id());
        assert_eq!(other, mapped);
        let mapping = affinity.mapping(outbound.id().get()).unwrap();
        drop((first, second));
        c.send_to(b"alternate", mapped).await.unwrap();
        let (peer, payload) = replies.recv().await.unwrap();
        assert_eq!(peer, c.local_addr().unwrap());
        assert_eq!(payload, b"alternate"[..]);
        assert_eq!(mapping.traffic().rx_packets, 1);
        let (reused, _, third) = open(&c).await;
        assert_eq!(reused, mapped);
        assert_eq!(mapping.traffic().tx_packets, 3);
        drop(third);
        scope.close();
        assert!(affinity.is_closed());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shadowsocks2022_eih_chained_over_socks5_tcp_and_udp_and_drain() {
    let (tcp_echo, tcp_task) = spawn_tcp_echo(b"").await;
    let (udp_echo, udp_task) = spawn_udp_echo(b"").await;

    let srv_psk = BASE64.encode([0x11u8; 16]);
    let user_psk = BASE64.encode([0x22u8; 16]);
    let client_password = format!("{srv_psk}:{user_psk}");

    // Server engine hosts a SOCKS5 relay + a multi-user Shadowsocks 2022 inbound.
    let srv_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let srv_sys = srv_engine.system().outbound().unwrap();

    let server = Server::new(
        Protocol::Socks5 {
            credentials: None,
            udp_idle_timeout: None,
        },
        Relay::new(srv_sys.clone()),
    )
    .unwrap();
    let socks_inbound = srv_engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let socks_addr = socks_inbound.local_addr().unwrap();

    let mut ss_cfg = Ss2022ServerConfig::single_user(Ss2022Method::Aes128Gcm, srv_psk);
    ss_cfg.users.push(Ss2022User {
        name: "alice".into(),
        password: user_psk,
    });
    let server = Server::new(
        Protocol::Shadowsocks2022 { config: ss_cfg },
        Relay::new(srv_sys.clone()),
    )
    .unwrap();
    let ss_inbound = srv_engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let ss_addr = ss_inbound.local_addr().unwrap();

    // Client engine chains Shadowsocks 2022 over SOCKS5 over System.
    let cli_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine.system().outbound().unwrap();
    let cli_socks = cli_engine
        .create_outbound(OutboundSpec::Socks5 {
            server: Endpoint::Ip(socks_addr),
            credentials: None,
            carrier: cli_sys,
        })
        .unwrap();
    let cli_ss = cli_engine
        .create_outbound(OutboundSpec::Shadowsocks2022 {
            server: Endpoint::Ip(ss_addr),
            method: Ss2022Method::Aes128Gcm,
            password: client_password,
            carrier: cli_socks,
        })
        .unwrap();

    let dialers = cli_ss.dialer().unwrap();
    let ctx = Context::background();

    // TCP through SS2022 -> SOCKS5 -> SS2022 server -> echo.
    let mut tcp = dialers
        .dial_tcp(&ctx, &Endpoint::Ip(tcp_echo))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    tcp.write_all(b"ss2022-chained-tcp").await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"ss2022-chained-tcp");
    drop(tcp);

    // UDP through SS2022 -> SOCKS5 -> SS2022 server -> echo.
    let mut udp = dialers
        .dial_udp(&ctx, &Endpoint::Ip(udp_echo))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    udp.send(Bytes::from_static(b"ss2022-chained-udp"))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), udp.recv())
            .await
            .unwrap()
            .unwrap(),
        Bytes::from_static(b"ss2022-chained-udp")
    );
    check_udp_mapping(&cli_ss, &ctx).await;
    // Rotating the server credentials leaves the existing association usable.
    let replacement =
        Ss2022ServerConfig::single_user(Ss2022Method::Aes128Gcm, BASE64.encode([0x33u8; 16]));
    ss_inbound
        .serve(
            Server::new(
                Protocol::Shadowsocks2022 {
                    config: replacement,
                },
                Relay::new(srv_sys),
            )
            .unwrap(),
        )
        .unwrap();
    udp.send(Bytes::from_static(b"after rotation"))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), udp.recv())
            .await
            .unwrap()
            .unwrap(),
        b"after rotation"[..]
    );
    drop(udp);

    assert_eq!(
        cli_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(
        srv_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn anytls_v2_tcp_uot_sniff_and_clean_drain() {
    let (tcp_echo, tcp_task) = spawn_tcp_echo(b"").await;
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo = peer.local_addr().unwrap();
    let (cert_pem, key_pem) = self_signed_cert("anytls.local");

    let srv_engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let srv_sys = srv_engine.system().outbound().unwrap();
    let srv_policy = Arc::new(Sniffing {
        relay: Relay::new(srv_sys.clone()),
        observed_sniff: Mutex::default(),
    });
    let srv_cfg = AnyTlsServerConfig::new("anytls-pass", cert_pem.clone(), key_pem);
    let server = Server::new(
        Protocol::AnyTls { config: srv_cfg },
        Handlers::Both {
            tcp: srv_policy.clone(),
            udp: Arc::new(Relay::new(srv_sys)),
        },
    )
    .unwrap();
    let anytls_inbound = srv_engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let anytls_addr = anytls_inbound.local_addr().unwrap();

    let cli_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine.system().outbound().unwrap();
    let mut cli_cfg = AnyTlsClientConfig::new(Endpoint::Ip(anytls_addr), "anytls-pass");
    cli_cfg.server_name = Some("anytls.local".into());
    cli_cfg.ca_pem = Some(cert_pem);
    let cli_anytls = cli_engine
        .create_outbound(OutboundSpec::AnyTls {
            config: cli_cfg,
            carrier: cli_sys,
        })
        .unwrap();

    let dialers = cli_anytls.dialer().unwrap();
    let ctx = Context::background();

    // Send HTTP request so server lossless sniffer extracts Host before routing.
    let http_req = b"GET / HTTP/1.1\r\nHost: sniffed.anytls.test\r\n\r\n";
    let mut tcp = dialers
        .dial_tcp(&ctx, &Endpoint::Ip(tcp_echo))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    tcp.write_all(http_req).await.unwrap();
    let mut out = vec![0u8; http_req.len()];
    tcp.read_exact(&mut out).await.unwrap();
    assert_eq!(out, http_req);
    tcp.shutdown().await.unwrap();
    assert_eq!(tcp.read(&mut out).await.unwrap(), 0);
    drop(tcp);

    // UoT v2 UDP flow reusing the pooled AnyTLS session.
    let mut udp = dialers
        .dial_udp(&ctx, &Endpoint::Ip(udp_echo))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    udp.send(Bytes::from_static(b"anytls-uot-dgram"))
        .await
        .unwrap();
    // A connected UoT reply has no address field. The server must restrict
    // this private dial to its requested peer before writing the stream.
    let mut buf = [0; 32];
    let (n, mapped) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"anytls-uot-dgram");
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    other.send_to(b"wrong peer", mapped).await.unwrap();
    peer.send_to(&buf[..n], mapped).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), udp.recv())
            .await
            .unwrap()
            .unwrap(),
        Bytes::from_static(b"anytls-uot-dgram")
    );
    drop(udp);

    check_udp_mapping(&cli_anytls, &ctx).await;
    let sniffed = srv_policy.observed_sniff.lock().unwrap().clone();
    assert!(
        sniffed
            .iter()
            .any(|d| d.as_deref() == Some("sniffed.anytls.test")),
        "expected HTTP Host sniffed before policy routing, got {sniffed:?}"
    );

    assert_eq!(
        cli_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(
        srv_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    tcp_task.abort();
}

#[tokio::test]
async fn hysteria2_salamander_chained_over_socks5_tcp_and_fragmented_udp_and_drain() {
    let (tcp_echo, tcp_task) = spawn_tcp_echo(b"").await;
    let (udp_echo, udp_task) = spawn_udp_echo(b"").await;
    let (cert_pem, key_pem) = self_signed_cert("hy2.local");

    let srv_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let srv_sys = srv_engine.system().outbound().unwrap();

    let server = Server::new(
        Protocol::Socks5 {
            credentials: None,
            udp_idle_timeout: None,
        },
        Relay::new(srv_sys.clone()),
    )
    .unwrap();
    let socks_inbound = srv_engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let socks_addr = socks_inbound.local_addr().unwrap();

    let mut hy2_srv_cfg = Hysteria2ServerConfig::new("hy2-secret", cert_pem.clone(), key_pem);
    hy2_srv_cfg.obfs_password = Some("salamander-key".into());
    let server = Server::new(
        Protocol::Hysteria2 {
            config: hy2_srv_cfg.clone(),
        },
        Relay::new(srv_sys.clone()),
    )
    .unwrap();
    let hy2_inbound = srv_engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let hy2_addr = hy2_inbound.local_addr().unwrap();

    // Chain Hysteria 2 (with Salamander) over SOCKS5 UDP over System.
    let cli_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine.system().outbound().unwrap();
    let cli_socks = cli_engine
        .create_outbound(OutboundSpec::Socks5 {
            server: Endpoint::Ip(socks_addr),
            credentials: None,
            carrier: cli_sys,
        })
        .unwrap();
    let mut hy2_cli_cfg = Hysteria2ClientConfig::new(Endpoint::Ip(hy2_addr), "hy2-secret");
    hy2_cli_cfg.server_name = Some("hy2.local".into());
    hy2_cli_cfg.ca_pem = Some(cert_pem);
    hy2_cli_cfg.obfs_password = Some("salamander-key".into());
    let cli_hy2 = cli_engine
        .create_outbound(OutboundSpec::Hysteria2 {
            config: hy2_cli_cfg.clone(),
            carrier: cli_socks.clone(),
        })
        .unwrap();

    let dialers = cli_hy2.dialer().unwrap();
    let ctx = Context::background();

    // TCP through Hysteria 2 over SOCKS5 carrier.
    let mut tcp = dialers
        .dial_tcp(&ctx, &Endpoint::Ip(tcp_echo))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    tcp.write_all(b"hy2-over-socks5-tcp").await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"hy2-over-socks5-tcp");
    drop(tcp);

    check_udp_mapping(&cli_hy2, &ctx).await;
    // A replacement can change authentication but not the socket framing.
    let replace = |config| {
        hy2_inbound.serve(
            Server::new(Protocol::Hysteria2 { config }, Relay::new(srv_sys.clone())).unwrap(),
        )
    };
    hy2_srv_cfg.obfs_password = None;
    assert!(replace(hy2_srv_cfg.clone()).is_err());
    hy2_srv_cfg.obfs_password = Some("salamander-key".into());
    hy2_srv_cfg.password = "rotated".into();
    replace(hy2_srv_cfg).unwrap();
    hy2_cli_cfg.password = "rotated".into();
    let fresh = cli_engine
        .create_outbound(OutboundSpec::Hysteria2 {
            config: hy2_cli_cfg,
            carrier: cli_socks,
        })
        .unwrap();
    let mut stream = fresh
        .dial_tcp(&ctx, &Endpoint::Ip(tcp_echo))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    stream.write_u8(42).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 42);
    drop(stream);

    // Reuse the original QUIC connection after the password change.
    // Fragmented 3500-byte UDP datagram through Hysteria 2 over SOCKS5 carrier.
    let mut udp = dialers
        .dial_udp(&ctx, &Endpoint::Ip(udp_echo))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    let payload = vec![0x5Au8; 3500];
    udp.send(Bytes::from(payload.clone())).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), udp.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..], &payload[..]);
    drop(udp);

    // The outer lazy handle has been admitted, but hasn't yet asked Hysteria 2
    // for a carrier. Engine drain must still allow that nested call.
    let outer = cli_engine
        .create_outbound(OutboundSpec::Socks5 {
            server: Endpoint::Ip(socks_addr),
            credentials: None,
            carrier: fresh.clone(),
        })
        .unwrap();
    let target = Endpoint::Ip(tcp_echo);
    let admitted = outer.dial_tcp(&ctx, &target).await.unwrap();
    let stopped_pooling = fresh.pool_invalidated();
    let (outcome, ()) = tokio::join!(cli_engine.drain(Some(Duration::from_secs(3))), async {
        stopped_pooling.await;
        assert!(matches!(
            fresh.dial_tcp(&ctx, &target).await,
            Err(plumbd_engine::EngineError::Closed)
        ));
        let mut stream = admitted.into_datapath(&ctx).await.unwrap();
        stream.write_u8(91).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 91);
    });
    assert_eq!(outcome, ShutdownOutcome::Drained);
    assert_eq!(
        srv_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn admitted_hysteria2_conn_establishes_during_drain_and_retires_cleanly() {
    let (tcp_echo, tcp_task) = spawn_tcp_echo(b"").await;
    let (cert_pem, key_pem) = self_signed_cert("hy2-drain.local");

    let srv_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let srv_sys = srv_engine.system().outbound().unwrap();

    let hy2_srv_cfg = Hysteria2ServerConfig::new("hy2-secret", cert_pem.clone(), key_pem);
    let server = Server::new(
        Protocol::Hysteria2 {
            config: hy2_srv_cfg,
        },
        Relay::new(srv_sys),
    )
    .unwrap();
    let hy2_inbound = srv_engine
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), server)
        .unwrap();
    let hy2_addr = hy2_inbound.local_addr().unwrap();

    let cli_engine = Engine::new(Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine.system().outbound().unwrap();
    let mut hy2_cli_cfg = Hysteria2ClientConfig::new(Endpoint::Ip(hy2_addr), "hy2-secret");
    hy2_cli_cfg.server_name = Some("hy2-drain.local".into());
    hy2_cli_cfg.ca_pem = Some(cert_pem);
    let cli_hy2 = cli_engine
        .create_outbound(OutboundSpec::Hysteria2 {
            config: hy2_cli_cfg,
            carrier: cli_sys,
        })
        .unwrap();

    let caller = Context::background();
    let mut conn1 = cli_hy2
        .dial_tcp(&caller, &Endpoint::Ip(tcp_echo))
        .await
        .unwrap();
    let mut conn2 = cli_hy2
        .dial_tcp(&caller, &Endpoint::Ip(tcp_echo))
        .await
        .unwrap();

    // Begin draining before either admitted lazy handle establishes.
    let invalidated = cli_hy2.pool_invalidated();
    let drain = cli_hy2.drain(None);
    tokio::pin!(drain);
    std::future::poll_fn(|cx| {
        use std::{future::Future, task::Poll};
        assert!(drain.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // Wait until drain has closed new admission and triggered `begin_drain`.
    tokio::time::timeout(Duration::from_secs(2), invalidated)
        .await
        .unwrap();

    // Both already-admitted handles establish concurrently; dropping the first
    // must not close the shared session under the second.
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(conn1.establish(&caller), conn2.establish(&caller))
    })
    .await
    .unwrap();
    r1.unwrap();
    r2.unwrap();
    let mut io1 = conn1.into_io(&caller).await.unwrap();
    let mut io2 = conn2.into_io(&caller).await.unwrap();
    io1.write_all(b"first").await.unwrap();
    io1.shutdown().await.unwrap();
    let mut reply1 = Vec::new();
    io1.read_to_end(&mut reply1).await.unwrap();
    assert_eq!(reply1, b"first");
    drop(io1);

    io2.write_all(b"second").await.unwrap();
    io2.shutdown().await.unwrap();
    let mut reply2 = Vec::new();
    io2.read_to_end(&mut reply2).await.unwrap();
    assert_eq!(reply2, b"second");
    drop(io2);

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), drain)
            .await
            .unwrap(),
        ShutdownOutcome::Drained
    );
    assert_eq!(
        srv_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    tcp_task.abort();
}

#[cfg(all(feature = "vless-inbound", feature = "vless-outbound"))]
#[tokio::test]
async fn xhttp_shares_carriers_within_one_outbound_and_retires_them_on_reset_and_drain() {
    use common::CountingDialer;
    use plumbd_engine::{
        VlessClientConfig, VlessServerConfig, VlessServerTls, XhttpConfig, XhttpMode,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (tcp, tcp_task) = spawn_tcp_echo(b"").await;
    let (udp, udp_task) = spawn_udp_echo(b"").await;
    let (cert, key) = self_signed_cert("proxy.test");
    let http = XhttpConfig {
        host: "proxy.test".into(),
        path: "/test".into(),
        mode: XhttpMode::Auto,
    };
    let server = Engine::new(Arc::new(DefaultPlatformHost));
    let proxy = Server::new(
        Protocol::Vless {
            config: VlessServerConfig {
                id: "test".into(),
                decryption: "none".into(),
                tls: Some(VlessServerTls {
                    cert_pem: cert.clone(),
                    key_pem: key,
                }),
                xhttp: Some(http.clone()),
            },
        },
        Relay::new(server.system().outbound().unwrap()),
    )
    .unwrap();
    let inbound = server
        .system()
        .listen("127.0.0.1:0".parse().unwrap(), proxy)
        .unwrap();

    let client = Engine::new(Arc::new(DefaultPlatformHost));
    let dials = Arc::new(AtomicUsize::new(0));
    let carrier = client
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(CountingDialer::tcp_only(
                client.system().outbound().unwrap().dialer().unwrap(),
                dials.clone(),
            )),
        })
        .unwrap();
    let outbound = || {
        client
            .create_outbound(OutboundSpec::Vless {
                config: VlessClientConfig {
                    server: Endpoint::Ip(inbound.local_addr().unwrap()),
                    id: "test".into(),
                    encryption: "none".into(),
                    server_name: Some("proxy.test".into()),
                    ca_pem: Some(cert.clone()),
                    xhttp: Some(http.clone()),
                },
                carrier: carrier.clone(),
            })
            .unwrap()
    };
    let ctx = Context::background();
    let proxy = outbound();
    let other = outbound();
    let dial =
        async |out: &plumbd_engine::Outbound| out.dial_tcp(&ctx, &Endpoint::Ip(tcp)).await.unwrap();
    let echo = async |stream: &mut plumbd_core::TcpIo, byte| {
        stream.write_u8(byte).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), byte);
    };

    let (first, second) = (dial(&proxy).await, dial(&proxy).await);
    let (first, second) = tokio::join!(first.into_io(&ctx), second.into_io(&ctx));
    let (mut first, mut second) = (first.unwrap(), second.unwrap());
    echo(&mut first, 1).await;
    echo(&mut second, 2).await;
    drop(first);
    let mut flow = proxy
        .dial_udp(&ctx, &Endpoint::Ip(udp))
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    flow.send(Bytes::from_static(b"xudp")).await.unwrap();
    assert_eq!(flow.recv().await.unwrap(), b"xudp"[..]);
    drop(flow);
    assert_eq!(dials.load(Ordering::Acquire), 1);

    let mut separate = dial(&other).await.into_io(&ctx).await.unwrap();
    echo(&mut separate, 3).await;
    assert_eq!(dials.load(Ordering::Acquire), 2);
    drop(separate);
    client.reset_pools();
    let mut fresh = dial(&proxy).await.into_io(&ctx).await.unwrap();
    echo(&mut fresh, 4).await;
    assert_eq!(dials.load(Ordering::Acquire), 3);
    echo(&mut second, 5).await;
    drop(second);

    let admitted = dial(&proxy).await;
    let invalidated = proxy.pool_invalidated();
    let drain = tokio::spawn(async move { proxy.drain(None).await });
    invalidated.await;
    let mut late = admitted.into_io(&ctx).await.unwrap();
    echo(&mut late, 6).await;
    echo(&mut fresh, 7).await;
    assert_eq!(dials.load(Ordering::Acquire), 4);
    drop((late, fresh));
    assert_eq!(drain.await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(client.drain(None).await, ShutdownOutcome::Drained);
    assert_eq!(server.drain(None).await, ShutdownOutcome::Drained);
    tcp_task.abort();
    udp_task.abort();
}
