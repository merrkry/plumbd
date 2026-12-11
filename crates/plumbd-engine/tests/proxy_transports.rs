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

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::Bytes;
use plumbd_core::{
    BoxFuture, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome, SocketHints,
};
use plumbd_engine::{
    AnyTlsClientConfig, AnyTlsServerConfig, Engine, Hysteria2ClientConfig, Hysteria2ServerConfig,
    InboundAddress, InboundSpec, OutboundSpec, OutboundTarget, Policy, Result, RouteDecision,
    SessionInfo, SniffConfig, SniffProtocol, Ss2022Method, Ss2022ServerConfig, Ss2022User,
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

struct StaticPolicy {
    target: Mutex<Option<OutboundTarget>>,
    engine: Mutex<Option<std::sync::Weak<Engine>>>,
    sniff_config: Mutex<Option<SniffConfig>>,
    observed_sniff: Mutex<Vec<Option<String>>>,
}

impl StaticPolicy {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            target: Mutex::new(None),
            engine: Mutex::new(None),
            sniff_config: Mutex::new(None),
            observed_sniff: Mutex::new(Vec::new()),
        })
    }

    fn set_target(&self, target: OutboundTarget) {
        *self.target.lock().unwrap() = Some(target);
    }

    fn set_sniff(&self, engine: &Arc<Engine>, config: SniffConfig) {
        *self.engine.lock().unwrap() = Some(Arc::downgrade(engine));
        *self.sniff_config.lock().unwrap() = Some(config);
    }
}

impl Policy for StaticPolicy {
    fn route<'a>(
        &'a self,
        ctx: &'a Context,
        info: SessionInfo,
    ) -> BoxFuture<'a, Result<RouteDecision>> {
        let target = *self.target.lock().unwrap();
        let engine = self
            .engine
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|w| w.upgrade());
        let sniff_cfg = self.sniff_config.lock().unwrap().clone();
        Box::pin(async move {
            if let (Some(engine), Some(cfg)) = (engine, sniff_cfg) {
                let sniffed = engine.sniff_session(ctx, info.id, cfg).await?;
                self.observed_sniff
                    .lock()
                    .unwrap()
                    .push(sniffed.and_then(|s| s.domain));
            }
            match target {
                Some(outbound) => Ok(RouteDecision::forward(outbound)),
                None => Ok(RouteDecision::Reject),
            }
        })
    }
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn self_signed(host: &str) -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    (
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    )
}

#[tokio::test]
async fn shadowsocks2022_eih_chained_over_socks5_tcp_and_udp_and_drain() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;

    let srv_psk = BASE64.encode([0x11u8; 16]);
    let user_psk = BASE64.encode([0x22u8; 16]);
    let client_password = format!("{srv_psk}:{user_psk}");

    // Server engine hosts a SOCKS5 relay + a multi-user Shadowsocks 2022 inbound.
    let srv_policy = StaticPolicy::new();
    let srv_engine = Engine::new(srv_policy.clone(), Arc::new(DefaultPlatformHost));
    let srv_sys = srv_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    srv_policy.set_target(OutboundTarget::Direct(srv_sys));

    let (_, InboundAddress::Socket(socks_addr)) = srv_engine
        .create_inbound(InboundSpec::Socks5 {
            listen: "127.0.0.1:0".parse().unwrap(),
            credentials: None,
            udp_idle_timeout: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket");
    };

    let mut ss_cfg = Ss2022ServerConfig::single_user(Ss2022Method::Aes128Gcm, srv_psk);
    ss_cfg.users.push(Ss2022User {
        name: "alice".into(),
        password: user_psk,
    });
    let (_, InboundAddress::Socket(ss_addr)) = srv_engine
        .create_inbound(InboundSpec::Shadowsocks2022 {
            listen: "127.0.0.1:0".parse().unwrap(),
            config: ss_cfg,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket");
    };

    // Client engine chains Shadowsocks 2022 over SOCKS5 over System.
    let cli_policy = StaticPolicy::new();
    let cli_engine = Engine::new(cli_policy.clone(), Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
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

    let dialers = cli_engine.outbound_dialer(cli_ss).unwrap();
    let (ctx, _cancel) = Context::root();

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
    drop(udp);

    assert_eq!(
        cli_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(
        srv_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
}

#[tokio::test]
async fn anytls_v2_tcp_uot_sniff_and_clean_drain() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (cert_pem, key_pem) = self_signed("anytls.local");

    let srv_policy = StaticPolicy::new();
    let srv_engine = Arc::new(Engine::new(
        srv_policy.clone(),
        Arc::new(DefaultPlatformHost),
    ));
    let srv_sys = srv_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    srv_policy.set_target(OutboundTarget::Direct(srv_sys));
    srv_policy.set_sniff(
        &srv_engine,
        SniffConfig {
            protocols: vec![SniffProtocol::Http],
            timeout: Duration::from_secs(2),
        },
    );

    let srv_cfg = AnyTlsServerConfig::new("anytls-pass", cert_pem.clone(), key_pem);
    let (_, InboundAddress::Socket(anytls_addr)) = srv_engine
        .create_inbound(InboundSpec::AnyTls {
            listen: "127.0.0.1:0".parse().unwrap(),
            config: srv_cfg,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket");
    };

    let cli_policy = StaticPolicy::new();
    let cli_engine = Engine::new(cli_policy, Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let mut cli_cfg = AnyTlsClientConfig::new(Endpoint::Ip(anytls_addr), "anytls-pass");
    cli_cfg.server_name = Some("anytls.local".into());
    cli_cfg.ca_pem = Some(cert_pem);
    let cli_anytls = cli_engine
        .create_outbound(OutboundSpec::AnyTls {
            config: cli_cfg,
            carrier: cli_sys,
        })
        .unwrap();

    let dialers = cli_engine.outbound_dialer(cli_anytls).unwrap();
    let (ctx, _cancel) = Context::root();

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
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), udp.recv())
            .await
            .unwrap()
            .unwrap(),
        Bytes::from_static(b"anytls-uot-dgram")
    );
    drop(udp);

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
}

#[tokio::test]
async fn hysteria2_salamander_chained_over_socks5_tcp_and_fragmented_udp_and_drain() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (cert_pem, key_pem) = self_signed("hy2.local");

    let srv_policy = StaticPolicy::new();
    let srv_engine = Engine::new(srv_policy.clone(), Arc::new(DefaultPlatformHost));
    let srv_sys = srv_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    srv_policy.set_target(OutboundTarget::Direct(srv_sys));

    let (_, InboundAddress::Socket(socks_addr)) = srv_engine
        .create_inbound(InboundSpec::Socks5 {
            listen: "127.0.0.1:0".parse().unwrap(),
            credentials: None,
            udp_idle_timeout: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket");
    };

    let mut hy2_srv_cfg = Hysteria2ServerConfig::new("hy2-secret", cert_pem.clone(), key_pem);
    hy2_srv_cfg.obfs_password = Some("salamander-key".into());
    let (_, InboundAddress::Socket(hy2_addr)) = srv_engine
        .create_inbound(InboundSpec::Hysteria2 {
            listen: "127.0.0.1:0".parse().unwrap(),
            config: hy2_srv_cfg,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket");
    };

    // Chain Hysteria 2 (with Salamander) over SOCKS5 UDP over System.
    let cli_policy = StaticPolicy::new();
    let cli_engine = Engine::new(cli_policy, Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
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
            config: hy2_cli_cfg,
            carrier: cli_socks,
        })
        .unwrap();

    let dialers = cli_engine.outbound_dialer(cli_hy2).unwrap();
    let (ctx, _cancel) = Context::root();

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

    assert_eq!(
        cli_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(
        srv_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
}

#[tokio::test]
async fn admitted_hysteria2_conn_establishes_during_drain_and_retires_cleanly() {
    use plumbd_engine::ResourceId;

    let tcp_echo = spawn_tcp_echo().await;
    let (cert_pem, key_pem) = self_signed("hy2-drain.local");

    let srv_policy = StaticPolicy::new();
    let srv_engine = Engine::new(srv_policy.clone(), Arc::new(DefaultPlatformHost));
    let srv_sys = srv_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    srv_policy.set_target(OutboundTarget::Direct(srv_sys));

    let hy2_srv_cfg = Hysteria2ServerConfig::new("hy2-secret", cert_pem.clone(), key_pem);
    let (_, InboundAddress::Socket(hy2_addr)) = srv_engine
        .create_inbound(InboundSpec::Hysteria2 {
            listen: "127.0.0.1:0".parse().unwrap(),
            config: hy2_srv_cfg,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket");
    };

    let cli_engine = Engine::new(StaticPolicy::new(), Arc::new(DefaultPlatformHost));
    let cli_sys = cli_engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let mut hy2_cli_cfg = Hysteria2ClientConfig::new(Endpoint::Ip(hy2_addr), "hy2-secret");
    hy2_cli_cfg.server_name = Some("hy2-drain.local".into());
    hy2_cli_cfg.ca_pem = Some(cert_pem);
    let cli_hy2 = cli_engine
        .create_outbound(OutboundSpec::Hysteria2 {
            config: hy2_cli_cfg,
            carrier: cli_sys,
        })
        .unwrap();

    let (caller, _cancel) = Context::root();
    let mut conn1 = cli_engine
        .dial_tcp_via(
            &caller,
            OutboundTarget::Direct(cli_hy2),
            &Endpoint::Ip(tcp_echo),
        )
        .await
        .unwrap();
    let mut conn2 = cli_engine
        .dial_tcp_via(
            &caller,
            OutboundTarget::Direct(cli_hy2),
            &Endpoint::Ip(tcp_echo),
        )
        .await
        .unwrap();

    // Begin draining before either admitted lazy handle establishes.
    let drain = cli_engine.drain_resource(ResourceId::from(cli_hy2), None);
    tokio::pin!(drain);
    std::future::poll_fn(|cx| {
        use std::{future::Future, task::Poll};
        assert!(drain.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // Wait until drain has closed new admission and triggered `begin_drain`.
    tokio::time::timeout(Duration::from_secs(2), async {
        while cli_engine.outbound_dialer(cli_hy2).is_ok() {
            tokio::task::yield_now().await;
        }
    })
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
            .unwrap()
            .unwrap(),
        ShutdownOutcome::Drained
    );
    assert_eq!(
        srv_engine.drain(Some(Duration::from_secs(3))).await,
        ShutdownOutcome::Drained
    );
}
