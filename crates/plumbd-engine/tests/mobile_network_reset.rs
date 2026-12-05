//! Network-change pool reset integration tests exercising `HostRuntime::reset_pools()`
//! across DNS TCP, AnyTLS, and Hysteria 2 pools, covering both idle pooled sessions
//! and sessions actively in use when a reset occurs.

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test asserts setup and protocol responses"
)]

use hickory_proto::{
    op::Message,
    rr::{RData, Record, RecordType, rdata::A},
    serialize::binary::{BinDecodable, BinEncodable},
};
use plumbd_anytls::{AnyTlsClientConfig, server::AnyTlsServerConfig};
use plumbd_core::{
    BoxFuture, BoxStream, Connector, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome,
    SocketHints, UdpFlow,
};
use plumbd_dns::{DnsConfig, DnsUpstream};
use plumbd_engine::{
    DnsResolverId, DnsResolverSpec, Engine, InboundAddress, InboundSpec, OutboundId, OutboundSpec,
    OutboundTarget, Policy, RouteDecision, SessionInfo,
};
use plumbd_host::{EngineLauncher, HostConfig, HostRuntime, ShutdownHook};
use plumbd_hysteria2::{Hysteria2ClientConfig, server::Hysteria2ServerConfig};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct CountingConnector {
    inner: Arc<dyn Connector>,
    tcp_dials: Arc<AtomicUsize>,
    udp_dials: Arc<AtomicUsize>,
}

impl Connector for CountingConnector {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
        self.tcp_dials.fetch_add(1, Ordering::AcqRel);
        self.inner.connect_tcp(ctx, target)
    }

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpFlow>> {
        self.udp_dials.fetch_add(1, Ordering::AcqRel);
        self.inner.connect_udp_flow(ctx, target)
    }
}

struct StaticPolicy {
    decision: OnceLock<RouteDecision>,
}

impl StaticPolicy {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            decision: OnceLock::new(),
        })
    }

    fn set(&self, decision: RouteDecision) {
        let _ = self.decision.set(decision);
    }
}

impl Policy for StaticPolicy {
    fn route<'a>(
        &'a self,
        _ctx: &'a Context,
        _info: SessionInfo,
    ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
        let decision = self
            .decision
            .get()
            .cloned()
            .unwrap_or(RouteDecision::Reject);
        Box::pin(async move { Ok(decision) })
    }
}

fn generate_self_signed(host: &str) -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    (
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    )
}

async fn spawn_counting_tcp_dns() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let queries = Arc::new(AtomicUsize::new(0));
    let accepts_srv = accepts.clone();
    let queries_srv = queries.clone();

    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::AcqRel);
            let queries_conn = queries_srv.clone();
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 2];
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut req_buf = vec![0u8; len];
                    if sock.read_exact(&mut req_buf).await.is_err() {
                        break;
                    }
                    let Ok(req) = Message::from_bytes(&req_buf) else {
                        break;
                    };
                    let Some(q) = req.queries.first() else {
                        break;
                    };
                    let mut reply = Message::response(req.metadata.id, req.metadata.op_code);
                    reply.metadata.recursion_desired = req.metadata.recursion_desired;
                    reply.metadata.recursion_available = true;
                    reply.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        queries_conn.fetch_add(1, Ordering::AcqRel);
                        reply.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::LOCALHOST)),
                        ));
                    }
                    let Ok(wire) = reply.to_bytes() else {
                        break;
                    };
                    let out_len = u16::try_from(wire.len()).unwrap().to_be_bytes();
                    if sock.write_all(&out_len).await.is_err()
                        || sock.write_all(&wire).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    (addr, accepts, queries, task)
}

async fn spawn_tcp_echo(tag: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(tag).await.is_err() || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn echo_round_trip(stream: &mut BoxStream, msg: &[u8]) {
    stream.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; 5 + msg.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf[..5], b"echo:");
    assert_eq!(&buf[5..], msg);
}

async fn close_stream_cleanly(mut stream: BoxStream) {
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0u8; 1]).await.unwrap(), 0);
    drop(stream);
}

#[tokio::test]
async fn reset_pools_evicts_idle_and_in_use_sessions_across_dns_anytls_and_hy2() {
    let (dns_addr, dns_accepts, dns_queries, dns_task) = spawn_counting_tcp_dns().await;
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo(b"echo:").await;

    let (anytls_cert, anytls_key) = generate_self_signed("anytls.reset.test");
    let (hy2_cert, hy2_key) = generate_self_signed("hy2.reset.test");

    let backend_policy = StaticPolicy::new();
    let backend = Arc::new(Engine::new(
        backend_policy.clone(),
        Arc::new(DefaultPlatformHost),
    ));
    let backend_sys = backend
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
            dns: None,
        })
        .unwrap();
    backend_policy.set(RouteDecision::Forward {
        outbound: OutboundTarget::Direct(backend_sys),
        destination: None,
    });
    let (_, InboundAddress::Socket(anytls_addr)) = backend
        .create_inbound(InboundSpec::AnyTls {
            listen: "127.0.0.1:0".parse().unwrap(),
            config: AnyTlsServerConfig::new("reset-pass", anytls_cert.clone(), anytls_key),
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address for AnyTLS inbound");
    };
    let (_, InboundAddress::Socket(hy2_addr)) = backend
        .create_inbound(InboundSpec::Hysteria2 {
            listen: "127.0.0.1:0".parse().unwrap(),
            config: Hysteria2ServerConfig::new("reset-pass", hy2_cert.clone(), hy2_key),
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address for Hysteria 2 inbound");
    };

    let anytls_tcp_dials = Arc::new(AtomicUsize::new(0));
    let hy2_udp_dials = Arc::new(AtomicUsize::new(0));

    struct ResetLauncher {
        dns_addr: SocketAddr,
        anytls_addr: SocketAddr,
        anytls_cert: Vec<u8>,
        hy2_addr: SocketAddr,
        hy2_cert: Vec<u8>,
        anytls_tcp_dials: Arc<AtomicUsize>,
        hy2_udp_dials: Arc<AtomicUsize>,
        ids: Arc<OnceLock<(DnsResolverId, OutboundId, OutboundId)>>,
    }

    impl EngineLauncher for ResetLauncher {
        fn create_policy(&self) -> Arc<dyn Policy> {
            StaticPolicy::new()
        }

        fn setup<'a>(
            &'a self,
            _startup_ctx: Context,
            engine: Arc<Engine>,
        ) -> BoxFuture<'a, plumbd_host::Result<Option<ShutdownHook>>> {
            Box::pin(async move {
                let sys = engine.create_outbound(OutboundSpec::System {
                    hints: SocketHints::default(),
                    dns: None,
                })?;
                let sys_conn = engine.outbound_connector(sys)?;

                let anytls_carrier = engine.create_outbound(OutboundSpec::Custom {
                    connector: Arc::new(CountingConnector {
                        inner: sys_conn.clone(),
                        tcp_dials: self.anytls_tcp_dials.clone(),
                        udp_dials: Arc::new(AtomicUsize::new(0)),
                    }),
                    uses: vec![sys],
                })?;
                let hy2_carrier = engine.create_outbound(OutboundSpec::Custom {
                    connector: Arc::new(CountingConnector {
                        inner: sys_conn,
                        tcp_dials: Arc::new(AtomicUsize::new(0)),
                        udp_dials: self.hy2_udp_dials.clone(),
                    }),
                    uses: vec![sys],
                })?;

                let resolver = engine.create_dns_resolver(DnsResolverSpec {
                    config: DnsConfig::new(DnsUpstream::Tcp {
                        server: Endpoint::Ip(self.dns_addr),
                    }),
                    carrier: Some(sys),
                })?;

                let mut anytls_cfg =
                    AnyTlsClientConfig::new(Endpoint::Ip(self.anytls_addr), "reset-pass");
                anytls_cfg.server_name = Some("anytls.reset.test".into());
                anytls_cfg.ca_pem = Some(self.anytls_cert.clone());
                let anytls_out = engine.create_outbound(OutboundSpec::AnyTls {
                    config: anytls_cfg,
                    carrier: anytls_carrier,
                })?;

                let mut hy2_cfg =
                    Hysteria2ClientConfig::new(Endpoint::Ip(self.hy2_addr), "reset-pass");
                hy2_cfg.server_name = Some("hy2.reset.test".into());
                hy2_cfg.ca_pem = Some(self.hy2_cert.clone());
                let hy2_out = engine.create_outbound(OutboundSpec::Hysteria2 {
                    config: hy2_cfg,
                    carrier: hy2_carrier,
                })?;

                let _ = self.ids.set((resolver, anytls_out, hy2_out));
                Ok(None)
            })
        }
    }

    let host = HostRuntime::new(
        Arc::new(DefaultPlatformHost),
        HostConfig {
            shutdown_timeout: Duration::from_secs(5),
        },
    );
    let ids = Arc::new(OnceLock::new());
    let engine = host
        .start(Arc::new(ResetLauncher {
            dns_addr,
            anytls_addr,
            anytls_cert,
            hy2_addr,
            hy2_cert,
            anytls_tcp_dials: anytls_tcp_dials.clone(),
            hy2_udp_dials: hy2_udp_dials.clone(),
            ids: ids.clone(),
        }))
        .await
        .unwrap();

    let &(resolver_id, anytls_out, hy2_out) = ids.get().unwrap();
    let (ctx, _cancel) = Context::root();

    // 1. Warm DNS TCP pool + response cache (2 lookups -> 1 TCP accept, 1 A query).
    assert_eq!(
        engine
            .resolve_ips(&ctx, resolver_id, "mobile.test")
            .await
            .unwrap(),
        vec![Ipv4Addr::LOCALHOST]
    );
    assert_eq!(
        engine
            .resolve_ips(&ctx, resolver_id, "mobile.test")
            .await
            .unwrap(),
        vec![Ipv4Addr::LOCALHOST]
    );
    assert_eq!(dns_accepts.load(Ordering::Acquire), 1);
    assert_eq!(dns_queries.load(Ordering::Acquire), 1);

    // 2. Warm idle AnyTLS and Hysteria 2 pools (2 sequential streams reuse 1 carrier dial each).
    for (out, dials, label) in [
        (anytls_out, &anytls_tcp_dials, "anytls"),
        (hy2_out, &hy2_udp_dials, "hy2"),
    ] {
        for msg in [b"i1", b"i2"] {
            let mut s = engine
                .connect_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap();
            echo_round_trip(&mut s, msg).await;
            close_stream_cleanly(s).await;
        }
        assert_eq!(
            dials.load(Ordering::Acquire),
            1,
            "{label} should reuse one pooled session before reset"
        );
    }

    // 3. Reset while all pools are idle: DNS cache + TCP pool, AnyTLS idle pool, and
    // Hysteria 2 idle session must all be evicted, while post-reset pooling keeps working.
    host.reset_pools();

    assert_eq!(
        engine
            .resolve_ips(&ctx, resolver_id, "mobile.test")
            .await
            .unwrap(),
        vec![Ipv4Addr::LOCALHOST]
    );
    assert_eq!(dns_accepts.load(Ordering::Acquire), 2);
    assert_eq!(dns_queries.load(Ordering::Acquire), 2);
    // Caching must remain active after reset.
    assert_eq!(
        engine
            .resolve_ips(&ctx, resolver_id, "mobile.test")
            .await
            .unwrap(),
        vec![Ipv4Addr::LOCALHOST]
    );
    assert_eq!(dns_queries.load(Ordering::Acquire), 2);

    for (out, dials, label) in [
        (anytls_out, &anytls_tcp_dials, "anytls"),
        (hy2_out, &hy2_udp_dials, "hy2"),
    ] {
        for msg in [b"r1", b"r2"] {
            let mut s = engine
                .connect_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap();
            echo_round_trip(&mut s, msg).await;
            close_stream_cleanly(s).await;
        }
        assert_eq!(
            dials.load(Ordering::Acquire),
            2,
            "{label} must dial a fresh session after idle reset and reuse it"
        );
    }

    // 4. Reset while streams are actively in use on BOTH AnyTLS and Hysteria 2:
    // the open streams must keep working across `reset_pools()`, and once they close,
    // neither pre-reset session may be recycled into the pool (next dial must be #3).
    let mut active_anytls = engine
        .connect_tcp_via(
            &ctx,
            OutboundTarget::Direct(anytls_out),
            &Endpoint::Ip(tcp_echo_addr),
        )
        .await
        .unwrap();
    let mut active_hy2 = engine
        .connect_tcp_via(
            &ctx,
            OutboundTarget::Direct(hy2_out),
            &Endpoint::Ip(tcp_echo_addr),
        )
        .await
        .unwrap();
    echo_round_trip(&mut active_anytls, b"pre").await;
    echo_round_trip(&mut active_hy2, b"pre").await;
    assert_eq!(anytls_tcp_dials.load(Ordering::Acquire), 2);
    assert_eq!(hy2_udp_dials.load(Ordering::Acquire), 2);

    host.reset_pools();

    // Active streams remain usable across the network-change reset.
    echo_round_trip(&mut active_anytls, b"mid").await;
    echo_round_trip(&mut active_hy2, b"mid").await;
    close_stream_cleanly(active_anytls).await;
    close_stream_cleanly(active_hy2).await;

    // Subsequent connections must open a fresh session (#3) and then reuse it (#3).
    for (out, dials, label) in [
        (anytls_out, &anytls_tcp_dials, "anytls"),
        (hy2_out, &hy2_udp_dials, "hy2"),
    ] {
        for msg in [b"p1", b"p2"] {
            let mut s = engine
                .connect_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap();
            echo_round_trip(&mut s, msg).await;
            close_stream_cleanly(s).await;
        }
        assert_eq!(
            dials.load(Ordering::Acquire),
            3,
            "{label} must not recycle a session that was active during reset_pools"
        );
    }

    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(
        backend.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    dns_task.abort();
    tcp_echo_task.abort();
}
