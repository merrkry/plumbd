//! Network-change pool reset integration tests exercising `HostRuntime::reset_pools()`
//! across DNS TCP, AnyTLS, and Hysteria 2 pools, covering both idle pooled sessions
//! and sessions actively in use when a reset occurs.

#![cfg(all(
    feature = "anytls-inbound",
    feature = "anytls-outbound",
    feature = "hysteria2-inbound",
    feature = "hysteria2-outbound"
))]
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
    AnyDialer, BoxFuture, BoxStream, Context, DefaultPlatformHost, Endpoint, ShutdownOutcome,
    SocketHints, TcpConn, TcpDialer, UdpConn, UdpDialer,
};
use plumbd_dns::{DnsConfig, DnsUpstream};
use plumbd_engine::{
    DnsResolverId, DnsResolverSpec, Engine, InboundAddress, InboundSpec, OutboundId, OutboundSpec,
    OutboundTarget, Policy, RouteDecision, SessionInfo,
};
use plumbd_host::{EngineLauncher, HostConfig, HostRuntime, PreparedLaunch};
use plumbd_hysteria2::{Hysteria2ClientConfig, server::Hysteria2ServerConfig};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Notify,
};

struct CountingDialer {
    inner: Arc<dyn AnyDialer>,
    tcp_dials: Arc<AtomicUsize>,
    udp_dials: Arc<AtomicUsize>,
}

impl TcpDialer<SocketAddr> for CountingDialer {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        self.tcp_dials.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move { self.inner.dial_tcp(ctx, &Endpoint::Ip(addr)).await })
    }
}

impl UdpDialer<SocketAddr> for CountingDialer {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        self.udp_dials.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move { self.inner.dial_udp(ctx, &Endpoint::Ip(addr)).await })
    }
}

impl AnyDialer for CountingDialer {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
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
        fn prepare(&self) -> plumbd_host::Result<PreparedLaunch> {
            let dns_addr = self.dns_addr;
            let anytls_addr = self.anytls_addr;
            let anytls_cert = self.anytls_cert.clone();
            let hy2_addr = self.hy2_addr;
            let hy2_cert = self.hy2_cert.clone();
            let anytls_tcp_dials = self.anytls_tcp_dials.clone();
            let hy2_udp_dials = self.hy2_udp_dials.clone();
            let ids = self.ids.clone();
            Ok(PreparedLaunch {
                policy: StaticPolicy::new(),
                setup: Box::new(move |_startup_ctx, engine| {
                    Box::pin(async move {
                        let sys = engine.create_outbound(OutboundSpec::System {
                            hints: SocketHints::default(),
                        })?;
                        let sys_dialer = engine.outbound_dialer(sys)?;

                        let anytls_carrier = engine.create_outbound(OutboundSpec::Custom {
                            dialer: Arc::new(CountingDialer {
                                inner: sys_dialer.clone(),
                                tcp_dials: anytls_tcp_dials,
                                udp_dials: Arc::new(AtomicUsize::new(0)),
                            }),
                            uses: vec![sys],
                        })?;
                        let hy2_carrier = engine.create_outbound(OutboundSpec::Custom {
                            dialer: Arc::new(CountingDialer {
                                inner: sys_dialer,
                                tcp_dials: Arc::new(AtomicUsize::new(0)),
                                udp_dials: hy2_udp_dials,
                            }),
                            uses: vec![sys],
                        })?;

                        let resolver = engine.create_dns_resolver(DnsResolverSpec {
                            config: DnsConfig::new(DnsUpstream::Tcp {
                                server: Endpoint::Ip(dns_addr),
                            }),
                            carrier: sys,
                        })?;

                        let mut anytls_cfg =
                            AnyTlsClientConfig::new(Endpoint::Ip(anytls_addr), "reset-pass");
                        anytls_cfg.server_name = Some("anytls.reset.test".into());
                        anytls_cfg.ca_pem = Some(anytls_cert);
                        let anytls_out = engine.create_outbound(OutboundSpec::AnyTls {
                            config: anytls_cfg,
                            carrier: anytls_carrier,
                        })?;

                        let mut hy2_cfg =
                            Hysteria2ClientConfig::new(Endpoint::Ip(hy2_addr), "reset-pass");
                        hy2_cfg.server_name = Some("hy2.reset.test".into());
                        hy2_cfg.ca_pem = Some(hy2_cert);
                        let hy2_out = engine.create_outbound(OutboundSpec::Hysteria2 {
                            config: hy2_cfg,
                            carrier: hy2_carrier,
                        })?;

                        let _ = ids.set((resolver, anytls_out, hy2_out));
                        Ok(None)
                    })
                }),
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
                .dial_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap()
                .into_datapath(&ctx)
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
                .dial_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap()
                .into_datapath(&ctx)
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
        .dial_tcp_via(
            &ctx,
            OutboundTarget::Direct(anytls_out),
            &Endpoint::Ip(tcp_echo_addr),
        )
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    let mut active_hy2 = engine
        .dial_tcp_via(
            &ctx,
            OutboundTarget::Direct(hy2_out),
            &Endpoint::Ip(tcp_echo_addr),
        )
        .await
        .unwrap()
        .into_datapath(&ctx)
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
                .dial_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap()
                .into_datapath(&ctx)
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

/// Carrier dialer that stalls its first dial until dropped/cancelled (without
/// ever opening `gate`), letting tests verify that `reset_pools()` evicts and
/// cancels an in-flight `Connecting` slot so post-reset callers dial immediately.
struct GatedFirstDialer {
    inner: Arc<dyn AnyDialer>,
    tcp_dials: Arc<AtomicUsize>,
    udp_dials: Arc<AtomicUsize>,
    gate_tcp: bool,
    gate_udp: bool,
    first_entered: Arc<Notify>,
    first_aborted: Arc<Notify>,
    aborted_flag: Arc<AtomicBool>,
    gate: Arc<Notify>,
}

struct AbortSignalOnDrop {
    flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
    armed: bool,
}

impl Drop for AbortSignalOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
            self.notify.notify_waiters();
        }
    }
}

impl TcpDialer<SocketAddr> for GatedFirstDialer {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        let seq = self.tcp_dials.fetch_add(1, Ordering::AcqRel) + 1;
        if self.gate_tcp && seq == 1 {
            let entered = self.first_entered.clone();
            let gate = self.gate.clone();
            let aborted = self.first_aborted.clone();
            let flag = self.aborted_flag.clone();
            let inner = self.inner.clone();
            Box::pin(async move {
                let mut guard = AbortSignalOnDrop {
                    flag,
                    notify: aborted,
                    armed: true,
                };
                entered.notify_waiters();
                if let Err(cause) = ctx.run(gate.notified()).await {
                    return Err(plumbd_core::CoreError::Cancelled(cause));
                }
                guard.armed = false;
                inner.dial_tcp(ctx, &Endpoint::Ip(addr)).await
            })
        } else {
            Box::pin(async move { self.inner.dial_tcp(ctx, &Endpoint::Ip(addr)).await })
        }
    }
}

impl UdpDialer<SocketAddr> for GatedFirstDialer {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        let seq = self.udp_dials.fetch_add(1, Ordering::AcqRel) + 1;
        if self.gate_udp && seq == 1 {
            let entered = self.first_entered.clone();
            let gate = self.gate.clone();
            let aborted = self.first_aborted.clone();
            let flag = self.aborted_flag.clone();
            let inner = self.inner.clone();
            Box::pin(async move {
                let mut guard = AbortSignalOnDrop {
                    flag,
                    notify: aborted,
                    armed: true,
                };
                entered.notify_waiters();
                if let Err(cause) = ctx.run(gate.notified()).await {
                    return Err(plumbd_core::CoreError::Cancelled(cause));
                }
                guard.armed = false;
                inner.dial_udp(ctx, &Endpoint::Ip(addr)).await
            })
        } else {
            Box::pin(async move { self.inner.dial_udp(ctx, &Endpoint::Ip(addr)).await })
        }
    }
}

impl AnyDialer for GatedFirstDialer {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }
}

#[tokio::test]
async fn reset_pools_clears_inflight_dials_and_recovers_dns_and_hy2_callers() {
    let (dns_addr, _dns_accepts, _dns_queries, dns_task) = spawn_counting_tcp_dns().await;
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo(b"echo:").await;
    let (hy2_cert, hy2_key) = generate_self_signed("hy2.inflight.test");

    let backend_policy = StaticPolicy::new();
    let backend = Arc::new(Engine::new(
        backend_policy.clone(),
        Arc::new(DefaultPlatformHost),
    ));
    let backend_sys = backend
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    backend_policy.set(RouteDecision::Forward {
        outbound: OutboundTarget::Direct(backend_sys),
        destination: None,
    });
    let (_, InboundAddress::Socket(hy2_addr)) = backend
        .create_inbound(InboundSpec::Hysteria2 {
            listen: "127.0.0.1:0".parse().unwrap(),
            config: Hysteria2ServerConfig::new("inflight-pass", hy2_cert.clone(), hy2_key),
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address for Hysteria 2 inbound");
    };

    let dns_dials = Arc::new(AtomicUsize::new(0));
    let dns_entered = Arc::new(Notify::new());
    let dns_aborted = Arc::new(Notify::new());
    let dns_aborted_flag = Arc::new(AtomicBool::new(false));
    let dns_gate = Arc::new(Notify::new());

    let hy2_dials = Arc::new(AtomicUsize::new(0));
    let hy2_entered = Arc::new(Notify::new());
    let hy2_aborted = Arc::new(Notify::new());
    let hy2_aborted_flag = Arc::new(AtomicBool::new(false));
    let hy2_gate = Arc::new(Notify::new());

    struct InflightLauncher {
        dns_addr: SocketAddr,
        hy2_addr: SocketAddr,
        hy2_cert: Vec<u8>,
        dns_dials: Arc<AtomicUsize>,
        dns_entered: Arc<Notify>,
        dns_aborted: Arc<Notify>,
        dns_aborted_flag: Arc<AtomicBool>,
        dns_gate: Arc<Notify>,
        hy2_dials: Arc<AtomicUsize>,
        hy2_entered: Arc<Notify>,
        hy2_aborted: Arc<Notify>,
        hy2_aborted_flag: Arc<AtomicBool>,
        hy2_gate: Arc<Notify>,
        ids: Arc<OnceLock<(DnsResolverId, OutboundId)>>,
    }

    impl EngineLauncher for InflightLauncher {
        fn prepare(&self) -> plumbd_host::Result<PreparedLaunch> {
            let dns_addr = self.dns_addr;
            let hy2_addr = self.hy2_addr;
            let hy2_cert = self.hy2_cert.clone();
            let dns_dials = self.dns_dials.clone();
            let dns_entered = self.dns_entered.clone();
            let dns_aborted = self.dns_aborted.clone();
            let dns_aborted_flag = self.dns_aborted_flag.clone();
            let dns_gate = self.dns_gate.clone();
            let hy2_dials = self.hy2_dials.clone();
            let hy2_entered = self.hy2_entered.clone();
            let hy2_aborted = self.hy2_aborted.clone();
            let hy2_aborted_flag = self.hy2_aborted_flag.clone();
            let hy2_gate = self.hy2_gate.clone();
            let ids = self.ids.clone();
            Ok(PreparedLaunch {
                policy: StaticPolicy::new(),
                setup: Box::new(move |_startup_ctx, engine| {
                    Box::pin(async move {
                        let sys = engine.create_outbound(OutboundSpec::System {
                            hints: SocketHints::default(),
                        })?;
                        let sys_dialer = engine.outbound_dialer(sys)?;

                        let dns_carrier = engine.create_outbound(OutboundSpec::Custom {
                            dialer: Arc::new(GatedFirstDialer {
                                inner: sys_dialer.clone(),
                                tcp_dials: dns_dials,
                                udp_dials: Arc::new(AtomicUsize::new(0)),
                                gate_tcp: true,
                                gate_udp: false,
                                first_entered: dns_entered,
                                first_aborted: dns_aborted,
                                aborted_flag: dns_aborted_flag,
                                gate: dns_gate,
                            }),
                            uses: vec![sys],
                        })?;

                        let hy2_carrier = engine.create_outbound(OutboundSpec::Custom {
                            dialer: Arc::new(GatedFirstDialer {
                                inner: sys_dialer,
                                tcp_dials: Arc::new(AtomicUsize::new(0)),
                                udp_dials: hy2_dials,
                                gate_tcp: false,
                                gate_udp: true,
                                first_entered: hy2_entered,
                                first_aborted: hy2_aborted,
                                aborted_flag: hy2_aborted_flag,
                                gate: hy2_gate,
                            }),
                            uses: vec![sys],
                        })?;

                        let resolver = engine.create_dns_resolver(DnsResolverSpec {
                            config: DnsConfig::new(DnsUpstream::Tcp {
                                server: Endpoint::Ip(dns_addr),
                            }),
                            carrier: dns_carrier,
                        })?;

                        let mut hy2_cfg =
                            Hysteria2ClientConfig::new(Endpoint::Ip(hy2_addr), "inflight-pass");
                        hy2_cfg.server_name = Some("hy2.inflight.test".into());
                        hy2_cfg.ca_pem = Some(hy2_cert);
                        let hy2_out = engine.create_outbound(OutboundSpec::Hysteria2 {
                            config: hy2_cfg,
                            carrier: hy2_carrier,
                        })?;

                        let _ = ids.set((resolver, hy2_out));
                        Ok(None)
                    })
                }),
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
        .start(Arc::new(InflightLauncher {
            dns_addr,
            hy2_addr,
            hy2_cert,
            dns_dials: dns_dials.clone(),
            dns_entered: dns_entered.clone(),
            dns_aborted: dns_aborted.clone(),
            dns_aborted_flag: dns_aborted_flag.clone(),
            dns_gate: dns_gate.clone(),
            hy2_dials: hy2_dials.clone(),
            hy2_entered: hy2_entered.clone(),
            hy2_aborted: hy2_aborted.clone(),
            hy2_aborted_flag: hy2_aborted_flag.clone(),
            hy2_gate: hy2_gate.clone(),
            ids: ids.clone(),
        }))
        .await
        .unwrap();

    let &(resolver_id, hy2_out) = ids.get().unwrap();
    let (ctx, _cancel) = Context::root();

    // Start pre-reset callers whose first dials stall inside `Connecting`.
    let dns_wait_entered = dns_entered.notified();
    let hy2_wait_entered = hy2_entered.notified();
    tokio::pin!(dns_wait_entered);
    tokio::pin!(hy2_wait_entered);
    dns_wait_entered.as_mut().enable();
    hy2_wait_entered.as_mut().enable();

    let dns_first = {
        let eng = engine.clone();
        let c = ctx.clone();
        tokio::spawn(async move { eng.resolve_ips(&c, resolver_id, "inflight.test").await })
    };
    let hy2_first = {
        let eng = engine.clone();
        let c = ctx.clone();
        tokio::spawn(async move {
            let conn = eng
                .dial_tcp_via(
                    &c,
                    OutboundTarget::Direct(hy2_out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await?;
            conn.into_datapath(&c)
                .await
                .map_err(plumbd_engine::EngineError::Core)
        })
    };

    tokio::time::timeout(Duration::from_secs(2), dns_wait_entered)
        .await
        .expect("DNS first dial should enter carrier");
    tokio::time::timeout(Duration::from_secs(2), hy2_wait_entered)
        .await
        .expect("Hysteria 2 first dial should enter carrier");
    assert_eq!(dns_dials.load(Ordering::Acquire), 1);
    assert_eq!(hy2_dials.load(Ordering::Acquire), 1);

    // Arm abort notifications before calling `reset_pools()`.
    let dns_wait_aborted = dns_aborted.notified();
    let hy2_wait_aborted = hy2_aborted.notified();
    tokio::pin!(dns_wait_aborted);
    tokio::pin!(hy2_wait_aborted);
    dns_wait_aborted.as_mut().enable();
    hy2_wait_aborted.as_mut().enable();

    // Trigger network-change reset while BOTH pools are in `Connecting`.
    // The gates are never opened; both stale dials must be aborted promptly.
    host.reset_pools();

    if !dns_aborted_flag.load(Ordering::Acquire) {
        tokio::time::timeout(Duration::from_secs(2), dns_wait_aborted)
            .await
            .expect("reset_pools must cancel stalled DNS dial");
    }
    if !hy2_aborted_flag.load(Ordering::Acquire) {
        tokio::time::timeout(Duration::from_secs(2), hy2_wait_aborted)
            .await
            .expect("reset_pools must cancel stalled Hysteria 2 dial");
    }

    // Post-reset callers must succeed immediately on fresh dial #2 without waiting on dial #1.
    let dns_post = tokio::time::timeout(
        Duration::from_secs(3),
        engine.resolve_ips(&ctx, resolver_id, "post-reset.test"),
    )
    .await
    .expect("post-reset DNS lookup must not block on pre-reset dial")
    .unwrap();
    assert_eq!(dns_post, vec![Ipv4Addr::LOCALHOST]);

    let mut hy2_post = tokio::time::timeout(Duration::from_secs(3), async {
        let conn = engine
            .dial_tcp_via(
                &ctx,
                OutboundTarget::Direct(hy2_out),
                &Endpoint::Ip(tcp_echo_addr),
            )
            .await?;
        conn.into_datapath(&ctx)
            .await
            .map_err(plumbd_engine::EngineError::Core)
    })
    .await
    .expect("post-reset Hysteria 2 dial must not block on pre-reset dial")
    .unwrap();
    echo_round_trip(&mut hy2_post, b"post").await;
    close_stream_cleanly(hy2_post).await;

    // Pre-reset callers also recover onto the post-reset dial instead of failing with Closed.
    let dns_first_res = tokio::time::timeout(Duration::from_secs(3), dns_first)
        .await
        .expect("pre-reset DNS caller should finish after recovery")
        .unwrap()
        .unwrap();
    assert_eq!(dns_first_res, vec![Ipv4Addr::LOCALHOST]);

    let mut hy2_first_stream = tokio::time::timeout(Duration::from_secs(3), hy2_first)
        .await
        .expect("pre-reset Hysteria 2 caller should finish after recovery")
        .unwrap()
        .unwrap();
    echo_round_trip(&mut hy2_first_stream, b"rec").await;
    close_stream_cleanly(hy2_first_stream).await;

    // Both pools must have dialed exactly twice (aborted dial #1 + shared post-reset dial #2),
    // and subsequent requests must continue reusing dial #2.
    assert_eq!(dns_dials.load(Ordering::Acquire), 2);
    assert_eq!(hy2_dials.load(Ordering::Acquire), 2);

    assert_eq!(
        engine
            .resolve_ips(&ctx, resolver_id, "reuse-after-reset.test")
            .await
            .unwrap(),
        vec![Ipv4Addr::LOCALHOST]
    );
    let mut hy2_reuse = engine
        .dial_tcp_via(
            &ctx,
            OutboundTarget::Direct(hy2_out),
            &Endpoint::Ip(tcp_echo_addr),
        )
        .await
        .unwrap()
        .into_datapath(&ctx)
        .await
        .unwrap();
    echo_round_trip(&mut hy2_reuse, b"reuse").await;
    close_stream_cleanly(hy2_reuse).await;

    assert_eq!(dns_dials.load(Ordering::Acquire), 2);
    assert_eq!(hy2_dials.load(Ordering::Acquire), 2);

    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(
        backend.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    dns_task.abort();
    tcp_echo_task.abort();
}
