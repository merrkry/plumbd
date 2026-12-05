//! Mobile host-shell integration tests exercising Android/iOS-style contracts:
//! - `PlatformHost::configure_socket` loop-avoidance `protect(fd)` callback
//! - `HostRuntime::reset_pools()` / `Engine::reset_pools()` across DNS, AnyTLS,
//!   and Hysteria 2 pools without disabling subsequent connection pooling
//! - External TUN `OwnedFd` preservation across `reset_pools()` and serial
//!   `HostRuntime::restart()` reloads.

#![cfg(all(unix, feature = "server"))]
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
    BoxFuture, Context, DefaultPlatformHost, Endpoint, PlatformHost, ShutdownOutcome, SocketHints,
    TunAddress, TunConfig,
};
use plumbd_dns::{DnsConfig, DnsUpstream};
use plumbd_engine::{
    DnsResolverSpec, Engine, InboundAddress, InboundSpec, OutboundSpec, OutboundTarget, Policy,
    RouteDecision, SessionInfo,
};
use plumbd_host::{EngineLauncher, HostConfig, HostRuntime, ShutdownHook};
use plumbd_hysteria2::{Hysteria2ClientConfig, server::Hysteria2ServerConfig};
use rustix::{
    io::{read, write},
    net::{AddressFamily, SocketFlags, SocketType, socketpair},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

struct MobilePlatformHost {
    tun_fd: Arc<OwnedFd>,
    protected_sockets: AtomicUsize,
    unprotected_sockets: AtomicUsize,
}

impl MobilePlatformHost {
    fn new(tun_fd: Arc<OwnedFd>) -> Self {
        Self {
            tun_fd,
            protected_sockets: AtomicUsize::new(0),
            unprotected_sockets: AtomicUsize::new(0),
        }
    }

    fn protected(&self) -> usize {
        self.protected_sockets.load(Ordering::Acquire)
    }

    fn unprotected(&self) -> usize {
        self.unprotected_sockets.load(Ordering::Acquire)
    }
}

impl PlatformHost for MobilePlatformHost {
    fn configure_socket(
        &self,
        socket: &socket2::Socket,
        hints: &SocketHints,
    ) -> plumbd_core::Result<()> {
        if hints.protect {
            self.protected_sockets.fetch_add(1, Ordering::AcqRel);
        } else {
            self.unprotected_sockets.fetch_add(1, Ordering::AcqRel);
        }
        DefaultPlatformHost.configure_socket(socket, hints)
    }

    fn external_tun_fd(&self, _config: &TunConfig) -> plumbd_core::Result<Option<Arc<OwnedFd>>> {
        Ok(Some(self.tun_fd.clone()))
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

fn checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for chunk in chunks {
        let (pairs, rem) = chunk.as_chunks::<2>();
        for &pair in pairs {
            sum += u32::from(u16::from_be_bytes(pair));
        }
        if let [odd] = rem {
            sum += u32::from(*odd) << 8;
        }
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn encode_ipv4_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (SocketAddr::V4(s), SocketAddr::V4(d)) = (src, dst) else {
        panic!("expected IPv4 endpoints");
    };
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&s.ip().octets());
    pkt[16..20].copy_from_slice(&d.ip().octets());
    let ip_csum = checksum(&[&pkt[..20]]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&s.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&d.port().to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&s.ip().octets());
    pseudo[4..8].copy_from_slice(&d.ip().octets());
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let udp_csum = checksum(&[&pseudo, &pkt[20..]]);
    pkt[26..28].copy_from_slice(&if udp_csum == 0 { 0xffff } else { udp_csum }.to_be_bytes());
    pkt
}

/// Minimal TCP DNS server that counts accepted TCP connections and A queries.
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
                            RData::A(A(Ipv4Addr::new(127, 0, 0, 1))),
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

async fn spawn_udp_echo(tag: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let mut out = tag.to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&out, peer).await;
        }
    });
    (addr, task)
}

#[tokio::test]
async fn mobile_host_protect_reset_pools_and_external_tun_fd_restart() {
    let (tun_fd, peer_fd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let tun_fd = Arc::new(tun_fd);
    let peer_fd = Arc::new(peer_fd);
    let raw_tun_fd = tun_fd.as_raw_fd();

    let (dns_addr, dns_accepts, dns_queries, dns_task) = spawn_counting_tcp_dns().await;
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo(b"echo:").await;
    let (udp_gen1_addr, udp_gen1_task) = spawn_udp_echo(b"gen1:").await;
    let (udp_gen2_addr, udp_gen2_task) = spawn_udp_echo(b"gen2:").await;

    // Spin up a separate backend engine serving AnyTLS + Hysteria 2 servers.
    let (anytls_cert, anytls_key) = generate_self_signed("anytls.mobile.test");
    let (hy2_cert, hy2_key) = generate_self_signed("hy2.mobile.test");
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
            config: AnyTlsServerConfig::new("mobile-pass", anytls_cert.clone(), anytls_key),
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
            config: Hysteria2ServerConfig::new("mobile-pass", hy2_cert.clone(), hy2_key),
            sniff: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected socket address for Hysteria 2 inbound");
    };

    let platform = Arc::new(MobilePlatformHost::new(tun_fd.clone()));
    let host = HostRuntime::new(
        platform.clone(),
        HostConfig {
            shutdown_timeout: Duration::from_secs(5),
        },
    );

    struct MobileGen1Launcher {
        dns_addr: SocketAddr,
        anytls_addr: SocketAddr,
        anytls_cert: Vec<u8>,
        hy2_addr: SocketAddr,
        hy2_cert: Vec<u8>,
        udp_target: SocketAddr,
        policy: Arc<StaticPolicy>,
        ids: Arc<
            OnceLock<(
                plumbd_engine::DnsResolverId,
                plumbd_engine::OutboundId,
                plumbd_engine::OutboundId,
                plumbd_engine::OutboundId,
            )>,
        >,
    }

    impl EngineLauncher for MobileGen1Launcher {
        fn create_policy(&self) -> Arc<dyn Policy> {
            self.policy.clone()
        }

        fn setup<'a>(
            &'a self,
            _startup_ctx: Context,
            engine: Arc<Engine>,
        ) -> BoxFuture<'a, plumbd_host::Result<Option<ShutdownHook>>> {
            Box::pin(async move {
                let protected_sys = engine.create_outbound(OutboundSpec::System {
                    hints: SocketHints {
                        protect: true,
                        mark: None,
                        interface: None,
                    },
                    dns: None,
                })?;
                let unprotected_sys = engine.create_outbound(OutboundSpec::System {
                    hints: SocketHints {
                        protect: false,
                        mark: None,
                        interface: None,
                    },
                    dns: None,
                })?;
                let resolver = engine.create_dns_resolver(DnsResolverSpec {
                    config: DnsConfig::new(DnsUpstream::Tcp {
                        server: Endpoint::Ip(self.dns_addr),
                    }),
                    carrier: Some(protected_sys),
                })?;

                let mut anytls_cfg =
                    AnyTlsClientConfig::new(Endpoint::Ip(self.anytls_addr), "mobile-pass");
                anytls_cfg.server_name = Some("anytls.mobile.test".into());
                anytls_cfg.ca_pem = Some(self.anytls_cert.clone());
                let anytls_out = engine.create_outbound(OutboundSpec::AnyTls {
                    config: anytls_cfg,
                    carrier: protected_sys,
                })?;

                let mut hy2_cfg =
                    Hysteria2ClientConfig::new(Endpoint::Ip(self.hy2_addr), "mobile-pass");
                hy2_cfg.server_name = Some("hy2.mobile.test".into());
                hy2_cfg.ca_pem = Some(self.hy2_cert.clone());
                let hy2_out = engine.create_outbound(OutboundSpec::Hysteria2 {
                    config: hy2_cfg,
                    carrier: protected_sys,
                })?;

                self.policy.set(RouteDecision::Forward {
                    outbound: OutboundTarget::Direct(protected_sys),
                    destination: Some(Endpoint::Ip(self.udp_target)),
                });

                let (_tun_id, addr) = engine
                    .create_inbound(InboundSpec::Tun {
                        config: TunConfig {
                            name: "vpn-fd0".into(),
                            mtu: 1500,
                            addresses: vec![TunAddress {
                                address: "198.18.0.1".parse().unwrap(),
                                prefix: 24,
                            }],
                            udp_idle_timeout: Some(Duration::from_secs(30)),
                        },
                        sniff: None,
                    })
                    .await?;
                assert_eq!(addr, InboundAddress::Tun("vpn-fd0".into()));

                let _ = self
                    .ids
                    .set((resolver, anytls_out, hy2_out, unprotected_sys));
                Ok(None)
            })
        }
    }

    let ids = Arc::new(OnceLock::new());
    let engine = host
        .start(Arc::new(MobileGen1Launcher {
            dns_addr,
            anytls_addr,
            anytls_cert,
            hy2_addr,
            hy2_cert,
            udp_target: udp_gen1_addr,
            policy: StaticPolicy::new(),
            ids: ids.clone(),
        }))
        .await
        .unwrap();

    let &(resolver_id, anytls_out, hy2_out, unprotected_sys) = ids.get().unwrap();
    let (ctx, _cancel) = Context::root();

    // 1. Verify `SocketHints::protect = false` invokes `configure_socket` without protecting.
    let mut direct_unprotected = engine
        .connect_tcp_via(
            &ctx,
            OutboundTarget::Direct(unprotected_sys),
            &Endpoint::Ip(tcp_echo_addr),
        )
        .await
        .unwrap();
    direct_unprotected.write_all(b"u1").await.unwrap();
    let mut r = [0u8; 7];
    direct_unprotected.read_exact(&mut r).await.unwrap();
    assert_eq!(&r, b"echo:u1");
    drop(direct_unprotected);
    assert_eq!(platform.unprotected(), 1);
    assert_eq!(platform.protected(), 0);

    // 2. Warm DNS TCP pool + response cache (2 resolves -> 1 TCP accept, 1 A query).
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
    let protected_after_dns = platform.protected();
    assert!(protected_after_dns >= 1);

    // 3. Warm AnyTLS and Hysteria 2 pools: two sequential requests each should reuse 1 carrier socket.
    for out in [anytls_out, hy2_out] {
        for msg in [b"a1", b"a2"] {
            let mut s = engine
                .connect_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap();
            s.write_all(msg).await.unwrap();
            let mut buf = [0u8; 7];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf[..5], b"echo:");
            assert_eq!(&buf[5..], msg);
            s.shutdown().await.unwrap();
            assert_eq!(s.read(&mut [0u8; 1]).await.unwrap(), 0);
            drop(s);
        }
    }
    let protected_before_reset = platform.protected();
    // 1 (DNS TCP) + 1 (AnyTLS TLS) + 1 (Hysteria 2 QUIC UDP) = 3 protected carrier dials.
    assert_eq!(protected_before_reset, 3);

    // 4. Simulate mobile network change via `HostRuntime::reset_pools()`.
    host.reset_pools();

    // DNS cache and TCP pool must both be cleared -> next lookup dials a 2nd protected TCP socket.
    assert_eq!(
        engine
            .resolve_ips(&ctx, resolver_id, "mobile.test")
            .await
            .unwrap(),
        vec![Ipv4Addr::LOCALHOST]
    );
    assert_eq!(dns_accepts.load(Ordering::Acquire), 2);
    assert_eq!(dns_queries.load(Ordering::Acquire), 2);
    // Caching must still work after reset.
    assert_eq!(
        engine
            .resolve_ips(&ctx, resolver_id, "mobile.test")
            .await
            .unwrap(),
        vec![Ipv4Addr::LOCALHOST]
    );
    assert_eq!(dns_queries.load(Ordering::Acquire), 2);

    // AnyTLS and Hysteria 2 must each dial a fresh protected session after reset,
    // and then reuse it on the second stream (proving pooling stays enabled).
    for out in [anytls_out, hy2_out] {
        for msg in [b"b1", b"b2"] {
            let mut s = engine
                .connect_tcp_via(
                    &ctx,
                    OutboundTarget::Direct(out),
                    &Endpoint::Ip(tcp_echo_addr),
                )
                .await
                .unwrap();
            s.write_all(msg).await.unwrap();
            let mut buf = [0u8; 7];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf[..5], b"echo:");
            assert_eq!(&buf[5..], msg);
            s.shutdown().await.unwrap();
            assert_eq!(s.read(&mut [0u8; 1]).await.unwrap(), 0);
            drop(s);
        }
    }
    // 3 before reset + 3 fresh post-reset dials (DNS, AnyTLS, Hysteria 2) = 6 total.
    assert_eq!(platform.protected(), 6);

    // 5. Send a UDP packet through the external TUN fd before restart.
    let src: SocketAddr = "198.18.0.2:55101".parse().unwrap();
    let dst: SocketAddr = "203.0.113.55:9999".parse().unwrap();
    write(&peer_fd, &encode_ipv4_udp(src, dst, b"one")).unwrap();
    let n = tokio::task::spawn_blocking({
        let peer_fd = peer_fd.clone();
        move || -> usize {
            let mut buf = [0u8; 2048];
            let n = read(&peer_fd, &mut buf).unwrap();
            assert_eq!(&buf[28..n], b"gen1:one");
            n
        }
    })
    .await
    .unwrap();
    assert!(n > 28);

    // 6. Restart policy/engine serially on the same HostRuntime; external TUN fd must stay open.
    struct MobileGen2Launcher {
        udp_target: SocketAddr,
        policy: Arc<StaticPolicy>,
    }
    impl EngineLauncher for MobileGen2Launcher {
        fn create_policy(&self) -> Arc<dyn Policy> {
            self.policy.clone()
        }
        fn setup<'a>(
            &'a self,
            _startup_ctx: Context,
            engine: Arc<Engine>,
        ) -> BoxFuture<'a, plumbd_host::Result<Option<ShutdownHook>>> {
            Box::pin(async move {
                let protected_sys = engine.create_outbound(OutboundSpec::System {
                    hints: SocketHints::default(),
                    dns: None,
                })?;
                self.policy.set(RouteDecision::Forward {
                    outbound: OutboundTarget::Direct(protected_sys),
                    destination: Some(Endpoint::Ip(self.udp_target)),
                });
                let _ = engine
                    .create_inbound(InboundSpec::Tun {
                        config: TunConfig {
                            name: "vpn-fd0".into(),
                            mtu: 1500,
                            addresses: vec![TunAddress {
                                address: "198.18.0.1".parse().unwrap(),
                                prefix: 24,
                            }],
                            udp_idle_timeout: Some(Duration::from_secs(30)),
                        },
                        sniff: None,
                    })
                    .await?;
                Ok(None)
            })
        }
    }

    let (prev_outcome, _gen2_engine) = host
        .restart(Arc::new(MobileGen2Launcher {
            udp_target: udp_gen2_addr,
            policy: StaticPolicy::new(),
        }))
        .await
        .unwrap();
    assert_eq!(prev_outcome, Some(ShutdownOutcome::Drained));
    assert_eq!(tun_fd.as_raw_fd(), raw_tun_fd);

    // Send traffic over the exact same external TUN fd into Generation 2.
    write(&peer_fd, &encode_ipv4_udp(src, dst, b"two")).unwrap();
    let reply_len = tokio::task::spawn_blocking({
        let peer_fd = peer_fd.clone();
        move || -> usize {
            let mut buf = [0u8; 2048];
            let n = read(&peer_fd, &mut buf).unwrap();
            assert_eq!(&buf[28..n], b"gen2:two");
            n
        }
    })
    .await
    .unwrap();
    assert!(reply_len > 28);

    assert_eq!(host.stop().await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(
        backend.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    dns_task.abort();
    tcp_echo_task.abort();
    udp_gen1_task.abort();
    udp_gen2_task.abort();
}
