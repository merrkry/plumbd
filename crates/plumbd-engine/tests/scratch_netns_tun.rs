#![allow(clippy::unwrap_used, clippy::expect_used, reason = "scratch")]
//! SCRATCH (reviewer reproduction): run only inside `unshare -Urn` with lo up.

use plumbd_core::{
    BoxFuture, Context, DefaultPlatformHost, Endpoint, SocketHints, TransportProtocol, TunAddress,
    TunConfig,
};
use plumbd_engine::{
    Engine, InboundSpec, OutboundSpec, OutboundTarget, Policy, RouteDecision, SessionInfo,
};
use std::{net::SocketAddr, sync::Arc, sync::OnceLock, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Rewrite {
    outbound: OnceLock<OutboundTarget>,
    tcp: SocketAddr,
    udp: SocketAddr,
}

impl Policy for Rewrite {
    fn route<'a>(
        &'a self,
        _ctx: &'a Context,
        info: SessionInfo,
    ) -> BoxFuture<'a, plumbd_engine::Result<RouteDecision>> {
        let dest = match info.protocol {
            TransportProtocol::Tcp => self.tcp,
            TransportProtocol::Udp => self.udp,
        };
        let outbound = *self.outbound.get().unwrap();
        Box::pin(async move {
            Ok(RouteDecision::Forward {
                outbound,
                destination: Some(Endpoint::Ip(dest)),
            })
        })
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

async fn setup(name: &str) -> (Arc<Engine>, SocketAddr) {
    // Echo servers on loopback.
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = sock.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });

    let policy = Arc::new(Rewrite {
        outbound: OnceLock::new(),
        tcp: tcp_addr,
        udp: udp_addr,
    });
    let engine = Arc::new(Engine::new(policy.clone(), Arc::new(DefaultPlatformHost)));
    let out = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    policy.outbound.set(OutboundTarget::Direct(out)).ok();
    engine
        .create_inbound(InboundSpec::Tun(TunConfig {
            name: name.into(),
            mtu: 1500,
            addresses: vec![
                TunAddress {
                    address: "10.77.0.1".parse().unwrap(),
                    prefix: 24,
                },
                TunAddress {
                    address: "fd00:77::1".parse().unwrap(),
                    prefix: 64,
                },
            ],
            udp_idle_timeout: None,
        }))
        .await
        .unwrap();
    (engine, "10.77.0.2:5000".parse().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_tcp_bulk_echo_over_kernel_tun() {
    let (engine, remote) = setup("ptun0").await;
    let len: usize = std::env::var("SCRATCH_LEN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16 << 20);
    let mut tasks = Vec::new();
    for seed in 0..4u8 {
        tasks.push(tokio::spawn(async move {
            let sock = tokio::net::TcpStream::connect(remote).await.unwrap();
            let (mut r, mut w) = sock.into_split();
            let data = pattern(len, seed);
            let expected = data.clone();
            let writer = tokio::spawn(async move {
                w.write_all(&data).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(len);
            r.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            assert_eq!(got.len(), expected.len(), "seed {seed}");
            assert!(got == expected, "payload mismatch seed {seed}");
        }));
    }
    let watcher = {
        let engine = engine.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let s: Vec<_> = engine
                    .sessions()
                    .iter()
                    .map(|s| (s.traffic.tx_bytes, s.traffic.rx_bytes))
                    .collect();
                eprintln!("sessions: {s:?}");
            }
        })
    };
    let started = std::time::Instant::now();
    for t in tasks {
        tokio::time::timeout(Duration::from_secs(60), t)
            .await
            .expect("transfer timed out")
            .unwrap();
    }
    eprintln!("TCP bulk done in {:?}", started.elapsed());
    watcher.abort();
    let outcome = engine.drain(Some(Duration::from_secs(5))).await;
    eprintln!("drain outcome: {outcome:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_udp_fragmented_echo_over_kernel_tun() {
    let (engine, remote) = setup("ptun1").await;
    let sock = tokio::net::UdpSocket::bind("10.77.0.1:0").await.unwrap();
    sock.connect(remote).await.unwrap();
    let mut buf = vec![0u8; 65536];
    for size in [1usize, 100, 1472, 1473, 3000, 9000, 30000, 65000] {
        let data = pattern(size, size as u8);
        sock.send(&data).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("no UDP reply for size {size}"))
            .unwrap();
        assert_eq!(&buf[..n], &data[..], "size {size}");
        eprintln!("udp size {size} ok");
    }
    let outcome = engine.drain(Some(Duration::from_secs(5))).await;
    eprintln!("drain outcome: {outcome:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_recreate_after_abort_resource() {
    let (engine, remote) = setup("ptun2").await;
    let ids: Vec<_> = (0..1).collect();
    let _ = ids;
    // Establish a connection so the inbound has live work.
    let mut sock = tokio::net::TcpStream::connect(remote).await.unwrap();
    sock.write_all(b"hi").await.unwrap();
    let mut b = [0u8; 2];
    sock.read_exact(&mut b).await.unwrap();
    let inbound = plumbd_engine::InboundId::from_raw(std::num::NonZeroU64::new(2).unwrap());
    let started = std::time::Instant::now();
    let r = engine.abort_resource(inbound.into()).await;
    eprintln!("abort_resource -> {r:?} in {:?}", started.elapsed());
    let created = engine
        .create_inbound(InboundSpec::Tun(TunConfig {
            name: "ptun2".into(),
            mtu: 1500,
            addresses: vec![TunAddress {
                address: "10.77.0.1".parse().unwrap(),
                prefix: 24,
            }],
            udp_idle_timeout: None,
        }))
        .await;
    eprintln!("recreate -> {:?}", created.as_ref().map(|(_, a)| a.clone()).map_err(|e| e.to_string()));
    let started = std::time::Instant::now();
    engine.abort().await;
    eprintln!("engine abort took {:?}, resources {}", started.elapsed(), engine.resource_count());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_drain_waits_for_open_tcp_then_completes_when_client_closes() {
    let (engine, remote) = setup("ptun3").await;
    let mut sock = tokio::net::TcpStream::connect(remote).await.unwrap();
    sock.write_all(b"hi").await.unwrap();
    let mut b = [0u8; 2];
    sock.read_exact(&mut b).await.unwrap();
    let e2 = engine.clone();
    let started = std::time::Instant::now();
    let drain = tokio::spawn(async move { e2.drain(Some(Duration::from_secs(10))).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Existing connection still works during drain.
    sock.write_all(b"yo").await.unwrap();
    sock.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"yo");
    sock.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), sock.read_to_end(&mut rest)).await;
    drop(sock);
    let outcome = drain.await.unwrap();
    eprintln!("drain outcome {outcome:?} after {:?}", started.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_ipv6_udp_and_tcp_over_kernel_tun() {
    let (engine, _) = setup("ptun4").await;
    tokio::time::sleep(Duration::from_millis(2500)).await; // IPv6 DAD
    let remote: SocketAddr = "[fd00:77::2]:5000".parse().unwrap();
    let sock = tokio::net::UdpSocket::bind("[fd00:77::1]:0").await.unwrap();
    sock.connect(remote).await.unwrap();
    let mut buf = vec![0u8; 65536];
    for size in [1usize, 1452, 1453, 3000, 9000, 30000, 65000] {
        let data = pattern(size, size as u8);
        sock.send(&data).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf)).await {
            Ok(Ok(n)) => eprintln!("v6 udp size {size}: ok={}", buf[..n] == data[..]),
            other => eprintln!("v6 udp size {size}: FAILED {other:?}"),
        }
    }
    let len = 8 << 20;
    let s = tokio::net::TcpStream::connect(remote).await.unwrap();
    let (mut r, mut w) = s.into_split();
    let data = pattern(len, 9);
    let exp = data.clone();
    let wt = tokio::spawn(async move { w.write_all(&data).await.unwrap(); w.shutdown().await.unwrap(); });
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), r.read_to_end(&mut got)).await.unwrap().unwrap();
    wt.await.unwrap();
    eprintln!("v6 tcp ok={}", got == exp);
    engine.abort().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_udp_gso_from_kernel() {
    let (engine, _) = setup("ptun5").await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    for dst in ["10.77.0.2", "fd00:77::2"] {
        let arg = dst.to_string();
        let out = tokio::task::spawn_blocking(move || std::process::Command::new("python3")
            .args(["-I", "/tmp/plumbd-review/gso.py", &arg])
            .output()
            .unwrap()).await.unwrap();
        eprintln!("{dst}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
    engine.abort().await;
}

#[cfg(unix)]
#[tokio::test]
async fn scratch_external_fd_platform_error_is_reported_as_invalid_config() {
    struct FailingHost;
    impl plumbd_core::PlatformHost for FailingHost {
        fn configure_socket(&self, _: &socket2::Socket, _: &SocketHints) -> plumbd_core::Result<()> {
            Ok(())
        }
        fn external_tun_fd(
            &self,
            _: &TunConfig,
        ) -> plumbd_core::Result<Option<Arc<std::os::fd::OwnedFd>>> {
            Err(plumbd_core::CoreError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )))
        }
    }
    let policy = Arc::new(Rewrite {
        outbound: OnceLock::new(),
        tcp: "127.0.0.1:1".parse().unwrap(),
        udp: "127.0.0.1:1".parse().unwrap(),
    });
    let engine = Engine::new(policy, Arc::new(FailingHost));
    let err = engine
        .create_inbound(InboundSpec::Tun(TunConfig {
            name: "vpn".into(),
            mtu: 1500,
            addresses: vec![],
            udp_idle_timeout: None,
        }))
        .await
        .err()
        .unwrap();
    eprintln!("error = {err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_drain_timeout_during_bulk_transfer() {
    let (engine, remote) = setup("ptun6").await;
    let mut tasks = Vec::new();
    for seed in 0..8u8 {
        tasks.push(tokio::spawn(async move {
            let sock = tokio::net::TcpStream::connect(remote).await.unwrap();
            let (mut r, mut w) = sock.into_split();
            let data = pattern(std::env::var("SCRATCH_LEN").ok().and_then(|v| v.parse().ok()).unwrap_or(1 << 30), seed);
            let writer = tokio::spawn(async move {
                let _ = w.write_all(&data).await;
            });
            let mut buf = vec![0u8; 65536];
            let mut total = 0usize;
            let res = loop {
                match r.read(&mut buf).await {
                    Ok(0) => break Ok(total),
                    Ok(n) => total += n,
                    Err(e) => break Err(e),
                }
            };
            writer.abort();
            res
        }));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = std::time::Instant::now();
    let outcome = if std::env::var("SCRATCH_ABORT").is_ok() { engine.abort().await; plumbd_core::ShutdownOutcome::Aborted } else { engine.drain(Some(Duration::from_millis(300))).await };
    eprintln!("drain outcome {outcome:?} after {:?}, resources {}", started.elapsed(), engine.resource_count());
    for t in tasks {
        let r = tokio::time::timeout(Duration::from_secs(10), t).await;
        eprintln!("client result: {:?}", r.map(|j| j.map(|r| r.map_err(|e| e.kind()))));
    }
}
