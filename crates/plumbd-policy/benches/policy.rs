//! cargo bench -p plumbd-policy --bench policy -- [--runs N] [filter]
#[path = "../../bench/suite.rs"]
mod bench;

use bench::{Result, Suite};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType},
    serialize::binary::{BinDecodable, BinEncodable},
};
use plumbd_core::{Context, DefaultPlatformHost, ShutdownOutcome};
use plumbd_policy::{
    PolicyInstanceConfig, PolicyRuntime, PolicyRuntimeConfig, PolicySession, PolicySource,
    PrecompiledComponent,
};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

const LOCAL: &str = "127.0.0.1:0";
const IO_LIMIT: Duration = Duration::from_secs(15);

struct Guest {
    runtime: PolicyRuntime,
    component: PrecompiledComponent,
}

impl Guest {
    fn build() -> Result<Self> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests");
        let status = Command::new("cargo")
            .current_dir(&root)
            .args([
                "build",
                "--locked",
                "--release",
                "--target",
                "wasm32-wasip3",
                "--target-dir",
                "target",
                "-p",
                "plumbd-e2e-policy",
            ])
            .status()?;
        if !status.success() {
            return Err("building plumbd-e2e-policy failed".into());
        }
        let wasm = std::fs::read(root.join("target/wasm32-wasip3/release/plumbd_e2e_policy.wasm"))?;
        let runtime = PolicyRuntime::new(PolicyRuntimeConfig::default())?;
        let component = runtime.precompile(&wasm)?;
        Ok(Self { runtime, component })
    }

    async fn start(
        &self,
        kind: &str,
        mut config: PolicyInstanceConfig,
    ) -> Result<(PolicySession, SocketAddr)> {
        let observer = UdpSocket::bind(LOCAL).await?;
        config.env.extend([
            ("INBOUND_KIND".into(), kind.into()),
            ("INBOUND_LISTEN".into(), LOCAL.into()),
            ("INBOUND_NOTIFY".into(), observer.local_addr()?.to_string()),
        ]);
        let session = self
            .runtime
            .start(
                Context::background(),
                Arc::new(DefaultPlatformHost),
                PolicySource::Precompiled(self.component.clone()),
                config,
            )
            .await?;
        let mut buf = [0; 3];
        let (n, peer) = tokio::select! {
            result = observer.recv_from(&mut buf) => result?,
            result = session.wait() => return Err(format!("policy exited before listening: {:?}",result?).into()),
        };
        assert_eq!(n, 2);
        let port = u16::from_be_bytes([buf[0], buf[1]]);
        assert_ne!(port, 0);
        Ok((session, SocketAddr::new(peer.ip(), port)))
    }
}

async fn fake_ip(guest: &Guest, include_shutdown: bool) -> Result<f64> {
    let dir = tempfile::tempdir()?;
    let mut queries = Vec::new();
    for id in 0..=64 {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(
            Name::from_ascii(format!("host-{id}.bench.test."))?,
            RecordType::A,
        ));
        queries.push((msg.to_bytes()?, msg));
    }
    let open = async || -> Result<_> {
        let (session, addr) = guest
            .start(
                "fakeip-dns",
                PolicyInstanceConfig {
                    storage: Some(dir.path().into()),
                    ..Default::default()
                },
            )
            .await?;
        let socket = UdpSocket::bind(LOCAL).await?;
        socket.connect(addr).await?;
        Ok((session, socket))
    };
    let issue = async |socket: &UdpSocket, batch: &[u16]| -> Result<HashMap<u16, Ipv4Addr>> {
        let mut buf = [0; 512];
        let mut answers = HashMap::with_capacity(batch.len());
        for &id in batch {
            let wire = &queries[usize::from(id)].0;
            assert_eq!(socket.send(wire).await?, wire.len());
        }
        for _ in batch {
            let n = socket.recv(&mut buf).await?;
            let reply = Message::from_bytes(&buf[..n])?;
            let id = reply.metadata.id;
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert_eq!(reply.queries, queries[usize::from(id)].1.queries);
            assert_eq!(reply.answers.len(), 1);
            let RData::A(ip) = &reply.answers[0].data else {
                return Err("expected FakeIP A record".into());
            };
            assert_eq!(&reply.answers[0].name, reply.queries[0].name());
            assert!(answers.insert(id, ip.0).is_none());
        }
        for id in batch {
            assert!(answers.contains_key(id));
        }
        Ok(answers)
    };

    let (session, socket) = open().await?;
    // Warm up the DNS path before timing the burst.
    let warmup = issue(&socket, &[0]).await?;
    let mut ids: Vec<_> = (1..=64).collect();
    let start = Instant::now();
    let answers = issue(&socket, &ids).await?;
    let replies = start.elapsed();
    assert_eq!(
        session.stop(Context::background()).await?,
        ShutdownOutcome::Drained
    );
    let drained = start.elapsed();
    let distinct: HashSet<_> = warmup.values().chain(answers.values()).collect();
    assert_eq!(distinct.len(), queries.len());

    // Reopen the same store and query in a different order. A policy which
    // only kept the assignments in memory must not earn a faster sample.
    let (reopened, socket) = open().await?;
    ids.reverse();
    assert_eq!(issue(&socket, &ids).await?, answers);
    assert_eq!(issue(&socket, &[0]).await?, warmup);
    reopened.abort().await?;
    let elapsed = if include_shutdown { drained } else { replies };
    Ok(elapsed.as_secs_f64() * 1000.)
}

async fn exchange(addr: SocketAddr, value: u8) -> std::io::Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_u8(value).await?;
    assert_eq!(stream.read_u8().await?, value);
    Ok(())
}

async fn route(guest: &Guest) -> Result<f64> {
    const CLIENTS: usize = 16;
    const CONNECTIONS: usize = 1024;
    let echo = TcpListener::bind(LOCAL).await?;
    let (session, addr) = guest
        .start(
            "raw",
            PolicyInstanceConfig {
                env: vec![("INBOUND_TARGET".into(), echo.local_addr()?.to_string())],
                ..Default::default()
            },
        )
        .await?;
    let server = async {
        let mut peers = JoinSet::new();
        loop {
            tokio::select! {
                accepted = echo.accept() => {
                    let (mut peer, _) = accepted?;
                    peers.spawn(async move {
                        let value = peer.read_u8().await?;
                        peer.write_u8(value).await
                    });
                }
                Some(done) = peers.join_next() => done??,
            }
        }
    };
    let clients = async {
        exchange(addr, 0).await?;
        let mut workers = JoinSet::new();
        let start = Instant::now();
        for i in 0..CLIENTS {
            workers.spawn(async move {
                for j in 0..CONNECTIONS {
                    exchange(addr, (i + j) as u8).await?;
                }
                std::io::Result::Ok(())
            });
        }
        while let Some(done) = workers.join_next().await {
            done??;
        }
        Result::Ok((CLIENTS * CONNECTIONS) as f64 / start.elapsed().as_secs_f64())
    };
    let rate = tokio::select! {
        result = server => result,
        result = clients => result,
    }?;
    session.abort().await?;
    Ok(rate)
}

fn main() -> Result {
    let mut suite = Suite::new()?;
    let guest = Guest::build()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    suite.measure("fakeip-persistent-64", "ms", || {
        rt.block_on(async { timeout(IO_LIMIT, fake_ip(&guest, false)).await? })
    })?;
    suite.measure("fakeip-persistent-64-drain", "ms", || {
        rt.block_on(async { timeout(IO_LIMIT, fake_ip(&guest, true)).await? })
    })?;
    suite.measure("wasi-raw-tcp-route", "conn/s", || {
        rt.block_on(async { timeout(IO_LIMIT, route(&guest)).await? })
    })?;
    suite.finish()
}
