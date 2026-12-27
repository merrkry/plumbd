use super::{LOCAL, Result, Suite};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
    serialize::binary::{BinDecodable, BinEncodable},
};
use plumbd_core::{BoxFuture, Context, DefaultPlatformHost, Endpoint, Resolver};
use plumbd_dns::{DnsHandler, DnsHandlerResult};
use plumbd_engine::{
    DnsClientHandle, DnsClientSpec, DnsConfig, DnsTarget, DnsUpstream, Engine, Inbound, Server,
    Transports,
};
use std::{
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    runtime::Runtime,
    sync::{Barrier, oneshot},
    task::JoinSet,
    time::timeout,
};

const HOST: &str = "cache.example.test.";
const LOOKUPS: u16 = 50_000;
const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

struct Upstream {
    calls: AtomicUsize,
    code: ResponseCode,
}

impl DnsHandler for Upstream {
    fn handle<'a>(
        &'a self,
        _: &'a Context,
        query: Message,
    ) -> BoxFuture<'a, plumbd_dns::Result<DnsHandlerResult>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
            reply.metadata.recursion_desired = query.metadata.recursion_desired;
            reply.metadata.recursion_available = true;
            reply.metadata.response_code = self.code;
            if self.code == ResponseCode::NoError {
                let q = &query.queries[0];
                let data = match q.query_type() {
                    RecordType::A => RData::A(A(V4)),
                    RecordType::AAAA => RData::AAAA(AAAA(V6)),
                    other => panic!("unexpected query {other}"),
                };
                reply.add_answer(Record::from_rdata(q.name().clone(), 300, data));
            }
            reply.queries = query.queries;
            Ok(DnsHandlerResult::Reply(reply))
        })
    }
}

struct Network {
    engine: Engine,
    upstream: Arc<Upstream>,
    listener: Inbound,
    client: DnsClientHandle,
}

impl Network {
    fn bind(code: ResponseCode) -> Result<Self> {
        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let upstream = Arc::new(Upstream {
            calls: AtomicUsize::new(0),
            code,
        });
        let listener = engine.system().bind_udp(LOCAL.parse()?)?.into_inbound()?;
        let client = engine.create_dns_client(DnsClientSpec {
            config: DnsConfig {
                upstream: DnsUpstream::Udp {
                    server: Endpoint::Ip(listener.local_addr()?),
                },
                timeout: Duration::from_secs(3),
                cache_capacity: 1024,
            },
            carrier: engine.system().outbound()?,
        })?;
        Ok(Self {
            engine,
            upstream,
            listener,
            client,
        })
    }

    fn serve(&self) -> Result {
        let handler = self.engine.create_dns_handler(self.upstream.clone())?;
        self.listener
            .serve(Server::dns(Transports::Udp, DnsTarget::Handler(handler))?)?;
        Ok(())
    }

    fn calls(&self) -> usize {
        self.upstream.calls.load(Ordering::Relaxed)
    }
}

fn query(id: u16) -> Result<Message> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(HOST)?, RecordType::A));
    Ok(msg)
}

fn check(msg: &Message, id: u16, question: &Query) {
    assert_eq!(msg.metadata.message_type, MessageType::Response);
    assert_eq!(msg.metadata.id, id);
    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
    assert_eq!(msg.queries, std::slice::from_ref(question));
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(&msg.answers[0].name, question.name());
    assert_eq!(msg.answers[0].data, RData::A(A(V4)));
}

async fn exchange_batch(
    client: &DnsClientHandle,
    ctx: &Context,
    mut request: Message,
) -> plumbd_engine::Result<()> {
    for id in 1..=LOOKUPS {
        request.metadata.id = id;
        let reply = client.exchange_dns(ctx, request.clone()).await?;
        check(&reply, id, &request.queries[0]);
    }
    Ok(())
}

async fn exchange(workers: usize) -> Result<f64> {
    let net = Network::bind(ResponseCode::NoError)?;
    net.serve()?;
    let ctx = Context::background();
    let request = query(0)?;
    let warmup = net.client.exchange_dns(&ctx, request.clone()).await?;
    check(&warmup, 0, &request.queries[0]);
    assert_eq!(net.calls(), 1);

    let elapsed = if workers == 1 {
        let start = Instant::now();
        exchange_batch(&net.client, &ctx, request).await?;
        start.elapsed()
    } else {
        let mut tasks = JoinSet::new();
        let ready = Arc::new(Barrier::new(workers + 1));
        for _ in 0..workers {
            let client = net.client.clone();
            let request = request.clone();
            let ready = ready.clone();
            tasks.spawn(async move {
                let caller = Context::background();
                ready.wait().await;
                exchange_batch(&client, &caller, request).await
            });
        }
        let start = Instant::now();
        ready.wait().await;
        while let Some(done) = tasks.join_next().await {
            done??;
        }
        start.elapsed()
    };
    assert_eq!(net.calls(), 1);
    net.engine.abort().await;
    Ok(f64::from(LOOKUPS) * workers as f64 / elapsed.as_secs_f64() / 1000.)
}

async fn resolver(host: &str) -> Result<f64> {
    let net = Network::bind(ResponseCode::NoError)?;
    net.serve()?;
    let ctx = Context::background();
    let lookup = async || -> Result {
        let got = net.client.resolve(&ctx, host).collect_ips(&ctx).await?;
        assert_eq!(got.len(), 2);
        assert!(got.contains(&IpAddr::V4(V4)) && got.contains(&IpAddr::V6(V6)));
        Ok(())
    };
    lookup().await?;
    assert_eq!(net.calls(), 2);
    let start = Instant::now();
    for _ in 0..LOOKUPS {
        lookup().await?;
    }
    let elapsed = start.elapsed();

    // Even a ready cache hit belongs to both the caller and the client.
    let (caller, cancel) = ctx.child();
    let mut cancelled = net.client.resolve(&caller, host);
    cancel.cancel();
    assert_eq!(cancelled.next().await, None);
    let mut held = net.client.resolve(&ctx, host);
    net.client.abort().await;
    assert_eq!(held.next().await, None);
    assert_eq!(net.calls(), 2);
    net.engine.abort().await;
    Ok(f64::from(LOOKUPS) / elapsed.as_secs_f64() / 1000.)
}

async fn udp() -> Result<f64> {
    let net = Network::bind(ResponseCode::NoError)?;
    net.serve()?;
    let server = Server::dns(Transports::Udp, DnsTarget::Forward(net.client.clone()))?;
    let front = net.engine.system().listen(LOCAL.parse()?, server)?;
    let question = query(0)?;
    let wire = question.to_bytes()?;
    let mut sockets = Vec::new();
    for _ in 0..8 {
        let socket = UdpSocket::bind(LOCAL).await?;
        socket.connect(front.local_addr()?).await?;
        sockets.push(socket);
    }
    assert_eq!(sockets[0].send(&wire).await?, wire.len());
    let mut buf = [0; 512];
    let len = sockets[0].recv(&mut buf).await?;
    check(&Message::from_bytes(&buf[..len])?, 0, &question.queries[0]);
    assert_eq!(net.calls(), 1);
    let mut workers = JoinSet::new();
    let start = Instant::now();
    for socket in sockets {
        let mut wire = wire.clone();
        let q = question.queries[0].clone();
        workers.spawn(async move {
            let mut count = 0u64;
            let mut buf = [0; 512];
            while start.elapsed() < Duration::from_secs(1) {
                count += 1;
                let id = count as u16;
                wire[..2].copy_from_slice(&id.to_be_bytes());
                assert_eq!(socket.send(&wire).await?, wire.len());
                let n = socket.recv(&mut buf).await?;
                let reply = Message::from_bytes(&buf[..n]).map_err(std::io::Error::other)?;
                check(&reply, id, &q);
            }
            std::io::Result::Ok(count)
        });
    }
    let mut total = 0;
    while let Some(done) = workers.join_next().await {
        total += done??;
    }
    let elapsed = start.elapsed();
    assert_eq!(net.calls(), 1);
    net.engine.abort().await;
    Ok(total as f64 / elapsed.as_secs_f64() / 1000.)
}

async fn burst() -> Result<f64> {
    const QUERIES: u16 = 64;
    let net = Network::bind(ResponseCode::NoError)?;
    let mut pending = Vec::new();
    let mut workers = JoinSet::new();
    for id in 0..QUERIES {
        let client = net.client.clone();
        let q = query(id)?;
        let (entered, ready) = oneshot::channel();
        pending.push(ready);
        workers.spawn(async move {
            let ctx = Context::background();
            let mut exchange = pin!(client.exchange_dns(&ctx, q.clone()));
            // The cache lookup runs synchronously before the first I/O wait.
            poll_fn(|cx| {
                assert!(exchange.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let _ = entered.send(());
            let reply = exchange.await?;
            check(&reply, id, &q.queries[0]);
            plumbd_engine::Result::Ok(())
        });
    }
    // A bound socket queues queries but cannot populate the cache yet.
    // Count waiting clients, since they may share one upstream exchange.
    for ready in pending {
        ready.await?;
    }
    net.serve()?;
    while let Some(done) = workers.join_next().await {
        done??;
    }
    let calls = net.calls();
    println!("dns-burst-64 upstream_queries={calls}");
    net.engine.abort().await;
    Ok(calls as f64)
}

async fn repeated_servfail() -> Result<f64> {
    let net = Network::bind(ResponseCode::ServFail)?;
    net.serve()?;
    let ctx = Context::background();
    // Wait for each reply before retrying so in-flight sharing cannot help.
    for id in 0..64 {
        let request = query(id)?;
        let reply = net.client.exchange_dns(&ctx, request.clone()).await?;
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(reply.queries, request.queries);
        assert!(reply.answers.is_empty());
    }
    let calls = net.calls();
    println!("dns-servfail-64 upstream_queries={calls}");
    net.engine.abort().await;
    Ok(calls as f64)
}

pub(super) fn benchmarks(suite: &mut Suite, rt: &Runtime) -> Result {
    suite.measure("dns-exchange-cache-hit", "Kqps", || {
        rt.block_on(exchange(1))
    })?;
    suite.measure("dns-exchange-4-callers", "Kqps", || {
        rt.block_on(exchange(4))
    })?;
    suite.measure("dns-resolver-cache-hit", "Kqps", || {
        rt.block_on(resolver(HOST))
    })?;
    suite.measure("dns-resolver-long-name", "Kqps", || {
        rt.block_on(resolver(
            "assets-0123456789abcdef0123456789abcdef.edge-cache.eu-central-1.production.example.test.",
        ))
    })?;
    suite.measure("dns-server-udp-cache-hit", "Kqps", || {
        rt.block_on(async { timeout(Duration::from_secs(10), udp()).await? })
    })?;
    suite.measure("dns-burst-64", "queries", || rt.block_on(burst()))?;
    suite.measure("dns-servfail-64", "queries", || {
        rt.block_on(repeated_servfail())
    })
}
