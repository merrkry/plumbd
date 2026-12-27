use super::*;
use hickory_proto::{
    op::{Query, ResponseCode},
    rr::{Name, RData, Record, rdata::A},
    serialize::binary::{BinDecodable, BinEncodable},
};
use plumbd_core::{
    BoxFuture, CancelCause, ConnMeta, ConnectionPool, CoreError, TcpConn, TcpDialer, UdpConn,
    UdpDialer, UdpFlow, queue,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    task::Waker,
};
use tokio::sync::{mpsc, oneshot};

struct StreamCarrier {
    capacity: usize,
    connections: mpsc::UnboundedSender<tokio::io::DuplexStream>,
}

impl TcpDialer<SocketAddr> for StreamCarrier {
    fn dial_tcp<'a>(
        &'a self,
        _: &'a Context,
        _: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        Box::pin(async {
            let (client, server) = tokio::io::duplex(self.capacity);
            self.connections.send(server).unwrap();
            Ok(TcpConn::established(Box::pin(client), ConnMeta::default()))
        })
    }
}

impl AnyDialer for StreamCarrier {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }
}

fn stream_client(
    owner: &Context,
    upstream: DnsUpstream,
    capacity: usize,
) -> (DnsClient, mpsc::UnboundedReceiver<tokio::io::DuplexStream>) {
    let (connections, rx) = mpsc::unbounded_channel();
    let carrier = Arc::new(StreamCarrier {
        capacity,
        connections,
    });
    (
        DnsClient::new(
            DnsConfig::new(upstream),
            carrier,
            owner.clone(),
            Default::default(),
        )
        .unwrap(),
        rx,
    )
}

struct GatedTcp(mpsc::UnboundedSender<oneshot::Sender<()>>);

impl TcpDialer<SocketAddr> for GatedTcp {
    fn dial_tcp<'a>(
        &'a self,
        _: &'a Context,
        _: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        Box::pin(async move {
            let (release, wait) = oneshot::channel();
            self.0.send(release).unwrap();
            wait.await.expect("simulated carrier panic");
            Err(CoreError::Io(std::io::ErrorKind::ConnectionRefused.into()))
        })
    }
}

impl AnyDialer for GatedTcp {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }
}

fn gated_tcp(owner: &Context) -> (DnsClient, mpsc::UnboundedReceiver<oneshot::Sender<()>>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut config = DnsConfig::new(DnsUpstream::Tcp {
        server: Endpoint::Ip("192.0.2.1:53".parse().unwrap()),
    });
    config.cache_capacity = 0;
    let client = DnsClient::new(
        config,
        Arc::new(GatedTcp(tx)),
        owner.clone(),
        Default::default(),
    )
    .unwrap();
    (client, rx)
}

#[tokio::test(start_paused = true)]
async fn last_uncached_query_releases_a_stalled_shared_dial() {
    let owner = Context::background();
    let caller = Context::background();
    let (client, mut dials) = gated_tcp(&owner);
    let first = start(&client, &caller, query(1, "first.test."));
    let dial = dials.recv().await.unwrap();
    let other = start(&client, &caller, query(2, "other.test."));
    drop(first);
    assert!(!dial.is_closed());
    assert!(matches!(other.await, Err(DnsError::Timeout)));
    let expired = Instant::now();
    owner.wait().await;
    assert_eq!(expired.elapsed(), Duration::ZERO);
    assert!(dial.is_closed());
    assert!(dials.is_empty());
}

#[tokio::test(start_paused = true)]
async fn panicking_dial_wakes_all_queries_and_allows_redial() {
    let owner = Context::background();
    let caller = Context::background();
    let (client, mut dials) = gated_tcp(&owner);
    let first = start(&client, &caller, query(1, "first.test."));
    let second = start(&client, &caller, query(2, "second.test."));
    drop(dials.recv().await.unwrap());
    for request in [first, second] {
        assert!(matches!(
            request.await,
            Err(DnsError::Core(CoreError::Closed))
        ));
    }
    let retry = client.exchange_message(&caller, query(3, "retry.test."));
    tokio::pin!(retry);
    tokio::select! {
        result = &mut retry => panic!("retry did not dial: {result:?}"),
        dial = dials.recv() => dial.unwrap().send(()).unwrap(),
    }
    assert!(matches!(retry.await, Err(DnsError::Io(_))));
}

struct Carrier(mpsc::UnboundedSender<UdpFlow>);

impl UdpDialer<SocketAddr> for Carrier {
    fn dial_udp<'a>(
        &'a self,
        _: &'a Context,
        _: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        Box::pin(async {
            let (client, server) = UdpFlow::pair(queue::INITIAL_BYTES);
            self.0.send(server).unwrap();
            Ok(UdpConn::established(client, ConnMeta::default()))
        })
    }
}

impl AnyDialer for Carrier {
    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }
}

fn setup(owner: &Context, capacity: u64) -> (DnsClient, mpsc::UnboundedReceiver<UdpFlow>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut config = DnsConfig::new(DnsUpstream::Udp {
        server: Endpoint::Ip("192.0.2.1:53".parse().unwrap()),
    });
    config.cache_capacity = capacity;
    (
        DnsClient::new(
            config,
            Arc::new(Carrier(tx)),
            owner.clone(),
            Default::default(),
        )
        .unwrap(),
        rx,
    )
}

fn query(id: u16, name: &str) -> Message {
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    request
}

// Poll through admission before allowing the upstream to answer.
fn start<'a>(
    client: &'a DnsClient,
    ctx: &'a Context,
    request: Message,
) -> BoxFuture<'a, Result<Message>> {
    let mut exchange = Box::pin(client.exchange_message(ctx, request));
    assert!(
        exchange
            .as_mut()
            .poll(&mut std::task::Context::from_waker(Waker::noop()))
            .is_pending()
    );
    exchange
}

async fn next_flow(
    upstream: &mut mpsc::UnboundedReceiver<UdpFlow>,
    exchange: &mut BoxFuture<'_, Result<Message>>,
) -> UdpFlow {
    tokio::select! {
        result = exchange => panic!("exchange finished before reaching upstream: {result:?}"),
        flow = upstream.recv() => flow.unwrap(),
    }
}

async fn response_for(flow: &mut UdpFlow) -> Message {
    let mut msg = Message::from_bytes(&flow.recv().await.unwrap()).unwrap();
    msg.metadata.message_type = MessageType::Response;
    msg
}

async fn answer(flow: &mut UdpFlow, last_octet: u8) {
    let mut msg = response_for(flow).await;
    msg.add_answer(Record::from_rdata(
        msg.queries[0].name().clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, last_octet))),
    ));
    flow.send(msg.to_bytes().unwrap().into()).await.unwrap();
}

async fn servfail(flow: &mut UdpFlow) {
    let mut reply = response_for(flow).await;
    reply.metadata.response_code = ResponseCode::ServFail;
    reply.additionals.clear();
    flow.send(reply.to_bytes().unwrap().into()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn identical_misses_outlive_waiters_and_restore_each_question() {
    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let (caller, cancel) = Context::root();
    let other = Context::background();
    let first = start(&client, &caller, query(1, "Example.test."));
    let mut flow = upstream.recv().await.unwrap();
    cancel.cancel();
    assert!(matches!(
        first.await,
        Err(DnsError::Core(CoreError::Cancelled(CancelCause::Cancelled)))
    ));
    caller.wait().await;
    assert!(!flow.is_closed());

    let second = start(&client, &other, query(2, "exAmple.test."));
    let third = start(&client, &other, query(3, "example.TEST."));
    answer(&mut flow, 1).await;
    for (exchange, id, name) in [(second, 2, "exAmple.test."), (third, 3, "example.TEST.")] {
        let reply = exchange.await.unwrap();
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.queries[0].name().to_ascii(), name);
        assert_eq!(
            reply.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
        );
    }
    assert!(matches!(
        client
            .exchange_message(&caller, query(4, "example.test."))
            .await,
        Err(DnsError::Core(CoreError::Cancelled(CancelCause::Cancelled)))
    ));
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn abandoned_query_populates_only_its_original_cache() {
    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::background();
    let q = query(1, "mobile.test.");
    drop(start(&client, &caller, q.clone()));
    let mut old = upstream.recv().await.unwrap();
    client.reset_pools();
    drop(start(&client, &caller, q.clone()));
    let mut fresh = upstream.recv().await.unwrap();
    answer(&mut fresh, 2).await;
    assert_eq!(fresh.recv().await, None);
    answer(&mut old, 1).await;
    owner.wait().await;
    let reply = client.exchange_message(&caller, q).await.unwrap();
    assert_eq!(
        reply.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn upstream_deadline_is_fixed_and_shared_failures_end_the_attempt() {
    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::background();
    let q = query(1, "timeout.test.");
    let first = start(&client, &caller, q.clone());
    let flow = upstream.recv().await.unwrap();
    let started = Instant::now();
    tokio::time::advance(DEFAULT_DNS_TIMEOUT / 2).await;
    let late = start(&client, &caller, q.clone());
    assert!(matches!(first.await, Err(DnsError::Timeout)));
    assert!(matches!(late.await, Err(DnsError::Timeout)));
    assert!(started.elapsed() < DEFAULT_DNS_TIMEOUT + DEFAULT_DNS_TIMEOUT / 2);
    assert!(flow.is_closed());
    assert!(upstream.is_empty());

    assert!(matches!(
        client.exchange_message(&caller, q).await,
        Err(DnsError::Timeout)
    ));
    assert_eq!(
        client.counters().snapshot(),
        crate::DnsMetrics {
            queries: 3,
            inflight_joins: 1,
            upstream_attempts: 1,
            cache_hits: 1,
            timeouts: 3,
        }
    );

    let q = query(1, "closed.test.");
    let first = start(&client, &caller, q.clone());
    let second = start(&client, &caller, q.clone());
    drop(upstream.recv().await.unwrap());
    for exchange in [first, second] {
        assert!(matches!(
            exchange.await,
            Err(DnsError::Core(CoreError::Closed))
        ));
    }
    assert!(upstream.is_empty());
    let retry = start(&client, &caller, q);
    answer(&mut upstream.recv().await.unwrap(), 1).await;
    assert_eq!(
        retry.await.unwrap().metadata.response_code,
        ResponseCode::NoError
    );
}

#[tokio::test(start_paused = true)]
async fn uncached_queries_stay_with_their_callers() {
    let owner = Context::background();
    let caller = Context::background();
    for capacity in [0, 16] {
        let (client, mut upstream) = setup(&owner, capacity);
        let mut q = query(1, "uncached.test.");
        if capacity > 0 {
            q.add_additional(Record::from_rdata(
                Name::root(),
                0,
                RData::A(A(Ipv4Addr::LOCALHOST)),
            ));
        }
        let first = start(&client, &caller, q.clone());
        let second = start(&client, &caller, q.clone());
        let flow = upstream.recv().await.unwrap();
        let mut other = upstream.recv().await.unwrap();
        drop(first);
        assert!(flow.is_closed());
        servfail(&mut other).await;
        assert_eq!(
            second.await.unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
        let retry = start(&client, &caller, q);
        answer(&mut upstream.recv().await.unwrap(), 1).await;
        retry.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn winning_dial_releases_the_caller_while_the_client_finishes_aaaa() {
    use hickory_proto::rr::rdata::AAAA;
    use plumbd_core::{DomainEndpoint, Resolver};
    use plumbd_proto::happy_eyeballs::ResolveDialer;
    use std::net::{IpAddr, Ipv6Addr};

    struct Tcp;
    impl TcpDialer<SocketAddr> for Tcp {
        fn dial_tcp<'a>(
            &'a self,
            _: &'a Context,
            addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move {
                assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
                Ok(TcpConn::established(
                    Box::pin(tokio::io::duplex(16).0),
                    ConnMeta::default(),
                ))
            })
        }
    }

    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let dialer = ResolveDialer::tcp_only(client.resolver(), Tcp);
    let caller = Context::background();
    let dial = async {
        let target = DomainEndpoint::new("dual.test", 443);
        let mut conn = dialer.dial_tcp(&caller, &target).await.unwrap();
        conn.establish(&caller).await.unwrap();
        drop(conn);
        caller.wait().await;
    };
    let respond = async {
        let mut late = None;
        for _ in 0..2 {
            let mut flow = upstream.recv().await.unwrap();
            let mut msg = response_for(&mut flow).await;
            let name = msg.queries[0].name().clone();
            if msg.queries[0].query_type() == RecordType::AAAA {
                msg.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                ));
                late = Some((flow, msg));
            } else {
                msg.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                ));
                flow.send(msg.to_bytes().unwrap().into()).await.unwrap();
            }
        }
        late.unwrap()
    };
    let ((), (mut flow, late)) = tokio::join!(dial, respond);
    flow.send(late.to_bytes().unwrap().into()).await.unwrap();
    owner.wait().await;
    let ips = client
        .resolver()
        .resolve(&caller, "dual.test")
        .collect_ips(&caller)
        .await
        .unwrap();
    assert!(ips.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn capacity_applies_to_distinct_queries_across_resets_and_abort_releases_them() {
    let (owner, abort) = Context::root();
    let (client, mut upstream) = setup(&owner, 16);
    client.inner.slots.forget_permits(MAX_ACTIVE_QUERIES - 1);
    let caller = Context::background();
    let first = start(&client, &caller, query(1, "full.test."));
    let mut flow = upstream.recv().await.unwrap();
    let joined = start(&client, &caller, query(2, "full.test."));
    client.reset_pools();
    let mut next = start(&client, &caller, query(3, "full.test."));
    drop(start(&client, &caller, query(4, "abandoned.test.")));
    assert!(upstream.is_empty());
    answer(&mut flow, 1).await;
    assert_eq!(first.await.unwrap().metadata.id, 1);
    assert_eq!(joined.await.unwrap().metadata.id, 2);

    let flow = next_flow(&mut upstream, &mut next).await;
    drop(next);
    assert!(!flow.is_closed());
    abort.cancel();
    owner.wait().await;
    assert!(flow.is_closed());
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn transaction_specific_response_is_not_replayed_to_other_callers() {
    use hickory_proto::{op::Edns, rr::rdata::opt::EdnsOption};

    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::background();
    let first = start(&client, &caller, query(1, "options.test."));
    let mut second = start(&client, &caller, query(2, "options.test."));
    let mut third = start(&client, &caller, query(3, "options.test."));
    let mut flow = upstream.recv().await.unwrap();
    let mut response = response_for(&mut flow).await;
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(65001, vec![1]));
    response.set_edns(edns);
    flow.send(response.to_bytes().unwrap().into())
        .await
        .unwrap();
    assert!(first.await.unwrap().edns.is_some());
    let mut separate = next_flow(&mut upstream, &mut second).await;
    let mut late = next_flow(&mut upstream, &mut third).await;
    answer(&mut separate, 1).await;
    let reply = second.await.unwrap();
    assert_eq!(reply.metadata.id, 2);
    assert!(reply.edns.is_none());

    // A slower, independent retry cannot displace the successful answer.
    servfail(&mut late).await;
    assert_eq!(
        third.await.unwrap().metadata.response_code,
        ResponseCode::ServFail
    );
    let hit = client
        .exchange_message(&caller, query(4, "options.test."))
        .await
        .unwrap();
    assert_eq!(hit.answers, reply.answers);
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn identical_queries_share_capacity_wait_and_servfail() {
    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::background();
    let slots = &client.inner.slots;
    let full = slots.acquire_many(MAX_ACTIVE_QUERIES as u32).await.unwrap();
    let mut first = start(&client, &caller, query(1, "busy.test."));
    let second = start(&client, &caller, query(2, "busy.test."));
    drop(full);
    let mut flow = next_flow(&mut upstream, &mut first).await;
    servfail(&mut flow).await;
    for (exchange, id) in [(first, 1), (second, 2)] {
        let reply = exchange.await.unwrap();
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn servfail_retries_keep_the_original_expiry_and_caller_question() {
    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::background();
    let first = start(&client, &caller, query(1, "example.test."));
    servfail(&mut upstream.recv().await.unwrap()).await;
    assert_eq!(
        first.await.unwrap().metadata.response_code,
        ResponseCode::ServFail
    );

    tokio::time::advance(Duration::from_millis(999)).await;
    let retry = query(2, "Example.TEST.");
    let hit = client
        .exchange_message(&caller, retry.clone())
        .await
        .unwrap();
    assert_eq!(hit.metadata.id, 2);
    assert_eq!(hit.queries[0].name().to_ascii(), "Example.TEST.");
    assert_eq!(hit.metadata.response_code, ResponseCode::ServFail);
    assert!(upstream.is_empty());

    tokio::time::advance(Duration::from_millis(1)).await;
    let recovered = start(&client, &caller, retry.clone());
    answer(&mut upstream.recv().await.unwrap(), 1).await;
    let reply = recovered.await.unwrap();
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        client
            .exchange_message(&caller, retry)
            .await
            .unwrap()
            .answers,
        reply.answers
    );
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn only_an_upstream_timeout_suppresses_retries() {
    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::background();
    let q = query(1, "timeout.test.");
    let full = client
        .inner
        .slots
        .acquire_many(MAX_ACTIVE_QUERIES as u32)
        .await
        .unwrap();
    assert!(matches!(
        client.exchange_message(&caller, q.clone()).await,
        Err(DnsError::Timeout)
    ));
    assert!(upstream.is_empty());
    assert_eq!(
        client.counters().snapshot(),
        crate::DnsMetrics {
            queries: 1,
            timeouts: 1,
            ..Default::default()
        }
    );
    drop(full);

    let sent = start(&client, &caller, q.clone());
    let flow = upstream.recv().await.unwrap();
    assert!(matches!(sent.await, Err(DnsError::Timeout)));
    owner.wait().await;
    assert!(flow.is_closed());
    let now = Instant::now();
    assert!(matches!(
        client.exchange_message(&caller, q.clone()).await,
        Err(DnsError::Timeout)
    ));
    assert_eq!(now.elapsed(), Duration::ZERO);
    assert!(upstream.is_empty());

    client.reset_pools();
    let after_reset = start(&client, &caller, q);
    answer(&mut upstream.recv().await.unwrap(), 1).await;
    assert_eq!(
        after_reset.await.unwrap().metadata.response_code,
        ResponseCode::NoError
    );
}

#[tokio::test(start_paused = true)]
async fn a_stalled_partial_tcp_frame_does_not_block_the_next_query() {
    use tokio::io::AsyncReadExt;

    let owner = Context::background();
    let caller = Context::background();
    let (client, mut connections) = stream_client(
        &owner,
        DnsUpstream::Tcp {
            server: Endpoint::Ip("192.0.2.1:53".parse().unwrap()),
        },
        2,
    );
    let stalled = start(&client, &caller, query(1, "stalled.test."));
    let mut blocked = connections.recv().await.unwrap();
    let body_len = blocked.read_u16().await.unwrap();
    assert!(body_len > 2);
    assert!(matches!(stalled.await, Err(DnsError::Timeout)));
    let mut next = start(&client, &caller, query(2, "next.test."));
    let mut peer = tokio::select! {
        result = &mut next => panic!("a partially written frame blocked redial: {result:?}"),
        stream = connections.recv() => stream.unwrap(),
    };
    let len = peer.read_u16().await.unwrap();
    let mut wire = vec![0; usize::from(len)];
    peer.read_exact(&mut wire).await.unwrap();
    let mut reply = Message::from_bytes(&wire).unwrap();
    reply.metadata.message_type = MessageType::Response;
    crate::transport::write_dns_frame(&mut peer, &reply.to_bytes().unwrap())
        .await
        .unwrap();
    assert_eq!(next.await.unwrap().metadata.id, 2);
    client.begin_drain();
    owner.wait().await;
}

#[tokio::test(start_paused = true)]
async fn tcp_writer_skips_expired_queued_queries_and_accepts_retries() {
    use tokio::io::AsyncReadExt;

    let (owner, abort) = Context::root();
    // The stream only has room for a length prefix. Hold back the first
    // query's payload so the next one cannot leave the writer queue.
    let (client, mut connections) = stream_client(
        &owner,
        DnsUpstream::Tcp {
            server: Endpoint::Ip("192.0.2.1:53".parse().unwrap()),
        },
        2,
    );
    let caller = Context::background();
    let first = start(&client, &caller, query(1, "first.test."));
    let mut stream = connections.recv().await.unwrap();
    let len = stream.read_u16().await.unwrap();
    let queued = query(2, "queued.test.");
    assert!(matches!(
        client
            .inner
            .fetch(
                &caller,
                &queued,
                &client.cache(),
                Instant::now() + DEFAULT_DNS_TIMEOUT / 2
            )
            .await,
        Err(DnsError::Timeout)
    ));

    let mut retry = start(&client, &caller, queued);
    stream
        .read_exact(&mut vec![0; usize::from(len)])
        .await
        .unwrap();
    let mut body = tokio::select! {
        result = &mut retry => panic!("retry finished before reaching upstream: {result:?}"),
        body = async {
            let len = stream.read_u16().await.unwrap();
            let mut body = vec![0; usize::from(len)];
            stream.read_exact(&mut body).await.unwrap();
            Message::from_bytes(&body).unwrap()
        } => body,
    };
    body.metadata.message_type = MessageType::Response;
    crate::transport::write_dns_frame(&mut stream, &body.to_bytes().unwrap())
        .await
        .unwrap();
    // If the writer sent the expired query, its reply cannot reach the retry.
    assert_eq!(retry.await.unwrap().metadata.id, 2);
    drop(first);
    abort.cancel();
    owner.wait().await;
}

fn doh_client(
    owner: &Context,
    protocol: &str,
    capacity: usize,
) -> (
    DnsClient,
    mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
    tokio_rustls::TlsAcceptor,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["dns.test".to_owned()]).unwrap();
    let pem = cert.cert.pem().into_bytes();
    let tls = plumbd_proto::tls::server_config(
        &pem,
        cert.signing_key.serialize_pem().as_bytes(),
        vec![protocol.as_bytes().to_vec()],
    )
    .unwrap();
    let (client, connections) = stream_client(
        owner,
        DnsUpstream::Doh {
            server: Endpoint::Ip("192.0.2.1:443".parse().unwrap()),
            server_name: Some("dns.test".into()),
            path: "/dns-query".into(),
            ca_pem: Some(pem),
        },
        capacity,
    );
    (
        client,
        connections,
        tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
    )
}

#[tokio::test(start_paused = true)]
async fn retiring_doh_interrupts_a_blocked_http_driver_after_the_last_query() {
    use hickory_proto::rr::rdata::TXT;
    use plumbd_core::{Graceful, ShutdownOutcome};
    use tokio::io::AsyncReadExt;

    for (protocol, retry) in [
        ("h2", false),
        ("http/1.1", false),
        ("http/1.1", true),
        ("h2", true),
    ] {
        let caller = Context::background();
        let owner = Graceful::new(&caller);
        let (client, mut connections, acceptor) = doh_client(owner.work(), protocol, 4096);
        // An uncacheable query much larger than the transport buffer leaves
        // Hyper writing after the peer stops reading midway through the body.
        let mut request = query(1, "blocked.test.");
        let txt = TXT::try_new((0..200).map(|_| vec![b'x'; 240])).unwrap();
        request.add_additional(Record::from_rdata(Name::root(), 0, RData::TXT(txt)));
        let mut exchange = start(&client, &caller, request.clone());
        let server = async {
            let stream = connections.recv().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            tls.read_exact(&mut [0u8; 8192]).await.unwrap();
            tls
        };
        let _blocked_peer = tokio::select! {
            result = &mut exchange => panic!("unexpected early result {result:?}"),
            peer = server => peer,
        };
        if retry {
            let mut next = if protocol == "h2" {
                drop(exchange);
                start(&client, &caller, request)
            } else {
                let queued = start(&client, &caller, request);
                drop(exchange);
                queued
            };
            let _new_peer = tokio::select! {
                result = &mut next => panic!("a blocked {protocol} body prevented redial: {result:?}"),
                peer = connections.recv() => peer.unwrap(),
            };
            client.begin_drain();
            drop(next);
        } else {
            client.begin_drain();
            drop(exchange);
        }
        assert_eq!(
            owner.drain(Some(DEFAULT_DNS_TIMEOUT)).await,
            ShutdownOutcome::Drained,
            "{protocol}"
        );
    }
}

fn gated_doh(
    owner: &Context,
    protocol: &'static str,
) -> (DnsClient, mpsc::UnboundedReceiver<oneshot::Sender<()>>) {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let (client, mut connections, acceptor) = doh_client(owner, protocol, 8192);
    let (slow_requests, waiting) = mpsc::unbounded_channel();
    let server = async move {
        let tcp = connections.recv().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let service =
            hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                let slow_requests = slow_requests.clone();
                async move {
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let mut msg = Message::from_bytes(&body).unwrap();
                    if msg.metadata.id == 1 {
                        let (release, ready) = oneshot::channel();
                        slow_requests.send(release).unwrap();
                        let _ = ready.await;
                    }
                    msg.metadata.message_type = MessageType::Response;
                    http::Response::builder()
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(Full::new(bytes::Bytes::from(msg.to_bytes().unwrap())))
                }
            });
        if protocol == "h2" {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await
                .unwrap();
        } else {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await
                .unwrap();
        }
    };
    owner.spawn(server).unwrap();
    (client, waiting)
}

#[tokio::test(start_paused = true)]
async fn abandoning_a_doh_http2_request_preserves_the_other_active_stream() {
    let (owner, abort) = Context::root();
    let (client, mut waiting) = gated_doh(&owner, "h2");
    let mut request = query(1, "abandoned.test.");
    // Keep this exchange independent of any background cache fill.
    request.add_additional(Record::from_rdata(
        Name::root(),
        0,
        RData::A(A(Ipv4Addr::LOCALHOST)),
    ));
    let mut first = start(&client, &owner, request);
    let _unanswered = tokio::select! {
        request = waiting.recv() => request.unwrap(),
        result = &mut first => panic!("unexpected early result {result:?}"),
    };
    let other = query(1, "survivor.test.");
    let mut second = start(&client, &owner, other.clone());
    let release = tokio::select! {
        request = waiting.recv() => request.unwrap(),
        result = &mut second => panic!("unexpected early result {result:?}"),
    };
    drop(first);
    release.send(()).unwrap();
    assert_eq!(second.await.unwrap().queries, other.queries);
    abort.cancel();
    owner.wait().await;
}

#[tokio::test(start_paused = true)]
async fn doh_http1_queue_timeout_allows_an_immediate_retry() {
    let (owner, abort) = Context::root();
    let (client, mut waiting) = gated_doh(&owner, "http/1.1");

    // Hold the only HTTP/1.1 sender past the queued exchange's deadline.
    let cache = client.cache();
    let slow = query(1, "slow.test.");
    let mut first = std::pin::pin!(client.inner.fetch(
        &owner,
        &slow,
        &cache,
        Instant::now() + DEFAULT_DNS_TIMEOUT * 2,
    ));
    let release = tokio::select! {
        request = waiting.recv() => request.unwrap(),
        result = &mut first => panic!("unexpected early result {result:?}"),
    };
    let queued = query(2, "queued.test.");
    assert!(matches!(
        client
            .inner
            .fetch(
                &owner,
                &queued,
                &cache,
                Instant::now() + DEFAULT_DNS_TIMEOUT
            )
            .await,
        Err(DnsError::Timeout)
    ));
    release.send(()).unwrap();
    first.await.unwrap();
    let reply = client.exchange_message(&owner, queued).await.unwrap();
    assert_eq!(reply.metadata.id, 2);

    // The same server now receives a request but never answers it.
    let result = client
        .inner
        .fetch(&owner, &slow, &cache, Instant::now() + DEFAULT_DNS_TIMEOUT)
        .await;
    let _unanswered = waiting.try_recv().unwrap();
    assert!(matches!(result, Err(DnsError::Timeout)));
    assert!(matches!(cache.get(&slow), Some(Err(DnsError::Timeout))));
    abort.cancel();
    owner.wait().await;
}

#[tokio::test(start_paused = true)]
async fn cancellation_while_queued_leaves_other_callers_eligible() {
    let owner = Context::background();
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::background();
    let slots = &client.inner.slots;
    let full = slots.acquire_many(MAX_ACTIVE_QUERIES as u32).await.unwrap();
    let first = start(&client, &caller, query(1, "busy.test."));
    let mut second = start(&client, &caller, query(2, "busy.test."));
    drop(first);
    drop(full);
    let mut flow = next_flow(&mut upstream, &mut second).await;
    answer(&mut flow, 1).await;
    assert_eq!(second.await.unwrap().metadata.id, 2);
    assert!(upstream.is_empty());
}
