use super::*;
use hickory_proto::{
    op::{Query, ResponseCode},
    rr::{Name, RData, Record, rdata::A},
    serialize::binary::{BinDecodable, BinEncodable},
};
use plumbd_core::{
    BoxFuture, CancelCause, ConnMeta, ConnectionPool, CoreError, UdpConn, UdpDialer, UdpFlow, queue,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    task::Waker,
};
use tokio::sync::mpsc;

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
        DnsClient::new(config, Arc::new(Carrier(tx)), owner.clone()).unwrap(),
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

#[tokio::test(start_paused = true)]
async fn identical_misses_outlive_waiters_and_restore_each_question() {
    let owner = Context::root().0;
    let (client, mut upstream) = setup(&owner, 16);
    let (caller, cancel) = Context::root();
    let other = Context::root().0;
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
    let owner = Context::root().0;
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::root().0;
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
    let owner = Context::root().0;
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::root().0;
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
    let owner = Context::root().0;
    let caller = Context::root().0;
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
        let second = start(&client, &caller, q);
        let flow = upstream.recv().await.unwrap();
        let mut other = upstream.recv().await.unwrap();
        drop(first);
        assert!(flow.is_closed());
        answer(&mut other, 1).await;
        second.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn winning_dial_releases_the_caller_while_the_client_finishes_aaaa() {
    use hickory_proto::rr::rdata::AAAA;
    use plumbd_core::{DomainEndpoint, Resolver, TcpConn, TcpDialer};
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

    let owner = Context::root().0;
    let (client, mut upstream) = setup(&owner, 16);
    let dialer = ResolveDialer::tcp_only(client.resolver(), Tcp);
    let caller = Context::root().0;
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
    let caller = Context::root().0;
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

    let owner = Context::root().0;
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::root().0;
    let first = start(&client, &caller, query(1, "options.test."));
    let mut second = start(&client, &caller, query(2, "options.test."));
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
    answer(&mut separate, 1).await;
    let reply = second.await.unwrap();
    assert_eq!(reply.metadata.id, 2);
    assert!(reply.edns.is_none());
}

#[tokio::test(start_paused = true)]
async fn identical_queries_share_capacity_wait_and_servfail() {
    let owner = Context::root().0;
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::root().0;
    let slots = &client.inner.slots;
    let full = slots.acquire_many(MAX_ACTIVE_QUERIES as u32).await.unwrap();
    let mut first = start(&client, &caller, query(1, "busy.test."));
    let second = start(&client, &caller, query(2, "busy.test."));
    drop(full);
    let mut flow = next_flow(&mut upstream, &mut first).await;
    let mut reply = response_for(&mut flow).await;
    reply.metadata.response_code = ResponseCode::ServFail;
    flow.send(reply.to_bytes().unwrap().into()).await.unwrap();
    for (exchange, id) in [(first, 1), (second, 2)] {
        let reply = exchange.await.unwrap();
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }
    assert!(upstream.is_empty());
}

#[tokio::test(start_paused = true)]
async fn cancellation_while_queued_leaves_other_callers_eligible() {
    let owner = Context::root().0;
    let (client, mut upstream) = setup(&owner, 16);
    let caller = Context::root().0;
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
