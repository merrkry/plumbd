use futures_util::FutureExt;
use plumbd_policy_sdk::{
    BucketError, Dialer, DnsClient, DnsQuery, EngineError, FakeIp, FakeIpConfig, Outcome,
    PersistentMap, TypedBucket,
    dns::{rcode, record_type},
    dns_handler,
    engine::{self, DnsData, DnsSection},
    handler, ip_endpoint, relay,
    rules::is_subdomain,
    types,
};
use std::{cell::Cell, net::IpAddr};

type Result<T> = std::result::Result<T, EngineError>;

async fn lookup(client: &DnsClient, name: &str, kind: u16) -> Result<IpAddr> {
    let query = DnsQuery::new(name, kind)?;
    let response = client.exchange(&query).await?;
    address(response, kind, 37)
}

fn address(response: engine::DnsResponse, kind: u16, ttl: u32) -> Result<IpAddr> {
    assert_eq!(response.rcode(), rcode::NOERROR);
    let answers = response.records(DnsSection::Answer)?;
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].ttl, ttl);
    assert_eq!(answers[0].record_type, kind);
    let DnsData::Address(ip) = answers[0].data else {
        panic!("expected address")
    };
    Ok(ip.into())
}

async fn single_mapping() -> Result<()> {
    let config = FakeIpConfig {
        ipv4: Some("198.19.1.7/32".parse()?),
        ipv6: None,
        ttl: 0,
        reuse_delay_secs: 0,
        capacity: 1,
    };
    let only = ip_endpoint([198, 19, 1, 7], 443);
    let memory = FakeIp::new(config, None).await?;
    let v6 = DnsQuery::new("local.test", record_type::AAAA)?;
    let Some(empty) = memory.answer(&v6)? else {
        panic!("missing NODATA")
    };
    assert_eq!(empty.rcode(), rcode::NOERROR);
    assert!(empty.records(DnsSection::Answer)?.is_empty());
    let first = DnsQuery::new("first.test", record_type::A)?;
    let second = DnsQuery::new("second.test", record_type::A)?;
    // A one-entry cache can still allocate both hosts of a /30.
    let config = FakeIpConfig {
        ipv4: Some("198.19.1.0/30".parse()?),
        ..config
    };
    let saved = FakeIp::new(config, Some("single")).await?;
    let issue = |query: &DnsQuery| -> Result<_> {
        let Some(reply) = saved.answer(query)? else {
            panic!("missing synthetic address")
        };
        Ok(ip_endpoint(address(reply, record_type::A, 0)?, 443))
    };
    let old = issue(&first)?;
    assert_eq!(saved.restore(old.clone())?.domain(), Some("first.test"));
    // Recycle a slot during a flush, then abandon the waiter. The host may
    // have committed the first mapping already.
    let current = {
        let mut flush = std::pin::pin!(saved.flush());
        if let Some(result) = flush.as_mut().now_or_never() {
            result?;
        }
        issue(&second)?
    };
    assert_ne!(old.ip(), current.ip());
    assert!(matches!(
        saved.restore(old.clone()),
        Err(EngineError::NotFound(_))
    ));
    saved.flush().await?;
    drop(saved);
    // The new policy protects the restored address even with a zero DNS TTL.
    let reopened = FakeIp::new(
        FakeIpConfig {
            reuse_delay_secs: 300,
            ..config
        },
        Some("single"),
    )
    .await?;
    let Some(full) = reopened.answer(&first)? else {
        panic!("missing response for a full pool")
    };
    assert_eq!(full.rcode(), rcode::SERVFAIL);
    assert!(matches!(
        reopened.restore(old),
        Err(EngineError::NotFound(_))
    ));
    assert_eq!(
        reopened.restore(current.clone())?.domain(),
        Some("second.test")
    );
    drop(reopened);

    // Starting with a higher TTL raises stored TTLs durably during startup.
    let raised = FakeIp::new(
        FakeIpConfig {
            ttl: 60,
            reuse_delay_secs: 0,
            ..config
        },
        Some("single"),
    )
    .await?;
    drop(raised);
    let raw = TypedBucket::<IpAddr, (String, u32)>::open("single")
        .map_err(|err| EngineError::Other(err.to_string()))?;
    let mut stored = Vec::new();
    raw.for_each(|ip, entry| stored.push((ip, entry)))
        .await
        .map_err(|err| EngineError::Other(err.to_string()))?;
    let Some(current_ip) = current.ip() else {
        panic!("expected IP endpoint");
    };
    assert_eq!(stored, vec![(current_ip, ("second.test".into(), 60))]);
    drop(raw);
    // Even with zero ttl and reuse_delay_secs, the raised stored TTL still
    // protects the restored mapping from immediate reuse.
    let protected = FakeIp::new(config, Some("single")).await?;
    let Some(still_full) = protected.answer(&first)? else {
        panic!("missing response for a protected full pool")
    };
    assert_eq!(still_full.rcode(), rcode::SERVFAIL);
    assert_eq!(protected.restore(current)?.domain(), Some("second.test"));

    assert!(memory.answer(&first)?.is_some());
    memory.flush().await?;
    assert_eq!(memory.restore(only)?.domain(), Some("first.test"));
    Ok(())
}

pub async fn run(phase: &str) -> Result<()> {
    let config = FakeIpConfig {
        ttl: 37,
        capacity: 1,
        ..Default::default()
    };
    if phase == "issue" {
        single_mapping().await?;
    } else {
        assert!(matches!(
            FakeIp::new(
                FakeIpConfig {
                    ipv6: None,
                    ..config
                },
                Some("addresses")
            )
            .await,
            Err(EngineError::InvalidConfig(_))
        ));
    }
    let fake = FakeIp::new(config, Some("addresses")).await?;
    let answers = fake.clone();
    let dns = dns_handler(async move |query| {
        if is_subdomain(&query.question().name, "example.test")
            && let Some(reply) = answers.answer(&query)?
        {
            return Ok(Some(reply));
        }
        Ok(Some(query.reply(rcode::REFUSED)?))
    })?;

    // The outbound only accepts domain targets.
    let (a, tcp_peer) = engine::tcp_pair()?;
    let (b, udp_peer) = engine::udp_pair()?;
    let a = Cell::new(Some(a));
    let b = Cell::new(Some(b));
    let outbound = Dialer::default()
        .domain_tcp(async move |target| {
            assert_eq!(target.host, "www.example.test");
            assert_eq!(target.port, 443);
            a.take()
                .ok_or_else(|| EngineError::Other("duplicate TCP dial".into()))
        })
        .domain_udp(async move |target| {
            assert_eq!(target.host, "udp.example.test");
            assert_eq!(target.port, 8443);
            b.take()
                .ok_or_else(|| EngineError::Other("duplicate UDP dial".into()))
        })
        .register()?;
    let tcp = fake.clone();
    let udp = fake.clone();
    let stream = outbound.clone();
    let route = handler(
        async move |_, mut request| {
            request.destination = tcp.restore(request.destination)?;
            Ok(relay(&stream, request))
        },
        async move |_, mut request| {
            if request.destination.port == 53 {
                return Ok(Outcome::hijack_dns(&dns));
            }
            request.destination = udp.restore(request.destination)?;
            Ok(relay(&outbound, request))
        },
    )?;
    let (client, link) = super::ip_stack::stack("client", "192.0.2.1")?;
    let local = client.routing()?;
    local.add_address(link.id(), &"2001:db8::1/64".parse()?)?;
    client.apply(local)?;
    let (proxy, ingress) = super::ip_stack::stack("proxy", "192.0.2.2")?;
    let routing = proxy.routing()?;
    let dns_ip = "192.0.2.53/32".parse()?;
    let rules = fake
        .prefixes()
        .chain([dns_ip])
        .map(|destination| types::IpRule {
            origin: types::IpOrigin::From(ingress.id()),
            destination: Some(destination),
            action: types::IpAction::Intercept(&route),
        })
        .collect::<Vec<_>>();
    routing.replace_rules(&rules)?;
    proxy.apply(routing)?;
    let carrier = link.outbound()?;
    let storage_error = |err: BucketError| EngineError::Other(err.to_string());
    let mut cached = PersistentMap::<u8, (IpAddr, IpAddr)>::open("client-cache")
        .await
        .map_err(storage_error)?;
    let (tcp_ip, udp_ip) = if phase == "issue" {
        let client = engine::create_dns_client(&types::DnsClientConfig {
            upstream: types::DnsUpstream::Udp(ip_endpoint([192, 0, 2, 53], 53)),
            carrier: &carrier,
            timeout_ms: None,
            cache_capacity: Some(0),
        })?;
        let (first, second) = futures_util::future::try_join(
            lookup(&client, "WWW.Example.test.", record_type::A),
            lookup(&client, "www.example.test", record_type::A),
        )
        .await?;
        assert_eq!(first, second);
        assert!(first.is_ipv4());
        let other = lookup(&client, "udp.example.test", record_type::AAAA).await?;
        assert!(other.is_ipv6());
        for (name, kind, expected) in [
            ("full.example.test", record_type::A, rcode::SERVFAIL),
            ("www.example.test", record_type::HTTPS, rcode::NOERROR),
            ("www.example.test", record_type::TXT, rcode::REFUSED),
            ("excluded.test", record_type::A, rcode::REFUSED),
        ] {
            let query = DnsQuery::new(name, kind)?;
            let response = client.exchange(&query).await?;
            assert_eq!(response.rcode(), expected);
            assert!(response.records(DnsSection::Answer)?.is_empty());
        }
        cached.insert(0, (first, other));
        cached.flush().await.map_err(storage_error)?;
        (first, other)
    } else {
        // Use the client's cached addresses before making any new DNS queries.
        cached[&0]
    };
    let io = carrier
        .connect_tcp(ip_endpoint(tcp_ip, 443))
        .await?
        .into_io()
        .await?;
    io.write(vec![17]).await?;
    let peer = tcp_peer.into_io().await?;
    assert_eq!(peer.read(1).await?, [17]);
    peer.write(vec![71]).await?;
    assert_eq!(io.read(1).await?, [71]);
    drop(io);
    let io = carrier
        .connect_udp(ip_endpoint(udp_ip, 8443))
        .await?
        .into_io()
        .await?;
    io.send(vec![23]).await?;
    let peer = udp_peer.into_io().await?;
    assert_eq!(peer.recv().await?, Some(vec![23]));
    peer.send(vec![32]).await?;
    assert_eq!(io.recv().await?, Some(vec![32]));
    drop(io);
    client.abort().await;
    proxy.abort().await;
    fake.flush().await
}
