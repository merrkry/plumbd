use super::lifecycle::get;
use futures_util::{FutureExt, Stream, StreamExt, TryStreamExt, future::select_ok};
use plumbd_policy_sdk::{
    Dialer, DnsQuery, Outcome, Request, TcpConnection, TcpSocket, UdpConnection, UdpSocket,
    dns::{class, rcode, record_type},
    dns_handler, domain_endpoint,
    engine::{self, ConnectionState, DnsData, DnsSection, DnsTarget},
    handler, ip_endpoint, resolver, spawn_local, tcp_handler,
    types::{self, Transports},
    udp_handler,
};
use std::{
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::pin,
    rc::Rc,
};

type Result<T> = std::result::Result<T, types::EngineError>;

pub(super) async fn tcp_exchange(tcp: TcpSocket, outgoing: TcpSocket) -> Result<()> {
    let address = tcp.local_addr();
    let source = outgoing.local_addr();
    let conn = outgoing.prepare_connect(address)?;
    assert_eq!(conn.info().state, ConnectionState::Lazy);
    let listener = tcp.listen()?;
    assert_eq!(listener.local_addr(), address);
    let conn = conn.establish().await?;
    let accepted = listener.accept().await?;
    assert_eq!(accepted.local, Some(address));
    assert_eq!(accepted.peer, Some(source));
    drop(listener);
    let io = conn.into_io().await?;
    let peer = accepted.stream.into_io().await?;
    io.write(vec![17]).await?;
    assert_eq!(peer.read(1).await?, [17]);
    peer.write(vec![23]).await?;
    assert_eq!(io.read(1).await?, [23]);
    Ok(())
}

pub(super) async fn udp_exchange(udp: UdpSocket, peers: [UdpSocket; 2]) -> Result<()> {
    let addr = udp.local_addr();
    // A short receive buffer truncates just this datagram.
    let mut buf = [0; 4];
    for other in peers {
        let remote = other.local_addr();
        assert_eq!(other.send_to(b"ping!", addr).await?, 5);
        assert_eq!(udp.recv_from(&mut buf).await?, (4, remote));
        assert_eq!(&buf[..4], b"ping");
        udp.send_to(&[], remote).await?;
        assert_eq!(other.recv_from(&mut buf).await?, (0, addr));
    }
    let input = udp.into_inbound()?;
    assert_eq!(input.local_addr()?, addr);
    assert!(input.drain(None).await);
    Ok(())
}

pub async fn socket_io() -> Result<()> {
    let host = plumbd_policy_sdk::system();
    let local = "127.0.0.1:0".parse()?;
    tcp_exchange(host.bind_tcp(local).await?, host.bind_tcp(local).await?).await?;
    let udp = host.bind_udp(local).await?;
    let addr = udp.local_addr();
    assert!(
        matches!(host.bind_udp(addr).await, Err(types::EngineError::Io(e))
        if e.kind == types::IoErrorKind::AddrInUse)
    );
    udp_exchange(
        udp,
        [host.bind_udp(local).await?, host.bind_udp(local).await?],
    )
    .await?;
    drop(host.bind_udp(addr).await?);
    let both = host.bind_both(local).await?;
    let (tcp, udp) = both.ids();
    assert_ne!(tcp.raw, udp.raw);
    let snapshot = engine::lifecycle();
    for id in [tcp, udp] {
        assert!(
            snapshot
                .resources
                .iter()
                .any(|r| r.info.id == id.raw && r.info.kind == types::ResourceKind::Socket)
        );
    }
    let address = both.local_addr();
    assert_ne!(address.port(), 0);
    let input = both.into_inbound()?;
    assert_eq!(input.local_addr()?, address);
    assert!(input.drain(None).await);
    Ok(())
}

/// Run an upstream over a supplied stream. No port is bound for this service.
fn upstream() -> Result<types::DnsClient> {
    let answer = dns_handler(async |query| {
        assert_eq!(query.question().name, "upstream.test.");
        Ok(Some(query.cname("origin.test.", 37)?))
    })?;
    let server = Rc::new(engine::create_dns_server(
        Transports::Tcp,
        DnsTarget::Handler(answer),
    )?);
    let carrier = Dialer::default()
        .ip_tcp(async move |_| {
            let (client, input) = engine::tcp_pair()?;
            let server = server.clone();
            spawn_local(async move {
                let _ = server.serve_stream(input).await;
            });
            Ok(client)
        })
        .register()?;
    engine::create_dns_client(&types::DnsClientConfig {
        upstream: types::DnsUpstream::Tcp(ip_endpoint([192, 0, 2, 2], 53)),
        carrier: &carrier,
        timeout_ms: None,
        cache_capacity: Some(0),
    })
}

async fn cancellation() -> Result<()> {
    // The writer is owned solely by the pending callback. EOF confirms its
    // future was dropped, even while the resolver is still registered.
    let (writer, mut eof) = plumbd_policy_sdk::wit_stream::new::<u8>();
    let writer = std::cell::Cell::new(Some(writer));
    let source = resolver(async move |_, request| {
        let _owned = writer.take();
        request.send_error("first family failed").await?;
        std::future::pending().await
    })?;
    {
        let mut stream = pin!(source.resolve_stream("cancel.test")?);
        assert!(matches!(
            stream.next().await,
            Some(Err(types::EngineError::Io(_)))
        ));
    }
    assert!(eof.next().await.is_none());
    assert!(source.drain(None).await);

    // An unused opener releases its captures without ever running.
    let (writer, mut eof) = plumbd_policy_sdk::wit_stream::new::<u8>();
    let target = ip_endpoint([192, 0, 2, 1], 443);
    let conn = TcpConnection::lazy(target.clone(), async move |_| {
        drop(writer);
        panic!("unused opener invoked")
    })?;
    let route = tcp_handler(async |_, _| Ok(Outcome::Reject))?;
    let mut request = Request::new(conn, target);
    assert!(route.decide(&mut request).await.is_err());
    assert_eq!(request.input.info().state, ConnectionState::Lazy);
    drop(request);
    assert!(eof.next().await.is_none());
    Ok(())
}

pub async fn inspect_dns(client: &types::DnsClient) -> Result<()> {
    let query = DnsQuery::new("wasm.local", record_type::TXT)?;
    let response = client.exchange(&query).await?;
    let answers = response.records(DnsSection::Answer)?;
    assert!(
        matches!(&answers[0].data, DnsData::Txt(parts) if *parts == [b"one".as_slice(), b"\x00\xff"])
    );
    let authorities = response.records(DnsSection::Authority)?;
    assert!(matches!(&authorities[0].data, DnsData::Name(ns) if ns == "ns.wasm.local."));
    let additional = response.records(DnsSection::Additional)?;
    assert_eq!(additional[0].name, "ns.wasm.local.");
    assert!(
        matches!(additional[0].data, DnsData::Address(ip) if IpAddr::from(ip) == Ipv4Addr::LOCALHOST)
    );
    Ok(())
}

pub async fn dns(system: types::Outbound, report: String) -> Result<()> {
    cancellation().await?;
    let client = upstream()?;
    let dns = dns_handler(async move |query| {
        let question = query.question();
        assert_eq!(question.dns_class, class::IN);
        Ok(match question.name.as_str() {
            "drop.test." => None,
            "upstream.test." => {
                let response = client.exchange(&query).await?;
                assert_eq!(response.rcode(), rcode::NOERROR);
                let answers = response.records(DnsSection::Answer)?;
                assert_eq!(answers.len(), 1);
                let record = &answers[0];
                assert_eq!(record.name, question.name);
                assert_eq!(record.dns_class, class::IN);
                assert_eq!(record.record_type, record_type::CNAME);
                assert_eq!(record.ttl, 37);
                assert!(matches!(&record.data, DnsData::Name(name) if name == "origin.test."));
                assert!(response.records(DnsSection::Authority)?.is_empty());
                assert!(response.records(DnsSection::Additional)?.is_empty());
                Some(response)
            }
            "local.test." => Some(query.reply_ips(
                [
                    [192, 0, 2, 3].into(),
                    [0x2001, 0xdb8, 0, 0, 0, 0, 0, 3].into(),
                ],
                23,
            )?),
            _ => Some(query.reply(rcode::NXDOMAIN)?),
        })
    })?;
    let server = engine::create_dns_server(Transports::Both, DnsTarget::Handler(dns.clone()))?;
    let silent = DnsQuery::new("drop.test", record_type::A)?;
    assert!(engine::handle_dns(&dns, &silent).await?.is_none());
    let local = DnsQuery::new("local.test", record_type::A)?;
    assert_eq!(local.question().name, "local.test.");
    assert_eq!(local.question().record_type, record_type::A);
    assert_eq!(local.question().dns_class, class::IN);
    let response = engine::handle_dns(&dns, &local)
        .await?
        .ok_or_else(|| types::EngineError::Other("missing local DNS response".into()))?;
    let answers = response.records(DnsSection::Answer)?;
    assert!(
        matches!(answers[0].data, DnsData::Address(ip) if IpAddr::from(ip) == IpAddr::from([192, 0, 2, 3]))
    );
    let absent = DnsQuery::new("absent.test", record_type::A)?;
    let negative = engine::handle_dns(&dns, &absent)
        .await?
        .ok_or_else(|| types::EngineError::Other("missing absent DNS response".into()))?;
    assert_eq!(negative.rcode(), rcode::NXDOMAIN);
    assert!(negative.records(DnsSection::Answer)?.is_empty());
    internal_udp(&dns, &local).await?;
    let standalone = plumbd_policy_sdk::system()
        .listen("127.0.0.1:0".parse()?, &server)
        .await?;
    async fn intercept_dns<C>(
        input: &engine::Incoming,
        dns: &types::DnsHandler,
    ) -> Result<Outcome<C>> {
        let info = input
            .accept_and_sniff(types::SniffConfig {
                protocols: vec![types::SniffProtocol::Dns],
                timeout_ms: None,
            })
            .await?;
        match info {
            Some(types::SniffInfo {
                protocol: types::SniffProtocol::Dns,
                domain: None,
            }) => Ok(Outcome::hijack_dns(dns)),
            _ => Ok(Outcome::Reject),
        }
    }

    let tcp = dns.clone();
    let intercept = handler(
        async move |_, request| intercept_dns(request.input, &tcp).await,
        async move |_, request| intercept_dns(request.input, &dns).await,
    )?;
    let raw = engine::create_server(
        &types::ProtocolConfig::Raw(types::RawInboundConfig {
            destination: ip_endpoint([192, 0, 2, 53], 53),
            transports: Transports::Both,
            udp_idle_timeout_ms: None,
        }),
        &intercept,
    )?;
    let intercepted = plumbd_policy_sdk::system()
        .listen("127.0.0.1:0".parse()?, &raw)
        .await?;
    for binding in [&standalone, &intercepted] {
        let addr = binding.local_addr()?;
        get(&system, &report, &format!("/{addr}")).await?;
    }
    engine::shutdown_requested().await;
    intercepted.drain(None).await;
    standalone.drain(None).await;
    Ok(())
}

/// Serve DNS over a supplied flow before opening either external listener.
async fn internal_udp(dns: &types::DnsHandler, query: &DnsQuery) -> Result<()> {
    let (client, input) = engine::udp_pair()?;
    let binding = engine::bind_datagrams(
        input,
        std::net::SocketAddr::from(([192, 0, 2, 1], 1234)).into(),
        std::net::SocketAddr::from(([192, 0, 2, 2], 53)).into(),
    )
    .await?;
    let server = engine::create_dns_server(Transports::Udp, DnsTarget::Handler(dns.clone()))?;
    binding.serve(&server)?;
    let socket = std::cell::Cell::new(Some(client));
    let carrier = Dialer::default()
        .ip_udp(async move |_| {
            socket
                .take()
                .ok_or_else(|| types::EngineError::Closed("flow already consumed".into()))
        })
        .ip_tcp(async |_| Err(types::EngineError::Other("unexpected TCP fallback".into())))
        .register()?;
    let client = engine::create_dns_client(&types::DnsClientConfig {
        upstream: types::DnsUpstream::Udp(ip_endpoint([192, 0, 2, 2], 53)),
        carrier: &carrier,
        timeout_ms: None,
        cache_capacity: None,
    })?;
    client.exchange(query).await?;
    // The carrier only supplies one flow. Its typed error must survive
    // delivery through a client-owned exchange.
    let another = DnsQuery::new("other.test", record_type::A)?;
    assert!(matches!(
        client.exchange(&another).await,
        Err(types::EngineError::Closed(message)) if message == "flow already consumed"
    ));
    assert!(binding.drain(None).await);
    Ok(())
}

async fn address(
    stream: &mut (impl Stream<Item = Result<Vec<IpAddr>>> + Unpin),
    port: u16,
) -> Result<types::Endpoint> {
    let ip = stream
        .try_next()
        .await?
        .and_then(|batch| batch.into_iter().next())
        .ok_or_else(|| types::EngineError::Other("expected address batch".into()))?;
    Ok((ip, port).into())
}

/// The test peer withholds the second family until the first CONNECT arrives.
/// A winner drops the other attempt while its handshake is still pending.
async fn race(
    resolver: types::Resolver,
    proxy: types::Outbound,
    system: types::Outbound,
    target: types::Endpoint,
) -> Result<engine::TcpConnection> {
    let Some(host) = target.domain() else {
        unreachable!()
    };
    let mut stream = pin!(resolver.resolve_stream(host)?);
    let v6 = proxy
        .connect_tcp(address(&mut stream, target.port).await?)
        .boxed_local();
    let v4 = async {
        let addr = address(&mut stream, target.port).await?;
        system.connect_tcp(addr).await
    }
    .boxed_local();
    let (conn, _) = select_ok([v6, v4]).await?;
    Ok(conn)
}

pub async fn happy_eyeballs(system: types::Outbound, gate: String, port: u16) -> Result<()> {
    let proxy = engine::create_outbound(&types::OutboundConfig::Http(types::HttpOutboundConfig {
        server: gate.parse()?,
        credentials: None,
        carrier: &system,
    }))?;
    // Make the pending handshake a nested guest callback. Cancelling the
    // outer attempt must propagate back through the callback to its import.
    let proxy = Dialer::default()
        .ip_tcp(async move |target| proxy.connect_tcp(target.into()).await)
        .register()?;
    let carrier = system.clone();
    let resolver = resolver(async move |host, request| {
        assert_eq!(host, "race.test");
        request.send_addresses([Ipv6Addr::LOCALHOST.into()]).await?;
        get(&carrier, &gate, "/release-v4").await?;
        request.send_addresses([Ipv4Addr::LOCALHOST.into()]).await
    })?;
    let outbound = Dialer::default()
        .domain_tcp(async move |target| {
            let (resolver, proxy, system) = (resolver.clone(), proxy.clone(), system.clone());
            TcpConnection::lazy(target.into(), async move |target| {
                race(resolver, proxy, system, target).await
            })
        })
        .register()?;
    let route = tcp_handler(async move |info, request| {
        assert!(info.origin.is_none());
        assert_eq!(request.source, None);
        Ok(plumbd_policy_sdk::relay(&outbound, request))
    })?;
    let (input, _other) = engine::tcp_pair()?;
    let mut request = Request::new(input, domain_endpoint("race.test", port));
    let Outcome::Relay(conn) = route.decide(&mut request).await? else {
        unreachable!()
    };
    assert!(route.drain(None).await);
    assert_eq!(conn.info().state, ConnectionState::Lazy);
    let conn = conn.establish().await?;
    let info = conn.info();
    assert_eq!(info.state, ConnectionState::Established);
    assert_eq!(
        info.remote_address.map(std::net::SocketAddr::from),
        Some(([127, 0, 0, 1], port).into())
    );
    let io = conn.into_io().await?;
    io.write(vec![42]).await?;
    assert_eq!(io.read(1).await?, [42]);
    engine::shutdown_requested().await;
    Ok(())
}

pub async fn udp(system: types::Outbound) -> Result<()> {
    let statistics = || engine::dial_statistics(types::TransportProtocol::Udp);
    let before = statistics();
    let dial = Dialer::default()
        .ip_udp(async move |target| {
            let carrier = system.clone();
            UdpConnection::lazy(target.into(), async move |target| {
                carrier.prepare_udp(target).await
            })
        })
        .register()?;
    let previous = std::cell::Cell::new(None);
    let route = udp_handler(async move |session, request| {
        assert!(request.input.affinity().is_none());
        assert_ne!(previous.replace(Some(session.id.raw)), Some(session.id.raw));
        assert_eq!(
            request.source,
            Some(std::net::SocketAddr::from(([192, 0, 2, 1], 5000)))
        );
        assert!(request.input.accept().await.is_err());
        let config = types::SniffConfig {
            protocols: vec![types::SniffProtocol::Http],
            timeout_ms: None,
        };
        assert!(request.input.accept_and_sniff(config).await?.is_none());
        Ok(plumbd_policy_sdk::relay(&dial, request))
    })?;
    let (input, _other) = engine::udp_pair()?;
    let mut request = Request::new(input, ip_endpoint([127, 0, 0, 1], 9));
    request.source = Some(std::net::SocketAddr::from(([192, 0, 2, 1], 5000)));
    let first = route.decide(&mut request).await?;
    assert!(matches!(first, Outcome::Relay(_)));
    drop(first);
    let Outcome::Relay(conn) = route.decide(&mut request).await? else {
        unreachable!()
    };
    assert_eq!(conn.info().state, ConnectionState::Lazy);
    let prepared = statistics();
    assert_eq!(prepared.prepared - before.prepared, 2);
    assert_eq!(prepared.started, before.started);
    let conn = conn.establish().await?;
    // The guest opener uses one more lazy handle for its system carrier.
    let done = statistics();
    assert_eq!(done.prepared - before.prepared, 3);
    assert_eq!(done.established - before.established, 2);
    assert_eq!(conn.info().state, ConnectionState::Established);
    Ok(())
}

pub async fn borrow_input() -> Result<()> {
    let source = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::LOCALHOST,
        1234,
        17,
        3,
    ));
    let (writer, mut ready) = plumbd_policy_sdk::wit_stream::new::<u8>();
    let writer = std::cell::Cell::new(Some(writer));
    let route = tcp_handler(async move |_, request| {
        assert_eq!(request.source, Some(source));
        assert_eq!(request.destination.port, 80);
        let sniff = request
            .input
            .sniff(plumbd_policy_sdk::default_sniff_config())
            .await?;
        assert_eq!(sniff.and_then(|s| s.domain).as_deref(), Some("replay.test"));
        if let Some(signal) = writer.take() {
            // Let the caller cancel only after inspection has read the input.
            drop(signal);
            std::future::pending::<()>().await;
        }
        Ok(Outcome::Reject)
    })?;
    let (client, input) = engine::tcp_pair()?;
    let client = client.into_io().await?;
    let payload = b"GET / HTTP/1.1\r\nHost: replay.test\r\n\r\n";
    client.write(payload.to_vec()).await?;
    let mut request = Request::new(input, ip_endpoint([192, 0, 2, 1], 80));
    request.source = Some(source);
    {
        // Use the raw WIT borrow here: unlike the SDK it permits re-entry.
        let wire = || engine::Request {
            input: engine::RequestInput::Tcp(&request.input),
            source: request.source.map(Into::into),
            destination: request.destination.clone(),
        };
        let mut call = pin!(engine::decide(&route, wire()));
        let mut signal = pin!(ready.next());
        poll_fn(|cx| {
            assert!(call.as_mut().poll(cx).is_pending());
            signal.as_mut().poll(cx)
        })
        .await;
        assert_eq!(request.input.info().state, ConnectionState::Established);
        assert!(engine::decide(&route, wire()).await.is_err());
    }
    assert!(matches!(route.decide(&mut request).await?, Outcome::Reject));
    assert!(route.drain(None).await);
    assert!(route.decide(&mut request).await.is_err());
    let io = request.input.into_io().await?;
    let mut received = Vec::new();
    while received.len() < payload.len() {
        let bytes = io.read(1024).await?;
        assert!(!bytes.is_empty());
        received.extend(bytes);
    }
    assert_eq!(received, payload);
    Ok(())
}

pub async fn resolution() -> Result<()> {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let source = resolver(async move |host, lookup| match host.as_str() {
        "empty.test" => Ok(()),
        "failed.test" => Err(types::EngineError::Other("upstream failed".into())),
        "partial.test" => {
            lookup.send_error("first upstream failed").await?;
            lookup.send_addresses([v4, v4]).await?;
            lookup.send_addresses([v6]).await
        }
        _ => unreachable!(),
    })?;
    let mut stream = pin!(source.resolve_stream("partial.test")?);
    assert!(
        matches!(stream.next().await, Some(Err(types::EngineError::Io(msg))) if msg.kind == types::IoErrorKind::Dns && msg.message == "first upstream failed")
    );
    assert_eq!(stream.try_next().await?, Some(vec![v4, v4]));
    assert_eq!(stream.try_next().await?, Some(vec![v6]));
    assert!(stream.next().await.is_none());

    assert_eq!(source.resolve("partial.test").await?, [v6, v4]);
    assert!(
        matches!(source.resolve("failed.test").await, Err(types::EngineError::Io(msg)) if msg.kind == types::IoErrorKind::Dns && msg.message == "upstream failed")
    );
    assert!(matches!(
        source.resolve("empty.test").await,
        Err(types::EngineError::Io(_))
    ));
    Ok(())
}

pub async fn with_resolver() -> Result<()> {
    let calls = Rc::new(std::cell::Cell::new(0));
    let count = calls.clone();
    let names = resolver(async move |host, lookup| {
        assert_eq!(host, "echo.test");
        count.set(count.get() + 1);
        lookup.send_addresses([Ipv6Addr::LOCALHOST.into()]).await
    })?;
    let direct = Dialer::default()
        .ip_tcp(async |addr| {
            assert_eq!(addr.ip(), std::net::Ipv6Addr::LOCALHOST);
            assert_eq!(addr.port(), 7);
            let (client, server) = engine::tcp_pair()?;
            server.into_io().await?.write(vec![42]).await?;
            Ok(client)
        })
        .register()?;
    let resolved = direct.with_resolver(&names)?;
    assert_ne!(resolved.id().raw, direct.id().raw);
    let target = domain_endpoint("echo.test", 7);
    assert!(direct.prepare_tcp(target.clone()).await.is_err());
    let conn = resolved.prepare_tcp(target).await?;
    assert_eq!(conn.info().state, ConnectionState::Lazy);
    drop(names);
    drop(direct);
    let ip = resolved
        .connect_tcp(ip_endpoint(Ipv6Addr::LOCALHOST, 7))
        .await?;
    assert_eq!(ip.into_io().await?.read(1).await?, [42]);
    assert_eq!(calls.get(), 0);
    assert_eq!(conn.into_io().await?.read(1).await?, [42]);
    assert_eq!(calls.get(), 1);
    Ok(())
}

pub async fn direct(target: &str, udp: Option<String>) -> Result<()> {
    use plumbd_policy_sdk::{sockets::ip_name_lookup, time};
    use std::{
        io::{ErrorKind, Read, Write},
        net::{TcpStream, UdpSocket},
        time::{Duration, Instant},
    };

    let (a, _b) = engine::tcp_pair()?;
    let io = a.into_io().await?;
    let deadline = Instant::now() + Duration::from_millis(1);
    assert!(matches!(
        time::timeout_at(deadline, io.read(1)).await,
        Err(time::Elapsed)
    ));
    assert!(Instant::now() >= deadline);
    assert_eq!(time::timeout_at(deadline, async { 42 }).await, Ok(42));
    assert_eq!(
        time::timeout_at(deadline, std::future::pending::<()>()).await,
        Err(time::Elapsed)
    );
    let start = Instant::now();
    let delay = Duration::from_millis(1);
    time::timeout(Duration::from_secs(5), time::sleep(delay))
        .await
        .map_err(|e| types::EngineError::Other(e.to_string()))?;

    assert!(start.elapsed() >= delay);
    let names = ip_name_lookup::resolve_addresses("localhost".into()).await;
    let tcp = TcpStream::connect(target);
    let socket = UdpSocket::bind("127.0.0.1:0");
    let Some(peer) = udp else {
        assert!(matches!(
            names,
            Err(ip_name_lookup::ErrorCode::PermanentResolverFailure)
        ));
        assert!(matches!(tcp, Err(e) if e.kind() == ErrorKind::PermissionDenied));
        assert!(matches!(socket, Err(e) if e.kind() == ErrorKind::PermissionDenied));
        let io = plumbd_policy_sdk::system()
            .outbound()?
            .connect_tcp(target.parse()?)
            .await?
            .into_io()
            .await?;
        io.write(b"ping".to_vec()).await?;
        assert_eq!(io.read(1).await?, b"p");
        return Ok(());
    };
    assert!(matches!(names, Ok(addrs) if !addrs.is_empty()));
    let run = || -> std::io::Result<()> {
        let mut tcp = tcp?;
        let socket = socket?;
        let mut buf = [0; 4];
        tcp.write_all(b"p")?;
        tcp.read_exact(&mut buf[..1])?;
        assert_eq!(buf[0], b'p');
        socket.send_to(b"ping", peer)?;
        assert_eq!(socket.recv_from(&mut buf)?.0, 4);
        assert_eq!(&buf, b"pong");
        Ok(())
    };
    run().map_err(|e| types::EngineError::Other(e.to_string()))
}

pub async fn outbound_io(outbound: types::Outbound, target: types::Endpoint) -> Result<()> {
    use futures_util::io::{AsyncReadExt, AsyncWriteExt};
    use types::IoErrorKind;
    let (a, b) = engine::udp_pair()?;
    let (a, b) = (a.into_io().await?, b.into_io().await?);
    let mut pending = pin!(a.recv());
    poll_fn(|cx| {
        assert!(pending.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    a.send(vec![1]).await?;
    assert_eq!(b.recv().await?, Some(vec![1]));
    b.send(Vec::new()).await?;
    assert_eq!(pending.await?, Some(vec![]));
    drop(b);
    assert_eq!(a.recv().await?, None);

    let udp_target = super::env_var("PLUMBD_UDP_TARGET")
        .ok_or_else(|| types::EngineError::Other("missing UDP peer".into()))?;
    let flow = outbound
        .prepare_udp(udp_target.parse()?)
        .await?
        .into_io()
        .await?;
    flow.send(b"ping".to_vec()).await?;
    assert_eq!(flow.recv().await?, Some(b"pong".to_vec()));

    let ca = super::env_var("PLUMBD_TLS_CA").map(String::into_bytes);
    let connect = async |name: &str| {
        let io = outbound
            .connect_tcp(target.clone())
            .await?
            .into_io()
            .await?;
        io.write(b"S".to_vec()).await?;
        assert_eq!(io.read(1).await?, b"Y");
        io.start_tls(engine::TlsConfig {
            server_name: name.into(),
            ca_pem: ca.clone(),
            alpn: vec![b"echo".to_vec()],
        })
        .await
    };
    assert!(
        matches!(connect("invalid.test").await,Err(types::EngineError::Io(e)) if e.kind == IoErrorKind::TlsCertificate)
    );
    let session = connect("server.test").await?;
    assert_eq!(session.alpn, Some(b"echo".to_vec()));
    assert_eq!(session.peer_certificates.len(), 1);
    let mut stream = session.io.into_stream();
    let exchange = async {
        stream.write_all(&vec![42; 32769]).await?;
        stream.close().await?;
        let mut first = [0; 1];
        stream.read_exact(&mut first).await?;
        assert_eq!(&first, b"o");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await?;
        assert_eq!(rest, b"k");
        std::io::Result::Ok(())
    };
    exchange
        .await
        .map_err(|e| types::EngineError::Other(e.to_string()))?;
    let failed = Dialer::default()
        .ip_tcp(async |_| {
            Err(types::EngineError::Io(types::IoError {
                kind: IoErrorKind::ConnectionRefused,
                message: "dial failed".into(),
            }))
        })
        .register()?;
    assert!(
        matches!(failed.connect_tcp(target).await, Err(types::EngineError::Io(e)) if e.kind == IoErrorKind::ConnectionRefused && e.message == "dial failed")
    );
    Ok(())
}

fn http_error(error: impl std::fmt::Debug) -> types::EngineError {
    types::EngineError::Other(format!("HTTP: {error:?}"))
}

pub async fn https(outbound: types::Outbound, authority: &str, ca: &str, h2: bool) -> Result<()> {
    use plumbd_policy_sdk::{
        HttpRequest, HttpTarget, HttpTrust, http_client,
        http_types::{ErrorCode, Method, Scheme},
    };
    assert!(matches!(
        HttpTrust::from_pem(b"invalid"),
        Err(types::EngineError::InvalidConfig(_))
    ));
    let trust = HttpTrust::from_pem(ca.as_bytes())?;
    let target = HttpTarget {
        outbound: &outbound,
        trust: Some(&trust),
    };
    engine::set_default_http_target(Some(&target))?;
    let request = |path| {
        HttpRequest::new(Method::Get, Scheme::Https, authority, path)
            .body(None)
            .map_err(http_error)
    };
    if !h2 {
        let first = http_client::send(request("/default")?)
            .await
            .map_err(http_error)?;
        assert_eq!(first.read_body(2).await.map_err(http_error)?, b"ok");
        let second = engine::send_http(target, request("/explicit")?)
            .await
            .map_err(http_error)?;
        assert_eq!(second.read_body(2).await.map_err(http_error)?, b"ok");
        assert!(outbound.drain(None).await);
        return Ok(());
    }

    let duplicate = outbound.clone();
    let (active, second) = futures_util::future::join(
        http_client::send(request("/active")?),
        engine::send_http(
            HttpTarget {
                outbound: &duplicate,
                ..target
            },
            request("/explicit?q=1")?,
        ),
    )
    .await;
    let active = active.map_err(http_error)?;
    assert_eq!(
        second
            .map_err(http_error)?
            .read_body(2)
            .await
            .map_err(http_error)?,
        b"ok"
    );

    let upload = |path: &str, contents| -> Result<_> {
        let (trailers_tx, trailers_rx) = plumbd_policy_sdk::wit_future::new(|| Ok(None));
        spawn_local(async move {
            let _ = trailers_tx.write(Ok(None)).await;
        });
        let (req, done) = plumbd_policy_sdk::http_types::Request::new(
            plumbd_policy_sdk::http_types::Fields::new(),
            contents,
            trailers_rx,
            None,
        );
        req.set_method(&Method::Post).map_err(http_error)?;
        req.set_scheme(Some(&Scheme::Https)).map_err(http_error)?;
        req.set_authority(Some(authority)).map_err(http_error)?;
        req.set_path_with_query(Some(path)).map_err(http_error)?;
        Ok((req, done))
    };
    // Headers arrive before the first upload byte. Dropping an early response
    // must not cancel the rest of the upload.
    for path in ["/early", "/upload"] {
        let (mut writer, reader) = plumbd_policy_sdk::wit_stream::new();
        let (req, done) = upload(path, Some(reader))?;
        let response = engine::send_http(target, req).await.map_err(http_error)?;
        let response = (path == "/upload").then_some(response);
        let mut done = pin!(done.into_future());
        assert!(done.as_mut().now_or_never().is_none());
        let _ = writer.write_all(b"after headers".to_vec()).await;
        drop(writer);
        done.await.map_err(http_error)?;
        if let Some(response) = response {
            assert_eq!(
                response.read_body(8).await.map_err(http_error)?,
                b"received"
            );
        }
    }

    // Neither entry point may borrow the other one's trust implicitly.
    assert!(matches!(
        engine::send_http((&outbound).into(), request("/untrusted")?).await,
        Err(ErrorCode::TlsCertificateError)
    ));
    engine::set_default_http_target(Some(&HttpTarget::from(&outbound)))?;
    assert!(matches!(
        http_client::send(request("/untrusted")?).await,
        Err(ErrorCode::TlsCertificateError)
    ));
    // A separate trust handle isolates connections even with the same PEM.
    let separate = HttpTrust::from_pem(ca.as_bytes())?;
    let response = engine::send_http(
        HttpTarget {
            trust: Some(&separate),
            ..target
        },
        request("/separate")?,
    )
    .await
    .map_err(http_error)?;
    assert_eq!(response.read_body(2).await.map_err(http_error)?, b"ok");
    drop(separate);

    let other = plumbd_policy_sdk::system().outbound()?;
    let response = engine::send_http(
        HttpTarget {
            outbound: &other,
            ..target
        },
        request("/other")?,
    )
    .await
    .map_err(http_error)?;
    assert_eq!(response.read_body(2).await.map_err(http_error)?, b"ok");
    assert!(other.drain(None).await);

    // A closed explicit target must fail both futures, even with a live default.
    let (closed, done) = upload("/closed", None)?;
    assert!(matches!(
        engine::send_http((&other).into(), closed).await,
        Err(ErrorCode::ConnectionTerminated)
    ));
    assert!(matches!(done.await, Err(ErrorCode::ConnectionTerminated)));

    engine::reset_pools();
    let fresh = engine::send_http(target, request("/fresh")?)
        .await
        .map_err(http_error)?;
    assert_eq!(fresh.read_body(2).await.map_err(http_error)?, b"ok");
    assert_eq!(active.read_body(4).await.map_err(http_error)?, b"done");
    assert!(outbound.drain(None).await);
    Ok(())
}

pub async fn http(outbound: types::Outbound, authority: &str) -> Result<()> {
    use plumbd_policy_sdk::{
        HttpRequest, HttpTarget, http_client,
        http_types::{ErrorCode, Method, Scheme},
        wit_stream,
    };

    engine::set_default_http_target(Some(&HttpTarget::from(&outbound)))?;
    let request = HttpRequest::new(Method::Post, Scheme::Http, authority, "/upload");
    request
        .headers
        .append("x-policy", b"stream")
        .map_err(http_error)?;
    request
        .options
        .set_first_byte_timeout(Some(5_000_000_000))
        .map_err(http_error)?;
    let (mut writer, reader) = wit_stream::new();
    spawn_local(async move {
        let _ = writer.write_all(b"hello ".to_vec()).await;
        let _ = writer.write_all(b"world".to_vec()).await;
    });
    let response = http_client::send(request.stream(reader).map_err(http_error)?)
        .await
        .map_err(http_error)?;
    let mut chunks = pin!(response.body_stream());
    let mut data = Vec::new();
    while let Some(chunk) = chunks.try_next().await.map_err(http_error)? {
        data.extend(chunk);
    }
    assert_eq!(data, b"streamed");

    let request = |path| {
        HttpRequest::new(Method::Get, Scheme::Http, authority, path)
            .body(None)
            .map_err(http_error)
    };
    let response = engine::send_http((&outbound).into(), request("/same")?)
        .await
        .map_err(http_error)?;
    assert_eq!(response.read_body(4).await.map_err(http_error)?, b"same");
    let other = plumbd_policy_sdk::system().outbound()?;
    let response = engine::send_http((&other).into(), request("/other")?)
        .await
        .map_err(http_error)?;
    assert!(response.read_body(0).await.map_err(http_error)?.is_empty());
    assert!(other.drain(None).await);

    engine::reset_pools();
    let response = http_client::send(request("/limit")?)
        .await
        .map_err(http_error)?;
    assert!(matches!(
        response.read_body(3).await,
        Err(ErrorCode::HttpResponseBodySize(Some(3)))
    ));
    let response = http_client::send(request("/truncated")?)
        .await
        .map_err(http_error)?;
    assert!(response.read_body(32).await.is_err());
    assert!(outbound.drain(None).await);
    Ok(())
}

async fn check_initialization(affinity: &plumbd_policy_sdk::UdpAffinity) {
    use plumbd_policy_sdk::AffinityMap;
    let map = AffinityMap::<u8>::new();
    let mut cancelled = Box::pin(map.get_or_try_init(affinity, std::future::pending::<Result<u8>>));
    assert!(cancelled.as_mut().now_or_never().is_none());
    let mut retry = pin!(map.get_or_try_init(affinity, || async { Err("retry") }));
    assert!(retry.as_mut().now_or_never().is_none());
    drop(cancelled);
    assert_eq!(retry.await, Err("retry"));
    assert!(map.get(affinity).is_none());

    // A caller already waiting on a forgotten entry cannot overwrite a new choice.
    let mut first = Box::pin(map.get_or_try_init(affinity, std::future::pending::<Result<u8>>));
    assert!(first.as_mut().now_or_never().is_none());
    let mut old = pin!(map.get_or_try_init(affinity, || async { Ok::<_, ()>(1) }));
    assert!(old.as_mut().now_or_never().is_none());
    assert!(map.remove(affinity).is_none());
    let current = map.get_or_insert_with(affinity, || 2);
    drop(first);
    assert_eq!(old.await.as_deref(), Ok(&1));
    assert_eq!(map.remove(affinity), Some(current));
}

pub async fn affinity(
    builder: types::IpStackBuilder,
    system: types::Outbound,
    split_port: u16,
) -> Result<()> {
    use futures_util::future::{AbortHandle, abortable};
    use plumbd_policy_sdk::{AffinityMap, relay};
    use std::{
        cell::Cell,
        task::{Poll, Waker},
    };

    struct Choice {
        outbound: types::Outbound,
        retired: AbortHandle,
    }
    impl Drop for Choice {
        fn drop(&mut self) {
            self.retired.abort();
        }
    }

    let (retired, notification) = abortable(std::future::pending::<()>());
    let split = plumbd_policy_sdk::system().outbound()?;
    let selections = Rc::new(AffinityMap::new());
    let choices = selections.clone();
    let calls = Cell::new(0);
    let waiting = Cell::new(None::<Waker>);
    let route = handler(
        async |_, _| Ok(Outcome::Reject),
        async move |_, request| {
            let affinity = request
                .input
                .affinity()
                .ok_or_else(|| types::EngineError::Other("missing UDP affinity".into()))?;
            if request.destination.port == split_port {
                assert!(affinity.mapping(&system).is_some());
                return Ok(relay(&split, request));
            }
            let n = calls.get() + 1;
            calls.set(n);
            if n <= 2 {
                assert!(affinity.mappings().is_empty());
                if n == 1 {
                    check_initialization(&affinity).await;
                } else if let Some(first) = waiting.take() {
                    first.wake();
                }
            }
            let chosen = choices
                .get_or_try_init(&affinity, || async {
                    assert_eq!(n, 1);
                    // Suspend selection itself until a second destination joins.
                    poll_fn(|cx| {
                        if calls.get() >= 2 {
                            return Poll::Ready(());
                        }
                        waiting.set(Some(cx.waker().clone()));
                        Poll::Pending
                    })
                    .await;
                    Ok::<_, types::EngineError>(Choice {
                        outbound: system.clone(),
                        retired: notification.clone(),
                    })
                })
                .await?;
            if n == 3 {
                let mappings = affinity.mappings();
                assert_eq!(mappings.len(), 1);
                assert_eq!(mappings[0].outbound_id().raw, chosen.outbound.id().raw);
                let mapping = affinity
                    .mapping(&system)
                    .ok_or_else(|| types::EngineError::Other("missing mapping".into()))?;
                let traffic = mapping.traffic();
                assert_eq!((traffic.tx_packets, traffic.tx_bytes), (2, 2));
                assert_eq!((traffic.rx_packets, traffic.rx_bytes), (2, 4));
            } else if n == 4 {
                assert_eq!(affinity.mappings().len(), 2);
                assert!(affinity.mapping(&split).is_some());
            }
            Ok(relay(&chosen.outbound, request))
        },
    )?;
    let stack = builder.start(route.intercept_all()?)?;
    engine::shutdown_requested().await;
    stack.drain(None).await;
    // The map stays live. Only affinity expiry can release its choice.
    assert!(retired.await.is_err());
    drop(selections);
    Ok(())
}
