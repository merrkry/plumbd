use plumbd_policy_sdk::{
    Attachable, Attached, DnsQuery, IpStack,
    dns::record_type,
    dns_handler,
    engine::{self, DnsData, DnsSection, DnsTarget},
    relay_handler,
    types::{self, EngineError, Transports},
};
use std::net::{IpAddr, Ipv4Addr};

pub(super) fn stack(name: &str, address: &str) -> Result<(types::IpStack, Attached), EngineError> {
    let tun = engine::create_tun(&types::TunConfig {
        name: name.into(),
        mtu: 1500,
        addresses: vec![],
        udp_idle_timeout_ms: None,
        congestion_control: None,
    })?;
    start(tun, address)
}

pub(super) fn start<I: Attachable>(
    device: I,
    address: &str,
) -> Result<(IpStack, Attached<I>), EngineError> {
    let builder = engine::new_ip_stack()?;
    let link = builder.attach(device)?;
    assert!(matches!(link.outbound(), Err(EngineError::Closed(_))));
    let config = engine::new_ip_routing()?;
    config.add_address(link.id(), &format!("{address}/24").parse()?)?;
    Ok((builder.start(config)?, link))
}

async fn query(
    carrier: &types::Outbound,
    listener_addr: std::net::SocketAddr,
    upstream: types::DnsUpstream,
) -> Result<(), EngineError> {
    let socks = engine::create_outbound(&types::OutboundConfig::Socks5(
        types::Socks5OutboundConfig {
            server: listener_addr.into(),
            credentials: None,
            carrier,
        },
    ))?;

    let resolver = engine::create_dns_client(&types::DnsClientConfig {
        upstream,
        carrier: &socks,
        timeout_ms: None,
        cache_capacity: Some(0),
    })?;
    let query = DnsQuery::new("virtual.test", record_type::A)?;
    let before = plumbd_policy_sdk::dns_statistics();
    let reply = resolver.exchange(&query).await?;
    let after = plumbd_policy_sdk::dns_statistics();
    assert_eq!(after.upstream_attempts, before.upstream_attempts + 1);
    assert_eq!(after.queries, before.queries + 1);
    let answers = reply.records(DnsSection::Answer)?;
    assert!(matches!(answers[0].data, DnsData::Address(ip)
        if IpAddr::from(ip) == Ipv4Addr::new(203, 0, 113, 7)));
    assert!(resolver.drain(None).await);
    Ok(())
}

// Dial a proxy on the other stack and have it dial back to a local DNS service.
pub async fn socks5() -> Result<(), EngineError> {
    let (client, link) = stack("client", "192.0.2.1")?;
    let (proxy, _proxy_link) = stack("proxy", "192.0.2.2")?;
    exercise_proxy(client, link, proxy).await
}

pub(super) async fn exercise_proxy<I: Attachable>(
    client: IpStack,
    link: Attached<I>,
    proxy: IpStack,
) -> Result<(), EngineError> {
    let local = "192.0.2.1:0".parse()?;
    let remote = "192.0.2.2:0".parse()?;
    super::network::tcp_exchange(proxy.bind_tcp(remote).await?, client.bind_tcp(local).await?)
        .await?;
    super::network::udp_exchange(
        client.bind_udp(local).await?,
        [proxy.bind_udp(remote).await?, proxy.bind_udp(remote).await?],
    )
    .await?;

    let dns = dns_handler(async |query| {
        assert_eq!(query.question().name, "virtual.test.");
        Ok(Some(query.reply_ips([[203, 0, 113, 7].into()], 30)?))
    })?;
    let server = engine::create_dns_server(Transports::Both, DnsTarget::Handler(dns))?;
    let target = client.listen(local, &server).await?;
    let target_addr = target.local_addr()?;

    let route = relay_handler(proxy.outbound()?)?;
    let server = engine::create_server(
        &types::ProtocolConfig::Socks5(types::Socks5InboundConfig {
            credentials: None,
            udp_idle_timeout_ms: None,
        }),
        &route,
    )?;
    let listener = proxy.listen(remote, &server).await?;
    let listener_addr = listener.local_addr()?;
    let carrier = link.outbound()?;
    for upstream in [
        types::DnsUpstream::Tcp(target_addr.into()),
        types::DnsUpstream::Udp(target_addr.into()),
    ] {
        query(&carrier, listener_addr, upstream).await?;
    }
    // An accepted stream keeps the ability to bind its UDP relay on the
    // accepting stack when handed to a protocol server through the guest.
    let manual = proxy.bind_tcp(remote).await?.listen()?;
    futures_util::future::try_join(
        async {
            let mut input = manual.accept().await?;
            input.stream = input.stream.establish().await?;
            server.serve_stream(input).await
        },
        query(
            &carrier,
            manual.local_addr(),
            types::DnsUpstream::Udp(target_addr.into()),
        ),
    )
    .await?;
    drop(manual);
    assert!(listener.drain(None).await);
    assert!(target.drain(None).await);
    for protocol in [types::TransportProtocol::Tcp, types::TransportProtocol::Udp] {
        assert!(plumbd_policy_sdk::dial_statistics(protocol).established > 0);
    }
    let live = client.statistics();
    assert_eq!(live[0].interface_id.raw, link.id().raw);
    assert!(live[0].received_bytes > 0);
    assert!(client.drain(None).await);
    assert!(client.statistics()[0].received_bytes >= live[0].received_bytes);
    assert!(matches!(link.outbound(), Err(EngineError::Closed(_))));
    assert!(matches!(
        carrier.prepare_tcp(listener_addr.into()).await,
        Err(EngineError::Closed(_))
    ));
    assert!(proxy.drain(None).await);
    Ok(())
}
