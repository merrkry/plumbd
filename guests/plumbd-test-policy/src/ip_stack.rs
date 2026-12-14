use plumbd_policy_sdk::{
    dns::record_type,
    dns_handler,
    engine::{self, DnsData, DnsSection, DnsTarget},
    forwarder,
    types::{self, EngineError, Transports},
};
use std::net::{IpAddr, Ipv4Addr};

fn stack(
    name: &str,
    address: &str,
) -> Result<(types::IpStack, types::AttachedInterface), EngineError> {
    let tun = engine::create_tun(&types::TunConfig {
        name: name.into(),
        mtu: 1500,
        addresses: vec![],
        udp_idle_timeout_ms: None,
        congestion_control: None,
    })?;
    let builder = engine::new_ip_stack()?;
    let link = builder.attach(tun)?;
    assert!(matches!(link.outbound(), Err(EngineError::Closed(_))));
    let config = engine::new_ip_routing()?;
    config.add_address(
        link.id(),
        &types::IpPrefix {
            address: address.into(),
            prefix: 24,
        },
    )?;
    Ok((builder.start(config)?, link))
}

// Dial a proxy on the other stack and have it dial back to a local DNS service.
pub async fn socks5() -> Result<(), EngineError> {
    let (client, link) = stack("client", "192.0.2.1")?;
    let (proxy, _proxy_link) = stack("proxy", "192.0.2.2")?;
    let dns = dns_handler(async |query| {
        assert_eq!(query.question().name, "virtual.test.");
        Ok(Some(query.reply_ips([[203, 0, 113, 7].into()], 30)?))
    })?;
    let server = engine::create_dns_server(Transports::Both, DnsTarget::Handler(dns))?;
    let target = client
        .bind("192.0.2.1:0".into(), server.transports())
        .await?;
    engine::serve(&target.handle, &server)?;

    let route = forwarder(proxy.outbound()?)?;
    let server = engine::create_server(
        &types::ProtocolConfig::Socks5(types::Socks5InboundConfig {
            credentials: None,
            udp_idle_timeout_ms: None,
        }),
        &route,
    )?;
    let listener = proxy
        .bind("192.0.2.2:0".into(), server.transports())
        .await?;
    engine::serve(&listener.handle, &server)?;
    let carrier = link.outbound()?;
    let socks = engine::create_outbound(&types::OutboundConfig::Socks5(
        types::Socks5OutboundConfig {
            server: listener.address.parse()?,
            credentials: None,
            carrier: &carrier,
        },
    ))?;

    for upstream in [
        types::DnsUpstream::Tcp(target.address.parse()?),
        types::DnsUpstream::Udp(target.address.parse()?),
    ] {
        let resolver = engine::create_dns_client(&types::DnsClientConfig {
            upstream,
            carrier: &socks,
            timeout_ms: None,
            cache_capacity: Some(0),
        })?;
        let query = engine::new_query("virtual.test", record_type::A)?;
        let reply = resolver.exchange(&query).await?;
        let answers = reply.records(DnsSection::Answer)?;
        assert!(matches!(answers[0].data, DnsData::Address(ip)
            if IpAddr::from(ip) == Ipv4Addr::new(203, 0, 113, 7)));
        assert!(resolver.drain(None).await);
    }
    assert!(listener.handle.drain(None).await);
    assert!(target.handle.drain(None).await);
    assert!(client.drain(None).await);
    assert!(matches!(link.outbound(), Err(EngineError::Closed(_))));
    assert!(matches!(
        carrier.prepare_tcp(listener.address.parse()?).await,
        Err(EngineError::Closed(_))
    ));
    assert!(proxy.drain(None).await);
    Ok(())
}
