use super::{http_send, types};
use plumbd_policy_sdk::{
    Connection, DnsQuery, IncomingRequest, Outcome, dns::record_type, engine, http_types, relay,
    spawn_local, tcp_handler,
};
use std::cell::Cell;

type Result<T> = std::result::Result<T, types::EngineError>;

pub(super) async fn get(outbound: &types::Outbound, authority: &str, path: &str) -> Result<()> {
    let (status, _) = http_send(
        http_types::Method::Get,
        Some(outbound),
        authority,
        path,
        None,
    )
    .await?;
    assert_eq!(status, 200);
    Ok(())
}

pub async fn callbacks(outbound: types::Outbound, target: &str) -> Result<()> {
    let tcp = plumbd_policy_sdk::system()
        .bind_tcp("127.0.0.1:0".parse()?)
        .await?;
    let address = tcp.local_addr().to_string();
    let inbound = tcp.into_inbound()?;
    let nested = address.clone();
    let carrier = outbound.clone();
    let outer = Cell::new(true);
    let route = tcp_handler(async move |_, request| {
        if outer.replace(!outer.get()) {
            get(&carrier, &nested, "/nested").await?;
        }
        Ok(relay(&carrier, request))
    })?;
    let server = engine::create_server(
        &types::ProtocolConfig::Raw(types::RawInboundConfig {
            destination: target.parse()?,
            transports: types::Transports::Tcp,
            udp_idle_timeout_ms: None,
        }),
        &route,
    )?;
    inbound.serve(&server)?;
    get(&outbound, &address, "/setup").await?;
    engine::shutdown_requested().await;
    get(&outbound, &address, "/shutdown").await?;
    inbound.drain(None).await;
    Ok(())
}

/// Each operation blocks on a peer controlled by the test. The first call
/// also hands an established connection to an independent task.
pub async fn pending<C: Connection>(
    outbound: &types::Outbound,
    peer: &str,
    index: u64,
    request: IncomingRequest<'_>,
) -> Result<Outcome<C>> {
    let endpoint: types::Endpoint = peer.parse()?;
    match index {
        1 => {
            let saved = outbound
                .prepare_tcp(endpoint.clone())
                .await?
                .into_io()
                .await?;
            saved.write(b"saved".to_vec()).await?;
            spawn_local(async move {
                if let Ok(data) = saved.read(1).await {
                    let _ = saved.write(data).await;
                }
            });
            let proxy =
                engine::create_outbound(&types::OutboundConfig::Http(types::HttpOutboundConfig {
                    server: endpoint.clone(),
                    credentials: None,
                    carrier: outbound,
                }))?;
            let conn = proxy.prepare_tcp(endpoint).await?;
            assert_eq!(conn.info().state, engine::ConnectionState::Lazy);
            let _ = conn.establish().await?;
        }
        2 => get(outbound, peer, "/pending").await?,
        3..=6 => {
            // This connection closes when the guest drops the route future.
            // A cacheable DNS exchange can still be active at that point.
            let cached = index >= 5;
            let _route_lifetime = if cached {
                Some(outbound.connect_tcp(endpoint.clone()).await?)
            } else {
                None
            };
            let client = engine::create_dns_client(&types::DnsClientConfig {
                upstream: types::DnsUpstream::Tcp(endpoint),
                carrier: outbound,
                timeout_ms: Some(60000),
                cache_capacity: (!cached).then_some(0),
            })?;
            if matches!(index, 3 | 5) {
                let resolver = client.resolver()?;
                resolver.resolve("pending.test").await?;
            } else {
                let query = DnsQuery::new("pending.test", record_type::A)?;
                client.exchange(&query).await?;
            }
        }
        _ => return Ok(relay(outbound, request)),
    }
    panic!("pending operation completed before cancellation")
}
