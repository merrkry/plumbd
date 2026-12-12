use super::{parse_ip_port, types};
use plumbd_policy_sdk::{
    Connection, IncomingRequest, Outcome, build_http_request, dns::record_type, engine, forward,
    http_types, read_http_response, spawn_local, tcp_handler,
};
use std::cell::Cell;

type Result<T> = std::result::Result<T, types::EngineError>;

pub(super) async fn get(outbound: &types::Outbound, authority: &str, path: &str) -> Result<()> {
    let request = build_http_request(
        http_types::Method::Get,
        http_types::Scheme::Http,
        authority,
        path,
        None,
    )
    .map_err(|e| types::EngineError::Other(format!("build request: {e:?}")))?;
    let response = engine::send_http(outbound, request)
        .await
        .map_err(|e| types::EngineError::Other(format!("send request: {e:?}")))?;
    let (status, _) = read_http_response(response)
        .await
        .map_err(|e| types::EngineError::Other(format!("read response: {e:?}")))?;
    assert_eq!(status, 200);
    Ok(())
}

pub async fn callbacks(outbound: types::Outbound, target: &str) -> Result<()> {
    let inbound = engine::bind_socket("127.0.0.1:0".into(), types::Transports::Tcp).await?;
    let types::InboundAddress::Socket(address) = &inbound.address else {
        unreachable!()
    };
    let address = address.clone();
    let nested = address.clone();
    let carrier = outbound.clone();
    let outer = Cell::new(true);
    let route = tcp_handler(async move |_, request| {
        if outer.replace(!outer.get()) {
            get(&carrier, &nested, "/nested").await?;
        }
        forward(&carrier, request).await
    })?;
    let server = engine::create_server(
        &types::ProtocolConfig::Direct(types::DirectInboundConfig {
            destination: parse_ip_port(target)?,
            transports: types::Transports::Tcp,
            udp_idle_timeout_ms: None,
        }),
        &route,
    )?;
    engine::serve(&inbound.handle, &server)?;
    get(&outbound, &address, "/setup").await?;
    engine::shutdown_requested().await;
    get(&outbound, &address, "/shutdown").await?;
    inbound.handle.drain(None).await;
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
    let endpoint = parse_ip_port(peer)?;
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
        3 | 4 => {
            let client = engine::create_dns_client(&types::DnsClientConfig {
                upstream: types::DnsUpstream::Tcp(endpoint),
                carrier: outbound,
                timeout_ms: Some(60000),
                cache_capacity: None,
            })?;
            if index == 3 {
                let resolver = engine::create_resolver(&client)?;
                engine::resolve_host(&resolver, "pending.test".into()).await?;
            } else {
                let query = engine::new_query("pending.test", record_type::A)?;
                engine::exchange_dns(&client, &query).await?;
            }
        }
        _ => return forward(outbound, request).await,
    }
    panic!("pending operation completed before cancellation")
}
