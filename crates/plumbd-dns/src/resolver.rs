//! Hostname resolution over a DNS message client.

use crate::{
    DnsClient, DnsCounters, DnsError, Result,
    cache::{CacheHandle, NameKey},
};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use plumbd_core::{ConnectionPool, Context, ResolveEvent, ResolveStream, Resolver};
use std::{
    net::IpAddr,
    sync::{Arc, atomic::Ordering::Relaxed},
};

#[derive(Clone)]
pub struct DnsResolver(pub(crate) DnsClient);

impl Resolver for DnsResolver {
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        Some(Arc::new(self.0.clone()))
    }

    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return ResolveStream::from_ips(vec![ip]);
        }
        self.resolve_host(ctx, host)
            .unwrap_or_else(|err| ResolveStream::from_error(err.to_string()))
    }
}

impl DnsResolver {
    async fn query_family(
        &self,
        ctx: &Context,
        fqdn: Name,
        rtype: RecordType,
    ) -> Result<Vec<IpAddr>> {
        let msg = self
            .0
            .exchange_message(ctx, build_query(fqdn, rtype))
            .await?;
        addresses(&msg, rtype)
    }

    fn resolve_host(&self, ctx: &Context, host: &str) -> Result<ResolveStream> {
        let mut parsed = None;
        let cache = self.0.cache();
        if cache.is_enabled() && !ctx.is_cancelled() {
            let key = match NameKey::from_plain_host(host) {
                Some(key) => key,
                None => NameKey::from_name(parsed.insert(parse_fqdn(host)?)),
            };
            if let Some(stream) = cached_stream(&cache, key, self.0.counters()) {
                return Ok(stream.until_cancelled(ctx));
            }
        }

        // Misses and partial hits use the same parsed name for both queries.
        let fqdn = match parsed {
            Some(name) => name,
            None => parse_fqdn(host)?,
        };
        let (query_ctx, tx, stream) = ResolveStream::scoped_channel(ctx, 4);
        for rtype in [RecordType::AAAA, RecordType::A] {
            let client = self.clone();
            let task_ctx = query_ctx.clone();
            let fqdn = fqdn.clone();
            let tx = tx.clone();
            let _ = query_ctx.spawn(async move {
                match client.query_family(&task_ctx, fqdn, rtype).await {
                    Ok(ips) => {
                        let _ = tx.send_addresses(ips).await;
                    }
                    Err(err) => {
                        let _ = tx.send_error(err.to_string()).await;
                    }
                }
            });
        }
        Ok(stream)
    }
}

fn cached_stream(
    cache: &CacheHandle,
    name: NameKey,
    counters: &DnsCounters,
) -> Option<ResolveStream> {
    let [v6, v4] = cache.address_responses(name)?;
    counters.queries.fetch_add(2, Relaxed);
    counters.cache_hits.fetch_add(2, Relaxed);
    Some(
        [(RecordType::AAAA, v6), (RecordType::A, v4)]
            .into_iter()
            .filter_map(|(rtype, cached)| {
                match counters
                    .result(cached.message())
                    .and_then(|msg| addresses(msg, rtype))
                {
                    Ok(ips) if ips.is_empty() => None,
                    Ok(ips) => Some(ResolveEvent::Addresses(ips)),
                    Err(err) => Some(ResolveEvent::Error(err.to_string())),
                }
            })
            .collect(),
    )
}

fn addresses(msg: &Message, rtype: RecordType) -> Result<Vec<IpAddr>> {
    if msg.metadata.truncation {
        return Err(DnsError::Protocol(
            "DNS response was truncated and TCP fallback is unavailable".into(),
        ));
    }
    if msg.metadata.response_code != ResponseCode::NoError {
        return Err(DnsError::Protocol(format!(
            "DNS {rtype} query failed with rcode {}",
            msg.metadata.response_code
        )));
    }
    Ok(msg
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(v4) => Some(IpAddr::V4(v4.0)),
            RData::AAAA(v6) => Some(IpAddr::V6(v6.0)),
            _ => None,
        })
        .collect())
}

fn parse_fqdn(host: &str) -> Result<Name> {
    let mut fqdn = Name::from_utf8(host)
        .map_err(|err| DnsError::InvalidConfig(format!("invalid domain '{host}': {err}")))?;
    fqdn.set_fqdn(true);
    Ok(fqdn)
}

fn build_query(name: Name, rtype: RecordType) -> Message {
    let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name, rtype));
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::ResponseCache;
    use hickory_proto::rr::{
        Record,
        rdata::{A, SOA},
    };
    use std::{net::Ipv4Addr, time::Duration};

    #[tokio::test(start_paused = true)]
    async fn cached_resolution_requires_both_families_and_keeps_negative_results() {
        let cache = ResponseCache::new(16);
        let name = parse_fqdn("Example.TEST").unwrap();
        let counters = DnsCounters::default();
        let cached = || cached_stream(&cache.snapshot(), NameKey::from_name(&name), &counters);
        let query = build_query(name.clone(), RecordType::AAAA);
        let mut negative = query.clone();
        negative.metadata.message_type = MessageType::Response;
        negative.metadata.response_code = ResponseCode::NXDomain;
        negative.add_authority(Record::from_rdata(
            name.clone(),
            60,
            RData::SOA(SOA::new(Name::root(), Name::root(), 1, 60, 60, 60, 5)),
        ));
        cache.snapshot().insert(&query, &negative);
        assert!(cached().is_none());
        assert_eq!(counters.snapshot().cache_hits, 0);

        let mut request = build_query(name.clone(), RecordType::A);
        let mut answer = request.clone();
        answer.metadata.message_type = MessageType::Response;
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        answer.add_answer(Record::from_rdata(name.clone(), 60, RData::A(A(ip))));
        request.metadata.recursion_desired = false;
        cache.snapshot().insert(&request, &answer);
        assert!(cached().is_none());
        request.metadata.recursion_desired = true;
        cache.snapshot().insert(&request, &answer);

        let mut stream = cached().unwrap();
        assert!(matches!(stream.next().await, Some(ResolveEvent::Error(err))
            if err.contains("AAAA") && err.contains(&ResponseCode::NXDomain.to_string())));
        assert_eq!(
            stream.next().await,
            Some(ResolveEvent::Addresses(vec![ip.into()]))
        );
        assert_eq!(stream.next().await, None);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(cached().is_none());

        cache.snapshot().insert_timeout(&query);
        let mut stream = cached().unwrap();
        assert_eq!(
            stream.next().await,
            Some(ResolveEvent::Error(DnsError::Timeout.to_string()))
        );
        assert_eq!(
            stream.next().await,
            Some(ResolveEvent::Addresses(vec![ip.into()]))
        );
        assert_eq!(stream.next().await, None);
        assert_eq!(counters.snapshot().timeouts, 1);
        assert_eq!(counters.snapshot().cache_hits, 4);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cached().is_none());

        negative.metadata.response_code = ResponseCode::NoError;
        cache.snapshot().insert(&query, &negative);
        let mut stream = cached().unwrap();
        assert_eq!(
            stream.next().await,
            Some(ResolveEvent::Addresses(vec![ip.into()]))
        );
        assert_eq!(stream.next().await, None);
        cache.clear();
        assert!(cached().is_none());
    }
}
