//! SOA-aware DNS response cache with per-entry TTL expiry and record aging.

use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{DNSClass, Name, RData, Record, RecordType},
};
use moka::{Expiry, sync::Cache};
use std::time::{Duration, Instant as StdInstant};
use tokio::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EdnsKey {
    version: u8,
    max_payload: u16,
    dnssec_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: Name,
    query_type: RecordType,
    query_class: DNSClass,
    recursion_desired: bool,
    checking_disabled: bool,
    authentic_data: bool,
    edns: Option<EdnsKey>,
}

#[derive(Clone)]
struct CacheEntry {
    message: Message,
    inserted: Instant,
    ttl: Duration,
}

struct EntryExpiry;

impl Expiry<CacheKey, CacheEntry> for EntryExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &CacheEntry,
        _created_at: StdInstant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }

    fn expire_after_update(
        &self,
        _key: &CacheKey,
        value: &CacheEntry,
        _updated_at: StdInstant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

pub(crate) struct ResponseCache {
    cache: Option<Cache<CacheKey, CacheEntry>>,
}

impl ResponseCache {
    pub(crate) fn new(capacity: u64) -> Self {
        if capacity == 0 {
            return Self { cache: None };
        }
        let cache = Cache::builder()
            .max_capacity(capacity)
            .expire_after(EntryExpiry)
            .build();
        Self { cache: Some(cache) }
    }

    pub(crate) fn clear(&self) {
        if let Some(cache) = self.cache.as_ref() {
            cache.invalidate_all();
        }
    }

    pub(crate) fn get(&self, request: &Message) -> Option<Message> {
        let cache = self.cache.as_ref()?;
        let key = cache_key(request)?;
        let entry = cache.get(&key)?;
        let elapsed = entry.inserted.elapsed();
        if elapsed >= entry.ttl {
            cache.invalidate(&key);
            return None;
        }
        let aged_secs = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
        let mut response = entry.message;
        response.metadata.id = request.metadata.id;
        response.queries = request.queries.clone();
        age_records(&mut response.answers, aged_secs);
        age_records(&mut response.authorities, aged_secs);
        age_records(&mut response.additionals, aged_secs);
        Some(response)
    }

    pub(crate) fn insert(&self, request: &Message, response: &Message) {
        let Some(cache) = self.cache.as_ref() else {
            return;
        };
        let Some(key) = cache_key(request) else {
            return;
        };
        if response.metadata.truncation
            || response.signature.is_some()
            || response
                .edns
                .as_ref()
                .is_some_and(|edns| !edns.options().as_ref().is_empty())
        {
            return;
        }
        if !matches!(
            response.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) {
            return;
        }

        let Some(ttl_secs) = compute_ttl(&key, response) else {
            return;
        };
        if ttl_secs == 0 {
            return;
        }

        let mut stored = response.clone();
        if !is_positive_answer(&key, response) {
            for record in &mut stored.authorities {
                if matches!(record.data, RData::SOA(_)) && record.ttl > ttl_secs {
                    record.ttl = ttl_secs;
                }
            }
        }
        cache.insert(
            key,
            CacheEntry {
                message: stored,
                inserted: Instant::now(),
                ttl: Duration::from_secs(u64::from(ttl_secs)),
            },
        );
    }
}

fn cache_key(request: &Message) -> Option<CacheKey> {
    if request.metadata.message_type != MessageType::Query
        || request.metadata.op_code != OpCode::Query
        || request.queries.len() != 1
        || request.metadata.truncation
        || request.metadata.response_code != ResponseCode::NoError
        || request.signature.is_some()
        || !request.answers.is_empty()
        || !request.authorities.is_empty()
        || !request.additionals.is_empty()
    {
        return None;
    }
    let edns = match request.edns.as_ref() {
        Some(e) => {
            if !e.options().as_ref().is_empty() {
                return None;
            }
            Some(EdnsKey {
                version: e.version(),
                max_payload: e.max_payload(),
                dnssec_ok: e.flags().dnssec_ok,
            })
        }
        None => None,
    };
    let query = &request.queries[0];
    let mut name = query.name().to_lowercase();
    name.set_fqdn(true);
    Some(CacheKey {
        name,
        query_type: query.query_type(),
        query_class: query.query_class(),
        recursion_desired: request.metadata.recursion_desired,
        checking_disabled: request.metadata.checking_disabled,
        authentic_data: request.metadata.authentic_data,
        edns,
    })
}

fn is_positive_answer(key: &CacheKey, response: &Message) -> bool {
    response.metadata.response_code == ResponseCode::NoError
        && response
            .answers
            .iter()
            .any(|r| key.query_type == RecordType::ANY || r.record_type() == key.query_type)
}

fn compute_ttl(key: &CacheKey, response: &Message) -> Option<u32> {
    let all_min = response
        .answers
        .iter()
        .chain(response.authorities.iter())
        .chain(response.additionals.iter())
        .map(|r| r.ttl)
        .min();

    if is_positive_answer(key, response) {
        return all_min;
    }

    let soa_ttl = response.authorities.iter().find_map(|record| {
        if let RData::SOA(soa) = &record.data {
            Some(record.ttl.min(soa.minimum))
        } else {
            None
        }
    })?;
    Some(all_min.map_or(soa_ttl, |m| m.min(soa_ttl)))
}

fn age_records(records: &mut [Record], elapsed_secs: u32) {
    for record in records {
        record.ttl = record.ttl.saturating_sub(elapsed_secs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, SOA};
    use std::net::Ipv4Addr;

    fn make_query(id: u16, name: &str, rtype: RecordType) -> Message {
        let mut m = Message::new(id, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(hickory_proto::op::Query::query(
            Name::from_ascii(name).unwrap(),
            rtype,
        ));
        m
    }

    #[tokio::test(start_paused = true)]
    async fn cache_ages_positive_and_negative_soa_ttls_and_expires() {
        let cache = ResponseCache::new(64);

        let req = make_query(1, "Example.COM.", RecordType::A);
        let mut resp = req.clone();
        resp.metadata.message_type = MessageType::Response;
        resp.add_answer(Record::from_rdata(
            Name::from_ascii("Example.COM.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 1))),
        ));
        cache.insert(&req, &resp);

        tokio::time::advance(Duration::from_secs(20)).await;
        let req2 = make_query(99, "example.com.", RecordType::A);
        let hit = cache.get(&req2).unwrap();
        assert_eq!(hit.metadata.id, 99);
        assert_eq!(hit.answers[0].ttl, 40);

        tokio::time::advance(Duration::from_secs(41)).await;
        assert!(cache.get(&req2).is_none());

        let nx_req = make_query(5, "missing.example.", RecordType::A);
        let mut nx_resp = nx_req.clone();
        nx_resp.metadata.message_type = MessageType::Response;
        nx_resp.metadata.response_code = ResponseCode::NXDomain;
        nx_resp.add_authority(Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            120,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.").unwrap(),
                Name::from_ascii("admin.example.").unwrap(),
                1,
                3600,
                600,
                86400,
                15,
            )),
        ));
        cache.insert(&nx_req, &nx_resp);

        tokio::time::advance(Duration::from_secs(5)).await;
        let nx_hit = cache.get(&nx_req).unwrap();
        assert_eq!(nx_hit.authorities[0].ttl, 10);
        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(cache.get(&nx_req).is_none());
    }
}
