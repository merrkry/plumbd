//! SOA-aware DNS response cache with per-entry TTL expiry and record aging.

mod pending;

pub(crate) use pending::{Admission, PendingQuery};

use crate::DnsError;
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use moka::{Expiry, ops::compute::Op, sync::Cache};
use parking_lot::RwLock;
use std::{
    sync::Arc,
    time::{Duration, Instant as StdInstant},
};
use tokio::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EdnsKey {
    version: u8,
    max_payload: u16,
    dnssec_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: NameKey,
    query_type: RecordType,
    query_class: DNSClass,
    recursion_desired: bool,
    checking_disabled: bool,
    authentic_data: bool,
    edns: Option<EdnsKey>,
}

#[derive(Clone)]
pub(crate) enum CachedResponse {
    Reply(Arc<Message>),
    Timeout,
}

impl CachedResponse {
    pub(crate) fn message(&self) -> crate::Result<&Message> {
        match self {
            Self::Reply(reply) => Ok(reply),
            Self::Timeout => Err(DnsError::Timeout),
        }
    }
}

#[derive(Clone)]
struct CacheEntry {
    response: CachedResponse,
    inserted: Instant,
    ttl: Duration,
}

impl CacheEntry {
    fn age(&self) -> Option<Duration> {
        let age = self.inserted.elapsed();
        (age < self.ttl).then_some(age)
    }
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

struct Generation {
    entries: Cache<CacheKey, CacheEntry>,
    pending: pending::Queries,
}

impl Generation {
    fn new(capacity: u64) -> Self {
        Self {
            entries: Cache::builder()
                .max_capacity(capacity)
                .expire_after(EntryExpiry)
                .build(),
            pending: pending::Queries::default(),
        }
    }

    fn remember_failure(&self, key: CacheKey, response: CachedResponse) {
        // Independent retries can overlap after a transaction-specific reply.
        // Never replace a live answer or extend an existing failure.
        self.entries.entry(key).and_compute_with(|current| {
            if current.is_some_and(|entry| entry.value().age().is_some()) {
                return Op::Nop;
            }
            Op::Put(CacheEntry {
                response,
                inserted: Instant::now(),
                ttl: Duration::from_secs(1), // RFC 9520 §3.2 minimum
            })
        });
    }
}

/// Generation-pinned handle to the active cache instance at the time a query
/// started. When `ResponseCache::clear()` swaps in a fresh cache, any in-flight
/// pre-reset query holding an older handle can never populate the post-reset cache.
#[derive(Clone)]
pub(crate) struct CacheHandle {
    cache: Option<Arc<Generation>>,
}

impl CacheHandle {
    pub(crate) fn is_enabled(&self) -> bool {
        self.cache.is_some()
    }

    fn lookup(&self, key: &CacheKey) -> Option<(CachedResponse, Duration)> {
        let cache = self.cache.as_ref()?;
        let entry = cache.entries.get(key)?;
        let elapsed = entry.age()?;
        Some((entry.response, elapsed))
    }

    pub(crate) fn get(&self, request: &Message) -> Option<crate::Result<Message>> {
        self.cache.as_ref()?;
        let (cached, elapsed) = self.lookup(&cache_key(request)?)?;
        Some(cached.message().map(|message| {
            let aged_secs = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
            let mut response = message.clone();
            response.metadata.id = request.metadata.id;
            response.queries = request.queries.clone();
            age_message(&mut response, aged_secs);
            response
        }))
    }

    pub(crate) fn address_responses(&self, name: NameKey) -> Option<[CachedResponse; 2]> {
        self.cache.as_ref()?;
        // The resolver sends plain recursive IN queries. It consumes only
        // response codes and addresses, so it can share the unaged messages.
        let mut key = CacheKey {
            name,
            query_type: RecordType::AAAA,
            query_class: DNSClass::IN,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data: false,
            edns: None,
        };
        let (v6, _) = self.lookup(&key)?;
        key.query_type = RecordType::A;
        let (v4, _) = self.lookup(&key)?;
        Some([v6, v4])
    }

    fn writable_entry(&self, request: &Message) -> Option<(&Generation, CacheKey)> {
        let cache = self.cache.as_ref()?;
        // Skip work if `ResponseCache::clear()` already detached this instance
        // and no other handle references it.
        if Arc::strong_count(cache) <= 1 {
            return None;
        }
        Some((cache, cache_key(request)?))
    }

    pub(crate) fn insert_timeout(&self, request: &Message) {
        if let Some((cache, key)) = self.writable_entry(request) {
            cache.remember_failure(key, CachedResponse::Timeout);
        }
    }

    pub(crate) fn insert(&self, request: &Message, response: &Message) {
        let Some((cache, key)) = self.writable_entry(request) else {
            return;
        };
        if !can_share(response) {
            return;
        }
        match response.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => {}
            ResponseCode::ServFail if !has_records(response) => {
                cache.remember_failure(key, CachedResponse::Reply(Arc::new(response.clone())));
                return;
            }
            _ => return,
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
        cache.entries.entry(key).and_compute_with(|_| {
            Op::Put(CacheEntry {
                response: CachedResponse::Reply(Arc::new(stored)),
                inserted: Instant::now(),
                ttl: Duration::from_secs(u64::from(ttl_secs)),
            })
        });
    }
}

pub(crate) struct ResponseCache {
    capacity: u64,
    inner: RwLock<Option<Arc<Generation>>>,
}

impl ResponseCache {
    pub(crate) fn new(capacity: u64) -> Self {
        let inner = (capacity > 0).then(|| Arc::new(Generation::new(capacity)));
        Self {
            capacity,
            inner: RwLock::new(inner),
        }
    }

    pub(crate) fn snapshot(&self) -> CacheHandle {
        CacheHandle {
            cache: self.inner.read().clone(),
        }
    }

    pub(crate) fn clear(&self) {
        if self.capacity == 0 {
            return;
        }
        let fresh = Arc::new(Generation::new(self.capacity));
        let prev = self.inner.write().replace(fresh);
        if let Some(old) = prev {
            old.entries.invalidate_all();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NameKey(Box<[u8]>);

impl NameKey {
    pub(crate) fn from_name(name: &Name) -> Self {
        Self::from_labels(name.len(), name.iter())
    }

    pub(crate) fn from_plain_host(host: &str) -> Option<Self> {
        // Check for special labels before walking the full hostname. Endpoint
        // validation accepts underscores and doesn't apply IDNA to xn-- labels.
        if host.len() >= Name::MAX_LENGTH
            || !host.is_ascii()
            || host.as_bytes().contains(&b'_')
            || host.contains("--")
            || !plumbd_core::is_valid_hostname(host)
        {
            return None;
        }
        let host = host.strip_suffix('.').unwrap_or(host);
        Some(Self::from_labels(
            host.len() + 1,
            host.as_bytes().split(|b| *b == b'.'),
        ))
    }

    fn from_labels<'a>(capacity: usize, labels: impl Iterator<Item = &'a [u8]>) -> Self {
        // Lengths preserve label boundaries, including literal dots inside labels.
        // They never exceed 63, so ASCII case folding leaves them unchanged.
        let mut bytes = Vec::with_capacity(capacity);
        for label in labels {
            debug_assert!((1..=63).contains(&label.len()));
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label);
        }
        bytes.make_ascii_lowercase();
        Self(bytes.into_boxed_slice())
    }
}

fn has_records(message: &Message) -> bool {
    !message.answers.is_empty()
        || !message.authorities.is_empty()
        || !message.additionals.is_empty()
}

fn cache_key(request: &Message) -> Option<CacheKey> {
    if request.metadata.message_type != MessageType::Query
        || request.metadata.op_code != OpCode::Query
        || request.queries.len() != 1
        || request.metadata.truncation
        || request.metadata.response_code != ResponseCode::NoError
        || request.signature.is_some()
        || has_records(request)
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
    Some(CacheKey {
        name: NameKey::from_name(query.name()),
        query_type: query.query_type(),
        query_class: query.query_class(),
        recursion_desired: request.metadata.recursion_desired,
        checking_disabled: request.metadata.checking_disabled,
        authentic_data: request.metadata.authentic_data,
        edns,
    })
}

// A plain question can still receive a reply with transaction-specific data.
pub(crate) fn can_share(response: &Message) -> bool {
    !response.metadata.truncation
        && response.signature.is_none()
        && response
            .edns
            .as_ref()
            .is_none_or(|edns| edns.options().as_ref().is_empty())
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

pub(crate) fn age_message(message: &mut Message, elapsed_secs: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
    {
        record.ttl = record.ttl.saturating_sub(elapsed_secs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        Record,
        rdata::{A, SOA},
    };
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

    #[test]
    fn plain_host_keys_match_parsed_names() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        for host in ["a", "App-1.Example", "APP-1.example.", &longest] {
            let parsed = Name::from_utf8(host).unwrap();
            assert_eq!(
                NameKey::from_plain_host(host),
                Some(NameKey::from_name(&parsed))
            );
        }
        for host in [
            "a_b.test",
            "XN--bcher-kva.test",
            "bücher.test",
            r"a\.b.test",
            "a..b",
            "-a.test",
            &"a".repeat(64),
            &format!("{longest}b"),
        ] {
            assert!(NameKey::from_plain_host(host).is_none(), "{host}");
        }
    }

    #[test]
    fn cache_keys_fold_ascii_case_but_preserve_label_boundaries_and_octets() {
        let key = |name| {
            let mut query = make_query(1, ".", RecordType::A);
            query.queries[0].set_name(name);
            cache_key(&query).unwrap()
        };
        let name = Name::from_ascii("A.B.example.").unwrap();
        assert_eq!(
            key(name.clone()),
            key(Name::from_ascii("a.b.EXAMPLE").unwrap())
        );
        assert_ne!(
            key(name),
            key(Name::from_labels([b"a.b".as_slice(), b"example"]).unwrap())
        );

        let binary = |a| Name::from_labels([vec![a, 0, 0xff], vec![b'X'; 63]]).unwrap();
        assert_eq!(key(binary(b'A')), key(binary(b'a')));
        assert_ne!(key(binary(0xc0)), key(binary(0xe0)));
        assert_ne!(key(Name::root()), key(binary(0)));
    }

    #[tokio::test(start_paused = true)]
    async fn failures_only_suppress_matching_plain_queries_for_one_second() {
        let cache = ResponseCache::new(16);
        let handle = cache.snapshot();
        let query = make_query(1, "example.test.", RecordType::A);
        let mut reply = query.clone();
        reply.metadata.message_type = MessageType::Response;
        reply.metadata.response_code = ResponseCode::Refused;
        handle.insert(&query, &reply);
        assert!(handle.get(&query).is_none());

        reply.metadata.response_code = ResponseCode::ServFail;
        reply.add_authority(Record::from_rdata(
            Name::from_ascii("example.test.").unwrap(),
            60,
            RData::SOA(SOA::new(Name::root(), Name::root(), 1, 60, 60, 60, 5)),
        ));
        handle.insert(&query, &reply);
        assert!(handle.get(&query).is_none());

        reply.authorities.clear();
        handle.insert(&query, &reply);
        let mut different = query.clone();
        different.metadata.checking_disabled = true;
        assert!(handle.get(&different).is_none());

        // A late timeout for the same key preserves both the reply and its expiry.
        tokio::time::advance(Duration::from_millis(500)).await;
        handle.insert_timeout(&query);
        assert_eq!(
            handle.get(&query).unwrap().unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(handle.get(&query).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn cache_ages_positive_and_negative_soa_ttls_and_expires() {
        let cache = ResponseCache::new(64);
        let handle = cache.snapshot();

        let req = make_query(1, "Example.COM.", RecordType::A);
        let mut resp = req.clone();
        resp.metadata.message_type = MessageType::Response;
        resp.add_answer(Record::from_rdata(
            Name::from_ascii("Example.COM.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 1))),
        ));
        handle.insert(&req, &resp);

        tokio::time::advance(Duration::from_secs(20)).await;
        let req2 = make_query(99, "example.com.", RecordType::A);
        let hit = cache.snapshot().get(&req2).unwrap().unwrap();
        assert_eq!(hit.metadata.id, 99);
        assert_eq!(hit.queries[0].name().to_ascii(), "example.com.");
        assert_eq!(hit.answers[0].ttl, 40);

        tokio::time::advance(Duration::from_secs(41)).await;
        assert!(cache.snapshot().get(&req2).is_none());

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
        cache.snapshot().insert(&nx_req, &nx_resp);

        tokio::time::advance(Duration::from_secs(5)).await;
        let nx_hit = cache.snapshot().get(&nx_req).unwrap().unwrap();
        assert_eq!(nx_hit.authorities[0].ttl, 10);
        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(cache.snapshot().get(&nx_req).is_none());
    }

    #[tokio::test]
    async fn clear_detaches_previous_generation_so_inflight_inserts_cannot_repopulate() {
        let cache = ResponseCache::new(64);
        let pre_reset = cache.snapshot();

        let req = make_query(1, "split.example.", RecordType::A);
        let mut stale_resp = req.clone();
        stale_resp.metadata.message_type = MessageType::Response;
        stale_resp.add_answer(Record::from_rdata(
            Name::from_ascii("split.example.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(10, 0, 0, 1))),
        ));

        let mut fresh_resp = req.clone();
        fresh_resp.metadata.message_type = MessageType::Response;
        fresh_resp.add_answer(Record::from_rdata(
            Name::from_ascii("split.example.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
        ));

        cache.clear();
        let post_reset = cache.snapshot();

        // A pre-reset query finishing after `clear()` must not populate the new cache.
        pre_reset.insert(&req, &stale_resp);
        assert!(post_reset.get(&req).is_none());

        // Nor may it overwrite a post-reset entry if a fresh answer arrived first.
        post_reset.insert(&req, &fresh_resp);
        pre_reset.insert(&req, &stale_resp);
        let hit = cache.snapshot().get(&req).unwrap().unwrap();
        assert_eq!(
            hit.answers[0].data,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 9)))
        );
    }
}
