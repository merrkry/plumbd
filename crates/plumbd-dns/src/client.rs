//! High-level DNS client combining SOA-aware caching and UDP/TCP/DoT/DoH/DoQ upstreams.

use crate::{DnsError, Result, cache::ResponseCache, transport::Transport};
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::RecordType,
    serialize::binary::{BinDecodable, BinEncodable},
};
use plumbd_core::{AnyDialer, Context, Endpoint};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_CACHE_CAPACITY: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsUpstream {
    Udp {
        server: Endpoint,
    },
    Tcp {
        server: Endpoint,
    },
    Dot {
        server: Endpoint,
        server_name: Option<String>,
        ca_pem: Option<Vec<u8>>,
    },
    Doh {
        server: Endpoint,
        server_name: Option<String>,
        path: String,
        ca_pem: Option<Vec<u8>>,
    },
    Doq {
        server: Endpoint,
        server_name: Option<String>,
        ca_pem: Option<Vec<u8>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub upstream: DnsUpstream,
    pub timeout: Duration,
    pub cache_capacity: u64,
}

impl DnsConfig {
    pub fn new(upstream: DnsUpstream) -> Self {
        Self {
            upstream,
            timeout: DEFAULT_DNS_TIMEOUT,
            cache_capacity: DEFAULT_CACHE_CAPACITY,
        }
    }
}

struct DnsClientInner {
    timeout: Duration,
    cache: ResponseCache,
    transport: Transport,
}

#[derive(Clone)]
pub struct DnsClient {
    inner: Arc<DnsClientInner>,
}

impl plumbd_core::ConnectionPool for DnsClient {
    /// Transition upstream connection pools into a one-way draining state:
    /// detaches cached idle connections and prevents future dials from being
    /// pooled, while allowing already-admitted in-flight queries to finish.
    fn begin_drain(&self) {
        self.inner.transport.begin_drain();
    }

    /// Evict cached upstream connections and clear the DNS response cache
    /// without disabling future pooling (used on mobile network changes).
    fn reset_pools(&self) {
        // Clear transport pools before swapping the cache instance so every
        // query snapshotting the new cache is guaranteed to use post-reset
        // connections, while in-flight pre-reset queries cannot populate it.
        self.inner.transport.reset_pools();
        self.inner.cache.clear();
    }
}

impl DnsClient {
    pub fn new(config: DnsConfig, carrier: Arc<dyn AnyDialer>, owner_ctx: Context) -> Result<Self> {
        if config.timeout.is_zero() {
            return Err(DnsError::InvalidConfig(
                "DNS timeout must be positive".into(),
            ));
        }
        if Instant::now().checked_add(config.timeout).is_none() {
            return Err(DnsError::InvalidConfig(
                "DNS timeout overflows clock".into(),
            ));
        }
        let transport = Transport::new(config.upstream, carrier, owner_ctx)?;
        Ok(Self {
            inner: Arc::new(DnsClientInner {
                timeout: config.timeout,
                cache: ResponseCache::new(config.cache_capacity),
                transport,
            }),
        })
    }

    /// Exchange a parsed DNS query message with caching and timeout/cancellation bounds.
    pub async fn exchange_message(&self, ctx: &Context, request: Message) -> Result<Message> {
        validate_query(&request)?;
        let cache = self.inner.cache.snapshot();
        if let Some(hit) = cache.get(&request) {
            return Ok(hit);
        }
        let deadline = Instant::now() + self.inner.timeout;
        let response = self
            .inner
            .transport
            .exchange(ctx, &request, deadline)
            .await?;
        cache.insert(&request, &response);
        Ok(response)
    }

    /// Exchange a raw DNS wire query, returning raw DNS wire response bytes.
    pub async fn exchange_wire(&self, ctx: &Context, wire: &[u8]) -> Result<Vec<u8>> {
        let request = Message::from_bytes(wire)
            .map_err(|err| DnsError::Protocol(format!("invalid DNS query: {err}")))?;
        let response = self.exchange_message(ctx, request).await?;
        response
            .to_bytes()
            .map_err(|err| DnsError::Protocol(format!("encode DNS response: {err}")))
    }

    /// Build a hostname resolver sharing this client's upstream and cache.
    pub fn resolver(&self) -> crate::DnsResolver {
        crate::DnsResolver(self.clone())
    }
}

fn validate_query(request: &Message) -> Result<()> {
    if request.metadata.message_type != MessageType::Query
        || request.metadata.op_code != OpCode::Query
    {
        return Err(DnsError::Protocol("expected standard DNS query".into()));
    }
    if request.queries.len() != 1 {
        return Err(DnsError::Protocol(
            "DNS query must contain exactly one question".into(),
        ));
    }
    if request.signature.is_some() {
        return Err(DnsError::Protocol(
            "signed DNS queries are not supported".into(),
        ));
    }
    if matches!(
        request.queries[0].query_type(),
        RecordType::AXFR | RecordType::IXFR
    ) {
        return Err(DnsError::Protocol(
            "zone transfer queries are not supported".into(),
        ));
    }
    Ok(())
}
