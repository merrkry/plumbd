//! High-level DNS client combining SOA-aware caching and UDP/TCP/DoT/DoH/DoQ upstreams.

use crate::{
    DnsCounters, DnsError, Result,
    cache::{Admission, CacheHandle, PendingQuery, ResponseCache, can_share},
    transport::{ExchangeError, Transport, run_with_deadline},
};
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::RecordType,
};
use plumbd_core::{AnyDialer, Context, CoreError, Endpoint};
use std::sync::atomic::Ordering::Relaxed;
use std::{sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::Instant};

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

// Bound client-owned work even across network resets. Joining an existing
// query needs no additional slot.
const MAX_ACTIVE_QUERIES: usize = 1024;

struct DnsClientInner {
    owner: Context,
    slots: Arc<Semaphore>,
    timeout: Duration,
    cache: ResponseCache,
    transport: Transport,
    counters: Arc<DnsCounters>,
}

impl DnsClientInner {
    async fn start(
        self: &Arc<Self>,
        query: PendingQuery,
        request: Message,
        cache: CacheHandle,
        deadline: Instant,
    ) -> Result<()> {
        // Register before queuing so identical requests share one slot even
        // under load. Only admitted work may outlive the caller.
        let slot = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| CoreError::Closed)?;
        // A previous exchange may have filled the cache since our first miss.
        if let Some(hit) = cache.get(&request) {
            self.counters.cache_hits.fetch_add(1, Relaxed);
            query.finish(hit);
            return Ok(());
        }
        let client = self.clone();
        self.owner
            .spawn(async move {
                let _slot = slot;
                let result = client
                    .fetch(&client.owner, &request, &cache, deadline)
                    .await;
                query.finish(result);
            })
            .map_err(CoreError::Cancelled)?;
        Ok(())
    }

    async fn fetch(
        &self,
        ctx: &Context,
        request: &Message,
        cache: &CacheHandle,
        deadline: Instant,
    ) -> Result<Message> {
        if Instant::now() >= deadline {
            return Err(DnsError::Timeout);
        }
        match self
            .transport
            .exchange(ctx, request, deadline, &self.counters)
            .await
        {
            Ok(response) => {
                cache.insert(request, &response);
                Ok(response)
            }
            Err(ExchangeError::ResponseTimeout) => {
                cache.insert_timeout(request);
                Err(DnsError::Timeout)
            }
            Err(ExchangeError::Other(err)) => Err(err),
        }
    }
}

#[derive(Clone)]
pub struct DnsClient {
    inner: Arc<DnsClientInner>,
}

impl plumbd_core::ConnectionPool for DnsClient {
    /// Release idle connections. Admitted queries can still share a busy
    /// connection until its last user leaves, even if it connects during drain.
    fn begin_drain(&self) {
        if let Some(pool) = self.inner.transport.pool() {
            pool.begin_drain();
        }
    }

    /// Evict cached upstream connections and clear the DNS response cache
    /// without disabling future pooling (used on mobile network changes).
    fn reset_pools(&self) {
        // Clear transport pools before swapping the cache instance so every
        // query snapshotting the new cache is guaranteed to use post-reset
        // connections, while in-flight pre-reset queries cannot populate it.
        if let Some(pool) = self.inner.transport.pool() {
            pool.reset_pools();
        }
        self.inner.cache.clear();
    }
}

impl DnsClient {
    pub fn new(
        config: DnsConfig,
        carrier: Arc<dyn AnyDialer>,
        owner_ctx: Context,
        counters: Arc<DnsCounters>,
    ) -> Result<Self> {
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
        let transport = Transport::new(config.upstream, carrier, owner_ctx.clone())?;
        Ok(Self {
            inner: Arc::new(DnsClientInner {
                owner: owner_ctx,
                slots: Arc::new(Semaphore::new(MAX_ACTIVE_QUERIES)),
                timeout: config.timeout,
                cache: ResponseCache::new(config.cache_capacity),
                transport,
                counters,
            }),
        })
    }

    /// Exchange a parsed DNS query message with caching and timeout/cancellation bounds.
    pub async fn exchange_message(&self, ctx: &Context, request: Message) -> Result<Message> {
        validate_query(&request)?;
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause).into());
        }
        let counters = self.counters();
        counters.queries.fetch_add(1, Relaxed);
        let cache = self.cache();
        if let Some(hit) = cache.get(&request) {
            counters.cache_hits.fetch_add(1, Relaxed);
            return counters.result(hit);
        }
        let deadline = Instant::now() + self.inner.timeout;
        // Keep the transport and subscription futures off the cache-hit path.
        let result = Box::pin(run_with_deadline(
            ctx,
            deadline,
            self.exchange_miss(ctx, request, cache, deadline),
        ))
        .await;
        counters.result(result)
    }

    pub(crate) fn counters(&self) -> &DnsCounters {
        &self.inner.counters
    }

    async fn exchange_miss(
        &self,
        ctx: &Context,
        request: Message,
        cache: CacheHandle,
        deadline: Instant,
    ) -> Result<Message> {
        loop {
            let reply = match cache.subscribe(&request) {
                Admission::Independent => break,
                Admission::Start(query, reply) => {
                    self.inner.start(query, request, cache, deadline).await?;
                    return reply.wait().await.ok_or(CoreError::Closed)?;
                }
                Admission::Join(reply) => {
                    self.counters().inflight_joins.fetch_add(1, Relaxed);
                    reply
                }
            };
            // The caller waiting for a slot may have left before dispatch.
            // A completed upstream failure is a result and is never retried here.
            let Some(result) = reply.wait().await else {
                continue;
            };
            let mut response = result?;
            if !can_share(&response) {
                break;
            }
            response.metadata.id = request.metadata.id;
            response.queries = request.queries;
            return Ok(response);
        }

        // A non-shareable query or reply needs its own transaction. Waiting
        // for the original reply does not extend the caller's deadline.
        self.inner.fetch(ctx, &request, &cache, deadline).await
    }

    pub(crate) fn cache(&self) -> CacheHandle {
        self.inner.cache.snapshot()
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

#[cfg(test)]
mod tests;
