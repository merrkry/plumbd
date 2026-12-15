//! Share synthetic DNS answers with the sessions that use them.
//!
//! Reserve the configured prefixes for this policy and intercept them on the
//! relevant stacks. Use a separate resolver for the outbound. Select queries
//! in the DNS handler before calling [`FakeIp::answer`].
//!
//! ```no_run
//! # use plumbd_policy_sdk::{DnsClient, DnsHandler, EngineError, Outbound, types::SessionHandler};
//! # async fn setup(real: DnsClient, outbound: Outbound) -> Result<(DnsHandler, SessionHandler), EngineError> {
//! use plumbd_policy_sdk::{FakeIp, FakeIpConfig, dns_handler, forward, handler, rules::is_subdomain};
//!
//! let config = FakeIpConfig {
//!     ipv4: Some("198.18.0.0/16".parse()?),
//!     ttl: 30,
//!     reuse_delay_secs: 600,
//!     ..Default::default()
//! };
//! let fake = FakeIp::new(config, Some("fake-ip")).await?;
//! let answers = fake.clone();
//! let dns = dns_handler(async move |query| {
//!     if !is_subdomain(&query.question().name, "lan")
//!         && let Some(reply) = answers.answer(&query).await?
//!     {
//!         return Ok(Some(reply));
//!     }
//!     real.exchange(&query).await.map(Some)
//! })?;
//! let tcp = fake.clone();
//! let stream = outbound.clone();
//! let sessions = handler(
//!     async move |_, mut request| {
//!         request.destination = tcp.restore(request.destination)?;
//!         forward(&stream, request).await
//!     },
//!     async move |_, mut request| {
//!         request.destination = fake.restore(request.destination)?;
//!         forward(&outbound, request).await
//!     },
//! )?;
//! # Ok((dns, sessions))
//! # }
//! ```

use crate::{
    DnsQuery, Endpoint, EngineError, PersistentMap,
    dns::{class, rcode, record_type},
    domain_endpoint, engine,
    storage::MapError,
    types::IpPrefix,
};
use futures_util::lock::Mutex;
use ipnet::IpNet;
pub use ipnet::{Ipv4Net, Ipv6Net};
use plumbd_address::{domain, is_valid_hostname};
use pool::Pool;
use std::{
    cell::RefCell,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    rc::Rc,
    time::Instant,
};

mod pool;

type Result<T> = std::result::Result<T, EngineError>;

impl From<ipnet::AddrParseError> for EngineError {
    fn from(error: ipnet::AddrParseError) -> Self {
        Self::InvalidConfig(error.to_string())
    }
}

/// Each enabled family has its own pool. Host bits in the CIDRs are ignored.
/// IPv4 skips network and broadcast addresses on prefixes shorter than /31.
/// IPv6 skips the subnet address on prefixes shorter than /127.
/// The default reserves 198.18.0.0/15 and 2001:2::/48 for synthetic addresses.
/// Size each pool for the number of distinct names used within the reuse
/// delay. Each pool starts at a random address and advances sequentially,
/// wrapping at the end of the range and skipping existing mappings. This
/// reduces the chance of reassigning stale client addresses after a reset,
/// but cannot prevent collisions when the previous mappings are lost.
#[derive(Clone, Copy, Debug)]
pub struct FakeIpConfig {
    pub ipv4: Option<Ipv4Net>,
    pub ipv6: Option<Ipv6Net>,
    /// TTL in seconds advertised in DNS answers. Defaults to one second.
    pub ttl: u32,
    /// Minimum time before an address can be reassigned, measured from the
    /// last assignment, DNS hit or successful restore. Defaults to five
    /// minutes. The DNS TTL is a lower bound. Set both to zero to allow
    /// immediate reuse under pressure.
    pub reuse_delay_secs: u32,
    /// Maximum retained mappings per family. Eviction frees a mapping slot.
    /// The allocator keeps walking the entire prefix while free addresses remain.
    pub capacity: usize,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            ipv4: Some(Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15)),
            ipv6: Some(Ipv6Net::new_assert(
                Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0),
                48,
            )),
            ttl: 1,
            reuse_delay_secs: 300,
            capacity: 65_536,
        }
    }
}

/// Clones share both pools. Dropping the last clone releases the storage bucket.
#[derive(Clone)]
pub struct FakeIp(Rc<Inner>);

struct Inner {
    ipv4: Option<RefCell<Pool>>,
    ipv6: Option<RefCell<Pool>>,
    ttl: u32,
    writer: Option<Mutex<Writer>>,
}

struct Writer {
    records: PersistentMap<IpAddr, (String, u32)>,
    // Cancellation can leave a commit in flight. Finish the same assignment
    // before allocating another address, even for a different question.
    pending: Option<IpAddr>,
}

fn storage_error(err: MapError) -> EngineError {
    EngineError::Other(format!("Fake IP storage: {err}"))
}

fn hostname(name: &str) -> Option<std::borrow::Cow<'_, str>> {
    let name = domain::normalize(name)?;
    (is_valid_hostname(&name) && name.parse::<IpAddr>().is_err()).then_some(name)
}

impl FakeIp {
    /// Keep mappings in memory with `None`. With `Some(bucket)`, restore
    /// a dedicated bucket from host-granted storage. New persistent mappings
    /// are durable before the DNS reply. Incompatible entries fail startup
    /// without clearing the bucket. Use a new bucket for independent pools.
    /// On restart the current reuse delay starts over. The longest TTL
    /// previously advertised for each mapping still applies as a lower bound.
    /// This lets hits refresh the delay without writing to storage.
    pub async fn new(config: FakeIpConfig, bucket: Option<&str>) -> Result<Self> {
        let mut inner = Inner::new(config)?;
        let Some(bucket) = bucket else {
            return Ok(Self(Rc::new(inner)));
        };
        let mut records = PersistentMap::<IpAddr, (String, u32)>::open(bucket)
            .await
            .map_err(storage_error)?;
        let mut extend = Vec::new();
        let now = Instant::now();
        for (&ip, (name, ttl)) in &records {
            let invalid =
                || EngineError::InvalidConfig(format!("incompatible Fake IP mapping for {ip}"));
            let pool = inner.pool(ip).ok_or_else(invalid)?;
            let mut pool = pool.borrow_mut();
            if hostname(name).as_deref() != Some(name) || !pool.can_load(ip, name) {
                return Err(invalid());
            }
            // A client may still hold an answer from immediately before restart.
            pool.insert(ip, name, now, *ttl);
            if *ttl < config.ttl {
                extend.push(ip);
            }
        }
        for ip in extend {
            if let Some((_, ttl)) = records.get_mut(&ip) {
                *ttl = config.ttl;
            }
        }
        records.flush().await.map_err(storage_error)?;
        inner.writer = Some(Mutex::new(Writer {
            records,
            pending: None,
        }));
        Ok(Self(Rc::new(inner)))
    }

    /// Destinations to intercept with IP routing rules.
    pub fn prefixes(&self) -> impl Iterator<Item = IpPrefix> + '_ {
        [&self.0.ipv4, &self.0.ipv6]
            .into_iter()
            .flatten()
            .map(|pool| {
                let net = pool.borrow().net;
                IpPrefix {
                    address: net.network().to_string(),
                    prefix: net.prefix_len(),
                }
            })
    }

    /// Answer an IN query selected by policy. Return `None` for unsupported
    /// names, classes or types so the caller can try another DNS service.
    /// HTTPS and SVCB queries get NODATA to avoid real address hints, as do
    /// A/AAAA queries for a disabled family. A full pool returns SERVFAIL
    /// when no address is eligible for reuse.
    pub async fn answer(&self, query: &DnsQuery) -> Result<Option<engine::DnsResponse>> {
        let question = query.question();
        if question.dns_class != class::IN {
            return Ok(None);
        }
        let pool = match question.record_type {
            record_type::A => self.0.ipv4.as_ref(),
            record_type::AAAA => self.0.ipv6.as_ref(),
            record_type::HTTPS | record_type::SVCB => None,
            _ => return Ok(None),
        };
        let Some(name) = hostname(&question.name) else {
            return Ok(None);
        };
        let Some(pool) = pool else {
            return query.reply(rcode::NOERROR).map(Some);
        };
        match self.0.assign(pool, &name).await? {
            Some(ip) => query.reply_ips([ip], self.0.ttl).map(Some),
            None => query.reply(rcode::SERVFAIL).map(Some),
        }
    }

    /// Recover the domain before routing a TCP request or UDP flow. Unrelated
    /// destinations pass through unchanged. Never dial an unassigned pool IP.
    pub fn restore(&self, destination: Endpoint) -> Result<Endpoint> {
        let Some(ip) = destination
            .ip()
            .or_else(|| destination.domain()?.parse().ok())
        else {
            return Ok(destination);
        };
        let ip = ip.to_canonical();
        let Some(pool) = self.0.pool(ip) else {
            return Ok(destination);
        };
        let mut pool = pool.borrow_mut();
        if !pool.net.contains(&ip) {
            return Ok(destination);
        }
        let name = pool
            .touch(ip, Instant::now())
            .ok_or_else(|| EngineError::NotFound(format!("unassigned Fake IP {ip}")))?;
        Ok(domain_endpoint(name, destination.port))
    }
}

impl Inner {
    fn new(config: FakeIpConfig) -> Result<Self> {
        if config.capacity == 0 || (config.ipv4.is_none() && config.ipv6.is_none()) {
            return Err(EngineError::InvalidConfig(
                "Fake IP requires a nonempty pool".into(),
            ));
        }
        if config
            .ipv4
            .is_some_and(|net| net.network().octets()[0] == 0 || net.broadcast().octets()[0] >= 224)
            || config.ipv6.is_some_and(|net| {
                net.network().is_unspecified()
                    || net.broadcast().is_multicast()
                    || net.network().to_ipv4_mapped().is_some()
                    || net.contains(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped())
            })
        {
            return Err(EngineError::InvalidConfig(
                "Fake IP ranges must contain only unicast addresses supported by the IP stack"
                    .into(),
            ));
        }
        let pool = |net| -> Result<_> {
            let mut start = [0; 16];
            getrandom::fill(&mut start)
                .map_err(|err| EngineError::Other(format!("Fake IP random start: {err}")))?;
            Ok(RefCell::new(Pool::new(
                net,
                &config,
                u128::from_ne_bytes(start),
            )))
        };
        Ok(Self {
            ipv4: config.ipv4.map(|net| pool(IpNet::V4(net))).transpose()?,
            ipv6: config.ipv6.map(|net| pool(IpNet::V6(net))).transpose()?,
            ttl: config.ttl,
            writer: None,
        })
    }

    fn pool(&self, ip: IpAddr) -> Option<&RefCell<Pool>> {
        match ip {
            IpAddr::V4(_) => self.ipv4.as_ref(),
            IpAddr::V6(_) => self.ipv6.as_ref(),
        }
    }

    async fn assign(&self, pool: &RefCell<Pool>, name: &str) -> Result<Option<IpAddr>> {
        if let Some(ip) = pool.borrow_mut().lookup(name, Instant::now()) {
            return Ok(Some(ip));
        }
        let Some(writer) = &self.writer else {
            let mut pool = pool.borrow_mut();
            let now = Instant::now();
            let ip = pool.reserve(now).map(|r| r.ip);
            if let Some(ip) = ip {
                pool.insert(ip, name, now, self.ttl);
            }
            return Ok(ip);
        };
        let mut writer = writer.lock().await;
        self.publish(&mut writer).await?;
        // Another query may have installed this name while we waited.
        if let Some(ip) = pool.borrow_mut().lookup(name, Instant::now()) {
            return Ok(Some(ip));
        }
        let Some(reservation) = pool.borrow_mut().reserve(Instant::now()) else {
            return Ok(None);
        };
        let ip = reservation.ip;
        if let Some(old) = reservation.evicted {
            writer.records.remove(&old);
        }
        writer.records.insert(ip, (name.to_owned(), self.ttl));
        writer.pending = Some(ip);
        self.publish(&mut writer).await?;
        Ok(Some(ip))
    }

    async fn publish(&self, writer: &mut Writer) -> Result<()> {
        let Some(ip) = writer.pending else {
            return Ok(());
        };
        writer.records.flush().await.map_err(storage_error)?;
        let pool = self
            .pool(ip)
            .unwrap_or_else(|| unreachable!("reserved family"));
        let mut pool = pool.borrow_mut();
        pool.insert(ip, &writer.records[&ip].0, Instant::now(), self.ttl);
        writer.pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_endpoint;
    use futures_util::FutureExt;

    fn in_memory(config: FakeIpConfig) -> Result<FakeIp> {
        let Some(result) = FakeIp::new(config, None).now_or_never() else {
            panic!("in-memory initialization should finish immediately")
        };
        result
    }

    #[test]
    fn rejects_empty_or_unroutable_pools() -> Result<()> {
        for config in [
            FakeIpConfig {
                capacity: 0,
                ..Default::default()
            },
            FakeIpConfig {
                ipv4: None,
                ipv6: None,
                ..Default::default()
            },
            FakeIpConfig {
                ipv4: Some("224.0.0.0/8".parse()?),
                ..Default::default()
            },
            FakeIpConfig {
                ipv6: Some("::ffff:198.18.0.0/112".parse()?),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                in_memory(config),
                Err(EngineError::InvalidConfig(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn restore_never_forwards_unassigned_addresses_from_a_reserved_prefix() -> Result<()> {
        let fake = in_memory(FakeIpConfig {
            ipv4: Some(Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 1), 24)),
            ipv6: None,
            ..Default::default()
        })?;
        let prefixes: Vec<_> = fake.prefixes().collect();
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].address, "192.0.2.0");
        assert_eq!(prefixes[0].prefix, 24);
        for target in [
            ip_endpoint([192, 0, 2, 0], 80),
            ip_endpoint([192, 0, 2, 255], 80),
            domain_endpoint("192.0.2.1", 80),
            ip_endpoint(Ipv4Addr::new(192, 0, 2, 2).to_ipv6_mapped(), 80),
        ] {
            assert!(matches!(
                fake.restore(target),
                Err(EngineError::NotFound(_))
            ));
        }
        let other = "192.0.3.1:443".parse()?;
        assert_eq!(
            fake.restore(other)?.socket_addr(),
            Some("192.0.3.1:443".parse()?)
        );
        let host = fake.restore(domain_endpoint("Example.TEST.", 8443))?;
        assert_eq!(host.domain(), Some("Example.TEST."));
        assert_eq!(host.port, 8443);
        Ok(())
    }
}
