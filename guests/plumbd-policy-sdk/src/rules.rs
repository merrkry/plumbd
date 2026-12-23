//! Match individual domains locally or load native rule sets without
//! copying the file through guest memory.
//!
//! ```
//! use plumbd_policy_sdk::rules::{is_subdomain, is_strict_subdomain};
//!
//! assert!(is_subdomain("example.org", "example.org"));
//! assert!(!is_strict_subdomain("example.org", "example.org"));
//! assert!(is_strict_subdomain("Api.Example.org.", "example.org"));
//! assert!(!is_subdomain("notexample.org", "example.org"));
//! ```
//!
//! Use [`Remote`] for a single HTTP GET. Pass the outbound that can reach the
//! server before any rules are available, or configure a default HTTP outbound.
//!
//! ```no_run
//! # use plumbd_policy_sdk::{Outbound, rules::*};
//! # async fn example(bootstrap: &Outbound, token: &str) -> Result<(), FetchError> {
//! let sites = Remote::new("https://rules.example.org/geosite.dat")?
//!     .via(bootstrap)
//!     .header("Authorization", format!("Bearer {token}"))
//!     .load(Geosite::load).await?;
//! # Ok(())
//! # }
//! ```
//!
//! For periodic updates, [`Subscription`] keeps the check time and HTTP
//! validators. With host-granted storage, [`Subscription::cached`] also
//! restores the last usable download after restart. Each slot identifies
//! one subscription, even if its URL or credentials change. Policy decides
//! when to publish a replacement and how to retry a failed request.
//!
//! ```no_run
//! # use plumbd_policy_sdk::{Outbound, rules::*};
//! # use std::time::Duration;
//! # async fn example(bootstrap: &Outbound, regular: &Outbound, user: &str, password: &str) -> Result<(), FetchError> {
//! let request = Remote::new("https://rules.example.org/direct.mrs")?
//!     .basic_auth(user, password)?
//!     .query("region", "eu");
//! let mut feed = Subscription::cached("direct-eu", async |source| {
//!     DomainSet::load(Format::Mrs, source).await
//! })?;
//! let mut current = feed.load(&request.clone().via(bootstrap)).await?;
//! # let _ = current.matches("example.org");
//! let delay = feed.last_checked()
//!     .and_then(|checked| checked.elapsed().ok())
//!     .map_or(Duration::ZERO, |age| Duration::from_hours(24).saturating_sub(age));
//! plumbd_policy_sdk::time::sleep(delay).await;
//! if let Some(next) = feed.refresh(&request.via(regular)).await? {
//!     current = next;
//! }
//! # let _ = current;
//! # Ok(())
//! # }
//! ```
//!
//! To start before networking is available, call [`Subscription::restore`]
//! and use [`Subscription::install`] with a local file if the cache is empty.
//! Both operations use the same parser as a refresh.
//!
//! All loaders borrow a [`Blob`]. For custom producers use [`Blob::read`] with
//! [`input_limit`] and check the producer's completion before using the blob.
//! The file and HTTP helpers perform this check for you.
//! Selections and unions own their indexes independently of the inputs.
//! Each set caches recent positive and negative answers in guest memory.
//! Misses go to the host, which handles all normalization and matching.
//!
//! ```no_run
//! # use plumbd_policy_sdk::{Blob, filesystem::Descriptor, http_types::Response, rules::*};
//! # async fn example(file: &Descriptor, response: Response) -> Result<(), FetchError> {
//! let data = Blob::from_file(file, input_limit()).await?;
//! let db = Geosite::load(&data).await?;
//! let local = db.select(["cn", "google@cn"]).await?;
//! if response.get_status_code() != 200 {
//!     return Err(FetchError::Status(response.get_status_code()));
//! }
//! let data = Blob::from_response(response, input_limit()).await?;
//! let extra = DomainSet::load(Format::Mrs, &data).await?;
//! let direct = DomainSet::union([&local, &extra]).await?;
//! let matched = direct.matches("www.example.org");
//! # Ok(())
//! # }
//! ```
mod cache;
mod remote;
pub use remote::{FetchError, Remote, Subscription};

use crate::Blob;
use crate::bindings::plumbd::policy::rules as raw;
use cache::Cache;
pub use plumbd_address::{
    domain::{is_strict_subdomain, is_subdomain},
    ip::{
        is_cgnat, is_lan, is_link_local, is_loopback, is_private_use, is_special_purpose,
        is_unique_local,
    },
};
pub use raw::{Format, LoadError, Selector, input_limit};
use std::net::IpAddr;

impl From<&str> for Selector {
    fn from(category: &str) -> Self {
        let mut parts = category.split('@');
        Self {
            category: parts.next().unwrap_or_default().into(),
            attributes: parts.map(str::to_owned).collect(),
        }
    }
}

#[derive(Debug)]
pub struct Geosite(raw::Geosite);

#[derive(Debug)]
pub struct Geoip(raw::Geoip);

#[derive(Debug)]
pub struct DomainSet {
    raw: raw::DomainSet,
    // Keep each entry within 64 bytes. Longer names always go to the host.
    cache: Cache<62>,
}

#[derive(Debug)]
pub struct IpSet {
    raw: raw::IpSet,
    cache: Cache<16>,
}

/// An immutable rule tree evaluated with one domain or destination IP at a time.
/// Conditions on the other input are false before grouping and inversion.
/// For example, a negated IP condition matches any valid domain. A conjunction
/// requiring both inputs never matches. Queries perform no DNS lookups.
#[derive(Debug)]
pub struct RuleSet {
    raw: raw::RuleSet,
    domains: Cache<62>,
    ips: Cache<16>,
}

impl Geosite {
    pub async fn load(data: &Blob) -> Result<Self, LoadError> {
        raw::load_geosite(data).await.map(Self)
    }

    pub async fn select(
        &self,
        categories: impl IntoIterator<Item = impl Into<Selector>>,
    ) -> Result<DomainSet, LoadError> {
        let categories = categories.into_iter().map(Into::into).collect();
        self.0.select(categories).await.map(DomainSet::new)
    }
}

impl Geoip {
    pub async fn load(data: &Blob) -> Result<Self, LoadError> {
        raw::load_geoip(data).await.map(Self)
    }

    pub async fn select(
        &self,
        categories: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<IpSet, LoadError> {
        let categories = categories.into_iter().map(Into::into).collect();
        self.0.select(categories).await.map(IpSet::new)
    }
}

impl DomainSet {
    fn new(raw: raw::DomainSet) -> Self {
        Self {
            raw,
            cache: Cache::default(),
        }
    }

    pub async fn load(format: Format, data: &Blob) -> Result<Self, LoadError> {
        raw::load_domains(format, data).await.map(Self::new)
    }

    pub async fn union<'a>(sets: impl IntoIterator<Item = &'a Self>) -> Result<Self, LoadError> {
        let inputs = sets.into_iter().map(|set| &set.raw).collect();
        raw::DomainSet::union(inputs).await.map(Self::new)
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.cache
            .lookup(domain.as_bytes(), || self.raw.matches(domain))
    }
}

impl IpSet {
    fn new(raw: raw::IpSet) -> Self {
        Self {
            raw,
            cache: Cache::default(),
        }
    }

    pub async fn load(format: Format, data: &Blob) -> Result<Self, LoadError> {
        raw::load_ips(format, data).await.map(Self::new)
    }

    pub async fn union<'a>(sets: impl IntoIterator<Item = &'a Self>) -> Result<Self, LoadError> {
        let inputs = sets.into_iter().map(|set| &set.raw).collect();
        raw::IpSet::union(inputs).await.map(Self::new)
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        self.cache.lookup_ip(ip, || self.raw.matches(ip.into()))
    }
}

impl RuleSet {
    pub async fn load(format: Format, data: &Blob) -> Result<Self, LoadError> {
        Ok(Self {
            raw: raw::load_rules(format, data).await?,
            domains: Cache::default(),
            ips: Cache::default(),
        })
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        self.domains
            .lookup(domain.as_bytes(), || self.raw.matches_domain(domain))
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.ips.lookup_ip(ip, || self.raw.matches_ip(ip.into()))
    }
}

impl Cache<16> {
    fn lookup_ip(&self, ip: IpAddr, query: impl FnOnce() -> bool) -> bool {
        match ip {
            IpAddr::V4(addr) => self.lookup(&addr.octets(), query),
            IpAddr::V6(addr) => self.lookup(&addr.octets(), query),
        }
    }
}
