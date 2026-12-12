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
//! Pass a descriptor from an authorized directory or a response obtained
//! through the policy's outbound. Both loaders wait for the transfer result.
//! Selections and unions own their indexes independently of the inputs.
//! Each set caches recent positive and negative answers in guest memory.
//! Misses go to the host, which handles all normalization and matching.
//!
//! ```no_run
//! # use plumbd_policy_sdk::{filesystem::Descriptor, http_types::Response, rules::*};
//! # async fn example(file: &Descriptor, response: Response) -> Result<(), LoadError> {
//! let db = Geosite::load(Source::File(file)).await?;
//! let local = db.select(vec!["cn".into(), "google@cn".into()]).await?;
//! let extra = DomainSet::load(Format::Mrs, Source::Http(response)).await?;
//! let direct = DomainSet::union(vec![&local, &extra]).await?;
//! let matched = direct.matches("www.example.org");
//! # Ok(())
//! # }
//! ```
mod cache;

use crate::bindings::plumbd::policy::rules as raw;
use crate::{filesystem::Descriptor, http_types::Response, wit_future};
use cache::Cache;
pub use plumbd_address::{
    domain::{is_strict_subdomain, is_subdomain},
    ip::{
        is_cgnat, is_lan, is_link_local, is_loopback, is_private_use, is_special_purpose,
        is_unique_local,
    },
};
pub use raw::{Format, LoadError, Selector};
use std::net::IpAddr;
use wit_bindgen::StreamReader;

impl From<&str> for Selector {
    fn from(category: &str) -> Self {
        let mut parts = category.split('@');
        Self {
            category: parts.next().unwrap_or_default().into(),
            attributes: parts.map(str::to_owned).collect(),
        }
    }
}

/// A file read from offset zero or a complete HTTP response with status 200.
pub enum Source<'a> {
    File(&'a Descriptor),
    Http(Response),
}

impl Source<'_> {
    async fn load<T>(
        self,
        read: impl AsyncFnOnce(StreamReader<u8>) -> Result<T, LoadError>,
    ) -> Result<T, LoadError> {
        match self {
            Self::File(file) => {
                let (stream, done) = file.read_via_stream(0);
                let set = read(stream).await?;
                done.await
                    .map_err(|err| LoadError::Io(format!("{err:?}")))?;
                Ok(set)
            }
            Self::Http(response) => {
                let status = response.get_status_code();
                if status != 200 {
                    return Err(LoadError::Io(format!("HTTP {status}")));
                }
                let (_tx, rx) = wit_future::new(|| Ok(()));
                let (stream, trailers) = Response::consume_body(response, rx);
                let set = read(stream).await?;
                trailers
                    .await
                    .map_err(|err| LoadError::Io(format!("{err:?}")))?;
                Ok(set)
            }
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

pub async fn load_geosite(data: StreamReader<u8>) -> Result<Geosite, LoadError> {
    raw::load_geosite(data).await.map(Geosite)
}

pub async fn load_geoip(data: StreamReader<u8>) -> Result<Geoip, LoadError> {
    raw::load_geoip(data).await.map(Geoip)
}

pub async fn load_domains(format: Format, data: StreamReader<u8>) -> Result<DomainSet, LoadError> {
    raw::load_domains(format, data).await.map(DomainSet::new)
}

pub async fn load_ips(format: Format, data: StreamReader<u8>) -> Result<IpSet, LoadError> {
    raw::load_ips(format, data).await.map(IpSet::new)
}

impl Geosite {
    pub async fn load(source: Source<'_>) -> Result<Self, LoadError> {
        source.load(load_geosite).await
    }

    pub async fn select(&self, categories: Vec<Selector>) -> Result<DomainSet, LoadError> {
        self.0.select(categories).await.map(DomainSet::new)
    }
}

impl Geoip {
    pub async fn load(source: Source<'_>) -> Result<Self, LoadError> {
        source.load(load_geoip).await
    }

    pub async fn select(&self, categories: Vec<String>) -> Result<IpSet, LoadError> {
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

    pub async fn load(format: Format, source: Source<'_>) -> Result<Self, LoadError> {
        source
            .load(async |stream| load_domains(format, stream).await)
            .await
    }

    pub async fn union(sets: Vec<&Self>) -> Result<Self, LoadError> {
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

    pub async fn load(format: Format, source: Source<'_>) -> Result<Self, LoadError> {
        source
            .load(async |stream| load_ips(format, stream).await)
            .await
    }

    pub async fn union(sets: Vec<&Self>) -> Result<Self, LoadError> {
        let inputs = sets.into_iter().map(|set| &set.raw).collect();
        raw::IpSet::union(inputs).await.map(Self::new)
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        let query = || self.raw.matches(ip.into());
        match ip {
            IpAddr::V4(addr) => self.cache.lookup(&addr.octets(), query),
            IpAddr::V6(addr) => self.cache.lookup(&addr.octets(), query),
        }
    }
}
