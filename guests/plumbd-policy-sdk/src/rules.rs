//! Load native rule sets without copying the file through guest memory.
//!
//! Pass a descriptor from an authorized directory or a response obtained
//! through the policy's outbound. Both loaders wait for the transfer result.
//! Selections and unions own their indexes independently of the inputs.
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
pub use crate::bindings::plumbd::policy::rules::*;
use crate::{filesystem::Descriptor, http_types::Response, wit_future};
use std::net::IpAddr;
use wit_bindgen::StreamReader;

impl From<IpAddr> for IpAddress {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.to_bits()),
            IpAddr::V6(ip) => {
                let bits = ip.to_bits();
                Self::V6(((bits >> 64) as u64, bits as u64))
            }
        }
    }
}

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

impl Geosite {
    pub async fn load(source: Source<'_>) -> Result<Self, LoadError> {
        source.load(load_geosite).await
    }
}

impl Geoip {
    pub async fn load(source: Source<'_>) -> Result<Self, LoadError> {
        source.load(load_geoip).await
    }
}

impl DomainSet {
    pub async fn load(format: Format, source: Source<'_>) -> Result<Self, LoadError> {
        source
            .load(async |stream| load_domains(format, stream).await)
            .await
    }
}

impl IpSet {
    pub async fn load(format: Format, source: Source<'_>) -> Result<Self, LoadError> {
        source
            .load(async |stream| load_ips(format, stream).await)
            .await
    }
}
