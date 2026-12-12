//! DNS client (UDP with TC fallback to TCP, muxed TCP, DoT, DoH, DoQ),
//! SOA-aware TTL response cache, and DNS responder / standalone server.

mod cache;
mod client;
mod resolver;
pub mod server;
mod transport;

pub use client::{DnsClient, DnsConfig, DnsUpstream};
pub use hickory_proto::op::Message;
pub use resolver::DnsResolver;
pub use server::{DnsHandler, DnsHandlerResult, Responder};

use plumbd_core::CoreError;
use plumbd_proto::ProtoError;
use std::io;

pub type Result<T> = std::result::Result<T, DnsError>;

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("invalid DNS configuration: {0}")]
    InvalidConfig(String),
    #[error("DNS protocol error: {0}")]
    Protocol(String),
    #[error("DNS query timed out")]
    Timeout,
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl From<ProtoError> for DnsError {
    fn from(error: ProtoError) -> Self {
        match error {
            ProtoError::InvalidConfig(msg) => Self::InvalidConfig(msg),
            ProtoError::Timeout => Self::Timeout,
            ProtoError::Core(core) => Self::Core(core),
            ProtoError::Io(io) => Self::Io(io),
            other => Self::Protocol(other.to_string()),
        }
    }
}
