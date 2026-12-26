//! DNS client (UDP with TC fallback to TCP, muxed TCP, DoT, DoH, DoQ),
//! SOA-aware TTL response cache, and DNS responder / standalone server.

mod cache;
mod client;
mod metrics;
mod resolver;
pub mod server;
mod transport;

pub use client::{DnsClient, DnsConfig, DnsUpstream};
pub use hickory_proto::op::Message;
pub use metrics::{DnsCounters, DnsMetrics};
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

impl DnsError {
    // Each waiter receives an owned error. Preserve the category used by the
    // policy boundary, including the OS error code when one is available.
    fn for_waiter(&self) -> Self {
        fn copy_io(err: &io::Error) -> io::Error {
            type SharedError = std::sync::Arc<dyn std::error::Error + Send + Sync>;
            if let Some(inner) = err.get_ref().and_then(|e| e.downcast_ref::<SharedError>()) {
                return io::Error::new(err.kind(), inner.clone());
            }
            err.raw_os_error().map_or_else(
                || io::Error::new(err.kind(), err.to_string()),
                io::Error::from_raw_os_error,
            )
        }

        match self {
            Self::InvalidConfig(msg) => Self::InvalidConfig(msg.clone()),
            Self::Protocol(msg) => Self::Protocol(msg.clone()),
            Self::Timeout => Self::Timeout,
            Self::Io(err) => Self::Io(copy_io(err)),
            Self::Core(err) => Self::Core(match err {
                CoreError::Closed => CoreError::Closed,
                CoreError::Cancelled(cause) => CoreError::Cancelled(cause.clone()),
                CoreError::InvalidTarget(msg) => CoreError::InvalidTarget(msg.clone()),
                CoreError::UnsupportedTransport(msg) => CoreError::UnsupportedTransport(msg),
                CoreError::Unsupported(msg) => CoreError::Unsupported(msg),
                CoreError::Io(err) => CoreError::Io(copy_io(err)),
            }),
        }
    }
}
