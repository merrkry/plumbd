//! AnyTLS v2 multiplexed TLS proxy client (`AnyTlsConnector`) and optional
//! server (`server` feature), following `docs/conformance/anytls.md`.

mod client;
mod frame;
pub mod padding;
#[cfg(feature = "server")]
pub mod server;
mod session;
mod uot;

pub use client::{AnyTlsClientConfig, AnyTlsConnector};
pub use padding::PaddingScheme;

use plumbd_core::CoreError;
use plumbd_proto::ProtoError;
use std::{io, time::Duration};

pub const HANDSHAKE_TIMEOUT: Duration = plumbd_proto::HANDSHAKE_TIMEOUT;
pub const DEFAULT_IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);

pub type Result<T> = std::result::Result<T, AnyTlsError>;

#[derive(Debug, thiserror::Error)]
pub enum AnyTlsError {
    #[error("invalid AnyTLS configuration: {0}")]
    InvalidConfig(String),
    #[error("AnyTLS protocol error: {0}")]
    Protocol(String),
    #[error("AnyTLS authentication failed")]
    AuthFailed,
    #[error("AnyTLS handshake timed out")]
    Timeout,
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl From<ProtoError> for AnyTlsError {
    fn from(error: ProtoError) -> Self {
        match error {
            ProtoError::InvalidConfig(msg) => Self::InvalidConfig(msg),
            ProtoError::AuthFailed => Self::AuthFailed,
            ProtoError::Timeout => Self::Timeout,
            ProtoError::Core(c) => Self::Core(c),
            ProtoError::Io(io) => Self::Io(io),
            ProtoError::Protocol(msg) => Self::Protocol(msg),
        }
    }
}

impl From<AnyTlsError> for CoreError {
    fn from(error: AnyTlsError) -> Self {
        match error {
            AnyTlsError::Core(c) => c,
            AnyTlsError::Io(io) => Self::Io(io),
            AnyTlsError::Timeout => Self::Io(io::Error::new(io::ErrorKind::TimedOut, error)),
            other => Self::Io(io::Error::other(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::Endpoint;

    #[test]
    fn config_debug_redacts_secrets() {
        let client = AnyTlsClientConfig::new(
            Endpoint::Domain {
                host: "example.com".into(),
                port: 443,
            },
            "client-secret-pw",
        );
        let client_dbg = format!("{client:?}");
        assert!(client_dbg.contains("example.com"));
        assert!(!client_dbg.contains("client-secret-pw"));

        #[cfg(feature = "server")]
        {
            let server = server::AnyTlsServerConfig::new(
                "server-secret-pw",
                b"cert-data".to_vec(),
                b"private-key-secret".to_vec(),
            );
            let server_dbg = format!("{server:?}");
            assert!(!server_dbg.contains("server-secret-pw"));
            assert!(!server_dbg.contains("private-key-secret"));
        }
    }
}
