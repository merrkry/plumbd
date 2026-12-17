//! AnyTLS v2 multiplexed TLS proxy client (`outbound` feature) and server
//! (`inbound` feature), following `docs/conformance/anytls.md`.

#[cfg(feature = "outbound")]
mod client;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod frame;
pub mod padding;
#[cfg(feature = "inbound")]
pub mod server;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod session;

#[cfg(feature = "outbound")]
pub use client::{AnyTlsClientConfig, AnyTlsConnector};
pub use padding::PaddingScheme;
pub use plumbd_proto::{ProtoError, Result};

use std::time::Duration;

pub const HANDSHAKE_TIMEOUT: Duration = plumbd_proto::HANDSHAKE_TIMEOUT;
pub const DEFAULT_IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(test)]
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod tests {
    use super::*;
    #[cfg(feature = "outbound")]
    use plumbd_core::Endpoint;

    #[test]
    fn config_debug_redacts_secrets() {
        #[cfg(feature = "outbound")]
        {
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
        }

        #[cfg(feature = "inbound")]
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
