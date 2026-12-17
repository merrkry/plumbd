//! VLESS v0 over TLS and XHTTP, with optional VLESS Encryption.
#![cfg(any(feature = "inbound", feature = "outbound"))]

#[cfg(feature = "outbound")]
mod client;
mod encryption;
mod wire;
mod xhttp;
#[cfg(feature = "outbound")]
pub use client::{VlessClientConfig, VlessConnector};
#[cfg(feature = "inbound")]
pub mod server;
pub use xhttp::{XhttpConfig, XhttpMode};

use plumbd_proto::{ProtoError, Result};

fn user_id(id: &str) -> Result<[u8; 16]> {
    let uuid = if (1..=30).contains(&id.len()) {
        uuid::Uuid::new_v5(&uuid::Uuid::nil(), id.as_bytes())
    } else {
        uuid::Uuid::parse_str(id)
            .map_err(|_| ProtoError::InvalidConfig("invalid VLESS user ID".into()))?
    };
    Ok(uuid.into_bytes())
}

#[cfg(all(test, feature = "inbound", feature = "outbound"))]
mod tests;
