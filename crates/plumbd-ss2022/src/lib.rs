//! Shadowsocks 2022 (SIP022 + SIP023 EIH) client (`outbound` feature)
//! and server (`inbound` feature) supporting `2022-blake3-aes-128-gcm`,
//! `2022-blake3-aes-256-gcm`, and `2022-blake3-chacha20-poly1305`.

#[cfg(feature = "outbound")]
mod client;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod crypto;
#[cfg(feature = "inbound")]
pub mod server;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod tcp;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod udp;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod window;

#[cfg(feature = "outbound")]
pub use client::Ss2022Connector;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
pub use plumbd_proto::{ProtoError, Result};
use zeroize::Zeroize;

pub const HANDSHAKE_TIMEOUT: std::time::Duration = plumbd_proto::HANDSHAKE_TIMEOUT;
pub const MAX_TIMESTAMP_DIFF_SECS: u64 = 30;
pub const MAX_PADDING_LEN: usize = 900;
pub const AEAD_TAG_LEN: usize = 16;

/// Supported SIP022 cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherMethod {
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(ProtoError::InvalidConfig(format!(
                "unsupported Shadowsocks 2022 method '{other}'"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub const fn supports_eih(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}

/// Decoded raw PSK bytes matching a [`CipherMethod`]'s exact key length.
#[derive(Clone)]
pub struct RawKey {
    bytes: [u8; 32],
    len: usize,
}

impl Drop for RawKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for RawKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawKey").field("len", &self.len).finish()
    }
}

impl RawKey {
    pub fn from_base64(method: CipherMethod, encoded: &str) -> Result<Self> {
        let mut decoded = BASE64
            .decode(encoded.trim())
            .map_err(|err| ProtoError::InvalidConfig(format!("invalid base64 PSK: {err}")))?;
        let key = Self::from_slice(method, &decoded);
        decoded.zeroize();
        key
    }

    pub fn from_slice(method: CipherMethod, slice: &[u8]) -> Result<Self> {
        let expected = method.key_len();
        if slice.len() != expected {
            return Err(ProtoError::InvalidConfig(format!(
                "PSK length {} does not match {} ({expected} bytes)",
                slice.len(),
                method.as_str()
            )));
        }
        let mut bytes = [0u8; 32];
        bytes[..expected].copy_from_slice(slice);
        Ok(Self {
            bytes,
            len: expected,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Client PSK chain: `[iPSK_0, ..., iPSK_{k-1}, uPSK]` (single-user has len 1).
#[derive(Debug, Clone)]
pub struct KeyChain {
    keys: Vec<RawKey>,
}

impl KeyChain {
    /// Parse `<base64(PSK)>` or `<base64(iPSK_0)>:...:<base64(uPSK)>`.
    pub fn parse(method: CipherMethod, password: &str) -> Result<Self> {
        if password.is_empty() {
            return Err(ProtoError::InvalidConfig(
                "Shadowsocks 2022 password must not be empty".into(),
            ));
        }
        let parts: Vec<&str> = password.split(':').collect();
        if parts.len() > 1 && !method.supports_eih() {
            return Err(ProtoError::InvalidConfig(format!(
                "{} does not support multi-user EIH key chains",
                method.as_str()
            )));
        }
        let mut keys = Vec::with_capacity(parts.len());
        for part in parts {
            keys.push(RawKey::from_base64(method, part)?);
        }
        Ok(Self { keys })
    }

    /// The final session key (`PSK` for single-user, `uPSK` for multi-user).
    pub fn session_key(&self) -> &RawKey {
        // `KeyChain::parse` guarantees `keys` is non-empty.
        &self.keys[self.keys.len() - 1]
    }

    /// Outermost identity key (`iPSK_0`, or the single `PSK` when single-user).
    pub fn outer_key(&self) -> &RawKey {
        &self.keys[0]
    }

    pub fn all_keys(&self) -> &[RawKey] {
        &self.keys
    }
}
