//! Clean-room Shadowsocks 2022 (SIP022 + SIP023 EIH) client (`Connector`) and
//! optional server (`server` feature) supporting `2022-blake3-aes-128-gcm`,
//! `2022-blake3-aes-256-gcm`, and `2022-blake3-chacha20-poly1305`.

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
pub use udp::Ss2022Connector;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use plumbd_core::CoreError;
use plumbd_proto::ProtoError;
use std::io;

pub const HANDSHAKE_TIMEOUT: std::time::Duration = plumbd_proto::HANDSHAKE_TIMEOUT;
pub const MAX_TIMESTAMP_DIFF_SECS: u64 = 30;
pub const MAX_PADDING_LEN: usize = 900;
pub const AEAD_TAG_LEN: usize = 16;

pub type Result<T> = std::result::Result<T, Ss2022Error>;

#[derive(Debug, thiserror::Error)]
pub enum Ss2022Error {
    #[error("invalid Shadowsocks 2022 configuration: {0}")]
    InvalidConfig(String),
    #[error("Shadowsocks 2022 protocol error: {0}")]
    Protocol(String),
    #[error("Shadowsocks 2022 authentication or decryption failed")]
    AuthFailed,
    #[error("Shadowsocks 2022 handshake timed out")]
    Timeout,
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl From<ProtoError> for Ss2022Error {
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

impl From<Ss2022Error> for CoreError {
    fn from(error: Ss2022Error) -> Self {
        match error {
            Ss2022Error::Core(c) => c,
            Ss2022Error::Io(io) => Self::Io(io),
            Ss2022Error::Timeout => Self::Io(io::Error::new(io::ErrorKind::TimedOut, error)),
            other => Self::Io(io::Error::other(other)),
        }
    }
}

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
            other => Err(Ss2022Error::InvalidConfig(format!(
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

impl std::fmt::Debug for RawKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawKey").field("len", &self.len).finish()
    }
}

impl RawKey {
    pub fn from_base64(method: CipherMethod, encoded: &str) -> Result<Self> {
        let decoded = BASE64
            .decode(encoded.trim())
            .map_err(|err| Ss2022Error::InvalidConfig(format!("invalid base64 PSK: {err}")))?;
        Self::from_slice(method, &decoded)
    }

    pub fn from_slice(method: CipherMethod, slice: &[u8]) -> Result<Self> {
        let expected = method.key_len();
        if slice.len() != expected {
            return Err(Ss2022Error::InvalidConfig(format!(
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
            return Err(Ss2022Error::InvalidConfig(
                "Shadowsocks 2022 password must not be empty".into(),
            ));
        }
        let parts: Vec<&str> = password.split(':').collect();
        if parts.len() > 1 && !method.supports_eih() {
            return Err(Ss2022Error::InvalidConfig(format!(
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
