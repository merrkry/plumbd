//! SIP022/SIP023 cryptographic primitives: BLAKE3 key derivation, AES-ECB
//! single-block operations, 12-byte LE counter AEAD, and XChaCha20-Poly1305.

use crate::{AEAD_TAG_LEN, CipherMethod, MAX_TIMESTAMP_DIFF_SECS, RawKey, Result, Ss2022Error};
use aes::{
    Aes128, Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use aes_gcm::{Aes128Gcm, Aes256Gcm, aead::AeadInPlace};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

pub(crate) fn derive_session_subkey(method: CipherMethod, key: &RawKey, salt: &[u8]) -> RawKey {
    let mut input = Vec::with_capacity(key.as_bytes().len() + salt.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(salt);
    let derived = blake3::derive_key(SESSION_SUBKEY_CONTEXT, &input);
    let len = method.key_len();
    let mut bytes = [0u8; 32];
    bytes[..len].copy_from_slice(&derived[..len]);
    RawKey::from_slice(method, &bytes[..len]).unwrap_or_else(|_| unreachable!())
}

pub(crate) fn derive_identity_subkey(method: CipherMethod, ipsk: &RawKey, salt: &[u8]) -> RawKey {
    let mut input = Vec::with_capacity(ipsk.as_bytes().len() + salt.len());
    input.extend_from_slice(ipsk.as_bytes());
    input.extend_from_slice(salt);
    let derived = blake3::derive_key(IDENTITY_SUBKEY_CONTEXT, &input);
    let len = method.key_len();
    RawKey::from_slice(method, &derived[..len]).unwrap_or_else(|_| unreachable!())
}

pub(crate) fn user_key_hash(key: &RawKey) -> [u8; 16] {
    let digest = blake3::hash(key.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

pub(crate) fn aes_ecb_encrypt_block(
    method: CipherMethod,
    key: &RawKey,
    block: [u8; 16],
) -> Result<[u8; 16]> {
    let mut arr = GenericArray::from(block);
    match method {
        CipherMethod::Aes128Gcm => {
            let cipher = Aes128::new_from_slice(key.as_bytes())
                .map_err(|_| Ss2022Error::InvalidConfig("invalid AES-128 key".into()))?;
            cipher.encrypt_block(&mut arr);
        }
        CipherMethod::Aes256Gcm => {
            let cipher = Aes256::new_from_slice(key.as_bytes())
                .map_err(|_| Ss2022Error::InvalidConfig("invalid AES-256 key".into()))?;
            cipher.encrypt_block(&mut arr);
        }
        CipherMethod::ChaCha20Poly1305 => {
            return Err(Ss2022Error::Protocol(
                "AES-ECB is not valid for ChaCha20-Poly1305".into(),
            ));
        }
    }
    Ok(arr.into())
}

pub(crate) fn aes_ecb_decrypt_block(
    method: CipherMethod,
    key: &RawKey,
    block: [u8; 16],
) -> Result<[u8; 16]> {
    let mut arr = GenericArray::from(block);
    match method {
        CipherMethod::Aes128Gcm => {
            let cipher = Aes128::new_from_slice(key.as_bytes())
                .map_err(|_| Ss2022Error::InvalidConfig("invalid AES-128 key".into()))?;
            cipher.decrypt_block(&mut arr);
        }
        CipherMethod::Aes256Gcm => {
            let cipher = Aes256::new_from_slice(key.as_bytes())
                .map_err(|_| Ss2022Error::InvalidConfig("invalid AES-256 key".into()))?;
            cipher.decrypt_block(&mut arr);
        }
        CipherMethod::ChaCha20Poly1305 => {
            return Err(Ss2022Error::Protocol(
                "AES-ECB is not valid for ChaCha20-Poly1305".into(),
            ));
        }
    }
    Ok(arr.into())
}

pub(crate) enum StreamAead {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

impl StreamAead {
    pub(crate) fn new(method: CipherMethod, subkey: &RawKey) -> Result<Self> {
        match method {
            CipherMethod::Aes128Gcm => Ok(Self::Aes128(Box::new(
                Aes128Gcm::new_from_slice(subkey.as_bytes())
                    .map_err(|_| Ss2022Error::InvalidConfig("invalid AES-128-GCM key".into()))?,
            ))),
            CipherMethod::Aes256Gcm => Ok(Self::Aes256(Box::new(
                Aes256Gcm::new_from_slice(subkey.as_bytes())
                    .map_err(|_| Ss2022Error::InvalidConfig("invalid AES-256-GCM key".into()))?,
            ))),
            CipherMethod::ChaCha20Poly1305 => Ok(Self::ChaCha20(Box::new(
                ChaCha20Poly1305::new_from_slice(subkey.as_bytes())
                    .map_err(|_| Ss2022Error::InvalidConfig("invalid ChaCha20 key".into()))?,
            ))),
        }
    }

    pub(crate) fn seal_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<()> {
        let n = GenericArray::from_slice(nonce);
        match self {
            Self::Aes128(c) => c.encrypt_in_place(n, b"", buf),
            Self::Aes256(c) => c.encrypt_in_place(n, b"", buf),
            Self::ChaCha20(c) => c.encrypt_in_place(n, b"", buf),
        }
        .map_err(|_| Ss2022Error::AuthFailed)
    }

    pub(crate) fn open_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<()> {
        if buf.len() < AEAD_TAG_LEN {
            return Err(Ss2022Error::AuthFailed);
        }
        let n = GenericArray::from_slice(nonce);
        match self {
            Self::Aes128(c) => c.decrypt_in_place(n, b"", buf),
            Self::Aes256(c) => c.decrypt_in_place(n, b"", buf),
            Self::ChaCha20(c) => c.decrypt_in_place(n, b"", buf),
        }
        .map_err(|_| Ss2022Error::AuthFailed)
    }
}

/// 12-byte little-endian counter nonce used by SIP022 TCP streams.
pub(crate) struct CounterNonce {
    counter: u64,
    exhausted: bool,
}

impl CounterNonce {
    pub(crate) fn new() -> Self {
        Self {
            counter: 0,
            exhausted: false,
        }
    }

    pub(crate) fn next(&mut self) -> Result<[u8; 12]> {
        if self.exhausted {
            return Err(Ss2022Error::Protocol(
                "TCP AEAD nonce counter exhausted".into(),
            ));
        }
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        if let Some(next) = self.counter.checked_add(1) {
            self.counter = next;
        } else {
            self.exhausted = true;
        }
        Ok(nonce)
    }
}

pub(crate) fn xchacha_seal_in_place(
    key: &RawKey,
    nonce: &[u8; 24],
    buf: &mut Vec<u8>,
) -> Result<()> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| Ss2022Error::InvalidConfig("invalid XChaCha20 key".into()))?;
    cipher
        .encrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
        .map_err(|_| Ss2022Error::AuthFailed)
}

pub(crate) fn xchacha_open_in_place(
    key: &RawKey,
    nonce: &[u8; 24],
    buf: &mut Vec<u8>,
) -> Result<()> {
    if buf.len() < AEAD_TAG_LEN {
        return Err(Ss2022Error::AuthFailed);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| Ss2022Error::InvalidConfig("invalid XChaCha20 key".into()))?;
    cipher
        .decrypt_in_place(GenericArray::from_slice(nonce), b"", buf)
        .map_err(|_| Ss2022Error::AuthFailed)
}

pub(crate) fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn validate_timestamp(ts: u64) -> Result<()> {
    let now = unix_timestamp_secs();
    if now.abs_diff(ts) > MAX_TIMESTAMP_DIFF_SECS {
        return Err(Ss2022Error::AuthFailed);
    }
    Ok(())
}
