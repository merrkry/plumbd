//! SIP022/SIP023 cryptographic primitives: BLAKE3 key derivation, AES-ECB
//! single-block operations, 12-byte LE counter AEAD, and XChaCha20-Poly1305.

use crate::{AEAD_TAG_LEN, CipherMethod, MAX_TIMESTAMP_DIFF_SECS, ProtoError, RawKey, Result};
use aes::{
    Aes128, Aes256,
    cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
};
use chacha20poly1305::{AeadInOut, XChaCha20Poly1305};
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

fn derive_subkey(context: &str, method: CipherMethod, key: &RawKey, salt: &[u8]) -> RawKey {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(key.as_bytes());
    hasher.update(salt);
    let derived = hasher.finalize();
    let len = method.key_len();
    RawKey::from_slice(method, &derived.as_bytes()[..len]).unwrap_or_else(|_| unreachable!())
}

pub(crate) fn derive_session_subkey(method: CipherMethod, key: &RawKey, salt: &[u8]) -> RawKey {
    derive_subkey(SESSION_SUBKEY_CONTEXT, method, key, salt)
}

pub(crate) fn derive_identity_subkey(method: CipherMethod, ipsk: &RawKey, salt: &[u8]) -> RawKey {
    derive_subkey(IDENTITY_SUBKEY_CONTEXT, method, ipsk, salt)
}

pub(crate) fn user_key_hash(key: &RawKey) -> [u8; 16] {
    let digest = blake3::hash(key.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

fn aes_ecb_block(
    method: CipherMethod,
    key: &RawKey,
    block: [u8; 16],
    encrypt: bool,
) -> Result<[u8; 16]> {
    let mut arr = Array::from(block);
    match method {
        CipherMethod::Aes128Gcm => {
            let cipher = Aes128::new_from_slice(key.as_bytes())
                .map_err(|_| ProtoError::InvalidConfig("invalid AES-128 key".into()))?;
            if encrypt {
                cipher.encrypt_block(&mut arr);
            } else {
                cipher.decrypt_block(&mut arr);
            }
        }
        CipherMethod::Aes256Gcm => {
            let cipher = Aes256::new_from_slice(key.as_bytes())
                .map_err(|_| ProtoError::InvalidConfig("invalid AES-256 key".into()))?;
            if encrypt {
                cipher.encrypt_block(&mut arr);
            } else {
                cipher.decrypt_block(&mut arr);
            }
        }
        CipherMethod::ChaCha20Poly1305 => {
            return Err(ProtoError::Protocol(
                "AES-ECB is not valid for ChaCha20-Poly1305".into(),
            ));
        }
    }
    Ok(arr.into())
}

pub(crate) fn aes_ecb_encrypt_block(
    method: CipherMethod,
    key: &RawKey,
    block: [u8; 16],
) -> Result<[u8; 16]> {
    aes_ecb_block(method, key, block, true)
}

pub(crate) fn aes_ecb_decrypt_block(
    method: CipherMethod,
    key: &RawKey,
    block: [u8; 16],
) -> Result<[u8; 16]> {
    aes_ecb_block(method, key, block, false)
}

pub(crate) struct StreamAead(LessSafeKey);

impl StreamAead {
    pub(crate) fn new(method: CipherMethod, subkey: &RawKey) -> Result<Self> {
        let alg = match method {
            CipherMethod::Aes128Gcm => &AES_128_GCM,
            CipherMethod::Aes256Gcm => &AES_256_GCM,
            CipherMethod::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        };
        let key = UnboundKey::new(alg, subkey.as_bytes())
            .map_err(|_| ProtoError::InvalidConfig(format!("invalid {} key", method.as_str())))?;
        Ok(Self(LessSafeKey::new(key)))
    }

    pub(crate) fn seal_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<()> {
        self.0
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::empty(), buf)
            .map_err(|_| ProtoError::AuthFailed)
    }

    /// Append `plaintext` into `dst` and encrypt it in place with a trailing AEAD tag.
    pub(crate) fn seal_into(
        &self,
        nonce: &[u8; 12],
        plaintext: &[u8],
        dst: &mut Vec<u8>,
    ) -> Result<()> {
        let start = dst.len();
        dst.reserve(plaintext.len() + AEAD_TAG_LEN);
        dst.extend_from_slice(plaintext);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut dst[start..],
            )
            .map_err(|_| ProtoError::AuthFailed)?;
        dst.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub(crate) fn open_in_place<'a>(
        &self,
        nonce: &[u8; 12],
        buf: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        if buf.len() < AEAD_TAG_LEN {
            return Err(ProtoError::AuthFailed);
        }
        self.0
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), buf)
            .map(|plain| &*plain)
            .map_err(|_| ProtoError::AuthFailed)
    }

    pub(crate) fn open_vec_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<()> {
        let plain_len = self.open_in_place(nonce, buf)?.len();
        buf.truncate(plain_len);
        Ok(())
    }
}

/// 12-byte little-endian counter nonce used by SIP022 TCP streams.
pub(crate) struct CounterNonce(Option<u64>);

impl CounterNonce {
    pub(crate) fn new() -> Self {
        Self(Some(0))
    }

    pub(crate) fn next(&mut self) -> Result<[u8; 12]> {
        let counter = self
            .0
            .ok_or_else(|| ProtoError::Protocol("TCP AEAD nonce counter exhausted".into()))?;
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&counter.to_le_bytes());
        self.0 = counter.checked_add(1);
        Ok(nonce)
    }
}

pub(crate) fn xchacha_seal_in_place(
    key: &RawKey,
    nonce: &[u8; 24],
    buf: &mut Vec<u8>,
) -> Result<()> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| ProtoError::InvalidConfig("invalid XChaCha20 key".into()))?;
    cipher
        .encrypt_in_place(nonce.into(), b"", buf)
        .map_err(|_| ProtoError::AuthFailed)
}

pub(crate) fn xchacha_open_in_place(
    key: &RawKey,
    nonce: &[u8; 24],
    buf: &mut Vec<u8>,
) -> Result<()> {
    if buf.len() < AEAD_TAG_LEN {
        return Err(ProtoError::AuthFailed);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| ProtoError::InvalidConfig("invalid XChaCha20 key".into()))?;
    cipher
        .decrypt_in_place(nonce.into(), b"", buf)
        .map_err(|_| ProtoError::AuthFailed)
}

pub(crate) fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn validate_timestamp(ts: u64) -> Result<()> {
    let now = unix_timestamp_secs();
    if now.abs_diff(ts) > MAX_TIMESTAMP_DIFF_SECS {
        return Err(ProtoError::AuthFailed);
    }
    Ok(())
}
