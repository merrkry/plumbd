//! ML-KEM-768 + X25519 forward-secret handshake, authenticated by the
//! configured static key. Xray uses different key contexts in each direction.
#[cfg(feature = "outbound")]
mod client;
mod record;
#[cfg(feature = "outbound")]
pub use client::Client;
#[cfg(feature = "inbound")]
mod server;
use aes::cipher::StreamCipher;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ml_kem::{
    Decapsulate, Encapsulate, KeyExport,
    ml_kem_768::{Ciphertext, EncapsulationKey},
};
use plumbd_core::BoxStream;
use plumbd_proto::{ProtoError, Result};
use record::Cipher;
use ring::aead;
#[cfg(feature = "inbound")]
pub use server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    XorPub,
    Random,
}

fn invalid() -> ProtoError {
    ProtoError::InvalidConfig("unsupported VLESS Encryption profile or key".into())
}
fn parse(value: &str) -> Result<(Mode, &str, Zeroizing<Vec<u8>>)> {
    let mut parts = value.split('.');
    if parts.next() != Some("mlkem768x25519plus") {
        return Err(invalid());
    }
    let mode = match parts.next() {
        Some("native") => Mode::Native,
        Some("xorpub") => Mode::XorPub,
        Some("random") => Mode::Random,
        _ => return Err(invalid()),
    };
    let ttl = parts.next().ok_or_else(invalid)?;
    let key = URL_SAFE_NO_PAD
        .decode(parts.next().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok((mode, ttl, Zeroizing::new(key)))
}

fn checked(secret: SharedSecret) -> Result<Zeroizing<[u8; 32]>> {
    if !secret.was_contributory() {
        return Err(ProtoError::AuthFailed);
    }
    Ok(Zeroizing::new(secret.to_bytes()))
}

fn ephemeral(peer: &[u8]) -> Result<(PublicKey, Zeroizing<[u8; 32]>)> {
    let peer: [u8; 32] = peer.try_into().map_err(|_| ProtoError::AuthFailed)?;
    let secret = EphemeralSecret::random();
    Ok((
        PublicKey::from(&secret),
        checked(secret.diffie_hellman(&PublicKey::from(peer)))?,
    ))
}

fn public(bytes: &[u8]) -> Result<EncapsulationKey> {
    EncapsulationKey::new(bytes.try_into().map_err(|_| invalid())?).map_err(|_| invalid())
}

fn combine(kem: &[u8], dh: &[u8], nfs: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(Vec::with_capacity(96));
    key.extend_from_slice(kem);
    key.extend_from_slice(dh);
    key.extend_from_slice(nfs);
    key
}

type Ticket = [u8; 16];

fn resumed_key(pfs: &[u8], secret: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    debug_assert_eq!(pfs.len(), 64);
    combine(pfs, &[], secret)
}

fn pad(cipher: &mut Cipher, hello: &mut Vec<u8>) -> Result<()> {
    let len: u16 = rand::random_range(93..=1093);
    hello.extend(cipher.seal(&len.to_be_bytes(), &[])?);
    hello.extend(cipher.seal(&vec![0; usize::from(len) - 16], &[])?);
    Ok(())
}

async fn read(io: &mut BoxStream, n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0; n];
    io.read_exact(&mut buf).await?;
    Ok(buf)
}
async fn unpad(cipher: &mut Cipher, io: &mut BoxStream) -> Result<()> {
    let mut length = read(io, 18).await?;
    let len = cipher.open(&mut length, &[])?;
    let mut padding = read(io, usize::from(u16::from_be_bytes([len[0], len[1]]))).await?;
    cipher.open(&mut padding, &[])?;
    Ok(())
}
