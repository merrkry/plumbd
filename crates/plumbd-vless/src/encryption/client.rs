use super::*;
use ml_kem::{Kem, MlKem768};

use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

#[derive(Clone)]
struct Session {
    ticket: Ticket,
    pfs: Zeroizing<Vec<u8>>,
    expires: Instant,
}

type Cache = Arc<Mutex<Option<Session>>>;

// If the peer forgot the ticket, use a full handshake on the next dial.
// Never retry potentially non-idempotent early data.
pub(super) struct Attempt {
    cache: Cache,
    ticket: Ticket,
    pub authenticated: bool,
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.authenticated {
            self.cache.lock().take_if(|s| s.ticket == self.ticket);
        }
    }
}

enum Key {
    Dh([u8; 32]),
    Kem(Box<EncapsulationKey>),
}

pub struct Client {
    mode: Mode,
    key: Key,
    cache: Option<Cache>,
}

impl Client {
    pub fn new(config: &str) -> Result<Option<Self>> {
        if config == "none" {
            return Ok(None);
        }
        let (mode, rtt, key) = parse(config)?;
        let cache = match rtt {
            "1rtt" => None,
            "0rtt" => Some(Cache::default()),
            _ => return Err(invalid()),
        };
        let key = if let Ok(bytes) = key.as_slice().try_into() {
            Key::Dh(bytes)
        } else {
            Key::Kem(Box::new(public(&key)?))
        };
        Ok(Some(Self { mode, key, cache }))
    }

    pub async fn connect(&self, mut io: BoxStream) -> Result<BoxStream> {
        let iv: [u8; 16] = rand::random();
        let (mut relay, secret, pk) = match &self.key {
            Key::Dh(key) => {
                let (pk, secret) = ephemeral(key)?;
                (pk.as_bytes().to_vec(), secret, key.to_vec())
            }
            Key::Kem(key) => {
                let (ct, secret) = key.encapsulate();
                (
                    ct.to_vec(),
                    Zeroizing::new(secret.into()),
                    key.to_bytes().to_vec(),
                )
            }
        };
        if self.mode != Mode::Native {
            record::mask(&pk, &iv).apply_keystream(&mut relay);
        }
        let mut hello = iv.to_vec();
        hello.extend(relay);
        let mut initial = Cipher::new(&iv, secret.as_ref(), &aead::AES_256_GCM)?;
        let session = self.cache.as_ref().and_then(|cache| {
            let mut slot = cache.lock();
            slot.take_if(|s| s.expires <= Instant::now());
            slot.clone().map(|session| (cache.clone(), session))
        });
        if let Some((cache, session)) = session {
            let key = resumed_key(&session.pfs, &secret);
            hello.extend(initial.seal(&32u16.to_be_bytes(), &[])?);
            let ticket = initial.seal(&session.ticket, &[])?;
            let mut send = Cipher::new(&ticket, &key, &aead::AES_256_GCM)?;
            let masked = self.mode == Mode::Random;
            if masked {
                send.mask_header(&key, &iv);
            }
            hello.extend(ticket);
            io.write_all(&hello).await?;
            let attempt = Attempt {
                cache,
                ticket: session.ticket,
                authenticated: false,
            };
            return Ok(record::resume(io, send, key, masked, attempt));
        }
        let (dk, ek) = MlKem768::generate_keypair();
        let dh = EphemeralSecret::random();
        let mut client = ek.to_bytes().to_vec();
        client.extend(PublicKey::from(&dh).as_bytes());
        hello.extend(initial.seal(&1232u16.to_be_bytes(), &[])?);
        hello.extend(initial.seal(&client, &[])?);
        pad(&mut initial, &mut hello)?;
        io.write_all(&hello).await?;
        io.flush().await?;

        let mut exchange = read(&mut io, 1136).await?;
        let server = initial.open_exchange(&mut exchange)?;
        let (ct, pk) = server.split_at(1088);
        let kem = dk.decapsulate(<&Ciphertext>::try_from(ct).map_err(|_| ProtoError::AuthFailed)?);
        let pk: [u8; 32] = pk.try_into().map_err(|_| ProtoError::AuthFailed)?;
        let shared = checked(dh.diffie_hellman(&PublicKey::from(pk)))?;
        let key = combine(&kem, shared.as_ref(), secret.as_ref());
        let mut send = Cipher::new(&client, &key, &aead::AES_256_GCM)?;
        let mut recv = Cipher::new(server, &key, &aead::AES_256_GCM)?;
        let mut ticket = read(&mut io, 32).await?;
        let ticket: Ticket = (&*recv.open(&mut ticket, &[])?)
            .try_into()
            .map_err(|_| ProtoError::AuthFailed)?;
        unpad(&mut recv, &mut io).await?;
        if self.mode == Mode::Random {
            send.mask_header(&key, &iv);
            recv.mask_header(&key, &ticket);
        }
        let seconds = u16::from_be_bytes([ticket[0], ticket[1]]);
        if let Some(cache) = &self.cache
            && seconds > 0
        {
            *cache.lock() = Some(Session {
                ticket,
                pfs: Zeroizing::new(key[..64].to_vec()),
                expires: Instant::now() + Duration::from_secs(seconds.into()),
            });
        }
        Ok(record::wrap(io, send, recv))
    }
}
