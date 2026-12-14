use super::*;
use ml_kem::ml_kem_768::DecapsulationKey;
use parking_lot::Mutex;
use plumbd_core::ExpiringTable;
use std::{collections::HashSet, time::Duration};
use tokio::time::Instant;
use x25519_dalek::StaticSecret;

const MAX_TICKETS: usize = 512;
const MAX_USES: usize = 1024;
struct Session {
    pfs: Zeroizing<Vec<u8>>,
    used: HashSet<[u8; 32]>,
}
struct Tickets {
    ttl: std::ops::RangeInclusive<u16>,
    sessions: Mutex<ExpiringTable<Ticket, Session>>,
}
impl Tickets {
    fn new(value: &str) -> Result<Self> {
        let value = value.strip_suffix('s').unwrap_or(value);
        let parse_seconds = |s: &str| s.parse::<u16>().map_err(|_| invalid());
        let ttl = if let Some((from, to)) = value.split_once('-') {
            let (from, to) = (parse_seconds(from)?, parse_seconds(to)?);
            if from > to {
                return Err(invalid());
            }
            from..=to
        } else {
            let max = parse_seconds(value)?;
            max / 2..=max
        };
        Ok(Self {
            ttl,
            sessions: Mutex::default(),
        })
    }

    fn issue(&self, key: &[u8]) -> Ticket {
        let seconds = rand::random_range(self.ttl.clone());
        let mut ticket: Ticket = rand::random();
        ticket[..2].copy_from_slice(&seconds.to_be_bytes());
        if seconds > 0 {
            let mut sessions = self.sessions.lock();
            let now = Instant::now();
            sessions.evict_expired(now);
            if sessions.len() >= MAX_TICKETS {
                sessions.evict_oldest();
            }
            sessions.insert(
                ticket,
                Session {
                    pfs: Zeroizing::new(key[..64].to_vec()),
                    used: HashSet::new(),
                },
                now + Duration::from_secs(seconds.into()),
            );
        }
        ticket
    }
    fn claim(&self, ticket: &Ticket, secret: &[u8; 32]) -> Option<Zeroizing<Vec<u8>>> {
        let mut sessions = self.sessions.lock();
        sessions.evict_expired(Instant::now());
        let session = sessions.get_mut(ticket)?;
        // Retire the entire ticket at capacity. Evicting individual keys
        // would make previously accepted early data replayable.
        if session.used.len() >= MAX_USES {
            sessions.remove(ticket);
            return None;
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, secret);
        if !session.used.insert(digest.as_ref().try_into().ok()?) {
            return None;
        }
        Some(resumed_key(&session.pfs, secret))
    }
}
enum Key {
    Dh(StaticSecret),
    Kem(Box<DecapsulationKey>),
}
pub struct Server {
    mode: Mode,
    key: Key,
    public: Vec<u8>,
    tickets: Tickets,
}

impl Server {
    pub fn new(config: &str) -> Result<Option<Self>> {
        if config == "none" {
            return Ok(None);
        }
        let (mode, ttl, key) = parse(config)?;
        let tickets = Tickets::new(ttl)?;
        let (key, public) = if let Ok(bytes) = <[u8; 32]>::try_from(key.as_slice()) {
            let key = StaticSecret::from(bytes);
            let public = PublicKey::from(&key).as_bytes().to_vec();
            (Key::Dh(key), public)
        } else {
            let key =
                DecapsulationKey::from_seed(key.as_slice().try_into().map_err(|_| invalid())?);
            let public = key.encapsulation_key().to_bytes().to_vec();
            (Key::Kem(Box::new(key)), public)
        };
        Ok(Some(Self {
            mode,
            key,
            public,
            tickets,
        }))
    }
    pub async fn accept(&self, mut io: BoxStream) -> Result<BoxStream> {
        let mut iv = [0; 16];
        io.read_exact(&mut iv).await?;
        let mut relay = read(
            &mut io,
            match self.key {
                Key::Dh(_) => 32,
                Key::Kem(_) => 1088,
            },
        )
        .await?;
        if self.mode != Mode::Native {
            record::mask(&self.public, &iv).apply_keystream(&mut relay);
        }
        let secret = match &self.key {
            Key::Dh(key) => {
                if relay[31] & 128 != 0 {
                    return Err(ProtoError::AuthFailed);
                }
                let bytes: [u8; 32] = relay
                    .as_slice()
                    .try_into()
                    .map_err(|_| ProtoError::AuthFailed)?;
                checked(key.diffie_hellman(&PublicKey::from(bytes)))?
            }
            Key::Kem(key) => {
                let ct = <&Ciphertext>::try_from(relay.as_slice())
                    .map_err(|_| ProtoError::AuthFailed)?;
                Zeroizing::new(key.decapsulate(ct).into())
            }
        };
        let length = read(&mut io, 18).await?;
        let (mut initial, algorithm, len) = [&aead::AES_256_GCM, &aead::CHACHA20_POLY1305]
            .into_iter()
            .find_map(|algorithm| {
                let mut cipher = Cipher::new(&iv, secret.as_ref(), algorithm).ok()?;
                let mut buf = length.clone();
                let len = cipher.open(&mut buf, &[]).ok()?;
                Some((cipher, algorithm, u16::from_be_bytes([len[0], len[1]])))
            })
            .ok_or(ProtoError::AuthFailed)?;
        if len == 32 && *self.tickets.ttl.end() > 0 {
            let encrypted = read(&mut io, 32).await?;
            let mut buf = encrypted.clone();
            let ticket: Ticket = (&*initial.open(&mut buf, &[])?)
                .try_into()
                .map_err(|_| ProtoError::AuthFailed)?;
            let Some(key) = self.tickets.claim(&ticket, &secret) else {
                // Xray invalidates stale tickets on a malformed first record.
                let mut reject: [u8; 21] = rand::random();
                reject[16] = 0;
                io.write_all(&reject).await?;
                io.flush().await?;
                return Err(ProtoError::AuthFailed);
            };
            let random: [u8; 16] = rand::random();
            let mut send = Cipher::new(&random, &key, algorithm)?;
            let mut recv = Cipher::new(&encrypted, &key, algorithm)?;
            if self.mode == Mode::Random {
                send.mask_header(&key, &random);
                recv.mask_header(&key, &iv);
            }
            io.write_all(&random).await?;
            io.flush().await?;
            return Ok(record::wrap(io, send, recv));
        }
        if len != 1232 {
            return Err(ProtoError::AuthFailed);
        }
        let mut exchange = read(&mut io, len.into()).await?;
        let client = initial.open(&mut exchange, &[])?;
        let (ek, pk) = client.split_at(1184);
        let (ct, kem) = public(ek)?.encapsulate();
        let (dh, shared) = ephemeral(pk)?;
        let key = combine(&kem, shared.as_ref(), secret.as_ref());
        let mut hello = ct.to_vec();
        hello.extend(dh.as_bytes());
        let mut send = Cipher::new(&hello, &key, algorithm)?;
        let mut recv = Cipher::new(client, &key, algorithm)?;
        initial.seal_exchange(&mut hello)?;
        let ticket = self.tickets.issue(&key);
        hello.extend(send.seal(&ticket, &[])?);
        pad(&mut send, &mut hello)?;
        io.write_all(&hello).await?;
        io.flush().await?;
        unpad(&mut initial, &mut io).await?;
        if self.mode == Mode::Random {
            send.mask_header(&key, &ticket);
            recv.mask_header(&key, &iv);
        }
        Ok(record::wrap(io, send, recv))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ticket_lifetime_is_bounded_by_the_wire_field() -> Result<()> {
        assert_eq!(Tickets::new("0s")?.ttl, 0..=0);
        assert_eq!(Tickets::new("600s")?.ttl, 300..=600);
        assert_eq!(Tickets::new("30-90s")?.ttl, 30..=90);
        assert!(Tickets::new("90-30s").is_err());
        assert!(Tickets::new("65536s").is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn ticket_expires_even_when_regularly_used() {
        let tickets = Tickets {
            ttl: 60..=60,
            sessions: Mutex::default(),
        };
        let ticket = tickets.issue(&[1; 96]);
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(tickets.claim(&ticket, &[2; 32]).is_some());
        assert!(tickets.claim(&ticket, &[2; 32]).is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(tickets.claim(&ticket, &[3; 32]).is_none());
    }
}
