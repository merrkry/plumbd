//! Xray Single XUDP. One UDP association occupies session zero on a
//! dedicated Mux.Cool stream. A Global ID can transfer its UDP routes to a
//! replacement stream within the same authenticated server scope.
mod sessions;
use super::{Association, DatagramCodec, Uot, UotServer, read_payload};
use crate::{ProtoError, Result, authority};
use bytes::Bytes;
use plumbd_core::{BoxStream, Context, DomainEndpoint, Endpoint, TcpDialer};
use ring::{hmac, rand::SystemRandom};
pub use sessions::XudpServer;
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{LazyLock, OnceLock},
};
use tokio::io::{AsyncRead, AsyncReadExt};

const HOST: &str = "v1.mux.cool";
const PORT: u16 = 666;
const MAX_METADATA: usize = 512;
// Xray's mux.PacketReader rejects packets larger than common/buf.Size.
const MAX_PACKET: usize = 8192;
const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEP_ALIVE: u8 = 4;
const DATA: u8 = 1;
const UDP: u8 = 2;
const IPV4: u8 = 1;
const DOMAIN: u8 = 2;
const IPV6: u8 = 3;

/// Single XUDP via a proxy that forwards the Mux.Cool reserved destination.
/// Empty datagrams and packets above Xray's 8192-byte limit are dropped.
#[derive(Clone, Copy, Debug)]
pub struct Xudp;

enum Role {
    Client(Option<NonZeroU64>),
    Server,
}

pub struct XudpCodec {
    role: Role,
    // Both halves need the first sender's address for addressless Keep frames.
    initial: OnceLock<(Endpoint, Option<NonZeroU64>)>,
}

fn global_id(identity: u64) -> Result<NonZeroU64> {
    // Keep local identifiers private. Xray treats an all-zero ID as absent.
    static KEY: LazyLock<std::result::Result<hmac::Key, ring::error::Unspecified>> =
        LazyLock::new(|| hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()));
    let key = KEY
        .as_ref()
        .map_err(|_| ProtoError::Io(std::io::Error::other("XUDP key generation failed")))?;
    let tag = hmac::sign(key, &identity.to_be_bytes());
    let bytes = tag.as_ref().first_chunk::<8>().ok_or_else(invalid)?;
    Ok(NonZeroU64::new(u64::from_be_bytes(*bytes)).unwrap_or(NonZeroU64::MIN))
}

impl<D: TcpDialer<DomainEndpoint>> Uot<D> for Xudp {
    type Codec = XudpCodec;

    async fn open(
        &self,
        dialer: &D,
        ctx: &Context,
        _: &Endpoint,
        association: Association,
    ) -> Result<(BoxStream, XudpCodec)> {
        let id = match association {
            Association::Private => None,
            Association::Shared(identity) => Some(global_id(identity)?),
        };
        let conn = dialer
            .dial_tcp(ctx, &DomainEndpoint::new(HOST, PORT))
            .await?;
        Ok((
            conn.into_datapath(ctx).await?,
            XudpCodec {
                role: Role::Client(id),
                initial: OnceLock::new(),
            },
        ))
    }
}

fn invalid() -> ProtoError {
    ProtoError::Protocol("invalid Single XUDP frame".into())
}

impl DatagramCodec for XudpCodec {
    fn encode_header(&self, peer: &Endpoint, len: u16, header: &mut Vec<u8>) -> Result<()> {
        if len == 0 || usize::from(len) > MAX_PACKET {
            return Err(invalid());
        }
        debug_assert!(header.is_empty());
        let new = self.initial.get().is_none();
        if new && matches!(self.role, Role::Server) {
            return Err(invalid());
        }
        let status = if new { NEW } else { KEEP };
        header.extend_from_slice(&[0, 0, 0, 0, status, DATA, UDP]);
        header.extend_from_slice(&peer.port().to_be_bytes());
        match peer {
            Endpoint::Ip(SocketAddr::V4(addr)) => {
                header.push(IPV4);
                header.extend_from_slice(&addr.ip().octets());
            }
            Endpoint::Ip(SocketAddr::V6(addr)) => {
                header.push(IPV6);
                header.extend_from_slice(&addr.ip().octets());
            }
            Endpoint::Domain { host, .. } => {
                if !authority::is_valid_hostname(host) {
                    return Err(invalid());
                }
                header.push(DOMAIN);
                header.push(u8::try_from(host.len()).map_err(|_| invalid())?);
                header.extend_from_slice(host.as_bytes());
            }
        }
        if new && let Role::Client(Some(id)) = self.role {
            header.extend_from_slice(&id.get().to_be_bytes());
        }
        let meta_len = header.len() - 2;
        debug_assert!(meta_len <= MAX_METADATA);
        header[..2].copy_from_slice(&(meta_len as u16).to_be_bytes());
        header.extend_from_slice(&len.to_be_bytes());
        if new {
            self.initial
                .set((peer.clone(), None))
                .map_err(|_| invalid())?;
        }
        Ok(())
    }

    async fn read_packet(
        &self,
        reader: &mut (impl AsyncRead + Unpin + Send),
    ) -> Result<Option<(Endpoint, Bytes)>> {
        let mut buf = [0; MAX_METADATA];
        loop {
            let len = usize::from(reader.read_u16().await?);
            let meta = buf.get_mut(..len).ok_or_else(invalid)?;
            reader.read_exact(meta).await?;
            let &[0, 0, status, flags, ref extra @ ..] = &*meta else {
                return Err(invalid());
            };
            // An error or an unknown option terminates this single session.
            if flags & !DATA != 0 {
                return Err(invalid());
            }
            let peer = match status {
                NEW if matches!(self.role, Role::Server) => {
                    let (peer, id) = parse_peer(extra, true)?;
                    if id.is_some() && flags != DATA {
                        return Err(invalid());
                    }
                    self.initial
                        .set((peer.clone(), id))
                        .map_err(|_| invalid())?;
                    Some(peer)
                }
                KEEP if self.initial.get().is_some() => {
                    if extra.iter().all(|b| *b == 0) {
                        self.initial.get().map(|(peer, _)| peer.clone())
                    } else {
                        Some(parse_peer(extra, false)?.0)
                    }
                }
                END | KEEP_ALIVE => None,
                _ => return Err(invalid()),
            };
            let payload = if flags & DATA != 0 {
                Some(read_payload(reader, MAX_PACKET).await?)
            } else {
                None
            };
            if status == NEW && payload.as_ref().is_some_and(Bytes::is_empty) {
                return Err(invalid());
            }
            if status == END {
                return Ok(None);
            }
            if let (Some(peer), Some(payload)) = (peer, payload)
                && !payload.is_empty()
            {
                return Ok(Some((peer, payload)));
            }
        }
    }
}

fn parse_peer(meta: &[u8], new: bool) -> Result<(Endpoint, Option<NonZeroU64>)> {
    let &[UDP, hi, lo, kind, ref addr @ ..] = meta else {
        return Err(invalid());
    };
    let port = u16::from_be_bytes([hi, lo]);
    let (peer, rest) = match kind {
        IPV4 => {
            let (ip, rest) = addr.split_first_chunk::<4>().ok_or_else(invalid)?;
            (Endpoint::Ip((*ip, port).into()), rest)
        }
        IPV6 => {
            let (ip, rest) = addr.split_first_chunk::<16>().ok_or_else(invalid)?;
            (Endpoint::Ip((*ip, port).into()), rest)
        }
        DOMAIN => {
            let (&len, addr) = addr.split_first().ok_or_else(invalid)?;
            let (host, rest) = addr.split_at_checked(len.into()).ok_or_else(invalid)?;
            let host = std::str::from_utf8(host).map_err(|_| invalid())?;
            if !authority::is_valid_hostname(host) {
                return Err(invalid());
            }
            (Endpoint::domain(host, port), rest)
        }
        _ => return Err(invalid()),
    };
    let id = match rest.try_into() {
        Ok(bytes) if new => NonZeroU64::new(u64::from_be_bytes(bytes)),
        _ if rest.iter().all(|b| *b == 0) => None,
        _ => return Err(invalid()),
    };
    Ok((peer, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> XudpCodec {
        XudpCodec {
            role: Role::Server,
            initial: OnceLock::new(),
        }
    }

    #[tokio::test]
    async fn global_id_and_control_frames_preserve_datagram_boundaries() {
        let codec = server();
        let mut wire = &[
            0, 4, 0, 0, 4, 1, 0, 1, 42, // KeepAlive with data
            0, 20, 0, 0, 1, 1, 2, 0, 53, 2, 3, b'a', b'.', b'b', 1, 2, 3, 4, 5, 6, 7, 8, 0, 1,
            b'q', 0, 4, 0, 0, 2, 0, // metadata only
            0, 24, 0, 0, 2, 1, 2, 1, 187, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
            b'v', 0, 4, 0, 0, 2, 1, 0, 1, b'r', 0, 4, 0, 0, 3, 1, 0, 1, 99,
        ][..];
        for (addr, payload) in [
            (Endpoint::domain("a.b", 53), b'q'),
            (Endpoint::Ip("[::1]:443".parse().unwrap()), b'v'),
            (Endpoint::domain("a.b", 53), b'r'),
        ] {
            let (peer, data) = codec.read_packet(&mut wire).await.unwrap().unwrap();
            assert_eq!(peer, addr);
            assert_eq!(data, [payload][..]);
        }
        assert!(codec.read_packet(&mut wire).await.unwrap().is_none());
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn rejects_malformed_and_non_udp_frames() {
        let cases: &[&[u8]] = &[
            &[2, 1], // over the metadata limit
            &[0, 3, 0, 0, 1],
            &[0, 4, 0, 1, 3, 0], // unrelated session
            &[0, 4, 0, 0, 2, 0], // Keep before New
            &[0, 4, 0, 0, 1, 0], // no target
            &[0, 4, 0, 0, 3, 2], // error
            &[0, 4, 0, 0, 9, 0],
            &[0, 12, 0, 0, 1, 0, 1, 0, 53, 1, 127, 0, 0, 1], // TCP
            &[0, 12, 0, 0, 1, 1, 2, 0, 53, 1, 127, 0, 0, 1, 32, 1], // oversized payload
            &[0, 12, 0, 0, 1, 1, 2, 0, 53, 1, 127, 0, 0, 1, 0, 2, 0], // truncated payload
        ];
        // The domain length exceeds the metadata. The next frame is not
        // part of the address, even when it is already buffered.
        let mut wire = &[0, 10, 0, 0, 1, 0, 2, 0, 53, 2, 2, b'a', 0, 4, 0, 0, 3, 0][..];
        assert!(server().read_packet(&mut wire).await.is_err());
        assert_eq!(wire, &[0, 4, 0, 0, 3, 0]);
        for &case in cases {
            let mut wire = case;
            assert!(server().read_packet(&mut wire).await.is_err(), "{case:?}");
        }
    }
}
