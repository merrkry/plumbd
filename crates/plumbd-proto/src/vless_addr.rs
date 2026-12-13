//! Port-first addresses used by VLESS and XUDP.
use crate::{ProtoError, Result, authority};
use plumbd_core::Endpoint;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt};

const IPV4: u8 = 1;
const DOMAIN: u8 = 2;
const IPV6: u8 = 3;

fn invalid() -> ProtoError {
    ProtoError::Protocol("invalid VLESS address".into())
}

pub fn encode(peer: &Endpoint, header: &mut Vec<u8>) -> Result<()> {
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
    Ok(())
}

pub fn decode(bytes: &[u8]) -> Result<(Endpoint, &[u8])> {
    let &[hi, lo, kind, ref addr @ ..] = bytes else {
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
    Ok((peer, rest))
}

pub async fn read(reader: &mut (impl AsyncRead + Unpin)) -> Result<Endpoint> {
    let mut buf = [0; 259];
    reader.read_exact(&mut buf[..3]).await?;
    let (offset, len) = match buf[2] {
        IPV4 => (3, 4),
        IPV6 => (3, 16),
        DOMAIN => {
            buf[3] = reader.read_u8().await?;
            (4, usize::from(buf[3]))
        }
        _ => return Err(invalid()),
    };
    reader.read_exact(&mut buf[offset..offset + len]).await?;
    Ok(decode(&buf[..offset + len])?.0)
}
