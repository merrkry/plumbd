//! RFC 1928 section 5 address wire codec (shared by SOCKS5 and Shadowsocks).

use crate::{ProtoError, Result};
use plumbd_core::Endpoint;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// Wire tag numbering for `[ATYP, addr, port]` encodings (SOCKS5 and SagerNet UoT).
#[derive(Clone, Copy)]
pub(crate) struct AddrTags {
    pub ipv4: u8,
    pub ipv6: u8,
    pub domain: u8,
}

impl AddrTags {
    pub const SOCKS5: Self = Self {
        ipv4: ATYP_IPV4,
        ipv6: ATYP_IPV6,
        domain: ATYP_DOMAIN,
    };
}

pub fn encoded_len(endpoint: &Endpoint) -> Result<usize> {
    match endpoint {
        Endpoint::Ip(SocketAddr::V4(_)) => Ok(1 + 4 + 2),
        Endpoint::Ip(SocketAddr::V6(_)) => Ok(1 + 16 + 2),
        Endpoint::Domain { host, .. } => {
            if host.is_empty() || host.len() > 255 {
                return Err(ProtoError::Protocol(format!(
                    "SOCKS5 domain length out of range: {}",
                    host.len()
                )));
            }
            Ok(1 + 1 + host.len() + 2)
        }
    }
}

pub fn encode(endpoint: &Endpoint, out: &mut Vec<u8>) -> Result<()> {
    encode_with_tags(endpoint, AddrTags::SOCKS5, out)
}

pub(crate) fn encode_with_tags(
    endpoint: &Endpoint,
    tags: AddrTags,
    out: &mut Vec<u8>,
) -> Result<()> {
    let _ = encoded_len(endpoint)?;
    match endpoint {
        Endpoint::Ip(SocketAddr::V4(v4)) => {
            out.push(tags.ipv4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Endpoint::Ip(SocketAddr::V6(v6)) => {
            out.push(tags.ipv6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        Endpoint::Domain { host, port } => {
            out.push(tags.domain);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Decode an RFC 1928 address from `buf`, returning `(endpoint, bytes_consumed)`.
pub fn decode(buf: &[u8]) -> Result<(Endpoint, usize)> {
    let Some(&atyp) = buf.first() else {
        return Err(ProtoError::Protocol("truncated address type".into()));
    };
    match atyp {
        ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(ProtoError::Protocol("truncated IPv4 address".into()));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Endpoint::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(ProtoError::Protocol("truncated IPv6 address".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Endpoint::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(ProtoError::Protocol("truncated domain length".into()));
            }
            let len = usize::from(buf[1]);
            if len == 0 {
                return Err(ProtoError::Protocol("empty SOCKS5 domain".into()));
            }
            if buf.len() < 2 + len + 2 {
                return Err(ProtoError::Protocol("truncated domain address".into()));
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| ProtoError::Protocol("non-UTF-8 SOCKS5 domain".into()))?;
            if !crate::authority::is_valid_hostname(host) {
                return Err(ProtoError::Protocol("invalid SOCKS5 domain name".into()));
            }
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((
                Endpoint::Domain {
                    host: host.to_owned(),
                    port,
                },
                2 + len + 2,
            ))
        }
        other => Err(ProtoError::Protocol(format!(
            "unsupported address type {other:#x}"
        ))),
    }
}

/// Read an RFC 1928 address asynchronously from `reader`.
pub async fn read<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Endpoint> {
    read_with_tags(reader, AddrTags::SOCKS5).await
}

pub(crate) async fn read_with_tags<R: AsyncRead + Unpin>(
    reader: &mut R,
    tags: AddrTags,
) -> Result<Endpoint> {
    let atyp = reader.read_u8().await?;
    if atyp == tags.ipv4 {
        let mut buf = [0u8; 6];
        reader.read_exact(&mut buf).await?;
        let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
        let port = u16::from_be_bytes([buf[4], buf[5]]);
        Ok(Endpoint::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
    } else if atyp == tags.ipv6 {
        let mut buf = [0u8; 18];
        reader.read_exact(&mut buf).await?;
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&buf[..16]);
        let ip = Ipv6Addr::from(octets);
        let port = u16::from_be_bytes([buf[16], buf[17]]);
        Ok(Endpoint::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
    } else if atyp == tags.domain {
        let len = usize::from(reader.read_u8().await?);
        if len == 0 {
            return Err(ProtoError::Protocol("empty domain address".into()));
        }
        let mut buf = [0u8; 257];
        reader.read_exact(&mut buf[..len + 2]).await?;
        let host = std::str::from_utf8(&buf[..len])
            .map_err(|_| ProtoError::Protocol("non-UTF-8 domain address".into()))?;
        if !crate::authority::is_valid_hostname(host) {
            return Err(ProtoError::Protocol("invalid domain name".into()));
        }
        let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
        Ok(Endpoint::Domain {
            host: host.to_owned(),
            port,
        })
    } else {
        Err(ProtoError::Protocol(format!(
            "unsupported address type {atyp:#x}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trips_all_address_types() {
        let cases = [
            Endpoint::Ip("198.51.100.10:8080".parse().unwrap()),
            Endpoint::Ip("[2001:db8::42]:443".parse().unwrap()),
            Endpoint::Domain {
                host: "example.org".into(),
                port: 53,
            },
        ];
        for endpoint in cases {
            let mut wire = Vec::new();
            encode(&endpoint, &mut wire).unwrap();
            assert_eq!(wire.len(), encoded_len(&endpoint).unwrap());
            let (decoded, consumed) = decode(&wire).unwrap();
            assert_eq!(decoded, endpoint);
            assert_eq!(consumed, wire.len());
            let mut slice: &[u8] = &wire;
            let async_decoded = read(&mut slice).await.unwrap();
            assert_eq!(async_decoded, endpoint);
            assert!(slice.is_empty());
        }
        assert!(decode(&[]).is_err());
        assert!(decode(&[ATYP_DOMAIN, 0, 0, 80]).is_err());
        assert!(decode(&[0x09, 0, 0, 0]).is_err());

        // Reject CRLF / whitespace / authority injection in SOCKS5 ATYP=DOMAIN.
        for bad in [
            "evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
            "bad host.example",
            "user@example.com",
            "host:443",
        ] {
            let mut raw = Vec::new();
            raw.push(ATYP_DOMAIN);
            raw.push(bad.len() as u8);
            raw.extend_from_slice(bad.as_bytes());
            raw.extend_from_slice(&443u16.to_be_bytes());
            assert!(decode(&raw).is_err(), "decode must reject '{bad}'");
            let mut slice: &[u8] = &raw;
            assert!(read(&mut slice).await.is_err(), "read must reject '{bad}'");
        }
    }
}
