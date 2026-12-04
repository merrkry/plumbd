//! Strict `host:port` / `[ipv6]:port` authority parser and formatter.

use crate::{ProtoError, Result};
use plumbd_core::Endpoint;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Validate a DNS hostname (optional trailing dot, 1..=253 chars, labels 1..=63).
pub fn is_valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let is_edge = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let is_inner = |b: u8| is_edge(b) || b == b'-';
        if !is_edge(bytes[0]) || !is_edge(bytes[bytes.len() - 1]) {
            return false;
        }
        if !bytes.iter().copied().all(is_inner) {
            return false;
        }
    }
    true
}

/// Parse a strict `host:port` or `[ipv6]:port` authority (rejecting userinfo,
/// zone IDs, whitespace, control characters, and port 0).
pub fn parse(raw: &str) -> Result<Endpoint> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'@')
    {
        return Err(ProtoError::Protocol(format!("invalid authority '{raw}'")));
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let Some((ip_str, port_str)) = rest.split_once("]:") else {
            return Err(ProtoError::Protocol(format!(
                "invalid bracketed authority '{raw}'"
            )));
        };
        if ip_str.contains('%') {
            return Err(ProtoError::Protocol(format!(
                "zone identifier not allowed in authority '{raw}'"
            )));
        }
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| ProtoError::Protocol(format!("invalid IPv6 literal '{ip_str}'")))?;
        let port = parse_port(port_str, raw)?;
        return Ok(Endpoint::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
    }

    let Some((host, port_str)) = raw.rsplit_once(':') else {
        return Err(ProtoError::Protocol(format!(
            "authority missing port '{raw}'"
        )));
    };
    if host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(ProtoError::Protocol(format!(
            "unbracketed IPv6 or malformed host in '{raw}'"
        )));
    }
    let port = parse_port(port_str, raw)?;
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Endpoint::Ip(SocketAddr::new(IpAddr::V4(ip), port)));
    }
    if !is_valid_hostname(host) {
        return Err(ProtoError::Protocol(format!(
            "invalid hostname '{host}' in authority '{raw}'"
        )));
    }
    Ok(Endpoint::Domain {
        host: host.to_ascii_lowercase(),
        port,
    })
}

fn parse_port(port_str: &str, raw: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::Protocol(format!(
            "invalid port in authority '{raw}'"
        )));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| ProtoError::Protocol(format!("port out of range in '{raw}'")))?;
    if port == 0 {
        return Err(ProtoError::Protocol(format!(
            "port 0 not allowed in authority '{raw}'"
        )));
    }
    Ok(port)
}

/// Format an [`Endpoint`] as a `host:port` / `[ipv6]:port` authority.
pub fn format(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::Ip(addr) => addr.to_string(),
        Endpoint::Domain { host, port } => format!("{host}:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ipv6_and_domain_authorities_and_rejects_malformed() {
        assert_eq!(
            parse("127.0.0.1:443").unwrap(),
            Endpoint::Ip("127.0.0.1:443".parse().unwrap())
        );
        assert_eq!(
            parse("[2001:db8::1]:8443").unwrap(),
            Endpoint::Ip("[2001:db8::1]:8443".parse().unwrap())
        );
        assert_eq!(
            parse("Example.COM:80").unwrap(),
            Endpoint::Domain {
                host: "example.com".into(),
                port: 80
            }
        );
        assert_eq!(
            format(&Endpoint::Ip("[::1]:443".parse().unwrap())),
            "[::1]:443"
        );

        for bad in [
            "",
            "example.com",
            "example.com:0",
            "example.com:+80",
            "user@example.com:443",
            "::1:443",
            "[127.0.0.1]:443",
            "[fe80::1%eth0]:443",
            "-bad.example:443",
            "bad .example:443",
        ] {
            assert!(parse(bad).is_err(), "expected '{bad}' to be rejected");
        }
    }
}
