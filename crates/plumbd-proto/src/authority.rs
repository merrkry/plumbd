//! Strict `host:port` / `[ipv6]:port` authority parser, validator, and formatter.

use crate::{ProtoError, Result};
use plumbd_core::Endpoint;
pub use plumbd_core::is_valid_hostname;

/// Parse a strict host and port for a protocol request.
pub fn parse(raw: &str) -> Result<Endpoint> {
    raw.parse().map_err(ProtoError::Protocol)
}

/// Validate an [`Endpoint`] directly without formatting and re-parsing it.
pub fn validate(endpoint: &Endpoint) -> Result<()> {
    if endpoint.port() == 0 {
        return Err(ProtoError::Protocol(
            "port 0 not allowed in authority".into(),
        ));
    }
    match endpoint {
        Endpoint::Ip(std::net::SocketAddr::V6(addr)) if addr.scope_id() != 0 => {
            Err(ProtoError::Protocol(format!(
                "zone identifier not allowed in authority '{endpoint}'"
            )))
        }
        Endpoint::Ip(_) => Ok(()),
        Endpoint::Domain { host, .. } if !is_valid_hostname(host) => {
            Err(ProtoError::Protocol(format!("invalid hostname '{host}'")))
        }
        Endpoint::Domain { .. } => Ok(()),
    }
}

/// Format an [`Endpoint`] as a `host:port` / `[ipv6]:port` authority.
pub fn format(endpoint: &Endpoint) -> String {
    endpoint.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

    #[test]
    fn validate_matches_parse_including_scoped_ipv6() {
        let valid = [
            Endpoint::Ip("127.0.0.1:443".parse().unwrap()),
            Endpoint::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                443,
                0,
                0,
            ))),
            Endpoint::domain("example.com", 443),
        ];
        for endpoint in valid {
            assert!(validate(&endpoint).is_ok(), "{endpoint}");
            assert!(parse(&format(&endpoint)).is_ok(), "{endpoint}");
        }

        let invalid = [
            Endpoint::Ip("127.0.0.1:0".parse().unwrap()),
            Endpoint::Ip(SocketAddr::V6(SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                443,
                0,
                3,
            ))),
            Endpoint::domain("bad host", 443),
            Endpoint::domain("example.com", 0),
        ];
        for endpoint in invalid {
            assert!(validate(&endpoint).is_err(), "{endpoint}");
            assert!(parse(&format(&endpoint)).is_err(), "{endpoint}");
        }
    }
}
