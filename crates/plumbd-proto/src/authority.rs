//! Strict `host:port` / `[ipv6]:port` authority parser and formatter.

use crate::{ProtoError, Result};
pub use plumbd_address::is_valid_hostname;
use plumbd_core::Endpoint;

/// Parse a strict host and port for a protocol request.
pub fn parse(raw: &str) -> Result<Endpoint> {
    raw.parse().map_err(ProtoError::Protocol)
}

/// Format an [`Endpoint`] as a `host:port` / `[ipv6]:port` authority.
pub fn format(endpoint: &Endpoint) -> String {
    endpoint.to_string()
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
