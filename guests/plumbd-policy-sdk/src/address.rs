pub use crate::types::Endpoint;
use crate::types::{self, EngineError, HostAddr};
pub use plumbd_address::DomainEndpoint;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

impl From<std::net::AddrParseError> for EngineError {
    fn from(error: std::net::AddrParseError) -> Self {
        Self::InvalidConfig(error.to_string())
    }
}

impl From<ipnet::AddrParseError> for EngineError {
    fn from(error: ipnet::AddrParseError) -> Self {
        Self::InvalidConfig(error.to_string())
    }
}

pub(crate) fn ipv6_to_parts(ip: Ipv6Addr) -> (u64, u64) {
    let bits = ip.to_bits();
    ((bits >> 64) as u64, bits as u64)
}

pub(crate) fn ipv6_from_parts((hi, lo): (u64, u64)) -> Ipv6Addr {
    Ipv6Addr::from_bits((u128::from(hi) << 64) | u128::from(lo))
}

impl From<IpAddr> for types::IpAddress {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.to_bits()),
            IpAddr::V6(ip) => Self::V6(ipv6_to_parts(ip)),
        }
    }
}

impl From<types::IpAddress> for IpAddr {
    fn from(ip: types::IpAddress) -> Self {
        match ip {
            types::IpAddress::V4(bits) => Ipv4Addr::from_bits(bits).into(),
            types::IpAddress::V6(parts) => ipv6_from_parts(parts).into(),
        }
    }
}

impl From<ipnet::IpNet> for types::IpPrefix {
    fn from(net: ipnet::IpNet) -> Self {
        Self {
            address: net.addr().to_string(),
            prefix: net.prefix_len(),
        }
    }
}

impl From<ipnet::Ipv4Net> for types::IpPrefix {
    fn from(net: ipnet::Ipv4Net) -> Self {
        ipnet::IpNet::V4(net).into()
    }
}

impl From<ipnet::Ipv6Net> for types::IpPrefix {
    fn from(net: ipnet::Ipv6Net) -> Self {
        ipnet::IpNet::V6(net).into()
    }
}

/// Parse a CIDR prefix, preserving host bits (for example interface addresses).
impl FromStr for types::IpPrefix {
    type Err = EngineError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Ok(raw.parse::<ipnet::IpNet>()?.into())
    }
}

/// Build an IP [`types::Endpoint`].
pub fn ip_endpoint(ip: impl Into<IpAddr>, port: u16) -> Endpoint {
    Endpoint {
        host: HostAddr::Ip(types::IpAddress::from(ip.into())),
        port,
    }
}

/// Build a domain [`types::Endpoint`].
pub fn domain_endpoint(host: impl Into<String>, port: u16) -> Endpoint {
    Endpoint {
        host: HostAddr::Domain(host.into()),
        port,
    }
}

impl From<DomainEndpoint> for Endpoint {
    fn from(target: DomainEndpoint) -> Self {
        domain_endpoint(target.host, target.port)
    }
}

impl From<(IpAddr, u16)> for Endpoint {
    fn from((ip, port): (IpAddr, u16)) -> Self {
        ip_endpoint(ip, port)
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(target: SocketAddr) -> Self {
        ip_endpoint(target.ip(), target.port())
    }
}

/// Parse a destination with a nonzero port. IPv6 literals require brackets.
impl FromStr for Endpoint {
    type Err = EngineError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        use plumbd_address::Endpoint as Address;
        Ok(match raw.parse().map_err(EngineError::InvalidConfig)? {
            Address::Ip(addr) => addr.into(),
            Address::Domain { host, port } => domain_endpoint(host, port),
        })
    }
}

impl Endpoint {
    /// Convert a bare IP literal carried in a domain field (for example by
    /// SOCKS5) to an IP target. Other targets are returned unchanged.
    #[must_use]
    pub fn normalize_ip_literal(self) -> Self {
        match self.domain().and_then(|host| host.parse::<IpAddr>().ok()) {
            Some(ip) => (ip, self.port).into(),
            None => self,
        }
    }

    /// Return the IP only for an IP target. A domain containing a numeric
    /// literal keeps its original address kind and never triggers DNS.
    pub fn ip(&self) -> Option<IpAddr> {
        match self.host {
            HostAddr::Ip(ip) => Some(ip.into()),
            HostAddr::Domain(_) => None,
        }
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.ip().map(|ip| SocketAddr::new(ip, self.port))
    }

    pub fn domain(&self) -> Option<&str> {
        match &self.host {
            HostAddr::Domain(host) => Some(host),
            HostAddr::Ip(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn endpoints_preserve_the_target_kind() -> Result<(), EngineError> {
        let domain: Endpoint = "Example.Org.:443".parse()?;
        assert_eq!(domain.domain(), Some("example.org."));
        assert_eq!(domain.port, 443);
        assert!(domain.socket_addr().is_none());

        let ip: Endpoint = "127.0.0.1:53".parse()?;
        assert_eq!(ip.ip(), Some(Ipv4Addr::LOCALHOST.into()));
        assert!(ip.domain().is_none());
        let addr: Endpoint = "[2001:db8:1::abcd]:80".parse()?;
        assert_eq!(
            addr.socket_addr().map(|a| a.to_string()).as_deref(),
            Some("[2001:db8:1::abcd]:80")
        );

        let literal = domain_endpoint("127.0.0.1", 53);
        assert_eq!(literal.domain(), Some("127.0.0.1"));
        assert!(literal.ip().is_none());
        Ok(())
    }

    #[test]
    fn literal_conversion_is_explicit_and_preserves_the_port() {
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ] {
            let target = domain_endpoint(ip.to_string(), 1080);
            let normalized = target.normalize_ip_literal();
            assert_eq!(normalized.socket_addr(), Some(SocketAddr::new(ip, 1080)));
            assert_eq!(normalized.normalize_ip_literal().ip(), Some(ip));
        }
        let name = domain_endpoint("Example.org.", 53).normalize_ip_literal();
        assert_eq!(name.domain(), Some("Example.org."));
        assert_eq!(name.port, 53);
    }

    #[test]
    fn invalid_destinations_are_config_errors() {
        for raw in ["host", ":80", "host:0", "host:65536", "::1:80", "[host]:80"] {
            assert!(
                matches!(raw.parse::<Endpoint>(), Err(EngineError::InvalidConfig(_))),
                "{raw}"
            );
        }
    }

    #[test]
    fn ip_prefixes_validate_and_preserve_host_bits() -> Result<(), EngineError> {
        let v4: types::IpPrefix = "198.18.0.1/24".parse()?;
        assert_eq!(v4.address, "198.18.0.1");
        assert_eq!(v4.prefix, 24);

        let v6: types::IpPrefix = "2001:db8::1/64".parse()?;
        assert_eq!(v6.address, "2001:db8::1");
        assert_eq!(v6.prefix, 64);

        for raw in [
            "192.0.2.1",
            "192.0.2.1/33",
            "2001:db8::1/129",
            "not-an-ip/24",
        ] {
            assert!(
                matches!(
                    raw.parse::<types::IpPrefix>(),
                    Err(EngineError::InvalidConfig(_))
                ),
                "{raw}"
            );
        }
        Ok(())
    }
}
