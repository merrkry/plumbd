//! Address predicates for routing. Except for registry membership, mapped
//! IPv6 addresses are classified by their embedded IPv4 address.

use std::net::IpAddr;

/// IPv4 private-use address space (RFC 1918).
pub fn is_private_use(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V4(addr) if addr.is_private())
}

/// IPv6 unique-local addresses (fc00::/7).
pub fn is_unique_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(addr) if addr.is_unique_local())
}

/// IPv4 or IPv6 link-local unicast.
pub fn is_link_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(addr) => addr.is_link_local(),
        IpAddr::V6(addr) => addr.is_unicast_link_local(),
    }
}

/// Shared IPv4 space for carrier-grade NAT (100.64.0.0/10, RFC 6598).
pub fn is_cgnat(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V4(addr) if matches!(addr.octets(), [100, 64..=127, _, _]))
}

/// IPv4 or IPv6 loopback, including IPv4-mapped loopback addresses.
pub fn is_loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// Private-use IPv4, unique-local IPv6, or link-local unicast.
/// Loopback and carrier-grade NAT space are separate from this group.
pub fn is_lan(ip: IpAddr) -> bool {
    is_private_use(ip) || is_unique_local(ip) || is_link_local(ip)
}

/// Match any prefix listed in the IANA [IPv4] or [IPv6] special-purpose
/// registries, including deprecated entries and globally reachable anycast.
/// The IPv4-mapped prefix itself is registered, regardless of the embedded IP.
///
/// [IPv4]: https://www.iana.org/assignments/iana-ipv4-special-registry/
/// [IPv6]: https://www.iana.org/assignments/iana-ipv6-special-registry/
pub fn is_special_purpose(ip: IpAddr) -> bool {
    if is_lan(ip) || ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            is_cgnat(ip)
                || v4.is_documentation()
                || matches!(
                    v4.octets(),
                    [0, ..]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18..=19, ..]
                        | [240..=255, ..]
                )
        }
        IpAddr::V6(v6) => {
            v6.to_ipv4_mapped().is_some()
                || matches!(
                    v6.segments(),
                    [0x64, 0xff9b, 0, 0, 0, 0, ..]
                    | [0x64, 0xff9b, 1, ..]
                    | [0x100, 0, 0, 0..=1, ..]
                    | [0x2001, 0..=0x1ff, ..] // 2001::/23
                    | [0x2001, 0xdb8, ..]
                    | [0x2002, ..]
                    | [0x2620, 0x4f, 0x8000, ..]
                    | [0x3fff, 0..=0xfff, ..] // 3fff::/20
                    | [0x5f00, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn cgnat_boundaries_and_mapped_addresses() {
        assert!(!is_cgnat([100, 63, 255, 255].into()));
        assert!(is_cgnat([100, 64, 0, 0].into()));
        assert!(is_cgnat([100, 127, 255, 255].into()));
        assert!(!is_cgnat([100, 128, 0, 0].into()));
        let mapped = Ipv4Addr::new(100, 80, 1, 2).to_ipv6_mapped().into();
        assert!(is_cgnat(mapped));
        assert!(!is_private_use(mapped));
    }

    #[test]
    fn local_scopes_are_distinct() {
        assert!(is_private_use([192, 168, 1, 1].into()));
        let ula = [0xfd00, 0, 0, 0, 0, 0, 0, 1].into();
        assert!(is_unique_local(ula));
        assert!(!is_link_local(ula));
        assert!(is_link_local([169, 254, 1, 2].into()));
        assert!(is_link_local([0xfe80, 0, 0, 0, 0, 0, 0, 1].into()));
    }

    #[test]
    fn lan_excludes_loopback_and_shared_space() -> Result<(), std::net::AddrParseError> {
        for address in [
            "10.0.0.1",
            "fd00::1",
            "169.254.1.1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            let ip = address.parse()?;
            assert!(is_lan(ip) && is_special_purpose(ip), "{address}");
        }
        for address in ["127.255.255.255", "::1", "::ffff:127.0.0.1"] {
            let ip = address.parse()?;
            assert!(
                is_loopback(ip) && !is_lan(ip) && is_special_purpose(ip),
                "{address}"
            );
        }
        let shared = [100, 64, 0, 1].into();
        assert!(is_special_purpose(shared) && !is_loopback(shared) && !is_lan(shared));
        Ok(())
    }

    #[test]
    fn registry_membership_is_independent_of_reachability() -> Result<(), std::net::AddrParseError>
    {
        for address in [
            "0.1.2.3",
            "192.0.0.9",
            "192.0.2.1",
            "192.88.99.1",
            "198.19.255.255",
            "255.255.255.255",
            "::",
            "::ffff:8.8.8.8",
            "64:ff9b::1",
            "64:ff9b:1::1",
            "100:0:0:1::1",
            "2001:1ff::1",
            "2001:db8::1",
            "3fff:fff::1",
            "5f00::1",
        ] {
            let ip = address.parse()?;
            assert!(is_special_purpose(ip) && !is_lan(ip), "{address}");
        }
        for address in [
            "8.8.8.8",
            "192.0.1.1",
            "198.20.0.0",
            "224.0.0.1",
            "::2",
            "64:ff9b::1:0:0",
            "100:0:0:2::",
            "2001:200::",
            "3fff:1000::",
            "ff02::1",
        ] {
            assert!(!is_special_purpose(address.parse()?), "{address}");
        }
        Ok(())
    }
}
