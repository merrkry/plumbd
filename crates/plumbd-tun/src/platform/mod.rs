use crate::{Result, TunError, validate_runtime_params};
use plumbd_core::{PlatformHost, TunConfig};
use plumbd_ip::{DEFAULT_UDP_IDLE_TIMEOUT, IpInterface};
use std::{collections::HashSet, net::IpAddr};

#[cfg(target_os = "linux")]
mod linux;

#[cfg(unix)]
mod unix_fd;

#[cfg(unix)]
pub(crate) fn pack_io_slices<'a, const N: usize, T: AsRef<[u8]>>(
    prefix: &[&'a [u8]],
    payload: &'a [T],
    stack: &mut [std::io::IoSlice<'a>; N],
) -> usize {
    debug_assert!(prefix.len() + payload.len() <= N);
    let mut count = 0;
    for &part in prefix {
        stack[count] = std::io::IoSlice::new(part);
        count += 1;
    }
    for part in payload {
        let slice = part.as_ref();
        if !slice.is_empty() {
            stack[count] = std::io::IoSlice::new(slice);
            count += 1;
        }
    }
    count
}

#[cfg(unix)]
pub(crate) fn pack_io_slices_heap<'a, T: AsRef<[u8]>>(
    prefix: &[&'a [u8]],
    payload: &'a [T],
) -> Vec<std::io::IoSlice<'a>> {
    let mut heap = Vec::with_capacity(prefix.len() + payload.len());
    for &part in prefix {
        heap.push(std::io::IoSlice::new(part));
    }
    for part in payload {
        let slice = part.as_ref();
        if !slice.is_empty() {
            heap.push(std::io::IoSlice::new(slice));
        }
    }
    heap
}

pub(crate) fn validate_config(options: &TunConfig) -> Result<()> {
    validate_runtime_params(
        usize::from(options.mtu),
        options.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT),
        1,
    )?;
    let mut addresses = HashSet::new();
    let mut ipv4 = false;
    for address in &options.addresses {
        if !plumbd_ip::unicast(address.address.into()) {
            return Err(TunError::InvalidConfig(
                "TUN address must be unicast".into(),
            ));
        }
        if !addresses.insert(address.address) {
            return Err(TunError::InvalidConfig("duplicate TUN address".into()));
        }
        match address.address {
            IpAddr::V4(_) => {
                if ipv4 {
                    return Err(TunError::InvalidConfig(
                        "TUN supports one IPv4 interface address".into(),
                    ));
                }
                if address.prefix > 32 {
                    return Err(TunError::InvalidConfig(
                        "invalid TUN IPv4 address or prefix".into(),
                    ));
                }
                ipv4 = true;
            }
            IpAddr::V6(_) => {
                if address.prefix > 128 {
                    return Err(TunError::InvalidConfig(
                        "invalid TUN IPv6 address or prefix".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn bind(options: TunConfig, platform: &dyn PlatformHost) -> Result<IpInterface> {
    validate_config(&options)?;
    let mut link = open(&options, platform)?;
    link.udp_idle_timeout = options.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    link.congestion_control = options.congestion_control;
    Ok(link)
}

fn open(options: &TunConfig, platform: &dyn PlatformHost) -> Result<IpInterface> {
    #[cfg(unix)]
    if let Some(fd) = platform.external_tun_fd(options)? {
        return unix_fd::bind_external_fd(options.name.clone(), options.mtu, fd);
    }

    #[cfg(target_os = "linux")]
    {
        linux::bind(options)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (platform, options);
        Err(TunError::Unsupported(
            "creating a platform-managed TUN device is supported only on Linux; supply an external TUN fd on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::TunAddress;
    use std::time::Duration;

    fn valid_config() -> TunConfig {
        TunConfig {
            name: "tun0".into(),
            mtu: 1500,
            addresses: vec![
                TunAddress {
                    address: "198.18.0.1".parse().unwrap(),
                    prefix: 24,
                },
                TunAddress {
                    address: "fd00::1".parse().unwrap(),
                    prefix: 64,
                },
            ],
            udp_idle_timeout: None,
            congestion_control: plumbd_core::TcpCongestionControl::Cubic,
        }
    }

    #[test]
    fn portable_config_validation_rejects_invalid_mtu_timeout_and_addresses() {
        assert!(validate_config(&valid_config()).is_ok());

        let mut bad_mtu = valid_config();
        bad_mtu.mtu = 1279;
        assert!(validate_config(&bad_mtu).is_err());

        let mut zero_timeout = valid_config();
        zero_timeout.udp_idle_timeout = Some(Duration::ZERO);
        assert!(validate_config(&zero_timeout).is_err());

        let mut multicast = valid_config();
        multicast.addresses[0].address = "224.0.0.1".parse().unwrap();
        assert!(validate_config(&multicast).is_err());

        let mut bad_v4_prefix = valid_config();
        bad_v4_prefix.addresses[0].prefix = 33;
        assert!(validate_config(&bad_v4_prefix).is_err());

        let mut bad_v6_prefix = valid_config();
        bad_v6_prefix.addresses[1].prefix = 129;
        assert!(validate_config(&bad_v6_prefix).is_err());

        let mut dup_v4 = valid_config();
        dup_v4.addresses.push(TunAddress {
            address: "198.18.0.2".parse().unwrap(),
            prefix: 24,
        });
        assert!(validate_config(&dup_v4).is_err());

        let mut dup_v6 = valid_config();
        dup_v6.addresses.push(dup_v6.addresses[1].clone());
        assert!(validate_config(&dup_v6).is_err());
    }
}
