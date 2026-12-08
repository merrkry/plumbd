use crate::{Result, TunContext, TunError};
use plumbd_core::{BoxFuture, PlatformHost, TunConfig};
use std::{collections::HashSet, net::IpAddr, time::Duration};

#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(target_os = "linux", test))]
pub(crate) use linux::offload;

#[cfg(unix)]
mod unix_fd;

pub struct BoundTun {
    pub name: String,
    pub run: BoxFuture<'static, Result<()>>,
}

pub(crate) fn validate_runtime_params(
    mtu: usize,
    udp_idle_timeout: Duration,
    queue_count: usize,
) -> Result<()> {
    if !(1280..=65535).contains(&mtu) {
        return Err(TunError::InvalidConfig(
            "TUN MTU must be between 1280 and 65535".into(),
        ));
    }
    if udp_idle_timeout.is_zero() {
        return Err(TunError::InvalidConfig(
            "UDP idle timeout must be positive".into(),
        ));
    }
    if queue_count == 0 {
        return Err(TunError::InvalidConfig(
            "TUN needs at least one queue".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_config(options: &TunConfig, context: &TunContext) -> Result<()> {
    validate_runtime_params(usize::from(options.mtu), context.udp_idle_timeout, 1)?;
    let mut addresses = HashSet::new();
    let mut ipv4 = false;
    for address in &options.addresses {
        if !crate::packet::unicast(address.address.into()) {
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

pub fn bind(
    options: TunConfig,
    platform: &dyn PlatformHost,
    context: TunContext,
) -> Result<BoundTun> {
    validate_config(&options, &context)?;

    #[cfg(unix)]
    if let Some(fd) = platform.external_tun_fd(&options)? {
        return unix_fd::bind_external_fd(options.name, usize::from(options.mtu), fd, context);
    }

    #[cfg(target_os = "linux")]
    {
        let _ = platform;
        linux::bind(options, context)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = platform;
        Err(TunError::Unsupported(
            "creating a platform-managed TUN device is supported only on Linux; supply an external TUN fd on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{
        BoxStream, CancelHandle, Context, Endpoint, Graceful, InboundHandler, TunAddress, UdpFlow,
    };
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    struct NoopHandler;
    impl InboundHandler for NoopHandler {
        fn handle_tcp(
            &self,
            _: &Context,
            _: Option<CancelHandle>,
            _: SocketAddr,
            _: Endpoint,
            _: BoxStream,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
        fn handle_udp(
            &self,
            _: &Context,
            _: Option<CancelHandle>,
            _: SocketAddr,
            _: Endpoint,
            _: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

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
            congestion_control: plumbd_core::TunCongestionControl::Cubic,
        }
    }

    #[test]
    fn portable_config_validation_rejects_invalid_mtu_timeout_and_addresses() {
        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let context = TunContext {
            admission: graceful.admission().clone(),
            work: graceful.work().clone(),
            handler: Arc::new(NoopHandler),
            udp_idle_timeout: Duration::from_secs(60),
            congestion_control: plumbd_core::TunCongestionControl::Cubic,
        };
        assert!(validate_config(&valid_config(), &context).is_ok());

        let mut bad_mtu = valid_config();
        bad_mtu.mtu = 1279;
        assert!(validate_config(&bad_mtu, &context).is_err());

        let mut zero_timeout = context.clone();
        zero_timeout.udp_idle_timeout = Duration::ZERO;
        assert!(validate_config(&valid_config(), &zero_timeout).is_err());

        let mut multicast = valid_config();
        multicast.addresses[0].address = "224.0.0.1".parse().unwrap();
        assert!(validate_config(&multicast, &context).is_err());

        let mut bad_v4_prefix = valid_config();
        bad_v4_prefix.addresses[0].prefix = 33;
        assert!(validate_config(&bad_v4_prefix, &context).is_err());

        let mut bad_v6_prefix = valid_config();
        bad_v6_prefix.addresses[1].prefix = 129;
        assert!(validate_config(&bad_v6_prefix, &context).is_err());

        let mut dup_v4 = valid_config();
        dup_v4.addresses.push(TunAddress {
            address: "198.18.0.2".parse().unwrap(),
            prefix: 24,
        });
        assert!(validate_config(&dup_v4, &context).is_err());

        let mut dup_v6 = valid_config();
        dup_v6.addresses.push(dup_v6.addresses[1].clone());
        assert!(validate_config(&dup_v6, &context).is_err());
    }
}
