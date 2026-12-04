pub(crate) mod offload;

use super::BoundTun;
use crate::{Result, TunContext, TunError};
use plumbd_core::TunConfig;
use rustix::{
    io::Errno,
    net::{self, AddressFamily, SocketFlags, SocketType, netdevice::name_to_index},
};
use std::{io, net::IpAddr};

pub(super) fn bind(options: TunConfig, context: TunContext) -> Result<BoundTun> {
    if options.name.is_empty()
        || options.name.len() >= 16
        || options.name == "."
        || options.name == ".."
        || !options
            .name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    {
        return Err(TunError::InvalidConfig("invalid TUN interface name".into()));
    }

    let query = net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    match name_to_index(&query, &options.name) {
        Ok(_) => {
            return Err(TunError::InvalidConfig(format!(
                "interface {} already exists",
                options.name
            )));
        }
        Err(Errno::NODEV | Errno::NXIO) => {}
        Err(error) => return Err(TunError::Io(io::Error::from(error))),
    }

    let vnet_hdr = true;
    let mut builder = tun_rs::DeviceBuilder::new()
        .name(&options.name)
        .mtu(options.mtu)
        .offload(vnet_hdr)
        .multi_queue(true)
        .packet_information(false);

    for address in options.addresses {
        match address.address {
            IpAddr::V4(ip) => {
                builder = builder.ipv4(ip, address.prefix, None);
            }
            IpAddr::V6(ip) => {
                builder = builder.ipv6(ip, address.prefix);
            }
        }
    }

    let device = builder.enable(true).build_sync()?;
    let name = device.name()?;
    Ok(BoundTun {
        name,
        run: Box::pin(crate::endpoint::run_workers(
            offload::queues(device, usize::from(options.mtu), vnet_hdr)?,
            usize::from(options.mtu),
            context,
            true,
        )),
    })
}
