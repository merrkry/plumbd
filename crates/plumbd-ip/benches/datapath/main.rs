//! cargo bench -p plumbd-ip --bench datapath -- [--runs N] [filter]
#[path = "../../../bench/suite.rs"]
mod bench;
mod routing;
#[path = "../../../bench/stream.rs"]
mod stream;
#[path = "../support/mod.rs"]
mod support;
mod udp;
mod wan;

use bench::{Result, Suite};
use plumbd_core::TcpCongestionControl;
use plumbd_ip::{IpCidr, IpInterface, IpStack, Route, RouteTable, Routing, TableId, memory};
use std::{net::Ipv4Addr, time::Duration};

const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn host(
    ip: Ipv4Addr,
    link: memory::Interface,
    congestion: TcpCongestionControl,
) -> Result<IpStack> {
    let mut iface = IpInterface::new("host", 1500, vec![link]);
    iface.congestion_control = congestion;
    let id = iface.id();
    let stack = IpStack::new(vec![iface])?;
    let mut routing = Routing::default();
    routing.add_address(id, IpCidr::new(ip.into(), 32))?;
    let mut table = RouteTable::new();
    table.add(Route::default_v4(id));
    routing.replace_table(TableId::MAIN, table);
    stack.router().apply(&routing)?;
    Ok(stack)
}

fn main() -> Result {
    use wan::Sample;

    let mut suite = Suite::new()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let lan = Duration::from_micros(500);
    let wan50 = Duration::from_millis(50);
    let wan100 = Duration::from_millis(100);
    for (name, rtt, sample) in [
        ("tcp-lan-500us-cubic", lan, Sample::Clean),
        ("tcp-wan-50ms-cubic", wan50, Sample::Clean),
        ("tcp-wan-100ms-cubic", wan100, Sample::Clean),
        ("tcp-wan-50ms-loss-cubic", wan50, Sample::Loss),
        (
            "tcp-wan-50ms-sustained-loss-cubic",
            wan50,
            Sample::SustainedLoss,
        ),
    ] {
        suite.measure(name, "MiB/s", || {
            rt.block_on(wan::tcp(rtt, sample, TcpCongestionControl::Cubic))
        })?;
    }
    // Isolate TCP flow control from congestion control on the in-memory link.
    suite.measure("tcp-wan-100ms-flow-control", "MiB/s", || {
        rt.block_on(wan::tcp(wan100, Sample::Clean, TcpCongestionControl::None))
    })?;
    for (label, count) in [("1-route", 1), ("10k-routes", 10_000)] {
        suite.measure(&format!("ip-forward-{label}"), "Kpps", || {
            rt.block_on(routing::forward(count))
        })?;
        suite.measure(&format!("ip-intercept-{label}"), "MiB/s", || {
            rt.block_on(routing::intercept(count))
        })?;
    }
    suite.measure("ip-local-udp-connected", "Kpps", || {
        rt.block_on(udp::connected(udp::Direction::Requests))
    })?;
    suite.measure("ip-local-udp-replies", "Kpps", || {
        rt.block_on(udp::connected(udp::Direction::Replies))
    })?;
    suite.finish()
}
