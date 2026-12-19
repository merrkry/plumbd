//! cargo bench -p plumbd-ip --bench datapath -- [--runs N] [filter]
#[path = "../../../bench/suite.rs"]
mod bench;
mod routing;
#[path = "../../../bench/stream.rs"]
mod stream;
mod wan;

use bench::{Result, Suite};
use bytes::Bytes;
use plumbd_core::{Context, TcpCongestionControl, UdpDialer, server::RecvSlot};
use plumbd_ip::{IpCidr, IpInterface, IpStack, Route, RouteTable, Routing, TableId, memory};
use std::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
    time::Instant,
};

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

async fn connected_udp() -> Result<f64> {
    const BATCHES: usize = 4096;
    let (a, b) = memory::pair(512);
    let client = host(CLIENT, a, TcpCongestionControl::default())?;
    let server = host(SERVER, b, TcpCongestionControl::default())?;
    let addr = SocketAddr::new(SERVER.into(), 9000);
    let dialer = client.sockets().routed_dialer();
    let socket = server.sockets().bind_udp(addr)?;
    let (ctx, cancel) = Context::root();
    let left = tokio::spawn(client.start(ctx.clone(), ctx.clone())?);
    let right = tokio::spawn(server.start(ctx.clone(), ctx.clone())?);
    let (tx, _rx) = dialer
        .dial_udp(&ctx, &addr)
        .await?
        .into_io(&ctx)
        .await?
        .split();
    let mut slots: Vec<_> = (0..32).map(|_| RecvSlot::new(1500)).collect();
    let packets: Vec<_> = (0..64).map(|i| Bytes::from(vec![i; 1200])).collect();
    let start = Instant::now();
    for _ in 0..BATCHES {
        for packet in &packets {
            tx.send(packet.clone()).await?;
        }
        let mut received = 0;
        while received < packets.len() {
            let count = poll_fn(|cx| socket.poll_recv_batch(cx, &mut slots)).await?;
            assert!(count > 0);
            for slot in &slots[..count] {
                let meta = slot.meta.ok_or("missing UDP metadata")?;
                assert_eq!(meta.peer.ip(), CLIENT);
                assert_eq!(&slot.buffer[..meta.len], &packets[received][..]);
                received += 1;
            }
        }
    }
    let elapsed = start.elapsed();
    cancel.cancel();
    left.await??;
    right.await??;
    Ok((packets.len() * BATCHES) as f64 / elapsed.as_secs_f64() / 1e3)
}

fn main() -> Result {
    use wan::Sample;

    let mut suite = Suite::new()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    for (name, rtt, sample) in [
        ("tcp-wan-50ms-cubic", 50, Sample::Clean),
        ("tcp-wan-100ms-cubic", 100, Sample::Clean),
        ("tcp-wan-50ms-loss-cubic", 50, Sample::Loss),
        (
            "tcp-wan-50ms-sustained-loss-cubic",
            50,
            Sample::SustainedLoss,
        ),
    ] {
        suite.measure(name, "MiB/s", || {
            rt.block_on(wan::tcp(rtt, sample, TcpCongestionControl::Cubic))
        })?;
    }
    // Isolate TCP flow control from congestion control on the in-memory link.
    suite.measure("tcp-wan-100ms-flow-control", "MiB/s", || {
        rt.block_on(wan::tcp(100, Sample::Clean, TcpCongestionControl::None))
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
        rt.block_on(connected_udp())
    })?;
    suite.finish()
}
