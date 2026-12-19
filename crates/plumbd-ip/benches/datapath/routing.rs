use super::{CLIENT, Result, host, stream};
use bytes::Bytes;
use plumbd_core::{
    BoxFuture, Context, Endpoint, InboundHandler, IncomingTcp, TcpCongestionControl, UdpFlow,
};
use plumbd_ip::{
    InterfaceId, IpCidr, IpInterface, IpStack, Route, RouteTable, Routing, RpFilter, Rule, TableId,
    memory,
};
use plumbd_netstack::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

fn address(i: u32) -> Ipv4Addr {
    Ipv4Addr::new(10, (i >> 8) as u8, i as u8, 1)
}

fn routes(count: u32, link: InterfaceId) -> RouteTable {
    let mut table = RouteTable::new();
    for i in 0..count {
        table.add(Route::new(IpCidr::new(address(i).into(), 24), link));
    }
    table
}

fn packet(i: u32, count: u32) -> Bytes {
    let udp = UdpRepr {
        src_port: 10000 + i as u16,
        dst_port: 443,
    };
    let ip = Ipv4Repr {
        src_addr: CLIENT,
        dst_addr: address(i * 997 % count),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + 64,
        hop_limit: 64,
    };
    let mut buf = vec![0; ip.buffer_len() + ip.payload_len];
    let (header, payload) = buf.split_at_mut(ip.buffer_len());
    let caps = ChecksumCapabilities::default();
    ip.emit(&mut Ipv4Packet::new_unchecked(header), &caps);
    udp.emit(
        &mut UdpPacket::new_unchecked(payload),
        &ip.src_addr.into(),
        &ip.dst_addr.into(),
        64,
        |out| out.fill(i as u8),
        &caps,
    );
    buf.into()
}

pub(super) async fn forward(count: u32) -> Result<f64> {
    const PACKETS: usize = 200_000;
    let (input, (_rx, tx)) = memory::pair(512);
    let (output, (mut rx, _tx)) = memory::pair(512);
    let output = IpInterface::new("out", 1500, vec![output]);
    let mut routing = Routing::default();
    routing.replace_table(TableId::MAIN, routes(count, output.id()));
    routing.replace_rules([Rule::all().lookup(TableId::MAIN)]);
    let stack = IpStack::new(vec![IpInterface::new("in", 1500, vec![input]), output])?;
    stack.router().apply(&routing)?;
    let (ctx, cancel) = Context::root();
    let task = tokio::spawn(stack.start(ctx.clone(), ctx)?);
    let templates: Vec<_> = (0..1024).map(|i| packet(i, count)).collect();
    let mut batch = Vec::with_capacity(64);
    let (mut sent, mut received) = (0, 0);
    let start = Instant::now();
    while received < PACKETS {
        // Keep the egress queue below its drop threshold even if the
        // transmitting worker is descheduled.
        while sent < PACKETS && sent - received < 512 {
            tx.send(templates[sent % templates.len()].clone()).await?;
            sent += 1;
        }
        assert!(rx.recv_many(&mut batch, 64).await > 0);
        for p in batch.drain(..) {
            let ip = Ipv4Packet::new_checked(p.as_slice())?;
            assert_eq!(ip.hop_limit(), 63);
            assert!(ip.verify_checksum());
            assert_eq!(
                &p.as_slice()[12..],
                &templates[received % templates.len()][12..]
            );
            received += 1;
        }
    }
    let elapsed = start.elapsed();
    cancel.cancel();
    task.await??;
    Ok(PACKETS as f64 / elapsed.as_secs_f64() / 1e3)
}

struct Intercept(mpsc::Sender<plumbd_core::Result<plumbd_core::BoxStream>>);

impl InboundHandler for Intercept {
    fn handle_tcp(&self, ctx: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
        let accepted = self.0.clone();
        let ctx = ctx.clone();
        Box::pin(async move {
            let stream = request.into_datapath(&ctx).await;
            if accepted.send(stream).await.is_ok() {
                ctx.cancelled().await;
            }
        })
    }

    fn handle_udp(
        &self,
        _: &Context,
        _: Option<SocketAddr>,
        _: Endpoint,
        _: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        unreachable!("TCP workload")
    }
}

pub(super) async fn intercept(count: u32) -> Result<f64> {
    let (a, b) = memory::pair(512);
    let client = host(address(count - 1), a, TcpCongestionControl::Cubic)?;
    let interface = IpInterface::new("proxy", 1500, vec![b]);
    let id = interface.id();
    let proxy = IpStack::new(vec![interface])?;
    let (tx, mut accepted) = mpsc::channel(1);
    let mut routing = Routing::default();
    routing.set_rp_filter(id, RpFilter::Loose);
    routing.replace_table(TableId::MAIN, routes(count, id));
    routing.replace_rules([
        Rule::originated().lookup(TableId::MAIN),
        Rule::all().to(IpCidr::new(Ipv4Addr::new(198, 51, 100, 0).into(), 24)),
        Rule::all().intercept(Arc::new(Intercept(tx)) as plumbd_ip::Handler),
    ]);
    proxy.router().apply(&routing)?;
    let dialer = client.sockets().routed_dialer();
    let (ctx, cancel) = Context::root();
    let left = tokio::spawn(client.start(ctx.clone(), ctx.clone())?);
    let right = tokio::spawn(proxy.start(ctx.clone(), ctx)?);
    let client = dialer.connect("198.18.0.1:443".parse()?).await?;
    let peer = accepted.recv().await.ok_or("interceptor exited early")??;
    let rate = stream::mib_per_second(client, peer, Duration::ZERO, Duration::from_secs(1)).await?;
    cancel.cancel();
    left.await??;
    right.await??;
    Ok(rate)
}
