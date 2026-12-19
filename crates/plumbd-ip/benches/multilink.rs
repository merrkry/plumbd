//! Run with `cargo bench -p plumbd-ip --bench multilink`.
//! Append `-- --switch` to replace both routes during a continuous TCP transfer.
mod support;

use plumbd_core::{BoxStream, Context};
use plumbd_ip::{
    Handler, InterfaceId, IpCidr, IpInterface, IpStack, PacketData, PacketSend, Route, RouteTable,
    Router, Routing, TableId, memory,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BLOCK: usize = 64 * 1024;
const WARMUP: usize = 256;
const SAMPLE: usize = 16384;

type Counter = Arc<AtomicUsize>;

struct Sender {
    inner: memory::Sender,
    packets: Counter,
}

impl PacketSend for Sender {
    fn poll_send(&mut self, cx: &mut TaskContext<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let result = self.inner.poll_send(cx, bytes);
        if matches!(result, Poll::Ready(Ok(_))) {
            self.packets.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn batch_packet_vectors(&self) -> bool {
        self.inner.batch_packet_vectors()
    }

    async fn send_packets(&mut self, packets: &mut Vec<PacketData>) -> io::Result<()> {
        let count = packets.len();
        self.inner.send_packets(packets).await?;
        // Keep instrumentation cost per packet identical to poll_send.
        for _ in 0..count {
            self.packets.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

struct Path {
    router: Router,
    routing: Routing<Handler>,
    links: [InterfaceId; 2],
    sent: [Counter; 2],
}

impl Path {
    fn new(ip: Ipv4Addr, queues: [memory::Interface; 2]) -> io::Result<(Self, IpStack)> {
        let sent = [Counter::default(), Counter::default()];
        let link = |index: usize, (rx, tx)| {
            let sender = Sender {
                inner: tx,
                packets: sent[index].clone(),
            };
            IpInterface::new(format!("link{index}"), 1500, vec![(rx, sender)])
        };
        let [first, second] = queues;
        let interfaces = [link(0, first), link(1, second)];
        let links = interfaces.each_ref().map(IpInterface::id);
        let stack = IpStack::new(interfaces.into()).map_err(io::Error::other)?;
        let router = stack.router();
        let mut routing = Routing::default();
        routing
            .add_address(links[0], IpCidr::new(ip.into(), 32))
            .map_err(io::Error::other)?;
        let mut path = Self {
            router,
            routing,
            links,
            sent,
        };
        path.select(0)?;
        Ok((path, stack))
    }

    fn select(&mut self, index: usize) -> io::Result<()> {
        let mut table = RouteTable::new();
        table.add(Route::default_v4(self.links[index]));
        self.routing.replace_table(TableId::MAIN, table);
        self.router.apply(&self.routing).map_err(io::Error::other)
    }

    fn counts(&self) -> [usize; 2] {
        self.sent
            .each_ref()
            .map(|count| count.load(Ordering::Relaxed))
    }
}

struct Receiver {
    stream: BoxStream,
    buf: Vec<u8>,
    expected: Vec<u8>,
    sequence: u64,
}

impl Receiver {
    async fn phase(&mut self, blocks: usize, start: Instant) -> io::Result<(Duration, Duration)> {
        let mut last = start;
        let mut longest_gap = Duration::ZERO;
        for _ in 0..blocks {
            self.stream.read_exact(&mut self.buf).await?;
            let now = Instant::now();
            longest_gap = longest_gap.max(now - last);
            last = now;
            self.expected[..8].copy_from_slice(&self.sequence.to_le_bytes());
            assert!(self.buf == self.expected, "corrupt block {}", self.sequence);
            self.sequence += 1;
        }
        Ok((last - start, longest_gap))
    }
}

fn rate(elapsed: Duration) -> f64 {
    (SAMPLE * BLOCK) as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
}

#[tokio::main(worker_threads = 4)]
async fn main() -> io::Result<()> {
    let switch = std::env::args().any(|arg| arg == "--switch");
    let (a0, b0) = memory::pair(256);
    let (a1, b1) = memory::pair(256);
    let a_tx = [a0.1.clone(), a1.1.clone()];
    let b_tx = [b0.1.clone(), b1.1.clone()];
    let client = Ipv4Addr::new(192, 0, 2, 1);
    let server = Ipv4Addr::new(192, 0, 2, 2);
    let (mut upload, a) = Path::new(client, [a0, a1])?;
    let (mut replies, b) = Path::new(server, [b0, b1])?;
    let dialer = a.sockets().routed_dialer();
    let mut listener = b
        .sockets()
        .bind_tcp(SocketAddr::new(server.into(), 8080))?
        .listen()?;
    let (ctx, cancel) = Context::root();
    let stacks = support::start_pair(&ctx, (a, a_tx), (b, b_tx))?;
    let (mut tx, accepted) =
        tokio::try_join!(dialer.connect(listener.local_addr()), listener.accept())?;
    assert_eq!(accepted.peer.map(|addr| addr.ip()), Some(client.into()));
    let mut rx = Receiver {
        stream: accepted.stream,
        buf: vec![0; BLOCK],
        expected: vec![0x5a; BLOCK],
        sequence: 0,
    };

    let write = async {
        let mut data = vec![0x5a; BLOCK];
        for i in 0..2 * (WARMUP + SAMPLE) {
            data[..8].copy_from_slice(&(i as u64).to_le_bytes());
            tx.write_all(&data).await?;
        }
        io::Result::Ok(())
    };
    let read = async {
        rx.phase(WARMUP, Instant::now()).await?;
        let (before, _) = rx.phase(SAMPLE, Instant::now()).await?;
        let change = Instant::now();
        for path in [&mut upload, &mut replies] {
            let [first, second] = path.counts();
            assert!(first > 0);
            assert_eq!(second, 0);
            if switch {
                path.select(1)?;
            }
        }
        // Include route publication in the gap. Exclude buffered data in flight
        // from the post-change throughput and path checks.
        let (_, longest_gap) = rx.phase(WARMUP, change).await?;
        let counts = [upload.counts(), replies.counts()];
        let (after, after_gap) = rx.phase(SAMPLE, Instant::now()).await?;
        let active = usize::from(switch);
        for (path, initial) in [&upload, &replies].into_iter().zip(counts) {
            let sent = path.counts();
            assert!(
                sent[active] > initial[active],
                "no traffic on selected link {active}, packet counts {initial:?} -> {sent:?}"
            );
            assert_eq!(
                sent[1 - active],
                initial[1 - active],
                "traffic on inactive link"
            );
        }
        println!(
            "switch={switch} before_mib_s={:.2} max_block_gap_us={} after_mib_s={:.2} max_after_gap_us={} upload_packets={:?} reply_packets={:?}",
            rate(before),
            longest_gap.as_micros(),
            rate(after),
            after_gap.as_micros(),
            upload.counts(),
            replies.counts()
        );
        io::Result::Ok(())
    };
    tokio::try_join!(write, read)?;
    cancel.cancel();
    stacks.await?;
    Ok(())
}
