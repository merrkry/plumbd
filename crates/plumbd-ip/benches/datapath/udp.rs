use super::{CLIENT, Result, SERVER, host};
use bytes::Bytes;
use plumbd_core::{
    Context, TcpCongestionControl, UdpDialer, UdpIoReceiver, UdpIoSender,
    server::{DatagramSocket, RecvSlot},
};
use plumbd_ip::memory;
use std::{
    future::poll_fn,
    net::SocketAddr,
    time::{Duration, Instant},
};

const BATCHES: usize = 4096;

pub(super) enum Direction {
    Requests,
    Replies,
}

pub(super) async fn connected(direction: Direction) -> Result<f64> {
    let (a, b) = memory::pair(512);
    let client = host(CLIENT, a, TcpCongestionControl::default())?;
    let server = host(SERVER, b, TcpCongestionControl::default())?;
    let addr = SocketAddr::new(SERVER.into(), 9000);
    let dialer = client.sockets().routed_dialer();
    let socket = server.sockets().bind_udp(addr)?;
    let (ctx, cancel) = Context::root();
    let left = tokio::spawn(client.start(ctx.clone(), ctx.clone())?);
    let right = tokio::spawn(server.start(ctx.clone(), ctx.clone())?);
    let (tx, rx) = dialer
        .dial_udp(&ctx, &addr)
        .await?
        .into_io(&ctx)
        .await?
        .split();
    let packets: Vec<_> = (0..64).map(|i| Bytes::from(vec![i; 1200])).collect();
    let elapsed = match direction {
        Direction::Requests => requests(socket.as_ref(), &tx, &packets).await?,
        Direction::Replies => {
            // Learn the connected socket's ephemeral port before timing replies.
            tx.send(Bytes::from_static(b"probe")).await?;
            let mut probe = [0; 5];
            let (n, peer) = socket.recv_from(&mut probe).await?;
            assert_eq!(peer.ip(), CLIENT);
            assert_eq!(&probe[..n], b"probe");
            replies(socket.as_ref(), peer, rx, &packets).await?
        }
    };
    cancel.cancel();
    left.await??;
    right.await??;
    Ok((packets.len() * BATCHES) as f64 / elapsed.as_secs_f64() / 1e3)
}

async fn requests(
    socket: &dyn DatagramSocket,
    tx: &UdpIoSender,
    packets: &[Bytes],
) -> Result<Duration> {
    let mut slots: Vec<_> = (0..32).map(|_| RecvSlot::new(1500)).collect();
    let start = Instant::now();
    for _ in 0..BATCHES {
        for packet in packets {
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
    Ok(start.elapsed())
}

async fn replies(
    socket: &dyn DatagramSocket,
    peer: SocketAddr,
    mut rx: UdpIoReceiver,
    packets: &[Bytes],
) -> Result<Duration> {
    let batch: Vec<_> = packets.iter().map(|packet| (&packet[..], peer)).collect();
    let mut gso = true;
    let start = Instant::now();
    for _ in 0..BATCHES {
        let mut pending = &batch[..];
        while !pending.is_empty() {
            let count = poll_fn(|cx| socket.poll_send_batch(cx, pending, &mut gso)).await?;
            assert!((1..=pending.len()).contains(&count));
            pending = &pending[count..];
        }
        for expected in packets {
            let received = rx
                .recv()
                .await
                .ok_or("UDP flow closed before all replies arrived")?;
            assert_eq!(&received, expected);
        }
    }
    Ok(start.elapsed())
}
