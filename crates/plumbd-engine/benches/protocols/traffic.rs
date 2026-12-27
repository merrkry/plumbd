use super::{LOCAL, Result, Traffic, stream};
use bytes::Bytes;
use plumbd_core::{Context, Endpoint, UdpFlow, queue};
use plumbd_engine::Outbound;
use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::{Instant as Deadline, sleep_until, timeout},
};

const BLOCK: usize = 64 * 1024;

async fn pipe(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    // Delay the byte stream above TCP. The kernel still ACKs both loopback
    // connections locally, so this isolates HTTP/2 flow control and request RTT.
    let (tx, mut rx) = mpsc::channel::<(Deadline, Vec<u8>)>(512);
    let read = async move {
        loop {
            let mut buf = vec![0; BLOCK];
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return io::Result::Ok(());
            }
            buf.truncate(n);
            tx.send((Deadline::now() + Duration::from_millis(25), buf))
                .await
                .map_err(io::Error::other)?;
        }
    };
    let write = async {
        while let Some((at, data)) = rx.recv().await {
            if at > Deadline::now() {
                sleep_until(at).await;
            }
            writer.write_all(&data).await?;
        }
        writer.shutdown().await
    };
    tokio::try_join!(read, write)?;
    Ok(())
}

pub(super) async fn delay(listener: TcpListener, upstream: SocketAddr) -> io::Result<()> {
    let (mut client, _) = listener.accept().await?;
    let mut server = TcpStream::connect(upstream).await?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    let (cr, cw) = client.split();
    let (sr, sw) = server.split();
    tokio::try_join!(pipe(cr, sw), pipe(sr, cw))?;
    Ok(())
}

pub(super) async fn tcp(outbound: &Outbound, direction: Traffic) -> Result<f64> {
    let listener = TcpListener::bind(LOCAL).await?;
    let ctx = Context::background();
    let stream = outbound
        .dial_tcp(&ctx, &Endpoint::Ip(listener.local_addr()?))
        .await?
        .into_datapath(&ctx)
        .await?;
    let (peer, _) = listener.accept().await?;
    let duration = Duration::from_secs(1);
    Ok(match direction {
        Traffic::Upload => stream::mib_per_second(stream, peer, Duration::ZERO, duration).await?,
        Traffic::Download => stream::mib_per_second(peer, stream, Duration::ZERO, duration).await?,
        Traffic::Echo => unreachable!("UDP workload"),
    })
}

pub(super) async fn echo(socket: UdpSocket) -> io::Result<()> {
    let mut buf = vec![0; 65536];
    loop {
        let (n, peer) = socket.recv_from(&mut buf).await?;
        assert_eq!(socket.send_to(&buf[..n], peer).await?, n);
    }
}

// Measure the handoff between tasks without the loopback sockets or codecs.
pub(super) async fn udp_flow() -> Result<f64> {
    const ROUNDS: usize = 4096;
    let packets: Vec<_> = (0..=u8::MAX)
        .map(|id| Bytes::from(vec![id; 1200]))
        .collect();
    let expected = packets.clone();
    let (mut sender, mut receiver) = UdpFlow::pair(queue::INITIAL_BYTES);
    let start = Instant::now();
    let reader = tokio::spawn(async move {
        let mut received = 0;
        while let Some(packet) = receiver.recv().await {
            assert_eq!(packet, expected[received % expected.len()]);
            received += 1;
        }
        received
    });
    for _ in 0..ROUNDS {
        for packet in &packets {
            sender.send(packet.clone()).await?;
        }
    }
    drop(sender);
    let received = reader.await?;
    assert_eq!(received, ROUNDS * packets.len());
    Ok(received as f64 / start.elapsed().as_secs_f64() / 1000.)
}

pub(super) async fn udp(outbound: &Outbound, addr: SocketAddr, window: usize) -> Result<f64> {
    let ctx = Context::background();
    let (tx, mut rx) = outbound
        .dial_udp(&ctx, &Endpoint::Ip(addr))
        .await?
        .into_datapath(&ctx)
        .await?
        .split();
    // A reply replenishes only its own slot. Alternate two patterns per
    // slot to detect replays without allocating on every datagram.
    let packets: Vec<_> = (0..2 * window)
        .map(|id| Bytes::from(vec![id as u8; 1200]))
        .collect();
    let mut expected: Vec<_> = (0..window).collect();
    let start = Instant::now();
    for pkt in &packets[..window] {
        tx.send(pkt.clone()).await?;
    }
    let mut sent = window;
    let mut received = 0;
    let exchange = async {
        while received < sent {
            let packet = rx.recv().await.ok_or("UDP flow closed early")?;
            assert_eq!(packet.len(), 1200);
            let id = usize::from(packet[0]);
            let slot = id % window;
            assert_eq!(id, expected[slot]);
            assert!(packet == packets[id], "corrupt UDP echo");
            received += 1;
            if start.elapsed() < Duration::from_secs(1) {
                expected[slot] = (id + window) % (2 * window);
                tx.send(packets[expected[slot]].clone()).await?;
                sent += 1;
            } else {
                expected[slot] = usize::MAX;
            }
        }
        Result::Ok(())
    };
    timeout(Duration::from_secs(5), exchange)
        .await
        .map_err(|_| format!("UDP echo timed out after {received} of {sent} replies"))??;
    Ok(received as f64 / start.elapsed().as_secs_f64() / 1000.)
}
