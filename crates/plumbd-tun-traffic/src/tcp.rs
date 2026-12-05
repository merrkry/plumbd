use crate::{
    Args, CloseMode, Direction, Workload, payload,
    stats::{Stats, record},
};
use anyhow::{Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::oneshot,
    task::{JoinHandle, JoinSet},
    time::Instant,
};

const BANNER: &[u8] = b"tun-traffic-ready";
const TRAILER: &[u8] = b"tun-traffic-eof";

pub async fn serve(
    args: Arc<Args>,
    mut stopping: oneshot::Receiver<()>,
) -> Result<JoinHandle<Result<()>>> {
    let listener = TcpListener::bind(SocketAddr::new(args.target, args.port)).await?;
    Ok(tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stopping => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    stream.set_nodelay(true)?;
                    let seed = args.seed;
                    tasks.spawn(async move { respond(stream, seed).await });
                }
                Some(done) = tasks.join_next() => { done??; }
            }
        }
        while let Some(done) = tasks.join_next().await {
            done??;
        }
        Ok(())
    }))
}

fn be_u64(bytes: &[u8]) -> u64 {
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    u64::from_be_bytes(array)
}

async fn send(
    writer: &mut (impl AsyncWrite + Unpin),
    bytes: &mut [u8],
    size: usize,
    key: (u64, u64, u64, u64),
) -> Result<()> {
    for offset in (0..size).step_by(bytes.len()) {
        let count = bytes.len().min(size - offset);
        payload::fill(&mut bytes[..count], key.0, key.1, key.2, key.3, offset);
        writer.write_all(&bytes[..count]).await?;
    }
    Ok(())
}

async fn receive(
    reader: &mut (impl AsyncRead + Unpin),
    bytes: &mut [u8],
    size: usize,
    key: (u64, u64, u64, u64),
) -> Result<()> {
    for offset in (0..size).step_by(bytes.len()) {
        let count = bytes.len().min(size - offset);
        reader.read_exact(&mut bytes[..count]).await?;
        ensure!(
            payload::verify(&bytes[..count], key.0, key.1, key.2, key.3, offset),
            "TCP corrupt payload: flow={} sequence={} direction={} offset={offset}",
            key.1,
            key.2,
            key.3
        );
    }
    Ok(())
}

async fn respond(stream: TcpStream, seed: u64) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    writer.write_all(BANNER).await?;
    let mut send_buf = vec![0; 65536];
    let mut recv_buf = vec![0; 65536];
    loop {
        let mut header = [0u8; 25];
        let n = reader.read(&mut header).await?;
        if n == 0 {
            break;
        }
        if header[0] == 3 {
            ensure!(n == 1, "unexpected bytes after TCP close opcode");
            break;
        }
        ensure!(header[0] <= 2, "unknown TCP operation");
        if n < header.len() {
            reader.read_exact(&mut header[n..]).await?;
        }
        let flow = be_u64(&header[1..9]);
        let sequence = be_u64(&header[9..17]);
        let size = usize::try_from(be_u64(&header[17..25]))?;
        ensure!(size <= 64 * 1024 * 1024, "oversized TCP operation");
        let upload = if header[0] == 1 { 0 } else { size };
        let download = if header[0] == 0 { 0 } else { size };
        tokio::try_join!(
            receive(
                &mut reader,
                &mut recv_buf,
                upload,
                (seed, flow, sequence, 0)
            ),
            send(
                &mut writer,
                &mut send_buf,
                download,
                (seed, flow, sequence, 1)
            ),
        )?;
        writer.write_u8(0xa5).await?;
    }
    // The client half-close must preserve all data and the server's write half.
    writer.write_all(TRAILER).await?;
    writer.shutdown().await?;
    Ok(())
}

async fn connect(args: &Args, stats: &mut Stats) -> Result<TcpStream> {
    let socket = if args.source.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // Choose a source port at connect time so separate destinations can reuse
    // ports retained in TIME_WAIT by earlier workload cases.
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let enabled: libc::c_int = 1;
        // SAFETY: The socket owns a live descriptor. The pointer and length
        // describe an initialized integer copied synchronously by setsockopt.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BIND_ADDRESS_NO_PORT,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    socket.bind(SocketAddr::new(args.source, 0))?;
    let started = Instant::now();
    let mut stream = socket
        .connect(SocketAddr::new(args.target, args.port))
        .await?;
    record(&mut stats.connect, started.elapsed())?;
    stats.connections += 1;
    stream.set_nodelay(true)?;
    let mut banner = vec![0; BANNER.len()];
    stream.read_exact(&mut banner).await?;
    ensure!(banner == BANNER, "server-first banner differs");
    record(&mut stats.first_response, started.elapsed())?;
    Ok(stream)
}

pub async fn run(args: &Args, flow: u64) -> Result<Stats> {
    let mut stats = Stats::new()?;
    let started = Instant::now();
    let mut sequence = 0;
    let size = match args.workload {
        Workload::Churn | Workload::Sparse => 64,
        _ => args.bytes,
    };
    let mut send_buf = vec![0; 65536];
    let mut recv_buf = vec![0; 65536];
    let mut trailer = Vec::with_capacity(TRAILER.len());
    loop {
        let stream = connect(args, &mut stats).await?;
        let (mut reader, mut writer) = stream.into_split();
        while args.more(sequence, started) {
            let planned =
                started + Duration::from_millis(args.interval_ms).mul_f64(sequence as f64);
            if args.workload == Workload::Sparse {
                // Pacing models application inactivity, never readiness or completion.
                tokio::time::sleep_until(planned).await;
            }
            let sent = Instant::now();
            let code = match args.direction {
                Direction::Upload => 0,
                Direction::Download => 1,
                Direction::Duplex => 2,
            };
            let mut header = [0u8; 25];
            header[0] = code;
            header[1..9].copy_from_slice(&flow.to_be_bytes());
            header[9..17].copy_from_slice(&sequence.to_be_bytes());
            header[17..25].copy_from_slice(&(size as u64).to_be_bytes());
            writer.write_all(&header).await?;
            let upload = if args.direction == Direction::Download {
                0
            } else {
                size
            };
            let download = if args.direction == Direction::Upload {
                0
            } else {
                size
            };
            tokio::try_join!(
                send(
                    &mut writer,
                    &mut send_buf,
                    upload,
                    (args.seed, flow, sequence, 0)
                ),
                receive(
                    &mut reader,
                    &mut recv_buf,
                    download,
                    (args.seed, flow, sequence, 1)
                ),
            )?;
            ensure!(
                reader.read_u8().await? == 0xa5,
                "missing transaction acknowledgment"
            );
            record(&mut stats.latency, sent.elapsed())?;
            if args.workload == Workload::Sparse {
                record(&mut stats.scheduled, planned.elapsed())?;
            }
            stats.sent_bytes += upload as u64;
            stats.received_bytes += download as u64;
            stats.operations += 1;
            sequence += 1;
            if args.workload == Workload::Churn {
                break;
            }
        }
        if args.close_mode == CloseMode::HalfClose {
            writer.shutdown().await?;
        } else {
            writer.write_u8(3).await?;
        }
        trailer.clear();
        reader.read_to_end(&mut trailer).await?;
        ensure!(trailer == TRAILER, "half-close lost trailer or added bytes");
        writer.shutdown().await?;
        if !args.more(sequence, started) {
            break;
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[tokio::test]
    async fn tcp_packed_header_and_buffer_reuse_roundtrip_all_directions_and_close_modes() {
        for (direction, close_mode) in [
            ("upload", "half-close"),
            ("download", "exchange"),
            ("duplex", "half-close"),
            ("duplex", "exchange"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                stream.set_nodelay(true).unwrap();
                respond(stream, 7).await.unwrap();
            });
            let args = Args::parse_from([
                "plumbd-tun-traffic",
                "--source",
                "127.0.0.1",
                "--target",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--protocol",
                "tcp",
                "--workload",
                "bulk",
                "--direction",
                direction,
                "--close-mode",
                close_mode,
                "--rounds",
                "3",
                "--bytes",
                "70000",
                "--seed",
                "7",
            ]);
            let stats = run(&args, 42).await.unwrap();
            server.await.unwrap();
            assert_eq!(stats.operations, 3);
            let expected_upload = if direction == "download" {
                0
            } else {
                3 * 70000
            };
            let expected_download = if direction == "upload" { 0 } else { 3 * 70000 };
            assert_eq!(stats.sent_bytes, expected_upload);
            assert_eq!(stats.received_bytes, expected_download);
        }
    }
}
