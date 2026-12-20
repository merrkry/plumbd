use super::{CLIENT, Result, SERVER, host, stream};
use plumbd_core::{Context, TcpCongestionControl};
use plumbd_ip::{PacketData, PacketSend, memory};
use plumbd_netstack::wire::{Ipv4Packet, TcpPacket};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    sync::mpsc,
    time::{Instant as Deadline, sleep_until},
};

const LOSS_INTERVAL: usize = 1000;

#[derive(Clone, Copy)]
pub(super) enum Sample {
    Clean,
    Loss,
    SustainedLoss,
}

// Timestamp batches on entry. Waiting before reading the next batch would
// turn a propagation delay into a throughput limit of one batch per RTT.
async fn propagate(
    input: &mut memory::Receiver,
    output: &mut memory::Sender,
    delay: Duration,
    mut loss: Option<&mut usize>,
) -> io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<(Deadline, Vec<PacketData>)>(2048);
    let enqueue = async move {
        loop {
            let mut batch = Vec::with_capacity(64);
            if input.recv_many(&mut batch, 64).await == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if let Some(data_packets) = loss.as_deref_mut() {
                batch.retain(|packet| {
                    let ip = Ipv4Packet::new_unchecked(packet.as_slice());
                    let tcp = TcpPacket::new_unchecked(ip.payload());
                    if tcp.payload().is_empty() {
                        return true;
                    }
                    *data_packets += 1;
                    !data_packets.is_multiple_of(LOSS_INTERVAL)
                });
            }
            tx.send((Deadline::now() + delay, batch))
                .await
                .map_err(io::Error::other)?;
        }
    };
    let deliver = async {
        while let Some((at, mut packets)) = rx.recv().await {
            if at > Deadline::now() {
                if delay < Duration::from_millis(1) {
                    // Tokio timers have millisecond granularity. Keep enqueue
                    // running while a blocking worker waits for this batch.
                    tokio::task::spawn_blocking(move || {
                        std::thread::sleep(at.saturating_duration_since(Deadline::now()));
                    })
                    .await
                    .map_err(io::Error::other)?;
                } else {
                    sleep_until(at).await;
                }
            }
            output.send_packets(&mut packets).await?;
        }
        Err(io::Error::from(io::ErrorKind::UnexpectedEof))
    };
    tokio::select! { result = enqueue => result, result = deliver => result }
}

pub(super) async fn tcp(
    rtt: Duration,
    sample: Sample,
    congestion: TcpCongestionControl,
) -> Result<f64> {
    let (warmup, measure, mut data_packets) = match sample {
        Sample::Clean => (1, 2, None),
        Sample::Loss => (1, 3, Some(0)),
        // Faster startup can move the first few losses into warmup.
        // Measure a second interval after repeated loss and recovery.
        Sample::SustainedLoss => (8, 8, Some(0)),
    };
    let (a, (mut from_a, mut to_a)) = memory::pair(512);
    let (b, (mut from_b, mut to_b)) = memory::pair(512);
    let client = host(CLIENT, a, congestion)?;
    let server = host(SERVER, b, congestion)?;
    let dialer = client.sockets().routed_dialer();
    let mut listener = server
        .sockets()
        .bind_tcp(SocketAddr::new(SERVER.into(), 8080))?
        .listen()?;
    let (ctx, cancel) = Context::root();
    let left = tokio::spawn(client.start(ctx.clone(), ctx.clone())?);
    let right = tokio::spawn(server.start(ctx.clone(), ctx)?);
    let transfer = async {
        let (tx, accepted) =
            tokio::try_join!(dialer.connect(listener.local_addr()), listener.accept())?;
        stream::mib_per_second(
            tx,
            accepted.stream,
            Duration::from_secs(warmup),
            Duration::from_secs(measure),
        )
        .await
    };
    let delay = rtt / 2;
    let rate = tokio::select! {
        result = propagate(&mut from_a, &mut to_b, delay, data_packets.as_mut()) => {
            result?;
            return Err("uplink ended early".into());
        }
        result = propagate(&mut from_b, &mut to_a, delay, None) => {
            result?;
            return Err("downlink ended early".into());
        }
        result = transfer => result?,
    };
    cancel.cancel();
    left.await??;
    right.await??;
    if let Some(data_packets) = data_packets {
        let rtt_ms = rtt.as_millis();
        let dropped = data_packets / LOSS_INTERVAL;
        assert!(dropped > 0, "sample ended before any loss");
        println!(
            "rtt_ms={rtt_ms} warmup_s={warmup} sample_s={measure} data_packets={data_packets} dropped={dropped}"
        );
    }
    Ok(rate)
}
