use crate::{
    Device, Output, WireGuard, WireGuardConfig, WireGuardControl,
    control::{Input, Port},
};
use bytes::Bytes;
use gotatun_packet::Packet;
use plumbd_core::{Context, is_transient_udp_recv_error, server::DatagramSocket};
use plumbd_ip::{IpInterface, memory};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time};

type Datagram = (SocketAddr, Packet);
const QUEUE_PACKETS: usize = 256;

/// Validate the interface now and claim its bound UDP socket at stack startup.
pub fn bind<S>(
    config: WireGuardConfig,
    local: SocketAddr,
    open: impl FnOnce(&Context) -> io::Result<S> + Send + 'static,
) -> Result<WireGuard, String>
where
    S: AsRef<dyn DatagramSocket> + Send + 'static,
{
    let device = Device::new(config.private_key, config.peers, local, config.mtu)?;
    let (input, incoming) = mpsc::channel(QUEUE_PACKETS);
    let port = Arc::new(Port {
        admission: Default::default(),
        input,
    });
    let control = WireGuardControl(Arc::downgrade(&port));
    let interface = IpInterface::driven(
        config.name,
        config.mtu,
        QUEUE_PACKETS,
        move |admission, work, packets| {
            let socket = open(work)?;
            let started = port.admission.set(admission.clone());
            debug_assert!(started.is_ok());
            let work = work.clone();
            Ok(async move {
                device
                    .run(&work, socket.as_ref(), packets, &port.input, incoming)
                    .await
            })
        },
    );
    Ok(WireGuard { interface, control })
}

impl Device {
    pub(super) async fn run(
        self,
        work: &Context,
        socket: &dyn DatagramSocket,
        link: memory::Interface,
        input: &mpsc::Sender<Input>,
        incoming: mpsc::Receiver<Input>,
    ) -> io::Result<()> {
        let (output, outgoing) = mpsc::channel(QUEUE_PACKETS);
        // Keep the socket and its underlay lease here. The protocol task can
        // process another batch while the transport waits for the OS.
        let protocol = work
            .spawn(self.process(link, incoming, output))
            .map_err(io::Error::other)?;
        tokio::select! {
            error = receive(socket, input) => Err(error),
            sent = send(socket, outgoing) => {
                // Closing IP output ends the protocol task. Its final packets
                // still own their place in the UDP send queue until sent.
                sent?;
                protocol.await.map_err(io::Error::other)?.map_err(io::Error::other)
            }
        }
    }

    async fn process(
        mut self,
        (mut packets, input): memory::Interface,
        mut incoming: mpsc::Receiver<Input>,
        output: mpsc::Sender<Datagram>,
    ) {
        let mut timer = time::interval(Duration::from_millis(250));
        timer.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        // Both directions share a socket across peers. Drop on overload so a
        // blocked destination cannot also stall handshakes and timers.
        let emit = |packet: Output| match packet {
            Output::Network(to, packet) => {
                let _ = output.try_send((to, packet));
            }
            Output::Stack(packet) => {
                let _ = input.try_send(Bytes::from_owner(packet));
            }
        };
        loop {
            tokio::select! {
                event = incoming.recv() => match event {
                    Some(Input::Datagram(from, packet)) => self.incoming(from, packet, emit),
                    Some(Input::Peers(reply)) => {
                        let _ = reply.send(self.peers.iter().map(Into::into).collect());
                    }
                    Some(Input::UpdateEndpoint { key, endpoint, reply }) => {
                        let _ = reply.send(self.update_endpoint(key, endpoint));
                    }
                    None => return,
                },
                packet = packets.recv() => match packet {
                    Some(packet) => self.outgoing(Packet::from_bytes(packet.into()), emit),
                    None => return,
                },
                _ = timer.tick() => self.tick(emit),
            }
        }
    }
}

async fn receive(socket: &dyn DatagramSocket, input: &mpsc::Sender<Input>) -> io::Error {
    let mut buf = vec![0; u16::MAX as usize];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, from)) => {
                if let Ok(permit) = input.try_reserve() {
                    permit.send(Input::Datagram(from, Packet::copy_from(&buf[..n])));
                }
            }
            Err(err)
                if is_transient_udp_recv_error(&err)
                    || err.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(err) => return err,
        }
    }
}

async fn send(
    socket: &dyn DatagramSocket,
    mut packets: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    while let Some((peer, bytes)) = packets.recv().await {
        // Route, policy and path MTU failures apply to this datagram.
        // Only a closed transport invalidates every peer.
        if let Err(err) = socket.send_to(bytes.as_ref(), peer).await
            && matches!(
                err.kind(),
                io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
            )
        {
            return Err(err);
        }
    }
    Ok(())
}
