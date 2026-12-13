use super::IO_TIMEOUT;
use crate::netns::{CLIENT_V4, CLIENT_V6};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use plumbd_core::Endpoint;
use plumbd_proto::{socks5, socks5_addr};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

#[derive(Clone, Copy)]
pub(super) enum ClientPath {
    Socket(IpAddr),
    Socks5(SocketAddr),
}

pub(super) struct Client {
    socket: UdpSocket,
    // Keep the UDP ASSOCIATE control connection alive across destinations.
    control: Option<TcpStream>,
}

impl ClientPath {
    pub(super) async fn open(self) -> Result<Client> {
        match self {
            Self::Socket(ip) => Ok(Client {
                socket: UdpSocket::bind((ip, 0)).await?,
                control: None,
            }),
            Self::Socks5(server) => timeout(IO_TIMEOUT, associate(server))
                .await
                .context("SOCKS5 UDP ASSOCIATE timed out")?,
        }
    }
}

async fn associate(server: SocketAddr) -> Result<Client> {
    let mut control = TcpStream::connect(server).await?;
    control.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    control.read_exact(&mut method).await?;
    ensure!(method == [5, 0], "SOCKS5 method selection: {method:?}");
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut reply = [0; 3];
    control.read_exact(&mut reply).await?;
    ensure!(reply == [5, 0, 0], "UDP ASSOCIATE rejected: {reply:?}");
    let Endpoint::Ip(relay) = socks5_addr::read(&mut control).await? else {
        bail!("expected a SOCKS5 relay IP");
    };
    let socket = UdpSocket::bind((control.local_addr()?.ip(), 0)).await?;
    socket.connect(relay).await?;
    Ok(Client {
        socket,
        control: Some(control),
    })
}

impl Client {
    #[cfg(test)]
    pub(super) fn close_control(self) -> UdpSocket {
        drop(self.control.unwrap());
        self.socket
    }

    /// Observe the external source directly at the intended destination.
    pub(super) async fn send(&self, peer: &UdpSocket, payload: &[u8]) -> Result<SocketAddr> {
        let target = peer.local_addr()?;
        if self.control.is_some() {
            let packet = socks5::encode_udp_packet(&Endpoint::Ip(target), payload)?;
            self.socket.send(&packet).await?;
        } else {
            self.socket.send_to(payload, target).await?;
        }
        let mut buf = [0; 2048];
        let (n, mapped) = timeout(IO_TIMEOUT, peer.recv_from(&mut buf))
            .await
            .with_context(|| format!("no request at {target} for {payload:?}"))??;
        // Only TUN clients bind the reserved client addresses. A local route bypass would
        // otherwise look like a perfectly endpoint-independent mapping.
        ensure!(
            ![CLIENT_V4, CLIENT_V6].contains(&mapped.ip()),
            "request to {target} bypassed TUN"
        );
        ensure!(
            &buf[..n] == payload,
            "wrong request at {target} from {mapped}"
        );
        Ok(mapped)
    }

    pub(super) async fn receive(&self) -> Result<(SocketAddr, Bytes)> {
        let mut buf = [0; 2048];
        let (n, source) = self.socket.recv_from(&mut buf).await?;
        let wire = Bytes::copy_from_slice(&buf[..n]);
        if self.control.is_none() {
            return Ok((source, wire));
        }
        let (Endpoint::Ip(source), payload) = socks5::decode_udp_packet(&wire)? else {
            bail!("expected a SOCKS5 reply from an IP address");
        };
        Ok((source, payload))
    }

    pub(super) async fn reply(
        &self,
        peer: &UdpSocket,
        mapped: SocketAddr,
        tag: &[u8],
    ) -> Result<()> {
        let expected = peer.local_addr()?;
        peer.send_to(tag, mapped).await?;
        let (source, payload) = timeout(IO_TIMEOUT, self.receive())
            .await
            .with_context(|| format!("no reply from {expected} via {mapped} for {tag:?}"))??;
        ensure!(
            source == expected,
            "reply from {expected} reported as {source}"
        );
        ensure!(
            payload == tag,
            "wrong reply from {source}: {payload:?}, expected {tag:?}"
        );
        Ok(())
    }
}
