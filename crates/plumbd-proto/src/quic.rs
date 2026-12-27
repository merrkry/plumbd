//! Shared `quinn::AsyncUdpSocket` adapter bridging [`plumbd_core::UdpFlow`]
//! carriers into QUIC clients (used by DoQ and Hysteria 2).

use crate::{ProtoError, Result};
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{
    ConnLease, Context, CoreError, Endpoint, UdpConn, UdpFlow, UdpFlowReceiver, UdpFlowSender,
};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::sync::Notify;

/// Bridges a [`plumbd_core::UdpFlow`] carrier into a [`quinn::AsyncUdpSocket`]
/// so QUIC clients (DoQ, Hysteria 2) run uniformly over `SystemOutbound` or
/// chained proxy carriers (SOCKS5 / Shadowsocks 2022 / Hysteria 2).
pub struct CarrierUdpSocket {
    tx: UdpFlowSender,
    rx: Mutex<UdpFlowReceiver>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    on_closed: Arc<Notify>,
}

impl fmt::Debug for CarrierUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierUdpSocket")
            .field("remote_addr", &self.remote_addr)
            .finish()
    }
}

impl CarrierUdpSocket {
    fn new(flow: UdpFlow, remote_addr: SocketAddr, on_closed: Arc<Notify>) -> Self {
        let (tx, rx) = flow.split();
        let local_ip = if remote_addr.is_ipv6() {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let local_addr = SocketAddr::new(local_ip, 0);
        Self {
            tx,
            rx: Mutex::new(rx),
            remote_addr,
            local_addr,
            on_closed,
        }
    }
}

impl AsyncUdpSocket for CarrierUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        #[derive(Debug)]
        struct ReadyPoller;
        impl UdpPoller for ReadyPoller {
            fn poll_writable(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let stride = transmit.segment_size.unwrap_or(transmit.contents.len());
        if stride == 0 {
            if self
                .tx
                .try_send(Bytes::copy_from_slice(transmit.contents))
                .is_err()
                && self.tx.is_closed()
            {
                // Signal closure asynchronously rather than returning a fatal error to Quinn
                // (which would kill ConnectionDriver without closing the Connection).
                self.on_closed.notify_one();
            }
            return Ok(());
        }
        for chunk in transmit.contents.chunks(stride) {
            if self.tx.try_send(Bytes::copy_from_slice(chunk)).is_err() && self.tx.is_closed() {
                self.on_closed.notify_one();
                break;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(first_buf) = bufs.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        let mut rx = self.rx.lock();
        loop {
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // Notify the session watcher to close `quinn::Connection` explicitly,
                    // keeping EndpointDriver alive until `connection.close()` completes.
                    self.on_closed.notify_one();
                    return Poll::Pending;
                }
                Poll::Ready(Some(pkt)) => {
                    if pkt.len() > first_buf.len() {
                        continue;
                    }
                    first_buf[..pkt.len()].copy_from_slice(&pkt);
                    meta[0] = RecvMeta {
                        addr: self.remote_addr,
                        len: pkt.len(),
                        stride: pkt.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

/// Synthetic remote `SocketAddr` for Quinn when the UDP carrier routes a domain endpoint.
pub fn carrier_remote_addr(server: &Endpoint) -> SocketAddr {
    match server {
        Endpoint::Ip(addr) => *addr,
        Endpoint::Domain { port, .. } => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port),
    }
}

/// Dial a UDP carrier and keep it alive until the session owner, carrier or
/// peer closes. Retained Quinn streams cannot keep the carrier open after that.
pub async fn connect_carrier(
    ctx: &Context,
    dial: impl AsyncFnOnce(&Context) -> plumbd_core::Result<UdpConn>,
    remote_addr: SocketAddr,
    sni: &str,
    client_cfg: quinn::ClientConfig,
    wrap: impl FnOnce(CarrierUdpSocket) -> Arc<dyn AsyncUdpSocket>,
    on_close: impl FnOnce(&quinn::Connection) + Send + 'static,
) -> Result<quinn::Connection> {
    struct CloseOnDrop(quinn::Endpoint);
    impl Drop for CloseOnDrop {
        fn drop(&mut self) {
            self.0.close(0u32.into(), b"carrier closed");
        }
    }

    let (carrier, close_carrier) = ctx.scoped_child();
    // On an already leased carrier, the dial context only bounds establishment.
    // Quinn can retain the socket after this session closes.
    let flow = dial(&carrier)
        .await?
        .with_lease(ConnLease::new(&carrier)?)
        .into_datapath(&carrier)
        .await?;
    // One observer at a time. notify_one stores a permit even if the carrier
    // closes before the handshake or its successor has started waiting.
    let closed = Arc::new(Notify::new());
    let socket = wrap(CarrierUdpSocket::new(flow, remote_addr, closed.clone()));
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(client_cfg);
    let endpoint = CloseOnDrop(endpoint);
    let connecting = endpoint
        .0
        .connect(remote_addr, sni)
        .map_err(|err| ProtoError::InvalidConfig(format!("QUIC connect: {err}")))?;
    let connection = tokio::select! {
        biased;
        cause = ctx.cancelled() => return Err(CoreError::Cancelled(cause).into()),
        () = closed.notified() => return Err(CoreError::Closed.into()),
        result = connecting => result.map_err(io::Error::other)?,
    };

    let session = connection.clone();
    ctx.spawn_cooperative(async move {
        let reason = tokio::select! {
            _ = carrier.cancelled() => b"cancelled".as_slice(),
            () = closed.notified() => b"carrier closed",
            _ = session.closed() => b"peer closed",
        };
        session.close(0u32.into(), reason);
        drop(endpoint);
        drop(close_carrier);
        on_close(&session);
    })
    .map_err(CoreError::Cancelled)?;
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn carrier_eof_during_the_handshake_reports_closure_without_waiting_for_quic_timeout() {
        let ctx = Context::background();
        let tls = crate::tls::client_config_tls13(None, vec![b"h3".to_vec()]).unwrap();
        let config = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).unwrap();
        let (flow, peer) = UdpFlow::pair(1024);
        let (send, _recv) = peer.split();
        drop(send);
        let mut wrapped = false;
        let start = tokio::time::Instant::now();
        let result = connect_carrier(
            &ctx,
            async move |_| Ok(UdpConn::established(flow, Default::default())),
            "127.0.0.1:443".parse().unwrap(),
            "localhost",
            quinn::ClientConfig::new(Arc::new(config)),
            |socket| {
                wrapped = true;
                Arc::new(socket)
            },
            |_| panic!("a failed handshake must not publish a connection"),
        )
        .await;
        assert!(wrapped, "the carrier must reach Quinn before EOF");
        assert!(
            matches!(result, Err(ProtoError::Core(CoreError::Closed))),
            "{:?}",
            result.err()
        );
        assert!(start.elapsed().is_zero());
        ctx.wait().await;
    }
}
