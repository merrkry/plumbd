//! Shared `quinn::AsyncUdpSocket` adapter bridging [`plumbd_core::UdpFlow`]
//! carriers into QUIC clients (used by DoQ and Hysteria 2).

use crate::{ProtoError, Result};
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{Context, CoreError, Endpoint, UdpFlow, UdpFlowReceiver, UdpFlowSender};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
};
use tokio::sync::Notify;

/// Sticky one-shot signal used by [`CarrierUdpSocket`] to notify a QUIC session
/// watcher when the underlying carrier `UdpFlow` closes, without lost wakeups.
#[derive(Default)]
pub struct ClosedSignal {
    closed: AtomicBool,
    notify: Notify,
}

impl ClosedSignal {
    pub fn signal(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    pub async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

/// Bridges a [`plumbd_core::UdpFlow`] carrier into a [`quinn::AsyncUdpSocket`]
/// so QUIC clients (DoQ, Hysteria 2) run uniformly over `SystemOutbound` or
/// chained proxy carriers (SOCKS5 / Shadowsocks 2022 / Hysteria 2).
pub struct CarrierUdpSocket {
    tx: UdpFlowSender,
    rx: Mutex<UdpFlowReceiver>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    on_closed: Arc<ClosedSignal>,
}

impl fmt::Debug for CarrierUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierUdpSocket")
            .field("remote_addr", &self.remote_addr)
            .finish()
    }
}

impl CarrierUdpSocket {
    pub fn new(flow: UdpFlow, remote_addr: SocketAddr, on_closed: Arc<ClosedSignal>) -> Self {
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
                self.on_closed.signal();
            }
            return Ok(());
        }
        for chunk in transmit.contents.chunks(stride) {
            if self.tx.try_send(Bytes::copy_from_slice(chunk)).is_err() && self.tx.is_closed() {
                self.on_closed.signal();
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
                    self.on_closed.signal();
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

/// Build a Quinn client endpoint over a [`UdpFlow`] carrier and complete the QUIC handshake.
/// Closes the endpoint if handshake fails or `ctx` is cancelled.
pub async fn connect_carrier(
    ctx: &Context,
    flow: UdpFlow,
    remote_addr: SocketAddr,
    sni: &str,
    client_cfg: quinn::ClientConfig,
    wrap: impl FnOnce(CarrierUdpSocket) -> Arc<dyn AsyncUdpSocket>,
) -> Result<(quinn::Endpoint, quinn::Connection, Arc<ClosedSignal>)> {
    struct CloseOnDrop(Option<quinn::Endpoint>);
    impl Drop for CloseOnDrop {
        fn drop(&mut self) {
            if let Some(ep) = self.0.take() {
                ep.close(0u32.into(), b"cancelled");
            }
        }
    }

    let on_closed = Arc::new(ClosedSignal::default());
    let socket = wrap(CarrierUdpSocket::new(flow, remote_addr, on_closed.clone()));
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(client_cfg);
    let mut cleanup = CloseOnDrop(Some(endpoint.clone()));

    let connecting = endpoint
        .connect(remote_addr, sni)
        .map_err(|err| ProtoError::InvalidConfig(format!("QUIC connect: {err}")))?;
    let connection = ctx
        .run(connecting)
        .await
        .map_err(CoreError::Cancelled)?
        .map_err(|err| ProtoError::Io(io::Error::other(err)))?;
    cleanup.0 = None;
    Ok((endpoint, connection, on_closed))
}
