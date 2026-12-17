#![allow(
    dead_code,
    clippy::unwrap_used,
    reason = "shared integration test helpers used selectively per test binary"
)]

use plumbd_core::{
    AnyDialer, BoxFuture, Context, Endpoint, TcpConn, TcpDialer, UdpConn, UdpDialer,
};
use plumbd_engine::{Attachable, Attached, Engine, IpCidr, IpStack, Routing};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};

pub async fn spawn_tcp_echo(prefix: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let written = if prefix.is_empty() {
                        stream.write_all(&buf[..n]).await
                    } else {
                        let mut out = Vec::with_capacity(prefix.len() + n);
                        out.extend_from_slice(prefix);
                        out.extend_from_slice(&buf[..n]);
                        stream.write_all(&out).await
                    };
                    if written.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

pub async fn spawn_udp_echo(prefix: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if prefix.is_empty() {
                let _ = sock.send_to(&buf[..n], peer).await;
            } else {
                let mut reply = Vec::with_capacity(prefix.len() + n);
                reply.extend_from_slice(prefix);
                reply.extend_from_slice(&buf[..n]);
                let _ = sock.send_to(&reply, peer).await;
            }
        }
    });
    (addr, task)
}

pub fn self_signed_cert(host: &str) -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    (
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    )
}

pub fn single_link_stack<I: Attachable>(
    engine: &Engine,
    interface: I,
    addr: SocketAddr,
) -> (IpStack, Attached<I>) {
    let mut builder = engine.ip_stack();
    let link = builder.attach(interface).unwrap();
    let mut routing = Routing::default();
    routing
        .add_address(&link, IpCidr::new(addr.ip().into(), 24))
        .unwrap();
    (builder.start(routing).unwrap(), link)
}

pub struct CountingDialer {
    inner: Arc<dyn AnyDialer>,
    tcp_dials: Arc<AtomicUsize>,
    udp_dials: Option<Arc<AtomicUsize>>,
}

impl CountingDialer {
    pub fn tcp_only(inner: Arc<dyn AnyDialer>, tcp_dials: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            tcp_dials,
            udp_dials: None,
        }
    }

    pub fn both(
        inner: Arc<dyn AnyDialer>,
        tcp_dials: Arc<AtomicUsize>,
        udp_dials: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            inner,
            tcp_dials,
            udp_dials: Some(udp_dials),
        }
    }
}

impl TcpDialer<SocketAddr> for CountingDialer {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        self.tcp_dials.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move { self.inner.dial_tcp(ctx, &Endpoint::Ip(addr)).await })
    }
}

impl UdpDialer<SocketAddr> for CountingDialer {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        &addr: &'a SocketAddr,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
        if let Some(udp_dials) = &self.udp_dials {
            udp_dials.fetch_add(1, Ordering::AcqRel);
        }
        Box::pin(async move { self.inner.dial_udp(ctx, &Endpoint::Ip(addr)).await })
    }
}

impl AnyDialer for CountingDialer {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        self.udp_dials
            .is_some()
            .then_some(self as &dyn UdpDialer<SocketAddr>)
    }
}
