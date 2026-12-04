use crate::{DnsResolverId, EngineInner};
use bytes::Bytes;
use plumbd_core::{
    BoxFuture, BoxStream, Connector, Context, CoreError, Endpoint, PlatformHost, Result,
    ScopedStream, SocketHints, UdpFlow, queue,
};
use plumbd_proto::happy_eyeballs::{DEFAULT_ATTEMPT_DELAY, dial_happy_eyeballs, order_addresses};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

const UDP_RECV_BUF_SIZE: usize = 65_535;

/// Direct host network outbound with cross-platform socket protection hooks,
/// optional custom DNS resolution, and RFC 8305 Happy Eyeballs TCP dialing.
pub(crate) struct SystemOutbound {
    platform: Arc<dyn PlatformHost>,
    hints: SocketHints,
    dns: Option<(Weak<EngineInner>, DnsResolverId)>,
}

impl SystemOutbound {
    pub(crate) fn new(
        platform: Arc<dyn PlatformHost>,
        hints: SocketHints,
        dns: Option<(Weak<EngineInner>, DnsResolverId)>,
    ) -> Self {
        Self {
            platform,
            hints,
            dns,
        }
    }

    async fn resolve_domain(&self, ctx: &Context, host: &str, port: u16) -> Result<Vec<IpAddr>> {
        let ips = if let Some((engine_weak, resolver_id)) = &self.dns {
            let engine = engine_weak.upgrade().ok_or(CoreError::Closed)?;
            engine
                .resolve_ips(ctx, *resolver_id, host)
                .await
                .map_err(|err| match err {
                    crate::EngineError::Core(c) => c,
                    other => CoreError::Io(io::Error::other(other.to_string())),
                })?
        } else {
            let addrs = ctx
                .run(tokio::net::lookup_host((host, port)))
                .await
                .map_err(CoreError::Cancelled)??;
            order_addresses(addrs.map(|a| a.ip()))
        };
        if ips.is_empty() {
            return Err(CoreError::Io(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DNS resolution returned no addresses for '{host}'"),
            )));
        }
        Ok(ips)
    }

    async fn dial_tcp_addr(&self, ctx: &Context, addr: SocketAddr) -> Result<TcpStream> {
        dial_tcp_socket(&self.platform, &self.hints, ctx, addr).await
    }

    async fn open_udp_socket(&self, addr: SocketAddr) -> Result<UdpSocket> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let bind_addr: SocketAddr = match addr {
            SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
            SocketAddr::V6(_) => ([0; 16], 0).into(),
        };
        let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        raw.set_nonblocking(true)?;
        self.platform.configure_socket(&raw, &self.hints)?;
        raw.bind(&bind_addr.into())?;

        let socket = UdpSocket::from_std(raw.into())?;
        socket.connect(addr).await?;
        Ok(socket)
    }
}

impl Connector for SystemOutbound {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let stream = match target {
                Endpoint::Ip(addr) => self.dial_tcp_addr(ctx, *addr).await?,
                Endpoint::Domain { host, port } => {
                    let ips = self.resolve_domain(ctx, host, *port).await?;
                    if ips.len() == 1 {
                        self.dial_tcp_addr(ctx, SocketAddr::new(ips[0], *port))
                            .await?
                    } else {
                        let platform = self.platform.clone();
                        let hints = self.hints.clone();
                        dial_happy_eyeballs(
                            ctx,
                            ips,
                            *port,
                            DEFAULT_ATTEMPT_DELAY,
                            move |attempt_ctx, addr| {
                                let platform = platform.clone();
                                let hints = hints.clone();
                                Box::pin(async move {
                                    dial_tcp_socket(&platform, &hints, &attempt_ctx, addr).await
                                })
                            },
                        )
                        .await?
                    }
                }
            };
            let scoped = ScopedStream::new(ctx, stream)?;
            Ok(Box::pin(scoped) as BoxStream)
        })
    }

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<UdpFlow>> {
        Box::pin(async move {
            let socket = match target {
                Endpoint::Ip(addr) => Arc::new(self.open_udp_socket(*addr).await?),
                Endpoint::Domain { host, port } => {
                    let ips = self.resolve_domain(ctx, host, *port).await?;
                    let mut last_err = None;
                    let mut connected = None;
                    for ip in ips {
                        match self.open_udp_socket(SocketAddr::new(ip, *port)).await {
                            Ok(sock) => {
                                connected = Some(sock);
                                break;
                            }
                            Err(err) => {
                                last_err = Some(err);
                            }
                        }
                    }
                    Arc::new(connected.ok_or_else(|| {
                        last_err.unwrap_or_else(|| {
                            CoreError::Io(io::Error::new(
                                io::ErrorKind::AddrNotAvailable,
                                "no reachable UDP address",
                            ))
                        })
                    })?)
                }
            };
            let (caller_flow, driver_flow) = UdpFlow::pair(queue::INITIAL_BYTES);
            let (driver_tx, mut driver_rx) = driver_flow.split();

            let send_sock = socket.clone();
            let recv_sock = socket;

            ctx.spawn(async move {
                let send_loop = async {
                    while let Some(payload) = driver_rx.recv().await {
                        if send_sock.send(&payload).await.is_err() {
                            break;
                        }
                    }
                };
                let recv_loop = async {
                    let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
                    loop {
                        let Ok(n) = recv_sock.recv(&mut buf).await else {
                            break;
                        };
                        if driver_tx
                            .send(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                };
                tokio::select! {
                    () = send_loop => {}
                    () = recv_loop => {}
                }
            })?;

            Ok(caller_flow)
        })
    }
}

async fn dial_tcp_socket(
    platform: &Arc<dyn PlatformHost>,
    hints: &SocketHints,
    ctx: &Context,
    addr: SocketAddr,
) -> Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let raw = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    raw.set_nonblocking(true)?;
    raw.set_tcp_nodelay(true)?;
    platform.configure_socket(&raw, hints)?;

    let socket = TcpSocket::from_std_stream(raw.into());
    let stream = ctx
        .run(socket.connect(addr))
        .await
        .map_err(CoreError::Cancelled)??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}
