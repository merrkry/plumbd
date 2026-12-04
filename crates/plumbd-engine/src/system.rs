use bytes::Bytes;
use plumbd_core::{
    BoxFuture, BoxStream, Connector, Context, CoreError, Endpoint, PlatformHost, Result,
    ScopedStream, SocketHints, UdpFlow,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

const UDP_FLOW_CAPACITY: usize = 64;
const UDP_RECV_BUF_SIZE: usize = 65_535;

/// Direct host network outbound with cross-platform socket protection hooks.
pub(crate) struct SystemOutbound {
    platform: Arc<dyn PlatformHost>,
    hints: SocketHints,
}

impl SystemOutbound {
    pub(crate) fn new(platform: Arc<dyn PlatformHost>, hints: SocketHints) -> Self {
        Self { platform, hints }
    }

    async fn dial_tcp_addr(&self, ctx: &Context, addr: SocketAddr) -> Result<TcpStream> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let raw = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        raw.set_nonblocking(true)?;
        raw.set_tcp_nodelay(true)?;
        self.platform.configure_socket(&raw, &self.hints)?;

        let socket = TcpSocket::from_std_stream(raw.into());
        let stream = ctx
            .run(socket.connect(addr))
            .await
            .map_err(CoreError::Cancelled)??;
        let _ = stream.set_nodelay(true);
        Ok(stream)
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
            let addr = match target {
                Endpoint::Ip(addr) => *addr,
                Endpoint::Domain { .. } => {
                    return Err(CoreError::Unsupported(
                        "system outbound requires resolved IP target",
                    ));
                }
            };
            let stream = self.dial_tcp_addr(ctx, addr).await?;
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
            let addr = match target {
                Endpoint::Ip(addr) => *addr,
                Endpoint::Domain { .. } => {
                    return Err(CoreError::Unsupported(
                        "system outbound requires resolved IP target",
                    ));
                }
            };
            let socket = Arc::new(self.open_udp_socket(addr).await?);
            let (caller_flow, driver_flow) = UdpFlow::pair(UDP_FLOW_CAPACITY);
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
