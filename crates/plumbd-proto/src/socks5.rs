//! RFC 1928 / RFC 1929 SOCKS5 outbound (`socks5-outbound` feature) and inbound (`socks5-inbound` feature) proxy.
//!
//! Follows `docs/conformance/socks5.md`: the server reports its local inbound TCP
//! endpoint in `CONNECT` replies so admission remains decoupled from routing.

use crate::{
    Credentials, HANDSHAKE_TIMEOUT, ProtoError, Result, socks5_addr, with_handshake_timeout,
};
use bytes::Bytes;
#[cfg(feature = "socks5-outbound")]
use plumbd_core::{
    AnyDialer, ConnMeta, Context, DomainEndpoint, TcpConn, TcpDialer, UdpConn, UdpDialer,
};
use plumbd_core::{BoxStream, CancelCause, CoreError, Endpoint, UdpFlow, queue};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xff;
const USERPASS_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const REP_SUCCEEDED: u8 = 0x00;
#[cfg(feature = "socks5-inbound")]
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
#[cfg(feature = "socks5-inbound")]
const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;
const MAX_UDP_WIRE: usize = 65507;

/// Encode a SOCKS5 UDP datagram header (`[0, 0, 0, ATYP, ...addr..., port]`) + payload.
pub fn encode_udp_packet(target: &Endpoint, payload: &[u8]) -> Result<Bytes> {
    let header_len = 3 + socks5_addr::encoded_len(target)?;
    if header_len + payload.len() > MAX_UDP_WIRE {
        return Err(ProtoError::Protocol(
            "SOCKS5 UDP datagram exceeds 65507 bytes".into(),
        ));
    }
    let mut buf = Vec::with_capacity(header_len + payload.len());
    buf.extend_from_slice(&[0x00, 0x00, 0x00]);
    socks5_addr::encode(target, &mut buf)?;
    buf.extend_from_slice(payload);
    Ok(Bytes::from(buf))
}

/// Decode a SOCKS5 UDP datagram, returning `(target, payload)`.
pub fn decode_udp_packet(wire: &Bytes) -> Result<(Endpoint, Bytes)> {
    if wire.len() < 4 {
        return Err(ProtoError::Protocol("truncated SOCKS5 UDP header".into()));
    }
    if wire[0] != 0 || wire[1] != 0 {
        return Err(ProtoError::Protocol("non-zero SOCKS5 UDP RSV field".into()));
    }
    if wire[2] != 0 {
        return Err(ProtoError::Protocol(
            "SOCKS5 UDP fragmentation is not supported".into(),
        ));
    }
    let (target, consumed) = socks5_addr::decode(&wire[3..])?;
    Ok((target, wire.slice(3 + consumed..)))
}

/// Marker for a TCP-only [`Socks5Connector`] without a UDP relay carrier.
#[cfg(feature = "socks5-outbound")]
#[derive(Debug, Clone, Copy, Default)]
pub struct NoUdp;

/// Typed IP-only UDP relay carrier slot for [`Socks5Connector::new`].
#[cfg(feature = "socks5-outbound")]
#[derive(Debug, Clone, Copy)]
pub struct IpUdp<U>(pub U);

/// General [`Endpoint`]-capable UDP relay carrier slot for [`Socks5Connector::with_endpoint_udp`].
#[cfg(feature = "socks5-outbound")]
#[derive(Debug, Clone, Copy)]
pub struct EndpointUdp<U>(pub U);

#[cfg(feature = "socks5-outbound")]
mod sealed {
    use super::*;

    pub trait Socks5UdpCarrier: Send + Sync + 'static {
        fn dial_relay<'a>(
            &'a self,
            ctx: &'a Context,
            relay: &'a Endpoint,
        ) -> plumbd_core::BoxFuture<'a, plumbd_core::Result<UdpConn>>;
    }

    impl<U: UdpDialer<SocketAddr> + 'static> Socks5UdpCarrier for IpUdp<U> {
        fn dial_relay<'a>(
            &'a self,
            ctx: &'a Context,
            relay: &'a Endpoint,
        ) -> plumbd_core::BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            match relay {
                Endpoint::Ip(addr) => self.0.dial_udp(ctx, addr),
                Endpoint::Domain { .. } => Box::pin(std::future::ready(Err(
                    CoreError::InvalidTarget(
                        "SOCKS5 UDP relay returned a domain address, which this IP-only UDP carrier cannot dial".into(),
                    ),
                ))),
            }
        }
    }

    impl<U: UdpDialer<Endpoint> + 'static> Socks5UdpCarrier for EndpointUdp<U> {
        fn dial_relay<'a>(
            &'a self,
            ctx: &'a Context,
            relay: &'a Endpoint,
        ) -> plumbd_core::BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            self.0.dial_udp(ctx, relay)
        }
    }
}

#[cfg(feature = "socks5-outbound")]
struct Socks5Inner<S, T, U> {
    server: S,
    credentials: Option<Credentials>,
    tcp_carrier: T,
    udp_carrier: U,
}

/// SOCKS5 outbound client chaining over generic TCP (and optional UDP) carriers.
#[cfg(feature = "socks5-outbound")]
pub struct Socks5Connector<S, T, U = NoUdp> {
    inner: Arc<Socks5Inner<S, T, U>>,
}

#[cfg(feature = "socks5-outbound")]
impl<S, T, U> Clone for Socks5Connector<S, T, U> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

#[cfg(feature = "socks5-outbound")]
impl<S, T> Socks5Connector<S, T, NoUdp>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
{
    /// Create a TCP-only SOCKS5 outbound (for example, chained over an HTTP proxy).
    pub fn tcp_only(server: S, credentials: Option<Credentials>, tcp_carrier: T) -> Self {
        Self {
            inner: Arc::new(Socks5Inner {
                server,
                credentials,
                tcp_carrier,
                udp_carrier: NoUdp,
            }),
        }
    }
}

#[cfg(feature = "socks5-outbound")]
impl<S, T, U> Socks5Connector<S, T, IpUdp<U>>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: UdpDialer<SocketAddr> + 'static,
{
    /// Create a SOCKS5 outbound supporting TCP CONNECT and UDP ASSOCIATE over a
    /// typed IP UDP relay carrier.
    pub fn new(
        server: S,
        credentials: Option<Credentials>,
        tcp_carrier: T,
        udp_carrier: U,
    ) -> Self {
        Self {
            inner: Arc::new(Socks5Inner {
                server,
                credentials,
                tcp_carrier,
                udp_carrier: IpUdp(udp_carrier),
            }),
        }
    }
}

#[cfg(feature = "socks5-outbound")]
impl<S, T, U> Socks5Connector<S, T, EndpointUdp<U>>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: UdpDialer<Endpoint> + 'static,
{
    /// Create a SOCKS5 outbound whose UDP relay carrier accepts general [`Endpoint`]
    /// targets (supporting both IP and domain `BND.ADDR` relay replies).
    pub fn with_endpoint_udp(
        server: S,
        credentials: Option<Credentials>,
        tcp_carrier: T,
        udp_carrier: U,
    ) -> Self {
        Self {
            inner: Arc::new(Socks5Inner {
                server,
                credentials,
                tcp_carrier,
                udp_carrier: EndpointUdp(udp_carrier),
            }),
        }
    }
}

#[cfg(feature = "socks5-outbound")]
async fn socks5_handshake_command(
    credentials: Option<&Credentials>,
    ctx: &Context,
    stream: &mut BoxStream,
    cmd: u8,
    target: &Endpoint,
) -> Result<Endpoint> {
    with_handshake_timeout(ctx, HANDSHAKE_TIMEOUT, async {
        if let Some(creds) = credentials {
            if creds.username.is_empty()
                || creds.username.len() > 255
                || creds.password.is_empty()
                || creds.password.len() > 255
            {
                return Err(ProtoError::InvalidConfig(
                    "SOCKS5 username and password must be 1..=255 bytes".into(),
                ));
            }
            stream
                .write_all(&[VERSION, 2, AUTH_NONE, AUTH_USERPASS])
                .await?;
        } else {
            stream.write_all(&[VERSION, 1, AUTH_NONE]).await?;
        }
        stream.flush().await?;

        let mut method_reply = [0u8; 2];
        stream.read_exact(&mut method_reply).await?;
        if method_reply[0] != VERSION {
            return Err(ProtoError::Protocol(format!(
                "unexpected SOCKS version {}",
                method_reply[0]
            )));
        }
        match method_reply[1] {
            AUTH_NONE => {}
            AUTH_USERPASS => {
                let Some(creds) = credentials else {
                    return Err(ProtoError::AuthFailed);
                };
                let mut auth = Vec::with_capacity(3 + creds.username.len() + creds.password.len());
                auth.push(USERPASS_VERSION);
                auth.push(creds.username.len() as u8);
                auth.extend_from_slice(creds.username.as_bytes());
                auth.push(creds.password.len() as u8);
                auth.extend_from_slice(creds.password.as_bytes());
                stream.write_all(&auth).await?;
                stream.flush().await?;

                let mut auth_reply = [0u8; 2];
                stream.read_exact(&mut auth_reply).await?;
                if auth_reply[1] != 0 {
                    return Err(ProtoError::AuthFailed);
                }
            }
            AUTH_NO_ACCEPTABLE => return Err(ProtoError::AuthFailed),
            other => {
                return Err(ProtoError::Protocol(format!(
                    "unsupported SOCKS5 auth method {other:#x}"
                )));
            }
        }

        let mut req = Vec::with_capacity(3 + socks5_addr::encoded_len(target)?);
        req.extend_from_slice(&[VERSION, cmd, 0x00]);
        socks5_addr::encode(target, &mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut reply_head = [0u8; 3];
        stream.read_exact(&mut reply_head).await?;
        if reply_head[0] != VERSION || reply_head[2] != 0x00 {
            return Err(ProtoError::Protocol("malformed SOCKS5 reply header".into()));
        }
        let bound = socks5_addr::read(stream).await?;
        if reply_head[1] != REP_SUCCEEDED {
            return Err(ProtoError::Protocol(format!(
                "SOCKS5 command {cmd:#x} failed with reply code {:#x}",
                reply_head[1]
            )));
        }
        Ok(bound)
    })
    .await
}

#[cfg(feature = "socks5-outbound")]
impl<S, T, U> Socks5Connector<S, T, U>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: Send + Sync + 'static,
{
    fn dial_tcp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        socks5_addr::encoded_len(&target)
            .map_err(|err| CoreError::InvalidTarget(err.to_string()))?;
        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        Ok(TcpConn::lazy(meta, move |dial_ctx, conn_ctx| {
            Box::pin(async move {
                let mut carrier_conn = inner.tcp_carrier.dial_tcp(&conn_ctx, &inner.server).await?;
                carrier_conn.establish_with(&dial_ctx, &conn_ctx).await?;
                let mut stream = carrier_conn.into_datapath(&conn_ctx).await?;
                let _bound = socks5_handshake_command(
                    inner.credentials.as_ref(),
                    &dial_ctx,
                    &mut stream,
                    CMD_CONNECT,
                    &target,
                )
                .await
                .map_err(CoreError::from)?;
                Ok((stream, remote_addr))
            })
        }))
    }
}

#[cfg(feature = "socks5-outbound")]
impl<S, T, U> Socks5Connector<S, T, U>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: sealed::Socks5UdpCarrier,
{
    fn dial_udp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<UdpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        socks5_addr::encoded_len(&target)
            .map_err(|err| CoreError::InvalidTarget(err.to_string()))?;
        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        Ok(UdpConn::lazy(meta, move |dial_ctx, conn_ctx| {
            Box::pin(async move {
                let (flow_ctx, flow_cancel) = conn_ctx.child();
                let tracking = flow_ctx.track().map_err(CoreError::Cancelled)?;
                let dial_link = dial_ctx.after_cancel({
                    let cancel = flow_cancel.clone();
                    move |cause| cancel.cancel_with(cause)
                });

                let mut control_conn = inner.tcp_carrier.dial_tcp(&flow_ctx, &inner.server).await?;
                control_conn.establish(&flow_ctx).await?;
                let control_remote_addr = control_conn.remote_addr();
                let mut control = control_conn.into_datapath(&flow_ctx).await?;
                let unspecified =
                    Endpoint::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                let relay_raw = socks5_handshake_command(
                    inner.credentials.as_ref(),
                    &flow_ctx,
                    &mut control,
                    CMD_UDP_ASSOCIATE,
                    &unspecified,
                )
                .await
                .map_err(CoreError::from)?;

                let relay_port = relay_raw.port();
                if relay_port == 0 {
                    return Err(CoreError::Io(std::io::Error::other(
                        "SOCKS5 UDP ASSOCIATE returned port 0",
                    )));
                }
                let server_endpoint: Endpoint = inner.server.clone().into();
                let relay = match relay_raw {
                    Endpoint::Ip(addr) if addr.ip().is_unspecified() => match control_remote_addr {
                        Some(server_addr) => {
                            Endpoint::Ip(SocketAddr::new(server_addr.ip(), relay_port))
                        }
                        None => match &server_endpoint {
                            Endpoint::Ip(server_addr) => {
                                Endpoint::Ip(SocketAddr::new(server_addr.ip(), relay_port))
                            }
                            Endpoint::Domain { host, .. } => Endpoint::Domain {
                                host: host.clone(),
                                port: relay_port,
                            },
                        },
                    },
                    other => other,
                };

                let udp_carrier = inner
                    .udp_carrier
                    .dial_relay(&flow_ctx, &relay)
                    .await?
                    .into_datapath(&flow_ctx)
                    .await?;
                drop(dial_link);
                let (carrier_tx, mut carrier_rx) = udp_carrier.split();

                let (app_flow, internal_flow) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (to_app, mut from_app) = internal_flow.split();
                let target_owned = target;

                let cancel_for_task = flow_cancel.clone();
                flow_ctx
                    .spawn(async move {
                        let _cancel_on_drop =
                            cancel_for_task.cancel_on_drop(CancelCause::Cancelled);
                        let mut ctrl_buf = [0u8; 1];
                        let mut up_batch = Vec::with_capacity(32);
                        let mut down_batch = Vec::with_capacity(32);

                        let up = async {
                            while from_app.recv_many(&mut up_batch, 32).await != 0 {
                                for payload in up_batch.drain(..) {
                                    let Ok(wire) = encode_udp_packet(&target_owned, &payload)
                                    else {
                                        continue;
                                    };
                                    if carrier_tx.send(wire).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        };
                        let down = async {
                            while carrier_rx.recv_many(&mut down_batch, 32).await != 0 {
                                for wire in down_batch.drain(..) {
                                    let Ok((_src, payload)) = decode_udp_packet(&wire) else {
                                        continue;
                                    };
                                    if to_app.send(payload).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        };
                        let control_watch = async {
                            let _ = control.read(&mut ctrl_buf).await;
                        };

                        tokio::select! {
                            () = up => {}
                            () = down => {}
                            () = control_watch => {}
                        }
                    })
                    .map_err(CoreError::Cancelled)?;

                let cancel_on_drop = flow_cancel.cancel_on_drop(CancelCause::Cancelled);
                Ok((
                    app_flow.push_lifetime(&flow_ctx, tracking, cancel_on_drop, None),
                    remote_addr,
                ))
            })
        }))
    }
}

#[cfg(feature = "socks5-outbound")]
plumbd_core::impl_endpoint_dialers!(
    tcp for [S, T, U] Socks5Connector<S, T, U>
    where [S: Send + Sync + 'static, T: TcpDialer<S> + 'static, U: Send + Sync + 'static]
    via dial_tcp_endpoint
);

#[cfg(feature = "socks5-outbound")]
plumbd_core::impl_endpoint_dialers!(
    udp for [S, T, U] Socks5Connector<S, T, U>
    where [S: Into<Endpoint> + Clone + Send + Sync + 'static, T: TcpDialer<S> + 'static, U: sealed::Socks5UdpCarrier]
    via dial_udp_endpoint
);

#[cfg(feature = "socks5-outbound")]
impl<S, T> AnyDialer for Socks5Connector<S, T, NoUdp>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}

#[cfg(feature = "socks5-outbound")]
impl<S, T, U> AnyDialer for Socks5Connector<S, T, U>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: sealed::Socks5UdpCarrier,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

#[cfg(feature = "socks5-inbound")]
pub mod server {
    use super::*;
    use crate::is_transient_udp_recv_error;
    use ahash::AHashMap;
    use plumbd_core::{Activity, Context, Graceful, InboundHandler};
    use std::time::Duration;
    use tokio::{
        net::{TcpListener, UdpSocket},
        sync::{Semaphore, mpsc},
    };

    const MAX_CONCURRENT_HANDSHAKES: usize = 1024;
    const MAX_UDP_DESTINATIONS: usize = 4096;
    pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

    enum Command {
        Connect(Endpoint),
        UdpAssociate(Endpoint),
        Unsupported,
    }

    fn canonical_addr(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    }

    /// Bind and spawn a SOCKS5 inbound listener supporting TCP `CONNECT` and `UDP ASSOCIATE`.
    pub async fn spawn(
        listen: SocketAddr,
        credentials: Option<Credentials>,
        udp_idle_timeout: Duration,
        graceful: Graceful,
        handler: Arc<dyn InboundHandler>,
    ) -> Result<SocketAddr> {
        if udp_idle_timeout.is_zero() {
            return Err(ProtoError::InvalidConfig(
                "SOCKS5 UDP idle timeout must be positive".into(),
            ));
        }
        let listener = TcpListener::bind(listen).await?;
        let local_addr = listener.local_addr()?;
        let admission = graceful.admission().clone();
        let work = graceful.work().clone();
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));

        work.clone()
            .spawn_unaborted(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = admission.cancelled() => break,
                        res = listener.accept() => res,
                    };
                    let (tcp, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "SOCKS5 inbound accept failed");
                            continue;
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    let (session_ctx, session_cancel) = work.child();
                    let handler = handler.clone();
                    let credentials = credentials.clone();
                    let admission = admission.clone();
                    let peer = canonical_addr(peer);
                    let tcp_local = canonical_addr(tcp.local_addr().unwrap_or(local_addr));
                    let task_ctx = session_ctx.clone();

                    let _ = session_ctx.spawn(async move {
                        let _cancel_on_drop = session_cancel.cancel_on_drop(CancelCause::Cancelled);
                        let mut stream: BoxStream = Box::pin(tcp);
                        let cmd = with_handshake_timeout(&admission, HANDSHAKE_TIMEOUT, async {
                            handshake(&mut stream, credentials.as_ref()).await
                        })
                        .await;
                        drop(permit);
                        let Ok(cmd) = cmd else {
                            return;
                        };
                        match cmd {
                            Command::Connect(destination) => {
                                let request = plumbd_core::IncomingTcp::pending(
                                    peer,
                                    destination,
                                    stream,
                                    move |mut stream, reply| {
                                        Box::pin(async move {
                                            let rep = match reply {
                                                plumbd_core::TcpReply::Accept => REP_SUCCEEDED,
                                                plumbd_core::TcpReply::Reject => 0x02,
                                            };
                                            write_reply(&mut stream, rep, tcp_local).await?;
                                            Ok(stream)
                                        })
                                    },
                                );
                                handler.handle_tcp(&task_ctx, request).await;
                            }
                            Command::UdpAssociate(advertised) => {
                                run_udp_associate(
                                    &admission,
                                    &task_ctx,
                                    stream,
                                    tcp_local,
                                    canonical_addr(peer),
                                    advertised,
                                    udp_idle_timeout,
                                    handler,
                                )
                                .await;
                            }
                            Command::Unsupported => {}
                        }
                    });
                }
            })
            .map_err(|_| ProtoError::Core(CoreError::Closed))?;

        Ok(local_addr)
    }

    async fn write_reply(stream: &mut BoxStream, rep: u8, bind_addr: SocketAddr) -> Result<()> {
        let endpoint = Endpoint::Ip(bind_addr);
        let mut reply = Vec::with_capacity(3 + socks5_addr::encoded_len(&endpoint)?);
        reply.extend_from_slice(&[VERSION, rep, 0x00]);
        socks5_addr::encode(&endpoint, &mut reply)?;
        stream.write_all(&reply).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn handshake(stream: &mut BoxStream, expected: Option<&Credentials>) -> Result<Command> {
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting[0] != VERSION || greeting[1] == 0 {
            return Err(ProtoError::Protocol("invalid SOCKS5 greeting".into()));
        }
        let mut methods = vec![0u8; usize::from(greeting[1])];
        stream.read_exact(&mut methods).await?;

        let selected = match expected {
            Some(_) if methods.contains(&AUTH_USERPASS) => AUTH_USERPASS,
            None if methods.contains(&AUTH_NONE) => AUTH_NONE,
            _ => {
                let _ = stream.write_all(&[VERSION, AUTH_NO_ACCEPTABLE]).await;
                let _ = stream.flush().await;
                return Err(ProtoError::AuthFailed);
            }
        };
        stream.write_all(&[VERSION, selected]).await?;
        stream.flush().await?;

        if selected == AUTH_USERPASS {
            let mut auth_head = [0u8; 2];
            stream.read_exact(&mut auth_head).await?;
            if auth_head[0] != USERPASS_VERSION {
                return Err(ProtoError::Protocol("invalid RFC 1929 auth version".into()));
            }
            let mut user_bytes = vec![0u8; usize::from(auth_head[1])];
            stream.read_exact(&mut user_bytes).await?;
            let pass_len = stream.read_u8().await?;
            let mut pass_bytes = vec![0u8; usize::from(pass_len)];
            stream.read_exact(&mut pass_bytes).await?;

            let ok = match (
                expected,
                std::str::from_utf8(&user_bytes),
                std::str::from_utf8(&pass_bytes),
            ) {
                (Some(creds), Ok(u), Ok(p)) => creds.matches(u, p),
                _ => false,
            };
            stream.write_all(&[USERPASS_VERSION, u8::from(!ok)]).await?;
            stream.flush().await?;
            if !ok {
                return Err(ProtoError::AuthFailed);
            }
        }

        let mut req_head = [0u8; 3];
        stream.read_exact(&mut req_head).await?;
        if req_head[0] != VERSION || req_head[2] != 0x00 {
            return Err(ProtoError::Protocol(
                "malformed SOCKS5 request header".into(),
            ));
        }
        let destination = match socks5_addr::read(stream).await {
            Ok(dest) => dest,
            Err(err) => {
                let zero = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                let _ = write_reply(stream, REP_ADDRESS_TYPE_NOT_SUPPORTED, zero).await;
                return Err(err);
            }
        };
        match req_head[1] {
            CMD_CONNECT => Ok(Command::Connect(destination)),
            CMD_UDP_ASSOCIATE => Ok(Command::UdpAssociate(destination)),
            _ => {
                let zero = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                let _ = write_reply(stream, REP_COMMAND_NOT_SUPPORTED, zero).await;
                Ok(Command::Unsupported)
            }
        }
    }

    struct AssocFlow {
        tx: queue::Sender<Bytes>,
        activity: Activity,
        generation: u64,
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "UDP association ties control TCP, UDP socket, and admission/session contexts"
    )]
    async fn run_udp_associate(
        admission: &Context,
        session_ctx: &Context,
        mut control: BoxStream,
        tcp_local: SocketAddr,
        client_tcp: SocketAddr,
        advertised: Endpoint,
        idle_timeout: Duration,
        handler: Arc<dyn InboundHandler>,
    ) {
        let bind_ip = tcp_local.ip();
        let Ok(udp_sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
            return;
        };
        let Ok(udp_local) = udp_sock.local_addr() else {
            return;
        };
        let udp_local = canonical_addr(udp_local);
        if write_reply(&mut control, REP_SUCCEEDED, udp_local)
            .await
            .is_err()
        {
            return;
        }
        let udp_sock = Arc::new(udp_sock);
        let mut pinned_peer: Option<SocketAddr> =
            (advertised.port() != 0).then_some(SocketAddr::new(client_tcp.ip(), advertised.port()));
        let mut flows: AHashMap<Endpoint, AssocFlow> = AHashMap::new();
        let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(Endpoint, u64)>();
        let mut next_gen = 0u64;
        let mut recv_buf = vec![0u8; 65536];
        let mut ctrl_byte = [0u8; 1];

        loop {
            tokio::select! {
                biased;
                _ = admission.cancelled() => break,
                _ = session_ctx.cancelled() => break,
                _ = control.read(&mut ctrl_byte) => break,
                Some((dest, generation)) = done_rx.recv() => {
                    if flows.get(&dest).is_some_and(|e| e.generation == generation) {
                        flows.remove(&dest);
                    }
                }
                recv = udp_sock.recv_from(&mut recv_buf) => {
                    let (n, raw_from) = match recv {
                        Ok(pair) => pair,
                        Err(err) if is_transient_udp_recv_error(&err) => continue,
                        Err(_) => break,
                    };
                    let from = canonical_addr(raw_from);
                    let expected_peer = match pinned_peer {
                        Some(peer) => peer,
                        None => {
                            if from.ip() != client_tcp.ip() || from.port() == 0 {
                                continue;
                            }
                            from
                        }
                    };
                    if from != expected_peer {
                        continue;
                    }
                    let wire = Bytes::copy_from_slice(&recv_buf[..n]);
                    let Ok((destination, payload)) = decode_udp_packet(&wire) else {
                        continue;
                    };
                    if pinned_peer.is_none() {
                        pinned_peer = Some(from);
                    }

                    if let Some(entry) = flows.get(&destination) {
                        if entry.tx.try_send(payload.clone()).is_ok() {
                            entry.activity.record();
                            continue;
                        }
                        if !entry.tx.is_closed() {
                            // Backpressure drop without tearing down the association.
                            continue;
                        }
                        flows.remove(&destination);
                    }
                    if flows.len() >= MAX_UDP_DESTINATIONS {
                        continue;
                    }

                    next_gen = next_gen.wrapping_add(1);
                    let generation = next_gen;
                    let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                    let (out_tx, mut out_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                    let _ = in_tx.try_send(payload);
                    let activity = Activity::default();
                    activity.record();
                    flows.insert(
                        destination.clone(),
                        AssocFlow {
                            tx: in_tx,
                            activity: activity.clone(),
                            generation,
                        },
                    );

                    let (flow_ctx, flow_cancel) = session_ctx.child();
                    let handler_fut = handler.handle_udp(
                        &flow_ctx,
                        raw_from,
                        destination.clone(),
                        UdpFlow::new(out_tx, in_rx),
                    );
                    let sock = udp_sock.clone();
                    let dest_for_reply = destination.clone();
                    let done_tx = done_tx.clone();
                    let admission = admission.clone();
                    let _ = flow_ctx.spawn_unaborted(async move {
                        let _cancel_on_drop = flow_cancel.clone().cancel_on_drop(CancelCause::Cancelled);
                        let reply_loop = async {
                            let mut batch = Vec::with_capacity(32);
                            while out_rx.recv_many(&mut batch, 32).await != 0 {
                                for reply_payload in batch.drain(..) {
                                    let Ok(wire) = encode_udp_packet(&dest_for_reply, &reply_payload) else {
                                        continue;
                                    };
                                    if sock.send_to(&wire, raw_from).await.is_ok() {
                                        activity.record();
                                    }
                                }
                            }
                        };
                        let watch = async {
                            tokio::select! {
                                biased;
                                _ = admission.cancelled() => {}
                                () = activity.until_idle(idle_timeout) => {}
                                () = reply_loop => {}
                            }
                            flow_cancel.cancel();
                        };
                        tokio::join!(handler_fut, watch);
                        let _ = done_tx.send((dest_for_reply, generation));
                    });
                }
            }
        }
        flows.clear();
    }
}

#[cfg(test)]
#[cfg(all(feature = "socks5-inbound", feature = "socks5-outbound"))]
mod tests {
    use super::*;
    use plumbd_core::{BoxFuture, Graceful, InboundHandler};
    use tokio::net::{TcpStream, UdpSocket};

    #[derive(Clone, Copy)]
    struct DirectCarrier;
    impl TcpDialer<SocketAddr> for DirectCarrier {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move {
                Ok(TcpConn::established(
                    Box::pin(TcpStream::connect(addr).await?) as BoxStream,
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    impl UdpDialer<SocketAddr> for DirectCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move {
                let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
                sock.connect(addr).await?;
                let (flow_ctx, flow_cancel) = ctx.child();
                let tracking = flow_ctx.track().map_err(CoreError::Cancelled)?;
                let (app, internal) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (to_app, mut from_app) = internal.split();
                let cancel_task = flow_cancel.clone();
                flow_ctx
                    .spawn(async move {
                        let _guard = cancel_task.cancel_on_drop(CancelCause::Cancelled);
                        let mut buf = vec![0u8; 65536];
                        let s1 = sock.clone();
                        let up = async move {
                            while let Some(pkt) = from_app.recv().await {
                                if s1.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async move {
                            while let Ok(n) = sock.recv(&mut buf).await {
                                if to_app
                                    .send(Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        };
                        tokio::select! { () = up => {} () = down => {} }
                    })
                    .map_err(CoreError::Cancelled)?;
                let cancel_on_drop = flow_cancel.cancel_on_drop(CancelCause::Cancelled);
                Ok(UdpConn::established(
                    app.push_lifetime(&flow_ctx, tracking, cancel_on_drop, None),
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    impl AnyDialer for DirectCarrier {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }

        fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
            Some(self)
        }
    }

    struct EchoHandler;
    impl InboundHandler for EchoHandler {
        fn handle_tcp(
            &self,
            ctx: &Context,
            request: plumbd_core::IncomingTcp,
        ) -> BoxFuture<'static, ()> {
            let ctx = ctx.clone();
            Box::pin(async move {
                let destination = request.destination().clone();
                let mut stream = request.into_datapath(&ctx).await.unwrap();
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream
                        .write_all(format!("tcp:{destination}:").as_bytes())
                        .await;
                    let _ = stream.write_all(&buf[..n]).await;
                }
                let _ = stream.shutdown().await;
            })
        }

        fn handle_udp(
            &self,
            ctx: &Context,
            _source: SocketAddr,
            destination: Endpoint,
            mut flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            let ctx = ctx.clone();
            Box::pin(async move {
                let _ = ctx
                    .run(async {
                        while let Some(pkt) = flow.recv().await {
                            let mut reply = format!("udp:{destination}:").into_bytes();
                            reply.extend_from_slice(&pkt);
                            if flow.send(Bytes::from(reply)).await.is_err() {
                                break;
                            }
                        }
                    })
                    .await;
            })
        }
    }

    #[tokio::test]
    async fn socks5_tcp_and_udp_associate_with_auth_and_drain() {
        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let creds = Credentials {
            username: "bob".into(),
            password: "pw".into(),
        };
        let listen = server::spawn(
            "127.0.0.1:0".parse().unwrap(),
            Some(creds.clone()),
            std::time::Duration::from_secs(30),
            graceful.clone(),
            Arc::new(EchoHandler),
        )
        .await
        .unwrap();

        let client = Socks5Connector::new(listen, Some(creds), DirectCarrier, DirectCarrier);

        // 1. TCP CONNECT with domain target.
        let mut s = client
            .dial_tcp(&root, &DomainEndpoint::new("example.net", 443))
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"tcp:example.net:443:hi");

        // 2. UDP ASSOCIATE with domain target.
        let mut flow = client
            .dial_udp(&root, &DomainEndpoint::new("dns.example", 53))
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        flow.send(Bytes::from_static(b"q1")).await.unwrap();
        assert_eq!(flow.recv().await.unwrap(), b"udp:dns.example:53:q1"[..]);
        drop(flow);

        // 3. Wrong credentials rejected.
        let bad = Socks5Connector::new(listen, None, DirectCarrier, DirectCarrier);
        let bad_ip: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let mut bad_conn = bad.dial_tcp(&root, &bad_ip).await.unwrap();
        assert!(bad_conn.establish(&root).await.is_err());

        // 4. Unencodable >255-byte domain rejected immediately on both TCP and UDP.
        let oversized = DomainEndpoint::new("a".repeat(256), 53);
        assert!(matches!(
            client.dial_tcp(&root, &oversized).await,
            Err(CoreError::InvalidTarget(_))
        ));
        assert!(matches!(
            client.dial_udp(&root, &oversized).await,
            Err(CoreError::InvalidTarget(_))
        ));

        graceful
            .drain(Some(std::time::Duration::from_secs(2)))
            .await;
    }

    #[tokio::test]
    async fn dual_stack_socks5_reports_canonical_ipv4_to_ipv4_clients() {
        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let Ok(listen) = server::spawn(
            "[::]:0".parse().unwrap(),
            None,
            std::time::Duration::from_secs(10),
            graceful.clone(),
            Arc::new(EchoHandler),
        )
        .await
        else {
            return;
        };
        let v4_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen.port());

        // 1. CONNECT reply BND.ADDR must be ATYP=IPv4 (not ::ffff:127.0.0.1).
        let mut tcp = TcpStream::connect(v4_target).await.unwrap();
        tcp.write_all(&[VERSION, 1, AUTH_NONE]).await.unwrap();
        let mut m = [0u8; 2];
        tcp.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [VERSION, AUTH_NONE]);
        let mut req = vec![VERSION, CMD_CONNECT, 0x00];
        socks5_addr::encode(&Endpoint::Ip("127.0.0.1:443".parse().unwrap()), &mut req).unwrap();
        tcp.write_all(&req).await.unwrap();
        let mut rep = [0u8; 3];
        tcp.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [VERSION, REP_SUCCEEDED, 0x00]);
        let bnd = socks5_addr::read(&mut tcp).await.unwrap();
        assert!(
            matches!(bnd, Endpoint::Ip(SocketAddr::V4(_))),
            "got {bnd:?}"
        );
        drop(tcp);

        // 2. UDP ASSOCIATE reply BND.ADDR must be ATYP=IPv4 and relay works over IPv4.
        let client = Socks5Connector::new(v4_target, None, DirectCarrier, DirectCarrier);
        let udp_dst: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let mut flow = client
            .dial_udp(&root, &udp_dst)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        flow.send(Bytes::from_static(b"v4-ok")).await.unwrap();
        assert_eq!(flow.recv().await.unwrap(), b"udp:127.0.0.1:53:v4-ok"[..]);
        drop(flow);

        graceful
            .drain(Some(std::time::Duration::from_secs(2)))
            .await;
    }

    #[tokio::test]
    async fn socks5_new_accepts_typed_ip_udp_carrier_without_any_dialer() {
        #[derive(Clone, Copy)]
        struct TypedOnlyIpUdpCarrier;

        impl UdpDialer<SocketAddr> for TypedOnlyIpUdpCarrier {
            fn dial_udp<'a>(
                &'a self,
                _ctx: &'a Context,
                _target: &'a SocketAddr,
            ) -> plumbd_core::BoxFuture<'a, plumbd_core::Result<UdpConn>> {
                Box::pin(async { Err(CoreError::Closed) })
            }
        }

        let server: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let connector = Socks5Connector::new(server, None, DirectCarrier, TypedOnlyIpUdpCarrier);
        let any: &dyn AnyDialer = &connector;
        assert!(any.as_ip_tcp().is_some() && any.as_domain_tcp().is_some());
        assert!(any.as_ip_udp().is_some() && any.as_domain_udp().is_some());

        let tcp_only = Socks5Connector::tcp_only(server, None, DirectCarrier);
        let tcp_any: &dyn AnyDialer = &tcp_only;
        assert!(tcp_any.as_ip_tcp().is_some() && tcp_any.as_domain_tcp().is_some());
        assert!(tcp_any.as_ip_udp().is_none() && tcp_any.as_domain_udp().is_none());
    }
}
