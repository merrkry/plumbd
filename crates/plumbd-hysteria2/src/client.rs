//! Hysteria 2 client (`Hysteria2Connector`) over Quinn + HTTP/3 auth + optional
//! Salamander obfuscation, supporting TCP streams, fragmented UDP datagrams,
//! carrier chaining, idle session retirement, and graceful drain.

use crate::{
    DEFAULT_IDLE_SESSION_TIMEOUT, HANDSHAKE_TIMEOUT, ProtoError, Result, quinn_transport_config,
    salamander::SalamanderSocket,
    tls13_client_config, validate_obfs_password, validate_password,
    wire::{
        UdpReassembler, decode_udp_fragment, encode_tcp_request, fragment_udp_datagram,
        random_padding, read_tcp_response,
    },
};
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, BoxStream, ConnLease, ConnMeta, Context, CoreError, DomainEndpoint, Endpoint,
    ProxyStream, TcpConn, TcpDialer, UdpConn, UdpDialer,
    shared_connection::{Lease, Pool},
    udp_mapping::{
        UdpMappings,
        relay::{Relay, ReturnPath},
    },
};
use plumbd_proto::{
    MAX_IDLE_TIMEOUT,
    quic::{carrier_remote_addr, connect_carrier},
    tls, with_handshake_timeout,
};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

#[derive(Clone)]
pub struct Hysteria2ClientConfig<S = Endpoint> {
    pub server: S,
    pub password: String,
    pub server_name: Option<String>,
    pub obfs_password: Option<String>,
    pub ca_pem: Option<Vec<u8>>,
    pub idle_session_timeout: Duration,
}

impl<S: std::fmt::Debug> std::fmt::Debug for Hysteria2ClientConfig<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2ClientConfig")
            .field("server", &self.server)
            .field("password", &"<redacted>")
            .field("server_name", &self.server_name)
            .field(
                "obfs_password",
                &self.obfs_password.as_ref().map(|_| "<redacted>"),
            )
            .field("ca_pem_len", &self.ca_pem.as_ref().map(Vec::len))
            .field("idle_session_timeout", &self.idle_session_timeout)
            .finish()
    }
}

impl<S> Hysteria2ClientConfig<S> {
    pub fn new(server: S, password: impl Into<String>) -> Self {
        Self {
            server,
            password: password.into(),
            server_name: None,
            obfs_password: None,
            ca_pem: None,
            idle_session_timeout: DEFAULT_IDLE_SESSION_TIMEOUT,
        }
    }
}

struct ActiveSession {
    connection: quinn::Connection,
    context: Context,
    draining: watch::Receiver<bool>,
    runtime: tokio::runtime::Handle,
    udp_enabled: bool,
    next_udp_session_id: AtomicU32,
    udp_sessions: Arc<Mutex<HashMap<u32, ReturnPath>>>,
}

impl ActiveSession {
    fn is_alive(&self) -> bool {
        self.connection.close_reason().is_none()
    }
}

type SessionLease = Arc<Lease<ActiveSession, ProtoError>>;

fn dial_error(err: &ProtoError) -> ProtoError {
    match err {
        ProtoError::AuthFailed => ProtoError::AuthFailed,
        ProtoError::Timeout => ProtoError::Timeout,
        ProtoError::Core(c) if c.is_closed_or_cancelled() => ProtoError::Core(CoreError::Closed),
        other => ProtoError::Protocol(other.to_string()),
    }
}

struct ConnectorInner<S, D> {
    server: S,
    quinn_remote: SocketAddr,
    sni: String,
    password: String,
    obfs_password: Option<String>,
    quinn_cfg: quinn::ClientConfig,
    carrier: D,
    pool: Arc<Pool<ActiveSession, ProtoError>>,
    mappings: Arc<UdpMappings<Relay>>,
    draining: watch::Sender<bool>,
}

impl<S, D> ConnectorInner<S, D>
where
    S: Send + Sync + 'static,
    D: UdpDialer<S> + 'static,
{
    async fn acquire(self: &Arc<Self>, ctx: &Context) -> Result<(SessionLease, bool)> {
        with_handshake_timeout(
            ctx,
            HANDSHAKE_TIMEOUT,
            self.pool.acquire(
                ActiveSession::is_alive,
                |session| {
                    let inner = self.clone();
                    async move {
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, inner.dial_session(&session))
                            .await
                            .map_err(|_| ProtoError::Timeout)?
                    }
                },
                dial_error,
            ),
        )
        .await
    }

    async fn dial_session(&self, sess_ctx: &Context) -> Result<ActiveSession> {
        // A retained Quinn stream can keep its socket alive past peer close.
        let (carrier_ctx, close_carrier) = sess_ctx.scoped_child();
        let udp_flow = self
            .carrier
            .dial_udp(&carrier_ctx, &self.server)
            .await?
            .into_datapath(&carrier_ctx)
            .await?;

        let obfs_password = self.obfs_password.as_deref();
        let (endpoint, connection, carrier_closed) = connect_carrier(
            sess_ctx,
            udp_flow,
            self.quinn_remote,
            &self.sni,
            self.quinn_cfg.clone(),
            move |sock| match obfs_password {
                Some(pwd) => Arc::new(SalamanderSocket::wrap(sock, pwd)),
                None => Arc::new(sock),
            },
        )
        .await?;

        // Owner cancellation must close Quinn even if a detached stream
        // still holds its own Connection reference.
        let watcher_conn = connection.clone();
        let watcher_pool = Arc::downgrade(&self.pool);
        let watcher_ctx = sess_ctx.clone();
        sess_ctx
            .spawn_cooperative(async move {
                let reason = tokio::select! {
                    _ = watcher_ctx.cancelled() => b"cancelled".as_slice(),
                    () = carrier_closed.wait() => b"carrier closed",
                    _ = watcher_conn.closed() => b"peer closed",
                };
                watcher_conn.close(0u32.into(), reason);
                endpoint.close(0u32.into(), reason);
                drop(close_carrier);
                if let Some(pool) = watcher_pool.upgrade() {
                    pool.evict_if(|s| s.connection.stable_id() == watcher_conn.stable_id());
                }
            })
            .map_err(CoreError::Cancelled)?;

        let (mut h3_driver, mut h3_sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(|err| ProtoError::Io(io::Error::other(err)))?;

        // Keep `h3_sender` clone alive in the driver task until session cancellation so
        // `h3` does not send HTTP/3 `GOAWAY`.
        let keepalive_sender = h3_sender.clone();
        sess_ctx
            .spawn(async move {
                let _keepalive = keepalive_sender;
                let _ = std::future::poll_fn(|cx| h3_driver.poll_close(cx)).await;
            })
            .map_err(CoreError::Cancelled)?;

        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://hysteria/auth")
            .header("Hysteria-Auth", &self.password)
            .header("Hysteria-CC-RX", "0")
            .header("Hysteria-Padding", random_padding())
            .body(())
            .map_err(|err| ProtoError::Protocol(format!("build auth request: {err}")))?;

        let mut req_stream = h3_sender
            .send_request(req)
            .await
            .map_err(|err| ProtoError::Io(io::Error::other(err)))?;
        if let Err(err) = req_stream.finish().await {
            // RFC 9114 §4.1: ignore early H3_NO_ERROR termination when server already replied.
            if !matches!(
                err,
                h3::error::StreamError::RemoteTerminate {
                    code: h3::error::Code::H3_NO_ERROR,
                    ..
                }
            ) {
                return Err(ProtoError::Io(io::Error::other(err)));
            }
        }
        let auth_resp = req_stream
            .recv_response()
            .await
            .map_err(|err| ProtoError::Io(io::Error::other(err)))?;

        if auth_resp.status().as_u16() != 233 {
            connection.close(0u32.into(), b"auth failed");
            return Err(ProtoError::AuthFailed);
        }

        let udp_header_ok = auth_resp
            .headers()
            .get("Hysteria-UDP")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let udp_enabled = udp_header_ok && connection.max_datagram_size().is_some();

        let udp_sessions: Arc<Mutex<HashMap<u32, ReturnPath>>> =
            Arc::new(Mutex::new(HashMap::new()));

        if udp_enabled {
            let conn = connection.clone();
            let sessions_map = udp_sessions.clone();
            sess_ctx
                .spawn(async move {
                    let mut reasm = UdpReassembler::new();
                    while let Ok(datagram) = conn.read_datagram().await {
                        let Ok(frag) = decode_udp_fragment(&datagram) else {
                            continue;
                        };
                        if let Some((sid, source, payload)) = reasm.insert(frag) {
                            let tx = sessions_map.lock().get(&sid).cloned();
                            if let Some(tx) = tx {
                                tx.try_deliver(source, payload);
                            }
                        }
                    }
                })
                .map_err(CoreError::Cancelled)?;
        }

        Ok(ActiveSession {
            connection,
            context: sess_ctx.clone(),
            draining: self.draining.subscribe(),
            runtime: tokio::runtime::Handle::current(),
            udp_enabled,
            next_udp_session_id: AtomicU32::new(0),
            udp_sessions,
        })
    }
}

/// Quinn bidi stream wrapped with a [`SessionLease`] keeping the shared Hysteria 2
/// QUIC session active until the stream closes.
struct Hysteria2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    lease: SessionLease,
    wrote_or_shutdown: bool,
}

impl Drop for Hysteria2TcpStream {
    fn drop(&mut self) {
        if !self.lease.is_alive() {
            return;
        }
        // Quinn queues FIN on explicit shutdown or when SendStream drops,
        // even if the request carried no application data.
        let acknowledged = self.send.stopped();
        let lease = self.lease.clone();
        let empty_drop = !self.wrote_or_shutdown;
        if let Ok(task) = self.lease.context.task(async move {
            // Only dropping the connector without a drain can abandon an
            // empty stream's implicit FIN. Drain can start after stream drop.
            let mut draining = lease.draining.clone();
            tokio::select! {
                () = crate::drain_send(&lease.connection, acknowledged) => {}
                Err(_) = draining.wait_for(|&started| started), if empty_drop => {}
            }
        }) {
            self.lease.runtime.spawn(task);
        }
    }
}

impl AsyncRead for Hysteria2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hysteria2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(Pin::new(&mut self.send).poll_write(cx, buf))?;
        self.wrote_or_shutdown |= n != 0;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.send).poll_shutdown(cx))?;
        self.wrote_or_shutdown = true;
        Poll::Ready(Ok(()))
    }
}

impl ProxyStream for Hysteria2TcpStream {}

/// Hysteria 2 outbound supporting TCP streams and fragmented UDP flows over a
/// generic UDP carrier.
pub struct Hysteria2Connector<S, D> {
    inner: Arc<ConnectorInner<S, D>>,
}

impl<S, D> Clone for Hysteria2Connector<S, D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S, D> Hysteria2Connector<S, D>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    D: UdpDialer<S> + 'static,
{
    pub fn new(config: Hysteria2ClientConfig<S>, carrier: D, owner_ctx: Context) -> Result<Self> {
        validate_password(&config.password)?;
        validate_obfs_password(config.obfs_password.as_deref())?;
        if config.idle_session_timeout.is_zero() {
            return Err(ProtoError::InvalidConfig(
                "Hysteria 2 idle_session_timeout must be positive".into(),
            ));
        }
        let server_endpoint: Endpoint = config.server.clone().into();
        let sni = tls::server_name_str(config.server_name.as_deref(), &server_endpoint)?;
        let quinn_remote = carrier_remote_addr(&server_endpoint);

        let tls_cfg = tls13_client_config(config.ca_pem.as_deref())?;
        let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg))
            .map_err(|err| ProtoError::InvalidConfig(format!("Hysteria 2 QUIC TLS: {err}")))?;
        let mut quinn_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
        quinn_cfg.transport_config(quinn_transport_config(256, 32 * 1024 * 1024));

        Ok(Self {
            inner: Arc::new(ConnectorInner {
                server: config.server,
                quinn_remote,
                sni,
                password: config.password,
                obfs_password: config.obfs_password,
                quinn_cfg,
                carrier,
                pool: Pool::new(
                    owner_ctx,
                    Some(config.idle_session_timeout.min(MAX_IDLE_TIMEOUT)),
                ),
                mappings: Arc::default(),
                draining: watch::Sender::new(false),
            }),
        })
    }

    fn dial_tcp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        ctx.check()?;
        let admitted = ConnLease::new(self.inner.pool.owner())?;
        let req_wire = encode_tcp_request(&target).map_err(CoreError::from)?;
        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target),
            remote_addr,
        };
        Ok(TcpConn::lazy(meta, move |dial_ctx, _conn_ctx| {
            Box::pin(async move {
                let mut reconnected = false;
                loop {
                    let (lease, reused) =
                        inner.acquire(&dial_ctx).await.map_err(CoreError::from)?;
                    let opened = with_handshake_timeout(&dial_ctx, HANDSHAKE_TIMEOUT, async {
                        let (mut send, mut recv) = lease
                            .connection
                            .open_bi()
                            .await
                            .map_err(|err| ProtoError::Io(io::Error::other(err)))?;
                        send.write_all(&req_wire)
                            .await
                            .map_err(|err| ProtoError::Io(io::Error::other(err)))?;
                        read_tcp_response(&mut recv).await?;
                        Ok((send, recv))
                    })
                    .await;

                    match opened {
                        Ok((send, recv)) => {
                            let stream = Hysteria2TcpStream {
                                send,
                                recv,
                                lease,
                                wrote_or_shutdown: false,
                            };
                            return Ok((Box::pin(stream) as BoxStream, remote_addr));
                        }
                        Err(_) if reused && !reconnected && !lease.is_alive() => {
                            inner.pool.evict(&lease);
                            reconnected = true;
                        }
                        Err(err) => return Err(CoreError::from(err)),
                    }
                }
            })
        })
        .with_lease(admitted))
    }

    fn dial_udp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<UdpConn> {
        ctx.check()?;
        let admitted = ConnLease::new(self.inner.pool.owner())?;
        let inner = self.inner.clone();
        Ok(self
            .inner
            .mappings
            .dial(target, move |dial_ctx, mut uploads, replies| async move {
                let (lease, _) = inner.acquire(&dial_ctx).await.map_err(CoreError::from)?;
                if !lease.udp_enabled {
                    return Err(CoreError::UnsupportedTransport(
                        "Hysteria 2 server does not support UDP",
                    ));
                }
                let sid = lease.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
                lease.udp_sessions.lock().insert(sid, replies);

                struct RemoveUdpOnDrop {
                    sessions: Arc<Mutex<HashMap<u32, ReturnPath>>>,
                    sid: u32,
                }
                impl Drop for RemoveUdpOnDrop {
                    fn drop(&mut self) {
                        self.sessions.lock().remove(&self.sid);
                    }
                }

                let conn = lease.connection.clone();
                let remove_guard = RemoveUdpOnDrop {
                    sessions: lease.udp_sessions.clone(),
                    sid,
                };
                Ok(async move {
                    let mut packet_id = 0u16;
                    let _lease = lease;
                    let _remove = remove_guard;
                    let closed = conn.closed();
                    tokio::pin!(closed);
                    'packets: loop {
                        let (dest, payload) = tokio::select! {
                            biased;
                            _ = &mut closed => break,
                            maybe = uploads.recv() => match maybe {
                                Some(payload) => payload,
                                None => break,
                            },
                        };
                        let Some(max_dgram) = conn.max_datagram_size() else {
                            break;
                        };
                        let pid = packet_id;
                        packet_id = packet_id.wrapping_add(1);
                        let Some(frags) =
                            fragment_udp_datagram(sid, pid, &dest, &payload, max_dgram)
                        else {
                            continue;
                        };
                        for frag in frags {
                            match conn.send_datagram(frag) {
                                Ok(()) => {}
                                Err(quinn::SendDatagramError::TooLarge) => continue 'packets,
                                Err(_) => return,
                            }
                        }
                        uploads.sent(payload.len());
                    }
                })
            })
            .with_lease(admitted))
    }
}

plumbd_core::impl_endpoint_dialers!(
    tcp for [S, D] Hysteria2Connector<S, D>
    where [S: Into<Endpoint> + Clone + Send + Sync + 'static, D: UdpDialer<S> + 'static]
    via dial_tcp_endpoint
);

plumbd_core::impl_endpoint_dialers!(
    udp for [S, D] Hysteria2Connector<S, D>
    where [S: Into<Endpoint> + Clone + Send + Sync + 'static, D: UdpDialer<S> + 'static]
    via dial_udp_endpoint
);

impl<S, D> plumbd_core::ConnectionPool for Hysteria2Connector<S, D>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    D: UdpDialer<S> + 'static,
{
    /// One-way drain transition: immediately retires any idle QUIC session and
    /// ensures active sessions retire once their last stream/UDP lease drops.
    fn begin_drain(&self) {
        self.inner.draining.send_replace(true);
        self.inner.mappings.begin_drain();
        self.inner.pool.begin_drain();
    }

    /// Detach any cached or in-flight QUIC session without disabling future
    /// pooling (used on mobile network changes). Idle sessions close
    /// immediately, in-flight dials are cancelled and cannot populate the pool,
    /// and sessions with active leases close once their remaining leases drop.
    fn reset_pools(&self) {
        self.inner.mappings.reset_pools();
        self.inner.pool.reset_pools();
    }
}

impl<S, D> AnyDialer for Hysteria2Connector<S, D>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    D: UdpDialer<S> + 'static,
{
    fn connection_pool(&self) -> Option<Arc<dyn plumbd_core::ConnectionPool>> {
        Some(Arc::new(self.clone()))
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{BoxFuture, ConnectionPool};
    use tokio::{sync::mpsc, time::Instant};

    struct StalledCarrier(mpsc::UnboundedSender<Context>);

    impl UdpDialer<SocketAddr> for StalledCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            _: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move {
                self.0.send(ctx.clone()).unwrap();
                std::future::pending().await
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn owner_abort_revokes_lazy_handles_without_opening_a_carrier() {
        let (owner, abort) = Context::root();
        let caller = Context::background();
        let server: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let (tx, mut dials) = mpsc::unbounded_channel();
        let client = Hysteria2Connector::new(
            Hysteria2ClientConfig::new(server, "secret"),
            StalledCarrier(tx),
            owner.clone(),
        )
        .unwrap();
        let tcp = client.dial_tcp(&caller, &server).await.unwrap();
        let udp = client.dial_udp(&caller, &server).await.unwrap();
        client.begin_drain();
        assert_eq!(tcp.state(), plumbd_core::ConnState::Lazy);
        assert_eq!(udp.state(), plumbd_core::ConnState::Lazy);
        abort.cancel();
        owner.wait().await;
        assert!(matches!(
            client.dial_tcp(&caller, &server).await,
            Err(CoreError::Cancelled(plumbd_core::CancelCause::Cancelled))
        ));
        assert!(matches!(
            client.dial_udp(&caller, &server).await,
            Err(CoreError::Cancelled(plumbd_core::CancelCause::Cancelled))
        ));
        assert_eq!(tcp.state(), plumbd_core::ConnState::Closed);
        assert_eq!(udp.state(), plumbd_core::ConnState::Closed);
        assert!(dials.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_last_establish_releases_a_stalled_carrier_during_drain() {
        let owner = Context::background();
        let caller = Context::background();
        let server: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let (tx, mut dials) = mpsc::unbounded_channel();
        let client = Hysteria2Connector::new(
            Hysteria2ClientConfig::new(server, "secret"),
            StalledCarrier(tx),
            owner.clone(),
        )
        .unwrap();
        let mut tcp = client.dial_tcp(&caller, &server).await.unwrap();
        let mut establish = Box::pin(tcp.establish(&caller));
        let carrier = tokio::select! {
            result = &mut establish => panic!("unexpected early result {result:?}"),
            ctx = dials.recv() => ctx.unwrap(),
        };
        client.begin_drain();
        assert!(!carrier.is_cancelled());
        drop(establish);
        let dropped = Instant::now();
        owner.wait().await;
        assert_eq!(dropped.elapsed(), Duration::ZERO);
        assert!(carrier.is_cancelled());
    }
}
