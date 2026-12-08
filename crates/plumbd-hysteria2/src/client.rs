//! Hysteria 2 client (`Hysteria2Connector`) over Quinn + HTTP/3 auth + optional
//! Salamander obfuscation, supporting TCP streams, fragmented UDP datagrams,
//! carrier chaining, idle session retirement, and graceful drain.

use crate::{
    DEFAULT_IDLE_SESSION_TIMEOUT, HANDSHAKE_TIMEOUT, Hysteria2Error, Result,
    quinn_transport_config,
    salamander::SalamanderSocket,
    tls13_client_config, validate_obfs_password, validate_password,
    wire::{
        UdpReassembler, decode_udp_fragment, encode_tcp_request, fragment_udp_datagram,
        random_padding, read_tcp_response,
    },
};
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{
    BoxFuture, BoxStream, CancelCause, CancelHandle, Connector, Context, CoreError, Endpoint,
    ProxyStream, UdpFlow, UdpFlowSender, queue,
};
use plumbd_proto::{
    MAX_IDLE_TIMEOUT,
    quic::{CarrierUdpSocket, ClosedSignal},
    tls, with_handshake_timeout,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

#[derive(Clone)]
pub struct Hysteria2ClientConfig {
    pub server: Endpoint,
    pub password: String,
    pub server_name: Option<String>,
    pub obfs_password: Option<String>,
    pub ca_pem: Option<Vec<u8>>,
    pub idle_session_timeout: Duration,
}

impl std::fmt::Debug for Hysteria2ClientConfig {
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

impl Hysteria2ClientConfig {
    pub fn new(server: Endpoint, password: impl Into<String>) -> Self {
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
    generation: u64,
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    udp_enabled: bool,
    /// Kept alive so `h3::client::SendRequest` does not send HTTP/3 `GOAWAY`.
    _h3_sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    session_cancel: CancelHandle,
    next_udp_session_id: AtomicU32,
    udp_sessions: Arc<Mutex<HashMap<u32, UdpFlowSender>>>,
    leases: AtomicUsize,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.close(b"dropped");
    }
}

impl ActiveSession {
    fn close(&self, reason: &[u8]) {
        self.connection.close(0u32.into(), reason);
        self.endpoint.close(0u32.into(), reason);
        self.session_cancel.cancel_with(CancelCause::Cancelled);
    }

    fn is_alive(&self) -> bool {
        self.connection.close_reason().is_none()
    }
}

struct SessionLease {
    session: Arc<ActiveSession>,
    connector: std::sync::Weak<ConnectorInner>,
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        let prev = self.session.leases.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0);
        if prev == 1
            && let Some(inner) = self.connector.upgrade()
        {
            inner.on_session_idle(&self.session);
        }
    }
}

#[derive(Clone)]
enum DialError {
    AuthFailed,
    Timeout,
    Closed,
    Reset,
    Protocol(String),
}

impl DialError {
    fn from_hy2(err: &Hysteria2Error) -> Self {
        match err {
            Hysteria2Error::AuthFailed => Self::AuthFailed,
            Hysteria2Error::Timeout => Self::Timeout,
            Hysteria2Error::Core(c) if c.is_closed_or_cancelled() => Self::Closed,
            other => Self::Protocol(other.to_string()),
        }
    }

    fn to_proto(&self) -> plumbd_proto::ProtoError {
        match self {
            Self::AuthFailed => plumbd_proto::ProtoError::AuthFailed,
            Self::Timeout => plumbd_proto::ProtoError::Timeout,
            Self::Closed | Self::Reset => plumbd_proto::ProtoError::Core(CoreError::Closed),
            Self::Protocol(msg) => plumbd_proto::ProtoError::Protocol(msg.clone()),
        }
    }
}

enum DialState {
    Pending,
    Ready(Arc<ActiveSession>),
    Failed(DialError),
}

enum SessionSlot {
    Empty,
    Connecting {
        generation: u64,
        rx: watch::Receiver<DialState>,
        dial_cancel: CancelHandle,
    },
    Ready {
        session: Arc<ActiveSession>,
        idle_timer: Option<CancelHandle>,
    },
}

struct StateInner {
    next_gen: u64,
    draining: bool,
    slot: SessionSlot,
}

struct ConnectorInner {
    server: Endpoint,
    sni: String,
    password: String,
    obfs_password: Option<String>,
    quinn_cfg: quinn::ClientConfig,
    idle_timeout: Duration,
    carrier: Arc<dyn Connector>,
    owner_ctx: Context,
    state: Mutex<StateInner>,
}

impl ConnectorInner {
    fn spawn_idle_timer(self: &Arc<Self>, generation: u64) -> Option<CancelHandle> {
        let (timer_ctx, timer_cancel) = self.owner_ctx.child();
        let inner = Arc::clone(self);
        let timeout = self.idle_timeout;
        let t_ctx = timer_ctx.clone();
        timer_ctx
            .spawn(async move {
                if t_ctx.run(tokio::time::sleep(timeout)).await.is_ok() {
                    inner.retire_if_idle(generation);
                }
            })
            .ok()
            .map(|_| timer_cancel)
    }

    fn on_session_idle(self: &Arc<Self>, session: &Arc<ActiveSession>) {
        let mut to_close = None;
        {
            let mut guard = self.state.lock();
            if guard.draining {
                if matches!(&guard.slot, SessionSlot::Ready { session: s, .. } if s.generation == session.generation)
                {
                    guard.slot = SessionSlot::Empty;
                }
                to_close = Some(session.clone());
            } else if let SessionSlot::Ready {
                session: s,
                idle_timer,
            } = &mut guard.slot
                && s.generation == session.generation
            {
                if s.leases.load(Ordering::Acquire) == 0 {
                    if let Some(old) = idle_timer.take() {
                        old.cancel_with(CancelCause::Cancelled);
                    }
                    if let Some(timer) = self.spawn_idle_timer(session.generation) {
                        *idle_timer = Some(timer);
                    } else {
                        guard.slot = SessionSlot::Empty;
                        to_close = Some(session.clone());
                    }
                }
            } else if session.leases.load(Ordering::Acquire) == 0 {
                // Detached session (e.g. evicted by `reset_pools`) finished its last lease.
                to_close = Some(session.clone());
            }
        }
        if let Some(s) = to_close {
            s.close(b"draining");
        }
    }

    fn retire_if_idle(&self, generation: u64) {
        let to_close = {
            let mut guard = self.state.lock();
            if let SessionSlot::Ready { session, .. } = &guard.slot
                && session.generation == generation
                && session.leases.load(Ordering::Acquire) == 0
            {
                let SessionSlot::Ready { session, .. } =
                    std::mem::replace(&mut guard.slot, SessionSlot::Empty)
                else {
                    unreachable!()
                };
                Some(session)
            } else {
                None
            }
        };
        if let Some(s) = to_close {
            s.close(b"idle");
        }
    }

    fn evict(&self, generation: u64) {
        let to_close = {
            let mut guard = self.state.lock();
            if matches!(&guard.slot, SessionSlot::Ready { session, .. } if session.generation == generation)
            {
                let SessionSlot::Ready {
                    session,
                    idle_timer,
                } = std::mem::replace(&mut guard.slot, SessionSlot::Empty)
                else {
                    unreachable!()
                };
                if let Some(t) = idle_timer {
                    t.cancel_with(CancelCause::Cancelled);
                }
                Some(session)
            } else {
                None
            }
        };
        if let Some(s) = to_close {
            s.close(b"evicted");
        }
    }

    async fn acquire(self: &Arc<Self>, ctx: &Context) -> Result<(SessionLease, bool)> {
        enum Action {
            Reuse(SessionLease),
            Wait(watch::Receiver<DialState>, bool),
        }

        const MAX_RESET_RETRIES: usize = 2;
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let mut reset_retries = 0usize;

        loop {
            let (action, stale_to_close) = {
                let mut guard = self.state.lock();
                match &mut guard.slot {
                    SessionSlot::Ready {
                        session,
                        idle_timer,
                    } if session.is_alive() => {
                        if let Some(t) = idle_timer.take() {
                            t.cancel_with(CancelCause::Cancelled);
                        }
                        session.leases.fetch_add(1, Ordering::AcqRel);
                        (
                            Action::Reuse(SessionLease {
                                session: session.clone(),
                                connector: Arc::downgrade(self),
                            }),
                            None,
                        )
                    }
                    SessionSlot::Connecting { rx, .. } => (Action::Wait(rx.clone(), true), None),
                    SessionSlot::Empty | SessionSlot::Ready { .. } => {
                        let stale = if let SessionSlot::Ready {
                            session,
                            idle_timer,
                        } = std::mem::replace(&mut guard.slot, SessionSlot::Empty)
                        {
                            if let Some(t) = idle_timer {
                                t.cancel_with(CancelCause::Cancelled);
                            }
                            Some(session)
                        } else {
                            None
                        };
                        guard.next_gen = guard.next_gen.wrapping_add(1);
                        let generation = guard.next_gen;
                        let (tx, rx) = watch::channel(DialState::Pending);
                        let (sess_ctx, sess_cancel) = self.owner_ctx.child();
                        guard.slot = SessionSlot::Connecting {
                            generation,
                            rx: rx.clone(),
                            dial_cancel: sess_cancel.clone(),
                        };
                        let inner = Arc::clone(self);
                        if let Err(cause) = self.owner_ctx.spawn(async move {
                            let dial_res =
                                inner.dial_session(generation, sess_ctx, sess_cancel).await;
                            match dial_res {
                                Ok(session) => {
                                    let close_reason = {
                                        let mut guard = inner.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            SessionSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if !installed {
                                            Some((
                                                b"network reset".as_slice(),
                                                if guard.draining {
                                                    DialError::Closed
                                                } else {
                                                    DialError::Reset
                                                },
                                            ))
                                        } else if guard.draining {
                                            guard.slot = SessionSlot::Empty;
                                            Some((b"draining".as_slice(), DialError::Closed))
                                        } else if let Some(idle_timer) =
                                            inner.spawn_idle_timer(generation)
                                        {
                                            // Always arm the idle timer while leases == 0 so a
                                            // waiter cancelling before lease acquisition cannot
                                            // leave an orphaned session alive indefinitely.
                                            guard.slot = SessionSlot::Ready {
                                                session: session.clone(),
                                                idle_timer: Some(idle_timer),
                                            };
                                            None
                                        } else {
                                            guard.slot = SessionSlot::Empty;
                                            Some((b"draining".as_slice(), DialError::Closed))
                                        }
                                    };
                                    if let Some((reason, dial_err)) = close_reason {
                                        session.close(reason);
                                        let _ = tx.send(DialState::Failed(dial_err));
                                    } else {
                                        let _ = tx.send(DialState::Ready(session));
                                    }
                                }
                                Err(err) => {
                                    let dial_err = {
                                        let mut guard = inner.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            SessionSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if installed {
                                            guard.slot = SessionSlot::Empty;
                                            DialError::from_hy2(&err)
                                        } else if guard.draining {
                                            DialError::Closed
                                        } else {
                                            DialError::Reset
                                        }
                                    };
                                    let _ = tx.send(DialState::Failed(dial_err));
                                }
                            }
                        }) {
                            guard.slot = SessionSlot::Empty;
                            drop(guard);
                            if let Some(s) = stale {
                                s.close(b"stale");
                            }
                            return Err(Hysteria2Error::Core(CoreError::Cancelled(cause)));
                        }
                        (Action::Wait(rx, false), stale)
                    }
                }
            };
            if let Some(s) = stale_to_close {
                s.close(b"stale");
            }

            match action {
                Action::Reuse(lease) => return Ok((lease, true)),
                Action::Wait(mut rx, joined) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(Hysteria2Error::Timeout);
                    }
                    enum WaitOutcome {
                        Ready(Arc<ActiveSession>),
                        Reset,
                    }
                    let outcome = with_handshake_timeout(ctx, remaining, async move {
                        loop {
                            match &*rx.borrow() {
                                DialState::Pending => {}
                                DialState::Ready(sess) => {
                                    return Ok(WaitOutcome::Ready(sess.clone()));
                                }
                                DialState::Failed(DialError::Reset) => {
                                    return Ok(WaitOutcome::Reset);
                                }
                                DialState::Failed(err) => return Err(err.to_proto()),
                            }
                            if rx.changed().await.is_err() {
                                return Err(plumbd_proto::ProtoError::Core(CoreError::Closed));
                            }
                        }
                    })
                    .await?;

                    let session = match outcome {
                        WaitOutcome::Ready(sess) => sess,
                        WaitOutcome::Reset => {
                            if reset_retries < MAX_RESET_RETRIES && !self.state.lock().draining {
                                reset_retries += 1;
                                continue;
                            }
                            return Err(Hysteria2Error::Core(CoreError::Closed));
                        }
                    };

                    let lease_result = {
                        let mut guard = self.state.lock();
                        if guard.draining {
                            Err(false)
                        } else {
                            match &mut guard.slot {
                                SessionSlot::Ready {
                                    session: s,
                                    idle_timer,
                                } if s.generation == session.generation && s.is_alive() => {
                                    if let Some(t) = idle_timer.take() {
                                        t.cancel_with(CancelCause::Cancelled);
                                    }
                                    session.leases.fetch_add(1, Ordering::AcqRel);
                                    Ok(())
                                }
                                _ => Err(true),
                            }
                        }
                    };
                    match lease_result {
                        Ok(()) => {
                            return Ok((
                                SessionLease {
                                    session,
                                    connector: Arc::downgrade(self),
                                },
                                joined,
                            ));
                        }
                        Err(retryable) if retryable && reset_retries < MAX_RESET_RETRIES => {
                            reset_retries += 1;
                            continue;
                        }
                        Err(_) => return Err(Hysteria2Error::Core(CoreError::Closed)),
                    }
                }
            }
        }
    }

    async fn dial_session(
        self: &Arc<Self>,
        generation: u64,
        sess_ctx: Context,
        sess_cancel: CancelHandle,
    ) -> Result<Arc<ActiveSession>> {
        // Cancel `sess_ctx` on every error path so carrier flows and h3 drivers never leak.
        let cancel_on_err = sess_cancel.clone().cancel_on_drop(CancelCause::Cancelled);

        // Bound the ENTIRE dial (carrier + QUIC + HTTP/3 setup + auth) by one HANDSHAKE_TIMEOUT.
        let dial_result = with_handshake_timeout(&sess_ctx, HANDSHAKE_TIMEOUT, async {
            let udp_flow = self
                .carrier
                .connect_udp_flow(&sess_ctx, &self.server)
                .await
                .map_err(plumbd_proto::ProtoError::Core)?;

            // For domain server targets, provide Quinn an RFC 5737 stand-in IP while
            // `CarrierUdpSocket` preserves the real carrier `UdpFlow`.
            let quinn_remote = match self.server {
                Endpoint::Ip(addr) => addr,
                Endpoint::Domain { port, .. } => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port)
                }
            };

            let carrier_closed = Arc::new(ClosedSignal::default());
            let carrier_sock =
                CarrierUdpSocket::new(udp_flow, quinn_remote, carrier_closed.clone());
            let abstract_sock: Arc<dyn quinn::AsyncUdpSocket> = match &self.obfs_password {
                Some(pwd) => Arc::new(SalamanderSocket::wrap(carrier_sock, pwd)),
                None => Arc::new(carrier_sock),
            };

            let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                abstract_sock,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(plumbd_proto::ProtoError::Io)?;
            endpoint.set_default_client_config(self.quinn_cfg.clone());

            let connecting = endpoint.connect(quinn_remote, &self.sni).map_err(|err| {
                plumbd_proto::ProtoError::InvalidConfig(format!("Hysteria 2 connect: {err}"))
            })?;
            let connection = connecting
                .await
                .map_err(|err| plumbd_proto::ProtoError::Io(io::Error::other(err)))?;

            // Watch carrier closure so Quinn's `Connection` is explicitly closed and
            // `is_alive()` immediately flips false instead of leaving a zombie session.
            let watcher_conn = connection.clone();
            let watcher_ep = endpoint.clone();
            let watcher_inner = Arc::downgrade(self);
            let watcher_ctx = sess_ctx.clone();
            sess_ctx
                .spawn(async move {
                    if watcher_ctx.run(carrier_closed.wait()).await.is_ok() {
                        watcher_conn.close(0u32.into(), b"carrier closed");
                        watcher_ep.close(0u32.into(), b"carrier closed");
                        if let Some(inner) = watcher_inner.upgrade() {
                            inner.evict(generation);
                        }
                    }
                })
                .map_err(|c| plumbd_proto::ProtoError::Core(CoreError::Cancelled(c)))?;

            let (mut h3_driver, mut h3_sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .map_err(|err| plumbd_proto::ProtoError::Io(io::Error::other(err)))?;

            // Keep `h3_sender` clone alive in the driver task until session cancellation so
            // `h3` does not send HTTP/3 `GOAWAY`.
            let keepalive_sender = h3_sender.clone();
            let driver_ctx = sess_ctx.clone();
            sess_ctx
                .spawn(async move {
                    let _keepalive = keepalive_sender;
                    let _ = driver_ctx
                        .run(std::future::poll_fn(|cx| h3_driver.poll_close(cx)))
                        .await;
                })
                .map_err(|c| plumbd_proto::ProtoError::Core(CoreError::Cancelled(c)))?;

            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://hysteria/auth")
                .header("Hysteria-Auth", &self.password)
                .header("Hysteria-CC-RX", "0")
                .header("Hysteria-Padding", random_padding())
                .body(())
                .map_err(|err| {
                    plumbd_proto::ProtoError::Protocol(format!("build auth request: {err}"))
                })?;

            let mut req_stream = h3_sender
                .send_request(req)
                .await
                .map_err(|err| plumbd_proto::ProtoError::Io(io::Error::other(err)))?;
            if let Err(err) = req_stream.finish().await {
                // RFC 9114 §4.1: ignore early H3_NO_ERROR termination when server already replied.
                if !matches!(
                    err,
                    h3::error::StreamError::RemoteTerminate {
                        code: h3::error::Code::H3_NO_ERROR,
                        ..
                    }
                ) {
                    return Err(plumbd_proto::ProtoError::Io(io::Error::other(err)));
                }
            }
            let auth_resp = req_stream
                .recv_response()
                .await
                .map_err(|err| plumbd_proto::ProtoError::Io(io::Error::other(err)))?;

            if auth_resp.status().as_u16() != 233 {
                connection.close(0u32.into(), b"auth failed");
                endpoint.close(0u32.into(), b"auth failed");
                return Err(plumbd_proto::ProtoError::AuthFailed);
            }

            let udp_header_ok = auth_resp
                .headers()
                .get("Hysteria-UDP")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let udp_enabled = udp_header_ok && connection.max_datagram_size().is_some();

            Ok((endpoint, connection, h3_sender, udp_enabled))
        })
        .await;

        let (endpoint, connection, h3_sender, udp_enabled) = dial_result?;
        let udp_sessions: Arc<Mutex<HashMap<u32, UdpFlowSender>>> =
            Arc::new(Mutex::new(HashMap::new()));

        if udp_enabled {
            let conn = connection.clone();
            let sessions_map = udp_sessions.clone();
            let recv_ctx = sess_ctx.clone();
            sess_ctx
                .spawn(async move {
                    let mut reasm = UdpReassembler::new();
                    loop {
                        let Ok(Ok(datagram)) = recv_ctx.run(conn.read_datagram()).await else {
                            break;
                        };
                        let Ok(frag) = decode_udp_fragment(&datagram) else {
                            continue;
                        };
                        if let Some((sid, _src, payload)) = reasm.insert(frag) {
                            let tx = sessions_map.lock().get(&sid).cloned();
                            if let Some(tx) = tx {
                                let _ = tx.try_send(payload);
                            }
                        }
                    }
                    sessions_map.lock().clear();
                })
                .map_err(CoreError::Cancelled)?;
        }

        cancel_on_err.disarm();
        Ok(Arc::new(ActiveSession {
            generation,
            endpoint,
            connection,
            udp_enabled,
            _h3_sender: h3_sender,
            session_cancel: sess_cancel,
            next_udp_session_id: AtomicU32::new(0),
            udp_sessions,
            leases: AtomicUsize::new(0),
        }))
    }
}

/// Quinn bidi stream wrapped with a [`SessionLease`] keeping the shared Hysteria 2
/// QUIC session active until the stream closes.
struct Hysteria2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _lease: SessionLease,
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
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl ProxyStream for Hysteria2TcpStream {}

/// Hysteria 2 outbound (`Connector`) supporting TCP streams and fragmented UDP flows.
pub struct Hysteria2Connector {
    inner: Arc<ConnectorInner>,
}

impl Hysteria2Connector {
    pub fn new(
        config: Hysteria2ClientConfig,
        carrier: Arc<dyn Connector>,
        owner_ctx: Context,
    ) -> Result<Self> {
        validate_password(&config.password)?;
        validate_obfs_password(config.obfs_password.as_deref())?;
        if config.idle_session_timeout.is_zero() {
            return Err(Hysteria2Error::InvalidConfig(
                "Hysteria 2 idle_session_timeout must be positive".into(),
            ));
        }
        let sni = tls::server_name_str(config.server_name.as_deref(), &config.server)?;

        let tls_cfg = tls13_client_config(config.ca_pem.as_deref())?;
        let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg))
            .map_err(|err| Hysteria2Error::InvalidConfig(format!("Hysteria 2 QUIC TLS: {err}")))?;
        let mut quinn_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
        quinn_cfg.transport_config(quinn_transport_config());

        Ok(Self {
            inner: Arc::new(ConnectorInner {
                server: config.server,
                sni,
                password: config.password,
                obfs_password: config.obfs_password,
                quinn_cfg,
                idle_timeout: config.idle_session_timeout.min(MAX_IDLE_TIMEOUT),
                carrier,
                owner_ctx,
                state: Mutex::new(StateInner {
                    next_gen: 0,
                    draining: false,
                    slot: SessionSlot::Empty,
                }),
            }),
        })
    }

    /// One-way drain transition: immediately retires any idle QUIC session and
    /// ensures active sessions retire once their last stream/UDP lease drops.
    pub fn begin_drain(&self) {
        let to_close = {
            let mut guard = self.inner.state.lock();
            guard.draining = true;
            if let SessionSlot::Ready {
                session,
                idle_timer,
            } = &mut guard.slot
            {
                if let Some(t) = idle_timer.take() {
                    t.cancel_with(CancelCause::Draining);
                }
                if session.leases.load(Ordering::Acquire) == 0 {
                    let SessionSlot::Ready { session, .. } =
                        std::mem::replace(&mut guard.slot, SessionSlot::Empty)
                    else {
                        unreachable!()
                    };
                    Some(session)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(s) = to_close {
            s.close(b"draining");
        }
    }

    /// Detach any cached or in-flight QUIC session without disabling future
    /// pooling (used on mobile network changes). Idle sessions close
    /// immediately, in-flight dials are cancelled and cannot populate the pool,
    /// and sessions with active leases close once their remaining leases drop.
    pub fn reset_pools(&self) {
        let (to_close, cancel_dial) = {
            let mut guard = self.inner.state.lock();
            match std::mem::replace(&mut guard.slot, SessionSlot::Empty) {
                SessionSlot::Empty => (None, None),
                SessionSlot::Connecting { dial_cancel, .. } => (None, Some(dial_cancel)),
                SessionSlot::Ready {
                    session,
                    idle_timer,
                } => {
                    if let Some(t) = idle_timer {
                        t.cancel_with(CancelCause::Cancelled);
                    }
                    let close = (session.leases.load(Ordering::Acquire) == 0).then_some(session);
                    (close, None)
                }
            }
        };
        if let Some(cancel) = cancel_dial {
            cancel.cancel_with(CancelCause::Cancelled);
        }
        if let Some(s) = to_close {
            s.close(b"network reset");
        }
    }
}

impl Connector for Hysteria2Connector {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
        Box::pin(async move {
            let req_wire = encode_tcp_request(target).map_err(CoreError::from)?;
            let mut reconnected = false;
            loop {
                let (lease, reused) = self.inner.acquire(ctx).await.map_err(CoreError::from)?;
                let gen_id = lease.session.generation;
                let opened =
                    with_handshake_timeout(ctx, HANDSHAKE_TIMEOUT, async {
                        let (mut send, mut recv) =
                            lease.session.connection.open_bi().await.map_err(|err| {
                                plumbd_proto::ProtoError::Io(io::Error::other(err))
                            })?;
                        send.write_all(&req_wire)
                            .await
                            .map_err(|err| plumbd_proto::ProtoError::Io(io::Error::other(err)))?;
                        read_tcp_response(&mut recv)
                            .await
                            .map_err(|err| plumbd_proto::ProtoError::Core(CoreError::from(err)))?;
                        Ok((send, recv))
                    })
                    .await;

                match opened {
                    Ok((send, recv)) => {
                        return Ok(Box::pin(Hysteria2TcpStream {
                            send,
                            recv,
                            _lease: lease,
                        }) as BoxStream);
                    }
                    Err(err) if reused && !reconnected && !lease.session.is_alive() => {
                        drop(lease);
                        self.inner.evict(gen_id);
                        reconnected = true;
                        let _ = err;
                    }
                    Err(err) => return Err(CoreError::from(err)),
                }
            }
        })
    }

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpFlow>> {
        Box::pin(async move {
            let (lease, _) = self.inner.acquire(ctx).await.map_err(CoreError::from)?;
            if !lease.session.udp_enabled {
                return Err(CoreError::Unsupported(
                    "Hysteria 2 server does not support UDP",
                ));
            }
            let sid = lease
                .session
                .next_udp_session_id
                .fetch_add(1, Ordering::Relaxed);
            let (flow_ctx, flow_cancel) = ctx.child();
            let tracking = flow_ctx.track().map_err(CoreError::Cancelled)?;

            let (app_flow, drv_flow) = UdpFlow::pair(queue::INITIAL_BYTES);
            let (app_tx, mut app_rx) = drv_flow.split();
            lease.session.udp_sessions.lock().insert(sid, app_tx);

            struct RemoveUdpOnDrop {
                sessions: Arc<Mutex<HashMap<u32, UdpFlowSender>>>,
                sid: u32,
            }
            impl Drop for RemoveUdpOnDrop {
                fn drop(&mut self) {
                    self.sessions.lock().remove(&self.sid);
                }
            }

            let conn = lease.session.connection.clone();
            let remove_guard = RemoveUdpOnDrop {
                sessions: lease.session.udp_sessions.clone(),
                sid,
            };
            let dest = target.clone();
            let packet_id = AtomicU16::new(0);

            flow_ctx
                .spawn(async move {
                    let _lease = lease;
                    let _remove = remove_guard;
                    while let Some(payload) = app_rx.recv().await {
                        let Some(max_dgram) = conn.max_datagram_size() else {
                            break;
                        };
                        let pid = packet_id.fetch_add(1, Ordering::Relaxed);
                        let Some(frags) =
                            fragment_udp_datagram(sid, pid, &dest, &payload, max_dgram)
                        else {
                            continue;
                        };
                        for frag in frags {
                            match conn.send_datagram(frag) {
                                Ok(()) | Err(quinn::SendDatagramError::TooLarge) => {}
                                Err(_) => return,
                            }
                        }
                    }
                })
                .map_err(CoreError::Cancelled)?;

            let cancel_on_drop = flow_cancel.cancel_on_drop(CancelCause::Cancelled);
            Ok(app_flow.push_lifetime(&flow_ctx, tracking, cancel_on_drop, None))
        })
    }
}
