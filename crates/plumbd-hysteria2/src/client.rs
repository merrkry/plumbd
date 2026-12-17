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
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, BoxStream, CancelCause, CancelHandle, ConnMeta, Context, CoreError, DomainEndpoint,
    Endpoint, ProxyStream, TcpConn, TcpDialer, UdpConn, UdpDialer,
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
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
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
    generation: u64,
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    udp_enabled: bool,
    /// Kept alive so `h3::client::SendRequest` does not send HTTP/3 `GOAWAY`.
    _h3_sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    session_cancel: CancelHandle,
    next_udp_session_id: AtomicU32,
    udp_sessions: Arc<Mutex<HashMap<u32, ReturnPath>>>,
    leases: AtomicUsize,
    retired: AtomicBool,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.close(b"dropped");
    }
}

impl ActiveSession {
    fn close(&self, reason: &[u8]) {
        self.retired.store(true, Ordering::Release);
        self.connection.close(0u32.into(), reason);
        self.endpoint.close(0u32.into(), reason);
        self.session_cancel.cancel_with(CancelCause::Cancelled);
    }

    fn is_alive(&self) -> bool {
        !self.retired.load(Ordering::Acquire) && self.connection.close_reason().is_none()
    }
}

struct SessionLease<S: Send + Sync + 'static, D: Send + Sync + 'static> {
    session: Arc<ActiveSession>,
    connector: std::sync::Weak<ConnectorInner<S, D>>,
}

impl<S: Send + Sync + 'static, D: Send + Sync + 'static> Drop for SessionLease<S, D> {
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
    fn from_proto(err: &ProtoError) -> Self {
        match err {
            ProtoError::AuthFailed => Self::AuthFailed,
            ProtoError::Timeout => Self::Timeout,
            ProtoError::Core(c) if c.is_closed_or_cancelled() => Self::Closed,
            other => Self::Protocol(other.to_string()),
        }
    }

    fn to_proto(&self) -> ProtoError {
        match self {
            Self::AuthFailed => ProtoError::AuthFailed,
            Self::Timeout => ProtoError::Timeout,
            Self::Closed | Self::Reset => ProtoError::Core(CoreError::Closed),
            Self::Protocol(msg) => ProtoError::Protocol(msg.clone()),
        }
    }
}

enum DialState {
    Pending,
    Pooled(Arc<ActiveSession>),
    /// Detached draining session that pre-reserved one lease per active waiter
    /// so early completions cannot retire it before siblings claim.
    Detached(Arc<ActiveSession>),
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

impl SessionSlot {
    fn take_ready_if(
        &mut self,
        pred: impl FnOnce(&ActiveSession) -> bool,
    ) -> Option<(Arc<ActiveSession>, Option<CancelHandle>)> {
        if matches!(self, Self::Ready { session, .. } if pred(session))
            && let Self::Ready {
                session,
                idle_timer,
            } = std::mem::replace(self, Self::Empty)
        {
            return Some((session, idle_timer));
        }
        None
    }
}

struct StateInner {
    next_gen: u64,
    draining: bool,
    slot: SessionSlot,
}

struct ConnectorInner<S, D> {
    server: S,
    quinn_remote: SocketAddr,
    sni: String,
    password: String,
    obfs_password: Option<String>,
    quinn_cfg: quinn::ClientConfig,
    idle_timeout: Duration,
    carrier: D,
    owner_ctx: Context,
    state: Mutex<StateInner>,
    mappings: Arc<UdpMappings<Relay>>,
}

impl<S, D> ConnectorInner<S, D>
where
    S: Send + Sync + 'static,
    D: Send + Sync + 'static,
{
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
        let mut to_close: Option<(Arc<ActiveSession>, &[u8])> = None;
        {
            let mut guard = self.state.lock();
            if session.leases.load(Ordering::Acquire) != 0 {
                return;
            }
            if guard.draining || !session.is_alive() {
                if matches!(&guard.slot, SessionSlot::Ready { session: s, .. } if s.generation == session.generation)
                {
                    guard.slot = SessionSlot::Empty;
                }
                session.retired.store(true, Ordering::Release);
                let reason = if guard.draining {
                    b"draining".as_slice()
                } else {
                    b"closed".as_slice()
                };
                to_close = Some((session.clone(), reason));
            } else if let SessionSlot::Ready {
                session: s,
                idle_timer,
            } = &mut guard.slot
                && s.generation == session.generation
            {
                if let Some(old) = idle_timer.take() {
                    old.cancel_with(CancelCause::Cancelled);
                }
                if let Some(timer) = self.spawn_idle_timer(session.generation) {
                    *idle_timer = Some(timer);
                } else {
                    guard.slot = SessionSlot::Empty;
                    session.retired.store(true, Ordering::Release);
                    to_close = Some((session.clone(), b"draining"));
                }
            } else {
                // Detached session (e.g. evicted by `reset_pools`) finished its last lease.
                session.retired.store(true, Ordering::Release);
                to_close = Some((session.clone(), b"detached"));
            }
        }
        if let Some((s, reason)) = to_close {
            s.close(reason);
        }
    }

    fn retire_if_idle(&self, generation: u64) {
        let to_close = {
            let mut guard = self.state.lock();
            guard
                .slot
                .take_ready_if(|s| {
                    s.generation == generation && s.leases.load(Ordering::Acquire) == 0
                })
                .map(|(session, _)| {
                    session.retired.store(true, Ordering::Release);
                    session
                })
        };
        if let Some(s) = to_close {
            s.close(b"idle");
        }
    }

    fn evict(&self, generation: u64) {
        let to_close = {
            let mut guard = self.state.lock();
            guard
                .slot
                .take_ready_if(|s| s.generation == generation)
                .map(|(session, idle_timer)| {
                    if let Some(t) = idle_timer {
                        t.cancel_with(CancelCause::Cancelled);
                    }
                    session.retired.store(true, Ordering::Release);
                    session
                })
        };
        if let Some(s) = to_close {
            s.close(b"evicted");
        }
    }
}

impl<S, D> ConnectorInner<S, D>
where
    S: Send + Sync + 'static,
    D: UdpDialer<S> + 'static,
{
    async fn acquire(self: &Arc<Self>, ctx: &Context) -> Result<(SessionLease<S, D>, bool)> {
        enum Action<S: Send + Sync + 'static, D: Send + Sync + 'static> {
            Reuse(SessionLease<S, D>),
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
                            enum DialFinish {
                                Pooled(Arc<ActiveSession>),
                                DetachedPublished,
                                Close(Arc<ActiveSession>, &'static [u8], DialError),
                            }

                            let dial_res =
                                inner.dial_session(generation, sess_ctx, sess_cancel).await;
                            match dial_res {
                                Ok(session) => {
                                    let finish = {
                                        let mut guard = inner.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            SessionSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if !installed {
                                            DialFinish::Close(
                                                session,
                                                b"network reset",
                                                if guard.draining {
                                                    DialError::Closed
                                                } else {
                                                    DialError::Reset
                                                },
                                            )
                                        } else if guard.draining {
                                            // An already-admitted handle establishing during drain
                                            // gets a detached session that is never pooled idle and
                                            // reserves one lease per active waiter so an early
                                            // completion cannot retire it before siblings claim.
                                            guard.slot = SessionSlot::Empty;
                                            let waiters = tx.receiver_count();
                                            if waiters == 0 {
                                                DialFinish::Close(
                                                    session,
                                                    b"draining",
                                                    DialError::Closed,
                                                )
                                            } else {
                                                session.leases.fetch_add(waiters, Ordering::AcqRel);
                                                let _ = tx.send(DialState::Detached(session));
                                                DialFinish::DetachedPublished
                                            }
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
                                            DialFinish::Pooled(session)
                                        } else {
                                            guard.slot = SessionSlot::Empty;
                                            DialFinish::Close(
                                                session,
                                                b"draining",
                                                DialError::Closed,
                                            )
                                        }
                                    };
                                    match finish {
                                        DialFinish::Pooled(session) => {
                                            let _ = tx.send(DialState::Pooled(session));
                                        }
                                        DialFinish::DetachedPublished => {}
                                        DialFinish::Close(session, reason, dial_err) => {
                                            session.close(reason);
                                            let _ = tx.send(DialState::Failed(dial_err));
                                        }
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
                                            DialError::from_proto(&err)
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
                            return Err(ProtoError::Core(CoreError::Cancelled(cause)));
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
                Action::Wait(rx, joined) => {
                    // Ensures dropping a cancelled waiter releases any pre-reserved
                    // draining claim while synchronized with `tx.send` under `state.lock()`.
                    struct WaiterRx<S: Send + Sync + 'static, D: Send + Sync + 'static> {
                        rx: Option<watch::Receiver<DialState>>,
                        inner: Arc<ConnectorInner<S, D>>,
                        claimed: bool,
                    }
                    impl<S: Send + Sync + 'static, D: Send + Sync + 'static> Drop for WaiterRx<S, D> {
                        fn drop(&mut self) {
                            if self.claimed {
                                return;
                            }
                            let release_session = {
                                let _guard = self.inner.state.lock();
                                let Some(rx) = self.rx.take() else {
                                    return;
                                };
                                let session = match &*rx.borrow() {
                                    DialState::Detached(session) => Some(session.clone()),
                                    _ => None,
                                };
                                // Drop `rx` inside `state.lock()` so `tx.receiver_count()`
                                // cannot observe a half-dropped waiter.
                                drop(rx);
                                session
                            };
                            if let Some(session) = release_session {
                                let prev = session.leases.fetch_sub(1, Ordering::AcqRel);
                                debug_assert!(prev > 0);
                                if prev == 1 {
                                    self.inner.on_session_idle(&session);
                                }
                            }
                        }
                    }

                    let mut waiter = WaiterRx {
                        rx: Some(rx),
                        inner: Arc::clone(self),
                        claimed: false,
                    };
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(ProtoError::Timeout);
                    }
                    enum WaitOutcome {
                        Pooled(Arc<ActiveSession>),
                        Detached(Arc<ActiveSession>),
                        Reset,
                    }
                    let outcome = with_handshake_timeout(ctx, remaining, async {
                        let Some(rx) = waiter.rx.as_mut() else {
                            unreachable!()
                        };
                        loop {
                            match &*rx.borrow() {
                                DialState::Pending => {}
                                DialState::Pooled(session) => {
                                    return Ok(WaitOutcome::Pooled(session.clone()));
                                }
                                DialState::Detached(session) => {
                                    return Ok(WaitOutcome::Detached(session.clone()));
                                }
                                DialState::Failed(DialError::Reset) => {
                                    return Ok(WaitOutcome::Reset);
                                }
                                DialState::Failed(err) => return Err(err.to_proto()),
                            }
                            if rx.changed().await.is_err() {
                                return Err(ProtoError::Core(CoreError::Closed));
                            }
                        }
                    })
                    .await?;

                    match outcome {
                        WaitOutcome::Reset => {
                            if reset_retries < MAX_RESET_RETRIES && !self.state.lock().draining {
                                reset_retries += 1;
                                continue;
                            }
                            return Err(ProtoError::Core(CoreError::Closed));
                        }
                        WaitOutcome::Detached(session) => {
                            waiter.claimed = true;
                            let lease = SessionLease {
                                session,
                                connector: Arc::downgrade(self),
                            };
                            if lease.session.is_alive() {
                                return Ok((lease, joined));
                            }
                            drop(lease);
                            if reset_retries < MAX_RESET_RETRIES {
                                reset_retries += 1;
                                continue;
                            }
                            return Err(ProtoError::Core(CoreError::Closed));
                        }
                        WaitOutcome::Pooled(session) => {
                            let leased = {
                                let mut guard = self.state.lock();
                                if guard.draining {
                                    if session.is_alive() {
                                        session.leases.fetch_add(1, Ordering::AcqRel);
                                        true
                                    } else {
                                        false
                                    }
                                } else if let SessionSlot::Ready {
                                    session: s,
                                    idle_timer,
                                } = &mut guard.slot
                                    && s.generation == session.generation
                                    && s.is_alive()
                                {
                                    if let Some(t) = idle_timer.take() {
                                        t.cancel_with(CancelCause::Cancelled);
                                    }
                                    session.leases.fetch_add(1, Ordering::AcqRel);
                                    true
                                } else {
                                    false
                                }
                            };
                            waiter.claimed = true;
                            if leased {
                                return Ok((
                                    SessionLease {
                                        session,
                                        connector: Arc::downgrade(self),
                                    },
                                    joined,
                                ));
                            }
                            if reset_retries < MAX_RESET_RETRIES {
                                reset_retries += 1;
                                continue;
                            }
                            return Err(ProtoError::Core(CoreError::Closed));
                        }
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
                .dial_udp(&sess_ctx, &self.server)
                .await?
                .into_datapath(&sess_ctx)
                .await?;

            let obfs_password = self.obfs_password.as_deref();
            let (endpoint, connection, carrier_closed) = connect_carrier(
                &sess_ctx,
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

            // Watch both carrier closure and peer QUIC closure so dead QUIC sessions
            // are evicted promptly instead of staying parked in the pool.
            let watcher_conn = connection.clone();
            let watcher_ep = endpoint.clone();
            let watcher_inner = Arc::downgrade(self);
            let watcher_ctx = sess_ctx.clone();
            sess_ctx
                .spawn(async move {
                    let _ = watcher_ctx
                        .run(async {
                            tokio::select! {
                                () = carrier_closed.wait() => {
                                    watcher_conn.close(0u32.into(), b"carrier closed");
                                    watcher_ep.close(0u32.into(), b"carrier closed");
                                }
                                _ = watcher_conn.closed() => {
                                    watcher_ep.close(0u32.into(), b"peer closed");
                                }
                            }
                            if let Some(inner) = watcher_inner.upgrade() {
                                inner.evict(generation);
                            }
                        })
                        .await;
                })
                .map_err(CoreError::Cancelled)?;

            let (mut h3_driver, mut h3_sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .map_err(|err| ProtoError::Io(io::Error::other(err)))?;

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
                endpoint.close(0u32.into(), b"auth failed");
                return Err(ProtoError::AuthFailed);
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
        let udp_sessions: Arc<Mutex<HashMap<u32, ReturnPath>>> =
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
                        if let Some((sid, source, payload)) = reasm.insert(frag) {
                            let tx = sessions_map.lock().get(&sid).cloned();
                            if let Some(tx) = tx {
                                tx.try_deliver(source, payload);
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
            retired: AtomicBool::new(false),
        }))
    }
}

/// Quinn bidi stream wrapped with a [`SessionLease`] keeping the shared Hysteria 2
/// QUIC session active until the stream closes.
struct Hysteria2TcpStream<S: Send + Sync + 'static, D: Send + Sync + 'static> {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _lease: SessionLease<S, D>,
}

impl<S: Send + Sync + 'static, D: Send + Sync + 'static> AsyncRead for Hysteria2TcpStream<S, D> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl<S: Send + Sync + 'static, D: Send + Sync + 'static> AsyncWrite for Hysteria2TcpStream<S, D> {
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

impl<S: Send + Sync + 'static, D: Send + Sync + 'static> ProxyStream for Hysteria2TcpStream<S, D> {}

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
                idle_timeout: config.idle_session_timeout.min(MAX_IDLE_TIMEOUT),
                carrier,
                owner_ctx,
                mappings: Arc::default(),
                state: Mutex::new(StateInner {
                    next_gen: 0,
                    draining: false,
                    slot: SessionSlot::Empty,
                }),
            }),
        })
    }

    fn dial_tcp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        if self.inner.state.lock().draining {
            return Err(CoreError::Closed);
        }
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
                    let gen_id = lease.session.generation;
                    let opened = with_handshake_timeout(&dial_ctx, HANDSHAKE_TIMEOUT, async {
                        let (mut send, mut recv) = lease
                            .session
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
                            return Ok((
                                Box::pin(Hysteria2TcpStream {
                                    send,
                                    recv,
                                    _lease: lease,
                                }) as BoxStream,
                                remote_addr,
                            ));
                        }
                        Err(err) if reused && !reconnected && !lease.session.is_alive() => {
                            drop(lease);
                            inner.evict(gen_id);
                            reconnected = true;
                            let _ = err;
                        }
                        Err(err) => return Err(CoreError::from(err)),
                    }
                }
            })
        }))
    }

    fn dial_udp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<UdpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        if self.inner.state.lock().draining {
            return Err(CoreError::Closed);
        }
        let inner = self.inner.clone();
        Ok(self
            .inner
            .mappings
            .dial(target, move |dial_ctx, mut uploads, replies| async move {
                let (lease, _) = inner.acquire(&dial_ctx).await.map_err(CoreError::from)?;
                if !lease.session.udp_enabled {
                    return Err(CoreError::UnsupportedTransport(
                        "Hysteria 2 server does not support UDP",
                    ));
                }
                let sid = lease
                    .session
                    .next_udp_session_id
                    .fetch_add(1, Ordering::Relaxed);
                lease.session.udp_sessions.lock().insert(sid, replies);

                struct RemoveUdpOnDrop {
                    sessions: Arc<Mutex<HashMap<u32, ReturnPath>>>,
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
            }))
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
        self.inner.mappings.begin_drain();
        let to_close = {
            let mut guard = self.inner.state.lock();
            guard.draining = true;
            if let SessionSlot::Ready { idle_timer, .. } = &mut guard.slot
                && let Some(t) = idle_timer.take()
            {
                t.cancel_with(CancelCause::Draining);
            }
            guard
                .slot
                .take_ready_if(|s| s.leases.load(Ordering::Acquire) == 0)
                .map(|(session, _)| {
                    session.retired.store(true, Ordering::Release);
                    session
                })
        };
        if let Some(s) = to_close {
            s.close(b"draining");
        }
    }

    /// Detach any cached or in-flight QUIC session without disabling future
    /// pooling (used on mobile network changes). Idle sessions close
    /// immediately, in-flight dials are cancelled and cannot populate the pool,
    /// and sessions with active leases close once their remaining leases drop.
    fn reset_pools(&self) {
        self.inner.mappings.reset_pools();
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
                    let close = if session.leases.load(Ordering::Acquire) == 0 {
                        session.retired.store(true, Ordering::Release);
                        Some(session)
                    } else {
                        None
                    };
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
