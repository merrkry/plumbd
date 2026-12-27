//! AnyTLS v2 client (`AnyTlsConnector`) with LIFO idle session pooling,
//! dynamic padding scheme propagation, and graceful drain.

use crate::{
    DEFAULT_IDLE_SESSION_TIMEOUT, HANDSHAKE_TIMEOUT, PaddingScheme, ProtoError, Result,
    frame::password_hash, session::ClientSession,
};
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, BoxStream, CancelCause, CancelHandle, ConnMeta, Context, CoreError, DomainEndpoint,
    Endpoint, TcpConn, TcpDialer,
};
use plumbd_proto::{MAX_IDLE_TIMEOUT, tls, with_handshake_timeout};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, time::Instant};
use tokio_rustls::TlsConnector;

#[derive(Clone)]
pub struct AnyTlsClientConfig<S = Endpoint> {
    pub server: S,
    pub password: String,
    pub server_name: Option<String>,
    pub ca_pem: Option<Vec<u8>>,
    pub idle_session_timeout: Duration,
}

impl<S: std::fmt::Debug> std::fmt::Debug for AnyTlsClientConfig<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsClientConfig")
            .field("server", &self.server)
            .field("password", &"<redacted>")
            .field("server_name", &self.server_name)
            .field("ca_pem_len", &self.ca_pem.as_ref().map(Vec::len))
            .field("idle_session_timeout", &self.idle_session_timeout)
            .finish()
    }
}

impl<S> AnyTlsClientConfig<S> {
    pub fn new(server: S, password: impl Into<String>) -> Self {
        Self {
            server,
            password: password.into(),
            server_name: None,
            ca_pem: None,
            idle_session_timeout: DEFAULT_IDLE_SESSION_TIMEOUT,
        }
    }
}

struct IdleEntry {
    session: ClientSession,
    idle_since: Instant,
}

impl IdleEntry {
    fn expired(&self, now: Instant, timeout: Duration) -> bool {
        self.session.is_closed() || now.duration_since(self.idle_since) >= timeout
    }
}

#[derive(Default)]
struct PoolState {
    draining: bool,
    reset_epoch: u64,
    next_id: u64,
    active: HashMap<u64, ClientSession>,
    idle: BTreeMap<u64, IdleEntry>,
}

impl PoolState {
    fn release(&mut self, id: u64, dial_epoch: u64) -> Option<ClientSession> {
        let session = self.active.remove(&id)?;
        if self.draining || session.is_closed() || dial_epoch != self.reset_epoch {
            return Some(session);
        }
        let previous = self.idle.insert(
            id,
            IdleEntry {
                session,
                idle_since: Instant::now(),
            },
        );
        debug_assert!(previous.is_none());
        None
    }

    fn remove(&mut self, id: u64) -> Option<ClientSession> {
        self.active
            .remove(&id)
            .or_else(|| self.idle.remove(&id).map(|entry| entry.session))
    }
}

struct AnyTlsInner<S, D> {
    server: S,
    sni: tokio_rustls::rustls::pki_types::ServerName<'static>,
    tls: TlsConnector,
    password_hash: [u8; 32],
    idle_timeout: Duration,
    carrier: D,
    owner_ctx: Context,
    scheme_tx: watch::Sender<Arc<PaddingScheme>>,
    scheme_rx: watch::Receiver<Arc<PaddingScheme>>,
    pool: Arc<Mutex<PoolState>>,
    cleanup_cancel: CancelHandle,
}

impl<S, D> AnyTlsInner<S, D> {
    fn begin_drain(&self) {
        let evicted = {
            let mut state = self.pool.lock();
            state.draining = true;
            std::mem::take(&mut state.idle)
        };
        self.cleanup_cancel.cancel_with(CancelCause::Draining);
        drop(evicted);
    }
}

impl<S, D> Drop for AnyTlsInner<S, D> {
    fn drop(&mut self) {
        self.begin_drain();
    }
}

/// AnyTLS v2 outbound with LIFO idle session reuse.
pub struct AnyTlsConnector<S, D> {
    inner: Arc<AnyTlsInner<S, D>>,
}

impl<S, D> Clone for AnyTlsConnector<S, D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S, D> AnyTlsConnector<S, D>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    D: TcpDialer<S> + 'static,
{
    pub fn new(config: AnyTlsClientConfig<S>, carrier: D, owner_ctx: Context) -> Result<Self> {
        if config.password.is_empty() {
            return Err(ProtoError::InvalidConfig(
                "AnyTLS password must not be empty".into(),
            ));
        }
        if config.idle_session_timeout.is_zero() {
            return Err(ProtoError::InvalidConfig(
                "AnyTLS idle_session_timeout must be positive".into(),
            ));
        }
        let server_endpoint: Endpoint = config.server.clone().into();
        let sni = tls::server_name(config.server_name.as_deref(), &server_endpoint)?;
        let tls_cfg = tls::client_config(config.ca_pem.as_deref(), Vec::new())?;
        let (scheme_tx, scheme_rx) = watch::channel(Arc::new(PaddingScheme::default()));

        let pool = Arc::new(Mutex::new(PoolState::default()));

        // Spawn idle session cleanup task under a dedicated child context so
        // `begin_drain()` interrupts the timer immediately.
        let cleanup_pool = pool.clone();
        let (cleanup_ctx, cleanup_cancel) = owner_ctx.child();
        let idle_timeout = config.idle_session_timeout.min(MAX_IDLE_TIMEOUT);
        let check_interval = idle_timeout.min(Duration::from_secs(30));
        cleanup_ctx
            .spawn(async move {
                loop {
                    tokio::time::sleep(check_interval).await;
                    let now = Instant::now();
                    let expired: Vec<_> = cleanup_pool
                        .lock()
                        .idle
                        .extract_if(.., |_, entry| entry.expired(now, idle_timeout))
                        .collect();
                    drop(expired);
                }
            })
            .map_err(CoreError::Cancelled)?;

        Ok(Self {
            inner: Arc::new(AnyTlsInner {
                server: config.server,
                sni,
                tls: TlsConnector::from(Arc::new(tls_cfg)),
                password_hash: password_hash(&config.password),
                idle_timeout,
                carrier,
                owner_ctx,
                scheme_tx,
                scheme_rx,
                pool,
                cleanup_cancel,
            }),
        })
    }

    fn dial_tcp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        if let Some(cause) = ctx.cause().or_else(|| self.inner.owner_ctx.cause()) {
            return Err(CoreError::Cancelled(cause));
        }
        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        Ok(TcpConn::lazy(meta, move |dial_ctx, _conn_ctx| {
            Box::pin(async move {
                let stream = inner
                    .owner_ctx
                    .run(inner.open_stream(&dial_ctx, &target))
                    .await??;
                Ok((stream, remote_addr))
            })
        }))
    }
}

impl<S, D> AnyTlsInner<S, D>
where
    S: Send + Sync + 'static,
    D: TcpDialer<S> + 'static,
{
    fn pop_idle(&self) -> Option<(u64, ClientSession)> {
        let now = Instant::now();
        // LIFO: pop newest idle session so oldest idle sessions expire naturally.
        loop {
            let (id, entry) = self.pool.lock().idle.pop_last()?;
            if !entry.expired(now, self.idle_timeout) {
                return Some((id, entry.session));
            }
        }
    }

    async fn dial_session(&self, ctx: &Context) -> Result<(u64, ClientSession)> {
        let (id, dial_epoch) = {
            let mut state = self.pool.lock();
            state.next_id = state.next_id.wrapping_add(1);
            (state.next_id, state.reset_epoch)
        };
        // Dial the underlying carrier stream under `owner_ctx` (bounded by caller `ctx`
        // during handshake) so the pooled TLS session outlives its first logical stream.
        let raw_tcp = with_handshake_timeout(ctx, HANDSHAKE_TIMEOUT, async {
            let mut conn = self.carrier.dial_tcp(&self.owner_ctx, &self.server).await?;
            conn.establish_with(ctx, &self.owner_ctx).await?;
            Ok(conn.into_datapath(&self.owner_ctx).await?)
        })
        .await?;

        let pool_idle = Arc::downgrade(&self.pool);
        // The reader owns this registration until it exits. Active streams can
        // outlive the last connector without the pool owning its own registration.
        let pool_closed = self.pool.clone();

        let session = with_handshake_timeout(ctx, HANDSHAKE_TIMEOUT, async {
            let tls_stream = self.tls.connect(self.sni.clone(), raw_tcp).await?;
            ClientSession::connect(
                &self.owner_ctx,
                tls_stream,
                &self.password_hash,
                self.scheme_tx.clone(),
                self.scheme_rx.clone(),
                move || {
                    if let Some(pool) = pool_idle.upgrade() {
                        let retired = pool.lock().release(id, dial_epoch);
                        drop(retired);
                    }
                },
                move || {
                    let retired = pool_closed.lock().remove(id);
                    drop(retired);
                },
            )
            .await
        })
        .await?;
        Ok((id, session))
    }

    async fn open_session(
        &self,
        (id, mut session): (u64, ClientSession),
        target: &Endpoint,
    ) -> Result<BoxStream> {
        // Until open commits, the future alone owns the session. Dropping it
        // closes the transport even if no logical stream was ever registered.
        let stream = session.open(target).await?;
        let mut state = self.pool.lock();
        if !session.is_closed() {
            let previous = state.active.insert(id, session);
            debug_assert!(previous.is_none());
        }
        Ok(Box::pin(stream))
    }

    async fn open_stream(&self, ctx: &Context, target: &Endpoint) -> Result<BoxStream> {
        if let Some(reused) = self.pop_idle()
            && let Ok(stream) = self.open_session(reused, target).await
        {
            return Ok(stream);
        }
        let fresh = self.dial_session(ctx).await?;
        self.open_session(fresh, target).await
    }
}

plumbd_core::impl_endpoint_dialers!(
    tcp for [S, D] AnyTlsConnector<S, D>
    where [S: Into<Endpoint> + Clone + Send + Sync + 'static, D: TcpDialer<S> + 'static]
    via dial_tcp_endpoint
);

impl<S, D> plumbd_core::ConnectionPool for AnyTlsConnector<S, D>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    D: TcpDialer<S> + 'static,
{
    /// One-way drain transition: evicts all idle sessions, stops the idle cleanup
    /// timer, and prevents future idle pooling while allowing active streams to finish.
    fn begin_drain(&self) {
        self.inner.begin_drain();
    }

    /// Evict all cached idle sessions and mark in-flight sessions non-poolable
    /// without disabling future pooling (used on mobile network changes).
    fn reset_pools(&self) {
        let evicted = {
            let mut state = self.inner.pool.lock();
            state.reset_epoch = state.reset_epoch.wrapping_add(1);
            std::mem::take(&mut state.idle)
        };
        drop(evicted);
    }
}

impl<S, D> AnyDialer for AnyTlsConnector<S, D>
where
    S: Into<Endpoint> + Clone + Send + Sync + 'static,
    D: TcpDialer<S> + 'static,
{
    fn connection_pool(&self) -> Option<Arc<dyn plumbd_core::ConnectionPool>> {
        Some(Arc::new(self.clone()))
    }

    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}
