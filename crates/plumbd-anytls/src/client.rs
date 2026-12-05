//! AnyTLS v2 client (`AnyTlsConnector`) with LIFO idle session pooling,
//! dynamic padding scheme propagation, UoT v2 UDP flows, and graceful drain.

use crate::{
    AnyTlsError, DEFAULT_IDLE_SESSION_TIMEOUT, HANDSHAKE_TIMEOUT, PaddingScheme, Result,
    frame::password_hash,
    session::ClientSession,
    uot::{start_client_uot, uot_magic_endpoint},
};
use parking_lot::Mutex;
use plumbd_core::{
    BoxFuture, BoxStream, CancelCause, CancelHandle, Connector, Context, CoreError, Endpoint,
    UdpFlow,
};
use plumbd_proto::{MAX_IDLE_TIMEOUT, tls, with_handshake_timeout};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{sync::watch, time::Instant};
use tokio_rustls::TlsConnector;

#[derive(Clone)]
pub struct AnyTlsClientConfig {
    pub server: Endpoint,
    pub password: String,
    pub server_name: Option<String>,
    pub ca_pem: Option<Vec<u8>>,
    pub idle_session_timeout: Duration,
}

impl std::fmt::Debug for AnyTlsClientConfig {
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

impl AnyTlsClientConfig {
    pub fn new(server: Endpoint, password: impl Into<String>) -> Self {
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
    session: Arc<ClientSession>,
    idle_since: Instant,
}

struct PoolState {
    draining: bool,
    reset_epoch: u64,
    active: HashMap<u64, Arc<ClientSession>>,
    idle: BTreeMap<u64, IdleEntry>,
}

/// AnyTLS v2 outbound (`Connector`) with LIFO idle session reuse and UoT v2 UDP support.
pub struct AnyTlsConnector {
    server: Endpoint,
    sni: rustls::pki_types::ServerName<'static>,
    tls: TlsConnector,
    password_hash: [u8; 32],
    idle_timeout: Duration,
    carrier: Arc<dyn Connector>,
    owner_ctx: Context,
    scheme_tx: watch::Sender<Arc<PaddingScheme>>,
    scheme_rx: watch::Receiver<Arc<PaddingScheme>>,
    next_session_id: AtomicU64,
    pool: Arc<Mutex<PoolState>>,
    cleanup_cancel: CancelHandle,
}

impl AnyTlsConnector {
    pub fn new(
        config: AnyTlsClientConfig,
        carrier: Arc<dyn Connector>,
        owner_ctx: Context,
    ) -> Result<Self> {
        if config.password.is_empty() {
            return Err(AnyTlsError::InvalidConfig(
                "AnyTLS password must not be empty".into(),
            ));
        }
        if config.idle_session_timeout.is_zero() {
            return Err(AnyTlsError::InvalidConfig(
                "AnyTLS idle_session_timeout must be positive".into(),
            ));
        }
        let sni = tls::server_name(config.server_name.as_deref(), &config.server)?;
        let tls_cfg = tls::client_config(config.ca_pem.as_deref(), Vec::new())?;
        let (scheme_tx, scheme_rx) = watch::channel(Arc::new(PaddingScheme::default()));

        let pool = Arc::new(Mutex::new(PoolState {
            draining: false,
            reset_epoch: 0,
            active: HashMap::new(),
            idle: BTreeMap::new(),
        }));

        // Spawn idle session cleanup task under a dedicated child context so
        // `begin_drain()` interrupts the timer immediately.
        let cleanup_pool = pool.clone();
        let (cleanup_ctx, cleanup_cancel) = owner_ctx.child();
        let cleanup_task_ctx = cleanup_ctx.clone();
        let idle_timeout = config.idle_session_timeout.min(MAX_IDLE_TIMEOUT);
        let check_interval = idle_timeout.min(Duration::from_secs(30));
        let _ = cleanup_ctx.spawn(async move {
            loop {
                if cleanup_task_ctx
                    .run(tokio::time::sleep(check_interval))
                    .await
                    .is_err()
                {
                    break;
                }
                let now = Instant::now();
                let (draining, expired): (bool, Vec<Arc<ClientSession>>) = {
                    let mut state = cleanup_pool.lock();
                    if state.draining {
                        (true, Vec::new())
                    } else {
                        let mut to_remove = Vec::new();
                        let mut to_close = Vec::new();
                        for (&id, entry) in &state.idle {
                            if entry.session.is_closed()
                                || now.duration_since(entry.idle_since) >= idle_timeout
                            {
                                to_remove.push(id);
                            }
                        }
                        for id in to_remove {
                            if let Some(entry) = state.idle.remove(&id) {
                                to_close.push(entry.session);
                            }
                        }
                        (false, to_close)
                    }
                };
                for sess in expired {
                    sess.close();
                }
                if draining {
                    break;
                }
            }
        });

        Ok(Self {
            server: config.server,
            sni,
            tls: TlsConnector::from(Arc::new(tls_cfg)),
            password_hash: password_hash(&config.password),
            idle_timeout,
            carrier,
            owner_ctx,
            scheme_tx,
            scheme_rx,
            next_session_id: AtomicU64::new(1),
            pool,
            cleanup_cancel,
        })
    }

    /// One-way drain transition: evicts all idle sessions, stops the idle cleanup
    /// timer, and prevents future idle pooling while allowing active streams to finish.
    pub fn begin_drain(&self) {
        self.cleanup_cancel.cancel_with(CancelCause::Draining);
        let evicted: Vec<Arc<ClientSession>> = {
            let mut state = self.pool.lock();
            state.draining = true;
            std::mem::take(&mut state.idle)
                .into_values()
                .map(|e| e.session)
                .collect()
        };
        for sess in evicted {
            sess.close();
        }
    }

    /// Evict all cached idle sessions and mark in-flight sessions non-poolable
    /// without disabling future pooling (used on mobile network changes).
    pub fn reset_pools(&self) {
        let evicted: Vec<Arc<ClientSession>> = {
            let mut state = self.pool.lock();
            state.reset_epoch = state.reset_epoch.wrapping_add(1);
            std::mem::take(&mut state.idle)
                .into_values()
                .map(|e| e.session)
                .collect()
        };
        for sess in evicted {
            sess.close();
        }
    }

    fn pop_idle(&self) -> Option<Arc<ClientSession>> {
        let now = Instant::now();
        let mut stale = Vec::new();
        let picked = {
            let mut state = self.pool.lock();
            let mut found = None;
            // LIFO: pop newest idle session so oldest idle sessions expire naturally.
            while let Some((id, entry)) = state.idle.pop_last() {
                if entry.session.is_closed()
                    || now.duration_since(entry.idle_since) >= self.idle_timeout
                {
                    stale.push(entry.session);
                } else {
                    state.active.insert(id, entry.session.clone());
                    found = Some(entry.session);
                    break;
                }
            }
            found
        };
        for s in stale {
            s.close();
        }
        picked
    }

    async fn dial_session(&self, ctx: &Context) -> Result<Arc<ClientSession>> {
        let dial_epoch = self.pool.lock().reset_epoch;
        // Dial the underlying carrier stream under `owner_ctx` (bounded by caller `ctx`
        // during handshake) so the pooled TLS session outlives its first logical stream.
        let (dial_ctx, dial_cancel) = self.owner_ctx.child();
        let _caller_link = ctx.after_cancel({
            let dial_cancel = dial_cancel.clone();
            move |cause| dial_cancel.cancel_with(cause)
        });
        let raw_tcp = with_handshake_timeout(&dial_ctx, HANDSHAKE_TIMEOUT, async {
            self.carrier
                .connect_tcp(&self.owner_ctx, &self.server)
                .await
                .map_err(plumbd_proto::ProtoError::Core)
        })
        .await?;
        let tls_stream = with_handshake_timeout(&dial_ctx, HANDSHAKE_TIMEOUT, async {
            self.tls
                .connect(self.sni.clone(), raw_tcp)
                .await
                .map_err(plumbd_proto::ProtoError::Io)
        })
        .await?;

        let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let pool_idle = Arc::downgrade(&self.pool);
        let pool_closed = Arc::downgrade(&self.pool);

        let session = ClientSession::connect(
            &self.owner_ctx,
            tls_stream,
            &self.password_hash,
            self.scheme_tx.clone(),
            self.scheme_rx.clone(),
            move || {
                let Some(pool) = pool_idle.upgrade() else {
                    return;
                };
                let to_close = {
                    let mut state = pool.lock();
                    let Some(sess) = state.active.remove(&id) else {
                        return;
                    };
                    if state.draining || sess.is_closed() || dial_epoch != state.reset_epoch {
                        Some(sess)
                    } else {
                        state.idle.insert(
                            id,
                            IdleEntry {
                                session: sess,
                                idle_since: Instant::now(),
                            },
                        );
                        None
                    }
                };
                if let Some(sess) = to_close {
                    sess.close();
                }
            },
            move || {
                if let Some(pool) = pool_closed.upgrade() {
                    let mut state = pool.lock();
                    state.active.remove(&id);
                    state.idle.remove(&id);
                }
            },
        )
        .await?;

        {
            let mut state = self.pool.lock();
            if !session.is_closed() {
                state.active.insert(id, session.clone());
            }
        }
        Ok(session)
    }

    async fn open_stream(&self, ctx: &Context, target: &Endpoint) -> Result<BoxStream> {
        if let Some(reused) = self.pop_idle() {
            match reused.open(target).await {
                Ok(stream) => return Ok(Box::pin(stream) as BoxStream),
                Err(_) => {
                    reused.close();
                }
            }
        }
        let fresh = self.dial_session(ctx).await?;
        match fresh.open(target).await {
            Ok(stream) => Ok(Box::pin(stream) as BoxStream),
            Err(err) => {
                fresh.close();
                Err(err)
            }
        }
    }
}

impl Connector for AnyTlsConnector {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
        Box::pin(async move { self.open_stream(ctx, target).await.map_err(CoreError::from) })
    }

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpFlow>> {
        Box::pin(async move {
            let magic = uot_magic_endpoint();
            let stream = self
                .open_stream(ctx, &magic)
                .await
                .map_err(CoreError::from)?;
            start_client_uot(ctx, stream, target)
                .await
                .map_err(CoreError::from)
        })
    }
}
