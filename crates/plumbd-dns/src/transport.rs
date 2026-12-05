//! DNS upstream transports: UDP (with TC->TCP fallback), multiplexed TCP/DoT
//! stream pool, DoH (RFC 8484 over HTTP/1.1 or HTTP/2), and DoQ (RFC 9250).

use crate::{DnsError, DnsUpstream, Result};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType},
    serialize::binary::{BinDecodable, BinEncodable},
};
use http_body_util::{BodyExt, Full};
use parking_lot::Mutex;
use plumbd_core::{
    BoxStream, CancelCause, CancelGuard, CancelHandle, Connector, Context, CoreError, Endpoint,
    PlatformHost, SocketHints, context::CancelOnDrop,
};
use plumbd_proto::tls;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot, watch},
    time::Instant,
};
use tokio_rustls::TlsConnector;

const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
const SHARED_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) enum Transport {
    Udp {
        server: Endpoint,
        carrier: Arc<dyn Connector>,
        tcp_fallback: Arc<StreamPool>,
    },
    Stream(Arc<StreamPool>),
    Doh(Arc<DohTransport>),
    Doq(Arc<DoqTransport>),
}

impl Transport {
    pub(crate) fn new(
        upstream: DnsUpstream,
        carrier: Arc<dyn Connector>,
        platform: Arc<dyn PlatformHost>,
        socket_hints: SocketHints,
        owner_ctx: Context,
    ) -> Result<Self> {
        match upstream {
            DnsUpstream::Udp { server } => {
                validate_port(&server)?;
                let tcp_fallback = Arc::new(StreamPool::new(
                    server.clone(),
                    None,
                    carrier.clone(),
                    owner_ctx,
                ));
                Ok(Self::Udp {
                    server,
                    carrier,
                    tcp_fallback,
                })
            }
            DnsUpstream::Tcp { server } => {
                validate_port(&server)?;
                Ok(Self::Stream(Arc::new(StreamPool::new(
                    server, None, carrier, owner_ctx,
                ))))
            }
            DnsUpstream::Dot {
                server,
                server_name,
                ca_pem,
            } => {
                validate_port(&server)?;
                let sni = tls::server_name(server_name.as_deref(), &server)?;
                let cfg = tls::client_config(ca_pem.as_deref(), vec![b"dot".to_vec()])?;
                Ok(Self::Stream(Arc::new(StreamPool::new(
                    server,
                    Some((TlsConnector::from(Arc::new(cfg)), sni)),
                    carrier,
                    owner_ctx,
                ))))
            }
            DnsUpstream::Doh {
                server,
                server_name,
                path,
                ca_pem,
            } => {
                validate_port(&server)?;
                if !path.starts_with('/') {
                    return Err(DnsError::InvalidConfig(
                        "DoH path must start with '/'".into(),
                    ));
                }
                let sni = tls::server_name(server_name.as_deref(), &server)?;
                let authority = format_doh_authority(server_name.as_deref(), &server);
                let cfg = tls::client_config(
                    ca_pem.as_deref(),
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                )?;
                Ok(Self::Doh(Arc::new(DohTransport {
                    server,
                    sni,
                    authority,
                    path,
                    tls: TlsConnector::from(Arc::new(cfg)),
                    carrier,
                    owner_ctx,
                    state: Mutex::new(DohPoolInner {
                        next_gen: 0,
                        draining: false,
                        slot: DohPoolSlot::Empty,
                    }),
                })))
            }
            DnsUpstream::Doq {
                server,
                server_name,
                ca_pem,
            } => {
                validate_port(&server)?;
                let sni = match server_name {
                    Some(name) => name,
                    None => match &server {
                        Endpoint::Domain { host, .. } => host.clone(),
                        Endpoint::Ip(addr) => addr.ip().to_string(),
                    },
                };
                // Validate server name syntax eagerly.
                let _ = tls::server_name(Some(&sni), &server)?;
                let tls_cfg = tls::client_config(ca_pem.as_deref(), vec![b"doq".to_vec()])?;
                let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg))
                    .map_err(|err| DnsError::InvalidConfig(format!("DoQ TLS config: {err}")))?;
                let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
                let mut transport = quinn::TransportConfig::default();
                transport.keep_alive_interval(Some(Duration::from_secs(20)));
                client_cfg.transport_config(Arc::new(transport));

                Ok(Self::Doq(Arc::new(DoqTransport {
                    server,
                    sni,
                    client_cfg,
                    platform,
                    socket_hints,
                    owner_ctx,
                    state: Mutex::new(DoqState {
                        next_gen: 0,
                        draining: false,
                        slot: DoqSlot::Empty,
                    }),
                })))
            }
        }
    }

    pub(crate) fn begin_drain(&self) {
        match self {
            Self::Udp { tcp_fallback, .. } => tcp_fallback.begin_drain(),
            Self::Stream(pool) => pool.begin_drain(),
            Self::Doh(doh) => doh.begin_drain(),
            Self::Doq(doq) => doq.begin_drain(),
        }
    }

    pub(crate) fn reset_pools(&self) {
        match self {
            Self::Udp { tcp_fallback, .. } => tcp_fallback.reset_pools(),
            Self::Stream(pool) => pool.reset_pools(),
            Self::Doh(doh) => doh.reset_pools(),
            Self::Doq(doq) => doq.reset_pools(),
        }
    }

    pub(crate) async fn exchange(
        &self,
        ctx: &Context,
        request: &Message,
        deadline: Instant,
    ) -> Result<Message> {
        let wire = request
            .to_bytes()
            .map_err(|err| DnsError::Protocol(format!("encode DNS query: {err}")))?;
        if wire.len() > MAX_DNS_MESSAGE {
            return Err(DnsError::Protocol("DNS query exceeds 65535 bytes".into()));
        }

        let response = match self {
            Self::Udp {
                server,
                carrier,
                tcp_fallback,
            } => {
                let udp_resp = exchange_udp(ctx, carrier, server, request, &wire, deadline).await?;
                if udp_resp.metadata.truncation {
                    tcp_fallback.exchange(ctx, &wire, deadline).await?
                } else {
                    udp_resp
                }
            }
            Self::Stream(pool) => pool.exchange(ctx, &wire, deadline).await?,
            Self::Doh(doh) => doh.exchange(ctx, &wire, deadline).await?,
            Self::Doq(doq) => doq.exchange(ctx, &wire, deadline).await?,
        };
        validate_response(request, response)
    }
}

fn validate_port(endpoint: &Endpoint) -> Result<()> {
    if endpoint.port() == 0 {
        return Err(DnsError::InvalidConfig(
            "DNS upstream port must be non-zero".into(),
        ));
    }
    Ok(())
}

fn normalize_name(name: &hickory_proto::rr::Name) -> hickory_proto::rr::Name {
    let mut lowered = name.to_lowercase();
    lowered.set_fqdn(true);
    lowered
}

fn validate_response(request: &Message, mut response: Message) -> Result<Message> {
    if response.metadata.message_type != MessageType::Response {
        return Err(DnsError::Protocol(
            "upstream reply is not a DNS response".into(),
        ));
    }
    if response.queries.len() != request.queries.len()
        || !response.queries.iter().zip(&request.queries).all(|(a, b)| {
            a.query_type() == b.query_type()
                && a.query_class() == b.query_class()
                && normalize_name(a.name()) == normalize_name(b.name())
        })
    {
        return Err(DnsError::Protocol(
            "upstream DNS response question mismatch".into(),
        ));
    }
    response.metadata.id = request.metadata.id;
    response.queries = request.queries.clone();
    Ok(response)
}

async fn run_with_deadline<T>(
    ctx: &Context,
    deadline: Instant,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    match ctx.run(tokio::time::timeout_at(deadline, fut)).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(DnsError::Timeout),
        Err(cause) => Err(DnsError::Core(CoreError::Cancelled(cause))),
    }
}

async fn exchange_udp(
    ctx: &Context,
    carrier: &Arc<dyn Connector>,
    server: &Endpoint,
    request: &Message,
    wire: &[u8],
    deadline: Instant,
) -> Result<Message> {
    let (query_ctx, query_cancel) = ctx.child();
    let _cancel_on_drop = query_cancel.cancel_on_drop(CancelCause::Cancelled);
    run_with_deadline(&query_ctx, deadline, async {
        let mut flow = carrier.connect_udp_flow(&query_ctx, server).await?;
        flow.send(Bytes::copy_from_slice(wire)).await?;
        loop {
            let Some(packet) = flow.recv().await else {
                return Err(DnsError::Core(CoreError::Closed));
            };
            let Ok(msg) = Message::from_bytes(&packet) else {
                continue;
            };
            if msg.metadata.id == request.metadata.id
                && msg.metadata.message_type == MessageType::Response
            {
                return Ok(msg);
            }
        }
    })
    .await
}

// ---------------------------------------------------------------------------
// Multiplexed TCP / DoT connection pool with single-flight dialing
// ---------------------------------------------------------------------------

struct MuxRequest {
    wire: Vec<u8>,
    reply: oneshot::Sender<Result<Message>>,
}

#[derive(Clone)]
struct MuxConnection {
    generation: u64,
    tx: mpsc::Sender<MuxRequest>,
    /// Cancels the mux driver's child context as soon as both the pool and
    /// every active caller drop their handle, interrupting even a blocked write.
    _keepalive: Arc<CancelOnDrop>,
}

enum DialState {
    Pending,
    Ready(MuxConnection),
    Reset,
    Failed(String),
}

enum PoolSlot {
    Empty,
    Connecting {
        generation: u64,
        rx: watch::Receiver<DialState>,
        dial_cancel: CancelHandle,
    },
    Ready(MuxConnection),
}

struct PoolInner {
    next_gen: u64,
    draining: bool,
    slot: PoolSlot,
}

pub(crate) struct StreamPool {
    server: Endpoint,
    tls: Option<(TlsConnector, rustls::pki_types::ServerName<'static>)>,
    carrier: Arc<dyn Connector>,
    owner_ctx: Context,
    state: Mutex<PoolInner>,
}

impl StreamPool {
    fn new(
        server: Endpoint,
        tls: Option<(TlsConnector, rustls::pki_types::ServerName<'static>)>,
        carrier: Arc<dyn Connector>,
        owner_ctx: Context,
    ) -> Self {
        Self {
            server,
            tls,
            carrier,
            owner_ctx,
            state: Mutex::new(PoolInner {
                next_gen: 0,
                draining: false,
                slot: PoolSlot::Empty,
            }),
        }
    }

    async fn exchange(
        self: &Arc<Self>,
        ctx: &Context,
        wire: &[u8],
        deadline: Instant,
    ) -> Result<Message> {
        let mut reconnected = false;
        loop {
            let (conn, reused) = self.acquire(ctx, deadline).await?;
            let (reply_tx, reply_rx) = oneshot::channel();
            let send_res = run_with_deadline(ctx, deadline, async {
                conn.tx
                    .send(MuxRequest {
                        wire: wire.to_vec(),
                        reply: reply_tx,
                    })
                    .await
                    .map_err(|_| DnsError::Core(CoreError::Closed))
            })
            .await;
            match send_res {
                Ok(()) => {}
                Err(DnsError::Core(CoreError::Closed)) => {
                    self.evict(conn.generation);
                    if reused && !reconnected {
                        reconnected = true;
                        continue;
                    }
                    return Err(DnsError::Core(CoreError::Closed));
                }
                Err(err) => return Err(err),
            }
            let outcome = run_with_deadline(ctx, deadline, async {
                reply_rx
                    .await
                    .map_err(|_| DnsError::Core(CoreError::Closed))?
            })
            .await;
            match outcome {
                Ok(msg) => return Ok(msg),
                Err(err) => {
                    if matches!(err, DnsError::Core(CoreError::Closed) | DnsError::Io(_)) {
                        self.evict(conn.generation);
                        if reused && !reconnected {
                            reconnected = true;
                            continue;
                        }
                    }
                    return Err(err);
                }
            }
        }
    }

    fn begin_drain(&self) {
        let mut guard = self.state.lock();
        guard.draining = true;
        if matches!(guard.slot, PoolSlot::Ready(_)) {
            guard.slot = PoolSlot::Empty;
        }
    }

    fn reset_pools(&self) {
        let detached = {
            let mut guard = self.state.lock();
            std::mem::replace(&mut guard.slot, PoolSlot::Empty)
        };
        if let PoolSlot::Connecting { dial_cancel, .. } = detached {
            dial_cancel.cancel_with(CancelCause::Cancelled);
        }
    }

    fn evict(&self, generation: u64) {
        let mut guard = self.state.lock();
        if matches!(&guard.slot, PoolSlot::Ready(c) if c.generation == generation) {
            guard.slot = PoolSlot::Empty;
        }
    }

    async fn acquire(
        self: &Arc<Self>,
        ctx: &Context,
        deadline: Instant,
    ) -> Result<(MuxConnection, bool)> {
        enum Action {
            Reuse(MuxConnection),
            Wait(watch::Receiver<DialState>, bool),
        }

        const MAX_RESET_RETRIES: usize = 2;
        let mut reset_retries = 0usize;

        loop {
            let action = {
                let mut guard = self.state.lock();
                match &guard.slot {
                    PoolSlot::Ready(conn) if !conn.tx.is_closed() => Action::Reuse(conn.clone()),
                    PoolSlot::Connecting { rx, .. } => Action::Wait(rx.clone(), true),
                    PoolSlot::Empty | PoolSlot::Ready(_) => {
                        guard.next_gen = guard.next_gen.wrapping_add(1);
                        let generation = guard.next_gen;
                        let (tx, rx) = watch::channel(DialState::Pending);
                        let (dial_ctx, dial_cancel) = self.owner_ctx.child();
                        guard.slot = PoolSlot::Connecting {
                            generation,
                            rx: rx.clone(),
                            dial_cancel,
                        };
                        let pool = Arc::clone(self);
                        // Run the shared dial under a child of `owner_ctx` rather than the
                        // first caller's context so cancelling one caller does not abort
                        // sibling waiters, while `reset_pools()` can still abort stale dials.
                        if let Err(cause) = self.owner_ctx.spawn(async move {
                            let dial_res = match dial_ctx
                                .run(tokio::time::timeout(SHARED_DIAL_TIMEOUT, async {
                                    let raw = pool
                                        .carrier
                                        .connect_tcp(&dial_ctx, &pool.server)
                                        .await?;
                                    let stream: BoxStream =
                                        if let Some((connector, sni)) = &pool.tls {
                                            let tls_stream =
                                                connector.connect(sni.clone(), raw).await?;
                                            Box::pin(TlsProxyStream(tls_stream))
                                        } else {
                                            raw
                                        };
                                    spawn_mux_driver(&pool.owner_ctx, generation, stream)
                                }))
                                .await
                            {
                                Ok(Ok(res)) => res,
                                Ok(Err(_)) => Err(DnsError::Timeout),
                                Err(cause) => Err(DnsError::Core(CoreError::Cancelled(cause))),
                            };

                            match dial_res {
                                Ok(conn) => {
                                    let outcome = {
                                        let mut guard = pool.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            PoolSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if installed {
                                            guard.slot = if guard.draining {
                                                PoolSlot::Empty
                                            } else {
                                                PoolSlot::Ready(conn.clone())
                                            };
                                            Ok(conn)
                                        } else {
                                            Err((conn, guard.draining))
                                        }
                                    };
                                    match outcome {
                                        Ok(conn) => {
                                            let _ = tx.send(DialState::Ready(conn));
                                        }
                                        Err((stale, draining)) => {
                                            drop(stale);
                                            let _ = tx.send(if draining {
                                                DialState::Failed("closed".into())
                                            } else {
                                                DialState::Reset
                                            });
                                        }
                                    }
                                }
                                Err(err) => {
                                    let state = {
                                        let mut guard = pool.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            PoolSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if installed {
                                            guard.slot = PoolSlot::Empty;
                                            DialState::Failed(err.to_string())
                                        } else if guard.draining {
                                            DialState::Failed(err.to_string())
                                        } else {
                                            DialState::Reset
                                        }
                                    };
                                    let _ = tx.send(state);
                                }
                            }
                        }) {
                            guard.slot = PoolSlot::Empty;
                            return Err(DnsError::Core(CoreError::Cancelled(cause)));
                        }
                        Action::Wait(rx, false)
                    }
                }
            };

            match action {
                Action::Reuse(conn) => return Ok((conn, true)),
                Action::Wait(mut rx, joined) => {
                    enum WaitOutcome {
                        Ready(MuxConnection),
                        Reset,
                    }
                    let outcome = run_with_deadline(ctx, deadline, async move {
                        loop {
                            match &*rx.borrow() {
                                DialState::Pending => {}
                                DialState::Ready(conn) => {
                                    return Ok(WaitOutcome::Ready(conn.clone()));
                                }
                                DialState::Reset => return Ok(WaitOutcome::Reset),
                                DialState::Failed(msg) => {
                                    return Err(DnsError::Io(io::Error::other(msg.clone())));
                                }
                            }
                            if rx.changed().await.is_err() {
                                return Err(DnsError::Core(CoreError::Closed));
                            }
                        }
                    })
                    .await?;
                    match outcome {
                        WaitOutcome::Ready(conn) => return Ok((conn, joined)),
                        WaitOutcome::Reset => {
                            if reset_retries < MAX_RESET_RETRIES && !self.state.lock().draining {
                                reset_retries += 1;
                                continue;
                            }
                            return Err(DnsError::Core(CoreError::Closed));
                        }
                    }
                }
            }
        }
    }
}

fn spawn_mux_driver(
    owner_ctx: &Context,
    generation: u64,
    stream: BoxStream,
) -> Result<MuxConnection> {
    let (tx, mut rx) = mpsc::channel::<MuxRequest>(256);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let inflight: Arc<Mutex<HashMap<u16, oneshot::Sender<Result<Message>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU16::new(rand::random()));

    let inflight_w = inflight.clone();
    let inflight_r = inflight.clone();
    let (driver_ctx, driver_cancel) = owner_ctx.child();
    let driver_keepalive = Arc::new(driver_cancel.cancel_on_drop(CancelCause::Cancelled));
    let driver_c = driver_ctx.clone();
    driver_ctx
        .spawn(async move {
            let writer_task = async move {
                while let Some(mut req) = rx.recv().await {
                    if req.wire.len() < 2 || req.wire.len() > MAX_DNS_MESSAGE {
                        let _ = req
                            .reply
                            .send(Err(DnsError::Protocol("invalid DNS message length".into())));
                        continue;
                    }
                    let assigned = {
                        let mut map = inflight_w.lock();
                        if map.len() > 64 {
                            map.retain(|_, tx| !tx.is_closed());
                        }
                        let mut picked = None;
                        for _ in 0..=u16::MAX {
                            let candidate = next_id.fetch_add(1, Ordering::Relaxed);
                            if let std::collections::hash_map::Entry::Vacant(entry) =
                                map.entry(candidate)
                            {
                                entry.insert(req.reply);
                                picked = Some(candidate);
                                break;
                            }
                        }
                        picked
                    };
                    let Some(wire_id) = assigned else {
                        return;
                    };
                    req.wire[0..2].copy_from_slice(&wire_id.to_be_bytes());
                    let len_prefix = (req.wire.len() as u16).to_be_bytes();
                    if writer.write_all(&len_prefix).await.is_err()
                        || writer.write_all(&req.wire).await.is_err()
                        || writer.flush().await.is_err()
                    {
                        return;
                    }
                }
                // `rx.recv()` returns `None` only after both the pool slot and every
                // active caller's `MuxConnection` clone have been dropped, so no caller
                // can still be waiting on any remaining `inflight` entry.
            };

            let reader_task = async move {
                let mut len_buf = [0u8; 2];
                loop {
                    if reader.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    if len < 2 {
                        break;
                    }
                    let mut body = vec![0u8; len];
                    if reader.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let wire_id = u16::from_be_bytes([body[0], body[1]]);
                    let waiter = inflight_r.lock().remove(&wire_id);
                    if let Some(reply) = waiter {
                        let parsed = Message::from_bytes(&body)
                            .map_err(|err| DnsError::Protocol(format!("decode DNS reply: {err}")));
                        let _ = reply.send(parsed);
                    }
                }
            };

            let _ = driver_c
                .run(async {
                    tokio::select! {
                        () = writer_task => {}
                        () = reader_task => {}
                    }
                })
                .await;

            let pending: Vec<_> = inflight.lock().drain().map(|(_, tx)| tx).collect();
            for tx in pending {
                let _ = tx.send(Err(DnsError::Core(CoreError::Closed)));
            }
        })
        .map_err(CoreError::Cancelled)?;

    Ok(MuxConnection {
        generation,
        tx,
        _keepalive: driver_keepalive,
    })
}

// ---------------------------------------------------------------------------
// DoH (RFC 8484) over TLS + pooled HTTP/2 or keep-alive HTTP/1.1
// ---------------------------------------------------------------------------

fn format_doh_authority(server_name: Option<&str>, server: &Endpoint) -> String {
    let port = server.port();
    let host = match server_name {
        Some(name) => {
            if name.contains(':') && !name.starts_with('[') {
                format!("[{name}]")
            } else {
                name.to_owned()
            }
        }
        None => match server {
            Endpoint::Domain { host, .. } => host.clone(),
            Endpoint::Ip(addr) => match addr.ip() {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            },
        },
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Clone)]
enum DohConn {
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
    Http1(Arc<tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<Full<Bytes>>>>),
}

impl DohConn {
    fn is_closed(&self) -> bool {
        match self {
            Self::H2(sender) => sender.is_closed(),
            Self::Http1(sender) => sender
                .try_lock()
                .map(|guard| guard.is_closed())
                .unwrap_or(false),
        }
    }
}

#[derive(Clone)]
struct PooledDoh {
    generation: u64,
    conn: DohConn,
}

enum DohDialState {
    Pending,
    Ready(PooledDoh),
    Reset,
    Failed(String),
}

enum DohPoolSlot {
    Empty,
    Connecting {
        generation: u64,
        rx: watch::Receiver<DohDialState>,
        dial_cancel: CancelHandle,
    },
    Ready(PooledDoh),
}

struct DohPoolInner {
    next_gen: u64,
    draining: bool,
    slot: DohPoolSlot,
}

pub(crate) struct DohTransport {
    server: Endpoint,
    sni: rustls::pki_types::ServerName<'static>,
    authority: String,
    path: String,
    tls: TlsConnector,
    carrier: Arc<dyn Connector>,
    owner_ctx: Context,
    state: Mutex<DohPoolInner>,
}

impl DohTransport {
    fn begin_drain(&self) {
        let mut guard = self.state.lock();
        guard.draining = true;
        if matches!(guard.slot, DohPoolSlot::Ready(_)) {
            guard.slot = DohPoolSlot::Empty;
        }
    }

    fn reset_pools(&self) {
        let detached = {
            let mut guard = self.state.lock();
            std::mem::replace(&mut guard.slot, DohPoolSlot::Empty)
        };
        if let DohPoolSlot::Connecting { dial_cancel, .. } = detached {
            dial_cancel.cancel_with(CancelCause::Cancelled);
        }
    }

    fn evict(&self, generation: u64) {
        let mut guard = self.state.lock();
        if matches!(&guard.slot, DohPoolSlot::Ready(c) if c.generation == generation) {
            guard.slot = DohPoolSlot::Empty;
        }
    }

    async fn acquire(
        self: &Arc<Self>,
        ctx: &Context,
        deadline: Instant,
    ) -> Result<(PooledDoh, bool)> {
        enum Action {
            Reuse(PooledDoh),
            Wait(watch::Receiver<DohDialState>, bool),
        }

        const MAX_RESET_RETRIES: usize = 2;
        let mut reset_retries = 0usize;

        loop {
            let action = {
                let mut guard = self.state.lock();
                match &guard.slot {
                    DohPoolSlot::Ready(pooled) if !pooled.conn.is_closed() => {
                        Action::Reuse(pooled.clone())
                    }
                    DohPoolSlot::Connecting { rx, .. } => Action::Wait(rx.clone(), true),
                    DohPoolSlot::Empty | DohPoolSlot::Ready(_) => {
                        guard.next_gen = guard.next_gen.wrapping_add(1);
                        let generation = guard.next_gen;
                        let (tx, rx) = watch::channel(DohDialState::Pending);
                        let (dial_ctx, dial_cancel) = self.owner_ctx.child();
                        guard.slot = DohPoolSlot::Connecting {
                            generation,
                            rx: rx.clone(),
                            dial_cancel,
                        };
                        let transport = Arc::clone(self);
                        if let Err(cause) = self.owner_ctx.spawn(async move {
                            let dial_res = match dial_ctx
                                .run(tokio::time::timeout(SHARED_DIAL_TIMEOUT, async {
                                    let tcp = transport
                                        .carrier
                                        .connect_tcp(&dial_ctx, &transport.server)
                                        .await?;
                                    let tls_stream =
                                        transport.tls.connect(transport.sni.clone(), tcp).await?;
                                    let is_h2 = tls_stream.get_ref().1.alpn_protocol()
                                        == Some(b"h2".as_slice());
                                    let driver_ctx = transport.owner_ctx.clone();
                                    let conn = if is_h2 {
                                        let (sender, conn) = hyper::client::conn::http2::handshake(
                                            ContextExecutor(transport.owner_ctx.clone()),
                                            HyperIo(tls_stream),
                                        )
                                        .await
                                        .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                                        transport
                                            .owner_ctx
                                            .spawn(async move {
                                                let _ = driver_ctx.run(conn).await;
                                            })
                                            .map_err(CoreError::Cancelled)?;
                                        DohConn::H2(sender)
                                    } else {
                                        let (sender, conn) =
                                            hyper::client::conn::http1::handshake(HyperIo(
                                                tls_stream,
                                            ))
                                            .await
                                            .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                                        transport
                                            .owner_ctx
                                            .spawn(async move {
                                                let _ = driver_ctx.run(conn).await;
                                            })
                                            .map_err(CoreError::Cancelled)?;
                                        DohConn::Http1(Arc::new(tokio::sync::Mutex::new(sender)))
                                    };
                                    Ok(PooledDoh { generation, conn })
                                }))
                                .await
                            {
                                Ok(Ok(res)) => res,
                                Ok(Err(_)) => Err(DnsError::Timeout),
                                Err(cause) => Err(DnsError::Core(CoreError::Cancelled(cause))),
                            };

                            match dial_res {
                                Ok(pooled) => {
                                    let outcome = {
                                        let mut guard = transport.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            DohPoolSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if installed {
                                            guard.slot = if guard.draining {
                                                DohPoolSlot::Empty
                                            } else {
                                                DohPoolSlot::Ready(pooled.clone())
                                            };
                                            Ok(pooled)
                                        } else {
                                            Err((pooled, guard.draining))
                                        }
                                    };
                                    match outcome {
                                        Ok(pooled) => {
                                            let _ = tx.send(DohDialState::Ready(pooled));
                                        }
                                        Err((stale, draining)) => {
                                            drop(stale);
                                            let _ = tx.send(if draining {
                                                DohDialState::Failed("closed".into())
                                            } else {
                                                DohDialState::Reset
                                            });
                                        }
                                    }
                                }
                                Err(err) => {
                                    let state = {
                                        let mut guard = transport.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            DohPoolSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if installed {
                                            guard.slot = DohPoolSlot::Empty;
                                            DohDialState::Failed(err.to_string())
                                        } else if guard.draining {
                                            DohDialState::Failed(err.to_string())
                                        } else {
                                            DohDialState::Reset
                                        }
                                    };
                                    let _ = tx.send(state);
                                }
                            }
                        }) {
                            guard.slot = DohPoolSlot::Empty;
                            return Err(DnsError::Core(CoreError::Cancelled(cause)));
                        }
                        Action::Wait(rx, false)
                    }
                }
            };

            match action {
                Action::Reuse(pooled) => return Ok((pooled, true)),
                Action::Wait(mut rx, joined) => {
                    enum WaitOutcome {
                        Ready(PooledDoh),
                        Reset,
                    }
                    let outcome = run_with_deadline(ctx, deadline, async move {
                        loop {
                            match &*rx.borrow() {
                                DohDialState::Pending => {}
                                DohDialState::Ready(pooled) => {
                                    return Ok(WaitOutcome::Ready(pooled.clone()));
                                }
                                DohDialState::Reset => return Ok(WaitOutcome::Reset),
                                DohDialState::Failed(msg) => {
                                    return Err(DnsError::Io(io::Error::other(msg.clone())));
                                }
                            }
                            if rx.changed().await.is_err() {
                                return Err(DnsError::Core(CoreError::Closed));
                            }
                        }
                    })
                    .await?;
                    match outcome {
                        WaitOutcome::Ready(pooled) => return Ok((pooled, joined)),
                        WaitOutcome::Reset => {
                            if reset_retries < MAX_RESET_RETRIES && !self.state.lock().draining {
                                reset_retries += 1;
                                continue;
                            }
                            return Err(DnsError::Core(CoreError::Closed));
                        }
                    }
                }
            }
        }
    }

    fn build_request(&self, is_h2: bool, wire: &[u8]) -> Result<http::Request<Full<Bytes>>> {
        let mut builder = http::Request::builder().method(http::Method::POST);
        if is_h2 {
            // RFC 9113 section 8.3.1 & RFC 8484: send absolute `https://` URI so h2
            // emits `:scheme: https` and `:authority: <authority>` cleanly.
            builder = builder
                .version(http::Version::HTTP_2)
                .uri(format!("https://{}{}", self.authority, self.path));
        } else {
            builder = builder
                .version(http::Version::HTTP_11)
                .uri(&self.path)
                .header(http::header::HOST, &self.authority);
        }
        builder
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(wire)))
            .map_err(|err| DnsError::Protocol(format!("build DoH request: {err}")))
    }

    async fn exchange(
        self: &Arc<Self>,
        ctx: &Context,
        wire: &[u8],
        deadline: Instant,
    ) -> Result<Message> {
        let mut reconnected = false;
        loop {
            let (pooled, reused) = self.acquire(ctx, deadline).await?;
            let generation = pooled.generation;
            let res = run_with_deadline(ctx, deadline, async {
                let resp = match pooled.conn {
                    DohConn::H2(mut sender) => {
                        sender
                            .ready()
                            .await
                            .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                        let req = self.build_request(true, wire)?;
                        sender
                            .send_request(req)
                            .await
                            .map_err(|err| DnsError::Io(io::Error::other(err)))?
                    }
                    DohConn::Http1(sender_mutex) => {
                        let mut sender = sender_mutex.lock().await;
                        sender
                            .ready()
                            .await
                            .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                        let req = self.build_request(false, wire)?;
                        sender
                            .send_request(req)
                            .await
                            .map_err(|err| DnsError::Io(io::Error::other(err)))?
                    }
                };
                let (body, age_secs) = read_doh_response(resp).await?;
                let mut msg = Message::from_bytes(&body)
                    .map_err(|err| DnsError::Protocol(format!("decode DoH DNS reply: {err}")))?;
                if age_secs > 0 {
                    subtract_record_age(&mut msg, age_secs);
                }
                Ok(msg)
            })
            .await;

            match res {
                Ok(msg) => return Ok(msg),
                Err(err @ (DnsError::Timeout | DnsError::Core(CoreError::Cancelled(_)))) => {
                    return Err(err);
                }
                Err(err) if matches!(err, DnsError::Io(_) | DnsError::Core(CoreError::Closed)) => {
                    self.evict(generation);
                    if reused && !reconnected {
                        reconnected = true;
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
    }
}

async fn read_doh_response(resp: http::Response<hyper::body::Incoming>) -> Result<(Vec<u8>, u32)> {
    if resp.status() != http::StatusCode::OK {
        return Err(DnsError::Protocol(format!(
            "DoH server returned HTTP {}",
            resp.status()
        )));
    }
    let age_secs = resp
        .headers()
        .get(http::header::AGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map_or(0, |secs| u32::try_from(secs).unwrap_or(u32::MAX));
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| DnsError::Io(io::Error::other(err)))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > MAX_DNS_MESSAGE {
                return Err(DnsError::Protocol(
                    "DoH response exceeded 65535 bytes".into(),
                ));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok((out, age_secs))
}

fn subtract_record_age(message: &mut Message, age_secs: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
    {
        record.ttl = record.ttl.saturating_sub(age_secs);
    }
}

// ---------------------------------------------------------------------------
// DoQ (RFC 9250) over Quinn (ring) with single-flight dialing
// ---------------------------------------------------------------------------

struct DoqKeepalive {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    _cancel_guard: CancelGuard,
}

impl Drop for DoqKeepalive {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"closed");
        self.endpoint.close(0u32.into(), b"closed");
    }
}

#[derive(Clone)]
struct PooledDoq {
    generation: u64,
    connection: quinn::Connection,
    /// Closes the QUIC connection and endpoint once both the pool slot and
    /// every active query drop their handle (or when `owner_ctx` cancels).
    _keepalive: Arc<DoqKeepalive>,
}

enum DoqDialState {
    Pending,
    Ready(PooledDoq),
    Reset,
    Failed(String),
}

enum DoqSlot {
    Empty,
    Connecting {
        generation: u64,
        rx: watch::Receiver<DoqDialState>,
        dial_cancel: CancelHandle,
    },
    Ready(PooledDoq),
}

struct DoqState {
    next_gen: u64,
    draining: bool,
    slot: DoqSlot,
}

pub(crate) struct DoqTransport {
    server: Endpoint,
    sni: String,
    client_cfg: quinn::ClientConfig,
    platform: Arc<dyn PlatformHost>,
    socket_hints: SocketHints,
    owner_ctx: Context,
    state: Mutex<DoqState>,
}

impl Drop for DoqTransport {
    fn drop(&mut self) {
        let detached = std::mem::replace(&mut self.state.lock().slot, DoqSlot::Empty);
        if let DoqSlot::Connecting { dial_cancel, .. } = detached {
            dial_cancel.cancel_with(CancelCause::Cancelled);
        }
    }
}

impl DoqTransport {
    fn begin_drain(&self) {
        // One-way drain transition: detach any cached QUIC slot and prevent
        // subsequent dials from caching new idle connections while existing
        // cloned `PooledDoq` handles finish in-flight queries.
        let detached = {
            let mut guard = self.state.lock();
            guard.draining = true;
            if matches!(guard.slot, DoqSlot::Ready(_)) {
                Some(std::mem::replace(&mut guard.slot, DoqSlot::Empty))
            } else {
                None
            }
        };
        drop(detached);
    }

    fn reset_pools(&self) {
        let detached = {
            let mut guard = self.state.lock();
            std::mem::replace(&mut guard.slot, DoqSlot::Empty)
        };
        if let DoqSlot::Connecting { dial_cancel, .. } = detached {
            dial_cancel.cancel_with(CancelCause::Cancelled);
        }
        // Dropping `detached` outside the lock closes an idle `Ready` connection
        // immediately, while active queries keep `DoqKeepalive` alive until done.
    }

    fn evict(&self, generation: u64) {
        let detached = {
            let mut guard = self.state.lock();
            if matches!(&guard.slot, DoqSlot::Ready(p) if p.generation == generation) {
                Some(std::mem::replace(&mut guard.slot, DoqSlot::Empty))
            } else {
                None
            }
        };
        drop(detached);
    }

    async fn acquire(
        self: &Arc<Self>,
        ctx: &Context,
        deadline: Instant,
    ) -> Result<(PooledDoq, bool)> {
        enum Action {
            Reuse(PooledDoq),
            Wait(watch::Receiver<DoqDialState>, bool),
        }

        const MAX_RESET_RETRIES: usize = 2;
        let mut reset_retries = 0usize;

        loop {
            let (action, stale) = {
                let mut guard = self.state.lock();
                match &guard.slot {
                    DoqSlot::Ready(pooled) if pooled.connection.close_reason().is_none() => {
                        (Action::Reuse(pooled.clone()), None)
                    }
                    DoqSlot::Connecting { rx, .. } => (Action::Wait(rx.clone(), true), None),
                    DoqSlot::Empty | DoqSlot::Ready(_) => {
                        guard.next_gen = guard.next_gen.wrapping_add(1);
                        let generation = guard.next_gen;
                        let (tx, rx) = watch::channel(DoqDialState::Pending);
                        let (dial_ctx, dial_cancel) = self.owner_ctx.child();
                        let prev = std::mem::replace(
                            &mut guard.slot,
                            DoqSlot::Connecting {
                                generation,
                                rx: rx.clone(),
                                dial_cancel,
                            },
                        );
                        let transport = Arc::clone(self);
                        if let Err(cause) = self.owner_ctx.spawn(async move {
                            let dial_res = match dial_ctx
                                .run(tokio::time::timeout(SHARED_DIAL_TIMEOUT, async {
                                    let target_addr = match &transport.server {
                                        Endpoint::Ip(addr) => *addr,
                                        Endpoint::Domain { host, port } => {
                                            let mut addrs =
                                                tokio::net::lookup_host((host.as_str(), *port))
                                                    .await?;
                                            addrs.next().ok_or_else(|| {
                                                DnsError::Io(io::Error::new(
                                                    io::ErrorKind::AddrNotAvailable,
                                                    format!("failed to resolve DoQ server '{host}'"),
                                                ))
                                            })?
                                        }
                                    };

                                    let domain = match target_addr {
                                        SocketAddr::V4(_) => socket2::Domain::IPV4,
                                        SocketAddr::V6(_) => socket2::Domain::IPV6,
                                    };
                                    let sock = socket2::Socket::new(
                                        domain,
                                        socket2::Type::DGRAM,
                                        Some(socket2::Protocol::UDP),
                                    )?;
                                    transport
                                        .platform
                                        .configure_socket(&sock, &transport.socket_hints)?;
                                    let bind_addr = match target_addr {
                                        SocketAddr::V4(_) => {
                                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                                        }
                                        SocketAddr::V6(_) => {
                                            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                                        }
                                    };
                                    sock.bind(&bind_addr.into())?;
                                    sock.set_nonblocking(true)?;
                                    let std_udp: std::net::UdpSocket = sock.into();

                                    let mut endpoint = quinn::Endpoint::new(
                                        quinn::EndpointConfig::default(),
                                        None,
                                        std_udp,
                                        Arc::new(quinn::TokioRuntime),
                                    )?;
                                    endpoint.set_default_client_config(transport.client_cfg.clone());

                                    let connecting = endpoint
                                        .connect(target_addr, &transport.sni)
                                        .map_err(|err| {
                                            DnsError::InvalidConfig(format!("DoQ connect: {err}"))
                                        })?;
                                    let connection = connecting
                                        .await
                                        .map_err(|err| DnsError::Io(io::Error::other(err)))?;

                                    // Close endpoint automatically if the owning DNS client is cancelled.
                                    let conn_for_cancel = connection.clone();
                                    let ep_for_cancel = endpoint.clone();
                                    let cancel_guard =
                                        transport.owner_ctx.after_cancel(move |_| {
                                            conn_for_cancel.close(0u32.into(), b"cancelled");
                                            ep_for_cancel.close(0u32.into(), b"cancelled");
                                        });

                                    Ok(PooledDoq {
                                        generation,
                                        connection: connection.clone(),
                                        _keepalive: Arc::new(DoqKeepalive {
                                            endpoint,
                                            connection,
                                            _cancel_guard: cancel_guard,
                                        }),
                                    })
                                }))
                                .await
                            {
                                Ok(Ok(res)) => res,
                                Ok(Err(_)) => Err(DnsError::Timeout),
                                Err(cause) => Err(DnsError::Core(CoreError::Cancelled(cause))),
                            };

                            match dial_res {
                                Ok(pooled) => {
                                    let outcome = {
                                        let mut guard = transport.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            DoqSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if installed {
                                            guard.slot = if guard.draining {
                                                DoqSlot::Empty
                                            } else {
                                                DoqSlot::Ready(pooled.clone())
                                            };
                                            Ok(pooled)
                                        } else {
                                            Err((pooled, guard.draining))
                                        }
                                    };
                                    match outcome {
                                        Ok(pooled) => {
                                            let _ = tx.send(DoqDialState::Ready(pooled));
                                        }
                                        Err((stale, draining)) => {
                                            drop(stale);
                                            let _ = tx.send(if draining {
                                                DoqDialState::Failed("closed".into())
                                            } else {
                                                DoqDialState::Reset
                                            });
                                        }
                                    }
                                }
                                Err(err) => {
                                    let state = {
                                        let mut guard = transport.state.lock();
                                        let installed = matches!(
                                            &guard.slot,
                                            DoqSlot::Connecting { generation: g, .. } if *g == generation
                                        );
                                        if installed {
                                            guard.slot = DoqSlot::Empty;
                                            DoqDialState::Failed(err.to_string())
                                        } else if guard.draining {
                                            DoqDialState::Failed(err.to_string())
                                        } else {
                                            DoqDialState::Reset
                                        }
                                    };
                                    let _ = tx.send(state);
                                }
                            }
                        }) {
                            guard.slot = DoqSlot::Empty;
                            drop(guard);
                            drop(prev);
                            return Err(DnsError::Core(CoreError::Cancelled(cause)));
                        }
                        (Action::Wait(rx, false), Some(prev))
                    }
                }
            };
            drop(stale);

            match action {
                Action::Reuse(pooled) => return Ok((pooled, true)),
                Action::Wait(mut rx, joined) => {
                    enum WaitOutcome {
                        Ready(PooledDoq),
                        Reset,
                    }
                    let outcome = run_with_deadline(ctx, deadline, async move {
                        loop {
                            match &*rx.borrow() {
                                DoqDialState::Pending => {}
                                DoqDialState::Ready(pooled) => {
                                    return Ok(WaitOutcome::Ready(pooled.clone()));
                                }
                                DoqDialState::Reset => return Ok(WaitOutcome::Reset),
                                DoqDialState::Failed(msg) => {
                                    return Err(DnsError::Io(io::Error::other(msg.clone())));
                                }
                            }
                            if rx.changed().await.is_err() {
                                return Err(DnsError::Core(CoreError::Closed));
                            }
                        }
                    })
                    .await?;
                    match outcome {
                        WaitOutcome::Ready(pooled) => return Ok((pooled, joined)),
                        WaitOutcome::Reset => {
                            if reset_retries < MAX_RESET_RETRIES && !self.state.lock().draining {
                                reset_retries += 1;
                                continue;
                            }
                            return Err(DnsError::Core(CoreError::Closed));
                        }
                    }
                }
            }
        }
    }

    async fn exchange(
        self: &Arc<Self>,
        ctx: &Context,
        wire: &[u8],
        deadline: Instant,
    ) -> Result<Message> {
        let mut reconnected = false;
        loop {
            let (pooled, reused) = self.acquire(ctx, deadline).await?;
            let conn = &pooled.connection;
            let res = run_with_deadline(ctx, deadline, async {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                // RFC 9250 section 4.2.1: Message ID MUST be set to 0 over DoQ.
                let mut doq_wire = wire.to_vec();
                if doq_wire.len() < 2 {
                    return Err(DnsError::Protocol("DNS query too short".into()));
                }
                doq_wire[0] = 0;
                doq_wire[1] = 0;
                let len_prefix = (doq_wire.len() as u16).to_be_bytes();
                send.write_all(&len_prefix)
                    .await
                    .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                send.write_all(&doq_wire)
                    .await
                    .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                send.finish()
                    .map_err(|err| DnsError::Io(io::Error::other(err)))?;

                let mut resp_len_buf = [0u8; 2];
                recv.read_exact(&mut resp_len_buf)
                    .await
                    .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
                if resp_len < 12 {
                    return Err(DnsError::Protocol("truncated DoQ DNS response".into()));
                }
                let mut body = vec![0u8; resp_len];
                recv.read_exact(&mut body)
                    .await
                    .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                Message::from_bytes(&body)
                    .map_err(|err| DnsError::Protocol(format!("decode DoQ DNS reply: {err}")))
            })
            .await;

            match res {
                Ok(msg) => return Ok(msg),
                Err(err @ (DnsError::Timeout | DnsError::Core(CoreError::Cancelled(_)))) => {
                    return Err(err);
                }
                Err(err) => {
                    if conn.close_reason().is_some() {
                        self.evict(pooled.generation);
                        if reused && !reconnected {
                            reconnected = true;
                            continue;
                        }
                    }
                    return Err(err);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal Hyper & ProxyStream glue
// ---------------------------------------------------------------------------

struct TlsProxyStream(tokio_rustls::client::TlsStream<BoxStream>);

impl AsyncRead for TlsProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl plumbd_core::ProxyStream for TlsProxyStream {}

#[derive(Clone)]
struct ContextExecutor(Context);

impl<F> hyper::rt::Executor<F> for ContextExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        let ctx = self.0.clone();
        let _ = self.0.spawn(async move {
            let _ = ctx.run(fut).await;
        });
    }
}

pub(crate) struct HyperIo<T>(pub(crate) T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for HyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = {
            // SAFETY: `tokio::io::ReadBuf::uninit` never reads uninitialized bytes
            // and never writes uninitialized values back into `slice`.
            let slice = unsafe { buf.as_mut() };
            let mut rbuf = tokio::io::ReadBuf::uninit(slice);
            match Pin::new(&mut self.0).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => rbuf.filled().len(),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: `ReadBuf::filled().len()` bytes were initialized by `poll_read`.
        unsafe { buf.advance(filled) };
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for HyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
