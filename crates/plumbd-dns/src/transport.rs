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
    AnyDialer, BoxStream, CancelCause, CancelHandle, Context, CoreError, Endpoint,
    context::CancelOnDrop,
};
use plumbd_proto::{
    quic::{CarrierUdpSocket, ClosedSignal},
    tls,
};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
        carrier: Arc<dyn AnyDialer>,
        tcp_fallback: Option<Arc<StreamPool>>,
    },
    Stream(Arc<StreamPool>),
    Doh(Arc<DohTransport>),
    Doq(Arc<DoqTransport>),
}

impl Transport {
    pub(crate) fn new(
        upstream: DnsUpstream,
        carrier: Arc<dyn AnyDialer>,
        owner_ctx: Context,
    ) -> Result<Self> {
        match upstream {
            DnsUpstream::Udp { server } => {
                validate_port(&server)?;
                carrier.require_udp(&server).map_err(DnsError::Core)?;
                let tcp_fallback = carrier.require_tcp(&server).ok().map(|()| {
                    Arc::new(StreamPool::new(
                        server.clone(),
                        None,
                        carrier.clone(),
                        owner_ctx,
                    ))
                });
                Ok(Self::Udp {
                    server,
                    carrier,
                    tcp_fallback,
                })
            }
            DnsUpstream::Tcp { server } => {
                validate_port(&server)?;
                carrier.require_tcp(&server).map_err(DnsError::Core)?;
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
                carrier.require_tcp(&server).map_err(DnsError::Core)?;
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
                carrier.require_tcp(&server).map_err(DnsError::Core)?;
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
                    pool: Arc::new(SingleFlight::new(owner_ctx)),
                })))
            }
            DnsUpstream::Doq {
                server,
                server_name,
                ca_pem,
            } => {
                validate_port(&server)?;
                carrier.require_udp(&server).map_err(DnsError::Core)?;
                let sni = tls::server_name_str(server_name.as_deref(), &server)?;
                let tls_cfg = tls::client_config_tls13(ca_pem.as_deref(), vec![b"doq".to_vec()])?;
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
                    carrier,
                    pool: Arc::new(SingleFlight::new(owner_ctx)),
                })))
            }
        }
    }

    pub(crate) fn begin_drain(&self) {
        match self {
            Self::Udp {
                tcp_fallback: Some(pool),
                ..
            } => pool.begin_drain(),
            Self::Udp {
                tcp_fallback: None, ..
            } => {}
            Self::Stream(pool) => pool.begin_drain(),
            Self::Doh(doh) => doh.begin_drain(),
            Self::Doq(doq) => doq.begin_drain(),
        }
    }

    pub(crate) fn reset_pools(&self) {
        match self {
            Self::Udp {
                tcp_fallback: Some(pool),
                ..
            } => pool.reset_pools(),
            Self::Udp {
                tcp_fallback: None, ..
            } => {}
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
                let udp_resp =
                    exchange_udp(ctx, server, carrier.as_ref(), request, &wire, deadline).await?;
                if udp_resp.metadata.truncation
                    && let Some(fallback) = tcp_fallback
                {
                    fallback.exchange(ctx, &wire, deadline).await?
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
    server: &Endpoint,
    carrier: &dyn AnyDialer,
    request: &Message,
    wire: &[u8],
    deadline: Instant,
) -> Result<Message> {
    let (query_ctx, query_cancel) = ctx.child();
    let _cancel_on_drop = query_cancel.cancel_on_drop(CancelCause::Cancelled);
    run_with_deadline(&query_ctx, deadline, async {
        let mut flow = carrier
            .dial_udp(&query_ctx, server)
            .await?
            .into_datapath(&query_ctx)
            .await?;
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
// Generic single-flight connection pool shared by TCP/DoT, DoH, and DoQ
// ---------------------------------------------------------------------------

struct SingleFlightEntry<T> {
    generation: u64,
    value: T,
}

impl<T: Clone> Clone for SingleFlightEntry<T> {
    fn clone(&self) -> Self {
        Self {
            generation: self.generation,
            value: self.value.clone(),
        }
    }
}

enum SingleFlightDial<T> {
    Pending,
    Ready(SingleFlightEntry<T>),
    Reset,
    Failed(String),
}

enum SingleFlightSlot<T> {
    Empty,
    Connecting {
        generation: u64,
        rx: watch::Receiver<SingleFlightDial<T>>,
        dial_cancel: CancelHandle,
    },
    Ready(SingleFlightEntry<T>),
}

struct SingleFlightState<T> {
    next_gen: u64,
    draining: bool,
    slot: SingleFlightSlot<T>,
}

struct SingleFlight<T> {
    owner_ctx: Context,
    state: Mutex<SingleFlightState<T>>,
}

impl<T: Clone + Send + Sync + 'static> SingleFlight<T> {
    fn new(owner_ctx: Context) -> Self {
        Self {
            owner_ctx,
            state: Mutex::new(SingleFlightState {
                next_gen: 0,
                draining: false,
                slot: SingleFlightSlot::Empty,
            }),
        }
    }

    fn owner_ctx(&self) -> &Context {
        &self.owner_ctx
    }

    fn begin_drain(&self) {
        let detached = {
            let mut guard = self.state.lock();
            guard.draining = true;
            if matches!(guard.slot, SingleFlightSlot::Ready(_)) {
                Some(std::mem::replace(&mut guard.slot, SingleFlightSlot::Empty))
            } else {
                None
            }
        };
        drop(detached);
    }

    fn reset_pools(&self) {
        let detached = {
            let mut guard = self.state.lock();
            std::mem::replace(&mut guard.slot, SingleFlightSlot::Empty)
        };
        if let SingleFlightSlot::Connecting { dial_cancel, .. } = detached {
            dial_cancel.cancel_with(CancelCause::Cancelled);
        }
        // Dropping `detached` outside the lock releases any idle `Ready` entry immediately.
    }

    fn evict(&self, generation: u64) {
        let detached = {
            let mut guard = self.state.lock();
            if matches!(&guard.slot, SingleFlightSlot::Ready(e) if e.generation == generation) {
                Some(std::mem::replace(&mut guard.slot, SingleFlightSlot::Empty))
            } else {
                None
            }
        };
        drop(detached);
    }

    async fn acquire<F, Fut>(
        self: &Arc<Self>,
        ctx: &Context,
        deadline: Instant,
        is_usable: fn(&T) -> bool,
        mut dial: F,
    ) -> Result<(SingleFlightEntry<T>, bool)>
    where
        F: FnMut(Context) -> Fut,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        enum Action<T> {
            Reuse(SingleFlightEntry<T>),
            Wait(watch::Receiver<SingleFlightDial<T>>, bool),
            Spawn {
                generation: u64,
                dial_ctx: Context,
                tx: watch::Sender<SingleFlightDial<T>>,
                rx: watch::Receiver<SingleFlightDial<T>>,
            },
        }

        const MAX_RESET_RETRIES: usize = 2;
        let mut reset_retries = 0usize;

        loop {
            let (action, stale) = {
                let mut guard = self.state.lock();
                match &guard.slot {
                    SingleFlightSlot::Ready(entry) if is_usable(&entry.value) => {
                        (Action::Reuse(entry.clone()), None)
                    }
                    SingleFlightSlot::Connecting { rx, .. } => {
                        (Action::Wait(rx.clone(), true), None)
                    }
                    SingleFlightSlot::Empty | SingleFlightSlot::Ready(_) => {
                        guard.next_gen = guard.next_gen.wrapping_add(1);
                        let generation = guard.next_gen;
                        let (tx, rx) = watch::channel(SingleFlightDial::Pending);
                        let (dial_ctx, dial_cancel) = self.owner_ctx.child();
                        let prev = std::mem::replace(
                            &mut guard.slot,
                            SingleFlightSlot::Connecting {
                                generation,
                                rx: rx.clone(),
                                dial_cancel,
                            },
                        );
                        (
                            Action::Spawn {
                                generation,
                                dial_ctx,
                                tx,
                                rx,
                            },
                            Some(prev),
                        )
                    }
                }
            };
            drop(stale);

            let (mut rx, joined) = match action {
                Action::Reuse(entry) => return Ok((entry, true)),
                Action::Wait(rx, joined) => (rx, joined),
                Action::Spawn {
                    generation,
                    dial_ctx,
                    tx,
                    rx,
                } => {
                    let dial_fut = dial(dial_ctx.clone());
                    let pool = Arc::clone(self);
                    // Run the shared dial under a child of `owner_ctx` rather than the
                    // first caller's context so cancelling one caller does not abort
                    // sibling waiters, while `reset_pools()` can still abort stale dials.
                    if let Err(cause) = self.owner_ctx.spawn(async move {
                        let dial_res = match dial_ctx
                            .run(tokio::time::timeout(SHARED_DIAL_TIMEOUT, dial_fut))
                            .await
                        {
                            Ok(Ok(res)) => res,
                            Ok(Err(_)) => Err(DnsError::Timeout),
                            Err(cause) => Err(DnsError::Core(CoreError::Cancelled(cause))),
                        };

                        match dial_res {
                            Ok(value) => {
                                let entry = SingleFlightEntry { generation, value };
                                let outcome = {
                                    let mut guard = pool.state.lock();
                                    let installed = matches!(
                                        &guard.slot,
                                        SingleFlightSlot::Connecting { generation: g, .. } if *g == generation
                                    );
                                    if installed {
                                        guard.slot = if guard.draining {
                                            SingleFlightSlot::Empty
                                        } else {
                                            SingleFlightSlot::Ready(entry.clone())
                                        };
                                        Ok(entry)
                                    } else {
                                        Err((entry, guard.draining))
                                    }
                                };
                                match outcome {
                                    Ok(entry) => {
                                        let _ = tx.send(SingleFlightDial::Ready(entry));
                                    }
                                    Err((stale, draining)) => {
                                        drop(stale);
                                        let _ = tx.send(if draining {
                                            SingleFlightDial::Failed("closed".into())
                                        } else {
                                            SingleFlightDial::Reset
                                        });
                                    }
                                }
                            }
                            Err(err) => {
                                let state = {
                                    let mut guard = pool.state.lock();
                                    let installed = matches!(
                                        &guard.slot,
                                        SingleFlightSlot::Connecting { generation: g, .. } if *g == generation
                                    );
                                    if installed {
                                        guard.slot = SingleFlightSlot::Empty;
                                        SingleFlightDial::Failed(err.to_string())
                                    } else if guard.draining {
                                        SingleFlightDial::Failed(err.to_string())
                                    } else {
                                        SingleFlightDial::Reset
                                    }
                                };
                                let _ = tx.send(state);
                            }
                        }
                    }) {
                        let mut guard = self.state.lock();
                        if matches!(
                            &guard.slot,
                            SingleFlightSlot::Connecting { generation: g, .. } if *g == generation
                        ) {
                            guard.slot = SingleFlightSlot::Empty;
                        }
                        return Err(DnsError::Core(CoreError::Cancelled(cause)));
                    }
                    (rx, false)
                }
            };

            enum WaitOutcome<T> {
                Ready(SingleFlightEntry<T>),
                Reset,
            }
            let outcome = run_with_deadline(ctx, deadline, async move {
                loop {
                    match &*rx.borrow() {
                        SingleFlightDial::Pending => {}
                        SingleFlightDial::Ready(entry) => {
                            return Ok(WaitOutcome::Ready(entry.clone()));
                        }
                        SingleFlightDial::Reset => return Ok(WaitOutcome::Reset),
                        SingleFlightDial::Failed(msg) => {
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
                WaitOutcome::Ready(entry) => return Ok((entry, joined)),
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

// ---------------------------------------------------------------------------
// Multiplexed TCP / DoT connection pool
// ---------------------------------------------------------------------------

struct MuxRequest {
    wire: Vec<u8>,
    reply: oneshot::Sender<Result<Message>>,
}

#[derive(Clone)]
struct MuxConnection {
    tx: mpsc::Sender<MuxRequest>,
    /// Cancels the mux driver's child context as soon as both the pool and
    /// every active caller drop their handle, interrupting even a blocked write.
    _keepalive: Arc<CancelOnDrop>,
}

pub(crate) struct StreamPool {
    server: Endpoint,
    tls: Option<(
        TlsConnector,
        tokio_rustls::rustls::pki_types::ServerName<'static>,
    )>,
    carrier: Arc<dyn AnyDialer>,
    pool: Arc<SingleFlight<MuxConnection>>,
}

impl StreamPool {
    fn new(
        server: Endpoint,
        tls: Option<(
            TlsConnector,
            tokio_rustls::rustls::pki_types::ServerName<'static>,
        )>,
        carrier: Arc<dyn AnyDialer>,
        owner_ctx: Context,
    ) -> Self {
        Self {
            server,
            tls,
            carrier,
            pool: Arc::new(SingleFlight::new(owner_ctx)),
        }
    }

    fn begin_drain(&self) {
        self.pool.begin_drain();
    }

    fn reset_pools(&self) {
        self.pool.reset_pools();
    }

    async fn exchange(
        self: &Arc<Self>,
        ctx: &Context,
        wire: &[u8],
        deadline: Instant,
    ) -> Result<Message> {
        let mut reconnected = false;
        loop {
            let (entry, reused) = self
                .pool
                .acquire(
                    ctx,
                    deadline,
                    |conn| !conn.tx.is_closed(),
                    |dial_ctx| {
                        let this = Arc::clone(self);
                        async move {
                            let owner_ctx = this.pool.owner_ctx();
                            let mut conn = this.carrier.dial_tcp(owner_ctx, &this.server).await?;
                            conn.establish_with(&dial_ctx, owner_ctx).await?;
                            let raw = conn.into_datapath(owner_ctx).await?;
                            let stream: BoxStream = if let Some((connector, sni)) = &this.tls {
                                let tls_stream = connector.connect(sni.clone(), raw).await?;
                                Box::pin(TlsProxyStream(tls_stream))
                            } else {
                                raw
                            };
                            spawn_mux_driver(this.pool.owner_ctx(), stream)
                        }
                    },
                )
                .await?;
            let (reply_tx, reply_rx) = oneshot::channel();
            let send_res = run_with_deadline(ctx, deadline, async {
                entry
                    .value
                    .tx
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
                    self.pool.evict(entry.generation);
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
                        self.pool.evict(entry.generation);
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

fn spawn_mux_driver(owner_ctx: &Context, stream: BoxStream) -> Result<MuxConnection> {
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

pub(crate) struct DohTransport {
    server: Endpoint,
    sni: tokio_rustls::rustls::pki_types::ServerName<'static>,
    authority: String,
    path: String,
    tls: TlsConnector,
    carrier: Arc<dyn AnyDialer>,
    pool: Arc<SingleFlight<DohConn>>,
}

impl DohTransport {
    fn begin_drain(&self) {
        self.pool.begin_drain();
    }

    fn reset_pools(&self) {
        self.pool.reset_pools();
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
            let (entry, reused) = self
                .pool
                .acquire(
                    ctx,
                    deadline,
                    |conn| !conn.is_closed(),
                    |dial_ctx| {
                        let transport = Arc::clone(self);
                        async move {
                            let owner_ctx = transport.pool.owner_ctx();
                            let mut conn = transport
                                .carrier
                                .dial_tcp(owner_ctx, &transport.server)
                                .await?;
                            conn.establish_with(&dial_ctx, owner_ctx).await?;
                            let tcp = conn.into_datapath(owner_ctx).await?;
                            let tls_stream =
                                transport.tls.connect(transport.sni.clone(), tcp).await?;
                            let is_h2 =
                                tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                            let driver_ctx = owner_ctx.clone();
                            if is_h2 {
                                let (sender, conn) = hyper::client::conn::http2::handshake(
                                    ContextExecutor(owner_ctx.clone()),
                                    HyperIo(tls_stream),
                                )
                                .await
                                .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                                owner_ctx
                                    .spawn(async move {
                                        let _ = driver_ctx.run(conn).await;
                                    })
                                    .map_err(CoreError::Cancelled)?;
                                Ok(DohConn::H2(sender))
                            } else {
                                let (sender, conn) =
                                    hyper::client::conn::http1::handshake(HyperIo(tls_stream))
                                        .await
                                        .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                                owner_ctx
                                    .spawn(async move {
                                        let _ = driver_ctx.run(conn).await;
                                    })
                                    .map_err(CoreError::Cancelled)?;
                                Ok(DohConn::Http1(Arc::new(tokio::sync::Mutex::new(sender))))
                            }
                        }
                    },
                )
                .await?;
            let generation = entry.generation;
            let res = run_with_deadline(ctx, deadline, async {
                let resp = match entry.value {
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
                    crate::cache::age_message(&mut msg, age_secs);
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
                    self.pool.evict(generation);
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

// ---------------------------------------------------------------------------
// DoQ (RFC 9250) over Quinn (ring)
// ---------------------------------------------------------------------------

struct DoqKeepalive {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    _conn_cancel: CancelOnDrop,
}

impl Drop for DoqKeepalive {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"closed");
        self.endpoint.close(0u32.into(), b"closed");
    }
}

#[derive(Clone)]
struct PooledDoq {
    connection: quinn::Connection,
    /// Closes the QUIC connection, endpoint, and underlying carrier UDP flow once
    /// both the pool slot and every active query drop their handle (or when
    /// `owner_ctx` cancels).
    _keepalive: Arc<DoqKeepalive>,
}

pub(crate) struct DoqTransport {
    server: Endpoint,
    sni: String,
    client_cfg: quinn::ClientConfig,
    carrier: Arc<dyn AnyDialer>,
    pool: Arc<SingleFlight<PooledDoq>>,
}

impl DoqTransport {
    fn begin_drain(&self) {
        self.pool.begin_drain();
    }

    fn reset_pools(&self) {
        self.pool.reset_pools();
    }

    async fn dial(
        self: &Arc<Self>,
        dial_ctx: &Context,
    ) -> Result<(quinn::Endpoint, quinn::Connection, CancelOnDrop)> {
        let (conn_ctx, conn_cancel) = self.pool.owner_ctx().child();
        let conn_drop = conn_cancel.clone().cancel_on_drop(CancelCause::Cancelled);
        let dial_link = dial_ctx.after_cancel({
            let cancel = conn_cancel.clone();
            move |cause| cancel.cancel_with(cause)
        });

        let mut conn = self.carrier.dial_udp(&conn_ctx, &self.server).await?;
        conn.establish_with(dial_ctx, &conn_ctx).await?;
        let flow = conn.into_datapath(&conn_ctx).await?;

        let remote_addr = match &self.server {
            Endpoint::Ip(addr) => *addr,
            Endpoint::Domain { port, .. } => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port)
            }
        };
        let on_closed = Arc::new(ClosedSignal::default());
        let socket = CarrierUdpSocket::new(flow, remote_addr, on_closed.clone());
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(self.client_cfg.clone());

        struct CloseOnDrop(Option<quinn::Endpoint>);
        impl Drop for CloseOnDrop {
            fn drop(&mut self) {
                if let Some(ep) = self.0.take() {
                    ep.close(0u32.into(), b"cancelled");
                }
            }
        }
        let mut cleanup = CloseOnDrop(Some(endpoint.clone()));

        let connecting = endpoint.connect(remote_addr, &self.sni).map_err(|err| {
            DnsError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("DoQ connect: {err}"),
            ))
        })?;
        let connection = dial_ctx
            .run(connecting)
            .await
            .map_err(CoreError::Cancelled)?
            .map_err(|err| DnsError::Io(io::Error::other(err)))?;

        dial_link.unregister();
        cleanup.0 = None;

        // Close the QUIC connection promptly if the underlying carrier UdpFlow
        // closes or the owning DNS client cancels.
        let watch_conn = connection.clone();
        let watch_ep = endpoint.clone();
        let watch_ctx = conn_ctx.clone();
        let _ = conn_ctx.spawn_unaborted(async move {
            tokio::select! {
                biased;
                _ = watch_ctx.cancelled() => {
                    watch_conn.close(0u32.into(), b"cancelled");
                    watch_ep.close(0u32.into(), b"cancelled");
                }
                () = on_closed.wait() => {
                    watch_conn.close(0u32.into(), b"carrier closed");
                    watch_ep.close(0u32.into(), b"carrier closed");
                }
                _ = watch_conn.closed() => {}
            }
        });

        Ok((endpoint, connection, conn_drop))
    }

    async fn exchange(
        self: &Arc<Self>,
        ctx: &Context,
        wire: &[u8],
        deadline: Instant,
    ) -> Result<Message> {
        let mut reconnected = false;
        loop {
            let (entry, reused) = self
                .pool
                .acquire(
                    ctx,
                    deadline,
                    |pooled| pooled.connection.close_reason().is_none(),
                    |dial_ctx| {
                        let transport = Arc::clone(self);
                        async move {
                            let (endpoint, connection, conn_drop) =
                                transport.dial(&dial_ctx).await?;
                            Ok(PooledDoq {
                                connection: connection.clone(),
                                _keepalive: Arc::new(DoqKeepalive {
                                    endpoint,
                                    connection,
                                    _conn_cancel: conn_drop,
                                }),
                            })
                        }
                    },
                )
                .await?;
            let conn = &entry.value.connection;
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
                        self.pool.evict(entry.generation);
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

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{
        AnyDialer, BoxFuture, ConnMeta, DomainEndpoint, UdpConn, UdpDialer, UdpFlow, queue,
    };

    #[tokio::test]
    async fn doq_dials_domain_server_through_udp_carrier() {
        let cert = rcgen::generate_simple_self_signed(vec!["dns.test".to_owned()]).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_pem = cert.signing_key.serialize_pem().into_bytes();

        let server_tls =
            tls::server_config_tls13(&cert_pem, &key_pem, vec![b"doq".to_vec()]).unwrap();
        let server_quic = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap(),
        ));
        let server_ep =
            quinn::Endpoint::server(server_quic, "127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .unwrap();
        let server_addr = server_ep.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            if let Some(incoming) = server_ep.accept().await {
                let _ = incoming.await;
            }
        });

        struct MappedUdpCarrier {
            target_addr: SocketAddr,
            carrier_cancelled: Arc<std::sync::atomic::AtomicBool>,
        }
        impl UdpDialer<DomainEndpoint> for MappedUdpCarrier {
            fn dial_udp<'a>(
                &'a self,
                _ctx: &'a Context,
                target: &'a DomainEndpoint,
            ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
                let expected = self.target_addr;
                let target = target.clone();
                let carrier_cancelled = self.carrier_cancelled.clone();
                Box::pin(async move {
                    assert_eq!(target.host, "dns.test");
                    Ok(UdpConn::lazy(
                        ConnMeta::default(),
                        move |_dial, conn_ctx| {
                            Box::pin(async move {
                                let sock =
                                    Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
                                sock.connect(expected).await?;
                                let (app_tx, mut sock_rx) =
                                    queue::channel(queue::INITIAL_BYTES, Bytes::len);
                                let (sock_tx, app_rx) =
                                    queue::channel(queue::INITIAL_BYTES, Bytes::len);
                                let flag = carrier_cancelled.clone();
                                let watch_ctx = conn_ctx.clone();
                                tokio::spawn(async move {
                                    watch_ctx.cancelled().await;
                                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                                });
                                let send_sock = sock.clone();
                                let _ = conn_ctx.spawn(async move {
                                    while let Some(pkt) = sock_rx.recv().await {
                                        if send_sock.send(&pkt).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                let _ = conn_ctx.spawn(async move {
                                    let mut buf = vec![0u8; 65535];
                                    while let Ok(n) = sock.recv(&mut buf).await {
                                        if sock_tx
                                            .send(Bytes::copy_from_slice(&buf[..n]))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                });
                                Ok((UdpFlow::new(app_tx, app_rx), Some(expected)))
                            })
                        },
                    ))
                })
            }
        }

        impl AnyDialer for MappedUdpCarrier {
            fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
                Some(self)
            }
        }

        let (root, cancel) = Context::root();
        let (dial_ctx, _dial_cancel) = Context::root();
        let carrier_cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tls_cfg = tls::client_config_tls13(Some(&cert_pem), vec![b"doq".to_vec()]).unwrap();
        let quic_cfg =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg)).unwrap();
        let domain_target = DomainEndpoint::new("dns.test", server_addr.port());
        let transport = Arc::new(DoqTransport {
            server: domain_target.into(),
            sni: "dns.test".into(),
            client_cfg: quinn::ClientConfig::new(Arc::new(quic_cfg)),
            carrier: Arc::new(MappedUdpCarrier {
                target_addr: server_addr,
                carrier_cancelled: carrier_cancelled.clone(),
            }),
            pool: Arc::new(SingleFlight::new(root.clone())),
        });

        let (client_ep, conn, conn_drop) =
            tokio::time::timeout(Duration::from_secs(5), transport.dial(&dial_ctx))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(conn.close_reason(), None);

        conn.close(0u32.into(), b"done");
        client_ep.close(0u32.into(), b"done");
        drop(conn_drop);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !carrier_cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping DoQ connection must cancel UDP carrier lifetime");
        cancel.cancel();
        root.wait().await;
        accept_task.abort();
    }
}
