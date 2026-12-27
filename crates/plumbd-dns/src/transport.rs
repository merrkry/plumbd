//! DNS upstream transports: UDP (with TC->TCP fallback), multiplexed TCP/DoT
//! stream pool, DoH (RFC 8484 over HTTP/1.1 or HTTP/2), and DoQ (RFC 9250).

use crate::{DnsCounters, DnsError, DnsUpstream, Result};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType},
    serialize::binary::{BinDecodable, BinEncodable},
};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use plumbd_core::{
    AnyDialer, BoxStream, ConnectionPool, Context, CoreError, Endpoint,
    shared_connection::{Lease, Pool},
};
use plumbd_proto::{
    quic::{carrier_remote_addr, connect_carrier},
    tls,
};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::Instant,
};
use tokio_rustls::TlsConnector;

const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
const SHARED_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

// All stages use the same deadline. Only a timeout after dispatch of the
// final attempt is evidence that the upstream failed to answer.
#[derive(Debug)]
pub(crate) enum ExchangeError {
    ResponseTimeout,
    Other(DnsError),
}

impl From<DnsError> for ExchangeError {
    fn from(error: DnsError) -> Self {
        Self::Other(error)
    }
}

type ExchangeResult = std::result::Result<Message, ExchangeError>;

fn finish_attempt(result: Result<Message>, sent: bool) -> ExchangeResult {
    match result {
        Err(DnsError::Timeout) if sent => Err(ExchangeError::ResponseTimeout),
        other => other.map_err(Into::into),
    }
}

#[derive(Clone, Copy)]
struct Exchange<'a> {
    ctx: &'a Context,
    deadline: Instant,
    counters: &'a DnsCounters,
}

impl Exchange<'_> {
    fn attempt(&self) {
        self.counters
            .upstream_attempts
            .fetch_add(1, Ordering::Relaxed);
    }
}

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
                    pool: Pool::new(owner_ctx, None),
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
                    pool: Pool::new(owner_ctx, None),
                })))
            }
        }
    }

    pub(crate) fn pool(&self) -> Option<&dyn ConnectionPool> {
        match self {
            Self::Udp { tcp_fallback, .. } => Some(tcp_fallback.as_ref()?.pool.as_ref()),
            Self::Stream(stream) => Some(stream.pool.as_ref()),
            Self::Doh(doh) => Some(doh.pool.as_ref()),
            Self::Doq(doq) => Some(doq.pool.as_ref()),
        }
    }

    pub(crate) async fn exchange(
        &self,
        ctx: &Context,
        request: &Message,
        deadline: Instant,
        counters: &DnsCounters,
    ) -> ExchangeResult {
        let wire = request
            .to_bytes()
            .map_err(|err| DnsError::Protocol(format!("encode DNS query: {err}")))?;
        if wire.len() > MAX_DNS_MESSAGE {
            return Err(DnsError::Protocol("DNS query exceeds 65535 bytes".into()).into());
        }

        let exchange = Exchange {
            ctx,
            deadline,
            counters,
        };
        let response = match self {
            Self::Udp {
                server,
                carrier,
                tcp_fallback,
            } => {
                exchange.attempt();
                let udp_resp =
                    exchange_udp(ctx, server, carrier.as_ref(), request, &wire, deadline).await?;
                if udp_resp.metadata.truncation
                    && let Some(fallback) = tcp_fallback
                {
                    fallback.exchange(exchange, &wire).await?
                } else {
                    udp_resp
                }
            }
            Self::Stream(pool) => pool.exchange(exchange, &wire).await?,
            Self::Doh(doh) => doh.exchange(exchange, &wire).await?,
            Self::Doq(doq) => doq.exchange(exchange, &wire).await?,
        };
        validate_response(request, response).map_err(Into::into)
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

pub(crate) async fn run_with_deadline<T>(
    ctx: &Context,
    deadline: Instant,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    ctx.run_until(Some(deadline), fut)
        .await
        .map_err(CoreError::Cancelled)?
        .unwrap_or(Err(DnsError::Timeout))
}

async fn exchange_udp(
    ctx: &Context,
    server: &Endpoint,
    carrier: &dyn AnyDialer,
    request: &Message,
    wire: &[u8],
    deadline: Instant,
) -> ExchangeResult {
    let (query_ctx, _cancel_on_drop) = ctx.scoped_child();
    let mut sent = false;
    let result = run_with_deadline(&query_ctx, deadline, async {
        let mut flow = carrier
            .dial_udp(&query_ctx, server)
            .await?
            .into_datapath(&query_ctx)
            .await?;
        flow.send(Bytes::copy_from_slice(wire)).await?;
        sent = true;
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
    .await;
    finish_attempt(result, sent)
}

pub(crate) async fn write_dns_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS message too large"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

async fn read_dns_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    min_len: usize,
) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len < min_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DNS frame",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(body)
}

async fn dial_tcp_stream(
    carrier: &dyn AnyDialer,
    ctx: &Context,
    server: &Endpoint,
) -> Result<BoxStream> {
    Ok(carrier
        .dial_tcp(ctx, server)
        .await?
        .into_datapath(ctx)
        .await?)
}

type UpstreamPool<T> = Arc<Pool<T, DnsError>>;

fn dial_error(err: &DnsError) -> DnsError {
    // Preserve the I/O error boundary for connection setup failures.
    match err {
        DnsError::Timeout | DnsError::Core(CoreError::Cancelled(_) | CoreError::Closed) => {
            err.for_waiter()
        }
        other => DnsError::Io(io::Error::other(other.to_string())),
    }
}

async fn run_with_retry<T, Dial, DialFut, Op, OpFut>(
    pool: &UpstreamPool<T>,
    exchange: Exchange<'_>,
    is_usable: fn(&T) -> bool,
    mut dial: Dial,
    mut op: Op,
    should_evict: impl Fn(&T, &DnsError) -> bool,
) -> ExchangeResult
where
    T: Send + Sync + 'static,
    Dial: FnMut(Context) -> DialFut,
    DialFut: Future<Output = Result<T>> + Send + 'static,
    Op: FnMut(Arc<Lease<T, DnsError>>) -> OpFut,
    OpFut: Future<Output = ExchangeResult>,
{
    let mut reconnected = false;
    loop {
        exchange.attempt();
        let acquire = pool.acquire(
            is_usable,
            |ctx| {
                let dial = dial(ctx);
                async move {
                    tokio::time::timeout(SHARED_DIAL_TIMEOUT, dial)
                        .await
                        .map_err(|_| DnsError::Timeout)?
                }
            },
            dial_error,
        );
        let (entry, reused) = run_with_deadline(exchange.ctx, exchange.deadline, acquire).await?;
        let result = op(entry.clone()).await;
        if let Err(ExchangeError::Other(err)) = &result
            && should_evict(&entry, err)
        {
            pool.evict(&entry);
            if reused && !reconnected {
                reconnected = true;
                continue;
            }
        }
        return result;
    }
}

// ---------------------------------------------------------------------------
// Multiplexed TCP / DoT connection pool
// ---------------------------------------------------------------------------

struct MuxRequest {
    wire: Vec<u8>,
    reply: oneshot::Sender<Result<Message>>,
    deadline: Instant,
    sent: Arc<AtomicBool>,
}

type MuxConnection = mpsc::Sender<MuxRequest>;

pub(crate) struct StreamPool {
    server: Endpoint,
    tls: Option<(
        TlsConnector,
        tokio_rustls::rustls::pki_types::ServerName<'static>,
    )>,
    carrier: Arc<dyn AnyDialer>,
    pool: UpstreamPool<MuxConnection>,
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
            pool: Pool::new(owner_ctx, None),
        }
    }

    async fn exchange(self: &Arc<Self>, exchange: Exchange<'_>, wire: &[u8]) -> ExchangeResult {
        let Exchange { ctx, deadline, .. } = exchange;
        run_with_retry(
            &self.pool,
            exchange,
            |conn| !conn.is_closed(),
            |dial_ctx| {
                let this = Arc::clone(self);
                async move {
                    let raw =
                        dial_tcp_stream(this.carrier.as_ref(), &dial_ctx, &this.server).await?;
                    if let Some((connector, sni)) = &this.tls {
                        let tls_stream = connector.connect(sni.clone(), raw).await?;
                        spawn_mux_driver(&dial_ctx, tls_stream)
                    } else {
                        spawn_mux_driver(&dial_ctx, raw)
                    }
                }
            },
            |conn| async move {
                let (reply_tx, reply_rx) = oneshot::channel();
                let sent = Arc::new(AtomicBool::new(false));
                let result = run_with_deadline(ctx, deadline, async {
                    conn.send(MuxRequest {
                        wire: wire.to_vec(),
                        reply: reply_tx,
                        deadline,
                        sent: sent.clone(),
                    })
                    .await
                    .map_err(|_| DnsError::Core(CoreError::Closed))?;
                    reply_rx
                        .await
                        .map_err(|_| DnsError::Core(CoreError::Closed))?
                })
                .await;
                finish_attempt(result, sent.load(Ordering::Relaxed))
            },
            |_, err| matches!(err, DnsError::Core(CoreError::Closed) | DnsError::Io(_)),
        )
        .await
    }
}

fn spawn_mux_driver<S>(owner_ctx: &Context, stream: S) -> Result<MuxConnection>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::channel::<MuxRequest>(256);
    let (mut reader, mut writer) = tokio::io::split(stream);
    owner_ctx
        .spawn(async move {
            let inflight = Mutex::new(HashMap::<u16, oneshot::Sender<Result<Message>>>::new());
            let writer_task = async {
                let mut next_id = rand::random::<u16>();
                while let Some(mut req) = rx.recv().await {
                    if req.reply.is_closed() {
                        continue;
                    }
                    if Instant::now() >= req.deadline {
                        let _ = req.reply.send(Err(DnsError::Timeout));
                        continue;
                    }
                    if req.wire.len() < 2 || req.wire.len() > MAX_DNS_MESSAGE {
                        let _ = req
                            .reply
                            .send(Err(DnsError::Protocol("invalid DNS message length".into())));
                        continue;
                    }
                    let assigned = {
                        let mut map = inflight.lock();
                        if map.len() > 64 {
                            map.retain(|_, tx| !tx.is_closed());
                        }
                        let mut picked = None;
                        for _ in 0..=u16::MAX {
                            let candidate = next_id;
                            next_id = next_id.wrapping_add(1);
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
                    // A partial frame cannot be skipped. Retire this stream at
                    // the query deadline so later queries can use a fresh one.
                    let write = write_dns_frame(&mut writer, &req.wire);
                    match tokio::time::timeout_at(req.deadline, write).await {
                        Ok(Ok(())) => req.sent.store(true, Ordering::Relaxed),
                        Ok(Err(_)) => return,
                        Err(_) => {
                            if let Some(reply) = inflight.lock().remove(&wire_id) {
                                let _ = reply.send(Err(DnsError::Timeout));
                            }
                            return;
                        }
                    }
                }
            };

            let reader_task = async {
                while let Ok(body) = read_dns_frame(&mut reader, 2).await {
                    let wire_id = u16::from_be_bytes([body[0], body[1]]);
                    let waiter = inflight.lock().remove(&wire_id);
                    if let Some(reply) = waiter {
                        let parsed = Message::from_bytes(&body)
                            .map_err(|err| DnsError::Protocol(format!("decode DNS reply: {err}")));
                        let _ = reply.send(parsed);
                    }
                }
            };

            // Dropping either half also drops the queue and pending reply
            // senders. Their receivers report Closed on every exit path.
            tokio::select! {
                () = writer_task => {}
                () = reader_task => {}
            }
        })
        .map_err(CoreError::Cancelled)?;

    Ok(tx)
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

type DohBody = BoxBody<Bytes, std::convert::Infallible>;

enum DohConn {
    H2(hyper::client::conn::http2::SendRequest<DohBody>),
    Http1(tokio::sync::Mutex<Option<hyper::client::conn::http1::SendRequest<DohBody>>>),
}

impl DohConn {
    fn is_closed(&self) -> bool {
        match self {
            Self::H2(sender) => sender.is_closed(),
            Self::Http1(sender) => sender
                .try_lock()
                .is_ok_and(|slot| slot.as_ref().is_none_or(|tx| tx.is_closed())),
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
    pool: UpstreamPool<DohConn>,
}

impl DohTransport {
    fn build_request(
        &self,
        is_h2: bool,
        wire: &[u8],
        sent: Arc<AtomicBool>,
    ) -> Result<http::Request<DohBody>> {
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
        // Hyper may queue the request after send_request. Wait for the HTTP
        // driver to consume the single DNS body frame before counting it.
        let body = Full::new(Bytes::copy_from_slice(wire))
            .inspect_frame(move |_| sent.store(true, Ordering::Relaxed))
            .boxed();
        builder
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .body(body)
            .map_err(|err| DnsError::Protocol(format!("build DoH request: {err}")))
    }

    async fn response(
        &self,
        conn: &Lease<DohConn, DnsError>,
        request: impl Future<Output = hyper::Result<http::Response<hyper::body::Incoming>>>,
    ) -> Result<(Vec<u8>, u32)> {
        // Hyper can still be writing a cancelled request to a blocked peer.
        // Detach that connection without interrupting other HTTP/2 streams.
        struct Pending<'a> {
            pool: &'a Pool<DohConn, DnsError>,
            conn: Option<&'a Lease<DohConn, DnsError>>,
        }
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                if let Some(conn) = self.conn {
                    self.pool.evict(conn);
                }
            }
        }

        let mut pending = Pending {
            pool: &self.pool,
            conn: Some(conn),
        };
        let resp = request
            .await
            .map_err(|err| DnsError::Io(io::Error::other(err)))?;
        let response = read_doh_response(resp).await?;
        pending.conn = None;
        Ok(response)
    }

    async fn exchange(self: &Arc<Self>, exchange: Exchange<'_>, wire: &[u8]) -> ExchangeResult {
        let Exchange { ctx, deadline, .. } = exchange;
        run_with_retry(
            &self.pool,
            exchange,
            |conn| !conn.is_closed(),
            |dial_ctx| {
                let transport = Arc::clone(self);
                async move {
                    let tcp =
                        dial_tcp_stream(transport.carrier.as_ref(), &dial_ctx, &transport.server)
                            .await?;
                    let tls_stream = transport.tls.connect(transport.sni.clone(), tcp).await?;
                    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                    if is_h2 {
                        let (sender, conn) = hyper::client::conn::http2::handshake(
                            ContextExecutor(dial_ctx.clone()),
                            TokioIo::new(tls_stream),
                        )
                        .await
                        .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                        dial_ctx.spawn(conn).map_err(CoreError::Cancelled)?;
                        Ok(DohConn::H2(sender))
                    } else {
                        let (sender, conn) =
                            hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                                .await
                                .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                        dial_ctx.spawn(conn).map_err(CoreError::Cancelled)?;
                        Ok(DohConn::Http1(tokio::sync::Mutex::new(Some(sender))))
                    }
                }
            },
            |conn| async move {
                let sent = Arc::new(AtomicBool::new(false));
                let result = run_with_deadline(ctx, deadline, async {
                    let (body, age_secs) = match &**conn {
                        DohConn::H2(sender) => {
                            let mut sender = sender.clone();
                            sender
                                .ready()
                                .await
                                .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                            let req = self.build_request(true, wire, sent.clone())?;
                            self.response(&conn, sender.send_request(req)).await?
                        }
                        DohConn::Http1(slot) => {
                            // Only a fully consumed HTTP/1.1 response restores the
                            // sender. Queued callers can redial after abandonment.
                            let mut slot = slot.lock().await;
                            let mut sender = slot.take().ok_or(CoreError::Closed)?;
                            sender
                                .ready()
                                .await
                                .map_err(|err| DnsError::Io(io::Error::other(err)))?;
                            let req = self.build_request(false, wire, sent.clone())?;
                            let response = self.response(&conn, sender.send_request(req)).await?;
                            *slot = Some(sender);
                            response
                        }
                    };
                    let mut msg = Message::from_bytes(&body).map_err(|err| {
                        DnsError::Protocol(format!("decode DoH DNS reply: {err}"))
                    })?;
                    if age_secs > 0 {
                        crate::cache::age_message(&mut msg, age_secs);
                    }
                    Ok(msg)
                })
                .await;
                finish_attempt(result, sent.load(Ordering::Relaxed))
            },
            |_, err| matches!(err, DnsError::Io(_) | DnsError::Core(CoreError::Closed)),
        )
        .await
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

pub(crate) struct DoqTransport {
    server: Endpoint,
    sni: String,
    client_cfg: quinn::ClientConfig,
    carrier: Arc<dyn AnyDialer>,
    pool: UpstreamPool<quinn::Connection>,
}

impl DoqTransport {
    async fn dial(&self, ctx: &Context) -> Result<quinn::Connection> {
        // An unpolled exchange can retain Quinn's socket past peer close.
        let (carrier_ctx, close_carrier) = ctx.scoped_child();
        let flow = self
            .carrier
            .dial_udp(&carrier_ctx, &self.server)
            .await?
            .into_datapath(&carrier_ctx)
            .await?;

        let remote_addr = carrier_remote_addr(&self.server);
        let (endpoint, connection, on_closed) = connect_carrier(
            ctx,
            flow,
            remote_addr,
            &self.sni,
            self.client_cfg.clone(),
            |sock| Arc::new(sock),
        )
        .await?;

        let watch_conn = connection.clone();
        let watch_ctx = ctx.clone();
        let pool = Arc::downgrade(&self.pool);
        ctx.spawn_cooperative(async move {
            let reason = tokio::select! {
                _ = watch_ctx.cancelled() => b"cancelled".as_slice(),
                () = on_closed.wait() => b"carrier closed",
                _ = watch_conn.closed() => b"peer closed",
            };
            watch_conn.close(0u32.into(), reason);
            endpoint.close(0u32.into(), reason);
            drop(close_carrier);
            if let Some(pool) = pool.upgrade() {
                pool.evict_if(|conn| conn.stable_id() == watch_conn.stable_id());
            }
        })
        .map_err(CoreError::Cancelled)?;
        Ok(connection)
    }

    async fn exchange(self: &Arc<Self>, exchange: Exchange<'_>, wire: &[u8]) -> ExchangeResult {
        let Exchange { ctx, deadline, .. } = exchange;
        run_with_retry(
            &self.pool,
            exchange,
            |pooled| pooled.close_reason().is_none(),
            |dial_ctx| {
                let transport = Arc::clone(self);
                async move { transport.dial(&dial_ctx).await }
            },
            |pooled| async move {
                let mut sent = false;
                let result = run_with_deadline(ctx, deadline, async {
                    let (mut send, mut recv) = pooled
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
                    sent = true;

                    let body = read_dns_frame(&mut recv, 12).await.map_err(|err| {
                        if err.kind() == io::ErrorKind::InvalidData {
                            DnsError::Protocol("truncated DoQ DNS response".into())
                        } else {
                            DnsError::Io(err)
                        }
                    })?;
                    Message::from_bytes(&body)
                        .map_err(|err| DnsError::Protocol(format!("decode DoQ DNS reply: {err}")))
                })
                .await;
                finish_attempt(result, sent)
            },
            |pooled, err| {
                !matches!(
                    err,
                    DnsError::Timeout | DnsError::Core(CoreError::Cancelled(_))
                ) && pooled.close_reason().is_some()
            },
        )
        .await
    }
}

#[derive(Clone)]
struct ContextExecutor(Context);

impl<F> hyper::rt::Executor<F> for ContextExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        let _ = self.0.spawn(fut);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{
        AnyDialer, BoxFuture, ConnMeta, DomainEndpoint, UdpConn, UdpDialer, UdpFlow, queue,
    };
    use std::net::SocketAddr;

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
        struct MappedUdpCarrier {
            target_addr: SocketAddr,
            carrier_ctx: Mutex<Option<oneshot::Sender<Context>>>,
        }
        impl UdpDialer<DomainEndpoint> for MappedUdpCarrier {
            fn dial_udp<'a>(
                &'a self,
                _ctx: &'a Context,
                target: &'a DomainEndpoint,
            ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
                let expected = self.target_addr;
                let target = target.clone();
                let carrier_ctx = self.carrier_ctx.lock().take().unwrap();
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
                                carrier_ctx.send(conn_ctx.clone()).unwrap();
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

        let tls_cfg = tls::client_config_tls13(Some(&cert_pem), vec![b"doq".to_vec()]).unwrap();
        let quic_cfg =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg)).unwrap();
        let client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
        enum Close {
            Drain,
            PeerWhileIdle,
            PeerWhileBusy,
        }
        for close in [Close::Drain, Close::PeerWhileIdle, Close::PeerWhileBusy] {
            let root = Context::root().0;
            let (ctx_tx, ctx_rx) = oneshot::channel();
            let transport = Arc::new(DoqTransport {
                server: DomainEndpoint::new("dns.test", server_addr.port()).into(),
                sni: "dns.test".into(),
                client_cfg: client_cfg.clone(),
                carrier: Arc::new(MappedUdpCarrier {
                    target_addr: server_addr,
                    carrier_ctx: Mutex::new(Some(ctx_tx)),
                }),
                pool: Pool::new(root.clone(), None),
            });

            let connect = transport.pool.acquire(
                |_| true,
                |ctx| {
                    let transport = transport.clone();
                    async move { transport.dial(&ctx).await }
                },
                dial_error,
            );
            let accept = async { server_ep.accept().await.unwrap().await.unwrap() };
            let (client, peer) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(connect, accept)
            })
            .await
            .unwrap();
            let (lease, _) = client.unwrap();
            assert_eq!(lease.close_reason(), None);
            let carrier = ctx_rx.await.unwrap();
            let _retained = match close {
                Close::Drain => {
                    transport.pool.begin_drain();
                    assert!(!carrier.is_cancelled());
                    drop(lease);
                    None
                }
                Close::PeerWhileIdle => {
                    drop(lease);
                    peer.close(0u32.into(), b"done");
                    None
                }
                Close::PeerWhileBusy => {
                    peer.close(0u32.into(), b"done");
                    Some(lease)
                }
            };
            tokio::time::timeout(Duration::from_secs(2), carrier.cancelled())
                .await
                .expect("closing DoQ must release the carrier");
            root.wait().await;
        }
    }
}
