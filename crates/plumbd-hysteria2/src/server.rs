//! Hysteria 2 QUIC/HTTP3 server (`inbound` feature) per `docs/conformance/hysteria2.md`.

use crate::{
    DEFAULT_UDP_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT, Hysteria2Error, Result,
    http3::{DemuxConnection, DemuxStream},
    quinn_server_transport_config,
    salamander::{NativeUdpSocket, SalamanderSocket},
    tls13_server_config, validate_obfs_password, validate_password,
    wire::{
        UdpReassembler, decode_udp_fragment, encode_tcp_response, fragment_udp_datagram,
        random_padding, read_tcp_request_body,
    },
};
use bytes::Bytes;
use plumbd_core::{
    BoxStream, CancelCause, CancelHandle, Context, CoreError, Endpoint, ExpiringTable, Graceful,
    InboundHandler, UdpFlow, queue,
};
use plumbd_proto::{HandshakeLimiter, MAX_IDLE_TIMEOUT, with_handshake_timeout};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::AsyncWriteExt,
    sync::{Notify, Semaphore, mpsc},
    time::Instant,
};

const MAX_CONNECTIONS: usize = 1024;
const MAX_CONNECTIONS_PER_IP: usize = 64;
const MAX_CONCURRENT_H3_REQUESTS: usize = 16;
const TCP_ADMISSION_BUFFER: usize = 256;
const MAX_SERVER_UDP_FLOWS: usize = 4096;
const MIN_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct Hysteria2ServerConfig {
    pub password: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub obfs_password: Option<String>,
    pub udp_idle_timeout: Duration,
}

impl std::fmt::Debug for Hysteria2ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2ServerConfig")
            .field("password", &"<redacted>")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .field(
                "obfs_password",
                &self.obfs_password.as_ref().map(|_| "<redacted>"),
            )
            .field("udp_idle_timeout", &self.udp_idle_timeout)
            .finish()
    }
}

impl Hysteria2ServerConfig {
    pub fn new(password: impl Into<String>, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        Self {
            password: password.into(),
            cert_pem,
            key_pem,
            obfs_password: None,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
        }
    }
}

struct SessionUdpMeta {
    flow_count: usize,
    next_reply_packet_id: u16,
}

struct ServerUdpFlow {
    generation: u64,
    tx: queue::Sender<Bytes>,
    cancel: CancelHandle,
}

enum UdpServerEvent {
    Reply {
        session_id: u32,
        source: Endpoint,
        payload: Bytes,
    },
    Finished {
        session_id: u32,
        destination: Endpoint,
        generation: u64,
    },
}

pub struct Server {
    tls: Arc<quinn::ServerConfig>,
    password: Arc<str>,
    obfs_password: Option<String>,
    udp_idle_timeout: Duration,
}

impl Server {
    pub fn new(config: Hysteria2ServerConfig) -> Result<Self> {
        validate_password(&config.password)?;
        validate_obfs_password(config.obfs_password.as_deref())?;
        if config.udp_idle_timeout.is_zero() {
            return Err(Hysteria2Error::InvalidConfig(
                "Hysteria 2 server udp_idle_timeout must be positive".into(),
            ));
        }

        let tls_cfg = tls13_server_config(&config.cert_pem, &config.key_pem)?;
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls_cfg))
            .map_err(|err| {
                Hysteria2Error::InvalidConfig(format!("Hysteria 2 server TLS: {err}"))
            })?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_cfg.transport_config(quinn_server_transport_config());

        Ok(Self {
            tls: Arc::new(server_cfg),
            password: Arc::from(config.password),
            obfs_password: config.obfs_password,
            udp_idle_timeout: config
                .udp_idle_timeout
                .clamp(MIN_UDP_IDLE_TIMEOUT, MAX_IDLE_TIMEOUT),
        })
    }

    /// Salamander framing is shared by the entire socket, including established connections.
    pub fn same_framing(&self, other: &Self) -> bool {
        self.obfs_password == other.obfs_password
    }

    pub fn endpoint(&self, socket: tokio::net::UdpSocket) -> Result<quinn::Endpoint> {
        let config = Some((*self.tls).clone());
        let runtime = Arc::new(quinn::TokioRuntime);
        if let Some(password) = &self.obfs_password {
            let native = NativeUdpSocket::new(socket)?;
            let obfs = Arc::new(SalamanderSocket::wrap(native, password));
            Ok(quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                config,
                obfs,
                runtime,
            )?)
        } else {
            Ok(quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                config,
                socket.into_std()?,
                runtime,
            )?)
        }
    }
}

/// The supplied QUIC endpoint owns packet I/O. Select TLS, authentication and
/// routing once per incoming connection, including all its streams and datagrams.
pub fn serve(
    endpoint: quinn::Endpoint,
    graceful: &Graceful,
    select: impl Fn() -> (Arc<Server>, Arc<dyn InboundHandler>) + Send + 'static,
) -> Result<()> {
    let admission = graceful.admission().clone();
    let work = graceful.work().clone();
    let limiter = HandshakeLimiter::new(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP);

    work.clone()
        .spawn_unaborted(async move {
            loop {
                let incoming = tokio::select! {
                    biased;
                    _ = admission.cancelled() => {
                        endpoint.set_server_config(None);
                        break;
                    }
                    inc = endpoint.accept() => match inc {
                        Some(i) => i,
                        None => break,
                    }
                };

                let Some(permit) = limiter.try_acquire(Some(incoming.remote_address().ip())) else {
                    incoming.refuse();
                    continue;
                };

                let (conn_ctx, conn_cancel) = work.child();
                let task_ctx = conn_ctx.clone();
                let admission = admission.clone();
                let (server, handler) = select();
                let Ok(connecting) = incoming.accept_with(server.tls.clone()) else {
                    continue;
                };
                let conn_endpoint = endpoint.clone();
                let _ = conn_ctx.spawn(async move {
                    let _endpoint = conn_endpoint;
                    let _permit = permit;
                    let _cancel_on_drop = conn_cancel.cancel_on_drop(CancelCause::Cancelled);
                    let Ok(connection) =
                        with_handshake_timeout(&admission, HANDSHAKE_TIMEOUT, async {
                            connecting.await.map_err(|err| {
                                plumbd_proto::ProtoError::Io(std::io::Error::other(err))
                            })
                        })
                        .await
                    else {
                        return;
                    };

                    serve_connection(
                        &admission,
                        &task_ctx,
                        connection,
                        server.password.clone(),
                        server.udp_idle_timeout,
                        handler,
                    )
                    .await;
                });
            }
        })
        .map_err(|_| Hysteria2Error::Core(CoreError::Closed))?;

    Ok(())
}

#[derive(Default)]
struct ActiveStreams {
    count: AtomicUsize,
    idle: Notify,
}

impl ActiveStreams {
    fn enter(self: &Arc<Self>) -> ActiveStreamGuard {
        self.count.fetch_add(1, Ordering::AcqRel);
        ActiveStreamGuard {
            tracker: Arc::clone(self),
        }
    }

    async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct ActiveStreamGuard {
    tracker: Arc<ActiveStreams>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        let prev = self.tracker.count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0);
        if prev == 1 {
            self.tracker.idle.notify_waiters();
        }
    }
}

async fn serve_connection(
    admission: &Context,
    conn_ctx: &Context,
    connection: quinn::Connection,
    password: Arc<str>,
    udp_idle_timeout: Duration,
    handler: Arc<dyn InboundHandler>,
) {
    let peer = connection.remote_address();
    let authenticated = Arc::new(AtomicBool::new(false));
    let (tcp_tx, mut tcp_rx) = mpsc::channel::<DemuxStream>(TCP_ADMISSION_BUFFER);
    let demux = DemuxConnection::new(
        connection.clone(),
        tcp_tx,
        authenticated.clone(),
        HANDSHAKE_TIMEOUT,
    );

    let auth_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut h3_builder = h3::server::builder();
    h3_builder.max_field_section_size(16_384);
    let build_res = tokio::select! {
        biased;
        _ = conn_ctx.cancelled() => {
            connection.close(0u32.into(), b"aborted");
            return;
        }
        _ = admission.cancelled() => {
            connection.close(0u32.into(), b"draining");
            return;
        }
        () = tokio::time::sleep_until(auth_deadline) => {
            connection.close(0u32.into(), b"auth timeout");
            return;
        }
        res = h3_builder.build(demux) => res,
    };
    let Ok(mut h3_server) = build_res else {
        connection.close(0u32.into(), b"h3 error");
        return;
    };

    // Spawn TCP `0x401` proxy stream acceptor.
    let active_tcp = Arc::new(ActiveStreams::default());
    let tcp_admission = admission.clone();
    let tcp_ctx = conn_ctx.clone();
    let tcp_handler = handler.clone();
    let tcp_active = active_tcp.clone();
    let tcp_task = conn_ctx.spawn(async move {
        loop {
            let stream = tokio::select! {
                biased;
                _ = tcp_admission.cancelled() => {
                    // Drop `tcp_rx` so DemuxConnection rejects new 0x401 streams with 0x107
                    // while already-accepted TCP streams finish gracefully.
                    break;
                }
                s = tcp_rx.recv() => match s {
                    Some(s) => s,
                    None => break,
                }
            };
            let guard = tcp_active.enter();
            let s_ctx = tcp_ctx.clone();
            let h = tcp_handler.clone();
            let _ = tcp_ctx.spawn(async move {
                let _guard = guard;
                let mut stream = stream;
                let Ok(destination) = with_handshake_timeout(&s_ctx, HANDSHAKE_TIMEOUT, async {
                    read_tcp_request_body(&mut stream)
                        .await
                        .map_err(|err| plumbd_proto::ProtoError::Core(CoreError::from(err)))
                })
                .await
                else {
                    return;
                };
                let request = plumbd_core::IncomingTcp::pending(
                    Some(peer),
                    destination,
                    Box::pin(stream) as BoxStream,
                    |mut stream, reply| {
                        Box::pin(async move {
                            let status = u8::from(reply == plumbd_core::TcpReply::Reject);
                            let response =
                                encode_tcp_response(status, "").map_err(CoreError::from)?;
                            stream.write_all(&response).await?;
                            stream.flush().await?;
                            Ok(stream)
                        })
                    },
                );
                h.handle_tcp(&s_ctx, request).await;
            });
        }
    });
    if tcp_task.is_err() {
        return;
    }

    // Spawn UDP datagram coordinator (ignores datagrams while unauthenticated).
    let udp_admission = admission.clone();
    let udp_ctx = conn_ctx.clone();
    let udp_conn = connection.clone();
    let udp_auth = authenticated.clone();
    let udp_handler = handler.clone();
    let _ = conn_ctx.spawn(async move {
        serve_udp_datagrams(
            &udp_admission,
            &udp_ctx,
            udp_conn,
            peer,
            udp_auth,
            udp_idle_timeout,
            udp_handler,
        )
        .await;
    });

    // HTTP/3 request loop (also drives `DemuxConnection::poll_accept_bidi`!).
    let h3_req_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_H3_REQUESTS));
    loop {
        let auth_timeout = async {
            if !authenticated.load(Ordering::Acquire) {
                tokio::time::sleep_until(auth_deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        let drain_idle = async {
            admission.cancelled().await;
            active_tcp.wait_idle().await;
        };

        let next = tokio::select! {
            biased;
            _ = conn_ctx.cancelled() => {
                connection.close(0u32.into(), b"aborted");
                break;
            }
            () = drain_idle => {
                connection.close(0u32.into(), b"draining");
                break;
            }
            () = auth_timeout => {
                if !authenticated.load(Ordering::Acquire) {
                    connection.close(0u32.into(), b"auth timeout");
                    break;
                }
                continue;
            }
            res = h3_server.accept() => res,
        };

        let Ok(Some(resolver)) = next else {
            break;
        };
        let Ok(req_permit) = h3_req_permits.clone().try_acquire_owned() else {
            continue;
        };
        // Handle each HTTP/3 request concurrently with a strict timeout so a stalled
        // HEADERS frame never blocks auth expiration, drain, or `0x401` classification.
        let req_ctx = conn_ctx.clone();
        let req_conn = connection.clone();
        let req_auth = authenticated.clone();
        let req_password = password.clone();
        let req_deadline = if req_auth.load(Ordering::Acquire) {
            Instant::now() + HANDSHAKE_TIMEOUT
        } else {
            auth_deadline
        };
        let _ = conn_ctx.spawn(async move {
            let _permit = req_permit;
            let resolved = tokio::select! {
                biased;
                _ = req_ctx.cancelled() => return,
                () = tokio::time::sleep_until(req_deadline) => return,
                res = resolver.resolve_request() => res,
            };
            let Ok((req, mut stream)) = resolved else {
                return;
            };

            let is_auth_req = req.method() == http::Method::POST
                && req.uri().host() == Some("hysteria")
                && req.uri().path() == "/auth";
            let supplied = req
                .headers()
                .get("Hysteria-Auth")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let auth_ok =
                is_auth_req && bool::from(supplied.as_bytes().ct_eq(req_password.as_bytes()));

            if auth_ok {
                if !req_auth.swap(true, Ordering::AcqRel) {
                    // Raise QUIC receive windows and bidi stream credit after authentication.
                    req_conn.set_receive_window((32u32 * 1024 * 1024).into());
                    req_conn.set_max_concurrent_bi_streams(256u32.into());
                }
                if let Ok(resp) = http::Response::builder()
                    .status(233)
                    .header("Hysteria-UDP", "true")
                    .header("Hysteria-CC-RX", "auto")
                    .header("Hysteria-Padding", random_padding())
                    .body(())
                {
                    let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    })
                    .await;
                }
            } else {
                // Masquerade as an ordinary web server on wrong password or path.
                if let Ok(resp) = http::Response::builder()
                    .status(404)
                    .header("content-length", "0")
                    .body(())
                {
                    let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    })
                    .await;
                }
            }
        });
    }
}

async fn serve_udp_datagrams(
    admission: &Context,
    conn_ctx: &Context,
    connection: quinn::Connection,
    peer: SocketAddr,
    authenticated: Arc<AtomicBool>,
    idle_timeout: Duration,
    handler: Arc<dyn InboundHandler>,
) {
    let mut reasm = UdpReassembler::new();
    let mut flows = ExpiringTable::<(u32, Endpoint), ServerUdpFlow>::new();
    let mut sessions = HashMap::<u32, SessionUdpMeta>::new();
    let (event_tx, mut event_rx) = mpsc::channel::<UdpServerEvent>(256);
    let mut next_gen: u64 = 0;

    let dec_session = |sessions: &mut HashMap<u32, SessionUdpMeta>, sid: u32| {
        if let Some(meta) = sessions.get_mut(&sid) {
            meta.flow_count = meta.flow_count.saturating_sub(1);
            if meta.flow_count == 0 {
                sessions.remove(&sid);
            }
        }
    };

    loop {
        if conn_ctx.is_cancelled() || admission.is_cancelled() {
            let cause = if conn_ctx.is_cancelled() {
                CancelCause::Aborted
            } else {
                CancelCause::Draining
            };
            for (_, f) in flows.drain_all() {
                f.cancel.cancel_with(cause.clone());
            }
            sessions.clear();
            break;
        }

        let next_expiry = flows.next_expiry();
        let sleep_expiry = async {
            match next_expiry {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            _ = conn_ctx.cancelled() => {
                for (_, f) in flows.drain_all() {
                    f.cancel.cancel_with(CancelCause::Aborted);
                }
                sessions.clear();
                break;
            }
            _ = admission.cancelled() => {
                for (_, f) in flows.drain_all() {
                    f.cancel.cancel_with(CancelCause::Draining);
                }
                sessions.clear();
                break;
            }
            () = sleep_expiry => {
                for ((sid, _), f) in flows.evict_expired(Instant::now()) {
                    dec_session(&mut sessions, sid);
                    f.cancel.cancel_with(CancelCause::DeadlineExceeded);
                }
            }
            Some(ev) = event_rx.recv() => {
                match ev {
                    UdpServerEvent::Reply { session_id, source, payload } => {
                        let now = Instant::now();
                        let key = (session_id, source.clone());
                        if flows.get_and_touch(&key, now + idle_timeout).is_some()
                            && let Some(meta) = sessions.get_mut(&session_id)
                            && let Some(max_dgram) = connection.max_datagram_size()
                        {
                            let pid = meta.next_reply_packet_id;
                            meta.next_reply_packet_id = pid.wrapping_add(1);
                            if let Some(frags) = fragment_udp_datagram(session_id, pid, &source, &payload, max_dgram) {
                                for frag in frags {
                                    match connection.send_datagram(frag) {
                                        Ok(()) | Err(quinn::SendDatagramError::TooLarge) => {}
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                    }
                    UdpServerEvent::Finished { session_id, destination, generation } => {
                        let key = (session_id, destination);
                        if let Some(flow) = flows.get_mut(&key)
                            && flow.generation == generation
                        {
                            flows.remove(&key);
                            dec_session(&mut sessions, session_id);
                        }
                    }
                }
            }
            dgram = connection.read_datagram() => {
                let Ok(raw) = dgram else {
                    break;
                };
                if !authenticated.load(Ordering::Acquire) {
                    continue;
                }
                let Ok(frag) = decode_udp_fragment(&raw) else {
                    continue;
                };
                let Some((sid, dest, payload)) = reasm.insert(frag) else {
                    continue;
                };

                let now = Instant::now();
                let key = (sid, dest.clone());
                if let Some(existing) = flows.get_and_touch(&key, now + idle_timeout) {
                    if existing.tx.try_send(payload.clone()).is_ok() || !existing.tx.is_closed() {
                        continue;
                    }
                    flows.remove(&key);
                    dec_session(&mut sessions, sid);
                }

                // Evict expired flows before enforcing the connection-wide LRU cap.
                if flows.len() >= MAX_SERVER_UDP_FLOWS {
                    for ((exp_sid, _), f) in flows.evict_expired(now) {
                        dec_session(&mut sessions, exp_sid);
                        f.cancel.cancel_with(CancelCause::DeadlineExceeded);
                    }
                }
                while flows.len() >= MAX_SERVER_UDP_FLOWS {
                    if let Some(((old_sid, _), oldest)) = flows.evict_oldest() {
                        dec_session(&mut sessions, old_sid);
                        oldest.cancel.cancel_with(CancelCause::Cancelled);
                    } else {
                        break;
                    }
                }

                next_gen = next_gen.wrapping_add(1);
                let gen_id = next_gen;
                let (flow_ctx, flow_cancel) = conn_ctx.child();
                let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                let (reply_tx, mut reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                let _ = in_tx.try_send(payload);
                flows.insert(
                    key,
                    ServerUdpFlow {
                        generation: gen_id,
                        tx: in_tx,
                        cancel: flow_cancel.clone(),
                    },
                    now + idle_timeout,
                );
                sessions
                    .entry(sid)
                    .and_modify(|m| m.flow_count += 1)
                    .or_insert(SessionUdpMeta {
                        flow_count: 1,
                        next_reply_packet_id: 0,
                    });

                let reply_events = event_tx.clone();
                let reply_src = dest.clone();
                let _ = flow_ctx.spawn(async move {
                    while let Some(reply) = reply_rx.recv().await {
                        if reply_events
                            .send(UdpServerEvent::Reply {
                                session_id: sid,
                                source: reply_src.clone(),
                                payload: reply,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });

                let udp_flow = UdpFlow::new(reply_tx, in_rx);
                let handler = handler.clone();
                let finish_events = event_tx.clone();
                let session_parent = flow_ctx.clone();
                let _ = flow_ctx.spawn(async move {
                    let _cancel_on_drop = flow_cancel.cancel_on_drop(CancelCause::Cancelled);
                    handler
                        .handle_udp(&session_parent, Some(peer), dest.clone(), udp_flow)
                        .await;
                    let _ = finish_events
                        .send(UdpServerEvent::Finished {
                            session_id: sid,
                            destination: dest,
                            generation: gen_id,
                        })
                        .await;
                });
            }
        }
    }
}

#[cfg(test)]
#[cfg(feature = "outbound")]
mod tests {
    async fn listen(addr: &str, config: Hysteria2ServerConfig, graceful: &Graceful) -> SocketAddr {
        let server = Arc::new(Server::new(config).unwrap());
        let socket = tokio::net::UdpSocket::bind(addr).await.unwrap();
        let addr = socket.local_addr().unwrap();
        serve(server.endpoint(socket).unwrap(), graceful, move || {
            (server.clone(), Arc::new(EchoHandler))
        })
        .unwrap();
        addr
    }
    use super::*;
    use crate::{Hysteria2ClientConfig, Hysteria2Connector};
    use plumbd_core::ConnectionPool;
    use plumbd_core::{
        BoxFuture, ConnMeta, DomainEndpoint, ShutdownOutcome, TcpDialer, UdpConn, UdpDialer,
    };
    use tokio::io::AsyncReadExt;

    struct DirectUdpCarrier;
    impl UdpDialer<SocketAddr> for DirectUdpCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move {
                let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
                sock.connect(addr).await?;
                let (app, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (tx, mut rx) = drv.split();
                let s1 = sock.clone();
                ctx.spawn(async move {
                    let up = async {
                        while let Some(pkt) = rx.recv().await {
                            if s1.send(&pkt).await.is_err() {
                                break;
                            }
                        }
                    };
                    let down = async {
                        let mut buf = vec![0u8; 65_536];
                        while let Ok(n) = sock.recv(&mut buf).await {
                            if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::select! { () = up => {} () = down => {} }
                })?;
                Ok(UdpConn::established(
                    app,
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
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
                if request.destination() == &Endpoint::domain("refused.example", 443) {
                    request.reject(&ctx).await.unwrap();
                    return;
                }
                let destination = request.destination().clone();
                let mut stream = request.into_datapath(&ctx).await.unwrap();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut out = format!("tcp:{destination}:").into_bytes();
                    out.extend_from_slice(&buf[..n]);
                    if stream.write_all(&out).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
                let _ = stream.shutdown().await;
            })
        }

        fn handle_udp(
            &self,
            _ctx: &Context,
            _source: Option<SocketAddr>,
            destination: Endpoint,
            mut flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async move {
                while let Some(pkt) = flow.recv().await {
                    let mut out = format!("udp:{destination}:").into_bytes();
                    out.extend_from_slice(&pkt);
                    if flow.send(Bytes::from(out)).await.is_err() {
                        break;
                    }
                }
            })
        }
    }

    fn test_cert_pair() -> (Vec<u8>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["hy2.test".into()]).unwrap();
        (
            cert.cert.pem().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
        )
    }

    #[tokio::test]
    async fn hysteria2_tcp_and_fragmented_udp_with_and_without_salamander_and_drain() {
        for obfs in [None, Some("salamander-secret".to_owned())] {
            let (cert_pem, key_pem) = test_cert_pair();
            let (root, _cancel) = Context::root();
            let srv_graceful = Graceful::new(&root);

            let mut srv_cfg = Hysteria2ServerConfig::new("hy2-pass", cert_pem.clone(), key_pem);
            srv_cfg.obfs_password = obfs.clone();
            let addr = listen("127.0.0.1:0", srv_cfg, &srv_graceful).await;

            let client_graceful = Graceful::new(&root);
            let mut client_cfg = Hysteria2ClientConfig::new(addr, "hy2-pass");
            client_cfg.server_name = Some("hy2.test".into());
            client_cfg.ca_pem = Some(cert_pem.clone());
            client_cfg.obfs_password = obfs.clone();
            let client = Hysteria2Connector::new(
                client_cfg,
                DirectUdpCarrier,
                client_graceful.work().clone(),
            )
            .unwrap();

            // 1. TCP stream over QUIC bidi 0x401.
            let mut tcp = tokio::time::timeout(Duration::from_secs(3), async {
                client
                    .dial_tcp(&root, &DomainEndpoint::new("example.org", 443))
                    .await?
                    .into_datapath(&root)
                    .await
            })
            .await
            .expect("connect_tcp timed out")
            .unwrap();
            tcp.write_all(b"hy2-tcp").await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), tcp.shutdown())
                .await
                .expect("tcp shutdown timed out")
                .unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), tcp.read_to_end(&mut resp))
                .await
                .expect("tcp read_to_end timed out")
                .unwrap();
            assert_eq!(resp, b"tcp:example.org:443:hy2-tcp");
            drop(tcp);

            // A refusal applies only to its own stream on the shared connection.
            let mut denied = client
                .dial_tcp(&root, &DomainEndpoint::new("refused.example", 443))
                .await
                .unwrap();
            let error = denied.establish(&root).await.unwrap_err();
            assert!(error.to_string().contains("rejected (status 1)"), "{error}");
            drop(denied);

            // 2. Fragmented UDP datagram (3500 bytes > QUIC baseline MTU -> multiple fragments).
            let mut udp = tokio::time::timeout(Duration::from_secs(3), async {
                client
                    .dial_udp(&root, &DomainEndpoint::new("dns.example", 53))
                    .await?
                    .into_datapath(&root)
                    .await
            })
            .await
            .expect("connect_udp_flow timed out")
            .unwrap();
            let big_payload = vec![0xABu8; 3500];
            udp.send(Bytes::from(big_payload.clone())).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), udp.recv())
                .await
                .unwrap()
                .unwrap();
            let prefix = b"udp:dns.example:53:";
            assert_eq!(&reply[..prefix.len()], prefix);
            assert_eq!(&reply[prefix.len()..], &big_payload[..]);
            drop(udp);

            // 3. Wrong password gets rejected (server returns 404 masquerade).
            let mut bad_cfg = Hysteria2ClientConfig::new(addr, "wrong-pass");
            bad_cfg.server_name = Some("hy2.test".into());
            bad_cfg.ca_pem = Some(cert_pem);
            bad_cfg.obfs_password = obfs;
            let bad_client =
                Hysteria2Connector::new(bad_cfg, DirectUdpCarrier, root.clone()).unwrap();
            let bad_target: SocketAddr = "127.0.0.1:80".parse().unwrap();
            assert!(
                tokio::time::timeout(Duration::from_secs(3), async {
                    let mut conn = bad_client.dial_tcp(&root, &bad_target).await?;
                    conn.establish(&root).await
                })
                .await
                .expect("bad_client timed out")
                .is_err()
            );
            bad_client.begin_drain();

            client.begin_drain();
            assert_eq!(
                client_graceful.drain(Some(Duration::from_secs(3))).await,
                ShutdownOutcome::Drained
            );
            assert_eq!(
                srv_graceful.drain(Some(Duration::from_secs(3))).await,
                ShutdownOutcome::Drained
            );
        }
    }

    #[tokio::test]
    async fn hysteria2_ipv6_carrier_recovery_and_pre_auth_stall_drain() {
        let (cert_pem, key_pem) = test_cert_pair();
        let (root, _cancel) = Context::root();
        let srv_graceful = Graceful::new(&root);

        let srv_cfg = Hysteria2ServerConfig::new("hy2-v6", cert_pem.clone(), key_pem);
        let addr = listen("[::1]:0", srv_cfg, &srv_graceful).await;

        // Controllable UDP carrier that can forcibly close its current flow to simulate
        // a server restart or network switch.
        struct KillableUdpCarrier {
            kills: parking_lot::Mutex<Vec<CancelHandle>>,
        }
        impl KillableUdpCarrier {
            fn kill_all(&self) {
                for handle in self.kills.lock().drain(..) {
                    handle.cancel_with(CancelCause::Cancelled);
                }
            }
        }
        impl UdpDialer<SocketAddr> for KillableUdpCarrier {
            fn dial_udp<'a>(
                &'a self,
                ctx: &'a Context,
                &remote: &'a SocketAddr,
            ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
                Box::pin(async move {
                    let bind = if remote.is_ipv6() {
                        "[::1]:0"
                    } else {
                        "127.0.0.1:0"
                    };
                    let sock = Arc::new(tokio::net::UdpSocket::bind(bind).await?);
                    sock.connect(remote).await?;
                    let (flow_ctx, flow_cancel) = ctx.child();
                    self.kills.lock().push(flow_cancel);
                    let (app, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
                    let (tx, mut rx) = drv.split();
                    let s1 = sock.clone();
                    flow_ctx.spawn(async move {
                        let up = async {
                            while let Some(pkt) = rx.recv().await {
                                if s1.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async {
                            let mut buf = vec![0u8; 65_536];
                            while let Ok(n) = sock.recv(&mut buf).await {
                                if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                                    break;
                                }
                            }
                        };
                        tokio::select! { () = up => {} () = down => {} }
                    })?;
                    Ok(UdpConn::established(
                        app,
                        ConnMeta {
                            remote_addr: Some(remote),
                            ..ConnMeta::default()
                        },
                    ))
                })
            }
        }

        let carrier = Arc::new(KillableUdpCarrier {
            kills: parking_lot::Mutex::new(Vec::new()),
        });
        let client_graceful = Graceful::new(&root);
        let mut client_cfg = Hysteria2ClientConfig::new(addr, "hy2-v6");
        client_cfg.server_name = Some("hy2.test".into());
        client_cfg.ca_pem = Some(cert_pem.clone());
        let client =
            Hysteria2Connector::new(client_cfg, carrier.clone(), client_graceful.work().clone())
                .unwrap();

        // 1. IPv6 connection succeeds.
        let target_ip: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let mut tcp1 = tokio::time::timeout(Duration::from_secs(3), async {
            client
                .dial_tcp(&root, &target_ip)
                .await?
                .into_datapath(&root)
                .await
        })
        .await
        .unwrap()
        .unwrap();
        tcp1.write_all(b"v6-ok").await.unwrap();
        tcp1.shutdown().await.unwrap();
        let mut r1 = Vec::new();
        tcp1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(r1, b"tcp:127.0.0.1:80:v6-ok");
        drop(tcp1);

        // 2. Forcibly kill carrier UDP flow -> pooled session must close cleanly and
        // subsequent dial_tcp must reconnect transparently instead of hanging.
        carrier.kill_all();
        let mut tcp2 = tokio::time::timeout(Duration::from_secs(3), async {
            client
                .dial_tcp(&root, &target_ip)
                .await?
                .into_datapath(&root)
                .await
        })
        .await
        .unwrap()
        .unwrap();
        tcp2.write_all(b"recovered").await.unwrap();
        tcp2.shutdown().await.unwrap();
        let mut r2 = Vec::new();
        tcp2.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"tcp:127.0.0.1:80:recovered");
        drop(tcp2);

        // 3. Pre-auth stalled HTTP/3 HEADERS stream (send single byte 0x01 then stall)
        // must NOT block server graceful drain.
        let raw_tls = crate::tls13_client_config(Some(&cert_pem)).unwrap();
        let raw_quic =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(raw_tls)).unwrap();
        let mut raw_cfg = quinn::ClientConfig::new(Arc::new(raw_quic));
        raw_cfg.transport_config(crate::quinn_transport_config());
        let mut raw_ep = quinn::Endpoint::client("[::1]:0".parse().unwrap()).unwrap();
        raw_ep.set_default_client_config(raw_cfg);
        let raw_conn = raw_ep.connect(addr, "hy2.test").unwrap().await.unwrap();
        let (mut stall_send, _stall_recv) = raw_conn.open_bi().await.unwrap();
        stall_send.write_all(&[0x01]).await.unwrap();

        // Server must still drain cleanly despite the stalled pre-auth client!
        assert_eq!(
            srv_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
        drop(stall_send);
        raw_conn.close(0u32.into(), b"done");
        raw_ep.close(0u32.into(), b"done");

        client.begin_drain();
        assert_eq!(
            client_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
    }

    #[tokio::test]
    async fn cancelled_dial_waiter_still_retires_idle_session() {
        let (cert_pem, key_pem) = test_cert_pair();
        let (root, _root_cancel) = Context::root();
        let srv_graceful = Graceful::new(&root);
        let srv_cfg = Hysteria2ServerConfig::new("hy2-retire", cert_pem.clone(), key_pem);
        let addr = listen("127.0.0.1:0", srv_cfg, &srv_graceful).await;

        struct TrackingUdpCarrier {
            opened: Arc<Notify>,
            closed: Arc<Notify>,
        }

        impl UdpDialer<SocketAddr> for TrackingUdpCarrier {
            fn dial_udp<'a>(
                &'a self,
                ctx: &'a Context,
                &remote: &'a SocketAddr,
            ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
                let opened = Arc::clone(&self.opened);
                let closed = Arc::clone(&self.closed);
                Box::pin(async move {
                    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
                    sock.connect(remote).await?;
                    let (app, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
                    opened.notify_one();
                    let (tx, mut rx) = drv.split();
                    struct NotifyOnDrop(Arc<Notify>);
                    impl Drop for NotifyOnDrop {
                        fn drop(&mut self) {
                            self.0.notify_one();
                        }
                    }

                    let sock_w = Arc::clone(&sock);
                    ctx.spawn(async move {
                        let _notify_closed = NotifyOnDrop(closed);
                        let up = async {
                            while let Some(pkt) = rx.recv().await {
                                if sock_w.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async {
                            let mut buf = vec![0u8; 65_536];
                            while let Ok(n) = sock.recv(&mut buf).await {
                                if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                                    break;
                                }
                            }
                        };
                        tokio::select! {
                            () = up => {}
                            () = down => {}
                        }
                    })?;
                    Ok(UdpConn::established(
                        app,
                        ConnMeta {
                            remote_addr: Some(remote),
                            ..ConnMeta::default()
                        },
                    ))
                })
            }
        }

        let opened = Arc::new(Notify::new());
        let closed = Arc::new(Notify::new());
        let carrier = Arc::new(TrackingUdpCarrier {
            opened: Arc::clone(&opened),
            closed: Arc::clone(&closed),
        });
        let client_graceful = Graceful::new(&root);
        let mut client_cfg = Hysteria2ClientConfig::new(addr, "hy2-retire");
        client_cfg.server_name = Some("hy2.test".into());
        client_cfg.ca_pem = Some(cert_pem);
        client_cfg.idle_session_timeout = Duration::from_millis(80);
        let client = Arc::new(
            Hysteria2Connector::new(client_cfg, carrier, client_graceful.work().clone()).unwrap(),
        );

        let (dial_ctx, dial_cancel) = root.child();
        let c = Arc::clone(&client);
        let waiter = tokio::spawn(async move {
            let target_ip: SocketAddr = "127.0.0.1:80".parse().unwrap();
            let mut conn = c.dial_tcp(&dial_ctx, &target_ip).await?;
            conn.establish(&dial_ctx).await
        });

        // Cancel the sole dial waiter as soon as the background dial opens the carrier.
        tokio::time::timeout(Duration::from_secs(2), opened.notified())
            .await
            .unwrap();
        dial_cancel.cancel_with(CancelCause::Cancelled);
        let res = waiter.await.unwrap();
        assert!(res.is_err());

        // The background dial completes and installs a 0-lease session, which must
        // automatically retire after `idle_session_timeout` and close the carrier flow.
        tokio::time::timeout(Duration::from_secs(2), closed.notified())
            .await
            .expect("zero-lease session must retire via idle timer");

        client.begin_drain();
        assert_eq!(
            client_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
        assert_eq!(
            srv_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
    }
}
