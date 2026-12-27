//! Hysteria 2 QUIC/HTTP3 server (`inbound` feature).

use crate::{
    DEFAULT_UDP_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT, ProtoError, Result,
    http3::DemuxConnection,
    quinn_transport_config,
    salamander::{NativeUdpSocket, SalamanderSocket},
    tls13_server_config, validate_obfs_password, validate_password,
    wire::{
        UdpReassembler, decode_udp_fragment, encode_tcp_response, fragment_udp_datagram,
        random_padding, read_tcp_request_body,
    },
};
use bytes::Bytes;
use plumbd_core::{
    CancelCause, CancelOnDrop, Context, CoreError, Endpoint, ExpiringTable, Graceful,
    InboundHandler, IncomingTcp, ScopedIo, TcpReply, UdpFlow, box_stream, queue,
    udp_mapping::{MappingTraffic, UdpScope},
};
use plumbd_proto::{HandshakeLimiter, MAX_IDLE_TIMEOUT, with_handshake_timeout};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc},
    time::Instant,
};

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

struct ServerUdpFlow {
    generation: u64,
    tx: Option<queue::Sender<Bytes>>,
    cancel: CancelOnDrop,
}

enum ReplyRoute {
    Flow(u64),
    Alternate(Arc<MappingTraffic>),
}

enum UdpServerEvent {
    Reply {
        session_id: u32,
        source: Endpoint,
        route: ReplyRoute,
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
            return Err(ProtoError::InvalidConfig(
                "Hysteria 2 server udp_idle_timeout must be positive".into(),
            ));
        }

        let tls_cfg = tls13_server_config(&config.cert_pem, &config.key_pem)?;
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls_cfg))
            .map_err(|err| ProtoError::InvalidConfig(format!("Hysteria 2 server TLS: {err}")))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        // Conservative pre-auth limits; raised once Hysteria 2 authentication succeeds.
        server_cfg.transport_config(quinn_transport_config(8, 512 * 1024));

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
    let limiter = HandshakeLimiter::default();

    work.clone()
        .spawn_cooperative(async move {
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

                let (conn_ctx, conn_cancel) = work.scoped_child();
                let task_ctx = conn_ctx.clone();
                let admission = admission.clone();
                let (server, handler) = select();
                let Ok(connecting) = incoming.accept_with(server.tls.clone()) else {
                    continue;
                };
                let conn_endpoint = endpoint.clone();
                let _ = conn_ctx.spawn_cooperative(async move {
                    let _endpoint = conn_endpoint;
                    let _permit = permit;
                    let _cancel_on_drop = conn_cancel;
                    let Ok(connection) =
                        with_handshake_timeout(&admission, HANDSHAKE_TIMEOUT, async {
                            connecting
                                .await
                                .map_err(|err| ProtoError::Io(std::io::Error::other(err)))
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
        .map_err(|_| ProtoError::Core(CoreError::Closed))?;

    Ok(())
}

async fn serve_tcp_stream(
    admission: &Context,
    ctx: &Context,
    mut stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    peer: SocketAddr,
    handler: &dyn InboundHandler,
) -> Result<()> {
    let destination = with_handshake_timeout(
        admission,
        HANDSHAKE_TIMEOUT,
        read_tcp_request_body(&mut stream),
    )
    .await?;
    let stream = ScopedIo::new(ctx, stream).map_err(CoreError::Cancelled)?;
    let request = IncomingTcp::pending(
        Some(peer),
        destination,
        box_stream(stream),
        |mut stream, reply| {
            Box::pin(async move {
                let status = u8::from(reply == TcpReply::Reject);
                let response = encode_tcp_response(status, "").map_err(CoreError::from)?;
                stream.write_all(&response).await?;
                stream.flush().await?;
                Ok(stream)
            })
        },
    );
    handler.handle_tcp(ctx, request).await;
    Ok(())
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
    let (tcp_tx, mut tcp_rx) = mpsc::channel(TCP_ADMISSION_BUFFER);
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

    // Track the acceptors as well as their work so drain cannot observe an
    // idle connection between accepting a stream and scheduling its handler.
    let (streams, _) = conn_ctx.child();
    let tcp_admission = admission.clone();
    let tcp_ctx = streams.clone();
    let tcp_handler = handler.clone();
    let tcp_connection = connection.clone();
    let _ = streams.spawn(async move {
        while let Ok(Some((send, recv))) = tcp_admission.run(tcp_rx.recv()).await {
            let (ctx, guard) = tcp_ctx.scoped_child();
            let admission = tcp_admission.clone();
            let handler = tcp_handler.clone();
            let connection = tcp_connection.clone();
            let _ = tcp_ctx.spawn(async move {
                let acknowledged = send.stopped();
                let stream = tokio::io::join(recv, send);
                let result =
                    serve_tcp_stream(&admission, &ctx, stream, peer, handler.as_ref()).await;
                drop(guard);
                // Closing the connection discards even finished streams whose
                // final bytes have not yet been acknowledged by the peer.
                tokio::pin!(acknowledged);
                if result.is_ok() && admission.run(&mut acknowledged).await.is_err() {
                    crate::drain_send(&connection, acknowledged).await;
                }
            });
        }
    });

    // Spawn UDP datagram coordinator (ignores datagrams while unauthenticated).
    let udp_admission = admission.clone();
    let udp_ctx = streams.clone();
    let udp_conn = connection.clone();
    let udp_auth = authenticated.clone();
    let udp_handler = handler.clone();
    let _ = streams.spawn(async move {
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
            streams.wait().await;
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
        if admission.is_cancelled() {
            continue;
        }
        let Ok(req_permit) = h3_req_permits.clone().try_acquire_owned() else {
            continue;
        };
        // Handle each HTTP/3 request concurrently with a strict timeout so a stalled
        // HEADERS frame never blocks auth expiration, drain, or `0x401` classification.
        let req_admission = admission.clone();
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
                _ = req_admission.cancelled() => return,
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
                    send_h3_response(&mut stream, resp).await;
                }
            } else {
                // Masquerade as an ordinary web server on wrong password or path.
                if let Ok(resp) = http::Response::builder()
                    .status(404)
                    .header("content-length", "0")
                    .body(())
                {
                    send_h3_response(&mut stream, resp).await;
                }
            }
        });
    }
}

async fn send_h3_response<S: h3::quic::SendStream<Bytes>>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    resp: http::Response<()>,
) {
    let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
    })
    .await;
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
    let empty_buffer = connection.datagram_send_buffer_space();
    let mut reasm = UdpReassembler::new();
    let mut flows = ExpiringTable::<(u32, Endpoint), ServerUdpFlow>::new();
    let scope = UdpScope::default();
    // Fragments share an ID per packet. Keep the sequence alive even when
    // the last target on a session has expired and only its mapping remains.
    let mut next_reply_packet_id = 0u16;
    let (event_tx, mut event_rx) = mpsc::channel::<UdpServerEvent>(256);
    let mut next_gen: u64 = 0;

    let mut expiry = plumbd_core::util::DeadlineTimer::default();
    let mut draining = false;
    loop {
        if !draining && admission.is_cancelled() {
            draining = true;
            // EOF follows the accepted packets. Keep the reply path alive
            // until the handler finishes or its UDP idle timeout expires.
            let deadline = Instant::now() + idle_timeout;
            for (key, mut flow) in flows.drain_all() {
                flow.tx.take();
                flows.insert(key, flow, deadline);
            }
        }
        if draining && flows.is_empty() {
            // Quinn drops queued datagrams on close. It exposes queue space
            // but no flush notification, so recheck at the path's RTT.
            while connection.datagram_send_buffer_space() < empty_buffer {
                tokio::select! {
                    _ = connection.closed() => break,
                    () = tokio::time::sleep(connection.rtt()) => {}
                }
            }
            break;
        }

        tokio::select! {
            _ = admission.cancelled(), if !draining => continue,
            () = expiry.wait(flows.next_expiry()) => {
                for (_, f) in flows.evict_expired(Instant::now()) {
                    f.cancel.handle().cancel_with(CancelCause::DeadlineExceeded);
                }
            }
            Some(ev) = event_rx.recv() => {
                match ev {
                    UdpServerEvent::Reply { session_id, source, payload, route } => {
                        if let ReplyRoute::Flow(generation) = route {
                            let key = (session_id, source.clone());
                            if flows.get_mut(&key).is_none_or(|flow| flow.generation != generation) {
                                continue;
                            }
                            flows.get_and_touch(&key, Instant::now() + idle_timeout);
                        }
                        let Some(max_dgram) = connection.max_datagram_size() else { continue };
                        let pid = next_reply_packet_id;
                        next_reply_packet_id = pid.wrapping_add(1);
                        let Some(frags) = fragment_udp_datagram(session_id, pid, &source, &payload, max_dgram)
                        else { continue };
                        let sent = frags.into_iter().all(|frag| connection.send_datagram(frag).is_ok());
                        if sent && let ReplyRoute::Alternate(traffic) = route {
                            traffic.received(payload.len());
                        }
                    }
                    UdpServerEvent::Finished { session_id, destination, generation } => {
                        let key = (session_id, destination);
                        if let Some(flow) = flows.get_mut(&key)
                            && flow.generation == generation
                        {
                            flows.remove(&key);
                        }
                    }
                }
            }
            dgram = connection.read_datagram(), if !draining => {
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
                if let Some(tx) = flows.get_and_touch(&key, now + idle_timeout)
                    .and_then(|flow| flow.tx.as_ref())
                {
                    if tx.try_send(payload.clone()).is_ok() || !tx.is_closed() {
                        continue;
                    }
                    flows.remove(&key);
                }

                // Evict expired flows before enforcing the connection-wide LRU cap.
                if flows.len() >= MAX_SERVER_UDP_FLOWS {
                    for (_, f) in flows.evict_expired(now) {
                        f.cancel.handle().cancel_with(CancelCause::DeadlineExceeded);
                    }
                    if flows.len() >= MAX_SERVER_UDP_FLOWS {
                        flows.evict_oldest();
                    }
                }
                debug_assert!(flows.len() < MAX_SERVER_UDP_FLOWS);

                next_gen = next_gen.wrapping_add(1);
                let gen_id = next_gen;
                let (flow_ctx, flow_cancel) = conn_ctx.scoped_child();
                let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                let (reply_tx, reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                let _ = in_tx.try_send(payload);
                let close_input = in_tx.close_handle();
                flows.insert(
                    key,
                    ServerUdpFlow {
                        generation: gen_id,
                        tx: Some(in_tx),
                        cancel: flow_cancel,
                    },
                    now + idle_timeout,
                );
                let events = event_tx.clone();
                let (udp_flow, claim) = scope.bind_association(u64::from(sid),
                    &dest, UdpFlow::new(reply_tx, in_rx), move |source, payload, traffic| {
                        let _ = events.try_send(UdpServerEvent::Reply {
                            session_id: sid, source: Endpoint::Ip(source), payload,
                            route: ReplyRoute::Alternate(traffic.clone()),
                        });
                    });
                let handler = handler.clone();
                let session_parent = flow_ctx.clone();
                let events = event_tx.clone();
                let _ = flow_ctx.spawn(async move {
                    let _claim = claim;
                    let _revoke = session_parent.after_cancel(move |_| close_input.close());
                    let source = dest.clone();
                    plumbd_core::server::dispatch_udp_events(
                        handler.handle_udp(&session_parent, Some(peer), dest.clone(), udp_flow),
                        reply_rx,
                        events,
                        |payload| UdpServerEvent::Reply {
                            session_id: sid, source: source.clone(),
                            route: ReplyRoute::Flow(gen_id), payload,
                        },
                        UdpServerEvent::Finished { session_id: sid, destination: dest, generation: gen_id },
                    ).await;
                });
            }
        }
    }
}

#[cfg(test)]
#[cfg(feature = "outbound")]
mod tests {
    use super::*;
    use crate::{Hysteria2ClientConfig, Hysteria2Connector};
    use plumbd_core::{
        BoxFuture, BoxStream, ConnLease, ConnMeta, ConnectionPool, DomainEndpoint, ShutdownOutcome,
        TcpDialer, UdpConn, UdpDialer,
    };
    use tokio::{io::AsyncReadExt, sync::Notify};

    async fn listen(addr: &str, config: Hysteria2ServerConfig, graceful: &Graceful) -> SocketAddr {
        listen_with(addr, config, graceful, Arc::new(EchoHandler)).await
    }

    async fn listen_with(
        addr: &str,
        config: Hysteria2ServerConfig,
        graceful: &Graceful,
        handler: Arc<dyn InboundHandler>,
    ) -> SocketAddr {
        let server = Arc::new(Server::new(config).unwrap());
        let socket = tokio::net::UdpSocket::bind(addr).await.unwrap();
        let addr = socket.local_addr().unwrap();
        serve(server.endpoint(socket).unwrap(), graceful, move || {
            (server.clone(), handler.clone())
        })
        .unwrap();
        addr
    }

    async fn bridge_udp_socket(
        ctx: &Context,
        remote: SocketAddr,
        tracking: Option<TrackingUdpCarrier>,
    ) -> plumbd_core::Result<UdpConn> {
        struct NotifyOnDrop(Option<Arc<Notify>>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Some(notify) = &self.0 {
                    notify.notify_one();
                }
            }
        }

        let bind = if remote.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let sock = Arc::new(tokio::net::UdpSocket::bind(bind).await?);
        sock.connect(remote).await?;
        let (app, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
        let (tx, mut rx) = drv.split();
        let s1 = Arc::clone(&sock);
        let notify = NotifyOnDrop(tracking.as_ref().map(|carrier| carrier.closed.clone()));
        ctx.spawn(async move {
            let _notify = notify;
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
                    if tracking
                        .as_ref()
                        .is_some_and(|carrier| carrier.drop_replies.load(Ordering::Relaxed))
                    {
                        continue;
                    }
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
    }

    struct DirectUdpCarrier;
    impl UdpDialer<SocketAddr> for DirectUdpCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(bridge_udp_socket(ctx, addr, None))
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

    async fn client_config(
        srv: &Graceful,
        handler: Arc<dyn InboundHandler>,
    ) -> Hysteria2ClientConfig<SocketAddr> {
        let (cert, key) = test_cert_pair();
        let config = Hysteria2ServerConfig::new("password", cert.clone(), key);
        let addr = listen_with("127.0.0.1:0", config, srv, handler).await;
        let mut config = Hysteria2ClientConfig::new(addr, "password");
        config.server_name = Some("hy2.test".into());
        config.ca_pem = Some(cert);
        config
    }

    async fn client_with_handler(
        srv: &Graceful,
        owner: &Context,
        handler: Arc<dyn InboundHandler>,
    ) -> Hysteria2Connector<SocketAddr, DirectUdpCarrier> {
        let config = client_config(srv, handler).await;
        Hysteria2Connector::new(config, DirectUdpCarrier, owner.clone()).unwrap()
    }

    async fn connected_client(
        srv: &Graceful,
        owner: &Context,
        caller: &Context,
    ) -> (
        Hysteria2Connector<SocketAddr, TrackingUdpCarrier>,
        BoxStream,
        TrackingUdpCarrier,
    ) {
        let config = client_config(srv, Arc::new(EchoHandler)).await;
        let carrier = TrackingUdpCarrier::new();
        let client = Hysteria2Connector::new(config, carrier.clone(), owner.clone()).unwrap();
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let stream = client
            .dial_tcp(caller, &addr)
            .await
            .unwrap()
            .into_datapath(caller)
            .await
            .unwrap();
        (client, stream, carrier)
    }

    struct RetainStream(mpsc::UnboundedSender<(Context, BoxStream)>);

    impl InboundHandler for RetainStream {
        fn handle_tcp(
            &self,
            ctx: &Context,
            request: plumbd_core::IncomingTcp,
        ) -> BoxFuture<'static, ()> {
            if request.destination().port() == 80 {
                return EchoHandler.handle_tcp(ctx, request);
            }
            let ctx = ctx.clone();
            let retained = self.0.clone();
            Box::pin(async move {
                let stream = request.into_datapath(&ctx).await.unwrap();
                ctx.spawn(std::future::pending::<()>()).unwrap();
                retained.send((ctx, stream)).unwrap();
            })
        }

        fn handle_udp(
            &self,
            _: &Context,
            _: Option<SocketAddr>,
            _: Endpoint,
            _: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            unreachable!()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn drain_interrupts_an_incomplete_tcp_request_before_the_handshake_timeout() {
        use futures_util::FutureExt;

        let server = Graceful::new(&Context::background());
        let (mut client, stream) = tokio::io::duplex(128);
        client.write_all(&[9, b'1']).await.unwrap();
        let peer = "127.0.0.1:1234".parse().unwrap();
        let pending = serve_tcp_stream(
            server.admission(),
            server.work(),
            stream,
            peer,
            &EchoHandler,
        );
        tokio::pin!(pending);
        assert!(pending.as_mut().now_or_never().is_none());
        server.begin_drain();
        let start = Instant::now();
        assert!(matches!(
            pending.await,
            Err(ProtoError::Core(CoreError::Cancelled(
                CancelCause::Draining
            )))
        ));
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn finishing_one_tcp_handler_revokes_only_its_stream_and_children() {
        let root = Context::background();
        let server = Graceful::new(&root);
        let (tx, mut retained) = mpsc::unbounded_channel();
        let client = client_with_handler(&server, &root, Arc::new(RetainStream(tx))).await;
        let open = async |port| {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            client
                .dial_tcp(&root, &addr)
                .await
                .unwrap()
                .into_datapath(&root)
                .await
                .unwrap()
        };
        let mut active = open(80).await;
        let ended = open(81).await;
        let (ctx, mut stream) = retained.recv().await.unwrap();
        assert!(
            ctx.is_cancelled(),
            "the completed handler still owns running work"
        );
        ctx.wait().await;
        assert_eq!(
            stream.write_u8(0).await.unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );

        drop(ended);
        server.begin_drain();
        active.write_all(b"active").await.unwrap();
        let mut reply = [0; b"tcp:127.0.0.1:80:active".len()];
        active.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"tcp:127.0.0.1:80:active");
        drop(active);
        assert_eq!(
            server.drain(Some(Duration::from_secs(3))).await,
            ShutdownOutcome::Drained
        );
        client.begin_drain();
        root.wait().await;
    }

    #[tokio::test]
    async fn client_drain_finishes_an_upload_when_the_stream_is_released() {
        struct Upload(mpsc::UnboundedSender<Vec<u8>>);
        impl InboundHandler for Upload {
            fn handle_tcp(&self, ctx: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
                let ctx = ctx.clone();
                let uploaded = self.0.clone();
                Box::pin(async move {
                    let mut stream = request.into_datapath(&ctx).await.unwrap();
                    let mut data = Vec::new();
                    stream.read_to_end(&mut data).await.unwrap();
                    uploaded.send(data).unwrap();
                })
            }

            fn handle_udp(
                &self,
                _: &Context,
                _: Option<SocketAddr>,
                _: Endpoint,
                _: UdpFlow,
            ) -> BoxFuture<'static, ()> {
                unreachable!()
            }
        }

        #[derive(Debug)]
        enum Drain {
            BeforeDrop,
            AfterDrop,
            Skip,
        }

        for (length, shutdown, drain) in [
            (0, false, Drain::BeforeDrop),
            (0, false, Drain::AfterDrop),
            (0, true, Drain::BeforeDrop),
            (0, true, Drain::Skip),
            (256 * 1024, false, Drain::BeforeDrop),
            (256 * 1024, false, Drain::Skip),
            (256 * 1024, true, Drain::BeforeDrop),
        ] {
            let caller = Context::background();
            let server = Graceful::new(&caller);
            let owner = Graceful::new(&caller);
            let (tx, mut uploaded) = mpsc::unbounded_channel();
            let client = client_with_handler(&server, owner.work(), Arc::new(Upload(tx))).await;
            let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
            let mut stream = client
                .dial_tcp(&caller, &addr)
                .await
                .unwrap()
                .into_datapath(&caller)
                .await
                .unwrap();
            if matches!(drain, Drain::BeforeDrop) {
                client.begin_drain();
            }
            let data = vec![b'x'; length];
            stream.write_all(&data).await.unwrap();
            if shutdown {
                stream.shutdown().await.unwrap();
            }
            drop(stream);
            if matches!(drain, Drain::AfterDrop) {
                client.begin_drain();
            }
            drop(client);
            assert_eq!(
                owner.drain(Some(Duration::from_secs(3))).await,
                ShutdownOutcome::Drained
            );
            let received = tokio::time::timeout(Duration::from_secs(3), uploaded.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!("missing FIN for length={length}, shutdown={shutdown}, drain={drain:?}")
                })
                .unwrap();
            assert_eq!(received.len(), data.len());
            assert_eq!(received, data);
            server.abort().await;
        }
    }

    #[tokio::test]
    async fn tcp_drain_delivers_the_last_response_and_fin() {
        let root = Context::background();
        let server = Graceful::new(&root);
        let (tx, _) = mpsc::unbounded_channel();
        let client = client_with_handler(&server, &root, Arc::new(ReplyOnce(tx))).await;
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let mut stream = client
            .dial_tcp(&root, &addr)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        server.begin_drain();
        stream.write_all(b"last").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.len(), 256 * 1024);
        assert!(reply.iter().all(|byte| *byte == b'x'));
        assert_eq!(
            server.drain(Some(Duration::from_secs(3))).await,
            ShutdownOutcome::Drained
        );
        drop(stream);
        client.begin_drain();
        root.wait().await;
    }

    struct ReplyOnce(mpsc::UnboundedSender<Context>);

    impl InboundHandler for ReplyOnce {
        fn handle_tcp(&self, ctx: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
            let ctx = ctx.clone();
            Box::pin(async move {
                let mut stream = request.into_datapath(&ctx).await.unwrap();
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"last");
                stream.write_all(&vec![b'x'; 256 * 1024]).await.unwrap();
                stream.shutdown().await.unwrap();
            })
        }

        fn handle_udp(
            &self,
            ctx: &Context,
            _: Option<SocketAddr>,
            destination: Endpoint,
            mut flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            let tx = self.0.clone();
            let ctx = ctx.clone();
            Box::pin(async move {
                let packet = flow.recv().await.unwrap();
                if packet.as_ref() == b"retire" {
                    drop(flow);
                    tx.send(ctx.clone()).unwrap();
                    ctx.cancelled().await;
                    return;
                }
                if destination.port() == 53 {
                    flow.send(packet).await.unwrap();
                    return;
                }
                tx.send(ctx).unwrap();
                assert_eq!(flow.recv().await, None);
                flow.send(packet).await.unwrap();
            })
        }
    }

    #[tokio::test]
    async fn udp_replacement_cancels_the_old_handler_and_preserves_new_queued_replies() {
        let root = Context::background();
        let server = Graceful::new(&root);
        let (tx, mut started) = mpsc::unbounded_channel();
        let client = client_with_handler(&server, &root, Arc::new(ReplyOnce(tx))).await;
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let mut udp = client
            .dial_udp(&root, &addr)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        udp.send(Bytes::from_static(b"retire")).await.unwrap();
        let old = tokio::time::timeout(Duration::from_secs(3), started.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!old.is_cancelled());
        for packet in [b"first".as_slice(), b"second"] {
            udp.send(Bytes::from_static(packet)).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(3), udp.recv())
                .await
                .unwrap();
            assert_eq!(reply.as_deref(), Some(packet));
            assert!(old.is_cancelled());
        }
        assert_eq!(
            server.drain(Some(Duration::from_secs(3))).await,
            ShutdownOutcome::Drained
        );
        drop(udp);
        client.begin_drain();
        root.wait().await;
    }

    #[tokio::test]
    async fn udp_drain_finishes_the_accepted_packet_before_closing_quic() {
        let root = Context::background();
        let server = Graceful::new(&root);
        let (tx, mut started) = mpsc::unbounded_channel();
        let client = client_with_handler(&server, &root, Arc::new(ReplyOnce(tx))).await;
        let addr: SocketAddr = "127.0.0.1:54".parse().unwrap();
        let mut udp = client
            .dial_udp(&root, &addr)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        let packet = Bytes::from_static(b"pending");
        udp.send(packet.clone()).await.unwrap();
        let ctx = tokio::time::timeout(Duration::from_secs(3), started.recv())
            .await
            .unwrap()
            .unwrap();
        server.begin_drain();
        let reply = tokio::time::timeout(Duration::from_secs(3), udp.recv())
            .await
            .unwrap();
        assert_eq!(reply, Some(packet));
        assert_eq!(
            server.drain(Some(Duration::from_secs(3))).await,
            ShutdownOutcome::Drained
        );
        assert!(ctx.is_cancelled());
        drop(udp);
        client.begin_drain();
        root.wait().await;
    }

    #[tokio::test]
    async fn aborting_the_client_closes_a_stream_retained_by_an_independent_caller() {
        let caller = Context::background();
        let server = Graceful::new(&caller);
        let (owner, abort) = Context::root();
        let (client, mut stream, _) = connected_client(&server, &owner, &caller).await;
        client.reset_pools();
        stream.write_u8(42).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b't');
        abort.cancel();
        owner.wait().await;
        assert_eq!(
            stream.write_u8(43).await.unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionAborted
        );
        server.abort().await;
    }

    #[tokio::test]
    async fn aborting_the_client_revokes_retained_udp_halves_after_reset() {
        let caller = Context::background();
        let server = Graceful::new(&caller);
        let (owner, abort) = Context::root();
        let client = client_with_handler(&server, &owner, Arc::new(EchoHandler)).await;
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let udp = client
            .dial_udp(&caller, &addr)
            .await
            .unwrap()
            .into_datapath(&caller)
            .await
            .unwrap();
        let (tx, mut rx) = udp.split();
        client.reset_pools();
        client.begin_drain();
        tx.send(Bytes::from_static(b"live")).await.unwrap();
        assert_eq!(rx.recv().await.unwrap(), b"udp:127.0.0.1:53:live"[..]);

        abort.cancel();
        let sent = tx.try_send(Bytes::from_static(b"late"));
        owner.wait().await;
        assert_eq!(sent, Err(queue::Error::Closed));
        assert!(tx.is_closed());
        assert!(rx.recv().await.is_none());
        server.abort().await;
    }

    #[tokio::test]
    async fn an_empty_stream_cannot_delay_connector_drop_without_drain() {
        let caller = Context::background();
        let server = Graceful::new(&caller);
        let owner = Context::background();
        let (client, stream, carrier) = connected_client(&server, &owner, &caller).await;
        carrier.drop_replies.store(true, Ordering::Relaxed);
        tokio::time::pause();
        drop(stream);
        let now = Instant::now();
        drop(client);
        owner.wait().await;
        assert_eq!(now.elapsed(), Duration::ZERO);
        server.abort().await;
    }

    #[tokio::test]
    async fn hysteria2_tcp_and_fragmented_udp_with_and_without_salamander_and_drain() {
        for obfs in [None, Some("salamander-secret".to_owned())] {
            let (cert_pem, key_pem) = test_cert_pair();
            let root = Context::background();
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
            .expect("dial_tcp timed out")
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
            .expect("dial_udp timed out")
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
        let root = Context::background();
        let srv_graceful = Graceful::new(&root);

        let srv_cfg = Hysteria2ServerConfig::new("hy2-v6", cert_pem.clone(), key_pem);
        let addr = listen("[::1]:0", srv_cfg, &srv_graceful).await;

        // Controllable UDP carrier that can forcibly close its current flow to simulate
        // a server restart or network switch.
        struct KillableUdpCarrier {
            kills: parking_lot::Mutex<Vec<plumbd_core::CancelHandle>>,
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
                    let (flow_ctx, flow_cancel) = ctx.child();
                    self.kills.lock().push(flow_cancel);
                    bridge_udp_socket(&flow_ctx, remote, None).await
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
        raw_cfg.transport_config(crate::quinn_transport_config(256, 32 * 1024 * 1024));
        // Endpoint::client requests dual-stack mode, which Windows rejects on ::1.
        let mut raw_ep = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std::net::UdpSocket::bind((addr.ip(), 0)).unwrap(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        raw_ep.set_default_client_config(raw_cfg);
        let raw_conn = raw_ep.connect(addr, "hy2.test").unwrap().await.unwrap();
        let (mut stall_send, _stall_recv) = raw_conn.open_bi().await.unwrap();
        stall_send.write_all(&[0x01]).await.unwrap();

        // A stalled HEADERS frame must not delay the pre-auth refusal of a
        // following proxy request, even with a non-minimal 0x401 varint.
        let (mut proxy, mut response) = raw_conn.open_bi().await.unwrap();
        proxy.write_all(&[0x80, 0x00, 0x04, 0x01]).await.unwrap();
        let refusal = tokio::time::timeout(Duration::from_secs(2), response.read(&mut [0]))
            .await
            .unwrap();
        assert_eq!(refusal, Err(quinn::ReadError::Reset(0x107u32.into())));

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

    #[derive(Clone)]
    struct TrackingUdpCarrier {
        resource: Context,
        opened: Arc<Notify>,
        closed: Arc<Notify>,
        drop_replies: Arc<AtomicBool>,
    }

    impl TrackingUdpCarrier {
        fn new() -> Self {
            Self {
                resource: Context::background(),
                opened: Arc::default(),
                closed: Arc::default(),
                drop_replies: Arc::default(),
            }
        }
    }

    impl UdpDialer<SocketAddr> for TrackingUdpCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &remote: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move {
                let lease = ConnLease::new(&self.resource)?;
                let conn = ctx
                    .run(bridge_udp_socket(lease.ctx(), remote, Some(self.clone())))
                    .await??;
                self.opened.notify_one();
                Ok(conn.with_lease(lease))
            })
        }
    }

    #[tokio::test]
    async fn peer_close_releases_the_carrier_even_with_a_retained_stream() {
        let root = Context::background();
        let server = Graceful::new(&root);
        let (client, mut stream, carrier) = connected_client(&server, &root, &root).await;
        let sibling = ConnLease::new(&carrier.resource).unwrap();
        client.reset_pools();
        server.abort().await;
        tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        tokio::time::timeout(Duration::from_secs(3), carrier.closed.notified())
            .await
            .expect("a dead session cannot use its carrier");
        assert!(!sibling.is_cancelled());
        drop(stream);
        client.begin_drain();
        root.wait().await;
    }

    #[tokio::test]
    async fn cancelled_dial_waiter_still_retires_idle_session() {
        let root = Context::background();
        let srv_graceful = Graceful::new(&root);
        let carrier = TrackingUdpCarrier::new();
        let client_graceful = Graceful::new(&root);
        let mut client_cfg = client_config(&srv_graceful, Arc::new(EchoHandler)).await;
        client_cfg.idle_session_timeout = Duration::from_millis(80);
        let client = Arc::new(
            Hysteria2Connector::new(client_cfg, carrier.clone(), client_graceful.work().clone())
                .unwrap(),
        );

        let (dial_ctx, dial_cancel) = root.child();
        let c = Arc::clone(&client);
        let waiter = tokio::spawn(async move {
            let target_ip: SocketAddr = "127.0.0.1:80".parse().unwrap();
            let mut conn = c.dial_tcp(&dial_ctx, &target_ip).await?;
            conn.establish(&dial_ctx).await
        });

        // Cancel the sole dial waiter as soon as the background dial opens the carrier.
        tokio::time::timeout(Duration::from_secs(2), carrier.opened.notified())
            .await
            .unwrap();
        dial_cancel.cancel_with(CancelCause::Cancelled);
        let res = waiter.await.unwrap();
        assert!(res.is_err());

        // Even if cancellation races successful authentication, no carrier may leak.
        tokio::time::timeout(Duration::from_secs(2), carrier.closed.notified())
            .await
            .expect("abandoned session must retire");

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
