//! Hysteria 2 QUIC/HTTP3 server (`server` feature) per `docs/conformance/hysteria2.md`.

use crate::{
    DEFAULT_UDP_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT, Hysteria2Error, Result,
    http3::{DemuxConnection, DemuxStream},
    quinn_transport_config,
    salamander::{NativeUdpSocket, SalamanderSocket},
    tls13_server_config, validate_obfs_password, validate_password,
    wire::{
        UdpReassembler, decode_udp_fragment, encode_tcp_response, fragment_udp_datagram,
        random_padding, read_tcp_request_body,
    },
};
use ahash::AHashMap;
use bytes::Bytes;
use plumbd_core::{
    BoxStream, CancelCause, CancelHandle, Context, CoreError, Endpoint, ExpiringTable, Graceful,
    UdpFlow, queue,
};
use plumbd_proto::{InboundHandler, with_handshake_timeout};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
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
const TCP_ADMISSION_BUFFER: usize = 256;
const MAX_SERVER_UDP_ASSOCIATIONS: usize = 4096;
const MIN_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct Hysteria2ServerConfig {
    pub password: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub obfs_password: Option<String>,
    pub udp_idle_timeout: Duration,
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

struct ServerUdpAssoc {
    flows: AHashMap<Endpoint, ServerUdpFlow>,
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

/// Bind and spawn a Hysteria 2 QUIC/HTTP3 server on `listen`.
pub async fn spawn(
    listen: SocketAddr,
    config: Hysteria2ServerConfig,
    graceful: Graceful,
    handler: Arc<dyn InboundHandler>,
) -> Result<SocketAddr> {
    validate_password(&config.password)?;
    validate_obfs_password(config.obfs_password.as_deref())?;
    if config.udp_idle_timeout.is_zero() {
        return Err(Hysteria2Error::InvalidConfig(
            "Hysteria 2 server udp_idle_timeout must be positive".into(),
        ));
    }

    let tls_cfg = tls13_server_config(&config.cert_pem, &config.key_pem)?;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls_cfg))
        .map_err(|err| Hysteria2Error::InvalidConfig(format!("Hysteria 2 server TLS: {err}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(quinn_transport_config());

    let endpoint = if let Some(obfs_pwd) = &config.obfs_password {
        // Salamander requires non-GRO single-packet recv/send.
        let tokio_udp = tokio::net::UdpSocket::bind(listen).await?;
        let native = NativeUdpSocket::new(tokio_udp)?;
        let obfs = Arc::new(SalamanderSocket::wrap(native, obfs_pwd));
        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            obfs,
            Arc::new(quinn::TokioRuntime),
        )?
    } else {
        let std_udp = std::net::UdpSocket::bind(listen)?;
        std_udp.set_nonblocking(true)?;
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )?
    };

    let bound_addr = endpoint.local_addr()?;
    let admission = graceful.admission().clone();
    let work = graceful.work().clone();
    let password: Arc<str> = Arc::from(config.password);
    let udp_idle_timeout = config.udp_idle_timeout.max(MIN_UDP_IDLE_TIMEOUT);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));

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

                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };

                let (conn_ctx, conn_cancel) = work.child();
                let task_ctx = conn_ctx.clone();
                let admission = admission.clone();
                let password = password.clone();
                let handler = handler.clone();
                let conn_endpoint = endpoint.clone();
                let _ = conn_ctx.spawn(async move {
                    let _endpoint = conn_endpoint;
                    let _permit = permit;
                    let _cancel_on_drop = conn_cancel.cancel_on_drop(CancelCause::Cancelled);
                    let Ok(connection) =
                        with_handshake_timeout(&admission, HANDSHAKE_TIMEOUT, async {
                            incoming.await.map_err(|err| {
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
                        password,
                        udp_idle_timeout,
                        handler,
                    )
                    .await;
                });
            }
        })
        .map_err(|_| Hysteria2Error::Core(CoreError::Closed))?;

    Ok(bound_addr)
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

    let Ok(mut h3_server) = h3::server::builder()
        .max_field_section_size(16_384)
        .build(demux)
        .await
    else {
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
                let Ok(resp) = encode_tcp_response(0, "") else {
                    return;
                };
                if stream.write_all(&resp).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                h.handle_tcp(&s_ctx, peer, destination, Box::pin(stream) as BoxStream)
                    .await;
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
    let auth_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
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
        let Ok((req, mut stream)) = resolver.resolve_request().await else {
            continue;
        };

        let is_auth_req = req.method() == http::Method::POST
            && req.uri().host() == Some("hysteria")
            && req.uri().path() == "/auth";
        let supplied = req
            .headers()
            .get("Hysteria-Auth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let auth_ok = is_auth_req && bool::from(supplied.as_bytes().ct_eq(password.as_bytes()));

        if auth_ok {
            authenticated.store(true, Ordering::Release);
            if let Ok(resp) = http::Response::builder()
                .status(233)
                .header("Hysteria-UDP", "true")
                .header("Hysteria-CC-RX", "auto")
                .header("Hysteria-Padding", random_padding())
                .body(())
            {
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
            }
        } else {
            // Masquerade as an ordinary web server on wrong password or path.
            if let Ok(resp) = http::Response::builder()
                .status(404)
                .header("content-length", "0")
                .body(())
            {
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
            }
        }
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
    let mut associations = ExpiringTable::<u32, ServerUdpAssoc>::new();
    let (event_tx, mut event_rx) = mpsc::channel::<UdpServerEvent>(256);
    let reply_packet_id = AtomicU16::new(0);
    let mut next_gen: u64 = 0;

    loop {
        let next_expiry = associations.next_expiry();
        let sleep_expiry = async {
            match next_expiry {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;
            _ = conn_ctx.cancelled() => {
                for (_, assoc) in associations.drain_all() {
                    for (_, f) in assoc.flows {
                        f.cancel.cancel_with(CancelCause::Aborted);
                    }
                }
                break;
            }
            _ = admission.cancelled() => {
                for (_, assoc) in associations.drain_all() {
                    for (_, f) in assoc.flows {
                        f.cancel.cancel_with(CancelCause::Draining);
                    }
                }
                break;
            }
            () = sleep_expiry => {
                for (_, assoc) in associations.evict_expired(Instant::now()) {
                    for (_, f) in assoc.flows {
                        f.cancel.cancel_with(CancelCause::DeadlineExceeded);
                    }
                }
            }
            Some(ev) = event_rx.recv() => {
                match ev {
                    UdpServerEvent::Reply { session_id, source, payload } => {
                        let now = Instant::now();
                        if associations.get_and_touch(&session_id, now + idle_timeout).is_some()
                            && let Some(max_dgram) = connection.max_datagram_size()
                        {
                            let pid = reply_packet_id.fetch_add(1, Ordering::Relaxed);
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
                        if let Some(assoc) = associations.get_mut(&session_id)
                            && let Some(flow) = assoc.flows.get(&destination)
                            && flow.generation == generation
                        {
                            assoc.flows.remove(&destination);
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
                if associations.get_and_touch(&sid, now + idle_timeout).is_none() {
                    if associations.len() >= MAX_SERVER_UDP_ASSOCIATIONS {
                        for (_, expired) in associations.evict_expired(now) {
                            for (_, f) in expired.flows {
                                f.cancel.cancel_with(CancelCause::DeadlineExceeded);
                            }
                        }
                        if associations.len() >= MAX_SERVER_UDP_ASSOCIATIONS {
                            continue;
                        }
                    }
                    associations.insert(
                        sid,
                        ServerUdpAssoc {
                            flows: AHashMap::new(),
                        },
                        now + idle_timeout,
                    );
                }

                let Some(assoc) = associations.get_mut(&sid) else {
                    continue;
                };
                if let Some(existing) = assoc.flows.get(&dest) {
                    if existing.tx.try_send(payload.clone()).is_ok() || !existing.tx.is_closed() {
                        continue;
                    }
                    assoc.flows.remove(&dest);
                }

                next_gen = next_gen.wrapping_add(1);
                let gen_id = next_gen;
                let (flow_ctx, flow_cancel) = conn_ctx.child();
                let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                let (reply_tx, mut reply_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                let _ = in_tx.try_send(payload);
                assoc.flows.insert(
                    dest.clone(),
                    ServerUdpFlow {
                        generation: gen_id,
                        tx: in_tx,
                        cancel: flow_cancel.clone(),
                    },
                );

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
                        .handle_udp(&session_parent, peer, dest.clone(), udp_flow)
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
mod tests {
    use super::*;
    use crate::{Hysteria2ClientConfig, Hysteria2Connector};
    use plumbd_core::{BoxFuture, Connector, ShutdownOutcome};
    use tokio::io::AsyncReadExt;

    struct DirectUdpCarrier;
    impl Connector for DirectUdpCarrier {
        fn connect_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _target: &'a Endpoint,
        ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
            Box::pin(async { Err(CoreError::Unsupported("tcp unused")) })
        }
        fn connect_udp_flow<'a>(
            &'a self,
            ctx: &'a Context,
            target: &'a Endpoint,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpFlow>> {
            let Endpoint::Ip(addr) = *target else {
                panic!("expected IP endpoint");
            };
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
                Ok(app)
            })
        }
    }

    struct EchoHandler;
    impl InboundHandler for EchoHandler {
        fn handle_tcp(
            &self,
            _ctx: &Context,
            _source: SocketAddr,
            destination: Endpoint,
            mut stream: BoxStream,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async move {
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
            _source: SocketAddr,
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
            let addr = spawn(
                "127.0.0.1:0".parse().unwrap(),
                srv_cfg,
                srv_graceful.clone(),
                Arc::new(EchoHandler),
            )
            .await
            .unwrap();

            let client_graceful = Graceful::new(&root);
            let mut client_cfg = Hysteria2ClientConfig::new(Endpoint::Ip(addr), "hy2-pass");
            client_cfg.server_name = Some("hy2.test".into());
            client_cfg.ca_pem = Some(cert_pem.clone());
            client_cfg.obfs_password = obfs.clone();
            let client = Hysteria2Connector::new(
                client_cfg,
                Arc::new(DirectUdpCarrier),
                client_graceful.work().clone(),
            )
            .unwrap();

            // 1. TCP stream over QUIC bidi 0x401.
            let mut tcp = tokio::time::timeout(
                Duration::from_secs(3),
                client.connect_tcp(
                    &root,
                    &Endpoint::Domain {
                        host: "example.org".into(),
                        port: 443,
                    },
                ),
            )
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

            // 2. Fragmented UDP datagram (3500 bytes > QUIC baseline MTU -> multiple fragments).
            let mut udp = tokio::time::timeout(
                Duration::from_secs(3),
                client.connect_udp_flow(
                    &root,
                    &Endpoint::Domain {
                        host: "dns.example".into(),
                        port: 53,
                    },
                ),
            )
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
            let mut bad_cfg = Hysteria2ClientConfig::new(Endpoint::Ip(addr), "wrong-pass");
            bad_cfg.server_name = Some("hy2.test".into());
            bad_cfg.ca_pem = Some(cert_pem);
            bad_cfg.obfs_password = obfs;
            let bad_client =
                Hysteria2Connector::new(bad_cfg, Arc::new(DirectUdpCarrier), root.clone()).unwrap();
            assert!(
                tokio::time::timeout(
                    Duration::from_secs(3),
                    bad_client.connect_tcp(&root, &Endpoint::Ip("127.0.0.1:80".parse().unwrap())),
                )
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
}
