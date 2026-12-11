//! Shadowsocks 2022 server (TCP + UDP listener) gated behind the `inbound` feature.

use crate::{
    CipherMethod, HANDSHAKE_TIMEOUT, RawKey, Result, Ss2022Error,
    crypto::user_key_hash,
    tcp::Ss2022TcpStream,
    udp::{decode_client_udp_packet, encode_server_udp_packet},
    window::{PACKET_LIMIT, PacketWindowFilter, salt::SaltFilter},
};
use ahash::AHashMap;
use bytes::Bytes;
use plumbd_core::{
    BoxStream, CancelCause, CancelHandle, CoreError, Endpoint, ExpiringTable, Graceful,
    InboundHandler, ScopedStream, UdpFlow, queue,
};
use plumbd_proto::{
    HandshakeLimiter, MAX_IDLE_TIMEOUT, is_transient_udp_recv_error, with_handshake_timeout,
};
use rand::RngExt;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    time::Instant,
};

const MAX_CONCURRENT_HANDSHAKES: usize = 1024;
const MAX_HANDSHAKES_PER_IP: usize = 64;
const MAX_UDP_ASSOCIATIONS: usize = 4096;
const MAX_FLOWS_PER_ASSOCIATION: usize = 256;
const MIN_REPLAY_RETENTION: Duration = Duration::from_secs(60);
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Named user PSK entry for SIP023 multi-user EIH mode.
#[derive(Clone)]
pub struct UserPsk {
    pub name: String,
    pub password: String,
}

impl std::fmt::Debug for UserPsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserPsk")
            .field("name", &self.name)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Configuration for a Shadowsocks 2022 server listener.
#[derive(Clone)]
pub struct ServerConfig {
    pub method: CipherMethod,
    /// Server PSK (or `iPSK` when `users` is non-empty for SIP023 multi-user EIH).
    pub password: String,
    /// Optional SIP023 multi-user `uPSK` list (only valid for AES-128-GCM / AES-256-GCM).
    pub users: Vec<UserPsk>,
    pub udp_idle_timeout: Duration,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("method", &self.method)
            .field("password", &"<redacted>")
            .field("users", &self.users)
            .field("udp_idle_timeout", &self.udp_idle_timeout)
            .finish()
    }
}

impl ServerConfig {
    pub fn single_user(method: CipherMethod, password: impl Into<String>) -> Self {
        Self {
            method,
            password: password.into(),
            users: Vec::new(),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
        }
    }
}

pub(crate) struct UserDirectory {
    by_hash: AHashMap<[u8; 16], RawKey>,
}

impl UserDirectory {
    fn build(method: CipherMethod, users: &[UserPsk]) -> Result<Self> {
        if !users.is_empty() && !method.supports_eih() {
            return Err(Ss2022Error::InvalidConfig(format!(
                "{} does not support multi-user EIH",
                method.as_str()
            )));
        }
        let mut by_hash = AHashMap::with_capacity(users.len());
        for user in users {
            let key = RawKey::from_base64(method, &user.password)?;
            let hash = user_key_hash(&key);
            if by_hash.insert(hash, key).is_some() {
                return Err(Ss2022Error::InvalidConfig(format!(
                    "duplicate user PSK hash for '{}'",
                    user.name
                )));
            }
        }
        Ok(Self { by_hash })
    }

    pub(crate) fn is_multi_user(&self) -> bool {
        !self.by_hash.is_empty()
    }

    pub(crate) fn lookup_by_hash(&self, hash: &[u8; 16]) -> Option<&RawKey> {
        self.by_hash.get(hash)
    }
}

/// Composite UDP association key isolating users in SIP023 multi-user EIH mode
/// even if two users pick the same `client_session_id`.
type AssocKey = (Option<[u8; 16]>, u64);

struct UdpAssociation {
    peer: SocketAddr,
    session_key: RawKey,
    server_session_id: u64,
    next_reply_packet_id: u64,
    replay_filter: PacketWindowFilter,
    /// Active per-destination app flows for this client session.
    flows: AHashMap<Endpoint, ActiveDestFlow>,
}

struct ActiveDestFlow {
    generation: u64,
    tx: queue::Sender<Bytes>,
    cancel: CancelHandle,
}

enum UdpEvent {
    Reply {
        assoc_key: AssocKey,
        source: Endpoint,
        payload: Bytes,
    },
    FlowFinished {
        assoc_key: AssocKey,
        destination: Endpoint,
        generation: u64,
    },
}

/// Bind and spawn a Shadowsocks 2022 TCP + UDP server on `listen`.
pub async fn spawn(
    listen: SocketAddr,
    config: ServerConfig,
    graceful: Graceful,
    handler: Arc<dyn InboundHandler>,
) -> Result<SocketAddr> {
    if config.udp_idle_timeout.is_zero() {
        return Err(Ss2022Error::InvalidConfig(
            "Shadowsocks 2022 UDP idle timeout must be positive".into(),
        ));
    }
    let method = config.method;
    let outer_psk = Arc::new(RawKey::from_base64(method, &config.password)?);
    let users = Arc::new(UserDirectory::build(method, &config.users)?);
    let salt_filter = Arc::new(SaltFilter::new());

    let tcp_listener = TcpListener::bind(listen).await?;
    let bound_addr = tcp_listener.local_addr()?;
    let udp_socket = Arc::new(UdpSocket::bind(bound_addr).await?);

    // TCP accept loop
    {
        let admission = graceful.admission().clone();
        let work = graceful.work().clone();
        let handler = handler.clone();
        let outer_psk = outer_psk.clone();
        let users = users.clone();
        let limiter = HandshakeLimiter::new(MAX_CONCURRENT_HANDSHAKES, MAX_HANDSHAKES_PER_IP);

        work.clone()
            .spawn_unaborted(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = admission.cancelled() => break,
                        res = tcp_listener.accept() => res,
                    };
                    let (tcp, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "SS2022 TCP accept failed");
                            continue;
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let Some(permit) = limiter.try_acquire(peer.ip()) else {
                        continue;
                    };
                    let (session_ctx, session_cancel) = work.child();
                    let task_ctx = session_ctx.clone();
                    let admission = admission.clone();
                    let handler = handler.clone();
                    let outer_psk = outer_psk.clone();
                    let users = users.clone();
                    let salt_filter = salt_filter.clone();

                    let _ = session_ctx.spawn(async move {
                        let _cancel_on_drop = session_cancel.cancel_on_drop(CancelCause::Cancelled);
                        let Ok(scoped) = ScopedStream::new(&task_ctx, tcp) else {
                            return;
                        };
                        let handshake =
                            with_handshake_timeout(&admission, HANDSHAKE_TIMEOUT, async {
                                Ss2022TcpStream::accept_server(
                                    Box::pin(scoped) as BoxStream,
                                    method,
                                    &outer_psk,
                                    &users,
                                    &salt_filter,
                                )
                                .await
                                .map_err(|err| plumbd_proto::ProtoError::Core(CoreError::from(err)))
                            })
                            .await;
                        drop(permit);
                        let Ok(accepted) = handshake else {
                            return;
                        };
                        handler
                            .handle_tcp(
                                &task_ctx,
                                plumbd_core::IncomingTcp::accepted(
                                    peer,
                                    accepted.destination,
                                    Box::pin(accepted.stream),
                                ),
                            )
                            .await;
                    });
                }
            })
            .map_err(|_| Ss2022Error::Core(CoreError::Closed))?;
    }

    // UDP ingress loop
    {
        let admission = graceful.admission().clone();
        let work = graceful.work().clone();
        let retention = config
            .udp_idle_timeout
            .clamp(MIN_REPLAY_RETENTION, MAX_IDLE_TIMEOUT);

        work.clone()
            .spawn_unaborted(async move {
                let mut associations = ExpiringTable::<AssocKey, UdpAssociation>::new();
                let (event_tx, mut event_rx) = mpsc::channel::<UdpEvent>(256);
                let mut next_gen: u64 = 0;
                let mut recv_buf = vec![0u8; 65_536];

                loop {
                    if work.is_cancelled() || admission.is_cancelled() {
                        let cause = if work.is_cancelled() {
                            CancelCause::Aborted
                        } else {
                            CancelCause::Draining
                        };
                        for (_, assoc) in associations.drain_all() {
                            for (_, flow) in assoc.flows {
                                flow.cancel.cancel_with(cause.clone());
                            }
                        }
                        break;
                    }

                    let next_expiry = associations.next_expiry();
                    let sleep_expiry = async {
                        match next_expiry {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => std::future::pending().await,
                        }
                    };

                    tokio::select! {
                        _ = work.cancelled() => {
                            for (_, assoc) in associations.drain_all() {
                                for (_, flow) in assoc.flows {
                                    flow.cancel.cancel_with(CancelCause::Aborted);
                                }
                            }
                            break;
                        }
                        _ = admission.cancelled() => {
                            for (_, assoc) in associations.drain_all() {
                                for (_, flow) in assoc.flows {
                                    flow.cancel.cancel_with(CancelCause::Draining);
                                }
                            }
                            break;
                        }
                        () = sleep_expiry => {
                            for (_, assoc) in associations.evict_expired(Instant::now()) {
                                for (_, flow) in assoc.flows {
                                    flow.cancel.cancel_with(CancelCause::DeadlineExceeded);
                                }
                            }
                        }
                        Some(ev) = event_rx.recv() => {
                            match ev {
                                UdpEvent::Reply {
                                    assoc_key,
                                    source,
                                    payload,
                                } => {
                                    let now = Instant::now();
                                    let mut exhaust = false;
                                    if let Some(assoc) =
                                        associations.get_and_touch(&assoc_key, now + retention)
                                    {
                                        if assoc.next_reply_packet_id >= PACKET_LIMIT {
                                            exhaust = true;
                                        } else {
                                            let pkt_id = assoc.next_reply_packet_id;
                                            assoc.next_reply_packet_id = pkt_id.saturating_add(1);
                                            if let Ok(wire) = encode_server_udp_packet(
                                                method,
                                                &assoc.session_key,
                                                assoc.server_session_id,
                                                pkt_id,
                                                assoc_key.1,
                                                &source,
                                                &payload,
                                            ) {
                                                let _ = udp_socket.try_send_to(&wire, assoc.peer);
                                            }
                                        }
                                    }
                                    if exhaust
                                        && let Some(assoc) = associations.remove(&assoc_key)
                                    {
                                        for (_, flow) in assoc.flows {
                                            flow.cancel.cancel_with(CancelCause::Cancelled);
                                        }
                                    }
                                }
                                UdpEvent::FlowFinished {
                                    assoc_key,
                                    destination,
                                    generation,
                                } => {
                                    if let Some(assoc) = associations.get_mut(&assoc_key)
                                        && let Some(flow) = assoc.flows.get(&destination)
                                        && flow.generation == generation
                                    {
                                        assoc.flows.remove(&destination);
                                    }
                                }
                            }
                        }
                        recv = udp_socket.recv_from(&mut recv_buf) => {
                            let (n, peer) = match recv {
                                Ok(pair) => pair,
                                Err(err) if is_transient_udp_recv_error(&err) => continue,
                                Err(err) => {
                                    tracing::debug!(%err, "SS2022 UDP recv failed");
                                    continue;
                                }
                            };
                            let Ok(decoded) =
                                decode_client_udp_packet(method, &outer_psk, &users, &recv_buf[..n])
                            else {
                                continue;
                            };

                            let now = Instant::now();
                            let user_tag = if users.is_multi_user() {
                                Some(user_key_hash(&decoded.session_key))
                            } else {
                                None
                            };
                            let assoc_key: AssocKey = (user_tag, decoded.client_session_id);
                            if associations.get_and_touch(&assoc_key, now + retention).is_none() {
                                if associations.len() >= MAX_UDP_ASSOCIATIONS {
                                    for (_, expired) in associations.evict_expired(now) {
                                        for (_, flow) in expired.flows {
                                            flow.cancel.cancel_with(CancelCause::DeadlineExceeded);
                                        }
                                    }
                                    if associations.len() >= MAX_UDP_ASSOCIATIONS {
                                        continue;
                                    }
                                }
                                associations.insert(
                                    assoc_key,
                                    UdpAssociation {
                                        peer,
                                        session_key: decoded.session_key.clone(),
                                        server_session_id: rand::rng().random(),
                                        next_reply_packet_id: 1,
                                        replay_filter: PacketWindowFilter::new(),
                                        flows: AHashMap::new(),
                                    },
                                    now + retention,
                                );
                            }

                            let Some(assoc) = associations.get_mut(&assoc_key) else {
                                continue;
                            };
                            if !bool::from(
                                assoc
                                    .session_key
                                    .as_bytes()
                                    .ct_eq(decoded.session_key.as_bytes()),
                            ) {
                                continue;
                            }
                            if !assoc.replay_filter.check_and_record(decoded.packet_id) {
                                continue;
                            }
                            // Authenticated packets permit client source-address migration.
                            assoc.peer = peer;

                            let dest = decoded.destination;
                            if let Some(existing) = assoc.flows.get(&dest) {
                                if existing.tx.try_send(decoded.payload.clone()).is_ok()
                                    || !existing.tx.is_closed()
                                {
                                    continue;
                                }
                                assoc.flows.remove(&dest);
                            }
                            if assoc.flows.len() >= MAX_FLOWS_PER_ASSOCIATION {
                                assoc.flows.retain(|_, f| !f.tx.is_closed());
                                if assoc.flows.len() >= MAX_FLOWS_PER_ASSOCIATION {
                                    continue;
                                }
                            }

                            next_gen = next_gen.wrapping_add(1);
                            let gen_id = next_gen;
                            let (flow_ctx, flow_cancel) = work.child();
                            let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                            let (reply_tx, mut reply_rx) =
                                queue::channel(queue::INITIAL_BYTES, Bytes::len);
                            let _ = in_tx.try_send(decoded.payload);

                            assoc.flows.insert(
                                dest.clone(),
                                ActiveDestFlow {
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
                                        .send(UdpEvent::Reply {
                                            assoc_key,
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
                                let _cancel_on_drop =
                                    flow_cancel.cancel_on_drop(CancelCause::Cancelled);
                                handler
                                    .handle_udp(&session_parent, peer, dest.clone(), udp_flow)
                                    .await;
                                let _ = finish_events
                                    .send(UdpEvent::FlowFinished {
                                        assoc_key,
                                        destination: dest,
                                        generation: gen_id,
                                    })
                                    .await;
                            });
                        }
                    }
                }
            })
            .map_err(|_| Ss2022Error::Core(CoreError::Closed))?;
    }

    Ok(bound_addr)
}

#[cfg(test)]
#[cfg(feature = "outbound")]
mod tests {
    use super::*;
    use crate::Ss2022Connector;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use plumbd_core::{
        BoxFuture, ConnMeta, Context, DomainEndpoint, ShutdownOutcome, TcpConn, TcpDialer, UdpConn,
        UdpDialer,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Copy)]
    struct DirectCarrier;
    impl TcpDialer<SocketAddr> for DirectCarrier {
        fn dial_tcp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(addr).await?;
                Ok(TcpConn::established(
                    Box::pin(ScopedStream::new(ctx, s)?) as BoxStream,
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    impl UdpDialer<SocketAddr> for DirectCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move {
                let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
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

    fn random_key_b64(method: CipherMethod) -> String {
        let mut raw = vec![0u8; method.key_len()];
        rand::rng().fill(&mut raw[..]);
        BASE64.encode(raw)
    }

    #[tokio::test]
    async fn all_three_ciphers_tcp_and_udp_round_trip_and_drain() {
        for method in [
            CipherMethod::Aes128Gcm,
            CipherMethod::Aes256Gcm,
            CipherMethod::ChaCha20Poly1305,
        ] {
            let (root, _cancel) = Context::root();
            let graceful = Graceful::new(&root);
            let psk = random_key_b64(method);
            let addr = spawn(
                "127.0.0.1:0".parse().unwrap(),
                ServerConfig::single_user(method, psk.clone()),
                graceful.clone(),
                Arc::new(EchoHandler),
            )
            .await
            .unwrap();

            let client = Ss2022Connector::new(addr, method, &psk, DirectCarrier).unwrap();

            // 1. TCP stream across multi-chunk boundary (> 16 KiB).
            let mut tcp = client
                .dial_tcp(&root, &DomainEndpoint::new("example.com", 443))
                .await
                .unwrap()
                .into_datapath(&root)
                .await
                .unwrap();
            let payload = vec![0x5au8; 20_000];
            tcp.write_all(&payload).await.unwrap();
            tcp.shutdown().await.unwrap();
            let mut resp = Vec::new();
            tcp.read_to_end(&mut resp).await.unwrap();
            assert!(resp.starts_with(b"tcp:example.com:443:"));
            // Re-assemble payload across server echo chunks (each chunk prefixed with tag).
            let total_payload: usize = resp.len()
                - resp
                    .windows(b"tcp:example.com:443:".len())
                    .filter(|w| *w == b"tcp:example.com:443:")
                    .count()
                    * b"tcp:example.com:443:".len();
            assert_eq!(total_payload, payload.len());
            drop(tcp);

            // 2. UDP flow.
            let mut udp = client
                .dial_udp(&root, &DomainEndpoint::new("dns.example", 53))
                .await
                .unwrap()
                .into_datapath(&root)
                .await
                .unwrap();
            udp.send(Bytes::from_static(b"hello-udp")).await.unwrap();
            assert_eq!(
                udp.recv().await.unwrap(),
                b"udp:dns.example:53:hello-udp"[..]
            );
            drop(udp);

            assert_eq!(
                graceful.drain(Some(Duration::from_secs(2))).await,
                ShutdownOutcome::Drained
            );
        }
    }

    #[tokio::test]
    async fn multi_user_eih_and_replay_rejection() {
        let method = CipherMethod::Aes256Gcm;
        let ipsk = random_key_b64(method);
        let upsk = random_key_b64(method);
        let bob_upsk = random_key_b64(method);
        let wrong_upsk = random_key_b64(method);

        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let addr = spawn(
            "127.0.0.1:0".parse().unwrap(),
            ServerConfig {
                method,
                password: ipsk.clone(),
                users: vec![
                    UserPsk {
                        name: "alice".into(),
                        password: upsk.clone(),
                    },
                    UserPsk {
                        name: "bob".into(),
                        password: bob_upsk.clone(),
                    },
                ],
                udp_idle_timeout: Duration::from_secs(30),
            },
            graceful.clone(),
            Arc::new(EchoHandler),
        )
        .await
        .unwrap();

        let good_client =
            Ss2022Connector::new(addr, method, &format!("{ipsk}:{upsk}"), DirectCarrier).unwrap();

        let tcp_target: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let mut tcp = good_client
            .dial_tcp(&root, &tcp_target)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        tcp.write_all(b"eih-tcp").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut out = Vec::new();
        tcp.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"tcp:127.0.0.1:80:eih-tcp");

        let udp_target: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let mut udp = good_client
            .dial_udp(&root, &udp_target)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        udp.send(Bytes::from_static(b"eih-udp")).await.unwrap();
        assert_eq!(udp.recv().await.unwrap(), b"udp:127.0.0.1:53:eih-udp"[..]);
        drop(udp);

        // Wrong uPSK fails authentication.
        let bad_client =
            Ss2022Connector::new(addr, method, &format!("{ipsk}:{wrong_upsk}"), DirectCarrier)
                .unwrap();
        let mut bad_tcp = bad_client
            .dial_tcp(&root, &tcp_target)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        let _ = bad_tcp.write_all(b"nope").await;
        let mut buf = [0u8; 32];
        assert!(bad_tcp.read(&mut buf).await.unwrap_or(0) == 0);

        // Replaying the exact same UDP wire packet is dropped by replay filter.
        let keys = crate::KeyChain::parse(method, &format!("{ipsk}:{upsk}")).unwrap();
        let raw_pkt = crate::udp::encode_client_udp_packet(
            method,
            &keys,
            0x1234_5678,
            1,
            &Endpoint::Ip("127.0.0.1:53".parse().unwrap()),
            b"once",
        )
        .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.send_to(&raw_pkt, addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        // Replay exact same packet: server must silently drop it.
        sock.send_to(&raw_pkt, addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sock.recv_from(&mut rbuf))
                .await
                .is_err()
        );

        // User Bob reusing Alice's exact client_session_id with a high packet_id must NOT
        // poison Alice's replay window or hijack Alice's return address.
        let bob_keys = crate::KeyChain::parse(method, &format!("{ipsk}:{bob_upsk}")).unwrap();
        let bob_pkt = crate::udp::encode_client_udp_packet(
            method,
            &bob_keys,
            0x1234_5678,
            10_000,
            &Endpoint::Ip("127.0.0.1:53".parse().unwrap()),
            b"bob",
        )
        .unwrap();
        let bob_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        bob_sock.send_to(&bob_pkt, addr).await.unwrap();
        let (bn, _) = tokio::time::timeout(Duration::from_secs(2), bob_sock.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(bn > 0);

        let alice_pkt2 = crate::udp::encode_client_udp_packet(
            method,
            &keys,
            0x1234_5678,
            2,
            &Endpoint::Ip("127.0.0.1:53".parse().unwrap()),
            b"alice-2",
        )
        .unwrap();
        sock.send_to(&alice_pkt2, addr).await.unwrap();
        let (an, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(an > 0);

        assert_eq!(
            graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
    }

    #[test]
    fn server_config_debug_redacts_passwords() {
        let mut cfg = ServerConfig::single_user(CipherMethod::Aes128Gcm, "server-ipsk-secret");
        cfg.users.push(UserPsk {
            name: "alice".into(),
            password: "user-upsk-secret".into(),
        });
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("alice"));
        assert!(!dbg.contains("server-ipsk-secret"));
        assert!(!dbg.contains("user-upsk-secret"));
    }
}
