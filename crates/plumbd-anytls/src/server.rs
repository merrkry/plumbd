//! AnyTLS v2 TLS server (`inbound` feature) per `docs/conformance/anytls.md`.

use crate::{
    HANDSHAKE_TIMEOUT, PaddingScheme, ProtoError, Result,
    frame::{password_hash, verify_auth_preamble},
    session::run_server_session,
};
use plumbd_core::{
    Context, InboundHandler,
    server::{StreamInput, StreamServer},
};
use plumbd_proto::{HandshakeLimiter, tls, with_handshake_timeout};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct AnyTlsServerConfig {
    pub password: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub padding_scheme: PaddingScheme,
}

impl std::fmt::Debug for AnyTlsServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsServerConfig")
            .field("password", &"<redacted>")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .field("padding_scheme", &self.padding_scheme)
            .finish()
    }
}

impl AnyTlsServerConfig {
    pub fn new(password: impl Into<String>, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        Self {
            password: password.into(),
            cert_pem,
            key_pem,
            padding_scheme: PaddingScheme::default(),
        }
    }
}

pub struct Server {
    acceptor: TlsAcceptor,
    expected_hash: [u8; 32],
    scheme: Arc<PaddingScheme>,
    limiter: HandshakeLimiter,
}

impl Server {
    pub fn new(config: AnyTlsServerConfig) -> Result<Self> {
        if config.password.is_empty() {
            return Err(ProtoError::InvalidConfig(
                "AnyTLS server password must not be empty".into(),
            ));
        }
        let tls_cfg = tls::server_config(&config.cert_pem, &config.key_pem, Vec::new())?;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(tls_cfg)),
            expected_hash: password_hash(&config.password),
            scheme: Arc::new(config.padding_scheme),
            limiter: HandshakeLimiter::default(),
        })
    }
}

impl StreamServer for Server {
    async fn serve(
        &self,
        ctx: &Context,
        admission: &Context,
        input: StreamInput,
        handler: Arc<dyn InboundHandler>,
    ) {
        let Some(permit) = self.limiter.try_acquire(input.peer.map(|addr| addr.ip())) else {
            return;
        };
        let authed = with_handshake_timeout(admission, HANDSHAKE_TIMEOUT, async {
            let mut tls_stream = self.acceptor.accept(input.stream).await?;
            verify_auth_preamble(&mut tls_stream, &self.expected_hash).await?;
            Ok(tls_stream)
        })
        .await;
        drop(permit);
        if let Ok(stream) = authed {
            run_server_session(
                admission,
                ctx,
                input.peer,
                stream,
                self.scheme.clone(),
                handler,
            )
            .await;
        }
    }
}

#[cfg(test)]
#[cfg(feature = "outbound")]
mod tests {
    use super::*;
    use crate::{AnyTlsClientConfig, AnyTlsConnector};
    use bytes::Bytes;
    use plumbd_core::ConnectionPool;
    use plumbd_core::{
        BoxFuture, BoxStream, CancelCause, ConnMeta, Context, CoreError, DomainEndpoint, Endpoint,
        ShutdownOutcome, TcpConn, TcpDialer, UdpDialer, UdpFlow,
    };
    use plumbd_core::{Graceful, ScopedIo};
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
                    Box::pin(ScopedIo::new(ctx, s)?) as BoxStream,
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
            _source: Option<SocketAddr>,
            destination: Endpoint,
            mut flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async move {
                while let Some(pkt) = flow.recv().await {
                    let mut out = format!("uot:{destination}:").into_bytes();
                    out.extend_from_slice(&pkt);
                    if flow.send(Bytes::from(out)).await.is_err() {
                        break;
                    }
                }
            })
        }
    }

    fn test_cert_pair() -> (Vec<u8>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["anytls.test".into()]).unwrap();
        (
            cert.cert.pem().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
        )
    }

    struct SingleCarrier(parking_lot::Mutex<Option<tokio::io::DuplexStream>>);

    impl TcpDialer<SocketAddr> for SingleCarrier {
        fn dial_tcp<'a>(
            &'a self,
            _: &'a Context,
            _: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move {
                let io = self.0.lock().take().expect("expected session reuse");
                Ok(TcpConn::established(Box::pin(io), ConnMeta::default()))
            })
        }
    }

    fn echo_client(root: &Context, owner: &Context) -> AnyTlsConnector<SocketAddr, SingleCarrier> {
        let (cert, key) = test_cert_pair();
        let server = Server::new(AnyTlsServerConfig::new("secret", cert.clone(), key)).unwrap();
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let ctx = root.clone();
        root.spawn(async move {
            server
                .serve(
                    &ctx,
                    &ctx,
                    StreamInput::new(Box::pin(peer)),
                    Arc::new(EchoHandler),
                )
                .await;
        })
        .unwrap();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mut config = AnyTlsClientConfig::new(addr, "secret");
        config.server_name = Some("anytls.test".into());
        config.ca_pem = Some(cert);
        AnyTlsConnector::new(
            config,
            SingleCarrier(parking_lot::Mutex::new(Some(client))),
            owner.clone(),
        )
        .unwrap()
    }

    async fn open_echo(conn: TcpConn, ctx: &Context) -> BoxStream {
        let mut stream = conn.into_datapath(ctx).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let expected = b"tcp:127.0.0.1:80:ping";
        let mut reply = vec![0; expected.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, expected);
        stream
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_blocked_pool_reuse_releases_the_session() {
        let (root, _cancel) = Context::root();
        let owner = Graceful::new(&root);
        let client = echo_client(&root, owner.work());
        let target: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let conn = client.dial_tcp(&root, &target).await.unwrap();
        let mut stream = open_echo(conn, &root).await;

        // Fill the writer queue without yielding to the session writer. The
        // next open has to wait on that same queue after checking out the session.
        loop {
            tokio::select! {
                biased;
                result = stream.write_u8(0) => result.unwrap(),
                () = std::future::ready(()) => break,
            }
        }
        drop(stream);
        let next = client.dial_tcp(&root, &target).await.unwrap();
        tokio::select! {
            biased;
            _ = next.into_datapath(&root) => panic!("expected backpressure on session reuse"),
            () = std::future::ready(()) => {}
        }
        client.begin_drain();
        assert_eq!(
            owner.drain(Some(HANDSHAKE_TIMEOUT)).await,
            ShutdownOutcome::Drained
        );
        root.wait().await;
    }

    #[tokio::test(start_paused = true)]
    async fn last_connector_drop_preserves_the_lazy_connection_and_stops_cleanup() {
        let (root, _cancel) = Context::root();
        let owner = Graceful::new(&root);
        let client = echo_client(&root, owner.work());
        let target: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let conn = client.dial_tcp(&root, &target).await.unwrap();
        drop(client);

        let mut stream = open_echo(conn, &root).await;
        stream.shutdown().await.unwrap();
        drop(stream);
        assert_eq!(
            owner.drain(Some(HANDSHAKE_TIMEOUT)).await,
            ShutdownOutcome::Drained
        );
        root.wait().await;
    }

    #[tokio::test(start_paused = true)]
    async fn owner_abort_closes_active_stream_and_rejects_new_work() {
        let (root, _cancel) = Context::root();
        let (owner, abort) = root.child();
        let client = echo_client(&root, &owner);
        let target: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let conn = client.dial_tcp(&root, &target).await.unwrap();
        let mut stream = open_echo(conn, &root).await;

        abort.cancel_with(CancelCause::Aborted);
        owner.wait().await;
        assert!(stream.read_u8().await.is_err());
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert!(matches!(
            client.dial_tcp(&root, &target).await,
            Err(CoreError::Cancelled(CancelCause::Aborted))
        ));
        let config = AnyTlsClientConfig::new(target, "secret");
        assert!(matches!(
            AnyTlsConnector::new(config, DirectCarrier, owner),
            Err(ProtoError::Core(CoreError::Cancelled(CancelCause::Aborted)))
        ));
        drop(stream);
        root.wait().await;
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_connection_cannot_reuse_an_idle_session_after_owner_abort() {
        let (root, _cancel) = Context::root();
        let (owner, abort) = root.child();
        let client = echo_client(&root, &owner);
        let target: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let conn = client.dial_tcp(&root, &target).await.unwrap();
        drop(open_echo(conn, &root).await);
        let lazy = client.dial_tcp(&root, &target).await.unwrap();

        abort.cancel_with(CancelCause::Aborted);
        assert!(matches!(
            lazy.into_datapath(&root).await,
            Err(CoreError::Cancelled(CancelCause::Aborted))
        ));
        root.wait().await;
    }

    #[tokio::test]
    async fn anytls_v2_tcp_uot_padding_update_pool_reuse_and_drain() {
        use plumbd_proto::uot::{SingUotV2, UotExt, UotServer};
        let (cert_pem, key_pem) = test_cert_pair();
        let (root, _root_cancel) = Context::root();
        let srv_graceful = Graceful::new(&root);

        let custom_scheme =
            PaddingScheme::parse(b"stop=4\n0=16-16\n1=64-128\n2=128-256\n3=64-64").unwrap();
        let mut srv_cfg = AnyTlsServerConfig::new("top-secret", cert_pem.clone(), key_pem);
        srv_cfg.padding_scheme = custom_scheme;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        Arc::new(Server::new(srv_cfg).unwrap())
            .accept(
                listener,
                &srv_graceful,
                SingUotV2.wrap(Arc::new(EchoHandler)),
            )
            .unwrap();

        let client_graceful = Graceful::new(&root);
        let mut client_cfg = AnyTlsClientConfig::new(addr, "top-secret");
        client_cfg.server_name = Some("anytls.test".into());
        client_cfg.ca_pem = Some(cert_pem.clone());
        let client =
            AnyTlsConnector::new(client_cfg, DirectCarrier, client_graceful.work().clone())
                .unwrap()
                .with_uot(SingUotV2);

        // 1. First TCP stream triggers auth, Settings, UpdatePaddingScheme, and returns to pool on drop.
        let mut s1 = client
            .dial_tcp(&root, &DomainEndpoint::new("example.com", 443))
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        s1.write_all(b"first").await.unwrap();
        let expected = b"tcp:example.com:443:first";
        let mut r1 = vec![0u8; expected.len()];
        s1.read_exact(&mut r1).await.unwrap();
        assert_eq!(r1, expected);
        s1.shutdown().await.unwrap();
        assert_eq!(s1.read(&mut r1).await.unwrap(), 0);
        drop(s1);

        // 2. UoT v2 UDP flow reuses the pooled session seamlessly.
        let mut udp = client
            .dial_udp(&root, &DomainEndpoint::new("dns.example", 53))
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        udp.send(Bytes::from_static(b"q1")).await.unwrap();
        assert_eq!(udp.recv().await.unwrap(), b"uot:dns.example:53:q1"[..]);
        drop(udp);

        // 3. Wrong password causes server close, which surfaces as an I/O error (not clean EOF).
        let mut bad_cfg = AnyTlsClientConfig::new(addr, "wrong");
        bad_cfg.server_name = Some("anytls.test".into());
        bad_cfg.ca_pem = Some(cert_pem);
        let bad_client = AnyTlsConnector::new(bad_cfg, DirectCarrier, root.clone()).unwrap();
        let target_ip: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let mut bad_s = bad_client
            .dial_tcp(&root, &target_ip)
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        let _ = bad_s.write_all(b"nope").await;
        let mut buf = [0u8; 16];
        assert!(bad_s.read(&mut buf).await.is_err());
        bad_client.begin_drain();

        // 4. Server drains cleanly even while client still holds an idle pooled session.
        assert_eq!(
            srv_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
        client.begin_drain();
        assert_eq!(
            client_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
    }

    #[tokio::test]
    async fn shutdown_before_synack_delivers_request_and_enforces_bidirectional_fin() {
        type ReceivedTx =
            Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<(Vec<u8>, bool)>>>>;

        struct OneWayHandler {
            received_tx: ReceivedTx,
        }

        impl InboundHandler for OneWayHandler {
            fn handle_tcp(
                &self,
                ctx: &Context,
                request: plumbd_core::IncomingTcp,
            ) -> BoxFuture<'static, ()> {
                let ctx = ctx.clone();
                let received_tx = self.received_tx.clone();
                Box::pin(async move {
                    let mut stream = request.into_datapath(&ctx).await.unwrap();
                    let mut req = Vec::new();
                    let _ = stream.read_to_end(&mut req).await;
                    let write_after_fin_err = stream.write_all(b"late-reply").await.is_err();
                    if let Some(tx) = received_tx.lock().await.take() {
                        let _ = tx.send((req, write_after_fin_err));
                    }
                })
            }

            fn handle_udp(
                &self,
                _ctx: &Context,
                _peer: Option<SocketAddr>,
                _dest: Endpoint,
                _flow: UdpFlow,
            ) -> BoxFuture<'static, ()> {
                Box::pin(async {})
            }
        }

        let (root, _cancel) = Context::root();
        let (cert_pem, key_pem) = test_cert_pair();
        let srv_graceful = Graceful::new(&root);
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let handler = Arc::new(OneWayHandler {
            received_tx: Arc::new(tokio::sync::Mutex::new(Some(received_tx))),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        Arc::new(
            Server::new(AnyTlsServerConfig::new(
                "top-secret",
                cert_pem.clone(),
                key_pem,
            ))
            .unwrap(),
        )
        .accept(listener, &srv_graceful, handler)
        .unwrap();

        let client_graceful = Graceful::new(&root);
        let mut client_cfg = AnyTlsClientConfig::new(addr, "top-secret");
        client_cfg.server_name = Some("anytls.test".into());
        client_cfg.ca_pem = Some(cert_pem);
        let client =
            AnyTlsConnector::new(client_cfg, DirectCarrier, client_graceful.work().clone())
                .unwrap();

        // An admitted lazy connection can still open during drain.
        let target_ip: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let conn = client.dial_tcp(&root, &target_ip).await.unwrap();
        client.begin_drain();
        let mut s = conn.into_datapath(&root).await.unwrap();
        // Write and shut down immediately before SYNACK can arrive.
        s.write_all(b"request").await.unwrap();
        s.shutdown().await.unwrap();
        drop(s);

        let (req, write_after_fin_err) = tokio::time::timeout(Duration::from_secs(5), received_rx)
            .await
            .expect("server must receive request even when client shuts down before SYNACK")
            .unwrap();
        assert_eq!(req, b"request");
        assert!(
            write_after_fin_err,
            "server write after client CMD_FIN must fail with bidirectional close"
        );

        assert_eq!(
            srv_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
        assert_eq!(
            client_graceful.drain(Some(Duration::from_secs(2))).await,
            ShutdownOutcome::Drained
        );
    }
}
