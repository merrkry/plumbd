use super::*;
use plumbd_core::{CancelCause, ConnMeta, TcpConn};
use plumbd_ip::{IpCidr, IpSockets, IpStack, Routing};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::mpsc,
};
use ts_bart::{RoutingTable, Table};
use ts_dataplane::{
    async_tokio::{DataPlane, FromUnderlay, Rx, ToUnderlay, Tx},
    overlay_router::{inbound, outbound},
};
use ts_packetfilter::{Filter, PacketInfo, filter::CapIter};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_tunnel::{NodeKeyPair, NodePublicKey, PeerConfig};

struct LocalControl(mpsc::UnboundedSender<(Endpoint, DuplexStream)>);

impl TcpDialer<Endpoint> for LocalControl {
    fn dial_tcp<'a>(
        &'a self,
        _: &'a Context,
        addr: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        let tx = self.0.clone();
        let addr = addr.clone();
        Box::pin(async move {
            Ok(TcpConn::lazy(ConnMeta::default(), move |_, _| {
                Box::pin(async move {
                    let (client, server) = tokio::io::duplex(8192);
                    tx.send((addr, server)).unwrap();
                    Ok((Box::pin(client) as plumbd_core::BoxStream, None))
                })
            }))
        })
    }
}

fn config() -> Config {
    Config {
        identity: generate_identity().unwrap(),
        control_url: Some("http://control.invalid".into()),
        hostname: None,
        auth_key: None,
        tags: vec![],
        ephemeral: false,
    }
}

#[test]
fn config_validates_identity_and_control_url_and_applies_overrides() {
    let mut defaults = config().into_runtime().unwrap().control_config;
    let configured = std::mem::take(&mut defaults);
    assert_eq!(configured.hostname, defaults.hostname);

    let mut bad_identity = config();
    bad_identity.identity = b"not-json".to_vec();
    assert!(bad_identity.into_runtime().is_err());

    for bad_url in [
        "not a url",
        "ftp://control.invalid",
        "file:///etc/passwd",
        "https://",
    ] {
        let mut bad = config();
        bad.control_url = Some(bad_url.into());
        assert!(
            bad.into_runtime().is_err(),
            "expected control_url '{bad_url}' to be rejected"
        );
    }

    let mut custom = config();
    custom.control_url = Some("https://headscale.example:8443".into());
    custom.hostname = Some("office".into());
    let control = custom.into_runtime().unwrap().control_config;
    assert_eq!(control.hostname.as_deref(), Some("office"));
    assert_eq!(
        control.server_url.as_str(),
        "https://headscale.example:8443/"
    );
}

#[test]
fn restored_identity_regenerates_only_the_discovery_key() {
    let a = config();
    let mut b = config();
    b.identity.clone_from(&a.identity);
    let a = a.into_runtime().unwrap().keys;
    let b = b.into_runtime().unwrap().keys;
    assert_eq!(a.node_keys.public, b.node_keys.public);
    assert_eq!(a.machine_keys.public, b.machine_keys.public);
    assert_eq!(a.network_lock_keys.public, b.network_lock_keys.public);
    assert_ne!(a.disco_keys.public, b.disco_keys.public);
}

#[tokio::test]
async fn relay_accepts_remote_dns_and_never_uses_control_for_lookups() {
    let (control, mut control_calls) = mpsc::unbounded_channel();
    let (relay, mut relay_calls) = mpsc::unbounded_channel();
    let (ctx, cancel) = Context::root();
    let network = Underlay {
        control: Arc::new(LocalControl(control)),
        relay: Arc::new(LocalControl(relay)),
        ipv4: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()) as Arc<dyn DatagramSocket>,
        ipv6: None,
        resolver: None,
        advertise_local: false,
    }
    .network(ctx.clone())
    .unwrap();
    let (_, peer) = network
        .relay
        .dial_host("relay.invalid", 8443)
        .await
        .unwrap();
    assert_eq!(peer, None);
    assert_eq!(
        relay_calls.try_recv().unwrap().0,
        Endpoint::domain("relay.invalid", 8443)
    );
    let fixed = "192.0.2.1:443".parse().unwrap();
    drop(network.relay.dial(fixed).await.unwrap());
    assert_eq!(relay_calls.try_recv().unwrap().0, Endpoint::Ip(fixed));
    assert_eq!(
        network
            .relay
            .resolve("relay.invalid")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    assert!(control_calls.try_recv().is_err());
    drop(network);
    cancel.cancel();
    ctx.wait().await;
}

#[tokio::test]
async fn failed_underlay_leaves_other_interfaces_running() {
    let (ts, node) =
        bind::<Arc<dyn DatagramSocket>>(
            "ts",
            config(),
            |_| Err(io::ErrorKind::NotConnected.into()),
        )
        .unwrap()
        .into_parts();
    let (local, (mut remote, _sender)) = memory::pair(4);
    let sibling = IpInterface::new("other", 1280, vec![local]);
    let mut routes = Routing::default();
    routes
        .add_address(
            sibling.id(),
            IpCidr::new(IpAddr::from([192, 0, 2, 1]).into(), 24),
        )
        .unwrap();
    let stack = IpStack::new(vec![ts, sibling]).unwrap();
    let router = stack.router();
    let sockets = stack.sockets();
    let (ctx, cancel) = Context::root();
    let run = tokio::spawn(stack.start(ctx.clone(), ctx.clone()).unwrap());
    assert_eq!(node.wait_network(0).await.state, State::Stopped);
    router.apply(&routes).unwrap();
    let udp = sockets.bind_udp("192.0.2.1:0".parse().unwrap()).unwrap();
    udp.send_to(b"sibling", "192.0.2.2:53".parse().unwrap())
        .await
        .unwrap();
    assert!(remote.recv().await.unwrap().ends_with(b"sibling"));
    drop(udp);
    cancel.cancel();
    run.await.unwrap().unwrap();
    ctx.wait().await;
}

#[tokio::test]
async fn control_and_https_key_fetch_share_the_injected_network() {
    let (tx, mut connections) = mpsc::unbounded_channel();
    let local = Arc::new(LocalControl(tx));
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let bound = Arc::downgrade(&udp);
    let config = config();
    let (relay_tx, mut relay_rx) = mpsc::unbounded_channel();
    let (interface, tailnet) = bind("ts", config, move |_| {
        Ok(Underlay {
            control: local,
            relay: Arc::new(LocalControl(relay_tx)),
            resolver: None,
            advertise_local: false,
            ipv4: udp as Arc<dyn DatagramSocket>,
            ipv6: None,
        })
    })
    .unwrap()
    .into_parts();
    let (ctx, cancel) = Context::root();
    assert!(
        tailnet
            .resolve(&ctx, "peer")
            .collect_ips(&ctx)
            .await
            .is_err()
    );
    let stack = IpStack::new(vec![interface]).unwrap();
    let run = tokio::spawn(stack.start(ctx.clone(), ctx.clone()).unwrap());
    let (control, _connection) = connections.recv().await.unwrap();
    assert_eq!(control, Endpoint::domain("control.invalid", 80));
    let (key, mut stream) = connections.recv().await.unwrap();
    assert_eq!(key, Endpoint::domain("control.invalid", 443));
    // HTTP control still requires TLS for /key. Stop during the handshake.
    assert_eq!(stream.read_u8().await.unwrap(), 0x16);
    assert!(relay_rx.try_recv().is_err());
    let network = tailnet.network();
    tailnet.runtime.get().unwrap().upgrade().unwrap().kill();
    assert_eq!(
        tailnet.wait_network(network.version).await.state,
        State::Stopped
    );
    assert!(!run.is_finished());
    cancel.cancel();
    run.await.unwrap().unwrap();
    ctx.wait().await;
    assert!(bound.upgrade().is_none());
    let (fresh, _) = Context::root();
    assert!(
        tailnet
            .resolve(&fresh, "peer")
            .collect_ips(&fresh)
            .await
            .is_err()
    );
    assert!(tailnet.dns().stopped);
}

#[tokio::test]
async fn draining_during_a_control_dial_releases_the_underlay() {
    struct Connecting(mpsc::UnboundedSender<Context>);
    impl TcpDialer<Endpoint> for Connecting {
        fn dial_tcp<'a>(
            &'a self,
            _: &'a Context,
            _: &'a Endpoint,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            let started = self.0.clone();
            let conn = TcpConn::lazy(ConnMeta::default(), move |dial, _| {
                started.send(dial).unwrap();
                Box::pin(std::future::pending())
            });
            Box::pin(std::future::ready(Ok(conn)))
        }
    }

    let (tx, mut dials) = mpsc::unbounded_channel();
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let bound = Arc::downgrade(&udp);
    let (interface, tailnet) = bind("ts", config(), move |_| {
        Ok(Underlay {
            control: Arc::new(Connecting(tx)),
            relay: Arc::new(LocalControl(mpsc::unbounded_channel().0)),
            resolver: None,
            advertise_local: false,
            ipv4: udp as Arc<dyn DatagramSocket>,
            ipv6: None,
        })
    })
    .unwrap()
    .into_parts();
    let stack = IpStack::new(vec![interface]).unwrap();
    let (ctx, _cancel) = Context::root();
    let scope = plumbd_core::Graceful::new(&ctx);
    let run = tokio::spawn(
        stack
            .start(scope.admission().clone(), scope.work().clone())
            .unwrap(),
    );
    let dial = dials.recv().await.unwrap();
    assert!(!dial.is_cancelled());
    assert_eq!(
        scope.drain(None).await,
        plumbd_core::ShutdownOutcome::Drained
    );
    run.await.unwrap().unwrap();
    assert!(dial.is_cancelled());
    assert_eq!(tailnet.network().state, State::Stopped);
    assert!(bound.upgrade().is_none());
}

#[tokio::test]
async fn drain_finishes_while_the_overlay_is_still_starting() {
    let (admission, stop) = Context::root();
    let (transport, rx) = oneshot::channel();
    let (worker, mut link) = memory::pair(1);
    let (_state, updates) = watch::channel(Snapshot::default());
    let mut driver = std::pin::pin!(bridge(&admission, rx, &mut link, &updates));
    assert!(futures_util::poll!(&mut driver).is_pending());
    worker.1.try_send(Bytes::from_static(b"queued")).unwrap();
    assert!(futures_util::poll!(&mut driver).is_pending());
    assert_eq!(
        worker.1.try_send(Bytes::new()).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    stop.cancel_with(CancelCause::Draining);
    assert!(matches!(
        futures_util::poll!(&mut driver),
        Poll::Ready(Ok(()))
    ));
    assert!(transport.is_closed());
}

struct Allow;
impl Filter for Allow {
    fn match_for(&self, _: &PacketInfo, _: CapIter) -> Option<&str> {
        Some("tailnet")
    }
}

struct Link {
    id: UnderlayTransportId,
    tx: Tx<FromUnderlay>,
    rx: Rx<ToUnderlay>,
}

async fn peer(
    ctx: &Context,
    id: u8,
    keys: NodeKeyPair,
    remote: NodePublicKey,
) -> (IpSockets, Link) {
    let (plane, _, _, _) = DataPlane::new(keys);
    let transport = plane.new_overlay_transport().await;
    let (underlay, rx, tx) = plane.new_underlay_transport().await;
    let mut routes = Routing::default();
    let overlay_id = transport.0;
    let interface = IpInterface::driven("ts", 1280, 256, move |admission, _, link| {
        let admission = admission.clone();
        Ok(async move {
            let (tx, updates) = watch::channel(Snapshot::default());
            let state = Publisher(tx);
            ts_runtime::network::Observer::configure(
                &state,
                Some(([100, 64, 0, id].into(), [0u16; 8].into())),
                None,
            );
            let mut link = link;
            let (overlay, rx) = oneshot::channel();
            assert!(overlay.send(transport.into()).is_ok());
            bridge(&admission, rx, &mut link, &updates).await
        })
    });
    let mut inbound = Table::default();
    let mut outbound = Table::default();
    {
        let mut dp = plane.inner().await;
        let peer = PeerId(1);
        dp.wireguard
            .upsert_peer(PeerConfig::new(ts_tunnel::PeerId(1), remote, [0; 32]));
        dp.ur_out.table.insert(
            peer,
            (underlay, DynEndpoint::udp(([127, 0, 0, 1], 9999).into())),
        );
        for (prefix, bits, network) in [("100.64.0.", 32, 10), ("fd7a:115c:a1e0::", 128, 48)] {
            let local = format!("{prefix}{id}");
            let other = format!("{prefix}{}/{bits}", 3 - id).parse().unwrap();
            routes
                .add_address(
                    interface.id(),
                    IpCidr::new(local.parse::<IpAddr>().unwrap().into(), network),
                )
                .unwrap();
            inbound.insert(
                format!("{local}/{bits}").parse().unwrap(),
                inbound::RouteAction::ToOverlay(overlay_id),
            );
            outbound.insert(other, outbound::RouteAction::Wireguard(peer));
            Arc::make_mut(&mut dp.src_filter_in).insert(other, peer);
        }
        dp.or_in.swap(inbound);
        dp.or_out.swap(outbound);
        dp.packet_filter = Arc::new(Allow);
    }
    ctx.spawn(async move { plane.run().await }).unwrap();
    let stack = IpStack::new(vec![interface]).unwrap();
    stack.router().apply(&routes).unwrap();
    let sockets = stack.sockets();
    ctx.spawn(stack.start(ctx.clone(), ctx.clone()).unwrap())
        .unwrap();
    (
        sockets,
        Link {
            id: underlay,
            tx,
            rx,
        },
    )
}

#[tokio::test]
async fn encrypted_dual_stack_fragmentation_and_tcp_half_close() {
    let (ctx, cancel) = Context::root();
    let (a, b) = (NodeKeyPair::random(), NodeKeyPair::random());
    let key = a.public;
    let (left, mut l) = peer(&ctx, 1, a, b.public).await;
    let (right, mut r) = peer(&ctx, 2, b, key).await;
    ctx.spawn(async move {
        loop {
            tokio::select! {
                Some((ep, batch)) = l.rx.recv() => r.tx.send((r.id,ep,batch)).unwrap(),
                Some((ep, batch)) = r.rx.recv() => l.tx.send((l.id,ep,batch)).unwrap(),
                else => return,
            }
        }
    })
    .unwrap();
    for (client, server) in [
        ("100.64.0.1:0", "100.64.0.2:0"),
        ("[fd7a:115c:a1e0::1]:0", "[fd7a:115c:a1e0::2]:0"),
    ] {
        let server = server.parse().unwrap();
        let u = left.bind_udp(client.parse().unwrap()).unwrap();
        let v = right.bind_udp(server).unwrap();
        let mut buf = [0; 3000];
        for size in [42, 3000] {
            let payload: Vec<_> = (0..size).map(|i| i as u8).collect();
            u.send_to(&payload, v.local_addr().unwrap()).await.unwrap();
            let (n, from) = v.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, u.local_addr().unwrap());
            assert_eq!(&buf[..n], payload);
            v.send_to(&buf[..n], from).await.unwrap();
            let (n, from) = u.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, v.local_addr().unwrap());
            assert_eq!(&buf[..n], payload);
        }
        let mut listener = right.bind_tcp(server).unwrap().listen().unwrap();
        let conn = left
            .routed_dialer()
            .dial_tcp(&ctx, &listener.local_addr())
            .await
            .unwrap();
        let (client, accepted) = tokio::join!(conn.into_io(&ctx), listener.accept());
        let mut client = client.unwrap();
        let mut server = accepted.unwrap().stream;
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        server.write_all(b"response").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
    }
    cancel.cancel();
    ctx.wait().await;
}

#[tokio::test]
async fn cancellation_wakes_an_underlay_writer_waiting_for_capacity() {
    struct Blocked(tokio::sync::Notify);
    impl DatagramSocket for Blocked {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(([127, 0, 0, 1], 41641).into())
        }
        fn poll_recv_from(
            &self,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<SocketAddr>> {
            Poll::Pending
        }
        fn try_send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn poll_send_to(
            &self,
            _: &mut TaskContext<'_>,
            _: &[u8],
            _: SocketAddr,
        ) -> Poll<io::Result<usize>> {
            self.0.notify_one();
            Poll::Pending
        }
    }

    let (ctx, cancel) = Context::root();
    let socket = Arc::new(Blocked(tokio::sync::Notify::new()));
    let control = Arc::new(LocalControl(mpsc::unbounded_channel().0));
    let ipv4 = Underlay {
        control: control.clone(),
        relay: control,
        resolver: None,
        advertise_local: false,
        ipv4: socket.clone() as Arc<dyn DatagramSocket>,
        ipv6: None,
    }
    .network(ctx.clone())
    .unwrap()
    .ipv4;
    let send = tokio::spawn(async move {
        std::future::poll_fn(|cx| ipv4.poll_send_to(cx, b"probe", ([192, 0, 2, 1], 3478).into()))
            .await
    });
    socket.0.notified().await;
    cancel.cancel();
    assert_eq!(
        send.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    ctx.wait().await;
}

#[tokio::test]
async fn network_and_dns_have_independent_versions_and_stop_is_terminal() {
    use ts_runtime::network::{Observer, dns};
    let (tx, updates) = watch::channel(Snapshot::default());
    let state = Publisher(tx);
    let node = Tailnet {
        updates,
        runtime: Arc::default(),
    };
    state.login("https://login.invalid");
    assert!(matches!(
        node.wait_network(0).await.state,
        State::LoginRequired(_)
    ));
    state.authorized();
    assert_eq!(node.network().state, State::Authorized);
    let first = ([100, 64, 0, 1].into(), "fd7a:115c:a1e0::1".parse().unwrap());
    state.configure(Some(first), None);
    let ready = node.network();
    assert_eq!(
        ready.state,
        State::Ready {
            ipv4: first.0,
            ipv6: first.1
        }
    );
    let dns = dns::Config {
        magic_dns: true,
        routes: [("local.".into(), vec![])].into(),
        ..Default::default()
    };
    state.authorized();
    state.configure(Some(first), Some(&dns));
    assert_eq!(node.network(), ready);
    let current = node.wait_dns(0).await;
    assert_eq!(current.config.routes, [("local.".into(), vec![])].into());
    state.configure(Some(([100, 64, 0, 2].into(), first.1)), Some(&dns));
    state.configure(Some(first), None);
    assert_eq!(node.dns(), current);
    let again = node.wait_network(ready.version).await;
    assert_eq!(ready.state, again.state);
    assert_ne!(ready.version, again.version);
    state.unauthorized();
    assert_eq!(
        node.wait_network(again.version).await.state,
        State::Unauthorized
    );
    assert_eq!(
        node.wait_dns(current.version).await.config,
        DnsConfig::default()
    );
    state.stop();
    state.configure(Some(first), Some(&dns));
    assert_eq!(node.network().state, State::Stopped);
    assert!(node.dns().stopped);
}
