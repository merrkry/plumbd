#![cfg(feature = "tailscale")]
#![expect(clippy::unwrap_used, reason = "integration test setup and assertions")]

mod common;

use plumbd_core::{
    AnyDialer, BoxFuture, ConnMeta, Context, DefaultPlatformHost, DomainEndpoint, ResolveStream,
    Resolver, ShutdownOutcome, TcpConn, TcpDialer,
};
use plumbd_engine::{
    Attached, Engine, IpInterface, IpStack, Outbound, OutboundSpec, Routing, TailscaleDataPlane,
    tailscale,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, sync::mpsc};

struct Connecting(mpsc::UnboundedSender<Context>);

impl<T> TcpDialer<T> for Connecting {
    fn dial_tcp<'a>(
        &'a self,
        _: &'a Context,
        _: &'a T,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        let started = self.0.clone();
        let conn = TcpConn::lazy(ConnMeta::default(), move |dial, _| {
            started.send(dial).unwrap();
            Box::pin(std::future::pending())
        });
        Box::pin(std::future::ready(Ok(conn)))
    }
}

impl AnyDialer for Connecting {
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}

fn start(engine: &Engine, control: &Outbound) -> (IpStack, Attached<tailscale::Tailscale>) {
    let config = tailscale::Config {
        identity: tailscale::generate_identity().unwrap(),
        control_url: Some("https://control.invalid".into()),
        hostname: None,
        auth_key: None,
        tags: vec![],
        ephemeral: false,
    };
    let data = TailscaleDataPlane {
        relay: control.clone(),
        resolver: None,
        ipv4: engine
            .system()
            .bind_udp(([127, 0, 0, 1], 0).into())
            .unwrap(),
        ipv6: None,
    };
    let interface = engine
        .create_tailscale("ts".into(), config, control, data)
        .unwrap();
    let mut builder = engine.ip_stack();
    let tailnet = builder.attach(interface).unwrap();
    (builder.start(Routing::default()).unwrap(), tailnet)
}

#[tokio::test(start_paused = true)]
async fn engine_drain_cancels_a_pending_tailscale_control_dial() {
    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let (started, mut dials) = mpsc::unbounded_channel();
    let control = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: Arc::new(Connecting(started)),
        })
        .unwrap();
    // A custom outbound can forward through another registered dialer.
    let forward = engine
        .create_outbound(OutboundSpec::Custom {
            dialer: control.dialer().unwrap(),
        })
        .unwrap();
    let (stack, tailnet) = start(&engine, &forward);
    let dial = dials.recv().await.unwrap();
    assert!(!dial.is_cancelled());
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert!(dial.is_cancelled());
    assert_eq!(tailnet.network().state, tailscale::State::Stopped);
    assert!(!stack.is_admitting());
    assert_eq!(engine.resource_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn engine_drain_releases_tailscale_control_tcp_over_another_stack() {
    struct ControlServer;
    impl Resolver for ControlServer {
        fn resolve(&self, _: &Context, host: &str) -> ResolveStream {
            assert_eq!(host, "control.invalid");
            ResolveStream::from_ips(vec![[192, 0, 2, 2].into()])
        }
    }

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let peer = Engine::new(Arc::new(DefaultPlatformHost));
    let (a, b) = plumbd_ip::memory::pair(8);
    let (underlay, _) = common::single_link_stack(
        &engine,
        IpInterface::new("client", 1500, vec![a]),
        ([192, 0, 2, 1], 0).into(),
    );
    let addr = ([192, 0, 2, 2], 443).into();
    let (server, _) =
        common::single_link_stack(&peer, IpInterface::new("server", 1500, vec![b]), addr);
    let listener = server.bind_tcp(addr).unwrap().listen().unwrap();
    let control = engine
        .create_outbound(OutboundSpec::Resolve {
            resolver: engine.create_resolver(Arc::new(ControlServer)).unwrap(),
            carrier: underlay.outbound().unwrap(),
        })
        .unwrap();
    let (_stack, tailnet) = start(&engine, &control);
    let mut incoming = listener.accept().await.unwrap();
    // Wait for TLS traffic so the control connection already owns its TCP stream.
    assert_eq!(incoming.stream.read_u8().await.unwrap(), 0x16);
    assert_eq!(
        engine.drain(Some(Duration::from_secs(5))).await,
        ShutdownOutcome::Drained
    );
    assert_eq!(tailnet.network().state, tailscale::State::Stopped);
    assert_eq!(engine.resource_count(), 0);
    peer.abort().await;
}
