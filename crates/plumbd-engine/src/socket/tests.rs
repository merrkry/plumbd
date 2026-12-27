use super::*;
use crate::{Engine, IpCidr, IpInterface, Routing};
use plumbd_core::{DefaultPlatformHost, ShutdownOutcome};
use plumbd_ip::memory;
use std::time::Duration;
use tokio::sync::oneshot;

#[expect(clippy::unwrap_used, reason = "socket test setup")]
fn stack(engine: &Engine, queue: memory::Interface, local: SocketAddr) -> IpStack {
    let mut builder = engine.ip_stack();
    let link = builder
        .attach(IpInterface::new("link", 1500, vec![queue]))
        .unwrap();
    let mut routing = Routing::default();
    routing
        .add_address(&link, IpCidr::new(local.ip().into(), 24))
        .unwrap();
    builder.start(routing).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_delays_only_the_networks_its_transports_use() {
    let engine = Arc::new(Engine::new(Arc::new(DefaultPlatformHost)));
    let peer = Engine::new(Arc::new(DefaultPlatformHost));
    let (a, b) = memory::pair(8);
    let local = ([192, 0, 2, 1], 0).into();
    let remote = ([192, 0, 2, 2], 0).into();
    let underlay = stack(&engine, a, local);
    let other = stack(&peer, b, remote);
    let (link, (mut packets, _replies)) = memory::pair(8);
    let routed = stack(&engine, link, local);
    let carrier = routed.outbound().unwrap();
    let (link, _wire) = memory::pair(8);
    let independent = stack(&engine, link, local);
    let socket = underlay.bind_udp(local).unwrap();
    let addr = socket.local_addr();
    let remote = other.bind_udp(remote).unwrap();
    let destination = remote.local_addr();

    let (release, wait) = oneshot::channel();
    let (done, reply) = oneshot::channel();
    let (ready, connected) = oneshot::channel();
    let driver = IpInterface::driven("overlay", 1400, 8, move |_, work, (mut rx, tx)| {
        let transport = socket.into_transport(work).unwrap();
        let work = work.clone();
        Ok(async move {
            let _tx = tx;
            let conn = carrier
                .dial_udp(&work, &Endpoint::Ip(destination))
                .await
                .unwrap();
            ready.send(()).unwrap();
            // Do the last I/O after both this stack's transmit queue and
            // an unrelated stack have drained.
            assert!(rx.recv().await.is_none());
            wait.await.unwrap();
            let mut flow = conn.into_datapath(&work).await.unwrap();
            flow.send(bytes::Bytes::from_static(b"routed"))
                .await
                .unwrap();
            let socket = transport.as_ref();
            socket.send_to(b"last", destination).await?;
            let mut buf = [0; 5];
            let received = socket.recv_from(&mut buf).await?;
            done.send((received, buf)).unwrap();
            Ok(())
        })
    });
    let mut builder = engine.ip_stack();
    builder.attach(driver).unwrap();
    let overlay = builder.start(Routing::default()).unwrap();
    connected.await.unwrap();

    let draining = tokio::spawn({
        let engine = engine.clone();
        async move { engine.drain(Some(Duration::from_secs(5))).await }
    });
    independent.graceful().admission().cancelled().await;
    independent.graceful().work().wait().await;
    overlay.graceful().admission().cancelled().await;
    assert!(underlay.graceful().is_admitting());
    assert!(routed.graceful().is_admitting());
    release.send(()).unwrap();
    assert!(packets.recv().await.unwrap().ends_with(b"routed"));
    let mut buf = [0; 8];
    assert_eq!(remote.recv_from(&mut buf).await.unwrap(), (4, addr));
    assert_eq!(&buf[..4], b"last");
    remote.send_to(b"reply", addr).await.unwrap();
    assert_eq!(reply.await.unwrap(), ((5, destination), *b"reply"));
    assert_eq!(draining.await.unwrap(), ShutdownOutcome::Drained);
    assert_eq!(engine.resource_count(), 0);
    peer.abort().await;
}
