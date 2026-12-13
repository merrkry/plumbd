//! RFC 5780 §§4.3–4.5 with controlled UDP peers instead of a STUN server.
//! Each peer observes the source endpoint directly. Only the clients use TUN.

mod client;

use crate::netns::{
    CLIENT_V4, CLIENT_V6, PlumbdDaemon, REMOTE_V4, REMOTE_V6, RunnerMode, TUN_NAME, TunArtifacts,
    build_e2e_artifacts, configure_isolated_network, configure_tun_routes, in_isolated_netns,
    reexec_in_isolated_netns, run_cmd, wait_tun_removed, wait_tun_up,
};
use crate::tun_test::start_in_process_socks5;
use anyhow::{Result, ensure};
use client::{Client, ClientPath};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

const IO_TIMEOUT: Duration = Duration::from_secs(3);

struct Filtering {
    mapped: SocketAddr,
    kind: &'static str,
    mislabeled: Vec<(SocketAddr, SocketAddr)>,
}

async fn filtering(
    client: &Client,
    a: &UdpSocket,
    b: &UdpSocket,
    d: &UdpSocket,
) -> Result<Filtering> {
    // This client has no history with either alternate endpoint. Verify A
    // before and during the probe. A is not an ordering barrier for B or D.
    let mapped = client.send(a, b"open").await?;
    client.reply(a, mapped, b"open").await?;
    let mut received = [false; 3];
    let probes = [d, b, a];
    let mut mislabeled = Vec::new();
    for (tag, peer) in probes.iter().enumerate() {
        peer.send_to(&[tag as u8], mapped).await?;
    }
    let deadline = Instant::now() + IO_TIMEOUT;
    while received.contains(&false) {
        let Ok(packet) = timeout_at(deadline, client.receive()).await else {
            break;
        };
        let (from, buf) = packet?;
        ensure!(buf.len() == 1, "unexpected probe from {from}");
        let i = usize::from(buf[0]);
        ensure!(i < probes.len(), "unexpected probe from {from}");
        let expected = probes[i].local_addr()?;
        if expected != from {
            mislabeled.push((expected, from));
        }
        ensure!(!received[i], "duplicate probe from {from}");
        received[i] = true;
    }
    let [other_ip, other_port, control] = received;
    ensure!(control, "missing positive control from A");
    let kind = match (other_ip, other_port) {
        (true, true) => "EIF",
        (false, true) => "ADF",
        (false, false) => "APDF",
        (true, false) => "inconsistent",
    };
    Ok(Filtering {
        mapped,
        kind,
        mislabeled,
    })
}

async fn measure(
    label: &str,
    path: ClientPath,
    primary: IpAddr,
    alternate: IpAddr,
) -> Result<bool> {
    // The test owns this namespace. Both ports lie outside its ephemeral range.
    let a = UdpSocket::bind((primary, 12001)).await?;
    let b = UdpSocket::bind((primary, 12002)).await?;
    let c = UdpSocket::bind((alternate, 12001)).await?;
    let d = UdpSocket::bind((alternate, 12002)).await?;
    let first = path.open().await?;
    let second = path.open().await?;
    let Filtering {
        mapped,
        kind: filter,
        mislabeled,
    } = filtering(&second, &a, &b, &d).await?;

    let ma = first.send(&a, &[1]).await?;
    let mc = first.send(&c, &[2]).await?;
    let md = first.send(&d, &[3]).await?;
    let mapping = match (ma == mc, mc == md, ma == md) {
        (true, true, true) => "EIM",
        (false, true, false) => "ADM",
        (false, false, false) => "APDM",
        _ => "inconsistent",
    };
    println!(
        "{label}  mapping={mapping} filtering={filter} mislabeled={}  A={ma} C={mc} D={md}",
        mislabeled.len()
    );

    // Interleave both clients at A and deliver delayed replies out of order.
    let other = second.send(&a, &[4]).await?;
    ensure!(
        other == mapped,
        "second client changed its active mapping to A"
    );
    ensure!(other != ma, "both clients share {ma} at A");
    ensure!(
        first.send(&a, &[5]).await? == ma,
        "active mapping to A changed"
    );
    first.reply(&d, md, &[3]).await?;
    second.reply(&a, other, &[4]).await?;
    first.reply(&c, mc, &[2]).await?;
    first.reply(&a, ma, &[1]).await?;
    first.reply(&a, ma, &[5]).await?;
    // Delivery and source fidelity are independent. Finish the other checks
    // even if the relay attributed an alternate response to the first peer.
    ensure!(
        mislabeled.is_empty(),
        "incorrect reply sources (actual, reported): {mislabeled:?}"
    );
    Ok(mapping == "EIM" && filter == "EIF")
}

pub fn run(root: &Path, require_full_cone: bool, l7: bool, sing_box: Option<&Path>) -> Result<()> {
    if !in_isolated_netns()? {
        build_e2e_artifacts(root, false)?;
        return reexec_in_isolated_netns(&[]);
    }
    configure_isolated_network("20000 65535")?;
    // Linux normally selects each local destination as its own source. Use
    // one preferred source per family so this cannot mimic a mapping change.
    let alt4 = "198.18.0.2";
    let alt6 = "2001:db8::2";
    run_cmd(
        "ip",
        &[
            "route",
            "add",
            "local",
            alt4,
            "dev",
            "lo",
            "src",
            &REMOTE_V4.to_string(),
        ],
    )?;
    run_cmd(
        "ip",
        &[
            "-6",
            "addr",
            "add",
            &format!("{alt6}/128"),
            "dev",
            "lo",
            "nodad",
        ],
    )?;
    run_cmd("ip", &["-6", "route", "del", "local", alt6, "dev", "lo"])?;
    run_cmd(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "local",
            alt6,
            "dev",
            "lo",
            "src",
            &REMOTE_V6.to_string(),
        ],
    )?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let alt4 = alt4.parse()?;
    let alt6 = alt6.parse()?;
    let probe = |path: &str, v4, v6| -> Result<bool> {
        println!("{path}");
        let (ipv4, ipv6) = rt.block_on(async {
            tokio::join!(
                measure("IPv4", v4, REMOTE_V4, alt4),
                measure("IPv6", v6, REMOTE_V6, alt6)
            )
        });
        match (ipv4, ipv6) {
            (Ok(v4), Ok(v6)) => Ok(v4 && v6),
            (v4, v6) => {
                let errors = [("IPv4", v4), ("IPv6", v6)]
                    .into_iter()
                    .filter_map(|(family, result)| {
                        result.err().map(|error| format!("{family}: {error:#}"))
                    })
                    .collect::<Vec<_>>();
                anyhow::bail!("probing {path}: {}", errors.join(", "))
            }
        }
    };
    ensure!(
        probe(
            "Native UDP",
            ClientPath::Socket(Ipv4Addr::UNSPECIFIED.into()),
            ClientPath::Socket(Ipv6Addr::UNSPECIFIED.into())
        )?,
        "native UDP control failed"
    );
    let artifacts = TunArtifacts::resolve(root, false)?;
    if l7 {
        let full_cone = crate::interop::udp::run(&rt, &artifacts, sing_box, |label, addr| {
            let path = ClientPath::Socks5(addr);
            probe(label, path, path)
        })?;
        ensure!(
            !require_full_cone || full_cone,
            "expected EIM and EIF on every L7 path"
        );
        return Ok(());
    }
    let (engine, _inbound, socks, policy) = rt.block_on(start_in_process_socks5(None))?;
    let relay = ClientPath::Socks5(socks);
    let mut full_cone = probe("SOCKS5 → System", relay, relay)?;
    for (label, via) in [
        ("TUN → System", None),
        ("TUN → SOCKS5 → System", Some(socks)),
    ] {
        let before = policy.routed_count();
        let mut daemon = PlumbdDaemon::spawn_tun(
            &artifacts,
            RunnerMode::Wasi,
            TUN_NAME,
            1500,
            via,
            10,
            "warn,plumbd=info",
            None,
        )?;
        daemon.wait_event("inbound_listening", Duration::from_secs(15))?;
        wait_tun_up(TUN_NAME, Duration::from_secs(5))?;
        configure_tun_routes(TUN_NAME)?;
        full_cone &= probe(
            label,
            ClientPath::Socket(CLIENT_V4),
            ClientPath::Socket(CLIENT_V6),
        )?;
        ensure!(
            (policy.routed_count() > before) == via.is_some(),
            "unexpected SOCKS5 routing for {label}"
        );
        daemon.stop_graceful(Duration::from_secs(15))?;
        wait_tun_removed(TUN_NAME, Duration::from_secs(5))?;
    }
    ensure!(
        rt.block_on(engine.drain(Some(IO_TIMEOUT))) == plumbd_core::ShutdownOutcome::Drained,
        "SOCKS5 engine did not drain"
    );
    ensure!(
        !require_full_cone || full_cone,
        "expected EIM and EIF on every path"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_engine::EngineEvent;
    use plumbd_proto::socks5::server::DEFAULT_UDP_IDLE_TIMEOUT;
    use proptest::prelude::*;

    #[tokio::test]
    async fn alternate_peer_keeps_mapping_after_target_expires() -> Result<()> {
        let (engine, _inbound, addr, _) = start_in_process_socks5(None).await?;
        let client = ClientPath::Socks5(addr).open().await?;
        let a = UdpSocket::bind("127.0.0.1:0").await?;
        let d = UdpSocket::bind("127.0.0.2:0").await?;
        let mapped = client.send(&a, b"open").await?;
        let mut events = engine.subscribe_events();
        tokio::time::pause();
        tokio::time::advance(DEFAULT_UDP_IDLE_TIMEOUT + Duration::from_millis(1)).await;
        let EngineEvent::SessionClosed(closed) = events.recv().await? else {
            anyhow::bail!("expected the original target to expire");
        };
        assert_eq!(closed.traffic.rx_packets, 0);
        tokio::time::resume();
        // The second reply is more than five minutes after the only uplink.
        for tag in [b"first", b"later"] {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(150)).await;
            tokio::time::resume();
            client.reply(&d, mapped, tag).await?;
            assert!(engine.sessions().is_empty());
            assert!(events.is_empty());
        }
        assert_eq!(client.send(&d, b"route").await?, mapped);
        assert!(matches!(events.try_recv()?, EngineEvent::SessionOpened(_)));
        Ok(())
    }

    #[tokio::test]
    async fn socks5_idle_expiry_preserves_association_until_control_closes() -> Result<()> {
        // Keep real socket I/O outside the paused clock. Each jump crosses
        // the previous deadline only if the most recent refresh was lost.
        async fn elapse() {
            tokio::time::pause();
            tokio::time::advance(DEFAULT_UDP_IDLE_TIMEOUT * 2 / 3).await;
            tokio::time::resume();
        }

        let (engine, _inbound, addr, _) = start_in_process_socks5(None).await?;
        let path = ClientPath::Socks5(addr);
        let client = path.open().await?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let mapped = client.send(&peer, b"open").await?;
        let mut events = engine.subscribe_events();
        elapse().await;
        assert_eq!(client.send(&peer, b"refresh").await?, mapped);
        elapse().await;
        client.reply(&peer, mapped, b"delayed").await?;
        elapse().await;
        assert_eq!(client.send(&peer, b"still active").await?, mapped);
        assert!(events.is_empty());

        tokio::time::pause();
        // Socket activity can fall between Tokio's millisecond timer ticks.
        let elapsed = DEFAULT_UDP_IDLE_TIMEOUT + Duration::from_millis(1);
        let deadline = Instant::now() + elapsed;
        tokio::time::advance(elapsed).await;
        assert!(matches!(
            events.recv().await?,
            EngineEvent::SessionClosed(_)
        ));
        assert_eq!(Instant::now(), deadline);
        tokio::time::resume();

        // RFC 1928 §6 ties the association to TCP. Closing it must leave
        // the other client's mapping usable even at the same destination.
        let reopened = client.send(&peer, b"reopen").await?;
        client.reply(&peer, reopened, b"ok").await?;
        let EngineEvent::SessionOpened(open) = events.try_recv()? else {
            anyhow::bail!("expected a new session after idle expiry");
        };
        let other = path.open().await?;
        let active = other.send(&peer, b"other").await?;
        assert!(matches!(events.try_recv()?, EngineEvent::SessionOpened(_)));
        let _still_bound = client.close_control();
        let closed = tokio::time::timeout(IO_TIMEOUT, events.recv()).await??;
        assert!(matches!(closed, EngineEvent::SessionClosed(s) if s.id == open.id));
        other.reply(&peer, active, b"independent").await
    }

    #[tokio::test]
    async fn concurrent_targets_share_socks5_until_control_closes() -> Result<()> {
        let (server, _listener, upstream, _) = start_in_process_socks5(None).await?;
        let (edge, _inbound, addr, _) = start_in_process_socks5(Some(upstream)).await?;
        let client = ClientPath::Socks5(addr).open().await?;
        let a = UdpSocket::bind("127.0.0.1:0").await?;
        let b = UdpSocket::bind("127.0.0.2:0").await?;
        let c = UdpSocket::bind("127.0.0.2:0").await?;
        let (first, second) = tokio::try_join!(client.send(&a, b"a"), client.send(&b, b"b"))?;
        assert_eq!(first, second);
        let mut flows = edge.sessions();
        assert_eq!(flows.len(), 2);
        flows.sort_by_key(|s| s.id);
        let mut events = edge.subscribe_events();
        let mut upstream_events = server.subscribe_events();
        assert!(edge.close_session(flows[0].id));
        assert!(
            matches!(events.recv().await?, EngineEvent::SessionClosed(s) if s.id == flows[0].id)
        );
        let survivor = if flows[1].destination == plumbd_core::Endpoint::Ip(a.local_addr()?) {
            &a
        } else {
            &b
        };
        assert_eq!(client.send(survivor, b"still open").await?, first);
        client.reply(survivor, first, b"known").await?;
        client.reply(&c, first, b"alternate").await?;
        assert!(edge.close_session(flows[1].id));
        assert!(
            matches!(events.recv().await?, EngineEvent::SessionClosed(s) if s.id == flows[1].id)
        );
        client.reply(&c, first, b"no routes").await?;
        assert!(edge.sessions().is_empty());
        assert!(upstream_events.is_empty());

        let _still_bound = client.close_control();
        for _ in 0..2 {
            let closed = tokio::time::timeout(IO_TIMEOUT, upstream_events.recv()).await??;
            assert!(matches!(closed, EngineEvent::SessionClosed(_)));
        }
        assert!(server.sessions().is_empty());
        Ok(())
    }

    #[derive(Clone, Copy, Debug)]
    enum Action {
        Send(usize, usize),
        Reply(usize),
    }

    async fn exercise(
        clients: &[Client; 2],
        peers: &[UdpSocket; 4],
        actions: &[Action],
    ) -> Result<()> {
        let mut mappings = [None; 2];
        let mut pending = Vec::new();
        for (seq, action) in actions.iter().enumerate() {
            match *action {
                Action::Send(client, peer) => {
                    let tag = seq.to_be_bytes();
                    let mapped = clients[client].send(&peers[peer], &tag).await?;
                    ensure!(
                        *mappings[client].get_or_insert(mapped) == mapped,
                        "client {client} changed active mapping to peer {peer}"
                    );
                    ensure!(
                        mappings[1 - client] != Some(mapped),
                        "clients share {mapped} at peer {peer}"
                    );
                    pending.push((client, peer, mapped, tag));
                }
                Action::Reply(n) if !pending.is_empty() => {
                    let (client, peer, mapped, tag) = pending.remove(n % pending.len());
                    clients[client].reply(&peers[peer], mapped, &tag).await?;
                }
                Action::Reply(_) => {}
            }
        }
        for (client, peer, mapped, tag) in pending.into_iter().rev() {
            clients[client].reply(&peers[peer], mapped, &tag).await?;
        }
        Ok(())
    }

    async fn socks5_trace(actions: &[Action]) -> Result<()> {
        let peers = [
            UdpSocket::bind("127.0.0.1:0").await?,
            UdpSocket::bind("127.0.0.1:0").await?,
            UdpSocket::bind("127.0.0.2:0").await?,
            UdpSocket::bind("127.0.0.2:0").await?,
        ];
        let (_engine, _inbound, addr, _) = start_in_process_socks5(None).await?;
        let path = ClientPath::Socks5(addr);
        let clients = [path.open().await?, path.open().await?];
        exercise(&clients, &peers, actions).await
    }

    proptest! {
        #[test]
        fn socks5_preserves_datagrams_across_interleaved_associations(
            actions in prop::collection::vec(prop_oneof![
                3 => (0..2usize, 0..4usize).prop_map(|(client, peer)| Action::Send(client, peer)),
                1 => (0..32usize).prop_map(Action::Reply),
            ], 1..=32),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            rt.block_on(socks5_trace(&actions)).map_err(|err| TestCaseError::fail(format!("{err:#}")))?;
        }
    }
}
