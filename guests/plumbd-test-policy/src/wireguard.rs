use crate::ip_stack;
use futures_util::future::{Either, select};
use plumbd_policy_sdk::{
    Attached, EngineError, IpStack, Resolver, UdpSocket, WireGuard, WireGuardConfig,
    WireGuardControl, WireGuardPeer, dns_handler, engine, system, types,
};
use std::{cell::Cell, net::SocketAddr, pin::pin, rc::Rc};

type Result<T> = std::result::Result<T, EngineError>;

// Public keys from wg pubkey for the two test secrets [1; 32] and [2; 32].
const CLIENT: [u8; 32] = [
    164, 224, 146, 146, 182, 81, 194, 120, 185, 119, 44, 86, 159, 95, 169, 187, 19, 217, 6, 180,
    106, 182, 140, 157, 249, 220, 43, 68, 9, 248, 162, 9,
];
const PROXY: [u8; 32] = [
    206, 141, 58, 209, 204, 182, 51, 236, 123, 112, 193, 120, 20, 165, 199, 110, 205, 2, 150, 133,
    5, 13, 52, 71, 69, 186, 5, 135, 14, 88, 125, 89,
];

fn config(id: u8, endpoint: Option<SocketAddr>) -> WireGuardConfig {
    WireGuardConfig {
        name: "wg".into(),
        mtu: 1420,
        private_key: vec![id; 32],
        peers: vec![WireGuardPeer {
            public_key: if id == 1 { PROXY } else { CLIENT }.to_vec(),
            preshared_key: Some(vec![9; 32]),
            allowed_ips: vec![types::IpPrefix {
                address: format!("192.0.2.{}", 3 - id),
                prefix: 32,
            }],
            endpoint: endpoint.map(Into::into),
            persistent_keepalive_secs: None,
        }],
    }
}

fn tunnel(
    id: u8,
    udp: UdpSocket,
    peer: Option<SocketAddr>,
) -> Result<(IpStack, Attached<WireGuard>)> {
    let wg = engine::create_wireguard(&config(id, peer), udp)?;
    ip_stack::start(wg, &format!("192.0.2.{id}"))
}

pub async fn run(scenario: &str) -> Result<()> {
    match scenario {
        "proxy" => proxy().await,
        "dns" => recover().await,
        "invalid" => rejected_config_releases_socket().await,
        "disabled" => {
            let socket = system().bind_udp("127.0.0.1:0".parse()?).await?;
            let addr = socket.local_addr();
            assert!(matches!(engine::create_wireguard(&config(1, None), socket),
                Err(EngineError::Other(message)) if message.contains("wireguard")));
            system().bind_udp(addr).await?;
            Ok(())
        }
        _ => panic!("unknown WireGuard scenario"),
    }
}

async fn proxy() -> Result<()> {
    let (a, _) = ip_stack::stack("client", "198.51.100.1")?;
    let (b, _) = ip_stack::stack("proxy", "198.51.100.2")?;
    let first = a.bind_udp("198.51.100.1:0".parse()?).await?;
    let second = b.bind_udp("198.51.100.2:0".parse()?).await?;
    let addr = second.local_addr();
    let (client, link) = tunnel(1, first, Some(addr))?;
    let (proxy, _) = tunnel(2, second, None)?;
    let control: WireGuardControl = link.as_ref().clone();
    let copy = link.clone();
    assert_eq!(copy.id().raw, link.id().raw);
    drop(link);
    ip_stack::exercise_proxy(client, copy, proxy).await?;
    assert!(matches!(control.peers().await, Err(EngineError::Closed(_))));
    assert!(a.drain(None).await);
    assert!(b.drain(None).await);
    Ok(())
}

async fn resolve(resolver: &Resolver, port: u16) -> Result<SocketAddr> {
    let addresses = resolver.resolve("peer.test").await?;
    assert_eq!(addresses.len(), 1);
    Ok(SocketAddr::new(addresses[0], port))
}

async fn rejected_config_releases_socket() -> Result<()> {
    let host = system();
    let mut socket = host.bind_udp("127.0.0.1:0".parse()?).await?;
    let addr = socket.local_addr();
    let mut short_key = config(1, None);
    short_key.private_key.pop();
    let mut bad_prefix = config(1, None);
    bad_prefix.peers[0].allowed_ips[0].prefix = 33;
    let mut zero_keepalive = config(1, None);
    zero_keepalive.peers[0].persistent_keepalive_secs = Some(0);
    for invalid in [short_key, bad_prefix, zero_keepalive] {
        assert!(matches!(
            engine::create_wireguard(&invalid, socket),
            Err(EngineError::InvalidConfig(_))
        ));
        socket = host.bind_udp(addr).await?;
    }

    let builder = engine::new_ip_stack()?;
    let pending = builder.attach(engine::create_wireguard(&config(1, None), socket)?)?;
    assert!(matches!(pending.peers().await, Err(EngineError::Closed(_))));
    drop(builder);

    // Reusing a stale interface ID must fail startup and release the new socket.
    let builder = engine::new_ip_stack()?;
    let link = builder.attach(engine::create_wireguard(
        &config(1, None),
        host.bind_udp(addr).await?,
    )?)?;
    let routing = engine::new_ip_routing()?;
    routing.add_address(
        pending.id(),
        &types::IpPrefix {
            address: "192.0.2.1".into(),
            prefix: 24,
        },
    )?;
    assert!(matches!(
        builder.start(routing),
        Err(EngineError::InvalidConfig(_))
    ));
    assert!(matches!(link.peers().await, Err(EngineError::Closed(_))));
    host.bind_udp(addr).await?;
    Ok(())
}

// Give the peer a temporary public address, then withdraw it while an
// established TCP stream is still using the tunnel.
async fn relay(socket: UdpSocket, a: SocketAddr, b: SocketAddr) -> Result<()> {
    let mut packet = vec![0; 2048];
    loop {
        let (n, from) = socket.recv_from(&mut packet).await?;
        assert!(from == a || from == b);
        socket
            .send_to(&packet[..n], if from == a { b } else { a })
            .await?;
    }
}

async fn recover() -> Result<()> {
    let local = "127.0.0.1:0".parse()?;
    let host = system();
    let a = host.bind_udp(local).await?;
    let b = host.bind_udp(local).await?;
    let first = a.local_addr();
    let second = b.local_addr();
    let temporary = host.bind_udp("127.0.0.2:0".parse()?).await?;
    let old = temporary.local_addr();

    // Bootstrap DNS stays reachable on the host even when the tunnel is down.
    let answer = Rc::new(Cell::new(old.ip()));
    let record = answer.clone();
    let dns = dns_handler(async move |query| {
        assert_eq!(query.question().name, "peer.test.");
        Ok(Some(query.reply_ips([record.get()], 0)?))
    })?;
    let service =
        engine::create_dns_server(types::Transports::Udp, engine::DnsTarget::Handler(dns))?;
    let dns_listener = host.listen(local, &service).await?;
    let names = engine::create_dns_client(&types::DnsClientConfig {
        upstream: types::DnsUpstream::Udp(dns_listener.local_addr()?.into()),
        carrier: &host.outbound()?,
        timeout_ms: None,
        cache_capacity: Some(0),
    })?
    .resolver()?;
    let initial = resolve(&names, old.port()).await?;
    assert_eq!(initial, old);
    let (client, wg) = tunnel(1, a, Some(initial))?;
    let (proxy, remote) = tunnel(2, b, None)?;
    let listener = proxy.bind_tcp("192.0.2.2:0".parse()?).await?.listen()?;
    let connect = async {
        let io = wg
            .outbound()?
            .connect_tcp(listener.local_addr().into())
            .await?
            .into_io()
            .await?;
        let peer = listener.accept().await?.stream.into_io().await?;
        io.write(vec![17]).await?;
        assert_eq!(peer.read(1).await?, [17]);
        Ok::<_, EngineError>((io, peer))
    };
    let (io, peer) = match select(pin!(connect), pin!(relay(temporary, first, second))).await {
        Either::Left((streams, _)) => streams?,
        Either::Right((result, _)) => return result,
    };
    let before = remote.peers().await?;
    assert_eq!(before[0].endpoint.map(SocketAddr::from), Some(old));
    let _withdrawn = host.bind_udp(old).await?;
    answer.set(second.ip());
    let current = resolve(&names, second.port()).await?;
    assert_eq!(current, second);
    let control = wg.as_ref().clone();
    drop(wg);
    assert!(matches!(
        control.update_endpoint(vec![0; 31], current.into()).await,
        Err(EngineError::InvalidConfig(_))
    ));
    assert_eq!(
        control.peers().await?[0].endpoint.map(SocketAddr::from),
        Some(old)
    );
    control
        .update_endpoint(PROXY.to_vec(), current.into())
        .await?;
    io.write(vec![42]).await?;
    assert_eq!(peer.read(1).await?, [42]);
    peer.write(vec![23]).await?;
    assert_eq!(io.read(1).await?, [23]);
    let after = remote.peers().await?;
    assert_eq!(after[0].public_key, CLIENT);
    assert_eq!(after[0].endpoint.map(SocketAddr::from), Some(first));
    assert!(after[0].time_since_last_handshake_ms.is_some());
    assert!(after[0].rx_bytes > before[0].rx_bytes && after[0].tx_bytes > before[0].tx_bytes);
    drop((io, peer, listener));
    assert!(client.drain(None).await);
    assert!(proxy.drain(None).await);
    Ok(())
}
