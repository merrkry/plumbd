use futures_util::{
    future::try_join,
    io::{AsyncReadExt, AsyncWriteExt, copy},
};
use plumbd_policy_sdk::{
    EngineError, InboundProtocols as In, IpTunnels as Tunnel, OutboundProtocols as Out,
    TcpListener, WireGuardConfig, WireGuardPeer, engine, fake_ip::Ipv4Net, relay_handler,
    supported_protocols, system, types,
};
use std::net::{Ipv4Addr, SocketAddr};

type Result<T> = std::result::Result<T, EngineError>;

fn assert_no_resources() {
    let counts = plumbd_policy_sdk::resources();
    assert_eq!(
        (
            counts.entry_points,
            counts.networks,
            counts.handlers,
            counts.services,
        ),
        (0, 0, 0, 0),
        "querying supported protocols must not allocate host resources"
    );
}

async fn echo_via(outbound: &types::Outbound, destination: types::Endpoint) -> Result<()> {
    let io = outbound.connect_tcp(destination).await?.into_io().await?;
    io.write(vec![b'x']).await?;
    io.shutdown().await?;
    let mut reply = Vec::new();
    io.into_stream()
        .read_to_end(&mut reply)
        .await
        .map_err(|e| EngineError::Other(e.to_string()))?;
    assert_eq!(reply, b"cap:x");
    Ok(())
}

// The asymmetric build has no SOCKS5 server. Supply the peer for one IPv4 CONNECT.
async fn accept_one_socks5_connect(
    listener: &TcpListener,
    direct: &types::Outbound,
) -> std::io::Result<()> {
    let mut client = listener
        .accept()
        .await?
        .stream
        .into_io()
        .await?
        .into_stream();
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    assert_eq!(greeting[0], 5);
    let mut methods = vec![0; usize::from(greeting[1])];
    client.read_exact(&mut methods).await?;
    assert!(methods.contains(&0));
    client.write_all(&[5, 0]).await?;
    client.flush().await?;

    let mut req = [0; 10];
    client.read_exact(&mut req).await?;
    assert_eq!(&req[..4], &[5, 1, 0, 1]);
    let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
    let port = u16::from_be_bytes([req[8], req[9]]);
    let target = SocketAddr::new(ip.into(), port).into();
    let mut upstream = direct
        .connect_tcp(target)
        .await?
        .into_io()
        .await?
        .into_stream();
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    client.flush().await?;

    copy(&mut client, &mut upstream).await?;
    upstream.close().await?;
    copy(&mut upstream, &mut client).await?;
    client.close().await
}

pub async fn run(target_raw: &str) -> Result<()> {
    assert_no_resources();
    let supported = supported_protocols();
    assert_no_resources();
    assert!(supported.inbounds.contains(In::RAW));
    let enabled = [
        (supported.inbounds.contains(In::HTTP), "http-inbound"),
        (supported.inbounds.contains(In::SOCKS5), "socks5-inbound"),
        (supported.inbounds.contains(In::SS2022), "ss2022-inbound"),
        (supported.inbounds.contains(In::VLESS), "vless-inbound"),
        (supported.inbounds.contains(In::ANYTLS), "anytls-inbound"),
        (
            supported.inbounds.contains(In::HYSTERIA2),
            "hysteria2-inbound",
        ),
        (supported.outbounds.contains(Out::HTTP), "http-outbound"),
        (supported.outbounds.contains(Out::SOCKS5), "socks5-outbound"),
        (supported.outbounds.contains(Out::SS2022), "ss2022-outbound"),
        (supported.outbounds.contains(Out::VLESS), "vless-outbound"),
        (supported.outbounds.contains(Out::ANYTLS), "anytls-outbound"),
        (
            supported.outbounds.contains(Out::HYSTERIA2),
            "hysteria2-outbound",
        ),
        (supported.tunnels.contains(Tunnel::WIREGUARD), "wireguard"),
        (supported.tunnels.contains(Tunnel::TAILSCALE), "tailscale"),
    ]
    .into_iter()
    .filter_map(|(enabled, name)| enabled.then_some(name))
    .collect::<Vec<_>>()
    .join(",");
    assert_eq!(
        enabled,
        std::env::var("PLUMBD_EXPECT_PROTOCOLS").unwrap_or_default()
    );

    let direct = system().outbound()?;
    let target: types::Endpoint = target_raw.parse()?;
    let route = relay_handler(direct.clone())?;
    let protocol = if supported.inbounds.contains(In::HTTP)
        && supported.outbounds.contains(Out::HTTP)
    {
        types::ProtocolConfig::Http(types::HttpInboundConfig { credentials: None })
    } else if supported.inbounds.contains(In::SOCKS5) && supported.outbounds.contains(Out::SOCKS5) {
        types::ProtocolConfig::Socks5(types::Socks5InboundConfig {
            credentials: None,
            udp_idle_timeout_ms: None,
        })
    } else {
        types::ProtocolConfig::Raw(types::RawInboundConfig {
            destination: target.clone(),
            transports: types::Transports::Tcp,
            udp_idle_timeout_ms: None,
        })
    };
    let server = engine::create_server(&protocol, &route)?;
    let inbound = system().listen("127.0.0.1:0".parse()?, &server).await?;
    let address = inbound.local_addr()?.into();
    match protocol {
        types::ProtocolConfig::Http(_) => {
            let proxy =
                engine::create_outbound(&types::OutboundConfig::Http(types::HttpOutboundConfig {
                    server: address,
                    credentials: None,
                    carrier: &direct,
                }))?;
            echo_via(&proxy, target.clone()).await?;
            assert!(proxy.drain(None).await);
        }
        types::ProtocolConfig::Socks5(_) => {
            let proxy = engine::create_outbound(&types::OutboundConfig::Socks5(
                types::Socks5OutboundConfig {
                    server: address,
                    credentials: None,
                    carrier: &direct,
                },
            ))?;
            echo_via(&proxy, target.clone()).await?;
            assert!(proxy.drain(None).await);
        }
        types::ProtocolConfig::Raw(_) => echo_via(&direct, address).await?,
        _ => unreachable!(),
    }
    assert!(inbound.drain(None).await);
    assert!(route.drain(None).await);

    if supported.outbounds.contains(Out::SOCKS5) && !supported.inbounds.contains(In::SOCKS5) {
        let listener = system().bind_tcp("127.0.0.1:0".parse()?).await?.listen()?;
        let via_socks5 = engine::create_outbound(&types::OutboundConfig::Socks5(
            types::Socks5OutboundConfig {
                server: listener.local_addr().into(),
                credentials: None,
                carrier: &direct,
            },
        ))?;
        try_join(
            async {
                accept_one_socks5_connect(&listener, &direct)
                    .await
                    .map_err(|e| EngineError::Other(e.to_string()))
            },
            echo_via(&via_socks5, target),
        )
        .await?;
        drop(listener);
        assert!(via_socks5.drain(None).await);
    }

    if supported.tunnels.contains(Tunnel::WIREGUARD) {
        let udp = system().bind_udp("127.0.0.1:0".parse()?).await?;
        let addr = udp.local_addr();
        let wg = engine::create_wireguard(
            &WireGuardConfig {
                name: "cap-wg".into(),
                mtu: 1420,
                private_key: vec![1; 32],
                peers: vec![WireGuardPeer {
                    public_key: vec![2; 32],
                    preshared_key: None,
                    allowed_ips: vec![Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 2), 32).into()],
                    endpoint: None,
                    persistent_keepalive_secs: None,
                }],
            },
            udp,
        )?;
        drop(wg);
        drop(system().bind_udp(addr).await?);
    }

    if supported.tunnels.contains(Tunnel::TAILSCALE) {
        let identity = engine::generate_tailscale_identity()?;
        assert!(!identity.is_empty());
    }

    assert!(direct.drain(None).await);
    Ok(())
}
