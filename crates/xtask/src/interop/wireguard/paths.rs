//! The client and the remote listener run in one isolated namespace. Policy
//! routing sends their packets through opposite ends of the path under test.
use super::{install_peer, port};
use crate::netns::{
    CLIENT_V4, CLIENT_V6, PlumbdDaemon, REMOTE_V4, REMOTE_V6, RunnerMode, TUN_NAME, TunArtifacts,
    TunDaemonConfig, TunPath, configure_isolated_network, configure_tun_routes, in_isolated_netns,
    run_cmd, wait_tun_up,
};
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    process::Command,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, UdpSocket},
};
use x25519_dalek::{PublicKey, StaticSecret};

const REMOTE: &str = "wg-remote";
const CLIENT: &str = "wg-client";

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Mode {
    /// Forward packets between TUN and WireGuard.
    Forward,
    /// Intercept TUN sessions and dial out over WireGuard.
    Proxy,
    /// Forward packets between two WireGuard interfaces.
    Between,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Proxy => "proxy",
            Self::Between => "between",
        }
    }
}

pub fn configure_routes() -> Result<()> {
    ensure!(
        in_isolated_netns()?,
        "WireGuard paths need an isolated namespace"
    );
    for (family, remote) in [("-4", REMOTE_V4), ("-6", REMOTE_V6)] {
        // Decapsulated client packets must reach the local listener before
        // the source rule for the client can send them back into the tunnel.
        run_cmd(
            "ip",
            &[
                family, "rule", "add", "pref", "50", "iif", REMOTE, "lookup", "local",
            ],
        )?;
        run_cmd(
            "ip",
            &[
                family,
                "rule",
                "add",
                "pref",
                "60",
                "iif",
                "lo",
                "from",
                &remote.to_string(),
                "lookup",
                "101",
            ],
        )?;
    }
    Ok(())
}

pub struct Network<'a> {
    wg: &'a Path,
    links: Vec<&'static str>,
}

impl Drop for Network<'_> {
    fn drop(&mut self) {
        for name in &self.links {
            let _ = run_cmd("ip", &["link", "del", name]);
        }
    }
}

impl<'a> Network<'a> {
    pub fn start(
        wg: &'a Path,
        mode: Mode,
        artifacts: &TunArtifacts,
        runner: RunnerMode,
        mtu: u16,
        cpu_list: Option<&str>,
        observer: Option<crate::observer::Observer>,
    ) -> Result<(Self, PlumbdDaemon)> {
        ensure!(
            in_isolated_netns()?,
            "WireGuard paths need an isolated namespace"
        );
        let mut network = Self {
            wg,
            links: Vec::new(),
        };
        let mut settings = vec![("PLUMBD_TEST_WG_PATH", mode.label().to_owned())];
        for (name, id, key_var, addr_var, sources) in [
            (
                REMOTE,
                1,
                "WG_REMOTE_KEY",
                "WG_REMOTE_ENDPOINT",
                "192.0.2.2/32,fd00::2/128,198.18.0.2/32,2001:db8::2/128",
            ),
            (
                CLIENT,
                2,
                "WG_CLIENT_KEY",
                "WG_CLIENT_ENDPOINT",
                "198.18.0.1/32,2001:db8::1/128,192.0.2.1/32,fd00::1/128",
            ),
        ] {
            if name == CLIENT && mode != Mode::Between {
                continue;
            }
            // The test runner binds a known loopback port with a synthetic
            // key. Give each kernel peer a fresh key for every daemon run.
            let key = install_peer(
                wg,
                name,
                sources,
                &PublicKey::from(&StaticSecret::from([id; 32])),
                (Ipv4Addr::LOCALHOST, 18000 + u16::from(id)).into(),
            )?;
            network.links.push(name);
            run_cmd("ip", &["link", "set", name, "mtu", &mtu.to_string(), "up"])?;
            settings.push((
                key_var,
                key.as_bytes()
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ));
            settings.push((addr_var, format!("127.0.0.1:{}", port(wg, name)?)));
        }
        for family in ["-4", "-6"] {
            run_cmd(
                "ip",
                &[
                    family, "route", "replace", "default", "dev", REMOTE, "table", "101",
                ],
            )?;
        }
        let mut daemon = PlumbdDaemon::spawn_tun(
            artifacts,
            &TunDaemonConfig {
                path: TunPath::WireGuard(&settings),
                cpu_list,
                observer,
                ..TunDaemonConfig::new(runner, mtu)
            },
        )?;
        daemon.wait_event("wireguard_path_ready", runner.startup_timeout(30))?;
        if mode == Mode::Between {
            configure_tun_routes(CLIENT)?;
        } else {
            wait_tun_up(TUN_NAME, Duration::from_secs(5))?;
            configure_tun_routes(TUN_NAME)?;
        }
        Ok((network, daemon))
    }

    pub fn transfers(&self) -> Result<Vec<(u64, u64)>> {
        self.links
            .iter()
            .map(|name| {
                let result = Command::new(self.wg)
                    .args(["show", name, "transfer"])
                    .output()?;
                ensure!(result.status.success(), "wg show {name} transfer failed");
                let mut fields = std::str::from_utf8(&result.stdout)?
                    .split_whitespace()
                    .skip(1);
                let rx = fields.next().context("missing RX counter")?.parse()?;
                let tx = fields.next().context("missing TX counter")?.parse()?;
                ensure!(fields.next().is_none(), "expected one peer on {name}");
                Ok((rx, tx))
            })
            .collect()
    }

    pub fn check_transfers(&self, before: &[(u64, u64)], payload: u64) -> Result<()> {
        let after = self.transfers()?;
        ensure!(after.len() == before.len() && !after.is_empty());
        for ((name, &(rx, tx)), &(old_rx, old_tx)) in self.links.iter().zip(&after).zip(before) {
            ensure!(
                rx > old_rx && tx > old_tx && rx - old_rx + (tx - old_tx) >= payload,
                "{name} did not carry {payload} bytes in both directions: {before:?} -> {after:?}"
            );
        }
        Ok(())
    }
}

pub(super) fn verify(artifacts: &TunArtifacts, wg: &Path) -> Result<()> {
    configure_isolated_network("20000 65535")?;
    configure_routes()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    for runner in [RunnerMode::Native, RunnerMode::Wasi] {
        for mode in [Mode::Forward, Mode::Proxy, Mode::Between] {
            eprintln!("WireGuard {} via {}", mode.label(), runner.label());
            let (network, mut daemon) =
                Network::start(wg, mode, artifacts, runner, 1420, None, None)?;
            let mut cases = vec![
                (CLIENT_V4, REMOTE_V4, "198.18.0.2", None),
                (CLIENT_V6, REMOTE_V6, "2001:db8::2", None),
            ];
            if mode == Mode::Between {
                cases.push((
                    CLIENT_V4,
                    REMOTE_V4,
                    "198.18.0.2",
                    Some("192.0.2.1:18888".parse()?),
                ));
            }
            for (client, remote, egress, listener) in cases {
                let source = if mode == Mode::Proxy || listener.is_some() {
                    egress.parse()?
                } else {
                    client
                };
                let before = network.transfers()?;
                rt.block_on(async {
                    tokio::time::timeout(
                        Duration::from_secs(15),
                        exchange(client, remote, source, listener),
                    )
                    .await
                    .context("TCP/UDP path timed out")?
                })
                .with_context(|| {
                    format!(
                        "{client} -> {remote} via {mode:?}, listener {listener:?}\n{}",
                        daemon.logs()
                    )
                })?;
                network.check_transfers(&before, 2 * TCP_BYTES)?;
            }
            if mode == Mode::Between {
                daemon.stop_graceful(Duration::from_secs(15))?;
            } else {
                daemon.stop_tun(TUN_NAME, Duration::from_secs(15))?;
            }
        }
    }
    Ok(())
}

const TCP_BYTES: u64 = 64 * 1024;

async fn exchange(
    client: IpAddr,
    remote: IpAddr,
    expected: IpAddr,
    proxy: Option<SocketAddr>,
) -> Result<()> {
    let bind = (remote, proxy.map_or(0, |addr| addr.port()));
    let listener = TcpListener::bind(bind).await?;
    let target = proxy.unwrap_or(listener.local_addr()?);
    let tcp = if client.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    tcp.bind((client, 0).into())?;
    let mut origin = tcp.connect(target).await?;
    let payload: Vec<u8> = (0..TCP_BYTES).map(|i| (i * 13) as u8).collect();
    let local = origin.local_addr()?;
    tokio::try_join!(
        async {
            origin.write_all(&payload).await?;
            origin.shutdown().await?;
            let mut data = vec![0; payload.len()];
            origin.read_exact(&mut data).await?;
            ensure!(
                data == payload && origin.read(&mut data).await? == 0,
                "TCP response mismatch"
            );
            Ok::<_, anyhow::Error>(())
        },
        async {
            let (mut peer, from) = listener.accept().await?;
            ensure!(
                from.ip() == expected,
                "TCP source {from}, expected {expected}"
            );
            if client == expected {
                ensure!(from == local, "TCP port changed in transit");
            }
            let mut data = vec![0; payload.len()];
            peer.read_exact(&mut data).await?;
            ensure!(
                data == payload && peer.read(&mut data).await? == 0,
                "TCP request mismatch"
            );
            peer.write_all(&payload).await?;
            peer.shutdown().await?;
            Ok(())
        },
    )?;

    let recv = UdpSocket::bind(bind).await?;
    let send = UdpSocket::bind((client, 0)).await?;
    send.connect(proxy.unwrap_or(recv.local_addr()?)).await?;
    let mut data = vec![0; payload.len()];
    // The second datagram requires fragmentation on each 1420-byte link.
    for size in [1200, 4097] {
        send.send(&payload[..size]).await?;
        let (n, from) = recv.recv_from(&mut data).await?;
        ensure!(
            from.ip() == expected && data[..n] == payload[..size],
            "unexpected UDP request from {from}"
        );
        if client == expected {
            ensure!(from == send.local_addr()?, "UDP port changed in transit");
        }
        recv.send_to(&data[..n], from).await?;
        let n = send.recv(&mut data).await?;
        ensure!(data[..n] == payload[..size], "UDP response mismatch");
    }
    Ok(())
}
