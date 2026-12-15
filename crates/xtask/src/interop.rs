//! Interoperability with independent protocol implementations.

pub(crate) mod udp;
pub(crate) mod wireguard;
mod xray;

use crate::netns::{PlumbdDaemon, build_e2e_policy_wasm, build_host_packages, built_binary_path};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use clap::{Args, ValueEnum};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use std::{
    fs,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener as AsyncTcpListener, TcpStream, UdpSocket as AsyncUdpSocket},
    sync::oneshot,
    task::JoinSet,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InteropSuite {
    All,
    Http,
    Socks5,
    Ss2022,
    Anytls,
    Vless,
    Hysteria2,
    Wireguard,
}

#[derive(Debug, Args)]
pub struct InteropArgs {
    /// Path to `sing-box` binary (auto-discovered from `PATH` or `SING_BOX_BIN` if omitted).
    #[arg(long)]
    pub sing_box: Option<PathBuf>,
    /// Path to `hysteria` binary (auto-discovered from `PATH` or `HYSTERIA_BIN` if omitted).
    #[arg(long)]
    pub hysteria: Option<PathBuf>,
    /// Path to Xray-core (also discovered via XRAY_BIN or PATH).
    #[arg(long)]
    pub xray: Option<PathBuf>,
    /// Path to WireGuard's `wg` tool (also discovered via WG_BIN or PATH).
    #[arg(long)]
    pub wg: Option<PathBuf>,
    /// Protocol suite to execute.
    #[arg(long, value_enum, default_value_t = InteropSuite::All)]
    pub suite: InteropSuite,
    /// Fail if a requested external peer binary is missing.
    #[arg(long, default_value_t = false)]
    pub require_all: bool,
    /// Build release `plumbd` and WASI policy binaries instead of debug.
    #[arg(long, default_value_t = false)]
    pub release: bool,
}

struct CertBundle {
    ca_pem: String,
    leaf_pem: String,
    leaf_key_pem: String,
}

/// Generate a P-256 EC CA (`CA:TRUE`) and signed P-256 server leaf (`CA:FALSE`,
/// `serverAuth`, SAN `DNS:proxy.test`) compatible with strict `rustls-webpki`,
/// `sing-box`, and `hysteria`.
fn generate_cert_bundle() -> Result<CertBundle> {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "plumbd-interop-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut leaf_params = CertificateParams::new(vec!["proxy.test".to_owned()])?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    Ok(CertBundle {
        ca_pem: ca_cert.pem(),
        leaf_pem: leaf_cert.pem(),
        leaf_key_pem: leaf_key.serialize_pem(),
    })
}

fn find_binary(explicit: Option<&PathBuf>, env_key: &str, name: &str) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.clone());
    }
    if let Ok(v) = std::env::var(env_key)
        && !v.is_empty()
    {
        return Some(PathBuf::from(v));
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn reserve_free_port() -> Result<u16> {
    for _ in 0..128 {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("could not reserve a free loopback TCP+UDP port")
}

struct ManagedChild {
    child: Child,
    label: String,
}

impl ManagedChild {
    fn spawn(label: impl Into<String>, mut cmd: Command) -> Result<Self> {
        let label = label.into();
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawn {label}"))?;
        Ok(Self { child, label })
    }

    fn ensure_running(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            bail!("{} exited unexpectedly with {status}", self.label);
        }
        Ok(())
    }

    fn stop(mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{ts}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn wait_tcp_ready(
    addr: SocketAddr,
    child: &mut ManagedChild,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        child.ensure_running()?;
        if TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    bail!("timed out waiting for {} on {addr}", child.label);
}

async fn wait_udp_bound(port: u16, child: &mut ManagedChild, timeout: Duration) -> Result<()> {
    let needle = format!(":{port:04X} ");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        child.ensure_running()?;
        if let Ok(table) = fs::read_to_string("/proc/net/udp")
            && table.contains(&needle)
        {
            return Ok(());
        }
        if let Ok(table6) = fs::read_to_string("/proc/net/udp6")
            && table6.contains(&needle)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    bail!("timed out waiting for {} UDP port {port}", child.label);
}

/// Start dual TCP + UDP loopback echo servers.
/// TCP echoes a server-first greeting `"ready\n"` followed by all bytes sent by the client.
/// UDP echoes every datagram back to its sender.
async fn start_echo_server() -> Result<(u16, oneshot::Sender<()>, tokio::task::JoinHandle<()>)> {
    let port = reserve_free_port()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let tcp = AsyncTcpListener::bind(addr).await?;
    let udp = AsyncUdpSocket::bind(addr).await?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = tcp.accept() => {
                    if let Ok((mut stream, _)) = res {
                        conns.spawn(async move {
                            if stream.write_all(b"ready\n").await.is_err() {
                                return;
                            }
                            let mut chunk = vec![0u8; 32 * 1024];
                            loop {
                                match stream.read(&mut chunk).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if stream.write_all(&chunk[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                }
                res = udp.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        let _ = udp.send_to(&buf[..n], peer).await;
                    }
                }
            }
        }
        conns.abort_all();
    });
    Ok((port, stop_tx, handle))
}

async fn verify_tcp_streams(entry: SocketAddr, count: usize, payload_len: usize) -> Result<()> {
    let mut set = JoinSet::new();
    for idx in 0..count {
        set.spawn(async move {
            let mut stream =
                tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(entry))
                    .await
                    .context("TCP connect timeout")??;
            stream.set_nodelay(true)?;
            let mut greeting = [0u8; 6];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut greeting))
                .await
                .context("TCP greeting timeout")??;
            ensure!(&greeting == b"ready\n", "unexpected greeting: {greeting:?}");

            let payload: Vec<u8> = (0..payload_len)
                .map(|i| ((i + idx * 31) & 0xFF) as u8)
                .collect();
            let (mut reader, mut writer) = stream.into_split();
            let expected = payload.clone();
            let write_fut = async move {
                writer.write_all(&payload).await?;
                writer.flush().await?;
                Ok::<_, anyhow::Error>(writer)
            };
            let read_fut = async move {
                let mut got = vec![0u8; expected.len()];
                reader.read_exact(&mut got).await?;
                ensure!(got == expected, "TCP echo mismatch on stream {idx}");
                Ok::<_, anyhow::Error>(reader)
            };
            let (mut writer, _reader) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::try_join!(write_fut, read_fut)
            })
            .await
            .context("TCP echo timeout")??;
            // Close after receiving the full echo (sing-box 1.14 truncates on early half-close).
            let _ = writer.shutdown().await;
            Ok::<_, anyhow::Error>(())
        });
    }
    while let Some(res) = set.join_next().await {
        res??;
    }
    Ok(())
}

async fn verify_udp_datagrams(entry: SocketAddr, sizes: &[usize]) -> Result<()> {
    let mut set = JoinSet::new();
    for idx in 0..4usize {
        let sizes = sizes.to_vec();
        set.spawn(async move {
            let sock = AsyncUdpSocket::bind("127.0.0.1:0").await?;
            sock.connect(entry).await?;
            let mut recv_buf = vec![0u8; 65536];
            for (seq, &size) in sizes.iter().enumerate() {
                let payload: Vec<u8> = (0..size)
                    .map(|i| ((i + idx * 17 + seq * 7) & 0xFF) as u8)
                    .collect();
                sock.send(&payload).await?;
                let n = tokio::time::timeout(Duration::from_secs(10), sock.recv(&mut recv_buf))
                    .await
                    .with_context(|| format!("UDP echo timeout (flow={idx}, size={size})"))??;
                ensure!(
                    recv_buf[..n] == payload[..],
                    "UDP echo mismatch (flow={idx}, size={size})"
                );
            }
            Ok::<_, anyhow::Error>(())
        });
    }
    while let Some(res) = set.join_next().await {
        res??;
    }
    Ok(())
}

fn build_interop_binaries(root: &Path, release: bool) -> Result<(PathBuf, PathBuf)> {
    build_host_packages(root, &["plumbd-cli"], release)?;
    let policy_wasm = build_e2e_policy_wasm(root, release)?;
    Ok((built_binary_path(root, "plumbd", release), policy_wasm))
}

struct InteropCtx {
    plumbd_bin: PathBuf,
    policy_wasm: PathBuf,
    echo_port: u16,
    certs: Arc<CertBundle>,
}

impl InteropCtx {
    /// Test `plumbd (client) -> sing-box (server)`.
    async fn run_plumbd_to_singbox(
        &self,
        label: &str,
        sing_box: &Path,
        sb_inbound: Value,
        plumbd_envs: Vec<(&str, String)>,
        udp_sizes: Option<&[usize]>,
        proxy_port: u16,
    ) -> Result<()> {
        eprintln!("  [interop] {label}");
        let tmp = TempDirGuard::create("plumbd-interop-sb-srv")?;
        let sb_cfg_path = tmp.path().join("sing-box.json");
        let sb_cfg = json!({
            "log": { "level": "warn" },
            "inbounds": [sb_inbound],
            "outbounds": [{ "type": "direct", "tag": "direct", "udp_fragment": true }]
        });
        fs::write(&sb_cfg_path, serde_json::to_vec_pretty(&sb_cfg)?)?;

        let mut sb_cmd = Command::new(sing_box);
        sb_cmd.args(["run", "-c", &sb_cfg_path.to_string_lossy()]);
        let mut sb = ManagedChild::spawn(format!("sing-box server ({label})"), sb_cmd)?;
        wait_tcp_ready(
            SocketAddr::from(([127, 0, 0, 1], proxy_port)),
            &mut sb,
            Duration::from_secs(10),
        )
        .await?;

        let entry_port = reserve_free_port()?;
        let mut envs = vec![
            ("INBOUND_KIND", "direct".to_owned()),
            ("INBOUND_LISTEN", format!("127.0.0.1:{entry_port}")),
            ("INBOUND_TARGET", format!("127.0.0.1:{}", self.echo_port)),
            (
                "INBOUND_TRANSPORTS",
                if udp_sizes.is_some() { "both" } else { "tcp" }.to_owned(),
            ),
        ];
        envs.extend(plumbd_envs);

        let log_filter =
            std::env::var("PLUMBD_INTEROP_LOG").unwrap_or_else(|_| "warn,plumbd=info".to_owned());
        let mut plumbd = PlumbdDaemon::spawn_policy(
            &self.plumbd_bin,
            &self.policy_wasm,
            &envs,
            10,
            &log_filter,
        )?;
        plumbd.wait_event("inbound_listening", Duration::from_secs(15))?;

        let entry = SocketAddr::from(([127, 0, 0, 1], entry_port));
        verify_tcp_streams(entry, 4, 64 * 1024).await?;
        if let Some(sizes) = udp_sizes {
            verify_udp_datagrams(entry, sizes).await?;
        }

        plumbd.stop_graceful(Duration::from_secs(10))?;
        sb.stop();
        Ok(())
    }

    /// Test `sing-box (client) -> plumbd (server)`.
    async fn run_singbox_to_plumbd(
        &self,
        label: &str,
        sing_box: &Path,
        sb_outbound: Value,
        plumbd_envs: Vec<(&str, String)>,
        udp_sizes: Option<&[usize]>,
    ) -> Result<()> {
        eprintln!("  [interop] {label}");
        let mut envs = vec![("OUTBOUND_KIND", "system".to_owned())];
        envs.extend(plumbd_envs);

        let log_filter =
            std::env::var("PLUMBD_INTEROP_LOG").unwrap_or_else(|_| "warn,plumbd=info".to_owned());
        let mut plumbd = PlumbdDaemon::spawn_policy(
            &self.plumbd_bin,
            &self.policy_wasm,
            &envs,
            10,
            &log_filter,
        )?;
        plumbd.wait_event("inbound_listening", Duration::from_secs(15))?;

        let entry_port = reserve_free_port()?;
        let tmp = TempDirGuard::create("plumbd-interop-sb-cli")?;
        let sb_cfg_path = tmp.path().join("sing-box.json");
        let sb_cfg = json!({
            "log": { "level": "warn" },
            "inbounds": [{
                "type": "direct",
                "tag": "entry",
                "listen": "127.0.0.1",
                "listen_port": entry_port,
                "override_address": "127.0.0.1",
                "override_port": self.echo_port
            }],
            "outbounds": [sb_outbound]
        });
        fs::write(&sb_cfg_path, serde_json::to_vec_pretty(&sb_cfg)?)?;

        let mut sb_cmd = Command::new(sing_box);
        sb_cmd.args(["run", "-c", &sb_cfg_path.to_string_lossy()]);
        let mut sb = ManagedChild::spawn(format!("sing-box client ({label})"), sb_cmd)?;
        let entry = SocketAddr::from(([127, 0, 0, 1], entry_port));
        wait_tcp_ready(entry, &mut sb, Duration::from_secs(10)).await?;

        verify_tcp_streams(entry, 4, 64 * 1024).await?;
        if let Some(sizes) = udp_sizes {
            verify_udp_datagrams(entry, sizes).await?;
        }

        sb.stop();
        plumbd.stop_graceful(Duration::from_secs(10))?;
        Ok(())
    }

    async fn run_http_suite(&self, sing_box: &Path) -> Result<()> {
        eprintln!("=== Interop: HTTP/1.1 CONNECT (sing-box) ===");
        for auth in [false, true] {
            let suffix = if auth { "auth" } else { "no-auth" };

            // plumbd -> sing-box
            let p = reserve_free_port()?;
            let mut sb_in = json!({
                "type": "http",
                "listen": "127.0.0.1",
                "listen_port": p,
            });
            let mut envs = vec![
                ("OUTBOUND_KIND", "http".to_owned()),
                ("OUTBOUND_SERVER", format!("127.0.0.1:{p}")),
            ];
            if auth {
                sb_in["users"] = json!([{ "username": "alice", "password": "secret" }]);
                envs.push(("OUTBOUND_USER", "alice".to_owned()));
                envs.push(("OUTBOUND_PASS", "secret".to_owned()));
            }
            self.run_plumbd_to_singbox(
                &format!("http/{suffix} plumbd -> sing-box"),
                sing_box,
                sb_in,
                envs,
                None,
                p,
            )
            .await?;

            // sing-box -> plumbd
            let p = reserve_free_port()?;
            let mut sb_out = json!({
                "type": "http",
                "server": "127.0.0.1",
                "server_port": p,
            });
            let mut envs = vec![
                ("INBOUND_KIND", "http".to_owned()),
                ("INBOUND_LISTEN", format!("127.0.0.1:{p}")),
            ];
            if auth {
                sb_out["username"] = json!("alice");
                sb_out["password"] = json!("secret");
                envs.push(("INBOUND_USER", "alice".to_owned()));
                envs.push(("INBOUND_PASS", "secret".to_owned()));
            }
            self.run_singbox_to_plumbd(
                &format!("http/{suffix} sing-box -> plumbd"),
                sing_box,
                sb_out,
                envs,
                None,
            )
            .await?;
        }
        Ok(())
    }

    async fn run_socks5_suite(&self, sing_box: &Path) -> Result<()> {
        eprintln!("=== Interop: SOCKS5 TCP+UDP (sing-box) ===");
        for auth in [false, true] {
            let suffix = if auth { "auth" } else { "no-auth" };

            // plumbd -> sing-box
            let p = reserve_free_port()?;
            let mut sb_in = json!({
                "type": "socks",
                "listen": "127.0.0.1",
                "listen_port": p,
            });
            let mut envs = vec![
                ("OUTBOUND_KIND", "socks5".to_owned()),
                ("OUTBOUND_SERVER", format!("127.0.0.1:{p}")),
            ];
            if auth {
                sb_in["users"] = json!([{ "username": "bob", "password": "pw123" }]);
                envs.push(("OUTBOUND_USER", "bob".to_owned()));
                envs.push(("OUTBOUND_PASS", "pw123".to_owned()));
            }
            self.run_plumbd_to_singbox(
                &format!("socks5/{suffix} plumbd -> sing-box"),
                sing_box,
                sb_in,
                envs,
                Some(&[1, 1200, 8192]),
                p,
            )
            .await?;

            // sing-box -> plumbd
            let p = reserve_free_port()?;
            let mut sb_out = json!({
                "type": "socks",
                "server": "127.0.0.1",
                "server_port": p,
                "version": "5",
            });
            let mut envs = vec![
                ("INBOUND_KIND", "socks5".to_owned()),
                ("INBOUND_LISTEN", format!("127.0.0.1:{p}")),
            ];
            if auth {
                sb_out["username"] = json!("bob");
                sb_out["password"] = json!("pw123");
                envs.push(("INBOUND_USER", "bob".to_owned()));
                envs.push(("INBOUND_PASS", "pw123".to_owned()));
            }
            self.run_singbox_to_plumbd(
                &format!("socks5/{suffix} sing-box -> plumbd"),
                sing_box,
                sb_out,
                envs,
                Some(&[1, 1200, 8192]),
            )
            .await?;
        }
        Ok(())
    }

    async fn run_ss2022_suite(&self, sing_box: &Path) -> Result<()> {
        eprintln!("=== Interop: Shadowsocks 2022 single-user & multi-user EIH (sing-box) ===");
        let key16_a = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
        let key16_b = base64::engine::general_purpose::STANDARD.encode([0x22u8; 16]);
        let key32_a = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
        let key32_b = base64::engine::general_purpose::STANDARD.encode([0x44u8; 32]);

        // 1. All 3 single-user ciphers both directions.
        for (method, key) in [
            ("2022-blake3-aes-128-gcm", &key16_a),
            ("2022-blake3-aes-256-gcm", &key32_a),
            ("2022-blake3-chacha20-poly1305", &key32_a),
        ] {
            // plumbd -> sing-box
            let p = reserve_free_port()?;
            self.run_plumbd_to_singbox(
                &format!("ss2022/{method} plumbd -> sing-box"),
                sing_box,
                json!({
                    "type": "shadowsocks",
                    "listen": "127.0.0.1",
                    "listen_port": p,
                    "method": method,
                    "password": key,
                }),
                vec![
                    ("OUTBOUND_KIND", "ss2022".to_owned()),
                    ("OUTBOUND_SERVER", format!("127.0.0.1:{p}")),
                    ("OUTBOUND_METHOD", method.to_owned()),
                    ("OUTBOUND_PASSWORD", key.clone()),
                ],
                Some(&[1, 1200, 8192]),
                p,
            )
            .await?;

            // sing-box -> plumbd
            let p = reserve_free_port()?;
            self.run_singbox_to_plumbd(
                &format!("ss2022/{method} sing-box -> plumbd"),
                sing_box,
                json!({
                    "type": "shadowsocks",
                    "server": "127.0.0.1",
                    "server_port": p,
                    "method": method,
                    "password": key,
                }),
                vec![
                    ("INBOUND_KIND", "ss2022".to_owned()),
                    ("INBOUND_LISTEN", format!("127.0.0.1:{p}")),
                    ("INBOUND_METHOD", method.to_owned()),
                    ("INBOUND_PASSWORD", key.clone()),
                ],
                Some(&[1, 1200, 8192]),
            )
            .await?;
        }

        // 2. Multi-user EIH for AES-128-GCM and AES-256-GCM both directions.
        for (method, srv_key, usr_key) in [
            ("2022-blake3-aes-128-gcm", &key16_a, &key16_b),
            ("2022-blake3-aes-256-gcm", &key32_a, &key32_b),
        ] {
            let client_chain = format!("{srv_key}:{usr_key}");

            // plumbd -> sing-box
            let p = reserve_free_port()?;
            self.run_plumbd_to_singbox(
                &format!("ss2022-eih/{method} plumbd -> sing-box"),
                sing_box,
                json!({
                    "type": "shadowsocks",
                    "listen": "127.0.0.1",
                    "listen_port": p,
                    "method": method,
                    "password": srv_key,
                    "users": [{ "name": "alice", "password": usr_key }],
                }),
                vec![
                    ("OUTBOUND_KIND", "ss2022".to_owned()),
                    ("OUTBOUND_SERVER", format!("127.0.0.1:{p}")),
                    ("OUTBOUND_METHOD", method.to_owned()),
                    ("OUTBOUND_PASSWORD", client_chain.clone()),
                ],
                Some(&[1, 1200, 8192]),
                p,
            )
            .await?;

            // sing-box -> plumbd
            let p = reserve_free_port()?;
            self.run_singbox_to_plumbd(
                &format!("ss2022-eih/{method} sing-box -> plumbd"),
                sing_box,
                json!({
                    "type": "shadowsocks",
                    "server": "127.0.0.1",
                    "server_port": p,
                    "method": method,
                    "password": client_chain,
                }),
                vec![
                    ("INBOUND_KIND", "ss2022".to_owned()),
                    ("INBOUND_LISTEN", format!("127.0.0.1:{p}")),
                    ("INBOUND_METHOD", method.to_owned()),
                    ("INBOUND_PASSWORD", srv_key.clone()),
                    ("INBOUND_USERS", format!("alice={usr_key}")),
                ],
                Some(&[1, 1200, 8192]),
            )
            .await?;
        }
        Ok(())
    }

    async fn run_anytls_suite(&self, sing_box: &Path) -> Result<()> {
        eprintln!("=== Interop: AnyTLS v2 TCP+UoT (sing-box) ===");
        let cert_dir = TempDirGuard::create("plumbd-interop-anytls-certs")?;
        let ca_path = cert_dir.path().join("ca.pem");
        let leaf_path = cert_dir.path().join("leaf.pem");
        let key_path = cert_dir.path().join("leaf.key");
        fs::write(&ca_path, &self.certs.ca_pem)?;
        fs::write(&leaf_path, &self.certs.leaf_pem)?;
        fs::write(&key_path, &self.certs.leaf_key_pem)?;

        // plumbd -> sing-box
        let p = reserve_free_port()?;
        self.run_plumbd_to_singbox(
            "anytls plumbd -> sing-box",
            sing_box,
            json!({
                "type": "anytls",
                "listen": "127.0.0.1",
                "listen_port": p,
                "users": [{ "password": "anytls-interop-password" }],
                "tls": {
                    "enabled": true,
                    "certificate_path": leaf_path,
                    "key_path": key_path,
                }
            }),
            vec![
                ("OUTBOUND_KIND", "anytls".to_owned()),
                ("OUTBOUND_SERVER", format!("127.0.0.1:{p}")),
                ("OUTBOUND_PASSWORD", "anytls-interop-password".to_owned()),
                ("OUTBOUND_SNI", "proxy.test".to_owned()),
                ("OUTBOUND_CA_PEM", self.certs.ca_pem.clone()),
            ],
            Some(&[1, 1200, 8192]),
            p,
        )
        .await?;

        // sing-box -> plumbd
        let p = reserve_free_port()?;
        self.run_singbox_to_plumbd(
            "anytls sing-box -> plumbd",
            sing_box,
            json!({
                "type": "anytls",
                "server": "127.0.0.1",
                "server_port": p,
                "password": "anytls-interop-password",
                "tls": {
                    "enabled": true,
                    "server_name": "proxy.test",
                    "certificate_path": ca_path,
                }
            }),
            vec![
                ("INBOUND_KIND", "anytls".to_owned()),
                ("INBOUND_LISTEN", format!("127.0.0.1:{p}")),
                ("INBOUND_PASSWORD", "anytls-interop-password".to_owned()),
                ("INBOUND_CERT_PEM", self.certs.leaf_pem.clone()),
                ("INBOUND_KEY_PEM", self.certs.leaf_key_pem.clone()),
            ],
            Some(&[1, 1200, 8192]),
        )
        .await?;
        Ok(())
    }

    async fn run_hysteria2_suite(&self, hysteria: &Path) -> Result<()> {
        eprintln!("=== Interop: Hysteria 2 plain & Salamander (hysteria) ===");
        let cert_dir = TempDirGuard::create("plumbd-interop-hy2-certs")?;
        let ca_path = cert_dir.path().join("ca.pem");
        let leaf_path = cert_dir.path().join("leaf.pem");
        let key_path = cert_dir.path().join("leaf.key");
        fs::write(&ca_path, &self.certs.ca_pem)?;
        fs::write(&leaf_path, &self.certs.leaf_pem)?;
        fs::write(&key_path, &self.certs.leaf_key_pem)?;

        for obfs in [None, Some("salamander-interop-key")] {
            let mode = if obfs.is_some() {
                "salamander"
            } else {
                "plain"
            };

            // 1. plumbd -> hysteria server
            {
                let label = format!("hysteria2/{mode} plumbd -> hysteria");
                eprintln!("  [interop] {label}");
                let proxy_port = reserve_free_port()?;
                let entry_port = reserve_free_port()?;
                let tmp = TempDirGuard::create("plumbd-interop-hy2-srv")?;
                let cfg_path = tmp.path().join("server.json");
                let mut srv_cfg = json!({
                    "listen": format!("127.0.0.1:{proxy_port}"),
                    "tls": { "cert": leaf_path, "key": key_path },
                    "auth": { "type": "password", "password": "hy2-interop-password" },
                    "ignoreClientBandwidth": true,
                });
                if let Some(pwd) = obfs {
                    srv_cfg["obfs"] = json!({
                        "type": "salamander",
                        "salamander": { "password": pwd }
                    });
                }
                fs::write(&cfg_path, serde_json::to_vec_pretty(&srv_cfg)?)?;

                let mut cmd = Command::new(hysteria);
                cmd.args(["server", "-c", &cfg_path.to_string_lossy()]);
                let mut hy = ManagedChild::spawn(format!("hysteria server ({mode})"), cmd)?;
                wait_udp_bound(proxy_port, &mut hy, Duration::from_secs(10)).await?;

                let mut envs = vec![
                    ("INBOUND_KIND", "direct".to_owned()),
                    ("INBOUND_LISTEN", format!("127.0.0.1:{entry_port}")),
                    ("INBOUND_TARGET", format!("127.0.0.1:{}", self.echo_port)),
                    ("INBOUND_TRANSPORTS", "both".to_owned()),
                    ("OUTBOUND_KIND", "hysteria2".to_owned()),
                    ("OUTBOUND_SERVER", format!("127.0.0.1:{proxy_port}")),
                    ("OUTBOUND_PASSWORD", "hy2-interop-password".to_owned()),
                    ("OUTBOUND_SNI", "proxy.test".to_owned()),
                    ("OUTBOUND_CA_PEM", self.certs.ca_pem.clone()),
                ];
                if let Some(pwd) = obfs {
                    envs.push(("OUTBOUND_OBFS_PASSWORD", pwd.to_owned()));
                }
                let mut plumbd = PlumbdDaemon::spawn_policy(
                    &self.plumbd_bin,
                    &self.policy_wasm,
                    &envs,
                    10,
                    "warn,plumbd=info",
                )?;
                plumbd.wait_event("inbound_listening", Duration::from_secs(15))?;

                let entry = SocketAddr::from(([127, 0, 0, 1], entry_port));
                verify_tcp_streams(entry, 4, 64 * 1024).await?;
                // Official hysteria uses 4 KiB UDP buffers; test 1B and 2048B.
                verify_udp_datagrams(entry, &[1, 2048]).await?;

                plumbd.stop_graceful(Duration::from_secs(10))?;
                hy.stop();
            }

            // 2. hysteria client -> plumbd server
            {
                let label = format!("hysteria2/{mode} hysteria -> plumbd");
                eprintln!("  [interop] {label}");
                let proxy_port = reserve_free_port()?;
                let entry_tcp = reserve_free_port()?;
                let entry_udp = reserve_free_port()?;

                let mut envs = vec![
                    ("OUTBOUND_KIND", "system".to_owned()),
                    ("INBOUND_KIND", "hysteria2".to_owned()),
                    ("INBOUND_LISTEN", format!("127.0.0.1:{proxy_port}")),
                    ("INBOUND_PASSWORD", "hy2-interop-password".to_owned()),
                    ("INBOUND_CERT_PEM", self.certs.leaf_pem.clone()),
                    ("INBOUND_KEY_PEM", self.certs.leaf_key_pem.clone()),
                ];
                if let Some(pwd) = obfs {
                    envs.push(("INBOUND_OBFS_PASSWORD", pwd.to_owned()));
                }
                let mut plumbd = PlumbdDaemon::spawn_policy(
                    &self.plumbd_bin,
                    &self.policy_wasm,
                    &envs,
                    10,
                    "warn,plumbd=info",
                )?;
                plumbd.wait_event("inbound_listening", Duration::from_secs(15))?;

                let tmp = TempDirGuard::create("plumbd-interop-hy2-cli")?;
                let cfg_path = tmp.path().join("client.json");
                let mut cli_cfg = json!({
                    "server": format!("127.0.0.1:{proxy_port}"),
                    "auth": "hy2-interop-password",
                    "tls": { "sni": "proxy.test", "ca": ca_path },
                    "tcpForwarding": [{
                        "listen": format!("127.0.0.1:{entry_tcp}"),
                        "remote": format!("127.0.0.1:{}", self.echo_port),
                    }],
                    "udpForwarding": [{
                        "listen": format!("127.0.0.1:{entry_udp}"),
                        "remote": format!("127.0.0.1:{}", self.echo_port),
                    }],
                });
                if let Some(pwd) = obfs {
                    cli_cfg["obfs"] = json!({
                        "type": "salamander",
                        "salamander": { "password": pwd }
                    });
                }
                fs::write(&cfg_path, serde_json::to_vec_pretty(&cli_cfg)?)?;

                let mut cmd = Command::new(hysteria);
                cmd.args([
                    "client",
                    "--disable-update-check",
                    "-c",
                    &cfg_path.to_string_lossy(),
                ]);
                let mut hy = ManagedChild::spawn(format!("hysteria client ({mode})"), cmd)?;
                let tcp_addr = SocketAddr::from(([127, 0, 0, 1], entry_tcp));
                let udp_addr = SocketAddr::from(([127, 0, 0, 1], entry_udp));
                wait_tcp_ready(tcp_addr, &mut hy, Duration::from_secs(10)).await?;
                wait_udp_bound(entry_udp, &mut hy, Duration::from_secs(10)).await?;

                verify_tcp_streams(tcp_addr, 4, 64 * 1024).await?;
                verify_udp_datagrams(udp_addr, &[1, 2048]).await?;

                hy.stop();
                plumbd.stop_graceful(Duration::from_secs(10))?;
            }
        }
        Ok(())
    }
}

pub(super) fn find_sing_box(explicit: Option<&PathBuf>) -> Option<PathBuf> {
    find_binary(explicit, "SING_BOX_BIN", "sing-box")
}

pub(super) fn find_wg(explicit: Option<&PathBuf>) -> Option<PathBuf> {
    find_binary(explicit, "WG_BIN", "wg")
}

pub fn run(root: &Path, args: InteropArgs) -> Result<()> {
    if matches!(args.suite, InteropSuite::All | InteropSuite::Wireguard) {
        if let Some(wg) = find_wg(args.wg.as_ref()) {
            wireguard::run(root, &wg, args.release)?;
        } else if args.require_all {
            bail!("--require-all set, but `wg` was not found (set --wg or WG_BIN)");
        } else {
            eprintln!("xtask interop: `wg` not found, skipping WireGuard");
        }
        if args.suite == InteropSuite::Wireguard {
            return Ok(());
        }
    }
    let sing_box = find_sing_box(args.sing_box.as_ref());
    let hysteria = find_binary(args.hysteria.as_ref(), "HYSTERIA_BIN", "hysteria");

    let need_sb = matches!(
        args.suite,
        InteropSuite::All
            | InteropSuite::Http
            | InteropSuite::Socks5
            | InteropSuite::Ss2022
            | InteropSuite::Anytls
    );
    let xray = find_binary(args.xray.as_ref(), "XRAY_BIN", "xray");
    let need_xray = matches!(args.suite, InteropSuite::All | InteropSuite::Vless);
    let need_hy = matches!(args.suite, InteropSuite::All | InteropSuite::Hysteria2);

    if args.require_all {
        if need_xray && xray.is_none() {
            bail!("--require-all set, but `xray` was not found (set --xray or XRAY_BIN)");
        }
        if need_sb && sing_box.is_none() {
            bail!(
                "--require-all set, but `sing-box` was not found (set --sing-box or SING_BOX_BIN)"
            );
        }
        if need_hy && hysteria.is_none() {
            bail!(
                "--require-all set, but `hysteria` was not found (set --hysteria or HYSTERIA_BIN)"
            );
        }
    }

    if (!need_xray || xray.is_none())
        && (!need_sb || sing_box.is_none())
        && (!need_hy || hysteria.is_none())
    {
        eprintln!(
            "xtask interop: skipping (no requested external peer found; pass --require-all to fail)"
        );
        return Ok(());
    }

    let (plumbd_bin, policy_wasm) = build_interop_binaries(root, args.release)?;
    let certs = Arc::new(generate_cert_bundle()?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let (echo_port, echo_stop, echo_task) = start_echo_server().await?;
        let ctx = InteropCtx {
            plumbd_bin,
            policy_wasm,
            echo_port,
            certs,
        };

        if need_sb {
            if let Some(sb) = &sing_box {
                match args.suite {
                    InteropSuite::All => {
                        ctx.run_http_suite(sb).await?;
                        ctx.run_socks5_suite(sb).await?;
                        ctx.run_ss2022_suite(sb).await?;
                        ctx.run_anytls_suite(sb).await?;
                    }
                    InteropSuite::Http => ctx.run_http_suite(sb).await?,
                    InteropSuite::Socks5 => ctx.run_socks5_suite(sb).await?,
                    InteropSuite::Ss2022 => ctx.run_ss2022_suite(sb).await?,
                    InteropSuite::Anytls => ctx.run_anytls_suite(sb).await?,
                    InteropSuite::Hysteria2 | InteropSuite::Vless | InteropSuite::Wireguard => {}
                }
            } else {
                eprintln!("xtask interop: `sing-box` not found, skipping sing-box suites");
            }
        }

        if need_xray {
            if let Some(binary) = xray {
                ctx.run_vless_suite(&binary).await?;
            } else {
                eprintln!("xtask interop: xray unavailable, skipping VLESS");
            }
        }
        if need_hy {
            if let Some(hy) = &hysteria {
                ctx.run_hysteria2_suite(hy).await?;
            } else {
                eprintln!("xtask interop: `hysteria` not found, skipping hysteria2 suite");
            }
        }

        let _ = echo_stop.send(());
        let _ = echo_task.await;
        Ok::<_, anyhow::Error>(())
    })?;

    eprintln!("=== Interop suite passed ===");
    Ok(())
}
