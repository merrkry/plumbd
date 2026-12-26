//! Exercise both sides through the guest policy and the reference Xray binary.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const ID: &str = "355450e7-35b5-48a5-b359-3f164ba95664";
const HOST: &str = "proxy.test";
const PATH: &str = "/test/transport";

struct Keys {
    encryption: String,
    decryption: String,
}

fn generate_keys(xray: &Path) -> Result<Vec<Keys>> {
    let output = Command::new(xray).arg("vlessenc").output()?;
    ensure!(output.status.success(), "xray vlessenc failed");
    let stdout = String::from_utf8(output.stdout)?;
    let fields = |prefix: &'static str| {
        stdout.lines().filter_map(move |line| {
            line.strip_prefix(prefix)?
                .trim()
                .strip_prefix('"')?
                .strip_suffix('"')
        })
    };
    let keys = fields("\"decryption\":")
        .zip(fields("\"encryption\":"))
        .map(|(d, e)| Keys {
            encryption: e.into(),
            decryption: d.into(),
        })
        .collect::<Vec<_>>();
    ensure!(
        keys.len() == 2,
        "expected X25519 and ML-KEM key pairs from xray vlessenc"
    );
    Ok(keys)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    XrayServer,
    XrayClient,
    HttpOrigin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VlessMode {
    Raw,
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

impl VlessMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Auto => "auto",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }

    fn is_xhttp(self) -> bool {
        self != Self::Raw
    }
}

// Count the actual TCP connections carrying TLS, excluding readiness
// probes which connect directly to Xray.
async fn forward(
    listener: AsyncTcpListener,
    peer: SocketAddr,
    count: Arc<AtomicUsize>,
) -> Result<()> {
    let mut connections = JoinSet::new();
    loop {
        let (mut client, _) = listener.accept().await?;
        count.fetch_add(1, Ordering::Relaxed);
        connections.spawn(async move {
            let mut server = TcpStream::connect(peer).await?;
            tokio::io::copy_bidirectional(&mut client, &mut server).await
        });
    }
}

async fn verify_xmux(entry: SocketAddr, count: &AtomicUsize) -> Result<()> {
    let (first, mut second) = tokio::try_join!(open_echo_stream(entry), open_echo_stream(entry))?;
    ensure!(
        count.load(Ordering::Relaxed) == 1,
        "XHTTP tunnels did not share one connection"
    );
    first.set_zero_linger()?;
    drop(first);
    second.write_all(b"still open").await?;
    let mut echo = [0; 10];
    second.read_exact(&mut echo).await?;
    ensure!(&echo == b"still open", "sibling echo mismatch");
    Ok(())
}

impl InteropCtx {
    pub(super) async fn run_vless_suite(&self, xray: &Path) -> Result<()> {
        eprintln!("=== Interop: VLESS over TLS and XHTTP (Xray) ===");
        let keys = generate_keys(xray)?;
        let full = Keys {
            encryption: keys[0]
                .encryption
                .replace(".0rtt.", ".1rtt.")
                .replace(".native.", ".random."),
            decryption: keys[0]
                .decryption
                .replace(".600s.", ".0s.")
                .replace(".native.", ".random."),
        };
        let plain = Keys {
            encryption: "none".into(),
            decryption: "none".into(),
        };
        for (mode, auth) in [
            (VlessMode::Raw, &plain),
            (VlessMode::PacketUp, &keys[0]),
            (VlessMode::StreamUp, &keys[1]),
            (VlessMode::StreamOne, &full),
        ] {
            for peer in [Peer::XrayServer, Peer::XrayClient] {
                self.vless_case(xray, mode, auth, peer).await?;
            }
        }
        // Simulate the HTTP/1.1 hop between a TLS terminator and an origin.
        self.vless_case(xray, VlessMode::Auto, &plain, Peer::HttpOrigin)
            .await
    }

    async fn vless_case(
        &self,
        xray: &Path,
        mode: VlessMode,
        auth: &Keys,
        role: Peer,
    ) -> Result<()> {
        let mode_str = mode.as_str();
        let xray_server = role == Peer::XrayServer;
        let direction = match role {
            Peer::XrayServer => "plumbd -> xray",
            Peer::XrayClient => "xray -> plumbd",
            Peer::HttpOrigin => "xray -> plumbd (HTTP/1.1 origin)",
        };
        eprintln!("  [interop] vless/{mode_str} {direction}");
        let tmp = create_temp_dir("plumbd-interop-xray-")?;
        let root = tmp.path();
        let certs = self.certs.write_to(root)?;
        let monitor = if xray_server && mode.is_xhttp() {
            Some(AsyncTcpListener::bind("127.0.0.1:0").await?)
        } else {
            None
        };
        let [proxy, entry_port] = reserve_free_ports()?;
        let entry = SocketAddr::from(([127, 0, 0, 1], entry_port));
        let peer = SocketAddr::from(([127, 0, 0, 1], proxy));
        let mut relay = JoinSet::new();
        let connections = Arc::new(AtomicUsize::new(0));
        let server_addr = if let Some(listener) = monitor {
            let addr = listener.local_addr()?;
            relay.spawn(forward(listener, peer, connections.clone()));
            addr
        } else {
            peer
        };
        let mut envs = vec![("VLESS_ID", ID.into())];
        let mut stream = json!({"network":"raw","security":"tls"});
        if mode.is_xhttp() {
            envs.extend([
                ("XHTTP_MODE", mode_str.into()),
                ("XHTTP_HOST", HOST.into()),
                ("XHTTP_PATH", PATH.into()),
            ]);
            stream["network"] = json!("xhttp");
            stream["xhttpSettings"] = json!({"host":HOST,"path":PATH,"mode":mode_str});
        }
        let alpn = if mode.is_xhttp() {
            vec!["h2"]
        } else {
            vec!["http/1.1"]
        };
        let (inbound, outbound) = if xray_server {
            stream["tlsSettings"] = json!({
                "alpn": alpn,
                "certificates": [{"certificateFile": certs.leaf, "keyFile": certs.key}]
            });
            envs.extend([
                ("OUTBOUND_KIND", "vless".into()),
                ("OUTBOUND_SERVER", server_addr.to_string()),
                ("OUTBOUND_SNI", HOST.into()),
                ("OUTBOUND_CA_PEM", self.certs.ca_pem.clone()),
                ("VLESS_ENCRYPTION", auth.encryption.clone()),
                ("INBOUND_KIND", "raw".into()),
                ("INBOUND_LISTEN", entry.to_string()),
                ("INBOUND_TARGET", format!("127.0.0.1:{}", self.echo_port)),
                ("INBOUND_TRANSPORTS", "both".into()),
            ]);
            (
                json!({
                    "listen":"127.0.0.1", "port":proxy, "protocol":"vless",
                    "settings":{"clients":[{"id":ID}],"decryption":auth.decryption},
                    "streamSettings":stream
                }),
                json!({
                    "protocol":"freedom",
                    "settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"],"port":self.echo_port.to_string()}]}
                }),
            )
        } else {
            if role == Peer::HttpOrigin {
                stream["security"] = json!("none");
                envs.push(("VLESS_ORIGIN", "1".into()));
            } else {
                stream["tlsSettings"] = json!({
                    "alpn": alpn,
                    "serverName": HOST,
                    "certificates": [{"usage": "verify", "certificateFile": certs.ca}]
                });
                envs.extend([
                    ("INBOUND_CERT_PEM", self.certs.leaf_pem.clone()),
                    ("INBOUND_KEY_PEM", self.certs.leaf_key_pem.clone()),
                ]);
            }
            envs.extend([
                ("OUTBOUND_KIND", "system".into()),
                ("INBOUND_KIND", "vless".into()),
                ("INBOUND_LISTEN", peer.to_string()),
                ("VLESS_DECRYPTION", auth.decryption.clone()),
            ]);
            (
                json!({
                    "listen":"127.0.0.1", "port":entry_port, "protocol":"dokodemo-door",
                    "settings":{"address":"127.0.0.1","port":self.echo_port,"network":"tcp,udp"}
                }),
                json!({
                    "protocol":"vless",
                    "settings":{"address":"127.0.0.1","port":proxy,"id":ID,"encryption":auth.encryption},
                    "streamSettings":stream
                }),
            )
        };
        let config = root.join("config.json");
        let log = root.join("xray.log");
        fs::write(
            &config,
            serde_json::to_vec(
                &json!({"log":{"loglevel":"info","error":log},"inbounds":[inbound],"outbounds":[outbound]}),
            )?,
        )?;
        let mut cmd = Command::new(xray);
        cmd.args(["run", "-c"]).arg(config);
        let mut plumbd = self.start_plumbd(&envs)?;
        let mut child = ManagedChild::spawn("xray", cmd)?;
        let result = async {
            wait_tcp_ready(
                if xray_server { peer } else { entry },
                &mut child,
                Duration::from_secs(10),
            )
            .await?;
            if !xray_server {
                wait_udp_bound(entry_port, &mut child, Duration::from_secs(10)).await?;
            }
            // Exercise a cold pool before the larger transfers reuse 0-RTT tickets.
            if xray_server && mode.is_xhttp() {
                tokio::time::timeout(Duration::from_secs(15), verify_xmux(entry, &connections))
                    .await
                    .context("XMUX echo timeout")??;
            } else {
                verify_tcp_streams(entry, 1, 1).await?;
            }
            verify_tcp_streams(entry, 4, 64 * 1024).await?;
            if xray_server && mode == VlessMode::PacketUp {
                // Span several full POSTs and reuse their sequence slots.
                verify_tcp_streams(entry, 4, 4 * 1024 * 1024).await?;
            }
            verify_udp_datagrams(entry, &[1, 1200, 4096]).await?;
            child.ensure_running()?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        child.stop();
        result.with_context(|| {
            format!(
                "VLESS {mode_str} {direction}: {}",
                fs::read_to_string(log).unwrap_or_default()
            )
        })?;
        plumbd.stop_graceful(Duration::from_secs(15))?;
        Ok(())
    }
}
