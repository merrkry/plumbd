//! Keep the application boundary (two independent SOCKS5 associations) fixed
//! while swapping either end of the encrypted relay.
use super::{
    CertBundle, ManagedChild, TempDirGuard, generate_cert_bundle, wait_tcp_ready, wait_udp_bound,
};
use crate::netns::{PlumbdDaemon, TunArtifacts};
use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use serde_json::{Value, json};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    process::Command,
    time::Duration,
};
use tokio::runtime::Runtime;

// The network namespace is private and its ephemeral range starts at 20000.
const ENTRY: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 13001));
const RELAY: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 13002));
const METHOD: &str = "2022-blake3-aes-128-gcm";
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
enum Protocol {
    Ss2022,
    AnyTls,
    Hysteria2,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Ss2022 => "ss2022",
            Self::AnyTls => "anytls",
            Self::Hysteria2 => "hysteria2",
        }
    }

    fn password(self) -> String {
        match self {
            Self::Ss2022 => base64::engine::general_purpose::STANDARD.encode([0x11; 16]),
            _ => "udp-conformance".into(),
        }
    }
}

#[derive(Clone, Copy)]
enum Role {
    Direct,
    Client(Protocol),
    Server(Protocol),
}

impl Role {
    fn listen(self) -> SocketAddr {
        match self {
            Self::Server(_) => RELAY,
            _ => ENTRY,
        }
    }

    fn plumbd(self, certs: &CertBundle) -> Vec<(&'static str, String)> {
        let mut env = vec![("INBOUND_LISTEN", self.listen().to_string())];
        match self {
            Self::Direct | Self::Client(_) => env.push(("INBOUND_KIND", "socks5".into())),
            Self::Server(p) => {
                env.push(("INBOUND_KIND", p.name().into()));
                env.push(("INBOUND_PASSWORD", p.password()));
                match p {
                    Protocol::Ss2022 => env.push(("INBOUND_METHOD", METHOD.into())),
                    _ => env.extend([
                        ("INBOUND_CERT_PEM", certs.leaf_pem.clone()),
                        ("INBOUND_KEY_PEM", certs.leaf_key_pem.clone()),
                    ]),
                }
            }
        }
        if let Self::Client(p) = self {
            env.extend([
                ("OUTBOUND_KIND", p.name().into()),
                ("OUTBOUND_SERVER", RELAY.to_string()),
                ("OUTBOUND_PASSWORD", p.password()),
            ]);
            match p {
                Protocol::Ss2022 => env.push(("OUTBOUND_METHOD", METHOD.into())),
                _ => env.extend([
                    ("OUTBOUND_SNI", "proxy.test".into()),
                    ("OUTBOUND_CA_PEM", certs.ca_pem.clone()),
                ]),
            }
        }
        env
    }

    fn sing_box(self, certs: &CertBundle) -> Value {
        let mut inbound = json!({"type": "socks"});
        let mut outbound = json!({"type": "direct"});
        match self {
            Self::Direct => {}
            Self::Server(p) => {
                inbound = match p {
                    Protocol::Ss2022 => {
                        json!({"type":"shadowsocks", "method":METHOD, "password":p.password()})
                    }
                    _ => json!({
                        "type":p.name(), "users":[{"password":p.password()}],
                        "tls":{"enabled":true, "certificate":certs.leaf_pem, "key":certs.leaf_key_pem}
                    }),
                };
            }
            Self::Client(p) => {
                outbound = match p {
                    Protocol::Ss2022 => json!({"type":"shadowsocks", "method":METHOD}),
                    _ => json!({
                        "type":p.name(),
                        "tls":{"enabled":true, "server_name":"proxy.test", "certificate":certs.ca_pem}
                    }),
                };
                outbound["password"] = json!(p.password());
                outbound["server"] = json!(RELAY.ip());
                outbound["server_port"] = json!(RELAY.port());
            }
        }
        inbound["listen"] = json!(self.listen().ip());
        inbound["listen_port"] = json!(self.listen().port());
        json!({"log":{"level":"warn"}, "inbounds":[inbound], "outbounds":[outbound]})
    }
}

#[derive(Clone, Copy)]
enum Peer<'a> {
    Plumbd(&'a TunArtifacts),
    SingBox(&'a Path),
}

impl Peer<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Plumbd(_) => "plumbd",
            Self::SingBox(_) => "sing-box",
        }
    }

    fn start(self, rt: &Runtime, role: Role, certs: &CertBundle) -> Result<Daemon> {
        match self {
            Self::Plumbd(artifacts) => {
                let mut daemon = PlumbdDaemon::spawn_policy(
                    &artifacts.plumbd_bin,
                    &artifacts.e2e_policy_wasm,
                    &role.plumbd(certs),
                    10,
                    "warn,plumbd=info",
                )?;
                daemon.wait_event("inbound_listening", TIMEOUT)?;
                Ok(Daemon::Plumbd(daemon))
            }
            Self::SingBox(bin) => {
                let dir = TempDirGuard::create("plumbd-udp")?;
                let config = dir.path().join("sing-box.json");
                fs::write(&config, serde_json::to_vec(&role.sing_box(certs))?)?;
                let mut cmd = Command::new(bin);
                cmd.args(["run", "-c"]).arg(config);
                let mut child = ManagedChild::spawn("sing-box", cmd)?;
                let addr = role.listen();
                match role {
                    Role::Server(Protocol::Hysteria2 | Protocol::Ss2022) => {
                        rt.block_on(wait_udp_bound(addr.port(), &mut child, TIMEOUT))?
                    }
                    _ => rt.block_on(wait_tcp_ready(addr, &mut child, TIMEOUT))?,
                }
                Ok(Daemon::SingBox(child))
            }
        }
    }
}

enum Daemon {
    Plumbd(PlumbdDaemon),
    SingBox(ManagedChild),
}

impl Daemon {
    fn stop(self) -> Result<()> {
        match self {
            Self::Plumbd(mut daemon) => daemon.stop_graceful(TIMEOUT),
            Self::SingBox(mut child) => {
                child.ensure_running()?;
                child.stop();
                Ok(())
            }
        }
    }
}

pub(crate) fn run(
    rt: &Runtime,
    artifacts: &TunArtifacts,
    sing_box: Option<&Path>,
    probe: impl Fn(&str, SocketAddr) -> Result<bool>,
) -> Result<bool> {
    let certs = generate_cert_bundle()?;
    let mut peers = vec![Peer::Plumbd(artifacts)];
    if let Some(bin) = sing_box {
        peers.push(Peer::SingBox(bin));
    }

    for &peer in &peers {
        let direct = peer.start(rt, Role::Direct, &certs)?;
        let label = format!("{} SOCKS5 → direct (control)", peer.name());
        let cone = probe(&label, ENTRY)?;
        direct.stop()?;
        ensure!(cone, "{label} did not preserve EIM and EIF");
    }

    let mut full_cone = true;
    let mut failures = Vec::new();
    for protocol in [Protocol::Ss2022, Protocol::AnyTls, Protocol::Hysteria2] {
        for &server in &peers {
            for &client in &peers {
                let label = format!("{}  {} → {}", protocol.name(), client.name(), server.name());
                let relay = server
                    .start(rt, Role::Server(protocol), &certs)
                    .with_context(|| format!("{label} server"))?;
                let edge = client
                    .start(rt, Role::Client(protocol), &certs)
                    .with_context(|| format!("{label} client"))?;
                match probe(&label, ENTRY) {
                    Ok(cone) => full_cone &= cone,
                    Err(error) => failures.push(format!("{error:#}")),
                }
                edge.stop()?;
                relay.stop()?;
            }
        }
    }
    ensure!(
        failures.is_empty(),
        "UDP relay failures:\n{}",
        failures.join("\n")
    );
    Ok(full_cone)
}
