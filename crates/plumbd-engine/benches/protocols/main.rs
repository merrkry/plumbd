//! cargo bench -p plumbd-engine --bench protocols -- [--runs N] [filter]
#[path = "../../../bench/suite.rs"]
mod bench;
mod dns;
#[path = "../../../bench/stream.rs"]
mod stream;
mod traffic;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bench::{Result, Suite};
use plumbd_core::{DefaultPlatformHost, Endpoint};
use plumbd_engine::{
    AnyTlsClientConfig, AnyTlsServerConfig, Engine, Hysteria2ClientConfig, Hysteria2ServerConfig,
    Inbound, Outbound, OutboundSpec, PaddingScheme, Protocol, Relay, Server, Ss2022Method,
    Ss2022ServerConfig, Transports, VlessClientConfig, VlessServerConfig, VlessServerTls,
    XhttpConfig, XhttpMode,
};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

const LOCAL: &str = "127.0.0.1:0";
const HOST: &str = "proxy.test";
const PASSWORD: &str = "benchmark";
const IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
enum Proxy {
    Ss(Ss2022Method),
    Vless,
    Encrypted,
    Xhttp(XhttpMode),
    AnyTls,
    Hysteria,
    Salamander,
    Socks5,
    Raw,
}

#[derive(Clone, Copy)]
enum Traffic {
    Download,
    Upload,
    Echo,
}

fn cert() -> Result<(Vec<u8>, Vec<u8>)> {
    let identity = rcgen::generate_simple_self_signed(vec![HOST.into()])?;
    Ok((
        identity.cert.pem().into_bytes(),
        identity.signing_key.serialize_pem().into_bytes(),
    ))
}

impl Proxy {
    fn start(
        self,
        carrier: Outbound,
        listen: impl FnOnce(Protocol) -> Result<(Inbound, Endpoint)>,
    ) -> Result<(Inbound, OutboundSpec)> {
        Ok(match self {
            Self::Ss(method) => {
                let password = STANDARD.encode(vec![0x33; method.key_len()]);
                let (inbound, server) = listen(Protocol::Shadowsocks2022 {
                    config: Ss2022ServerConfig::single_user(method, password.clone()),
                })?;
                (
                    inbound,
                    OutboundSpec::Shadowsocks2022 {
                        server,
                        method,
                        password,
                        carrier,
                    },
                )
            }
            Self::Vless | Self::Encrypted | Self::Xhttp(_) => {
                let (cert_pem, key_pem) = cert()?;
                let id = "47569301-7060-5482-b97c-82d9f24498ca".to_owned();
                let (encryption, decryption) = if matches!(self, Self::Encrypted) {
                    let key = StaticSecret::random();
                    let public = URL_SAFE_NO_PAD.encode(PublicKey::from(&key).as_bytes());
                    let private = URL_SAFE_NO_PAD.encode(key.to_bytes());
                    (
                        format!("mlkem768x25519plus.native.0rtt.{public}"),
                        format!("mlkem768x25519plus.native.600s.{private}"),
                    )
                } else {
                    ("none".to_owned(), "none".to_owned())
                };
                let xhttp = if let Self::Xhttp(mode) = self {
                    Some(XhttpConfig {
                        mode,
                        host: HOST.into(),
                        path: "/xhttp".into(),
                    })
                } else {
                    None
                };
                let (inbound, server) = listen(Protocol::Vless {
                    config: VlessServerConfig {
                        id: id.clone(),
                        decryption,
                        tls: Some(VlessServerTls {
                            cert_pem: cert_pem.clone(),
                            key_pem,
                        }),
                        xhttp: xhttp.clone(),
                    },
                })?;
                (
                    inbound,
                    OutboundSpec::Vless {
                        config: VlessClientConfig {
                            server,
                            id,
                            encryption,
                            server_name: Some(HOST.into()),
                            ca_pem: Some(cert_pem),
                            xhttp,
                        },
                        carrier,
                    },
                )
            }
            Self::AnyTls => {
                let (cert_pem, key_pem) = cert()?;
                let (inbound, server) = listen(Protocol::AnyTls {
                    config: AnyTlsServerConfig {
                        password: PASSWORD.into(),
                        cert_pem: cert_pem.clone(),
                        key_pem,
                        padding_scheme: PaddingScheme::default(),
                    },
                })?;
                (
                    inbound,
                    OutboundSpec::AnyTls {
                        config: AnyTlsClientConfig {
                            server,
                            password: PASSWORD.into(),
                            server_name: Some(HOST.into()),
                            ca_pem: Some(cert_pem),
                            idle_session_timeout: IDLE,
                        },
                        carrier,
                    },
                )
            }
            Self::Hysteria | Self::Salamander => {
                let (cert_pem, key_pem) = cert()?;
                let obfs_password =
                    matches!(self, Self::Salamander).then(|| "salamander-key".to_owned());
                let (inbound, server) = listen(Protocol::Hysteria2 {
                    config: Hysteria2ServerConfig {
                        password: PASSWORD.into(),
                        cert_pem: cert_pem.clone(),
                        key_pem,
                        obfs_password: obfs_password.clone(),
                        udp_idle_timeout: IDLE,
                    },
                })?;
                (
                    inbound,
                    OutboundSpec::Hysteria2 {
                        config: Hysteria2ClientConfig {
                            server,
                            password: PASSWORD.into(),
                            server_name: Some(HOST.into()),
                            ca_pem: Some(cert_pem),
                            obfs_password,
                            idle_session_timeout: IDLE,
                        },
                        carrier,
                    },
                )
            }
            Self::Socks5 => {
                let (inbound, server) = listen(Protocol::Socks5 {
                    credentials: None,
                    udp_idle_timeout: None,
                })?;
                (
                    inbound,
                    OutboundSpec::Socks5 {
                        server,
                        credentials: None,
                        carrier,
                    },
                )
            }
            Self::Raw => unreachable!("raw forwarding has no proxy client"),
        })
    }
}

async fn proxy_case(proxy: Proxy, traffic: Traffic) -> Result<f64> {
    let server = Engine::new(Arc::new(DefaultPlatformHost));
    let client = Engine::new(Arc::new(DefaultPlatformHost));
    let relay = Relay::new(server.system().outbound()?);
    let carrier = client.system().outbound()?;
    let mut peers = JoinSet::<io::Result<()>>::new();
    let local = LOCAL.parse()?;
    let echo = if matches!(traffic, Traffic::Echo) {
        let socket = UdpSocket::bind(LOCAL).await?;
        let addr = socket.local_addr()?;
        peers.spawn(traffic::echo(socket));
        Some(addr)
    } else {
        None
    };
    let (inbound, outbound) = if matches!(proxy, Proxy::Raw) {
        let protocol = Protocol::Raw {
            destination: Endpoint::Ip(echo.ok_or("raw UDP needs an echo target")?),
            transports: Transports::Udp,
            udp_idle_timeout: None,
        };
        (
            server
                .system()
                .listen(local, Server::new(protocol, relay)?)?,
            carrier,
        )
    } else {
        let link = if matches!(proxy, Proxy::Xhttp(_)) {
            Some(TcpListener::bind(LOCAL).await?)
        } else {
            None
        };
        let (inbound, spec) = proxy.start(carrier, |protocol| {
            let inbound = server
                .system()
                .listen(local, Server::new(protocol, relay)?)?;
            let addr = inbound.local_addr()?;
            let endpoint = if let Some(link) = link {
                let delayed = link.local_addr()?;
                peers.spawn(traffic::delay(link, addr));
                delayed
            } else {
                addr
            };
            Ok((inbound, Endpoint::Ip(endpoint)))
        })?;
        (inbound, client.create_outbound(spec)?)
    };
    let workload = async {
        if let Some(target) = echo {
            let addr = if matches!(proxy, Proxy::Raw) {
                inbound.local_addr()?
            } else {
                target
            };
            let window = if matches!(proxy, Proxy::Hysteria) {
                16
            } else {
                32
            };
            traffic::udp(&outbound, addr, window).await
        } else {
            traffic::tcp(&outbound, traffic).await
        }
    };
    // Closing a bulk transfer discards data in flight. A reset on the
    // delayed link is an error only while the workload is still running.
    let result = tokio::select! {
        result = workload => result,
        Some(done) = peers.join_next() => {
            done??;
            Err("peer ended before the workload".into())
        }
    };
    peers.shutdown().await;
    client.abort().await;
    server.abort().await;
    result
}

fn main() -> Result {
    use Proxy::*;
    use Ss2022Method::*;
    use Traffic::*;
    let mut suite = Suite::new()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    suite.measure("udp-flow", "Kpps", || rt.block_on(traffic::udp_flow()))?;
    for (name, proxy, traffic) in [
        ("ss2022-udp-aes128", Ss(Aes128Gcm), Echo),
        ("ss2022-udp-aes256", Ss(Aes256Gcm), Echo),
        ("ss2022-udp-chacha20", Ss(ChaCha20Poly1305), Echo),
        ("ss2022-tcp-aes256", Ss(Aes256Gcm), Download),
        ("ss2022-tcp-upload-aes256", Ss(Aes256Gcm), Upload),
        ("ss2022-tcp-chacha20", Ss(ChaCha20Poly1305), Download),
        ("ss2022-tcp-upload-chacha20", Ss(ChaCha20Poly1305), Upload),
        ("vless-tcp-plain", Vless, Download),
        ("vless-tcp-encrypted", Encrypted, Download),
        (
            "vless-xhttp-packet-up-wan50ms",
            Xhttp(XhttpMode::PacketUp),
            Upload,
        ),
        (
            "vless-xhttp-stream-up-wan50ms",
            Xhttp(XhttpMode::StreamUp),
            Upload,
        ),
        (
            "vless-xhttp-stream-one-wan50ms",
            Xhttp(XhttpMode::StreamOne),
            Download,
        ),
        ("vless-xudp", Vless, Echo),
        ("anytls-tcp", AnyTls, Download),
        ("anytls-uot-udp", AnyTls, Echo),
        ("hysteria2-tcp", Hysteria, Download),
        ("hysteria2-udp", Hysteria, Echo),
        ("hysteria2-salamander-tcp", Salamander, Download),
        ("socks5-udp", Socks5, Echo),
        ("raw-udp", Raw, Echo),
    ] {
        let unit = if matches!(traffic, Echo) {
            "Kpps"
        } else {
            "MiB/s"
        };
        suite.measure(name, unit, || {
            rt.block_on(async {
                timeout(Duration::from_secs(20), proxy_case(proxy, traffic)).await?
            })
        })?;
    }
    dns::benchmarks(&mut suite, &rt)?;
    suite.finish()
}
