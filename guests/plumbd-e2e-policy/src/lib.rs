//! WASI 0.3 policy component used by end-to-end TUN, benchmark, and protocol
//! interoperability suites via `plumbd`.

use plumbd_policy_sdk::{
    FakeIp, FakeIpConfig, PolicyHandler, credentials, dns_handler, engine, export_policy, handler,
    relay, system, types,
};
use std::{env, fmt::Display, str::FromStr};

mod wireguard;

struct E2ePolicy;

fn env_var(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn env_parse<T>(key: &str) -> Result<Option<T>, types::EngineError>
where
    T: FromStr,
    T::Err: Display,
{
    env_var(key)
        .map(|raw| {
            raw.parse::<T>().map_err(|e| {
                types::EngineError::InvalidConfig(format!("invalid {key} `{raw}`: {e}"))
            })
        })
        .transpose()
}

fn require_env(key: &str) -> Result<String, types::EngineError> {
    env_var(key).ok_or_else(|| {
        types::EngineError::InvalidConfig(format!("missing required env var `{key}`"))
    })
}

fn parse_ss2022_method(raw: &str) -> Result<types::Ss2022Method, types::EngineError> {
    match raw {
        "2022-blake3-aes-128-gcm" | "aes128-gcm" => Ok(types::Ss2022Method::Aes128Gcm),
        "2022-blake3-aes-256-gcm" | "aes256-gcm" => Ok(types::Ss2022Method::Aes256Gcm),
        "2022-blake3-chacha20-poly1305" | "chacha20-poly1305" => {
            Ok(types::Ss2022Method::Chacha20Poly1305)
        }
        other => Err(types::EngineError::InvalidConfig(format!(
            "unsupported ss2022 method `{other}`"
        ))),
    }
}

fn parse_credentials(user_key: &str, pass_key: &str) -> Option<types::Credentials> {
    let user = env_var(user_key)?;
    let pass = env_var(pass_key).unwrap_or_default();
    Some(credentials(user, pass))
}

fn parse_ip_prefixes(raw: &str) -> Result<Vec<types::IpPrefix>, types::EngineError> {
    let out: Vec<types::IpPrefix> = raw
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    if out.is_empty() {
        return Err(types::EngineError::InvalidConfig(
            "expected at least one IP/PREFIX entry".into(),
        ));
    }
    Ok(out)
}

fn parse_ss2022_users(raw: &str) -> Result<Vec<types::Ss2022User>, types::EngineError> {
    let mut users = Vec::new();
    for entry in raw.split(',').filter(|s| !s.is_empty()) {
        let (name, password) = entry.split_once('=').ok_or_else(|| {
            types::EngineError::InvalidConfig(format!("invalid SS2022 user entry `{entry}`"))
        })?;
        users.push(types::Ss2022User {
            name: name.to_owned(),
            password: password.to_owned(),
        });
    }
    Ok(users)
}

fn xhttp() -> Result<Option<types::XhttpConfig>, types::EngineError> {
    let Some(mode) = env_var("XHTTP_MODE") else {
        return Ok(None);
    };
    let mode = match mode.as_str() {
        "auto" => types::XhttpMode::Auto,
        "stream-one" => types::XhttpMode::StreamOne,
        "stream-up" => types::XhttpMode::StreamUp,
        "packet-up" => types::XhttpMode::PacketUp,
        _ => {
            return Err(types::EngineError::InvalidConfig(
                "invalid XHTTP mode".into(),
            ));
        }
    };
    Ok(Some(types::XhttpConfig {
        mode,
        host: require_env("XHTTP_HOST")?,
        path: require_env("XHTTP_PATH")?,
    }))
}

fn setup_outbound() -> Result<types::Outbound, types::EngineError> {
    let system = system().outbound()?;
    let kind = env_var("OUTBOUND_KIND").unwrap_or_else(|| "system".to_owned());
    match kind.as_str() {
        "system" => Ok(system),
        "http" => {
            let server = require_env("OUTBOUND_SERVER")?.parse()?;
            engine::create_outbound(&types::OutboundConfig::Http(types::HttpOutboundConfig {
                server,
                credentials: parse_credentials("OUTBOUND_USER", "OUTBOUND_PASS"),
                carrier: &system,
            }))
        }
        "socks5" => {
            let server = require_env("OUTBOUND_SERVER")?.parse()?;
            engine::create_outbound(&types::OutboundConfig::Socks5(
                types::Socks5OutboundConfig {
                    server,
                    credentials: parse_credentials("OUTBOUND_USER", "OUTBOUND_PASS"),
                    carrier: &system,
                },
            ))
        }
        "ss2022" => {
            let server = require_env("OUTBOUND_SERVER")?.parse()?;
            let method = parse_ss2022_method(&require_env("OUTBOUND_METHOD")?)?;
            let password = require_env("OUTBOUND_PASSWORD")?;
            engine::create_outbound(&types::OutboundConfig::Ss2022(
                types::Ss2022OutboundConfig {
                    server,
                    method,
                    password,
                    carrier: &system,
                },
            ))
        }
        "vless" => {
            engine::create_outbound(&types::OutboundConfig::Vless(types::VlessOutboundConfig {
                server: require_env("OUTBOUND_SERVER")?.parse()?,
                id: require_env("VLESS_ID")?,
                encryption: require_env("VLESS_ENCRYPTION")?,
                server_name: env_var("OUTBOUND_SNI"),
                ca_pem: env_var("OUTBOUND_CA_PEM").map(String::into_bytes),
                xhttp: xhttp()?,
                carrier: &system,
            }))
        }
        "anytls" => {
            let server = require_env("OUTBOUND_SERVER")?.parse()?;
            let password = require_env("OUTBOUND_PASSWORD")?;
            engine::create_outbound(&types::OutboundConfig::Anytls(
                types::AnytlsOutboundConfig {
                    server,
                    password,
                    server_name: env_var("OUTBOUND_SNI"),
                    ca_pem: env_var("OUTBOUND_CA_PEM").map(String::into_bytes),
                    idle_session_timeout_ms: env_parse("OUTBOUND_IDLE_TIMEOUT_MS")?,
                    carrier: &system,
                },
            ))
        }
        "hysteria2" => {
            let server = require_env("OUTBOUND_SERVER")?.parse()?;
            let password = require_env("OUTBOUND_PASSWORD")?;
            engine::create_outbound(&types::OutboundConfig::Hysteria2(
                types::Hysteria2OutboundConfig {
                    server,
                    password,
                    server_name: env_var("OUTBOUND_SNI"),
                    ca_pem: env_var("OUTBOUND_CA_PEM").map(String::into_bytes),
                    obfs_password: env_var("OUTBOUND_OBFS_PASSWORD"),
                    idle_session_timeout_ms: env_parse("OUTBOUND_IDLE_TIMEOUT_MS")?,
                    carrier: &system,
                },
            ))
        }
        other => Err(types::EngineError::InvalidConfig(format!(
            "unsupported OUTBOUND_KIND `{other}`"
        ))),
    }
}

fn tun_config() -> Result<types::TunConfig, types::EngineError> {
    let name = env_var("TUN_NAME").unwrap_or_else(|| "ptest0".to_owned());
    let mtu = env_parse("TUN_MTU")?.unwrap_or(1500);
    let addresses = parse_ip_prefixes(&require_env("TUN_ADDRESSES")?)?;
    let udp_idle_timeout_ms = env_parse("TUN_UDP_IDLE_TIMEOUT_MS")?;
    let congestion_control = match env_var("TUN_CONGESTION_CONTROL").as_deref() {
        None => None,
        Some("none") => Some(types::TunCongestionControl::None),
        Some("cubic") => Some(types::TunCongestionControl::Cubic),
        Some(other) => {
            return Err(types::EngineError::InvalidConfig(format!(
                "unsupported TUN_CONGESTION_CONTROL `{other}`"
            )));
        }
    };
    Ok(types::TunConfig {
        name,
        mtu,
        addresses,
        udp_idle_timeout_ms,
        congestion_control,
    })
}

async fn serve(handler: &types::SessionHandler) -> Result<(), types::EngineError> {
    let kind = require_env("INBOUND_KIND")?;
    let cfg = match kind.as_str() {
        "fakeip-dns" => {
            let fake = FakeIp::new(FakeIpConfig::default(), Some("bench")).await?;
            let answers = fake.clone();
            let dns = dns_handler(async move |query| answers.answer(&query))?;
            let server =
                engine::create_dns_server(types::Transports::Udp, engine::DnsTarget::Handler(dns))?;
            listen(&server).await?;
            return fake.flush().await;
        }
        "tun" => {
            let link = engine::create_tun(&tun_config()?)?;
            let builder = engine::new_ip_stack()?;
            builder.attach(link)?;
            let stack = builder.start(handler.intercept_all()?)?;
            engine::shutdown_requested().await;
            stack.drain(None).await;
            return Ok(());
        }
        "raw" => {
            let destination = require_env("INBOUND_TARGET")?.parse()?;
            let transports = match env_var("INBOUND_TRANSPORTS").as_deref() {
                None | Some("tcp") => types::Transports::Tcp,
                Some("udp") => types::Transports::Udp,
                Some("both") => types::Transports::Both,
                Some(other) => {
                    return Err(types::EngineError::InvalidConfig(format!(
                        "unsupported INBOUND_TRANSPORTS `{other}`"
                    )));
                }
            };
            types::ProtocolConfig::Raw(types::RawInboundConfig {
                destination,
                transports,
                udp_idle_timeout_ms: None,
            })
        }
        "http" => types::ProtocolConfig::Http(types::HttpInboundConfig {
            credentials: parse_credentials("INBOUND_USER", "INBOUND_PASS"),
        }),
        "socks5" => types::ProtocolConfig::Socks5(types::Socks5InboundConfig {
            credentials: parse_credentials("INBOUND_USER", "INBOUND_PASS"),
            udp_idle_timeout_ms: None,
        }),
        "ss2022" => {
            let users = match env_var("INBOUND_USERS") {
                Some(raw) => parse_ss2022_users(&raw)?,
                None => Vec::new(),
            };
            types::ProtocolConfig::Ss2022(types::Ss2022InboundConfig {
                method: parse_ss2022_method(&require_env("INBOUND_METHOD")?)?,
                password: require_env("INBOUND_PASSWORD")?,
                users,
                udp_idle_timeout_ms: None,
            })
        }
        "vless" => types::ProtocolConfig::Vless(types::VlessInboundConfig {
            id: require_env("VLESS_ID")?,
            decryption: require_env("VLESS_DECRYPTION")?,
            tls: if env_var("VLESS_ORIGIN").is_some() {
                None
            } else {
                Some(types::VlessServerTls {
                    cert_pem: require_env("INBOUND_CERT_PEM")?.into_bytes(),
                    key_pem: require_env("INBOUND_KEY_PEM")?.into_bytes(),
                })
            },
            xhttp: xhttp()?,
        }),
        "anytls" => types::ProtocolConfig::Anytls(types::AnytlsInboundConfig {
            password: require_env("INBOUND_PASSWORD")?,
            cert_pem: require_env("INBOUND_CERT_PEM")?.into_bytes(),
            key_pem: require_env("INBOUND_KEY_PEM")?.into_bytes(),
            padding_scheme: env_var("INBOUND_PADDING_SCHEME"),
        }),
        "hysteria2" => types::ProtocolConfig::Hysteria2(types::Hysteria2InboundConfig {
            password: require_env("INBOUND_PASSWORD")?,
            cert_pem: require_env("INBOUND_CERT_PEM")?.into_bytes(),
            key_pem: require_env("INBOUND_KEY_PEM")?.into_bytes(),
            obfs_password: env_var("INBOUND_OBFS_PASSWORD"),
            udp_idle_timeout_ms: None,
        }),
        other => {
            return Err(types::EngineError::InvalidConfig(format!(
                "unsupported INBOUND_KIND `{other}`"
            )));
        }
    };
    let server = engine::create_server(&cfg, handler)?;
    listen(&server).await
}

async fn listen(server: &engine::Server) -> Result<(), types::EngineError> {
    let inbound = system()
        .listen(require_env("INBOUND_LISTEN")?.parse()?, server)
        .await?;
    if let Some(observer) = env_parse("INBOUND_NOTIFY")? {
        let socket = system().bind_udp("127.0.0.1:0".parse()?).await?;
        socket
            .send_to(&inbound.local_addr()?.port().to_be_bytes(), observer)
            .await?;
    }
    engine::shutdown_requested().await;
    inbound.drain(None).await;
    Ok(())
}

impl PolicyHandler for E2ePolicy {
    async fn run() -> Result<(), types::EngineError> {
        if let Some(path) = env_var("PLUMBD_TEST_WG_PATH") {
            return wireguard::run(tun_config()?, &path).await;
        }
        let outbound = setup_outbound()?;
        // Exercise the guest routing callback on every session, including
        // benchmarks. A fixed relay handler is installed entirely on the host.
        let tcp = outbound.clone();
        let route = handler(
            async move |_, request| Ok(relay(&tcp, request)),
            async move |_, request| Ok(relay(&outbound, request)),
        )?;
        serve(&route).await
    }
}

export_policy!(E2ePolicy);
