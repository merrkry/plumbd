//! Hysteria 2 QUIC/HTTP3 proxy client (`Hysteria2Connector`) and optional server
//! (`server` feature), following `docs/conformance/hysteria2.md` (BBR congestion
//! control on both sides, `ring`-backed TLS 1.3, optional Salamander UDP obfs).

#[cfg(feature = "outbound")]
mod client;
#[cfg(feature = "inbound")]
mod http3;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod salamander;
#[cfg(feature = "inbound")]
pub mod server;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod wire;

#[cfg(feature = "outbound")]
pub use client::{Hysteria2ClientConfig, Hysteria2Connector};

use plumbd_core::CoreError;
use plumbd_proto::ProtoError;
#[cfg(any(feature = "inbound", feature = "outbound"))]
use plumbd_proto::tls;
#[cfg(any(feature = "inbound", feature = "outbound"))]
use std::sync::Arc;
use std::{io, time::Duration};

pub const HANDSHAKE_TIMEOUT: Duration = plumbd_proto::HANDSHAKE_TIMEOUT;
pub const DEFAULT_IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub type Result<T> = std::result::Result<T, Hysteria2Error>;

#[derive(Debug, thiserror::Error)]
pub enum Hysteria2Error {
    #[error("invalid Hysteria 2 configuration: {0}")]
    InvalidConfig(String),
    #[error("Hysteria 2 protocol error: {0}")]
    Protocol(String),
    #[error("Hysteria 2 authentication failed")]
    AuthFailed,
    #[error("Hysteria 2 handshake timed out")]
    Timeout,
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl From<ProtoError> for Hysteria2Error {
    fn from(error: ProtoError) -> Self {
        match error {
            ProtoError::InvalidConfig(msg) => Self::InvalidConfig(msg),
            ProtoError::AuthFailed => Self::AuthFailed,
            ProtoError::Timeout => Self::Timeout,
            ProtoError::Core(c) => Self::Core(c),
            ProtoError::Io(io) => Self::Io(io),
            ProtoError::Protocol(msg) => Self::Protocol(msg),
        }
    }
}

impl From<Hysteria2Error> for CoreError {
    fn from(error: Hysteria2Error) -> Self {
        match error {
            Hysteria2Error::Core(c) => c,
            Hysteria2Error::Io(io) => Self::Io(io),
            Hysteria2Error::Timeout => Self::Io(io::Error::new(io::ErrorKind::TimedOut, error)),
            other => Self::Io(io::Error::other(other)),
        }
    }
}

/// Shared Quinn client transport config per `docs/conformance/hysteria2.md`:
/// BBR congestion control, baseline MTU (PMTUD off for carrier chaining),
/// 10s keepalive, 30s idle timeout, and 1 MiB datagram buffers.
#[cfg(feature = "outbound")]
pub(crate) fn quinn_transport_config() -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    cfg.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    cfg.max_concurrent_bidi_streams(256u32.into());
    cfg.max_concurrent_uni_streams(16u32.into());
    cfg.stream_receive_window((8u32 * 1024 * 1024).into());
    cfg.receive_window((32u32 * 1024 * 1024).into());
    cfg.datagram_receive_buffer_size(Some(1024 * 1024));
    cfg.datagram_send_buffer_size(1024 * 1024);
    cfg.keep_alive_interval(Some(Duration::from_secs(10)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(30)) {
        cfg.max_idle_timeout(Some(idle));
    }
    cfg.mtu_discovery_config(None);
    Arc::new(cfg)
}

/// Server Quinn transport config starting with conservative pre-auth limits
/// raised via `Connection::set_receive_window` / `set_max_concurrent_bi_streams`
/// after Hysteria 2 authentication succeeds.
#[cfg(feature = "inbound")]
pub(crate) fn quinn_server_transport_config() -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    cfg.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    cfg.max_concurrent_bidi_streams(8u32.into());
    cfg.max_concurrent_uni_streams(16u32.into());
    // Keep per-stream window at 8 MiB because Quinn 0.11 only exposes a per-connection
    // setter for the connection-level window; pre-auth memory stays capped by the 512 KiB
    // connection window and 8-stream limit until authentication raises them.
    cfg.stream_receive_window((8u32 * 1024 * 1024).into());
    cfg.receive_window((512u32 * 1024).into());
    cfg.datagram_receive_buffer_size(Some(1024 * 1024));
    cfg.datagram_send_buffer_size(1024 * 1024);
    cfg.keep_alive_interval(Some(Duration::from_secs(10)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(30)) {
        cfg.max_idle_timeout(Some(idle));
    }
    cfg.mtu_discovery_config(None);
    Arc::new(cfg)
}

/// Build a TLS 1.3-only `ring`-backed client config with ALPN `"h3"`.
#[cfg(feature = "outbound")]
pub(crate) fn tls13_client_config(ca_pem: Option<&[u8]>) -> Result<rustls::ClientConfig> {
    Ok(tls::client_config_tls13(ca_pem, vec![b"h3".to_vec()])?)
}

/// Build a TLS 1.3-only `ring`-backed server config with ALPN `"h3"`.
#[cfg(feature = "inbound")]
pub(crate) fn tls13_server_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<rustls::ServerConfig> {
    let mut cfg = tls::server_config_tls13(cert_pem, key_pem, vec![b"h3".to_vec()])?;
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

#[cfg(any(feature = "inbound", feature = "outbound"))]
pub(crate) fn validate_password(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(Hysteria2Error::InvalidConfig(
            "Hysteria 2 password must not be empty".into(),
        ));
    }
    http::HeaderValue::from_str(password).map_err(|_| {
        Hysteria2Error::InvalidConfig(
            "Hysteria 2 password must be a valid HTTP header value".into(),
        )
    })?;
    Ok(())
}

#[cfg(any(feature = "inbound", feature = "outbound"))]
pub(crate) fn validate_obfs_password(obfs: Option<&str>) -> Result<()> {
    if let Some(pwd) = obfs
        && pwd.is_empty()
    {
        return Err(Hysteria2Error::InvalidConfig(
            "Salamander obfuscation password must not be empty when set".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod tests {
    use super::*;
    #[cfg(feature = "outbound")]
    use plumbd_core::Endpoint;

    #[test]
    fn config_debug_redacts_secrets() {
        #[cfg(feature = "outbound")]
        {
            let mut client = Hysteria2ClientConfig::new(
                Endpoint::Domain {
                    host: "hy2.example".into(),
                    port: 443,
                },
                "hy2-client-secret",
            );
            client.obfs_password = Some("hy2-obfs-secret".into());
            let client_dbg = format!("{client:?}");
            assert!(client_dbg.contains("hy2.example"));
            assert!(!client_dbg.contains("hy2-client-secret"));
            assert!(!client_dbg.contains("hy2-obfs-secret"));
        }

        #[cfg(feature = "inbound")]
        {
            let mut server = server::Hysteria2ServerConfig::new(
                "hy2-server-secret",
                b"cert-bytes".to_vec(),
                b"hy2-key-secret".to_vec(),
            );
            server.obfs_password = Some("hy2-srv-obfs-secret".into());
            let server_dbg = format!("{server:?}");
            assert!(!server_dbg.contains("hy2-server-secret"));
            assert!(!server_dbg.contains("hy2-key-secret"));
            assert!(!server_dbg.contains("hy2-srv-obfs-secret"));
        }
    }
}
