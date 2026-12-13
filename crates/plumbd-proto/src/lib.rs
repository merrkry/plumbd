//! Protocol codecs, TLS builders, Happy Eyeballs multi-IP dialing, lossless
//! protocol sniffing, and HTTP/1.1 CONNECT + SOCKS5 client/server adapters.

pub mod authority;
pub mod happy_eyeballs;
#[cfg(any(feature = "http-inbound", feature = "http-outbound"))]
pub mod http;
#[cfg(feature = "quinn")]
pub mod quic;
pub mod sniff;
#[cfg(any(feature = "socks5-inbound", feature = "socks5-outbound"))]
pub mod socks5;
pub mod socks5_addr;
pub mod tls;
pub mod uot;
pub mod vless_addr;

use ahash::AHashMap;
use plumbd_core::{Context, CoreError};
use std::{
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;

/// Default upper bound for inbound and outbound protocol handshakes.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Safe upper bound for user/policy-configured idle timeouts to prevent `Instant` overflow.
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

pub type Result<T> = std::result::Result<T, ProtoError>;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("invalid protocol configuration: {0}")]
    InvalidConfig(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("authentication failed")]
    AuthFailed,
    #[error("handshake timed out")]
    Timeout,
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl From<ProtoError> for CoreError {
    fn from(error: ProtoError) -> Self {
        match error {
            ProtoError::Core(core) => core,
            ProtoError::Io(io) => CoreError::Io(io),
            other => CoreError::Io(io::Error::other(other.to_string())),
        }
    }
}

/// Optional username/password credentials used by HTTP Basic Auth and SOCKS5 RFC 1929.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Credentials {
    pub fn matches(&self, username: &str, password: &str) -> bool {
        let user_ok = self.username.as_bytes().ct_eq(username.as_bytes());
        let pass_ok = self.password.as_bytes().ct_eq(password.as_bytes());
        bool::from(user_ok & pass_ok)
    }
}

/// Bounded global + per-source-IP limiter for pre-auth handshakes and connections.
#[derive(Clone)]
pub struct HandshakeLimiter {
    inner: Arc<Mutex<HandshakeLimiterState>>,
    max_total: usize,
    max_per_ip: usize,
}

struct HandshakeLimiterState {
    total: usize,
    per_ip: AHashMap<Option<IpAddr>, usize>,
}

pub struct HandshakePermit {
    inner: Arc<Mutex<HandshakeLimiterState>>,
    ip: Option<IpAddr>,
}

impl Drop for HandshakePermit {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert!(state.total > 0);
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_ip.get_mut(&self.ip) {
            if *count <= 1 {
                state.per_ip.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

impl HandshakeLimiter {
    pub fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HandshakeLimiterState {
                total: 0,
                per_ip: AHashMap::new(),
            })),
            max_total,
            max_per_ip,
        }
    }

    /// Streams without peer metadata share one anonymous source quota.
    pub fn try_acquire(&self, ip: Option<IpAddr>) -> Option<HandshakePermit> {
        let ip = ip.map(|ip| ip.to_canonical());
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.total >= self.max_total {
            return None;
        }
        let ip_count = state.per_ip.get(&ip).copied().unwrap_or(0);
        if ip_count >= self.max_per_ip {
            return None;
        }
        state.total += 1;
        state.per_ip.insert(ip, ip_count + 1);
        Some(HandshakePermit {
            inner: self.inner.clone(),
            ip,
        })
    }
}

/// Check whether a UDP socket error is transient and should not tear down a listener loop.
pub fn is_transient_udp_recv_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    )
}

/// Run a protocol handshake bounded by `ctx` cancellation and `timeout`.
pub async fn with_handshake_timeout<T>(
    ctx: &Context,
    timeout: Duration,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match ctx.run(tokio::time::timeout(timeout, fut)).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(ProtoError::Timeout),
        Err(cause) => Err(ProtoError::Core(CoreError::Cancelled(cause))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addressless_handshakes_share_a_quota_distinct_from_ip_sources() {
        let limiter = HandshakeLimiter::new(2, 1);
        let anonymous = limiter.try_acquire(None);
        assert!(anonymous.is_some());
        assert!(limiter.try_acquire(None).is_none());
        let local = limiter.try_acquire(Some(IpAddr::from([127, 0, 0, 1])));
        assert!(local.is_some());
        drop(anonymous);
        assert!(limiter.try_acquire(None).is_some());
    }

    #[test]
    fn credentials_debug_redacts_password() {
        let creds = Credentials {
            username: "alice".into(),
            password: "super-secret-password".into(),
        };
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("alice"));
        assert!(!dbg.contains("super-secret-password"));
    }
}
