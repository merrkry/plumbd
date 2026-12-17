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
use parking_lot::Mutex;
use plumbd_core::{Context, CoreError};
use std::{io, net::IpAddr, sync::Arc, time::Duration};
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
            ProtoError::Timeout => CoreError::Io(io::Error::new(io::ErrorKind::TimedOut, error)),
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
        let mut state = self.inner.lock();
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

impl Default for HandshakeLimiter {
    fn default() -> Self {
        Self::new(1024, 64)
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
        let mut state = self.inner.lock();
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
#[cfg(any(
    all(feature = "http-inbound", feature = "http-outbound"),
    all(feature = "socks5-inbound", feature = "socks5-outbound")
))]
pub(crate) mod test_support {
    use bytes::Bytes;
    use plumbd_core::{
        AnyDialer, BoxFuture, BoxStream, CancelCause, ConnMeta, Context, CoreError, TcpConn,
        TcpDialer, UdpConn, UdpDialer, UdpFlow, queue,
    };
    use std::{net::SocketAddr, sync::Arc};
    use tokio::net::{TcpStream, UdpSocket};

    #[derive(Clone, Copy)]
    pub(crate) struct DirectCarrier;

    impl TcpDialer<SocketAddr> for DirectCarrier {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move {
                Ok(TcpConn::established(
                    Box::pin(TcpStream::connect(addr).await?) as BoxStream,
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    impl UdpDialer<SocketAddr> for DirectCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move {
                let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
                sock.connect(addr).await?;
                let (flow_ctx, flow_cancel) = ctx.child();
                let tracking = flow_ctx.track().map_err(CoreError::Cancelled)?;
                let (app, internal) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (to_app, mut from_app) = internal.split();
                let cancel_task = flow_cancel.clone();
                flow_ctx
                    .spawn(async move {
                        let _guard = cancel_task.cancel_on_drop(CancelCause::Cancelled);
                        let mut buf = vec![0u8; 65536];
                        let s1 = sock.clone();
                        let up = async move {
                            while let Some(pkt) = from_app.recv().await {
                                if s1.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async move {
                            while let Ok(n) = sock.recv(&mut buf).await {
                                if to_app
                                    .send(Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        };
                        tokio::select! { () = up => {} () = down => {} }
                    })
                    .map_err(CoreError::Cancelled)?;
                let cancel_on_drop = flow_cancel.cancel_on_drop(CancelCause::Cancelled);
                Ok(UdpConn::established(
                    app.push_lifetime(&flow_ctx, tracking, cancel_on_drop, None),
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    impl AnyDialer for DirectCarrier {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }

        fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
            Some(self)
        }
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
