//! Orthogonal dialing abstractions parameterized by target type (`SocketAddr`
//! vs `DomainEndpoint`) and transport (`TcpDialer` vs `UdpDialer`), plus
//! [`AnyDialer`] for dynamic capability queries at runtime registries.

use crate::{BoxFuture, Context, CoreError, DomainEndpoint, Endpoint, Result, TcpConn, UdpConn};
use std::{net::SocketAddr, sync::Arc};

/// Marker for an absent TCP or UDP carrier slot in generic connectors and
/// combinators.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTransport;

/// Present TCP or UDP carrier slot distinct from [`NoTransport`], allowing
/// [`AnyDialer`] implementations to stay disjoint without requiring carriers
/// to implement [`AnyDialer`].
#[derive(Debug, Clone, Copy)]
pub struct Transport<D>(pub D);

/// Dials a lazy [`TcpConn`] to `Target` (typically [`SocketAddr`] for IP
/// dialing or [`DomainEndpoint`] for domain dialing).
pub trait TcpDialer<Target>: Send + Sync {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<TcpConn>>;
}

/// Dials a lazy [`UdpConn`] to `Target` (typically [`SocketAddr`] for IP
/// dialing or [`DomainEndpoint`] for domain dialing).
pub trait UdpDialer<Target>: Send + Sync {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<UdpConn>>;
}

impl<Target, D: TcpDialer<Target> + ?Sized> TcpDialer<Target> for Arc<D> {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<TcpConn>> {
        (**self).dial_tcp(ctx, target)
    }
}

impl<Target, D: UdpDialer<Target> + ?Sized> UdpDialer<Target> for Arc<D> {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<UdpConn>> {
        (**self).dial_udp(ctx, target)
    }
}

impl<Target, D: TcpDialer<Target> + ?Sized> TcpDialer<Target> for &D {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<TcpConn>> {
        (**self).dial_tcp(ctx, target)
    }
}

impl<Target, D: UdpDialer<Target> + ?Sized> UdpDialer<Target> for &D {
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<UdpConn>> {
        (**self).dial_udp(ctx, target)
    }
}

/// Controls the idle connections a service retains between requests.
pub trait ConnectionPool: Send + Sync {
    /// Release idle leases and stop pooling as active requests finish.
    /// Both resource and engine shutdown can signal this transition.
    fn begin_drain(&self);

    /// Evict cached connections while allowing the pool to refill.
    fn reset_pools(&self);
}

/// Runtime capability-query trait for heterogeneous dialers stored in dynamic
/// registries (such as `Engine` outbounds or `DnsClient` carriers).
///
/// Protocol connectors and combinators should prefer generic bounds on
/// [`TcpDialer<Target>`] and [`UdpDialer<Target>`] and erase to `dyn AnyDialer`
/// only at dynamic boundaries.
pub trait AnyDialer: Send + Sync + 'static {
    /// Dialers that retain idle carrier connections must expose their pool
    /// so the engine can release those leases before waiting for active work.
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        None
    }

    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        None
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        None
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        None
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        None
    }
}

fn missing_capability_error(
    transport: &'static str,
    target: &Endpoint,
    has_other_target_layer: bool,
) -> CoreError {
    if !has_other_target_layer {
        return CoreError::UnsupportedTransport(transport);
    }
    match target {
        Endpoint::Ip(addr) => CoreError::InvalidTarget(format!(
            "IP target '{addr}' requires an IP-capable {transport} dialer"
        )),
        Endpoint::Domain { host, port } => CoreError::InvalidTarget(format!(
            "domain target '{host}:{port}' requires a domain-capable {transport} dialer"
        )),
    }
}

impl dyn AnyDialer {
    /// Returns `true` if this dialer exposes at least one dialing capability.
    pub fn has_any(&self) -> bool {
        self.as_ip_tcp().is_some()
            || self.as_ip_udp().is_some()
            || self.as_domain_tcp().is_some()
            || self.as_domain_udp().is_some()
    }

    /// Validate that this dialer can dial TCP to `target`, distinguishing
    /// target-layer mismatch ([`CoreError::InvalidTarget`]) from missing TCP
    /// transport support ([`CoreError::UnsupportedTransport`]).
    pub fn require_tcp(&self, target: &Endpoint) -> Result<()> {
        match target {
            Endpoint::Ip(_) if self.as_ip_tcp().is_some() => Ok(()),
            Endpoint::Domain { .. } if self.as_domain_tcp().is_some() => Ok(()),
            Endpoint::Ip(_) => Err(missing_capability_error(
                "tcp",
                target,
                self.as_domain_tcp().is_some(),
            )),
            Endpoint::Domain { .. } => Err(missing_capability_error(
                "tcp",
                target,
                self.as_ip_tcp().is_some(),
            )),
        }
    }

    /// Validate that this dialer can dial UDP to `target`, distinguishing
    /// target-layer mismatch ([`CoreError::InvalidTarget`]) from missing UDP
    /// transport support ([`CoreError::UnsupportedTransport`]).
    pub fn require_udp(&self, target: &Endpoint) -> Result<()> {
        match target {
            Endpoint::Ip(_) if self.as_ip_udp().is_some() => Ok(()),
            Endpoint::Domain { .. } if self.as_domain_udp().is_some() => Ok(()),
            Endpoint::Ip(_) => Err(missing_capability_error(
                "udp",
                target,
                self.as_domain_udp().is_some(),
            )),
            Endpoint::Domain { .. } => Err(missing_capability_error(
                "udp",
                target,
                self.as_ip_udp().is_some(),
            )),
        }
    }

    /// Dynamically dispatch a TCP dial to `target`.
    pub fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<TcpConn>> {
        match target {
            Endpoint::Ip(addr) => match self.as_ip_tcp() {
                Some(dialer) => dialer.dial_tcp(ctx, addr),
                None => Box::pin(std::future::ready(Err(missing_capability_error(
                    "tcp",
                    target,
                    self.as_domain_tcp().is_some(),
                )))),
            },
            Endpoint::Domain { host, port } => match self.as_domain_tcp() {
                Some(dialer) => {
                    let domain = DomainEndpoint::new(host.clone(), *port);
                    Box::pin(async move { dialer.dial_tcp(ctx, &domain).await })
                }
                None => Box::pin(std::future::ready(Err(missing_capability_error(
                    "tcp",
                    target,
                    self.as_ip_tcp().is_some(),
                )))),
            },
        }
    }

    /// Dynamically dispatch a UDP dial to `target`.
    pub fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<UdpConn>> {
        match target {
            Endpoint::Ip(addr) => match self.as_ip_udp() {
                Some(dialer) => dialer.dial_udp(ctx, addr),
                None => Box::pin(std::future::ready(Err(missing_capability_error(
                    "udp",
                    target,
                    self.as_domain_udp().is_some(),
                )))),
            },
            Endpoint::Domain { host, port } => match self.as_domain_udp() {
                Some(dialer) => {
                    let domain = DomainEndpoint::new(host.clone(), *port);
                    Box::pin(async move { dialer.dial_udp(ctx, &domain).await })
                }
                None => Box::pin(std::future::ready(Err(missing_capability_error(
                    "udp",
                    target,
                    self.as_ip_udp().is_some(),
                )))),
            },
        }
    }
}

/// Implement [`TcpDialer<SocketAddr>`] and [`TcpDialer<DomainEndpoint>`] (and
/// optionally [`UdpDialer<SocketAddr>`] and [`UdpDialer<DomainEndpoint>`]) by
/// forwarding to endpoint-accepting helper methods on a protocol connector.
#[macro_export]
macro_rules! impl_endpoint_dialers {
    (
        tcp for [$($gen:tt)*] $ty:ty
        where [$($wh:tt)*]
        via $tcp_fn:ident
    ) => {
        impl<$($gen)*> $crate::TcpDialer<::std::net::SocketAddr> for $ty
        where
            $($wh)*
        {
            fn dial_tcp<'a>(
                &'a self,
                ctx: &'a $crate::Context,
                &addr: &'a ::std::net::SocketAddr,
            ) -> $crate::BoxFuture<'a, $crate::Result<$crate::TcpConn>> {
                ::std::boxed::Box::pin(::std::future::ready(
                    self.$tcp_fn(ctx, $crate::Endpoint::Ip(addr)),
                ))
            }
        }

        impl<$($gen)*> $crate::TcpDialer<$crate::DomainEndpoint> for $ty
        where
            $($wh)*
        {
            fn dial_tcp<'a>(
                &'a self,
                ctx: &'a $crate::Context,
                target: &'a $crate::DomainEndpoint,
            ) -> $crate::BoxFuture<'a, $crate::Result<$crate::TcpConn>> {
                ::std::boxed::Box::pin(::std::future::ready(
                    self.$tcp_fn(ctx, target.clone().into()),
                ))
            }
        }
    };
    (
        udp for [$($gen:tt)*] $ty:ty
        where [$($wh:tt)*]
        via $udp_fn:ident
    ) => {
        impl<$($gen)*> $crate::UdpDialer<::std::net::SocketAddr> for $ty
        where
            $($wh)*
        {
            fn dial_udp<'a>(
                &'a self,
                ctx: &'a $crate::Context,
                &addr: &'a ::std::net::SocketAddr,
            ) -> $crate::BoxFuture<'a, $crate::Result<$crate::UdpConn>> {
                ::std::boxed::Box::pin(::std::future::ready(
                    self.$udp_fn(ctx, $crate::Endpoint::Ip(addr)),
                ))
            }
        }

        impl<$($gen)*> $crate::UdpDialer<$crate::DomainEndpoint> for $ty
        where
            $($wh)*
        {
            fn dial_udp<'a>(
                &'a self,
                ctx: &'a $crate::Context,
                target: &'a $crate::DomainEndpoint,
            ) -> $crate::BoxFuture<'a, $crate::Result<$crate::UdpConn>> {
                ::std::boxed::Box::pin(::std::future::ready(
                    self.$udp_fn(ctx, target.clone().into()),
                ))
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_dialer_supports_capability_queries() {
        struct IpOnly;
        impl TcpDialer<SocketAddr> for IpOnly {
            fn dial_tcp<'a>(
                &'a self,
                _ctx: &'a Context,
                _target: &'a SocketAddr,
            ) -> BoxFuture<'a, Result<TcpConn>> {
                Box::pin(async { Err(CoreError::Closed) })
            }
        }
        impl AnyDialer for IpOnly {
            fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
                Some(self)
            }
        }

        let erased: Arc<dyn AnyDialer> = Arc::new(IpOnly);
        assert!(erased.has_any());
        assert!(matches!(
            erased.require_tcp(&Endpoint::domain("example.com", 443)),
            Err(CoreError::InvalidTarget(_))
        ));
        assert!(matches!(
            erased.require_udp(&Endpoint::Ip("127.0.0.1:53".parse().unwrap())),
            Err(CoreError::UnsupportedTransport("udp"))
        ));
    }

    #[tokio::test]
    async fn any_dialer_classifies_target_layer_and_transport_errors_symmetrically() {
        struct DomainOnly;
        impl TcpDialer<DomainEndpoint> for DomainOnly {
            fn dial_tcp<'a>(
                &'a self,
                _ctx: &'a Context,
                _target: &'a DomainEndpoint,
            ) -> BoxFuture<'a, Result<TcpConn>> {
                Box::pin(async { Err(CoreError::Closed) })
            }
        }
        impl UdpDialer<DomainEndpoint> for DomainOnly {
            fn dial_udp<'a>(
                &'a self,
                _ctx: &'a Context,
                _target: &'a DomainEndpoint,
            ) -> BoxFuture<'a, Result<UdpConn>> {
                Box::pin(async { Err(CoreError::Closed) })
            }
        }
        impl AnyDialer for DomainOnly {
            fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
                Some(self)
            }
            fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
                Some(self)
            }
        }

        let (root, _cancel) = Context::root();
        let ip = Endpoint::Ip("127.0.0.1:80".parse().unwrap());
        let dialer: &dyn AnyDialer = &DomainOnly;
        assert!(matches!(
            dialer.require_tcp(&ip),
            Err(CoreError::InvalidTarget(_))
        ));
        assert!(matches!(
            dialer.require_udp(&ip),
            Err(CoreError::InvalidTarget(_))
        ));
        assert!(matches!(
            dialer.dial_tcp(&root, &ip).await,
            Err(CoreError::InvalidTarget(_))
        ));
        assert!(matches!(
            dialer.dial_udp(&root, &ip).await,
            Err(CoreError::InvalidTarget(_))
        ));
    }
}
