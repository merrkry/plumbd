use super::{Attachable, Attached, IpStackBuilder, TailscaleDns};
use crate::{
    EngineError, Outbound, PersistentMap, Resolver, UdpSocket, address::ipv6_from_parts, engine,
    storage::BucketError, system, types,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// An unstarted node. Attach it to an IP stack before waiting for login.
pub struct Tailscale(types::Tailscale);

/// Choose exactly one identity source before configuring the node.
#[must_use]
pub struct TailscaleIdentityBuilder<'a> {
    name: String,
    control: &'a Outbound,
    relay: &'a Outbound,
}

enum Identity<'a> {
    Persistent(String),
    Provided(&'a [u8]),
    Ephemeral,
}

/// Network and registration options for one node.
#[must_use]
pub struct TailscaleBuilder<'a> {
    config: types::TailscaleConfig,
    control: &'a Outbound,
    relay: &'a Outbound,
    resolver: Option<&'a Resolver>,
    identity: Identity<'a>,
}

impl Tailscale {
    /// Both TCP outbounds must support IP and domain targets. The interface
    /// name is independent of the hostname and of the persistent identity.
    ///
    /// ```no_run
    /// # use plumbd_policy_sdk::{Tailscale, EngineError, Outbound, Resolver};
    /// # async fn node(control: &Outbound, relay: &Outbound, dns: &Resolver) -> Result<Tailscale, EngineError> {
    /// Tailscale::builder("ts0", control, relay)
    ///     .persistent_identity("office")
    ///     .resolver(dns)
    ///     .bind_system().await
    /// # }
    /// ```
    ///
    /// ```compile_fail
    /// # use plumbd_policy_sdk::{Tailscale, Outbound};
    /// # fn node(tcp: &Outbound) {
    /// Tailscale::builder("ts0", tcp, tcp).bind_system();
    /// # }
    /// ```
    ///
    /// ```compile_fail
    /// # use plumbd_policy_sdk::{Tailscale, Outbound};
    /// # fn node(tcp: &Outbound) {
    /// Tailscale::builder("ts0", tcp, tcp).identity(&[]).ephemeral_identity();
    /// # }
    /// ```
    pub fn builder<'a>(
        name: impl Into<String>,
        control: &'a Outbound,
        relay: &'a Outbound,
    ) -> TailscaleIdentityBuilder<'a> {
        TailscaleIdentityBuilder {
            name: name.into(),
            control,
            relay,
        }
    }
}

impl<'a> TailscaleIdentityBuilder<'a> {
    /// Restore the secret keys from the dedicated `tailscale.identity.<name>`
    /// storage bucket. Only an empty bucket generates new keys. Save them
    /// before registration and fail if storage is unavailable or invalid.
    pub fn persistent_identity(self, name: impl Into<String>) -> TailscaleBuilder<'a> {
        self.configure(Identity::Persistent(name.into()))
    }

    /// Borrow secret bytes from `engine::generate_tailscale_identity` or policy storage.
    pub fn identity(self, bytes: &'a [u8]) -> TailscaleBuilder<'a> {
        self.configure(Identity::Provided(bytes))
    }

    /// Generate new keys without storage and request ephemeral registration.
    pub fn ephemeral_identity(self) -> TailscaleBuilder<'a> {
        self.configure(Identity::Ephemeral)
    }

    fn configure(self, identity: Identity<'a>) -> TailscaleBuilder<'a> {
        TailscaleBuilder {
            config: types::TailscaleConfig {
                name: self.name,
                hostname: None,
                auth_key: None,
                control_url: None,
                tags: Vec::new(),
                ephemeral: matches!(identity, Identity::Ephemeral),
            },
            control: self.control,
            relay: self.relay,
            resolver: None,
            identity,
        }
    }
}

impl<'a> TailscaleBuilder<'a> {
    /// Override the host's default hostname.
    pub fn hostname(mut self, name: impl Into<String>) -> Self {
        self.config.hostname = Some(name.into());
        self
    }

    pub fn auth_key(mut self, key: impl Into<String>) -> Self {
        self.config.auth_key = Some(key.into());
        self
    }

    pub fn control_url(mut self, url: impl Into<String>) -> Self {
        self.config.control_url = Some(url.into());
        self
    }

    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.config.tags.push(tag.into());
        self
    }

    /// Request ephemeral registration even when supplying reusable keys.
    pub fn ephemeral(mut self) -> Self {
        self.config.ephemeral = true;
        self
    }

    /// Explicit DNS for STUN and address-family-specific DERP lookups.
    pub fn resolver(mut self, resolver: &'a Resolver) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Use a host IPv4 UDP socket with an OS-assigned port.
    pub async fn bind_system(self) -> Result<Tailscale, EngineError> {
        let ipv4 = system().bind_udp((Ipv4Addr::UNSPECIFIED, 0).into()).await?;
        self.bind(ipv4, None).await
    }

    /// Transfer the bound sockets for direct traffic, discovery and STUN.
    pub async fn bind(
        self,
        ipv4: UdpSocket,
        ipv6: Option<UdpSocket>,
    ) -> Result<Tailscale, EngineError> {
        let generated;
        let stored;
        let identity = match self.identity {
            Identity::Provided(bytes) => bytes,
            Identity::Ephemeral => {
                generated = engine::generate_tailscale_identity()?;
                &generated
            }
            Identity::Persistent(name) => {
                stored = persistent_identity(&name).await?;
                &stored[&()]
            }
        };
        let data = engine::TailscaleDataPlane {
            relay: self.relay,
            resolver: self.resolver,
            ipv4,
            ipv6,
        };
        engine::create_tailscale(&self.config, identity, self.control, data).map(Tailscale)
    }
}

async fn persistent_identity(name: &str) -> Result<PersistentMap<(), Vec<u8>>, EngineError> {
    fn storage_error(error: BucketError) -> EngineError {
        EngineError::Other(format!("Tailscale identity storage: {error}"))
    }
    if name.is_empty() {
        return Err(EngineError::InvalidConfig(
            "empty Tailscale identity name".into(),
        ));
    }
    let mut keys = PersistentMap::open(&format!("tailscale.identity.{name}"))
        .await
        .map_err(storage_error)?;
    if keys.is_empty() {
        keys.insert((), engine::generate_tailscale_identity()?);
        keys.flush().await.map_err(storage_error)?;
    }
    Ok(keys)
}

impl Attachable for Tailscale {
    type Control = TailscaleControl;

    fn attach_to(self, builder: &IpStackBuilder) -> Result<Attached<Self>, EngineError> {
        Ok(Attached {
            link: builder.attach_interface(self.0.link)?,
            control: TailscaleControl(self.0.control),
        })
    }
}

/// A non-owning handle. The stack controls the lifetime of the node.
#[derive(Clone)]
pub struct TailscaleControl(types::TailscaleControl);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TailscaleState {
    Connecting,
    LoginRequired(String),
    Authorized,
    Ready { ipv4: Ipv4Addr, ipv6: Ipv6Addr },
    Unauthorized,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleNetwork {
    pub version: u64,
    pub state: TailscaleState,
}

impl From<types::TailscaleNetwork> for TailscaleNetwork {
    fn from(network: types::TailscaleNetwork) -> Self {
        use TailscaleState::*;
        use types::TailscaleState as W;
        let state = match network.state {
            W::Connecting => Connecting,
            W::LoginRequired(url) => LoginRequired(url),
            W::Authorized => Authorized,
            W::Ready(types::TailscaleAddresses { ipv4, ipv6 }) => Ready {
                ipv4: Ipv4Addr::from_bits(ipv4),
                ipv6: ipv6_from_parts(ipv6),
            },
            W::Unauthorized => Unauthorized,
            W::Stopped => Stopped,
        };
        Self {
            version: network.version,
            state,
        }
    }
}

impl TailscaleControl {
    pub fn network(&self) -> TailscaleNetwork {
        self.0.network().into()
    }

    /// Wait for a new network snapshot or return immediately on shutdown.
    pub async fn wait_network(&self, version: u64) -> TailscaleNetwork {
        self.0.wait_network(version).await.into()
    }

    /// Resolve tailnet peer names. This is separate from the underlay resolver.
    pub fn resolver(&self) -> Result<Resolver, EngineError> {
        self.0.resolver()
    }

    pub fn dns(&self) -> TailscaleDns {
        self.0.dns()
    }

    /// DNS versions are independent of network versions.
    pub async fn wait_dns(&self, version: u64) -> TailscaleDns {
        self.0.wait_dns(version).await
    }

    async fn wait_while(&self, mut pred: impl FnMut(&TailscaleState) -> bool) -> TailscaleNetwork {
        let mut network = self.network();
        while pred(&network.state) {
            network = self.wait_network(network.version).await;
        }
        network
    }

    /// Start the stack first. Registration can succeed before addresses arrive.
    /// After displaying a login URL, wait for a change with `wait_network(version)`.
    pub async fn authorization(&self) -> TailscaleNetwork {
        self.wait_while(|state| matches!(state, TailscaleState::Connecting))
            .await
    }

    /// Wait for assigned IPs, a login request, loss of authorization or shutdown.
    /// Only the policy writes routes. This example owns a stack dedicated to one
    /// tailnet and replaces its entire routing configuration on each change.
    ///
    /// ```no_run
    /// # use plumbd_policy_sdk::{Attached, Tailscale, TailscaleState, IpStack, EngineError, engine};
    /// # async fn configure(stack: &IpStack, node: &Attached<Tailscale>) -> Result<(), EngineError> {
    /// let mut network = node.ready().await;
    /// loop {
    ///     let routing = engine::new_ip_routing()?;
    ///     match network.state {
    ///         TailscaleState::Ready { ipv4, ipv6 } => {
    ///             for prefix in [format!("{ipv4}/10").parse()?, format!("{ipv6}/48").parse()?] {
    ///                 routing.add_address(node.id(), &prefix)?;
    ///             }
    ///         }
    ///         TailscaleState::Stopped => {
    ///             // The stack may already be closed.
    ///             let _ = stack.apply(routing);
    ///             return Ok(());
    ///         }
    ///         _ => {} // Withdraw the addresses while waiting for authorization.
    ///     }
    ///     stack.apply(routing)?;
    ///     network = node.wait_network(network.version).await;
    /// }
    /// # }
    /// ```
    pub async fn ready(&self) -> TailscaleNetwork {
        self.wait_while(|state| {
            matches!(
                state,
                TailscaleState::Connecting | TailscaleState::Authorized
            )
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_preserves_address_families_and_byte_order() {
        let network = TailscaleNetwork::from(types::TailscaleNetwork {
            version: 3,
            state: types::TailscaleState::Ready(types::TailscaleAddresses {
                ipv4: 0x6440_0102,
                ipv6: (0xfd7a_115c_a1e0_0000, 0x0000_0000_1234_5678),
            }),
        });
        assert_eq!(
            network.state,
            TailscaleState::Ready {
                ipv4: Ipv4Addr::new(100, 64, 1, 2),
                ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0x1234, 0x5678),
            }
        );
    }
}
