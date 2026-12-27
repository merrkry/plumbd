use super::*;
use plumbd_core::WorkGuard;

/// Owned by a running interface. Release the socket before allowing its
/// underlying network to stop receiving the last replies.
pub(crate) struct UdpTransport {
    socket: DatagramInput,
    _underlay: Option<WorkGuard>,
}

impl AsRef<dyn DatagramSocket> for UdpTransport {
    fn as_ref(&self) -> &dyn DatagramSocket {
        self.socket.as_socket()
    }
}

impl UdpSocket {
    /// Activate only at stack startup. A pending interface still has an
    /// ordinary reservation that engine shutdown can reclaim.
    pub(crate) fn into_transport(self, owner: &plumbd_core::Context) -> Result<UdpTransport> {
        if !owner.is_descendant_of(self.socket.engine()?.root.ctx()) {
            return Err(EngineError::InvalidConfig(
                "UDP socket belongs to a different engine".into(),
            ));
        }
        let underlay = self
            .socket
            .stack
            .as_ref()
            .map(|stack| stack.admission().track())
            .transpose()
            .map_err(|_| EngineError::Closed)?;
        let socket = self.socket.take()?;
        if !self.writer.into_inner() {
            socket.configure(&self.socket.engine)?;
        }
        Ok(UdpTransport {
            socket,
            _underlay: underlay,
        })
    }
}

impl crate::Engine {
    /// Transfer the bound UDP socket to one WireGuard interface. When the
    /// socket belongs to a userspace stack, keep that stack alive explicitly.
    /// Engine drain waits for the tunnel before draining its underlying stack.
    #[cfg(feature = "wireguard")]
    pub fn create_wireguard(
        &self,
        config: crate::WireGuardConfig,
        udp: UdpSocket,
    ) -> Result<crate::WireGuard> {
        if self.phase() != EnginePhase::Running {
            return Err(EngineError::Stopped);
        }
        if !Arc::ptr_eq(&self.inner, &udp.socket.engine()?) {
            return Err(EngineError::InvalidConfig(
                "UDP socket belongs to a different engine".into(),
            ));
        }
        plumbd_wireguard::bind(config, udp.local_addr(), move |work| {
            udp.into_transport(work).map_err(io::Error::other)
        })
        .map_err(EngineError::InvalidConfig)
    }
}

/// Relay TCP and direct UDP carriers for one Tailscale node.
#[cfg(feature = "tailscale")]
pub struct TailscaleDataPlane {
    pub relay: crate::Outbound,
    pub resolver: Option<crate::ResolverHandle>,
    pub ipv4: UdpSocket,
    pub ipv6: Option<UdpSocket>,
}

#[cfg(feature = "tailscale")]
impl crate::Engine {
    pub fn create_tailscale(
        &self,
        name: String,
        config: crate::tailscale::Config,
        control: &crate::Outbound,
        data: TailscaleDataPlane,
    ) -> Result<crate::tailscale::Tailscale> {
        if self.phase() != EnginePhase::Running {
            return Err(EngineError::Stopped);
        }
        let mut advertise_local = true;
        for (socket, v4) in [(Some(&data.ipv4), true), (data.ipv6.as_ref(), false)] {
            if let Some(udp) = socket {
                if !Arc::ptr_eq(&self.inner, &udp.socket.engine()?)
                    || udp.local_addr().is_ipv4() != v4
                {
                    return Err(EngineError::InvalidConfig(
                        "wrong Tailscale socket engine or address family".into(),
                    ));
                }
                advertise_local &= udp.socket.stack.is_none();
            }
        }
        let carrier = |outbound: &crate::Outbound| {
            if !outbound
                .graceful()
                .work()
                .is_descendant_of(self.inner.root.ctx())
            {
                return Err(EngineError::InvalidConfig(
                    "Tailscale outbound belongs to a different engine".into(),
                ));
            }
            let bound = outbound.bound(crate::DialScope::Carrier)?;
            if !bound.caps.domain_tcp || !bound.caps.ip_tcp {
                return Err(EngineError::InvalidConfig(
                    "Tailscale requires TCP by domain and IP".into(),
                ));
            }
            Ok(Arc::new(bound))
        };
        let control = carrier(control)?;
        let relay = carrier(&data.relay)?;
        if let Some(resolver) = &data.resolver {
            if !resolver
                .graceful()
                .work()
                .is_descendant_of(self.inner.root.ctx())
            {
                return Err(EngineError::InvalidConfig(
                    "Tailscale resolver belongs to a different engine".into(),
                ));
            }
            if !resolver.is_admitting() {
                return Err(EngineError::Closed);
            }
        }
        let resolver = data
            .resolver
            .map(|r| Arc::new(r) as Arc<dyn plumbd_core::Resolver>);
        crate::tailscale::bind(name, config, move |work| {
            Ok(crate::tailscale::Underlay {
                control,
                relay,
                resolver,
                advertise_local,
                ipv4: data.ipv4.into_transport(work).map_err(io::Error::other)?,
                ipv6: data
                    .ipv6
                    .map(|udp| udp.into_transport(work))
                    .transpose()
                    .map_err(io::Error::other)?,
            })
        })
        .map_err(EngineError::InvalidConfig)
    }
}
