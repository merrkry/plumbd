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
        if !owner.is_descendant_of(&self.socket.engine()?.root) {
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
