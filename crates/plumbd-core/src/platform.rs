use crate::Result;
pub use socket2::Socket;
use std::{net::IpAddr, time::Duration};
#[cfg(unix)]
use std::{os::fd::OwnedFd, sync::Arc};

/// Cross-platform outbound socket configuration hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketHints {
    /// Request platform loop-avoidance protection (e.g. Android `VpnService.protect`).
    pub protect: bool,
    /// Linux `SO_MARK` routing mark.
    pub mark: Option<u32>,
    /// Bind to interface by name (`SO_BINDTODEVICE` on Linux).
    pub interface: Option<String>,
}

impl Default for SocketHints {
    fn default() -> Self {
        Self {
            protect: true,
            mark: None,
            interface: None,
        }
    }
}

/// IP address and prefix length assigned to a TUN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunAddress {
    pub address: IpAddr,
    pub prefix: u8,
}

/// TCP congestion control algorithm for the userspace IP stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpCongestionControl {
    /// Disable congestion control (still bounded by peer `rwnd` flow control
    /// and local buffer limits). Suitable for host-local TUN interfaces where
    /// traffic stays in-memory without a lossy physical hop.
    None,
    /// CUBIC congestion control. Safe default for transparent router or LAN
    /// gateways where clients traverse a real network hop to reach TUN.
    #[default]
    Cubic,
}

/// Configuration for a TUN inbound interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub name: String,
    pub mtu: u16,
    pub addresses: Vec<TunAddress>,
    /// Idle lifetime for UDP flows. Defaults to 60 seconds when `None`.
    pub udp_idle_timeout: Option<Duration>,
    /// TCP congestion control algorithm used on the TUN side.
    pub congestion_control: TcpCongestionControl,
}

/// Platform-specific host capabilities injected into an engine instance.
/// Keeps the datapath free of process-global state.
pub trait PlatformHost: Send + Sync {
    /// Apply routing protection and interface binding before outbound use.
    /// An explicitly bound socket requests protection on connect or first send.
    fn configure_socket(&self, socket: &Socket, hints: &SocketHints) -> Result<()> {
        DefaultPlatformHost.configure_socket(socket, hints)
    }

    /// Optional pre-opened TUN descriptor owned by an external host shell
    /// (for example Android `VpnService.Builder.establish`).
    ///
    /// Returning `Ok(Some(fd))` binds the TUN inbound to `fd` without closing it
    /// when the inbound or engine stops, so the host can reuse the same fd across
    /// policy restarts. Returning `Ok(None)` creates a platform-managed TUN device.
    #[cfg(unix)]
    fn external_tun_fd(&self, _config: &TunConfig) -> Result<Option<Arc<OwnedFd>>> {
        Ok(None)
    }
}

/// Default desktop platform host implementation.
#[derive(Debug, Default)]
pub struct DefaultPlatformHost;

impl PlatformHost for DefaultPlatformHost {
    #[cfg(target_os = "linux")]
    fn configure_socket(&self, socket: &Socket, hints: &SocketHints) -> Result<()> {
        if let Some(mark) = hints.mark {
            socket.set_mark(mark)?;
        }
        if let Some(interface) = &hints.interface {
            socket.bind_device(Some(interface.as_bytes()))?;
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn configure_socket(&self, _socket: &Socket, hints: &SocketHints) -> Result<()> {
        if hints.mark.is_some() {
            return Err(crate::CoreError::Unsupported(
                "socket mark on this platform",
            ));
        }
        if hints.interface.is_some() {
            return Err(crate::CoreError::Unsupported(
                "socket bind by interface name on this platform",
            ));
        }
        Ok(())
    }
}
