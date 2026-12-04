use crate::Result;
use socket2::Socket;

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

/// Platform-specific host capabilities injected into an engine instance.
/// Keeps the datapath free of process-global state.
pub trait PlatformHost: Send + Sync {
    /// Apply routing protection and interface binding to an outbound socket before `connect`/`bind`.
    fn configure_socket(&self, socket: &Socket, hints: &SocketHints) -> Result<()>;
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
