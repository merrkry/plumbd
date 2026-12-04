//! Cross-platform TUN packet processing, fragment reassembly, and worker-owned
//! TCP/UDP session termination built on `plumbd-netstack` and `plumbd-core`.

mod checksum;
mod endpoint;
mod fragments;
mod packet;
mod platform;
mod reassembly;
mod storage;
mod tcp;
mod transmit;
mod udp;
mod worker;

pub use endpoint::{
    CustomTun, DEFAULT_UDP_IDLE_TIMEOUT, PacketReceive, PacketSend, ReceiveBuffer, Received,
    TcpOffload, TunContext, TunHandler, run,
};
#[cfg(unix)]
pub use platform::bind_external_fd;
pub use platform::{BoundTun, bind, validate_config, validate_runtime_params};

#[cfg(test)]
mod tests;

use std::io;

pub type Result<T> = std::result::Result<T, TunError>;

#[derive(Debug, thiserror::Error)]
pub enum TunError {
    #[error("invalid TUN configuration: {0}")]
    InvalidConfig(String),
    #[error("unsupported TUN operation: {0}")]
    Unsupported(&'static str),
    #[error("platform TUN error: {0}")]
    Platform(#[from] plumbd_core::CoreError),
    #[error("TUN I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("TUN runtime error: {0}")]
    Runtime(String),
}
