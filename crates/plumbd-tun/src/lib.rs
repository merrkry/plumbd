//! Bind system or embedded TUN queues to the IP datapath.

mod platform;

pub use platform::bind;

use std::{io, time::Duration};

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
}

fn validate_runtime_params(mtu: usize, timeout: Duration, queues: usize) -> Result<()> {
    plumbd_ip::validate_runtime_params(mtu, timeout, queues)
        .map_err(|message| TunError::InvalidConfig(message.into()))
}
