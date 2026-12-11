use crate::CancelCause;
use std::io;

pub type Result<T> = std::result::Result<T, CoreError>;

/// Structured error type across core datapath and concurrency boundaries.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("resource is closed")]
    Closed,
    #[error("cancelled: {0}")]
    Cancelled(#[from] CancelCause),
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("unsupported transport: {0}")]
    UnsupportedTransport(&'static str),
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl CoreError {
    pub fn is_closed_or_cancelled(&self) -> bool {
        matches!(self, Self::Closed | Self::Cancelled(_))
    }
}
