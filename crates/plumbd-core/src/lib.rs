//! Core domain types, Go-style structured concurrency (`Context`), datapath I/O
//! abstractions, and platform hooks shared across Plumbd.

pub mod context;
pub mod endpoint;
pub mod error;
pub mod io;
pub mod platform;
pub mod util;

pub use context::{
    CancelCause, CancelGuard, CancelHandle, Context, Graceful, ScopedStream, ShutdownController,
    ShutdownOutcome, WorkGuard,
};
pub use endpoint::{Endpoint, TransportProtocol};
pub use error::{CoreError, Result};
pub use io::{
    BoxFuture, BoxStream, Connector, ProxyStream, TrafficCounters, TrafficSnapshot, UdpFlow,
    UdpFlowReceiver, UdpFlowSender, relay_tcp, relay_udp_flow,
};
pub use platform::{DefaultPlatformHost, PlatformHost, SocketHints};
pub use util::ExpiringTable;
