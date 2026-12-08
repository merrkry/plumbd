//! Core domain types, Go-style structured concurrency (`Context`), datapath I/O
//! abstractions, and platform hooks shared across Plumbd.

pub mod activity;
pub mod context;
pub mod endpoint;
pub mod error;
pub mod io;
pub mod platform;
pub mod pool;
pub mod queue;
pub mod util;

pub use activity::Activity;
pub use context::{
    CancelCause, CancelGuard, CancelHandle, Context, Graceful, ScopedPacketIo, ScopedStream,
    ShutdownController, ShutdownOutcome, WorkGuard,
};
pub use endpoint::{Endpoint, TransportProtocol};
pub use error::{CoreError, Result};
pub use io::{
    BoxFuture, BoxPacketIo, BoxStream, ChunkBuffer, Connector, DnsResolver, InboundHandler,
    PacketIo, ProxyStream, TrafficCounters, TrafficSnapshot, UdpDirectHandoff, UdpFlow,
    UdpFlowReceiver, UdpFlowSender, is_transient_udp_recv_error, prefix_stream, relay_tcp_boxed,
    relay_udp_flow,
};
pub use platform::{
    DefaultPlatformHost, PlatformHost, SocketHints, TunAddress, TunConfig, TunCongestionControl,
};
pub use util::ExpiringTable;
