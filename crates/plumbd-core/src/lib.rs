//! Core domain types, Go-style structured concurrency (`Context`), datapath I/O
//! abstractions, orthogonal dialers, internal resolution, and platform hooks
//! shared across Plumbd.

pub mod activity;
pub mod conn;
pub mod context;
pub mod dial;
pub mod endpoint;
pub mod error;
pub mod io;
pub mod platform;
pub mod pool;
pub mod queue;
pub mod resolve;
pub mod server;
pub mod shared_connection;
#[cfg(target_os = "linux")]
pub mod udp_batch;
pub mod udp_mapping;
pub mod util;

pub use activity::Activity;
pub use conn::{
    ConnLease, ConnMeta, ConnState, IncomingTcp, TcpConn, TcpIo, TcpReply, UdpConn, UdpIo,
    UdpIoReceiver, UdpIoSender,
};
pub use context::{
    CancelCause, CancelGuard, CancelHandle, CancelOnDrop, Context, Graceful, Operation, ScopedIo,
    ShutdownController, ShutdownOutcome, ShutdownRequest, ShutdownSignal, WorkGuard,
};
pub use dial::{AnyDialer, ConnectionPool, NoTransport, TcpDialer, Transport, UdpDialer};
pub use endpoint::{DomainEndpoint, Endpoint, TransportProtocol, is_valid_hostname};
pub use error::{CoreError, Result};
pub use io::{
    BoxFuture, BoxPacketIo, BoxStream, ChunkBuffer, InboundHandler, PacketIo, ProxyStream,
    TcpOperation, TcpRelayError, TcpRelayResult, TcpSide, TrafficCounters, TrafficSnapshot,
    UdpDirectHandoff, UdpFlow, UdpFlowReceiver, UdpFlowSender, box_stream,
    is_transient_udp_recv_error, prefix_stream, relay_tcp_boxed, relay_udp_flow,
};
pub use platform::{
    DefaultPlatformHost, PlatformHost, SocketHints, TcpCongestionControl, TunAddress, TunConfig,
};
pub use resolve::{ResolveEvent, ResolveSender, ResolveStream, Resolver};
pub use util::ExpiringTable;
