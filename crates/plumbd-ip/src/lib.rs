//! Device-independent IP packet I/O, reassembly and TCP/UDP session handling.

mod checksum;
mod endpoint;
mod forward;
mod fragments;
mod packet;
mod reassembly;
mod routing;
mod sockets;
mod stack;
mod storage;
mod tcp;
mod transmit;
mod udp;
mod worker;

use endpoint::IpContext;
pub use endpoint::{
    DEFAULT_UDP_IDLE_TIMEOUT, PacketReceive, PacketSend, ReceiveBuffer, Received, TcpOffload,
    validate_runtime_params,
};
pub use packet::{IpMeta, TransportProtocol, unicast};
pub use plumbd_netstack::wire::IpCidr;
pub use routing::{Action, Origin, Route, RouteTable, Router, Routing, RpFilter, Rule, TableId};
pub use sockets::{IpDialer, IpSockets, TcpListener, TcpSocket};
pub use stack::{Handler, InterfaceId, IpInterface, IpStack};

#[cfg(any(test, feature = "test-util"))]
pub mod memory;

#[cfg(test)]
mod tests;
