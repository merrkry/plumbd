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

pub use checksum::verify_tcp;
use endpoint::IpContext;
pub use endpoint::{
    DEFAULT_UDP_IDLE_TIMEOUT, PacketData, PacketReceive, PacketSend, ReceiveBuffer, Received,
    SinglePacketReceive, TcpOffload, validate_runtime_params,
};
pub use packet::{IpMeta, TransportProtocol, unicast};
pub use plumbd_netstack::wire::IpCidr;
pub use routing::{Action, Origin, Route, RouteTable, Router, Routing, RpFilter, Rule, TableId};
pub use sockets::{IpDialer, IpSockets, TcpListener, TcpSocket};
pub use stack::{Attachable, Handler, InterfaceId, IpInterface, IpStack};

pub use worker::{IpStatistics, IpWorkerMetrics};

pub mod memory;

#[cfg(test)]
mod tests;
