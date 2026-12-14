//! Device-independent IP packet I/O, reassembly and TCP/UDP session handling.

mod checksum;
mod endpoint;
mod fragments;
mod packet;
mod reassembly;
mod storage;
mod tcp;
mod transmit;
mod udp;
mod worker;

pub use endpoint::{
    DEFAULT_UDP_IDLE_TIMEOUT, IpContext, PacketReceive, PacketSend, ReceiveBuffer, Received,
    TcpOffload, run, run_dedicated, validate_runtime_params,
};
pub use packet::{IpMeta, TransportProtocol, unicast};

#[cfg(any(test, feature = "test-util"))]
pub mod memory;

#[cfg(test)]
mod tests;
