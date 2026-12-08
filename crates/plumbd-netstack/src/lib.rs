//! Trimmed L3/L4 TCP/IP wire parsers and standalone TCP state machine derived
//! from smoltcp (0BSD license), supporting IPv4, IPv6 (with extension headers
//! and fragmentation), UDP wire codecs, CUBIC/Reno congestion control,
//! pluggable zero-copy scattered TCP buffers, `TIME_WAIT` reuse, and both
//! passive listen and active `connect`/`SynSent` transitions.

#[macro_use]
mod macros;

mod config;
pub mod phy;
#[cfg(test)]
mod rand;
pub mod socket;
pub mod storage;
pub mod time;
pub mod wire;
