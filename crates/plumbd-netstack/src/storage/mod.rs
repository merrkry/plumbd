//! Specialized ring-buffer and segment-reassembly data structures.

mod assembler;
mod ring_buffer;

pub use self::assembler::{Assembler, TooManyHolesError};
pub use self::ring_buffer::RingBuffer;
