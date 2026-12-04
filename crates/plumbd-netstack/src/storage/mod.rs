//! Specialized ring-buffer and segment-reassembly data structures.

mod assembler;
mod ring_buffer;

pub use self::assembler::{Assembler, TooManyHolesError};
pub use self::ring_buffer::RingBuffer;

/// Error returned when enqueueing into a full buffer.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Full;

/// Error returned when dequeueing from an empty buffer.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Empty;

/// A trait for setting a value to a known state.
pub trait Resettable {
    fn reset(&mut self);
}
