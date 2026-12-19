use super::{DatagramCodec, Endpoint};
use std::{io, iter, ops::Range};
use tokio::io::{AsyncWrite, AsyncWriteExt};

// Inspect at most eight packets per turn. Stopping after crossing 8 KiB
// usually keeps a batch within one TLS record and prevents buffering
// multiple maximum-size datagrams.
const BATCH_PACKETS: usize = 8;
const BATCH_BYTES: usize = 8 * 1024;

pub(super) fn ready_packets<T>(
    first: T,
    next: impl FnMut() -> Option<T>,
) -> impl Iterator<Item = T> {
    iter::once(first).chain(iter::from_fn(next))
}

pub(super) struct PacketBatch<T> {
    header: Vec<u8>,
    wire: Vec<u8>,
    frames: Vec<(Range<usize>, T)>,
    written: usize,
}

impl<T> PacketBatch<T> {
    pub(super) fn new() -> Self {
        Self {
            header: Vec::with_capacity(32),
            wire: Vec::new(),
            frames: Vec::with_capacity(BATCH_PACKETS),
            written: 0,
        }
    }

    pub(super) fn fill(
        &mut self,
        codec: &impl DatagramCodec,
        packets: impl Iterator<Item = T>,
        parts: impl Fn(&T) -> (&Endpoint, &[u8]),
    ) {
        debug_assert!(self.frames.is_empty() && self.wire.is_empty() && self.written == 0);
        for packet in packets.take(BATCH_PACKETS) {
            let (peer, data) = parts(&packet);
            let Ok(len) = u16::try_from(data.len()) else {
                continue;
            };
            // A codec may reject a peer after writing part of its address.
            self.header.clear();
            if codec.encode_header(peer, len, &mut self.header).is_err() {
                continue;
            }
            let start = self.wire.len();
            self.wire.reserve(self.header.len() + data.len());
            self.wire.extend_from_slice(&self.header);
            self.wire.extend_from_slice(data);
            self.frames.push((start..self.wire.len(), packet));
            if self.wire.len() >= BATCH_BYTES {
                break;
            }
        }
    }

    pub(super) async fn flush(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        mut sent: impl FnMut(&T),
    ) -> io::Result<()> {
        // Offer the entire batch, but flush each complete prefix before
        // blocking on the next frame. A stream can end mid-batch.
        for (frame, packet) in &self.frames {
            while self.written < frame.end {
                match stream.write(&self.wire[self.written..]).await {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => self.written += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
                if self.written >= frame.end {
                    stream.flush().await?;
                }
            }
            sent(packet);
        }
        debug_assert_eq!(self.written, self.wire.len());
        self.written = 0;
        self.wire.clear();
        self.frames.clear();
        Ok(())
    }

    pub(super) fn take_unwritten(&mut self) -> Vec<T> {
        self.frames
            .drain(..)
            .filter_map(|(frame, packet)| (frame.start >= self.written).then_some(packet))
            .collect()
    }
}
