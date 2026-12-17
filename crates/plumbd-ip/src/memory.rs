//! Bounded, full-duplex IP links. Either end can drive a worker queue.

use crate::{PacketSend, ReceiveBuffer, Received, SinglePacketReceive};
use bytes::Bytes;
use std::{
    io,
    task::{Context, Poll, ready},
};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

pub struct Receiver(mpsc::Receiver<Bytes>);
#[derive(Clone)]
pub struct Sender(PollSender<Bytes>);
pub type Interface = (Receiver, Sender);

/// Connect two interfaces with independent capacity in each direction, in packets.
pub fn pair(capacity: usize) -> (Interface, Interface) {
    let (a_tx, b_rx) = channel(capacity);
    let (b_tx, a_rx) = channel(capacity);
    ((a_rx, a_tx), (b_rx, b_tx))
}

pub(crate) fn channel(capacity: usize) -> (Sender, Receiver) {
    let (tx, rx) = mpsc::channel(capacity);
    (Sender(PollSender::new(tx)), Receiver(rx))
}

impl Receiver {
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.0.recv().await
    }
}

impl SinglePacketReceive for Receiver {
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        _: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>> {
        let bytes = ready!(self.0.poll_recv(cx)).ok_or(io::ErrorKind::UnexpectedEof)?;
        let len = bytes.len();
        Poll::Ready(Ok(Received::new(bytes, len)))
    }
}

impl Sender {
    pub fn try_send(&self, packet: Bytes) -> io::Result<()> {
        self.0
            .get_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .try_send(packet)
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
            })
    }

    pub async fn send(&self, packet: Bytes) -> io::Result<()> {
        self.0
            .get_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .send(packet)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

impl PacketSend for Sender {
    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.0.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.0
            .send_item(Bytes::copy_from_slice(bytes))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(bytes.len()))
    }
}
