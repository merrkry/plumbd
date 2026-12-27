//! Bounded, full-duplex IP links. Either end can drive a worker queue.

use crate::{PacketData, PacketReceive, PacketSend, ReceiveBuffer, Received};
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};
use tokio::{
    sync::{Notify, futures::OwnedNotified},
    task::coop,
};

// The lock covers a whole batch. In particular neither publication nor
// returning capacity needs a per-packet wakeup or semaphore operation.
struct Queue {
    packets: VecDeque<PacketData>,
    capacity: usize,
    reader: Option<Waker>,
    closed: bool,
}

struct Link {
    queue: Mutex<Queue>,
    writable: Arc<Notify>,
}

pub struct Receiver(Arc<Link>);

struct Writers(Arc<Link>);

pub struct Sender {
    writers: Arc<Writers>,
    waiting: Option<Pin<Box<OwnedNotified>>>,
}

pub type Interface = (Receiver, Sender);

/// Connect two interfaces with independent capacity in each direction, in packets.
pub fn pair(capacity: usize) -> (Interface, Interface) {
    let (a_tx, b_rx) = channel(capacity);
    let (b_tx, a_rx) = channel(capacity);
    ((a_rx, a_tx), (b_rx, b_tx))
}

pub(crate) fn channel(capacity: usize) -> (Sender, Receiver) {
    assert!(capacity > 0);
    let link = Arc::new(Link {
        queue: Mutex::new(Queue {
            packets: VecDeque::new(),
            capacity,
            reader: None,
            closed: false,
        }),
        writable: Arc::default(),
    });
    let sender = Sender {
        writers: Arc::new(Writers(link.clone())),
        waiting: None,
    };
    (sender, Receiver(link))
}

impl Clone for Sender {
    fn clone(&self) -> Self {
        Self {
            writers: self.writers.clone(),
            waiting: None,
        }
    }
}

impl Drop for Writers {
    fn drop(&mut self) {
        let mut queue = self.0.queue.lock();
        queue.closed = true;
        let reader = queue.reader.take();
        drop(queue);
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        let mut queue = self.0.queue.lock();
        queue.closed = true;
        let packets = std::mem::take(&mut queue.packets);
        let reader = queue.reader.take();
        drop(queue);
        self.0.writable.notify_waiters();
        drop((packets, reader));
    }
}

impl Receiver {
    fn poll_read<T>(
        &mut self,
        cx: &mut Context<'_>,
        read: impl FnOnce(&mut VecDeque<PacketData>) -> T,
    ) -> Poll<Option<T>> {
        let budget = ready!(coop::poll_proceed(cx));
        let mut queue = self.0.queue.lock();
        if queue.packets.is_empty() {
            if queue.closed {
                return Poll::Ready(None);
            }
            let previous = queue.reader.replace(cx.waker().clone());
            drop(queue);
            drop(previous);
            return Poll::Pending;
        }
        let full = queue.packets.len() == queue.capacity;
        let result = read(&mut queue.packets);
        drop(queue);
        if full {
            self.0.writable.notify_waiters();
        }
        budget.made_progress();
        Poll::Ready(Some(result))
    }

    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<Option<PacketData>> {
        self.poll_read(cx, VecDeque::pop_front).map(Option::flatten)
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        poll_fn(|cx| self.poll_packet(cx))
            .await
            .map(PacketData::into_bytes)
    }

    pub async fn recv_many(&mut self, out: &mut Vec<PacketData>, limit: usize) -> usize {
        if limit == 0 {
            return 0;
        }
        poll_fn(|cx| {
            self.poll_read(cx, |packets| {
                let count = packets.len().min(limit);
                out.extend(packets.drain(..count));
                count
            })
        })
        .await
        .unwrap_or_default()
    }
}

fn received(packet: PacketData) -> Received {
    let size = packet.allocation_size();
    Received::from_data(packet, size)
}

impl PacketReceive for Receiver {
    fn poll_frames(
        &mut self,
        cx: &mut Context<'_>,
        _: &mut ReceiveBuffer,
        out: &mut Vec<Received>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_read(cx, |packets| {
            let count = packets.len().min(Self::BATCH_SIZE);
            out.extend(packets.drain(..count).map(received));
        }))
        .ok_or(io::ErrorKind::UnexpectedEof)?;
        Poll::Ready(Ok(()))
    }
}

impl Link {
    fn push(&self, packets: &mut impl ExactSizeIterator<Item = PacketData>) -> io::Result<usize> {
        let mut queue = self.queue.lock();
        if queue.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let count = (queue.capacity - queue.packets.len()).min(packets.len());
        if count == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        queue.packets.extend(packets.take(count));
        let reader = queue.reader.take();
        drop(queue);
        if let Some(reader) = reader {
            reader.wake();
        }
        Ok(count)
    }

    async fn write(
        &self,
        mut packets: impl ExactSizeIterator<Item = PacketData>,
    ) -> io::Result<()> {
        while packets.len() != 0 {
            coop::consume_budget().await;
            // Observe a full -> writable transition even if the receiver
            // drains the queue between the failed push and the first poll.
            let writable = self.writable.notified();
            match self.push(&mut packets) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => writable.await,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

impl Sender {
    pub fn try_send(&self, packet: Bytes) -> io::Result<()> {
        self.writers
            .0
            .push(&mut std::iter::once(packet.into()))
            .map(|_| ())
    }

    pub async fn send(&self, packet: Bytes) -> io::Result<()> {
        self.writers.0.write(std::iter::once(packet.into())).await
    }
}

impl PacketSend for Sender {
    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let budget = ready!(coop::poll_proceed(cx));
        let link = &self.writers.0;
        loop {
            let mut packet = std::iter::once_with(|| Bytes::copy_from_slice(bytes).into());
            match link.push(&mut packet) {
                Ok(_) => {
                    self.waiting = None;
                    budget.made_progress();
                    return Poll::Ready(Ok(bytes.len()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            if let Some(waiting) = &mut self.waiting {
                ready!(waiting.as_mut().poll(cx));
                self.waiting = None;
            } else {
                // Register before rechecking capacity, just like async write.
                self.waiting = Some(Box::pin(link.writable.clone().notified_owned()));
            }
        }
    }

    fn batch_packet_vectors(&self) -> bool {
        true
    }

    async fn send_packets(&mut self, packets: &mut Vec<PacketData>) -> io::Result<()> {
        self.writers.0.write(packets.drain(..)).await
    }
}

#[tokio::test]
async fn batch_larger_than_link_capacity_makes_progress() {
    let ((_, mut tx), (mut rx, _)) = pair(1);
    let mut batch = vec![
        Bytes::from_static(b"a").into(),
        Bytes::from_static(b"b").into(),
    ];
    let (sent, received) = tokio::join!(tx.send_packets(&mut batch), async {
        [rx.recv().await.unwrap(), rx.recv().await.unwrap()]
    });
    sent.unwrap();
    assert!(batch.is_empty());
    assert_eq!(received, [b"a".as_slice(), b"b".as_slice()]);
    drop(rx);
    assert_eq!(
        tx.try_send(Bytes::new()).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn partial_batch_preserves_fifo_and_drains_after_last_writer() {
    let (tx, mut rx) = channel(2);
    let mut other = tx.clone();
    tx.try_send(Bytes::from_static(b"first")).unwrap();
    let mut batch = vec![
        Bytes::from_static(b"second").into(),
        Bytes::from_static(b"overflow").into(),
    ];
    // Cancelling a blocked batch leaves the accepted prefix on the link.
    {
        let mut send = std::pin::pin!(other.send_packets(&mut batch));
        std::future::poll_fn(|cx| {
            assert!(send.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    assert!(batch.is_empty());
    assert_eq!(
        tx.try_send(Bytes::new()).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(tx);
    assert_eq!(rx.recv().await.unwrap(), b"first".as_slice());
    other.send(Bytes::from_static(b"third")).await.unwrap();
    drop(other);
    assert_eq!(rx.recv_many(&mut batch, 4).await, 2);
    assert_eq!(batch[0].as_slice(), b"second");
    assert_eq!(batch[1].as_slice(), b"third");
    assert_eq!(rx.recv_many(&mut batch, 4).await, 0);
}

#[test]
fn capacity_and_shutdown_wake_waiting_writers_and_eof_wakes_the_reader() {
    let (mut tx, mut rx) = channel(1);
    let other = tx.clone();
    let (send_waker, sender_woken) = crate::tests::wake_probe();
    let (write_waker, writer_woken) = crate::tests::wake_probe();
    let (read_waker, reader_woken) = crate::tests::wake_probe();
    let mut send_cx = Context::from_waker(&send_waker);
    let mut write_cx = Context::from_waker(&write_waker);
    let mut read_cx = Context::from_waker(&read_waker);
    tx.try_send(Bytes::new()).unwrap();
    let mut send = std::pin::pin!(other.send(Bytes::new()));
    assert!(send.as_mut().poll(&mut send_cx).is_pending());
    assert!(tx.poll_send(&mut write_cx, b"full").is_pending());
    assert!(matches!(rx.poll_packet(&mut read_cx), Poll::Ready(Some(_))));
    assert!(sender_woken());
    assert!(writer_woken());

    // A competing sender can take the only slot before either waiter runs.
    tx.clone().try_send(Bytes::new()).unwrap();
    assert!(send.as_mut().poll(&mut send_cx).is_pending());
    assert!(tx.poll_send(&mut write_cx, b"full").is_pending());
    drop(rx);
    assert!(sender_woken());
    assert!(writer_woken());
    assert!(
        matches!(send.as_mut().poll(&mut send_cx), Poll::Ready(Err(e)) if e.kind()==io::ErrorKind::BrokenPipe)
    );
    assert!(
        matches!(tx.poll_send(&mut write_cx, b"closed"), Poll::Ready(Err(e)) if e.kind()==io::ErrorKind::BrokenPipe)
    );

    let (tx, mut rx) = channel(1);
    let last = tx.clone();
    assert!(rx.poll_packet(&mut read_cx).is_pending());
    drop(tx);
    assert!(rx.poll_packet(&mut read_cx).is_pending());
    drop(last);
    assert!(reader_woken());
    assert!(matches!(rx.poll_packet(&mut read_cx), Poll::Ready(None)));
}
