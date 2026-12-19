use super::{Datagram, IpSockets, closed};
use crate::{
    packet::{FlowKey, RouteKey},
    transmit::{MAX_UDP_BATCH_COST, Transmit},
};
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{BoxFuture, PacketIo, queue, server::DatagramSocket};
use std::{
    io,
    net::SocketAddr,
    sync::Weak,
    task::{Context as TaskContext, Poll, ready},
};
use tokio::io::ReadBuf;

pub(super) struct UdpBinding {
    pub peer: Option<SocketAddr>,
    pub bound: Option<usize>,
    pub incoming: queue::Sender<Datagram>,
    writable: Mutex<Option<Writable>>,
}

struct Writable {
    path: (usize, usize),
    size: usize,
    ready: BoxFuture<'static, io::Result<()>>,
    waker: std::task::Waker,
}

impl UdpBinding {
    pub fn new(
        peer: Option<SocketAddr>,
        bound: Option<usize>,
        incoming: queue::Sender<Datagram>,
    ) -> Self {
        Self {
            peer,
            bound,
            incoming,
            writable: Mutex::new(None),
        }
    }
}

impl Drop for UdpBinding {
    fn drop(&mut self) {
        self.incoming.close_handle().close();
        if let Some(wait) = self.writable.get_mut().take() {
            wait.waker.wake();
        }
    }
}

pub(super) struct UdpSocket {
    pub binding: Weak<UdpBinding>,
    pub sockets: IpSockets,
    pub local: SocketAddr,
    pub incoming: Mutex<queue::Receiver<Datagram>>,
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if let Ok(ports) = self.sockets.ports()
            && let Some(bindings) = ports.bindings.lock().as_mut()
        {
            bindings.udp.remove(&self.local);
        }
    }
}

enum Batch<'a> {
    Connected(&'a [Bytes]),
    Addressed(&'a [(&'a [u8], SocketAddr)]),
}

impl Batch<'_> {
    fn len_at(&self, index: usize, peer: SocketAddr) -> Option<usize> {
        match self {
            Self::Connected(packets) => packets.get(index).map(Bytes::len),
            Self::Addressed(packets) => packets
                .get(index)
                .filter(|(_, addr)| *addr == peer)
                .map(|p| p.0.len()),
        }
    }

    fn payloads(&self, count: usize) -> Vec<Bytes> {
        match self {
            Self::Connected(packets) => packets[..count].to_vec(),
            Self::Addressed(packets) => packets[..count]
                .iter()
                .map(|p| Bytes::copy_from_slice(p.0))
                .collect(),
        }
    }
}

impl UdpSocket {
    fn send(
        &self,
        cx: Option<&mut TaskContext<'_>>,
        data: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.send_batch(cx, peer, Batch::Addressed(&[(data, peer)]))
            .map_ok(|_| data.len())
    }

    fn send_batch(
        &self,
        mut cx: Option<&mut TaskContext<'_>>,
        peer: SocketAddr,
        packets: Batch<'_>,
    ) -> Poll<io::Result<usize>> {
        const MAX_PACKETS: usize = 16;
        // Inspect only the prefix for this peer. Copy or clone the payloads
        // once the transmit queue has accepted their combined cost.
        let mut lengths = (0..MAX_PACKETS).map_while(|i| packets.len_at(i, peer));
        let Some(first) = lengths.next() else {
            return Poll::Ready(Ok(0));
        };
        let max_payload = crate::udp::max_payload(peer);
        if peer.is_ipv4() != self.local.is_ipv4() || !super::valid_peer(peer) || first > max_payload
        {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        // Fit sixteen ordinary MTU-sized datagrams, but let the transmitter
        // start before we copy a whole 64 KiB burst of larger packets.
        let budget = MAX_UDP_BATCH_COST.min(24 * 1024);
        // A single maximum-size datagram can exceed the batch budget.
        let size = Transmit::datagram_size(first);
        let mut cost = size;
        let mut count = 1;
        for len in lengths {
            let next = Transmit::datagram_size(len);
            if len > max_payload || cost + next > budget {
                break;
            }
            cost += next;
            count += 1;
        }
        let ports = self.sockets.ports()?;

        let flow = FlowKey {
            source: peer,
            destination: self.local,
        };

        let binding = self.binding.upgrade().ok_or_else(closed)?;
        loop {
            let index = match binding.bound {
                Some(index) => index,
                None => ports.router.egress(peer.ip())?,
            };
            let link = &ports.links[index];
            let queue = link.owner(RouteKey::udp(flow));
            let tx = &link.queues[queue];
            // Under pressure make progress with one packet and wait only
            // for that packet's space, even if a larger batch is ready.
            let reserved = match tx.try_reserve(cost) {
                Err(queue::Error::Full) if count > 1 => tx.try_reserve(size).map(|p| (p, 1)),
                result => result.map(|p| (p, count)),
            };
            match reserved {
                Ok((permit, accepted)) => {
                    if cx.is_some() {
                        *binding.writable.lock() = None;
                    }
                    let payload = packets.payloads(accepted);
                    debug_assert_eq!(payload.len(), accepted);
                    permit.send(Transmit::Datagrams {
                        source: self.local,
                        destination: peer,
                        payload,
                    });
                    return Poll::Ready(Ok(accepted));
                }
                Err(queue::Error::Closed) => return Poll::Ready(Err(closed())),
                Err(queue::Error::Full) => {
                    let Some(cx) = cx.as_deref_mut() else {
                        return Poll::Ready(Err(io::ErrorKind::WouldBlock.into()));
                    };
                    // Keep the waiter in the stack so an idle socket cannot keep
                    // the transmit worker alive during shutdown.
                    let mut writable = binding.writable.lock();
                    if writable
                        .as_ref()
                        .is_some_and(|w| w.path != (index, queue) || w.size != size)
                    {
                        *writable = None;
                    }
                    let wait = writable.get_or_insert_with(|| Writable {
                        path: (index, queue),
                        size,
                        waker: cx.waker().clone(),
                        ready: ports.router.writable(
                            tx.clone(),
                            size,
                            binding.bound.is_none().then_some(peer.ip()),
                            Some(index),
                        ),
                    });
                    wait.waker.clone_from(cx.waker());
                    let result = ready!(wait.ready.as_mut().poll(cx));
                    *writable = None;
                    result?;
                }
            }
        }
    }
}

impl DatagramSocket for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn poll_recv_from(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let (bytes, peer) = ready!(self.incoming.lock().poll_recv(cx)).ok_or_else(closed)?;
        buf.put_slice(&bytes[..bytes.len().min(buf.remaining())]);
        Poll::Ready(Ok(peer))
    }
    fn try_send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        match self.send(None, data, peer) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
    fn poll_send_to(
        &self,
        cx: &mut TaskContext<'_>,
        data: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.send(Some(cx), data, peer)
    }
    fn poll_send_batch(
        &self,
        cx: &mut TaskContext<'_>,
        packets: &[(&[u8], SocketAddr)],
        _gso: &mut bool,
    ) -> Poll<io::Result<usize>> {
        let Some(&(_, peer)) = packets.first() else {
            return Poll::Ready(Ok(0));
        };
        self.send_batch(Some(cx), peer, Batch::Addressed(packets))
    }
}

pub(super) struct Connected(pub UdpSocket, pub SocketAddr);

impl PacketIo for Connected {
    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Bytes>,
    ) -> Poll<io::Result<usize>> {
        const MAX_PACKETS: usize = 3;
        const TARGET_BYTES: usize = 4096;

        // Only wait for the first packet. A blocked consumer retains the batch,
        // including the complete datagram that reaches the byte target.
        let incoming = self.0.incoming.get_mut();
        let mut next = ready!(incoming.poll_recv(cx));
        let mut bytes = 0;
        let mut count = 0;
        while let Some((packet, _)) = next {
            bytes += packet.len();
            out.push(packet);
            count += 1;
            if count == MAX_PACKETS || bytes >= TARGET_BYTES {
                break;
            }
            next = incoming.try_recv().ok();
        }
        Poll::Ready(Ok(count))
    }

    fn poll_send(
        &mut self,
        cx: &mut TaskContext<'_>,
        packets: &[Bytes],
    ) -> Poll<io::Result<usize>> {
        self.0
            .send_batch(Some(cx), self.1, Batch::Connected(packets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpInterface, IpStack, memory};

    fn connected() -> (IpStack, Connected, queue::Sender<Datagram>) {
        let (_, link) = memory::pair(1);
        let stack = IpStack::new(vec![IpInterface::new("link", 1500, vec![link])]).unwrap();
        let local = "192.0.2.1:5300".parse().unwrap();
        let peer = "192.0.2.2:53".parse().unwrap();
        let socket = stack.sockets().udp(None, local, Some(peer)).unwrap();
        let sender = socket.binding.upgrade().unwrap().incoming.clone();
        (stack, Connected(socket, peer), sender)
    }

    fn recv(socket: &mut Connected, out: &mut Vec<Bytes>) -> Poll<usize> {
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        socket.poll_recv(&mut cx, out).map(Result::unwrap)
    }

    #[test]
    fn connected_receive_appends_only_ready_datagrams() {
        let (stack, mut socket, sender) = connected();
        let mut out = vec![Bytes::from_static(b"earlier")];
        assert_eq!(recv(&mut socket, &mut out), Poll::Pending);
        assert_eq!(out.len(), 1);
        sender.try_send((Bytes::new(), socket.1)).unwrap();
        sender
            .try_send((Bytes::from_static(b"next"), socket.1))
            .unwrap();
        assert_eq!(recv(&mut socket, &mut out), Poll::Ready(2));
        assert_eq!(recv(&mut socket, &mut out), Poll::Pending);
        drop(stack);
        assert_eq!(recv(&mut socket, &mut out), Poll::Ready(0));
        assert_eq!(
            out,
            [
                Bytes::from_static(b"earlier"),
                Bytes::new(),
                Bytes::from_static(b"next")
            ]
        );
    }

    #[test]
    fn connected_receive_bounds_empty_and_large_bursts() {
        let (_stack, mut socket, sender) = connected();
        let mut out = Vec::new();
        for _ in 0..3 {
            sender.try_send((Bytes::new(), socket.1)).unwrap();
        }
        let small = Bytes::from(vec![1; 4095]);
        let large = Bytes::from(vec![7; crate::udp::max_payload(socket.1)]);
        for data in [small.clone(), large.clone(), Bytes::from_static(b"last")] {
            sender.try_send((data, socket.1)).unwrap();
        }
        assert_eq!(recv(&mut socket, &mut out), Poll::Ready(3));
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(Bytes::is_empty));
        out.clear();
        assert_eq!(recv(&mut socket, &mut out), Poll::Ready(2));
        assert_eq!(out, [small, large]);
        out.clear();
        assert_eq!(recv(&mut socket, &mut out), Poll::Ready(1));
        assert_eq!(out, [Bytes::from_static(b"last")]);
    }

    #[test]
    fn connected_receive_stops_at_the_combined_byte_target() {
        let (_stack, mut socket, sender) = connected();
        let mut out = Vec::new();
        let half = Bytes::from(vec![1; 2048]);
        for packet in [half.clone(), half.clone(), Bytes::new()] {
            sender.try_send((packet, socket.1)).unwrap();
        }
        assert_eq!(recv(&mut socket, &mut out), Poll::Ready(2));
        assert_eq!(out, [half.clone(), half]);
        assert_eq!(recv(&mut socket, &mut out), Poll::Ready(1));
        assert!(out[2].is_empty());
    }
}
