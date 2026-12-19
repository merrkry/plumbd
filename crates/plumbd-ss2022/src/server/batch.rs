use super::{AssocKey, UdpAssociation, UdpEvent};
use crate::{udp::encode_server_udp_packet, window::PACKET_LIMIT};
use bytes::Bytes;
use plumbd_core::{
    CancelCause, ExpiringTable,
    server::{DatagramSocket, RecvSlot},
    udp_mapping::MappingTraffic,
};
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    ops::Range,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use tokio::{sync::mpsc, time::Instant};

const RECEIVE_SLOTS: usize = 4;
const MAX_REPLIES: usize = 8;

type Associations = ExpiringTable<AssocKey, UdpAssociation>;

pub(super) struct Incoming {
    buffers: [RecvSlot; RECEIVE_SLOTS],
    ready: Range<usize>,
    offset: usize,
}

impl Incoming {
    pub(super) fn new() -> Self {
        Self {
            buffers: std::array::from_fn(|_| RecvSlot::new(65_536)),
            ready: 0..0,
            offset: 0,
        }
    }

    // Return to the listener between datagrams, even for one large GRO aggregate.
    pub(super) async fn recv(
        &mut self,
        socket: &dyn DatagramSocket,
    ) -> io::Result<Option<(SocketAddr, &[u8])>> {
        if self.ready.is_empty() {
            let count = poll_fn(|cx| socket.poll_recv_batch(cx, &mut self.buffers)).await?;
            debug_assert!(count <= self.buffers.len());
            self.ready = 0..count;
        }
        while !self.ready.is_empty() {
            let slot = &self.buffers[self.ready.start];
            let Some(meta) = slot.meta else {
                self.ready.start += 1;
                continue;
            };
            let start = self.offset;
            let end = if meta.segment_size == 0 {
                meta.len
            } else {
                meta.len.min(start + usize::from(meta.segment_size))
            };
            if end == meta.len {
                self.ready.start += 1;
                self.offset = 0;
            } else {
                self.offset = end;
            }
            return Ok(Some((meta.peer, &slot.buffer[start..end])));
        }
        Ok(None)
    }
}

struct Reply {
    wire: Bytes,
    peer: SocketAddr,
    assoc_key: AssocKey,
    alternate: Option<Arc<MappingTraffic>>,
    payload_len: usize,
}

impl UdpEvent {
    fn prepare(self, associations: &mut Associations) -> Option<Reply> {
        match self {
            Self::FlowFinished {
                assoc_key,
                destination,
                generation,
            } => {
                let assoc = associations.get_mut(&assoc_key)?;
                if let Some(flow) = assoc.flows.get(&destination)
                    && flow.generation == generation
                {
                    assoc.flows.remove(&destination);
                }
                None
            }
            Self::Reply {
                assoc_key,
                server_session_id,
                alternate,
                source,
                payload,
            } => {
                let assoc = associations.get_mut(&assoc_key)?;
                if assoc.server_session.id() != server_session_id {
                    return None;
                }
                let packet_id = assoc.next_reply_packet_id;
                if packet_id >= PACKET_LIMIT {
                    associations
                        .remove(&assoc_key)?
                        .cancel(CancelCause::Cancelled);
                    return None;
                }
                // A failed encode or send must not reuse a packet number.
                assoc.next_reply_packet_id += 1;
                let wire = encode_server_udp_packet(
                    assoc.service.server.method,
                    &assoc.session_key,
                    &assoc.server_session,
                    packet_id,
                    assoc_key.1,
                    &source,
                    &payload,
                )
                .ok()?;
                Some(Reply {
                    wire,
                    peer: assoc.peer,
                    assoc_key,
                    alternate,
                    payload_len: payload.len(),
                })
            }
        }
    }
}

pub(super) struct Replies {
    events: Vec<UdpEvent>,
    packets: Vec<Reply>,
    gso: bool,
}

impl Replies {
    pub(super) fn new() -> Self {
        Self {
            events: Vec::with_capacity(MAX_REPLIES),
            packets: Vec::with_capacity(MAX_REPLIES),
            gso: true,
        }
    }

    pub(super) async fn send(
        &mut self,
        rx: &mut mpsc::Receiver<UdpEvent>,
        socket: &dyn DatagramSocket,
        associations: &mut Associations,
    ) {
        // The listener owns a sender. Never wait for a batch to fill.
        let count = rx.recv_many(&mut self.events, MAX_REPLIES).await;
        debug_assert_ne!(count, 0);
        self.packets.extend(
            self.events
                .drain(..)
                .filter_map(|ev| ev.prepare(associations)),
        );
        let Some(first) = self.packets.first() else {
            return;
        };
        let mut batch = [(&[][..], first.peer); MAX_REPLIES];
        for (slot, reply) in batch.iter_mut().zip(&self.packets) {
            *slot = (&reply.wire, reply.peer);
        }

        let mut start = 0;
        while start < self.packets.len() {
            let sent = try_send(socket, &batch[start..self.packets.len()], &mut self.gso);
            let now = Instant::now();
            for reply in &self.packets[start..start + sent] {
                if let Some(traffic) = &reply.alternate {
                    traffic.received(reply.payload_len);
                }
                associations
                    .get_and_touch_with(&reply.assoc_key, |a| now + a.service.server.retention);
            }
            // Drop only the blocked datagram. Other peers can still make progress.
            start += sent.max(1);
        }
        self.packets.clear();
    }
}

fn try_send(socket: &dyn DatagramSocket, packets: &[(&[u8], SocketAddr)], gso: &mut bool) -> usize {
    if packets.len() > 1
        && let Poll::Ready(Ok(sent @ 1..)) =
            socket.poll_send_batch(&mut Context::from_waker(Waker::noop()), packets, gso)
    {
        debug_assert!(sent <= packets.len());
        return sent;
    }

    // Pending can mean Tokio exhausted its cooperative budget. Give the
    // first unsent packet the same nonblocking attempt as a lone reply.
    let (data, peer) = packets[0];
    usize::from(
        socket
            .try_send_to(data, peer)
            .is_ok_and(|n| n == data.len()),
    )
}
