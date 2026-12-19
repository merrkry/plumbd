use super::*;
use crate::{
    server::batch::{Incoming, Replies},
    udp::decode_server_udp_packet,
    window::PACKET_LIMIT,
};
use plumbd_core::server::{RecvMeta, RecvSlot};
use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
};
use tokio::io::ReadBuf;

fn peer(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[derive(Default)]
struct Socket {
    reads: AtomicUsize,
    writes: AtomicUsize,
    sent: Mutex<Vec<(SocketAddr, Bytes)>>,
}

impl DatagramSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(peer(1000))
    }

    fn poll_recv_from(
        &self,
        _: &mut TaskContext<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        unreachable!()
    }

    fn poll_send_to(
        &self,
        _: &mut TaskContext<'_>,
        _: &[u8],
        _: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        unreachable!()
    }

    fn poll_recv_batch(
        &self,
        _: &mut TaskContext<'_>,
        slots: &mut [RecvSlot],
    ) -> Poll<io::Result<usize>> {
        match self.reads.fetch_add(1, Ordering::Relaxed) {
            0 => {
                slots[0].buffer[..5].copy_from_slice(b"aabbc");
                slots[0].meta = Some(RecvMeta {
                    len: 5,
                    segment_size: 2,
                    peer: peer(1),
                });
                slots[1].meta = None;
                slots[2].buffer[..3].copy_from_slice(b"one");
                slots[2].meta = Some(RecvMeta {
                    len: 3,
                    segment_size: 0,
                    peer: peer(2),
                });
                Poll::Ready(Ok(3))
            }
            1 => {
                // Slots past the returned prefix still contain old metadata.
                slots[0].meta = None;
                Poll::Ready(Ok(1))
            }
            _ => panic!("read past the scripted batches"),
        }
    }

    fn poll_send_batch(
        &self,
        _: &mut TaskContext<'_>,
        packets: &[(&[u8], SocketAddr)],
        gso: &mut bool,
    ) -> Poll<io::Result<usize>> {
        let call = self.writes.fetch_add(1, Ordering::Relaxed);
        assert_eq!(*gso, call == 0);
        match call {
            0 => {
                *gso = false;
                for &(wire, peer) in &packets[..2] {
                    self.try_send_to(wire, peer).unwrap();
                }
                Poll::Ready(Ok(2))
            }
            1 => Poll::Pending,
            2 => Poll::Ready(Err(io::ErrorKind::NetworkUnreachable.into())),
            3 => Poll::Ready(Ok(0)),
            _ => panic!("retried an accepted prefix or batched a single reply"),
        }
    }

    fn try_send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        if addr == peer(3) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.sent
            .lock()
            .unwrap()
            .push((addr, Bytes::copy_from_slice(data)));
        Ok(data.len())
    }
}

#[tokio::test]
async fn receive_splits_gro_and_skips_truncated_or_stale_slots() {
    let socket = Socket::default();
    let mut incoming = Incoming::new();
    for (port, data) in [(1, &b"aa"[..]), (1, b"bb"), (1, b"c"), (2, b"one")] {
        assert_eq!(
            incoming.recv(&socket).await.unwrap(),
            Some((peer(port), data))
        );
    }
    assert!(incoming.recv(&socket).await.unwrap().is_none());
    assert_eq!(socket.reads.load(Ordering::Relaxed), 2);
}

fn service() -> (Arc<UdpService>, RawKey) {
    let method = CipherMethod::Aes128Gcm;
    let password = random_key_b64(method);
    let key = RawKey::from_base64(method, &password).unwrap();
    let service = Arc::new(UdpService {
        server: Arc::new(Server::new(ServerConfig::single_user(method, password)).unwrap()),
        handler: Arc::new(EchoHandler),
    });
    (service, key)
}

#[tokio::test(start_paused = true)]
async fn partial_sends_isolate_peers_and_account_only_accepted_replies() {
    let (service, key) = service();
    let method = service.server.method;
    let hash = user_key_hash(&key);
    let mut associations = ExpiringTable::new();
    let expiry = Instant::now() + Duration::from_secs(1);
    for id in 1..=3 {
        let client = UdpSession::new(method, &key, id).unwrap();
        let assoc =
            UdpAssociation::new(service.clone(), peer(id as u16), key.clone(), client).unwrap();
        associations.insert((hash, id), assoc, expiry);
    }
    let socket = Socket::default();
    let traffic = Arc::new(MappingTraffic::default());
    let (tx, mut rx) = mpsc::channel(8);
    // Two accepted, one pending, one blocked peer, zero progress, one tail.
    for (i, id) in [1, 2, 1, 3, 2, 1].into_iter().enumerate() {
        let assoc_key = (hash, id);
        let server_session_id = associations
            .get_mut(&assoc_key)
            .unwrap()
            .server_session
            .id();
        tx.try_send(UdpEvent::Reply {
            assoc_key,
            server_session_id,
            alternate: Some(traffic.clone()),
            source: Endpoint::Ip(peer(53)),
            payload: Bytes::from(vec![i as u8; i + 1]),
        })
        .unwrap();
    }
    Replies::new()
        .send(&mut rx, &socket, &mut associations)
        .await;
    assert!(rx.is_empty());
    assert_eq!(socket.writes.load(Ordering::Relaxed), 4);
    let sent = socket.sent.lock().unwrap();
    let expected = [(1, 1, 0), (2, 1, 1), (1, 2, 2), (2, 2, 4), (1, 3, 5)];
    assert_eq!(sent.len(), expected.len());
    for ((addr, wire), (id, number, i)) in sent.iter().zip(expected) {
        let packet = decode_server_udp_packet(method, &key, wire, |_| None).unwrap();
        assert_eq!(*addr, peer(id));
        assert_eq!(packet.client_session_id, u64::from(id));
        assert_eq!(packet.packet_id, number);
        assert_eq!(packet.payload, vec![i as u8; i + 1]);
    }
    assert_eq!(traffic.snapshot().rx_packets, 5);
    assert_eq!(traffic.snapshot().rx_bytes, 17);
    let expired = associations.evict_expired(expiry);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].0, (hash, 3));
    assert_eq!(expired[0].1.next_reply_packet_id, 2);
}

#[tokio::test]
async fn last_valid_reply_survives_session_retirement_in_the_same_batch() {
    let (service, key) = service();
    let method = service.server.method;
    let client = UdpSession::new(method, &key, 1).unwrap();
    let assoc_key = (user_key_hash(&key), client.id());
    let mut assoc = UdpAssociation::new(service, peer(1), key.clone(), client).unwrap();
    let session = assoc.server_session.id();
    assoc.next_reply_packet_id = PACKET_LIMIT - 2;
    let mut associations = ExpiringTable::new();
    associations.insert(assoc_key, assoc, Instant::now() + DEFAULT_UDP_IDLE_TIMEOUT);

    let (tx, mut rx) = mpsc::channel(8);
    for (server_session_id, payload) in [
        (session.wrapping_add(1), Bytes::from_static(b"stale")),
        (session, Bytes::from(vec![0; 65_536])),
        (session, Bytes::from_static(b"last")),
        (session, Bytes::from_static(b"exhausted")),
        (session, Bytes::from_static(b"retired")),
    ] {
        tx.try_send(UdpEvent::Reply {
            assoc_key,
            server_session_id,
            alternate: None,
            source: Endpoint::Ip(peer(53)),
            payload,
        })
        .unwrap();
    }

    let socket = Socket::default();
    Replies::new()
        .send(&mut rx, &socket, &mut associations)
        .await;
    assert!(associations.get_mut(&assoc_key).is_none());
    let sent = socket.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let last = decode_server_udp_packet(method, &key, &sent[0].1, |_| None).unwrap();
    assert_eq!(last.packet_id, PACKET_LIMIT - 1);
    assert_eq!(last.payload, b"last"[..]);
}
