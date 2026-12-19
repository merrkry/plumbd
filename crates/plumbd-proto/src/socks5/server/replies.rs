use super::encode_udp_packet;
use bytes::Bytes;
use plumbd_core::{Activity, Endpoint, queue, server::DatagramSocket};
use std::{future::poll_fn, net::SocketAddr};

pub(super) async fn send(
    socket: &dyn DatagramSocket,
    peer: SocketAddr,
    destination: &Endpoint,
    replies: &mut queue::Receiver<Bytes>,
    activity: &Activity,
) {
    // Bound the framed packets each destination can hold while the socket is blocked.
    const BATCH: usize = 4;
    let mut batch = Vec::with_capacity(BATCH);
    let mut gso = true;
    while replies.recv_many(&mut batch, BATCH).await != 0 {
        // Replace each payload in place, skipping only unencodable replies.
        batch.retain_mut(|payload| {
            let Ok(wire) = encode_udp_packet(destination, payload) else {
                return false;
            };
            *payload = wire;
            true
        });
        let mut packets = [(&[][..], peer); BATCH];
        for (slot, wire) in packets.iter_mut().zip(&batch) {
            slot.0 = wire;
        }

        let mut pending = &packets[..batch.len()];
        while let Some((&(first, _), rest)) = pending.split_first() {
            if pending.len() > 1
                && let Ok(sent @ 1..) =
                    poll_fn(|cx| socket.poll_send_batch(cx, pending, &mut gso)).await
            {
                debug_assert!(sent <= pending.len());
                pending = &pending[sent..];
            } else {
                // A batch error accepts no packets. Give the first unsent
                // reply its ordinary send without discarding the suffix.
                pending = rest;
                if socket.send_to(first, peer).await.is_err() {
                    continue;
                }
            }
            activity.record();
        }
        batch.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks5::{MAX_UDP_WIRE, decode_udp_packet};
    use std::{
        io,
        net::{IpAddr, Ipv4Addr},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use tokio::{io::ReadBuf, time::Instant};

    const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000);

    #[derive(Default)]
    struct Socket {
        polls: AtomicUsize,
        sent: Mutex<Vec<Bytes>>,
    }

    impl DatagramSocket for Socket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            unreachable!()
        }

        fn poll_recv_from(
            &self,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<SocketAddr>> {
            unreachable!()
        }

        fn try_send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<usize> {
            unreachable!()
        }

        fn poll_send_to(
            &self,
            _: &mut Context<'_>,
            wire: &[u8],
            peer: SocketAddr,
        ) -> Poll<io::Result<usize>> {
            assert_eq!(peer, CLIENT);
            if wire.ends_with(b"lost") {
                return Poll::Ready(Err(io::ErrorKind::NetworkUnreachable.into()));
            }
            self.sent.lock().unwrap().push(Bytes::copy_from_slice(wire));
            Poll::Ready(Ok(wire.len()))
        }

        fn poll_send_batch(
            &self,
            cx: &mut Context<'_>,
            packets: &[(&[u8], SocketAddr)],
            gso: &mut bool,
        ) -> Poll<io::Result<usize>> {
            let call = self.polls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(*gso, call == 0);
            match call {
                0 => {
                    *gso = false;
                    for &(wire, peer) in &packets[..2] {
                        assert!(matches!(
                            self.poll_send_to(cx, wire, peer),
                            Poll::Ready(Ok(_))
                        ));
                    }
                    Poll::Ready(Ok(2))
                }
                1 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                2 => Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
                3 => Poll::Ready(Ok(0)),
                _ => panic!("unexpected batch"),
            }
        }
    }

    #[tokio::test]
    async fn partial_send_resumes_at_first_unsent_reply() {
        let socket = Socket::default();
        let destination = Endpoint::Ip(SocketAddr::from(([127, 0, 0, 1], 53)));
        let (tx, mut rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        for payload in [
            Bytes::from_static(b"first"),
            Bytes::new(),
            Bytes::from_static(b"lost"),
            Bytes::from_static(b"after"),
            Bytes::from(vec![0; MAX_UDP_WIRE]),
            Bytes::from_static(b"fallback"),
            Bytes::from_static(b"last"),
        ] {
            tx.try_send(payload).unwrap();
        }
        drop(tx);
        let activity = Activity::default();
        let mut sending = std::pin::pin!(send(&socket, CLIENT, &destination, &mut rx, &activity));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sending.as_mut().poll(&mut cx).is_pending());
        assert_eq!(socket.sent.lock().unwrap().len(), 2);
        sending.await;
        let sent = socket.sent.lock().unwrap();
        assert_eq!(socket.polls.load(Ordering::Relaxed), 4);
        let expected = [b"first".as_slice(), b"", b"after", b"fallback", b"last"];
        assert_eq!(sent.len(), expected.len());
        for (wire, expected) in sent.iter().zip(expected) {
            let (target, payload) = decode_udp_packet(wire).unwrap();
            assert_eq!(target, destination);
            assert_eq!(payload, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lone_reply_is_immediate_and_failed_send_does_not_extend_idle_time() {
        let socket = Socket::default();
        let destination = Endpoint::Ip(SocketAddr::from(([127, 0, 0, 1], 53)));
        let (tx, mut rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let activity = Activity::default();
        let mut sending = std::pin::pin!(send(&socket, CLIENT, &destination, &mut rx, &activity));
        let idle = Duration::from_secs(10);
        tokio::time::advance(idle / 2).await;
        let accepted = Instant::now();
        tx.try_send(Bytes::from_static(b"single")).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sending.as_mut().poll(&mut cx).is_pending());
        assert_eq!(socket.sent.lock().unwrap().len(), 1);
        tokio::time::advance(idle / 2).await;
        tx.try_send(Bytes::from_static(b"lost")).unwrap();
        drop(tx);
        sending.await;
        activity.until_idle(idle).await;
        assert_eq!(accepted.elapsed(), idle);
    }
}
