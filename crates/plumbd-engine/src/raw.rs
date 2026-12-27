use crate::{DatagramSocket, EngineError, Result, dispatch::EngineInboundHandler};
use bytes::Bytes;
use plumbd_core::{CancelCause, CancelHandle, Endpoint, ExpiringTable, Graceful, UdpFlow, queue};
use std::{
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};

const MAX_UDP_SESSIONS: usize = 4096;
const UDP_RECV_BUF_SIZE: usize = 65_535;
const MAX_UDP_EVENTS: usize = 8;

struct UdpPeerEntry {
    idle_timeout: Duration,
    generation: u64,
    tx: queue::Sender<Bytes>,
    cancel: CancelHandle,
}

enum UdpEvent {
    Reply {
        peer: SocketAddr,
        generation: u64,
        payload: Bytes,
    },
    Finished {
        peer: SocketAddr,
        generation: u64,
    },
}

pub(crate) fn serve_udp(
    socket: Arc<dyn DatagramSocket>,
    graceful: &Graceful,
    select: impl Fn() -> (Arc<EngineInboundHandler>, Endpoint, Duration) + Send + 'static,
) -> Result<()> {
    // UDP ingress loop:
    // - During normal operation, each peer session is bounded by `idle_timeout`
    //   via `ExpiringTable`, preventing unbounded growth under churn.
    // - Connectionless UDP has no peer-close signal or request/reply framing
    //   (a peer may expect 0, 1, or N replies per datagram), so waiting for
    //   `idle_timeout` or guessing completion from reply counts would either
    //   stall graceful shutdown past the drain deadline or break pipelined
    //   requests. On graceful drain (`udp_admission` cancelled), close active
    //   connectionless UDP peer sessions promptly.
    let udp_admission = graceful.admission().clone();
    let udp_work = graceful.work().clone();

    graceful
        .work()
        .spawn_cooperative(async move {
            let mut peers = ExpiringTable::<SocketAddr, UdpPeerEntry>::new();
            let (event_tx, mut event_rx) = mpsc::channel::<UdpEvent>(256);
            let mut events = Vec::with_capacity(MAX_UDP_EVENTS);
            let mut gso = true;
            let mut generation = 0u64;
            let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];

            let cause = loop {
                let next_expiry = peers.next_expiry();
                let sleep_expiry = async {
                    match next_expiry {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                };

                tokio::select! {
                    biased;
                    _ = udp_work.cancelled() => break CancelCause::Aborted,
                    _ = udp_admission.cancelled() => break CancelCause::Draining,
                    () = sleep_expiry => {
                        let expired = peers.evict_expired(Instant::now());
                        for (_, entry) in expired {
                            entry.cancel.cancel_with(CancelCause::DeadlineExceeded);
                        }
                    }
                    count = event_rx.recv_many(&mut events, MAX_UDP_EVENTS) => {
                        // The listener owns a sender. Only take events already available.
                        debug_assert_ne!(count, 0);
                        handle_udp_events(&events, &mut peers, socket.as_ref(), &mut gso);
                        events.clear();
                    }
                    received = socket.recv_from(&mut buf) => {
                        let (n, peer) = match received {
                            Ok(pair) => pair,
                            Err(error) if plumbd_core::is_transient_udp_recv_error(&error) => continue,
                            Err(error) => {
                                tracing::warn!(%error, "UDP input stopped");
                                break CancelCause::Aborted;
                            }
                        };
                        let payload = Bytes::copy_from_slice(&buf[..n]);
                        let now = Instant::now();

                        if let Some(entry) = peers.get_and_touch_with(&peer, |entry| now + entry.idle_timeout) {
                            if entry.tx.try_send(payload.clone()).is_ok() || !entry.tx.is_closed() {
                                continue;
                            }
                            peers.remove(&peer);
                        }

                        if peers.len() >= MAX_UDP_SESSIONS {
                            let expired = peers.evict_expired(now);
                            for (_, entry) in expired {
                                entry.cancel.cancel_with(CancelCause::DeadlineExceeded);
                            }
                            if peers.len() >= MAX_UDP_SESSIONS {
                                continue;
                            }
                        }

                        let (engine, dest, idle_timeout) = select();
                        generation = generation.wrapping_add(1);
                        let gen_id = generation;
                        let (peer_ctx, peer_cancel) = udp_work.child();
                        let (in_tx, in_rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                        let (reply_tx, mut reply_rx) =
                            queue::channel(queue::INITIAL_BYTES, Bytes::len);
                        let _ = in_tx.try_send(payload);
                        peers.insert(
                            peer,
                            UdpPeerEntry {
                                idle_timeout,
                                generation: gen_id,
                                tx: in_tx,
                                cancel: peer_cancel.clone(),
                            },
                            now + idle_timeout,
                        );

                        let reply_events = event_tx.clone();
                        let _ = peer_ctx.spawn(async move {
                            while let Some(reply) = reply_rx.recv().await {
                                if reply_events
                                    .send(UdpEvent::Reply {
                                        peer,
                                        generation: gen_id,
                                        payload: reply,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });

                        let flow = UdpFlow::new(reply_tx, in_rx);

                        let finish_events = event_tx.clone();
                        let session_parent = peer_ctx.clone();
                        let _ = peer_ctx.spawn(async move {
                            let _cancel_on_drop =
                                peer_cancel.cancel_on_drop(CancelCause::Cancelled);
                            engine
                                .handle_udp_flow_session(
                                    &session_parent,
                                    Some(peer),
                                    dest,
                                    flow,
                                )
                                .await;
                            let _ = finish_events
                                .send(UdpEvent::Finished {
                                    peer,
                                    generation: gen_id,
                                })
                                .await;
                        });
                    }
                }
            };
            for (_, entry) in peers.drain_all() {
                entry.cancel.cancel_with(cause.clone());
            }
        })
        .map_err(|_| EngineError::Stopped)?;
    Ok(())
}

impl UdpEvent {
    fn prepare(
        &self,
        peers: &mut ExpiringTable<SocketAddr, UdpPeerEntry>,
    ) -> Option<(&[u8], SocketAddr)> {
        match *self {
            Self::Reply {
                peer,
                generation,
                ref payload,
            } => {
                let entry = peers
                    .get_mut(&peer)
                    .filter(|e| e.generation == generation)?;
                let expires_at = Instant::now() + entry.idle_timeout;
                peers.get_and_touch(&peer, expires_at);
                Some((payload, peer))
            }
            Self::Finished { peer, generation } => {
                if peers
                    .get_mut(&peer)
                    .is_some_and(|e| e.generation == generation)
                {
                    peers.remove(&peer);
                }
                None
            }
        }
    }
}

fn handle_udp_events(
    events: &[UdpEvent],
    peers: &mut ExpiringTable<SocketAddr, UdpPeerEntry>,
    socket: &dyn DatagramSocket,
    gso: &mut bool,
) {
    debug_assert!(events.len() <= MAX_UDP_EVENTS);
    // Apply finishes in queue order. Only replies preceding a matching finish survive.
    let mut replies = events.iter().filter_map(|event| event.prepare(peers));
    let Some(first) = replies.next() else { return };
    let mut packets = [first; MAX_UDP_EVENTS];
    let mut count = 1;
    for reply in replies {
        packets[count] = reply;
        count += 1;
    }

    let mut pending = &packets[..count];
    while let Some((&(payload, peer), rest)) = pending.split_first() {
        if pending.len() > 1
            && let Poll::Ready(Ok(sent @ 1..)) =
                socket.poll_send_batch(&mut Context::from_waker(Waker::noop()), pending, gso)
        {
            debug_assert!(sent <= pending.len());
            pending = &pending[sent..];
        } else {
            // Pending can reflect Tokio's cooperative budget. Try one nonblocking
            // send and drop only that datagram if this peer is blocked.
            let _ = socket.try_send_to(payload, peer);
            pending = rest;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io, sync::Mutex};
    use tokio::io::ReadBuf;

    fn add_peer(
        peers: &mut ExpiringTable<SocketAddr, UdpPeerEntry>,
        peer: SocketAddr,
        idle_timeout: Duration,
    ) {
        let (_, cancel) = plumbd_core::Context::root();
        let (tx, _rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        peers.insert(
            peer,
            UdpPeerEntry {
                generation: 2,
                idle_timeout,
                tx,
                cancel,
            },
            Instant::now() + idle_timeout,
        );
    }

    fn reply(peer: SocketAddr, generation: u64, data: &'static [u8]) -> UdpEvent {
        UdpEvent::Reply {
            peer,
            generation,
            payload: Bytes::from_static(data),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stale_generation_events_do_not_extend_or_remove_active_peer() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 1000));
        let idle_timeout = Duration::from_secs(10);
        let t0 = Instant::now();
        let mut peers = ExpiringTable::new();
        add_peer(&mut peers, peer, idle_timeout);
        tokio::time::advance(Duration::from_secs(8)).await;

        assert_eq!(reply(peer, 1, b"stale").prepare(&mut peers), None);
        UdpEvent::Finished {
            peer,
            generation: 1,
        }
        .prepare(&mut peers);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers.next_expiry(), Some(t0 + idle_timeout));

        assert_eq!(
            reply(peer, 2, b"fresh").prepare(&mut peers),
            Some((&b"fresh"[..], peer))
        );
        assert_eq!(peers.next_expiry(), Some(Instant::now() + idle_timeout));
        UdpEvent::Finished {
            peer,
            generation: 2,
        }
        .prepare(&mut peers);
        assert!(peers.is_empty());
    }

    #[derive(Default)]
    struct Socket {
        sent: Mutex<Vec<(SocketAddr, Vec<u8>)>>,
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

        fn poll_send_to(
            &self,
            _: &mut Context<'_>,
            _: &[u8],
            _: SocketAddr,
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }

        fn try_send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
            if data == b"blocked" {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.sent.lock().unwrap().push((peer, data.to_vec()));
            Ok(data.len())
        }

        fn poll_send_batch(
            &self,
            _: &mut Context<'_>,
            packets: &[(&[u8], SocketAddr)],
            gso: &mut bool,
        ) -> Poll<io::Result<usize>> {
            let (data, peer) = packets[0];
            assert!(packets.len() > 1);
            match data {
                b"first" => {
                    assert!(*gso);
                    *gso = false;
                    self.try_send_to(data, peer)?;
                    Poll::Ready(Ok(1))
                }
                b"blocked" | b"pending" => Poll::Pending,
                b"unsupported" => Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
                b"" => Poll::Ready(Ok(0)),
                _ => panic!("unexpected batch"),
            }
        }
    }

    #[test]
    fn partial_send_and_blocked_peer_preserve_other_replies_in_order() {
        let a = SocketAddr::from(([127, 0, 0, 1], 1000));
        let b = SocketAddr::from(([127, 0, 0, 1], 1001));
        let mut peers = ExpiringTable::new();
        for peer in [a, b] {
            add_peer(&mut peers, peer, Duration::from_secs(10));
        }
        let socket = Socket::default();
        let mut gso = true;
        let events = [
            reply(a, 2, b"first"),
            reply(a, 2, b"blocked"),
            UdpEvent::Finished {
                peer: a,
                generation: 2,
            },
            reply(a, 2, b"late"),
            reply(b, 2, b"pending"),
            reply(b, 2, b"unsupported"),
            reply(b, 2, b""),
            reply(b, 2, b"last"),
        ];
        handle_udp_events(&events, &mut peers, &socket, &mut gso);
        assert!(!gso);
        assert!(peers.get_mut(&a).is_none());
        assert!(peers.get_mut(&b).is_some());
        assert_eq!(
            socket.sent.into_inner().unwrap(),
            [
                (a, b"first".to_vec()),
                (b, b"pending".to_vec()),
                (b, b"unsupported".to_vec()),
                (b, Vec::new()),
                (b, b"last".to_vec()),
            ]
        );
    }
}
