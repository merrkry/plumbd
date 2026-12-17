use crate::{DatagramSocket, EngineError, Result, dispatch::EngineInboundHandler};
use bytes::Bytes;
use plumbd_core::{CancelCause, CancelHandle, Endpoint, ExpiringTable, Graceful, UdpFlow, queue};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::Instant};

const MAX_UDP_SESSIONS: usize = 4096;
const UDP_RECV_BUF_SIZE: usize = 65_535;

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
        .spawn_unaborted(async move {
            let mut peers = ExpiringTable::<SocketAddr, UdpPeerEntry>::new();
            let (event_tx, mut event_rx) = mpsc::channel::<UdpEvent>(256);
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
                    Some(ev) = event_rx.recv() => {
                        handle_udp_event(ev, &mut peers, socket.as_ref());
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

fn handle_udp_event(
    ev: UdpEvent,
    peers: &mut ExpiringTable<SocketAddr, UdpPeerEntry>,
    socket: &dyn DatagramSocket,
) {
    match ev {
        UdpEvent::Reply {
            peer,
            generation: gen_id,
            payload,
        } => {
            if let Some(entry) = peers.get_mut(&peer).filter(|e| e.generation == gen_id) {
                let idle_timeout = entry.idle_timeout;
                let now = Instant::now();
                peers.get_and_touch(&peer, now + idle_timeout);
                // Nonblocking send drops on OS backpressure so one stalled
                // peer cannot block sibling ingress, expiry, or cancellation.
                let _ = socket.try_send_to(&payload, peer);
            }
        }
        UdpEvent::Finished {
            peer,
            generation: gen_id,
        } => {
            if peers.get_mut(&peer).is_some_and(|e| e.generation == gen_id) {
                peers.remove(&peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::Context;
    use tokio::net::UdpSocket;

    #[tokio::test(start_paused = true)]
    async fn stale_generation_events_do_not_extend_or_remove_active_peer() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = peer_sock.local_addr().unwrap();

        let idle_timeout = Duration::from_secs(10);
        let t0 = Instant::now();
        let (_ctx, cancel) = Context::root();
        let (tx, _rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);

        let mut peers = ExpiringTable::new();
        peers.insert(
            peer,
            UdpPeerEntry {
                generation: 2,
                idle_timeout,
                tx,
                cancel,
            },
            t0 + idle_timeout,
        );

        tokio::time::advance(Duration::from_secs(8)).await;

        // Stale generation 1 events must neither extend TTL nor remove generation 2.
        handle_udp_event(
            UdpEvent::Reply {
                peer,
                generation: 1,
                payload: Bytes::from_static(b"stale"),
            },
            &mut peers,
            &socket,
        );
        handle_udp_event(
            UdpEvent::Finished {
                peer,
                generation: 1,
            },
            &mut peers,
            &socket,
        );
        assert_eq!(peers.len(), 1);
        assert_eq!(peers.next_expiry(), Some(t0 + idle_timeout));

        // Active generation 2 Reply refreshes expiry, and Finished removes the entry.
        handle_udp_event(
            UdpEvent::Reply {
                peer,
                generation: 2,
                payload: Bytes::from_static(b"fresh"),
            },
            &mut peers,
            &socket,
        );
        assert_eq!(peers.next_expiry(), Some(Instant::now() + idle_timeout));

        handle_udp_event(
            UdpEvent::Finished {
                peer,
                generation: 2,
            },
            &mut peers,
            &socket,
        );
        assert!(peers.is_empty());
    }
}
