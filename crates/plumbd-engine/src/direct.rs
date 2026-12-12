use crate::{
    EngineError, Inbound, InboundAddress, Result, Transports, proto::EngineInboundHandler,
};
use bytes::Bytes;
use plumbd_core::{
    BoxStream, CancelCause, CancelHandle, CoreError, Endpoint, ExpiringTable, ScopedStream,
    UdpFlow, queue,
};
use plumbd_proto::MAX_IDLE_TIMEOUT;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    time::Instant,
};

const MAX_UDP_SESSIONS: usize = 4096;
const UDP_RECV_BUF_SIZE: usize = 65_535;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct UdpPeerEntry {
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

/// When both transports are enabled, share the port even for an ephemeral bind.
pub(crate) async fn spawn_direct_inbound(
    binding: &Arc<EngineInboundHandler>,
    listen: SocketAddr,
    destination: Endpoint,
    transports: Transports,
    udp_idle_timeout: Option<Duration>,
) -> Result<(Inbound, InboundAddress)> {
    let idle_timeout = udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT);
    if idle_timeout.is_zero() {
        return Err(EngineError::InvalidConfig(
            "direct UDP idle timeout must be positive".into(),
        ));
    }
    let idle_timeout = idle_timeout.min(MAX_IDLE_TIMEOUT);

    let mut bound_addr = listen;
    let tcp_listener = if transports.tcp() {
        let listener = TcpListener::bind(bound_addr).await.map_err(CoreError::Io)?;
        bound_addr = listener.local_addr().map_err(CoreError::Io)?;
        Some(listener)
    } else {
        None
    };
    let udp_socket = if transports.udp() {
        let socket = UdpSocket::bind(bound_addr).await.map_err(CoreError::Io)?;
        bound_addr = socket.local_addr().map_err(CoreError::Io)?;
        Some(Arc::new(socket))
    } else {
        None
    };

    let inbound_id = binding.inbound_id;
    let graceful = binding.graceful.clone();
    let inbound = binding.engine.registry.commit_inbound(
        inbound_id,
        graceful.clone(),
        InboundAddress::Socket(bound_addr),
    )?;

    if let Some(tcp_listener) = tcp_listener {
        let tcp_engine = binding.clone();
        let tcp_dest = destination.clone();
        let tcp_admission = graceful.admission().clone();
        let tcp_work = graceful.work().clone();

        graceful
            .work()
            .spawn_unaborted(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = tcp_admission.cancelled() => break,
                        res = tcp_listener.accept() => res,
                    };
                    let (stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(error) => {
                            tracing::warn!(%error, inbound_id = inbound_id.get(), "TCP accept error");
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let Ok(scoped) = ScopedStream::new(&tcp_work, stream) else {
                        break;
                    };
                    let engine = tcp_engine.clone();
                    let dest = tcp_dest.clone();
                    let work = tcp_work.clone();
                    let _ = tcp_work.spawn(async move {
                        engine
                            .handle_tcp_session(
                                &work,
                                plumbd_core::IncomingTcp::accepted(
                                    peer,
                                    dest,
                                    Box::pin(scoped) as BoxStream,
                                ),
                            )
                            .await;
                    });
                }
            })
            .map_err(|_| EngineError::Stopped)?;
    }

    // UDP ingress loop:
    // - During normal operation, each peer session is bounded by `idle_timeout`
    //   via `ExpiringTable`, preventing unbounded growth under churn.
    // - Connectionless UDP has no peer-close signal or request/reply framing
    //   (a peer may expect 0, 1, or N replies per datagram), so waiting for
    //   `idle_timeout` or guessing completion from reply counts would either
    //   stall graceful shutdown past the drain deadline or break pipelined
    //   requests. On graceful drain (`udp_admission` cancelled), close active
    //   connectionless UDP peer sessions promptly.
    if let Some(socket) = udp_socket {
        let udp_engine = binding.clone();
        let udp_admission = graceful.admission().clone();
        let udp_work = graceful.work().clone();
        let udp_dest = destination;

        graceful
            .work()
            .spawn_unaborted(async move {
                let mut peers = ExpiringTable::<SocketAddr, UdpPeerEntry>::new();
                let (event_tx, mut event_rx) = mpsc::channel::<UdpEvent>(256);
                let mut generation = 0u64;
                let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];

                loop {
                    let next_expiry = peers.next_expiry();
                    let sleep_expiry = async {
                        match next_expiry {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => std::future::pending().await,
                        }
                    };

                    tokio::select! {
                        biased;
                        _ = udp_work.cancelled() => {
                            for (_, entry) in peers.drain_all() {
                                entry.cancel.cancel_with(CancelCause::Aborted);
                            }
                            break;
                        }
                        _ = udp_admission.cancelled() => {
                            for (_, entry) in peers.drain_all() {
                                entry.cancel.cancel_with(CancelCause::Draining);
                            }
                            break;
                        }
                        () = sleep_expiry => {
                            let expired = peers.evict_expired(Instant::now());
                            for (_, entry) in expired {
                                entry.cancel.cancel_with(CancelCause::DeadlineExceeded);
                            }
                        }
                        Some(ev) = event_rx.recv() => {
                            handle_udp_event(ev, &mut peers, &socket, idle_timeout);
                        }
                        received = socket.recv_from(&mut buf) => {
                            let (n, peer) = match received {
                                Ok(pair) => pair,
                                Err(error) => {
                                    tracing::warn!(%error, inbound_id = inbound_id.get(), "udp recv error");
                                    continue;
                                }
                            };
                            let payload = Bytes::copy_from_slice(&buf[..n]);
                            let now = Instant::now();

                            if let Some(entry) = peers.get_and_touch(&peer, now + idle_timeout) {
                                if entry.tx.try_send(payload.clone()).is_ok() {
                                    continue;
                                }
                                if !entry.tx.is_closed() {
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
                            let engine = udp_engine.clone();
                            let dest = udp_dest.clone();
                            let finish_events = event_tx.clone();
                            let session_parent = peer_ctx.clone();
                            let _ = peer_ctx.spawn(async move {
                                let _cancel_on_drop =
                                    peer_cancel.cancel_on_drop(CancelCause::Cancelled);
                                engine
                                    .handle_udp_flow_session(
                                        &session_parent,
                                        peer,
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
                }
            })
            .map_err(|_| EngineError::Stopped)?;
    }

    Ok((inbound, InboundAddress::Socket(bound_addr)))
}

fn handle_udp_event(
    ev: UdpEvent,
    peers: &mut ExpiringTable<SocketAddr, UdpPeerEntry>,
    socket: &UdpSocket,
    idle_timeout: Duration,
) {
    match ev {
        UdpEvent::Reply {
            peer,
            generation: gen_id,
            payload,
        } => {
            if peers.get_mut(&peer).is_some_and(|e| e.generation == gen_id) {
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
            idle_timeout,
        );
        handle_udp_event(
            UdpEvent::Finished {
                peer,
                generation: 1,
            },
            &mut peers,
            &socket,
            idle_timeout,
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
            idle_timeout,
        );
        assert_eq!(peers.next_expiry(), Some(Instant::now() + idle_timeout));

        handle_udp_event(
            UdpEvent::Finished {
                peer,
                generation: 2,
            },
            &mut peers,
            &socket,
            idle_timeout,
        );
        assert!(peers.is_empty());
    }
}
