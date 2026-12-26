use super::*;
use crate::packet::FlowKey;

fn syn_segment(flow: FlowKey) -> (IpRepr, TcpRepr<'static>) {
    let repr = TcpRepr {
        src_port: flow.source.port(),
        dst_port: flow.destination.port(),
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(100),
        ack_number: None,
        window_len: 65535,
        window_scale: Some(0),
        max_seg_size: Some(1400),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let ip = IpRepr::new(
        flow.source.ip().into(),
        flow.destination.ip().into(),
        IpProtocol::Tcp,
        repr.buffer_len(),
        64,
    );
    (ip, repr)
}

#[tokio::test(start_paused = true)]
async fn closed_turn_reports_final_rst_emission_and_defer_skips_it_on_expiry() {
    let link = Link {
        mtu: 1500,
        gso: false,
        checksum_offload: false,
        congestion_control: plumbd_core::TcpCongestionControl::None,
    };
    let flow = FlowKey {
        source: "192.0.2.1:41000".parse().unwrap(),
        destination: "198.51.100.1:443".parse().unwrap(),
    };
    let key = TcpKey { flow, local: false };
    let (ip, syn) = syn_segment(flow);
    let pool = Pool::shared();
    let mut arena = PacketArena::with_pool(pool.clone());

    for defer in [false, true] {
        let (events, _rx) = mpsc::unbounded_channel();
        let (output, mut out_rx) = queue::channel(64 * 1024, Transmit::size);
        let mut conn = Connection::new(
            key,
            link,
            events,
            1,
            pool.clone(),
            Open::Passive {
                initial_sequence: None,
            },
        )
        .unwrap();
        let start = Instant::now();
        let send = Emit::Send(&output);
        conn.input(&ip, &syn, start, send, &mut arena);
        assert!(conn.poll(start, false, false, send, &mut arena).emitted);
        assert!(out_rx.try_recv().is_ok());
        let expired_at = start + HANDSHAKE_TIMEOUT + Duration::from_secs(1);
        let emit = if defer { Emit::Defer } else { send };
        let turn = conn.poll(expired_at, false, false, emit, &mut arena);
        assert!(matches!(turn.progress, Progress::Closed));
        assert_eq!(turn.emitted, !defer);
        assert_eq!(out_rx.try_recv().is_ok(), !defer);
    }
}

fn established_with_deferred_ack() -> (Connection, Stream, PacketArena, IpRepr, TcpRepr<'static>) {
    let link = Link {
        mtu: 1500,
        gso: false,
        checksum_offload: false,
        congestion_control: plumbd_core::TcpCongestionControl::None,
    };
    let flow = FlowKey {
        source: "192.0.2.1:41001".parse().unwrap(),
        destination: "198.51.100.1:443".parse().unwrap(),
    };
    let (ip, syn) = syn_segment(flow);
    let pool = Pool::shared();
    let mut arena = PacketArena::with_pool(pool.clone());
    let (events, _rx) = mpsc::unbounded_channel();
    let (output, _out_rx) = queue::channel(64 * 1024, Transmit::size);
    let mut conn = Connection::new(
        TcpKey { flow, local: false },
        link,
        events,
        1,
        pool,
        Open::Passive {
            initial_sequence: Some(TcpSeqNumber(800)),
        },
    )
    .unwrap();
    let now = Instant::now();
    conn.input(&ip, &syn, now, Emit::Send(&output), &mut arena);
    assert!(
        conn.poll(now, false, false, Emit::Send(&output), &mut arena)
            .emitted
    );
    let ack = TcpRepr {
        seq_number: TcpSeqNumber(101),
        ack_number: Some(TcpSeqNumber(801)),
        control: TcpControl::None,
        max_seg_size: None,
        window_scale: None,
        ..syn
    };
    let ip = IpRepr::new(
        flow.source.ip().into(),
        flow.destination.ip().into(),
        IpProtocol::Tcp,
        ack.buffer_len(),
        64,
    );
    conn.input(&ip, &ack, now, Emit::Send(&output), &mut arena);
    let stream = conn
        .poll(now, false, false, Emit::Send(&output), &mut arena)
        .accepted
        .unwrap();
    let duplicate = TcpRepr {
        seq_number: TcpSeqNumber(99),
        ..ack
    };
    conn.input(&ip, &duplicate, now, Emit::Defer, &mut arena);
    assert!(conn.pending_reply.is_some());
    assert!(matches!(
        conn.poll(now, false, false, Emit::Defer, &mut arena)
            .progress,
        Progress::Blocked {
            expiry: Some(_),
            ..
        }
    ));
    (conn, stream, arena, ip, ack)
}

#[tokio::test(start_paused = true)]
async fn write_while_immediate_ack_is_deferred_preserves_inactivity_expiry() {
    use tokio::io::AsyncWriteExt;

    let (mut conn, mut stream, mut arena, _, _) = established_with_deferred_ack();
    let write_at = Instant::now() + Duration::from_secs(10);
    stream.write_all(b"hello").await.unwrap();
    let turn = conn.poll(write_at, false, false, Emit::Defer, &mut arena);
    let Progress::Blocked {
        expiry: Some(deadline),
        ..
    } = turn.progress
    else {
        panic!("deferred write must preserve inactivity expiry");
    };
    assert_eq!(deadline, write_at + Duration::from_secs(120));

    // Retrying before expiry must keep the original deadline anchored.
    let retry = conn.poll(
        write_at + Duration::from_secs(30),
        false,
        false,
        Emit::Defer,
        &mut arena,
    );
    assert!(matches!(
        retry.progress,
        Progress::Blocked {
            expiry: Some(at),
            ..
        } if at == deadline
    ));

    let expired = conn.poll(
        deadline + Duration::from_secs(1),
        false,
        false,
        Emit::Defer,
        &mut arena,
    );
    assert!(matches!(expired.progress, Progress::Closed));
}

#[tokio::test(start_paused = true)]
async fn peer_reset_clears_deferred_immediate_ack_and_closes() {
    let (mut conn, _stream, mut arena, ip, ack) = established_with_deferred_ack();
    let now = Instant::now();
    conn.input(
        &ip,
        &TcpRepr {
            control: TcpControl::Rst,
            ..ack
        },
        now,
        Emit::Defer,
        &mut arena,
    );
    assert!(conn.is_closed());
    assert!(conn.pending_reply.is_none());

    let turn = conn.poll(now, false, false, Emit::Defer, &mut arena);
    assert!(matches!(turn.progress, Progress::Closed));
    assert!(!turn.emitted);

    let (output, mut out_rx) = queue::channel(64 * 1024, Transmit::size);
    let resumed = conn.poll(now, false, false, Emit::Send(&output), &mut arena);
    assert!(matches!(resumed.progress, Progress::Closed));
    assert!(!resumed.emitted);
    assert!(out_rx.try_recv().is_err());
}

const SEGMENTS: usize = 97;
const LEN: usize = 600;
const TOTAL: usize = SEGMENTS * LEN;

// Deliver the first segment last so one input makes the entire payload
// and FIN available, exceeding the per-poll receive limit.
fn receive_fin_with_gap(
    conn: &mut Connection,
    arena: &mut PacketArena,
    mut ip: IpRepr,
    ack: TcpRepr<'_>,
    send: Emit<'_>,
) {
    let now = Instant::now();
    let data = Bytes::from(vec![7; LEN]);
    let payload = |i: usize| TcpRepr {
        payload: &data,
        seq_number: ack.seq_number + i * LEN,
        ..ack
    };
    ip.set_payload_len(payload(1).buffer_len());
    for i in 1..SEGMENTS {
        conn.input_owned(&ip, &payload(i), Some(data.clone()), now, send, arena);
    }
    let fin = TcpRepr {
        control: TcpControl::Fin,
        seq_number: ack.seq_number + SEGMENTS * LEN,
        ..ack
    };
    ip.set_payload_len(fin.buffer_len());
    conn.input(&ip, &fin, now, send, arena);
    ip.set_payload_len(payload(0).buffer_len());
    conn.input_owned(&ip, &payload(0), Some(data.clone()), now, send, arena);
    assert!(conn.is_time_wait());
}

#[tokio::test(start_paused = true)]
async fn time_wait_expiry_preserves_unread_payload_across_deferred_output() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for blocked in [false, true] {
        let (mut conn, mut stream, mut arena, ip, ack) = established_with_deferred_ack();
        let now = Instant::now();
        let (output, mut out_rx) = queue::channel(64 * 1024, Transmit::size);
        let send = Emit::Send(&output);
        conn.poll(now, false, false, send, &mut arena);
        stream.shutdown().await.unwrap();
        conn.poll(now, false, false, send, &mut arena);
        assert_eq!(conn.socket.state(), State::FinWait1);
        let ack = TcpRepr {
            ack_number: Some(TcpSeqNumber(802)),
            ..ack
        };
        conn.input(&ip, &ack, now, send, &mut arena);
        assert_eq!(conn.socket.state(), State::FinWait2);

        while out_rx.try_recv().is_ok() {}
        let mut hold = blocked.then(|| output.try_reserve(64 * 1024).unwrap());
        receive_fin_with_gap(&mut conn, &mut arena, ip, ack, send);
        assert_eq!(conn.pending_reply.is_some(), blocked);

        // Simulate blocked output through TIME-WAIT expiry (10 s) followed by
        // output resumption at 11 s without losing unread payload or EOF.
        if blocked {
            let t0 = conn.poll(now, false, false, send, &mut arena);
            assert!(matches!(
                t0.progress,
                Progress::Blocked {
                    expiry: Some(_),
                    ..
                }
            ));
            let t10 = conn.poll(
                now + Duration::from_secs(10),
                false,
                false,
                Emit::Defer,
                &mut arena,
            );
            assert!(matches!(
                t10.progress,
                Progress::Blocked { expiry: None, .. }
            ));
            drop(hold.take());
            let t11 = conn.poll(
                now + Duration::from_secs(11),
                false,
                false,
                send,
                &mut arena,
            );
            assert!(
                matches!(t11.progress, Progress::Closed),
                "TIME-WAIT retirement must flush remaining stream RX and close"
            );
            assert!(t11.emitted);
        } else {
            for _ in 0..4 {
                let turn = conn.poll(now, false, false, send, &mut arena);
                if matches!(turn.progress, Progress::Idle(_) | Progress::Closed) {
                    break;
                }
            }
        }
        assert!(!conn.socket.can_recv());
        drop(conn);
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, vec![7; TOTAL]);
    }
}

#[tokio::test(start_paused = true)]
async fn direct_relay_distinguishes_client_reset_from_upstream_write_failure() {
    use plumbd_core::{ProxyStream, TrafficCounters};
    use std::pin::Pin;

    for reset in [true, false] {
        let (mut conn, mut stream, mut arena, ip, ack) = established_with_deferred_ack();
        let (peer, reader) = tokio::io::duplex(16);
        let done = Pin::new(&mut stream)
            .take_over(
                &mut Bytes::new(),
                &mut Some(Box::pin(peer)),
                &TrafficCounters::new(),
            )
            .unwrap();
        let now = Instant::now();
        conn.poll(now, false, false, Emit::Defer, &mut arena);
        let segment = if reset {
            TcpRepr {
                control: TcpControl::Rst,
                ..ack
            }
        } else {
            drop(reader);
            TcpRepr {
                payload: b"data",
                ..ack
            }
        };
        conn.input(&ip, &segment, now, Emit::Defer, &mut arena);
        conn.poll(now, false, false, Emit::Defer, &mut arena);
        let Err(TcpRelayError::Io {
            side,
            operation,
            source,
        }) = futures_util::FutureExt::now_or_never(done).expect("worker completed the relay")
        else {
            panic!("expected direct relay I/O error");
        };
        let expected = if reset {
            (
                TcpSide::Client,
                TcpOperation::Unknown,
                io::ErrorKind::ConnectionReset,
            )
        } else {
            (
                TcpSide::Upstream,
                TcpOperation::Write,
                io::ErrorKind::BrokenPipe,
            )
        };
        assert_eq!((side, operation, source.kind()), expected);
    }
}

async fn stalled_direct(
    peer_buf: usize,
) -> (
    Connection,
    PacketArena,
    tokio::io::DuplexStream,
    plumbd_core::BoxFuture<'static, plumbd_core::TcpRelayResult>,
) {
    use plumbd_core::{BoxStream, ProxyStream, TrafficCounters};
    use tokio::io::AsyncWriteExt;
    let (mut conn, mut stream, mut arena, ip, ack) = established_with_deferred_ack();
    let now = Instant::now();
    let (output, mut out_rx) = queue::channel(64 * 1024, Transmit::size);
    let send = Emit::Send(&output);
    conn.poll(now, false, false, send, &mut arena);

    let (peer, mut reader) = tokio::io::duplex(peer_buf);
    reader.shutdown().await.unwrap();
    let mut attached: Option<BoxStream> = Some(Box::pin(peer));
    let done = std::pin::Pin::new(&mut stream)
        .take_over(&mut Bytes::new(), &mut attached, &TrafficCounters::new())
        .unwrap();
    conn.poll(now, false, false, send, &mut arena);
    assert_eq!(conn.socket.state(), State::FinWait1);
    let ack = TcpRepr {
        ack_number: Some(TcpSeqNumber(802)),
        ..ack
    };
    conn.input(&ip, &ack, now, send, &mut arena);
    assert_eq!(conn.socket.state(), State::FinWait2);

    while out_rx.try_recv().is_ok() {}
    let hold = output.try_reserve(64 * 1024).unwrap();
    receive_fin_with_gap(&mut conn, &mut arena, ip, ack, send);
    for _ in 0..4 {
        let t = conn.poll(now, false, false, Emit::Defer, &mut arena);
        assert!(matches!(t.progress, Progress::Blocked { .. }));
    }
    drop(hold);

    (conn, arena, reader, done)
}

#[tokio::test(start_paused = true)]
async fn time_wait_preserves_direct_staged_and_unread_rx_across_expiry_and_timeout() {
    use tokio::io::AsyncReadExt;
    // The larger peer leaves a staged tail. The smaller peer also
    // leaves unread socket data past the inactivity deadline.
    for (peer_buf, elapsed_secs, stopping) in [(57_601, 11, true), (1, 121, false)] {
        let (mut conn, mut arena, mut reader, done) = stalled_direct(peer_buf).await;
        let (output, _rx) = queue::channel(64 * 1024, Transmit::size);
        let send = Emit::Send(&output);
        let now = Instant::now();
        let later = now + Duration::from_secs(elapsed_secs);
        let t = conn.poll(later, stopping, false, send, &mut arena);
        assert!(
            matches!(t.progress, Progress::Retired),
            "retired TIME-WAIT socket with active Direct relay must detach for draining (peer_buf={peer_buf})"
        );
        assert!(conn.is_closed());

        let mut received = Vec::new();
        for _ in 0..TOTAL {
            let mut buf = [0; 4096];
            let n = reader.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            received.extend_from_slice(&buf[..n]);
            let turn = conn.poll(later, stopping, false, send, &mut arena);
            if matches!(turn.progress, Progress::Closed) {
                break;
            }
        }
        reader.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, vec![7; TOTAL]);
        done.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn time_wait_expiry_delivers_final_ack_before_closing() {
    use tokio::io::AsyncWriteExt;

    for secs in [9u64, 11] {
        let (mut conn, mut stream, mut arena, mut ip, ack) = established_with_deferred_ack();
        let now = Instant::now();
        let (output, mut out_rx) = queue::channel(64 * 1024, Transmit::size);
        let send = Emit::Send(&output);
        conn.poll(now, false, false, send, &mut arena);
        stream.shutdown().await.unwrap();
        conn.poll(now, false, false, send, &mut arena);
        assert_eq!(conn.socket.state(), State::FinWait1);
        let ack = TcpRepr {
            ack_number: Some(TcpSeqNumber(802)),
            ..ack
        };
        conn.input(&ip, &ack, now, send, &mut arena);
        assert_eq!(conn.socket.state(), State::FinWait2);
        while out_rx.try_recv().is_ok() {}

        let hold = output.try_reserve(64 * 1024).unwrap();
        let fin = TcpRepr {
            control: TcpControl::Fin,
            ..ack
        };
        ip.set_payload_len(fin.buffer_len());
        conn.input(&ip, &fin, now, send, &mut arena);
        assert!(conn.is_time_wait());
        let blocked = conn.poll(now, true, false, send, &mut arena);
        assert!(matches!(blocked.progress, Progress::Blocked { .. }));

        drop(hold);
        let resumed = conn.poll(
            now + Duration::from_secs(secs),
            true,
            false,
            send,
            &mut arena,
        );
        assert!(matches!(resumed.progress, Progress::Closed));
        assert!(resumed.emitted);
        assert!(
            out_rx.try_recv().is_ok(),
            "final ACK must be queued before TIME-WAIT retirement after {secs}s"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_direct_relay_stops_writing_after_time_wait_retirement() {
    use tokio::io::AsyncReadExt;
    const PEER_BUF: usize = 57_601;
    let (mut conn, mut arena, mut reader, done) = stalled_direct(PEER_BUF).await;
    let (output, _rx) = queue::channel(64 * 1024, Transmit::size);
    let send = Emit::Send(&output);
    let later = Instant::now() + Duration::from_secs(11);
    let t = conn.poll(later, false, false, send, &mut arena);
    assert!(matches!(t.progress, Progress::Retired));
    assert!(conn.is_closed());

    // Cancelling the takeover future must terminate the Direct relay before
    // any further bytes are written to the peer.
    drop(done);
    let closed = conn.poll(later, false, false, send, &mut arena);
    assert!(matches!(closed.progress, Progress::Closed));
    assert!(conn.is_closed());
    let mut first = vec![0u8; PEER_BUF];
    reader.read_exact(&mut first).await.unwrap();
    let _ = conn.poll(later, false, false, send, &mut arena);
    let mut after = Vec::new();
    reader.read_to_end(&mut after).await.unwrap();
    assert!(
        after.is_empty(),
        "cancelled Direct relay must not write more bytes"
    );
}

#[tokio::test(start_paused = true)]
async fn ordinary_relay_preserves_local_worker_abort() {
    let (mut conn, stream, mut arena, _, _) = established_with_deferred_ack();
    conn.abort_and_emit(Instant::now(), None, &mut arena);
    drop(conn);
    let (peer, _other) = tokio::io::duplex(64);
    let (ctx, _cancel) = plumbd_core::Context::root();
    let err = plumbd_core::relay_tcp_boxed(
        &ctx,
        Box::pin(stream),
        Box::pin(peer),
        &plumbd_core::TrafficCounters::new(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, TcpRelayError::Cancelled(CancelCause::Aborted)),
        "{err:?}"
    );
}
