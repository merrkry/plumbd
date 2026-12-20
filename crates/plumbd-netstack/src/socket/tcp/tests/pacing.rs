use super::*;

#[test]
fn test_delayed_ack() {
    let mut s = socket_established();
    s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abc"[..],
            ..SEND_TEMPL
        }
    );

    // No ACK is immediately sent.
    recv_nothing!(s);

    // After 10ms, it is sent.
    recv!(s, time 11, Ok(TcpRepr {
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1 + 3),
        window_len: 61,
        ..RECV_TEMPL
    }));
}

#[test]
fn test_delayed_ack_win() {
    let mut s = socket_established();
    s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abc"[..],
            ..SEND_TEMPL
        }
    );

    // Reading the data off the buffer should cause a window update.
    s.recv(|data| {
        assert_eq!(data, b"abc");
        (3, ())
    })
    .unwrap();

    // However, no ACK or window update is immediately sent.
    recv_nothing!(s);

    // After 10ms, it is sent.
    recv!(s, time 11, Ok(TcpRepr {
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1 + 3),
        ..RECV_TEMPL
    }));
}

#[test]
fn test_delayed_ack_reply() {
    let mut s = socket_established();
    s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abc"[..],
            ..SEND_TEMPL
        }
    );

    s.recv(|data| {
        assert_eq!(data, b"abc");
        (3, ())
    })
    .unwrap();

    s.send_slice(&b"xyz"[..]).unwrap();

    // Writing data to the socket causes ACK to not be delayed,
    // because it is immediately sent with the data.
    recv!(
        s,
        Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            payload: &b"xyz"[..],
            ..RECV_TEMPL
        })
    );
}

#[test]
fn test_delayed_ack_every_rmss() {
    let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
    s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &[0; DEFAULT_MSS - 1],
            ..SEND_TEMPL
        }
    );

    // No ACK is immediately sent.
    recv_nothing!(s);

    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS - 1),
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"a"[..],
            ..SEND_TEMPL
        }
    );

    // No ACK is immediately sent.
    recv_nothing!(s);

    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"a"[..],
            ..SEND_TEMPL
        }
    );

    // RMSS+1 bytes of data has been received, so ACK is sent without delay.
    recv!(
        s,
        Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 1)),
            window_len: (DEFAULT_MSS - 1) as u16,
            ..RECV_TEMPL
        })
    );
}

#[test]
fn test_delayed_ack_every_rmss_or_more() {
    let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
    s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &[0; DEFAULT_MSS],
            ..SEND_TEMPL
        }
    );

    // No ACK is immediately sent.
    recv_nothing!(s);

    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"a"[..],
            ..SEND_TEMPL
        }
    );

    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS + 1),
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"b"[..],
            ..SEND_TEMPL
        }
    );

    // RMSS+2 bytes of data has been received, so ACK is sent without delay.
    recv!(
        s,
        Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 2)),
            window_len: (DEFAULT_MSS - 2) as u16,
            ..RECV_TEMPL
        })
    );
}

#[test]
fn delayed_ack_does_not_wait_for_dispatch_on_a_long_path() {
    let mss = BASE_MSS as usize;
    let mut s = socket_established_with_buffer_sizes(64, 5 * mss);
    s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
    s.rtte.sample(Duration::from_millis(50));
    // The peer can receive larger segments than we can.
    s.remote_mss = u16::MAX as usize;

    // Four packets arrive in one input batch, with no dispatch in between.
    for i in 0..4 {
        let reply = send(
            &mut s,
            Instant::from_millis(i as i64),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1 + i * mss,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; BASE_MSS as usize],
                ..SEND_TEMPL
            },
        );
        assert_eq!(
            reply,
            (i % 2 == 1).then_some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + (i + 1) * mss),
                window_len: ((4 - i) * mss) as u16,
                ..RECV_TEMPL
            })
        );
    }
    recv_nothing!(s, time 3);

    // The next short segment gets a fresh delay, independent of the batch.
    send!(s, time 4, TcpRepr {
        seq_number: REMOTE_SEQ + 1 + 4 * mss,
        ack_number: Some(LOCAL_SEQ + 1),
        payload: b"x",
        ..SEND_TEMPL
    });
    recv_nothing!(s, time 13);
    recv!(s, time 14, Ok(TcpRepr {
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 2 + 4 * mss),
        window_len: (mss - 1) as u16,
        ..RECV_TEMPL
    }));
}

#[test]
fn coalesced_data_can_expire_an_idle_ack_timer() {
    let data = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1),
        payload: &[0; 2 * DEFAULT_MSS],
        ..SEND_TEMPL
    };
    let ack = TcpRepr {
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1 + 2 * DEFAULT_MSS),
        window_len: DEFAULT_MSS as u16,
        ..RECV_TEMPL
    };
    for (rtt_us, inline) in [
        (None, false),
        (Some(25_000), false),
        (Some(25_999), false),
        (Some(26_000), true),
    ] {
        let mut s = socket_established_with_buffer_sizes(64, DEFAULT_MSS * 3);
        s.set_ack_delay(Some(Duration::from_millis(25)));
        if let Some(sample) = rtt_us {
            s.rtte.sample(Duration::from_micros(sample));
        }
        if inline {
            send!(s, data, Some(ack));
        } else {
            send!(s, data);
            recv!(s, Ok(ack));
        }
        recv_nothing!(s, time 25);
    }
}

#[test]
fn test_nagle() {
    let mut s = socket_established();
    s.remote_mss = 6;

    s.send_slice(b"abcdef").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"abcdef"[..],
            ..RECV_TEMPL
        }]
    );

    // If there's data in flight, full segments get sent.
    s.send_slice(b"foobar").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"foobar"[..],
            ..RECV_TEMPL
        }]
    );

    s.send_slice(b"aaabbbccc").unwrap();
    // If there's data in flight, not-full segments don't get sent.
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"aaabbb"[..],
            ..RECV_TEMPL
        }]
    );

    // Data gets ACKd, so there's no longer data in flight
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6 + 6),
            ..SEND_TEMPL
        }
    );

    // Now non-full segment gets sent.
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"ccc"[..],
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_nagle_works_with_reduced_payload_from_options() {
    const EFFECTIVE_MSS: usize = 64;

    let mut s = socket_established_with_buffer_sizes(256, 64);
    s.set_nagle_enabled(true);
    s.set_tsval_generator(Some(|| 1));
    s.remote_mss = EFFECTIVE_MSS;

    // Send small segment to "arm" Nagle's
    s.send_slice(b"abcdef").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"abcdef"[..],
            timestamp: Some(TcpTimestampRepr::new(1, 0)),
            ..RECV_TEMPL
        }]
    );

    // A full segment (once options are accounted for) should not be delayed and contain 12 bytes less due to timestamp
    s.send_slice(&[0; EFFECTIVE_MSS - 12]).unwrap();
    recv!(
        s,
        time 0,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &[0; EFFECTIVE_MSS - 12],
            timestamp: Some(TcpTimestampRepr::new(1, 0)),
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_final_packet_in_stream_doesnt_wait_for_nagle() {
    let mut s = socket_established();
    s.remote_mss = 6;
    s.send_slice(b"abcdef0").unwrap();
    s.socket.close();

    recv!(s, time 0, Ok(TcpRepr {
        control:    TcpControl::None,
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &b"abcdef"[..],
        ..RECV_TEMPL
    }), exact);
    recv!(s, time 0, Ok(TcpRepr {
        control:    TcpControl::Fin,
        seq_number: LOCAL_SEQ + 1 + 6,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &b"0"[..],
        ..RECV_TEMPL
    }), exact);
}
