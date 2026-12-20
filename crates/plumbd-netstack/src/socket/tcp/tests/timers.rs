use super::*;

#[test]
fn test_listen_timeout() {
    let mut s = socket_listen();
    s.set_timeout(Some(Duration::from_millis(100)));
    assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
}

#[test]
fn test_connect_timeout() {
    let mut s = socket();
    s.local_seq_no = LOCAL_SEQ;
    s.socket
        .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
        .unwrap();
    s.set_timeout(Some(Duration::from_millis(100)));
    recv!(s, time 150, Ok(TcpRepr {
        control:    TcpControl::Syn,
        seq_number: LOCAL_SEQ,
        ack_number: None,
        max_seg_size: Some(BASE_MSS),
        window_scale: Some(0),
        sack_permitted: true,
        ..RECV_TEMPL
    }));
    assert_eq!(s.state, State::SynSent);
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(250))
    );
    recv!(s, time 250, Ok(TcpRepr {
        control:    TcpControl::Rst,
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(TcpSeqNumber(0)),
        window_scale: None,
        ..RECV_TEMPL
    }));
    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_established_timeout() {
    let mut s = socket_established();
    s.set_timeout(Some(Duration::from_millis(2000)));
    recv_nothing!(s, time 250);
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(2250))
    );
    s.send_slice(b"abcdef").unwrap();
    assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
    recv!(s, time 255, Ok(TcpRepr {
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &b"abcdef"[..],
        ..RECV_TEMPL
    }));
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(1255))
    );
    recv!(s, time 1255, Ok(TcpRepr {
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &b"abcdef"[..],
        ..RECV_TEMPL
    }));
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(2255))
    );
    recv!(s, time 2255, Ok(TcpRepr {
        control:    TcpControl::Rst,
        seq_number: LOCAL_SEQ + 1 + 6,
        ack_number: Some(REMOTE_SEQ + 1),
        ..RECV_TEMPL
    }));
    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_established_keep_alive_timeout() {
    let mut s = socket_established();
    s.set_keep_alive(Some(Duration::from_millis(50)));
    s.set_timeout(Some(Duration::from_millis(100)));
    recv!(s, time 100, Ok(TcpRepr {
        seq_number: LOCAL_SEQ,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &[0],
        ..RECV_TEMPL
    }));
    recv_nothing!(s, time 100);
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(150))
    );
    send!(s, time 105, TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1),
        ..SEND_TEMPL
    });
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(155))
    );
    recv!(s, time 155, Ok(TcpRepr {
        seq_number: LOCAL_SEQ,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &[0],
        ..RECV_TEMPL
    }));
    recv_nothing!(s, time 155);
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(205))
    );
    recv_nothing!(s, time 200);
    recv!(s, time 205, Ok(TcpRepr {
        control:    TcpControl::Rst,
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        ..RECV_TEMPL
    }));
    recv_nothing!(s, time 205);
    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_fin_wait_1_timeout() {
    let mut s = socket_fin_wait_1();
    s.set_timeout(Some(Duration::from_millis(1000)));
    recv!(s, time 100, Ok(TcpRepr {
        control:    TcpControl::Fin,
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        ..RECV_TEMPL
    }));
    recv!(s, time 1100, Ok(TcpRepr {
        control:    TcpControl::Rst,
        seq_number: LOCAL_SEQ + 1 + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        ..RECV_TEMPL
    }));
    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_last_ack_timeout() {
    let mut s = socket_last_ack();
    s.set_timeout(Some(Duration::from_millis(1000)));
    recv!(s, time 100, Ok(TcpRepr {
        control:    TcpControl::Fin,
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1 + 1),
        ..RECV_TEMPL
    }));
    recv!(s, time 1100, Ok(TcpRepr {
        control:    TcpControl::Rst,
        seq_number: LOCAL_SEQ + 1 + 1,
        ack_number: Some(REMOTE_SEQ + 1 + 1),
        ..RECV_TEMPL
    }));
    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_closed_timeout() {
    let mut s = socket_established();
    s.set_timeout(Some(Duration::from_millis(200)));
    s.remote_last_ts = Some(Instant::from_millis(100));
    s.abort();
    assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
    recv!(s, time 100, Ok(TcpRepr {
        control:    TcpControl::Rst,
        seq_number: LOCAL_SEQ + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        ..RECV_TEMPL
    }));
    assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
}

#[test]
fn test_responds_to_keep_alive() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        })
    );
}

#[test]
fn test_sends_keep_alive() {
    let mut s = socket_established();
    s.set_keep_alive(Some(Duration::from_millis(100)));

    // drain the forced keep-alive packet
    assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
    recv!(s, time 0, Ok(TcpRepr {
        seq_number: LOCAL_SEQ,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &[0],
        ..RECV_TEMPL
    }));

    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(100))
    );
    recv_nothing!(s, time 95);
    recv!(s, time 100, Ok(TcpRepr {
        seq_number: LOCAL_SEQ,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &[0],
        ..RECV_TEMPL
    }));

    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(200))
    );
    recv_nothing!(s, time 195);
    recv!(s, time 200, Ok(TcpRepr {
        seq_number: LOCAL_SEQ,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &[0],
        ..RECV_TEMPL
    }));

    send!(s, time 250, TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1),
        ..SEND_TEMPL
    });
    assert_eq!(
        s.socket.poll_at(&mut s.cx),
        PollAt::Time(Instant::from_millis(350))
    );
    recv_nothing!(s, time 345);
    recv!(s, time 350, Ok(TcpRepr {
        seq_number: LOCAL_SEQ,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &b"\x00"[..],
        ..RECV_TEMPL
    }));
}

#[test]
fn test_disable_keep_alive() {
    let mut s = socket_established();

    s.set_keep_alive(Some(Duration::from_millis(100)));

    recv!(s, time 0, Ok(TcpRepr {
        seq_number: LOCAL_SEQ,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &[0],
        ..RECV_TEMPL
    }));

    s.set_keep_alive(None);

    recv_nothing!(s, time 100);
    assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
}

#[test]
fn test_timer_retransmit() {
    const RTO: Duration = Duration::from_millis(100);
    let mut r = Timer::new();
    assert!(!r.should_retransmit(Instant::from_secs(1)));
    r.set_for_retransmit(Instant::from_millis(1000), RTO);
    assert!(!r.should_retransmit(Instant::from_millis(1000)));
    assert!(!r.should_retransmit(Instant::from_millis(1050)));
    assert!(r.should_retransmit(Instant::from_millis(1101)));
    r.set_for_retransmit(Instant::from_millis(1101), RTO);
    assert!(!r.should_retransmit(Instant::from_millis(1101)));
    assert!(!r.should_retransmit(Instant::from_millis(1150)));
    assert!(!r.should_retransmit(Instant::from_millis(1200)));
    assert!(r.should_retransmit(Instant::from_millis(1301)));
    r.set_for_idle(Instant::from_millis(1301), None);
    assert!(!r.should_retransmit(Instant::from_millis(1350)));
}

#[test]
fn test_rtt_estimator() {
    let rtos = &[
        6000, 5000, 4252, 3692, 3272, 2956, 2720, 2540, 2408, 2308, 2232, 2176, 2132, 2100, 2076,
        2060, 2048, 2036, 2028, 2024, 2020, 2016, 2012, 2012,
    ];

    for sample_us in [2_000_000, 2_000_999] {
        let mut r = RttEstimator::default();
        for &rto in rtos {
            r.sample(Duration::from_micros(sample_us));
            assert_eq!(r.retransmission_timeout(), Duration::from_millis(rto));
        }
    }
}

#[test]
fn window_rtt_preserves_submillisecond_samples() {
    let mut s = socket_established();
    assert_eq!(s.smoothed_rtt(), Duration::ZERO);
    for (i, delay, estimate) in [(0, 600, 600), (1, 1400, 700)] {
        assert_eq!(s.send_slice(b"x").unwrap(), 1);
        let sent = Instant::from_millis(i * 2);
        recv(&mut s, sent, |packet| {
            assert_eq!(packet.unwrap().payload, b"x")
        });
        let ack = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 2 + i as usize),
            ..SEND_TEMPL
        };
        assert!(send(&mut s, sent + Duration::from_micros(delay), &ack).is_none());
        assert_eq!(s.smoothed_rtt(), Duration::from_micros(estimate));
    }

    // Three timeouts invalidate the old path estimate.
    for _ in 0..3 {
        s.rtte.on_rto();
    }
    assert_eq!(s.smoothed_rtt(), Duration::ZERO);
}

#[test]
fn test_rtt_estimator_min_rto() {
    let mut r = RttEstimator {
        min_rto: 10,
        initial_rto: 10,
        ..Default::default()
    };

    // The timer still uses whole milliseconds on a sub-millisecond link.
    r.sample(Duration::from_micros(500));
    assert_eq!(r.retransmission_timeout(), Duration::from_millis(10));

    // With the RFC floor the same link gets a 1s RTO instead. Terrible.
    r.min_rto = 1000;
    r.sample(Duration::from_micros(500));
    assert_eq!(r.retransmission_timeout(), Duration::from_millis(1000));
}

#[test]
fn test_set_get_rto() {
    let mut s = socket_established();

    assert_eq!(s.min_rto(), Duration::from_millis(1000));
    assert_eq!(s.initial_rto(), Duration::from_millis(1000));

    s.set_min_rto(Duration::from_millis(20));
    s.set_initial_rto(Duration::from_millis(50));
    assert_eq!(s.min_rto(), Duration::from_millis(20));
    assert_eq!(s.initial_rto(), Duration::from_millis(50));

    // It gets the clamps (otherwise u16 is bad idea.)
    s.set_min_rto(Duration::from_millis(0));
    assert_eq!(s.min_rto(), Duration::from_millis(1));
    s.set_min_rto(Duration::from_secs(120));
    assert_eq!(s.min_rto(), Duration::from_millis(60_000));
}

#[test]
fn test_set_min_rto_raises_current_rto() {
    let mut s = socket_established();
    s.set_min_rto(Duration::from_millis(20));

    s.rtte.sample(Duration::from_millis(1));
    assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(20));

    // Raising the floor applies to the connection in progress.
    s.set_min_rto(Duration::from_millis(500));
    assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(500));
}

#[test]
fn test_set_initial_rto_does_not_undo_backoff() {
    let mut s = socket_established();
    s.set_initial_rto(Duration::from_millis(50));
    assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(50));

    // Three consecutive timeouts wrap rto_count back to zero, so the guard
    // cannot rely on it alone.
    for _ in 0..3 {
        s.rtte.on_rto();
    }
    assert_eq!(s.rtte.rto_count, 0);
    assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(400));

    // The backed-off RTO must survive; RFC 6298 (5.5) makes the backoff a MUST.
    s.set_initial_rto(Duration::from_millis(50));
    assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(400));
    assert_eq!(s.initial_rto(), Duration::from_millis(50));
}

#[test]
fn test_rto_config_survives_reset() {
    let mut s = socket_established();
    s.set_min_rto(Duration::from_millis(20));
    s.set_initial_rto(Duration::from_millis(50));
    s.rtte.sample(Duration::from_millis(400));

    // listen() and connect() both go through reset().
    s.reset();

    assert_eq!(s.min_rto(), Duration::from_millis(20));
    assert_eq!(s.initial_rto(), Duration::from_millis(50));
    assert!(!s.rtte.have_measurement);
    assert_eq!(s.smoothed_rtt(), Duration::ZERO);
    assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(50));
}

#[test]
fn test_set_get_congestion_control() {
    let mut s = socket_established();

    {
        s.set_congestion_control(CongestionControl::Reno);
        assert_eq!(s.congestion_control(), CongestionControl::Reno);
    }

    {
        s.set_congestion_control(CongestionControl::Cubic);
        assert_eq!(s.congestion_control(), CongestionControl::Cubic);
    }

    s.set_congestion_control(CongestionControl::None);
    assert_eq!(s.congestion_control(), CongestionControl::None);
}

#[test]
fn test_tsval_established_connection() {
    let mut s = socket_established();
    s.set_tsval_generator(Some(|| 1));

    assert!(s.timestamp_enabled());

    // First roundtrip after establishing.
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
    assert_eq!(s.tx_buffer.len(), 6);
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            timestamp: Some(TcpTimestampRepr::new(500, 1)),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.tx_buffer.len(), 0);
    // Second roundtrip.
    s.send_slice(b"foobar").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"foobar"[..],
            timestamp: Some(TcpTimestampRepr::new(1, 500)),
            ..RECV_TEMPL
        }]
    );
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.tx_buffer.len(), 0);
}

#[test]
fn test_tsval_disabled_in_remote_client() {
    let mut s = socket_listen();
    s.set_tsval_generator(Some(|| 1));
    assert!(s.timestamp_enabled());
    send!(
        s,
        TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state(), State::SynReceived);
    assert_eq!(s.tuple, Some(TUPLE));
    assert!(!s.timestamp_enabled());
    recv!(
        s,
        [TcpRepr {
            control: TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }]
    );
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state(), State::Established);
    assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
    assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
}

#[test]
fn test_tsval_disabled_in_local_server() {
    let mut s = socket_listen();
    // s.set_timestamp(false); // commented to alert if the default state changes
    assert!(!s.timestamp_enabled());
    send!(
        s,
        TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            timestamp: Some(TcpTimestampRepr::new(500, 0)),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state(), State::SynReceived);
    assert_eq!(s.tuple, Some(TUPLE));
    assert!(!s.timestamp_enabled());
    recv!(
        s,
        [TcpRepr {
            control: TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }]
    );
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state(), State::Established);
    assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
    assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
}

#[test]
fn test_tsval_disabled_in_remote_server() {
    let mut s = socket();
    s.set_tsval_generator(Some(|| 1));
    assert!(s.timestamp_enabled());
    s.local_seq_no = LOCAL_SEQ;
    s.socket
        .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
        .unwrap();
    assert_eq!(s.tuple, Some(TUPLE));
    recv!(
        s,
        [TcpRepr {
            control: TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: None,
            max_seg_size: Some(BASE_MSS),
            window_scale: Some(0),
            sack_permitted: true,
            timestamp: Some(TcpTimestampRepr::new(1, 0)),
            ..RECV_TEMPL
        }]
    );
    send!(
        s,
        TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: Some(LOCAL_SEQ + 1),
            max_seg_size: Some(BASE_MSS - 80),
            window_scale: Some(0),
            timestamp: None,
            ..SEND_TEMPL
        }
    );
    assert!(!s.timestamp_enabled());
    s.send_slice(b"abcdef").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"abcdef"[..],
            timestamp: None,
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_tsval_disabled_in_local_client() {
    let mut s = socket();
    // s.set_timestamp(false); // commented to alert if the default state changes
    assert!(!s.timestamp_enabled());
    s.local_seq_no = LOCAL_SEQ;
    s.socket
        .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
        .unwrap();
    assert_eq!(s.tuple, Some(TUPLE));
    recv!(
        s,
        [TcpRepr {
            control: TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: None,
            max_seg_size: Some(BASE_MSS),
            window_scale: Some(0),
            sack_permitted: true,
            ..RECV_TEMPL
        }]
    );
    send!(
        s,
        TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: Some(LOCAL_SEQ + 1),
            max_seg_size: Some(BASE_MSS - 80),
            window_scale: Some(0),
            timestamp: Some(TcpTimestampRepr::new(500, 0)),
            ..SEND_TEMPL
        }
    );
    assert!(!s.timestamp_enabled());
    s.send_slice(b"abcdef").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"abcdef"[..],
            timestamp: None,
            ..RECV_TEMPL
        }]
    );
}
