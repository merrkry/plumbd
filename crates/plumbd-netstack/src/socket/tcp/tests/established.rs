use super::*;

#[test]
fn test_established_recv() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        }
    );
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 58,
            ..RECV_TEMPL
        }]
    );
    assert_eq!(s.rx_buffer.dequeue_many(6), &b"abcdef"[..]);
}

#[test]
fn test_peek_slice() {
    const BUF_SIZE: usize = 10;

    let send_buf = b"0123456";

    let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

    // Populate the recv buffer
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &send_buf[..],
            ..SEND_TEMPL
        }
    );

    // Peek into the recv buffer
    let mut peeked_buf = [0u8; BUF_SIZE];
    let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
    let mut recv_buf = [0u8; BUF_SIZE];
    let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
    assert_eq!(
        &mut peeked_buf[..actually_peeked],
        &mut recv_buf[..actually_recvd]
    );
}

#[test]
fn test_peek_slice_buffer_wrap() {
    const BUF_SIZE: usize = 10;

    let send_buf = b"0123456789";

    let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

    let _ = s.rx_buffer.enqueue_slice(&send_buf[..8]);
    let _ = s.rx_buffer.dequeue_many(6);
    let _ = s.rx_buffer.enqueue_slice(&send_buf[..5]);

    let mut peeked_buf = [0u8; BUF_SIZE];
    let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
    let mut recv_buf = [0u8; BUF_SIZE];
    let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
    assert_eq!(
        &mut peeked_buf[..actually_peeked],
        &mut recv_buf[..actually_recvd]
    );
}

fn setup_rfc2018_cases() -> (TestSocket, Vec<u8>) {
    // This is a utility function used by the tests for RFC 2018 cases. It configures a socket
    // in a particular way suitable for those cases.
    //
    // RFC 2018: Assume the left window edge is 5000 and that the data transmitter sends [...]
    // segments, each containing 500 data bytes.
    let mut s = socket_established_with_buffer_sizes(4000, 4000);
    s.remote_has_sack = true;

    // create a segment that is 500 bytes long
    let mut segment: Vec<u8> = Vec::with_capacity(500);

    // move the last ack to 5000 by sending ten of them
    for _ in 0..50 {
        segment.extend_from_slice(b"abcdefghij")
    }
    for offset in (0..5000).step_by(500) {
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + offset,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &segment,
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + offset + 500),
                window_len: 3500,
                ..RECV_TEMPL
            }]
        );
        s.recv(|data| {
            assert_eq!(data.len(), 500);
            assert_eq!(data, segment.as_slice());
            (500, ())
        })
        .unwrap();
    }
    assert_eq!(s.remote_last_win, 3500);
    (s, segment)
}

#[test]
fn test_established_rfc2018_cases() {
    // This test case verifies the exact scenarios described on pages 8-9 of RFC 2018. Please
    // ensure its behavior does not deviate from those scenarios.

    let (mut s, segment) = setup_rfc2018_cases();
    // RFC 2018:
    //
    // Case 2: The first segment is dropped but the remaining 7 are received.
    //
    // Upon receiving each of the last seven packets, the data receiver will return a TCP ACK
    // segment that acknowledges sequence number 5000 and contains a SACK option specifying one
    // block of queued data:
    //
    //   Triggering   ACK      Left Edge  Right Edge
    //   Segment
    //
    //   5000         (lost)
    //   5500         5000     5500       6000
    //   6000         5000     5500       6500
    //   6500         5000     5500       7000
    //   7000         5000     5500       7500
    //   7500         5000     5500       8000
    //   8000         5000     5500       8500
    //   8500         5000     5500       9000
    //
    for offset in (500..3500).step_by(500) {
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + offset + 5000,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &segment,
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 5000),
                window_len: 4000,
                sack_ranges: [
                    Some((
                        REMOTE_SEQ.0 as u32 + 1 + 5500,
                        REMOTE_SEQ.0 as u32 + 1 + 5500 + offset as u32
                    )),
                    None,
                    None
                ],
                ..RECV_TEMPL
            })
        );
    }
}

#[test]
fn test_established_sack_no_overflow_on_near_max_seqnumber() {
    let mut s = socket_established();
    s.remote_has_sack = true;
    s.remote_seq_no = TcpSeqNumber(-4);
    s.remote_last_ack = Some(TcpSeqNumber(-4));

    // Send an out-of-order segment 10 bytes past the expected sequence,
    // creating a 10-byte hole at the front of the assembler.
    send!(
        s,
        TcpRepr {
            seq_number: TcpSeqNumber(-4 + 10),
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"AAAAAAAAAA"[..],
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(TcpSeqNumber(-4)),
            window_len: 64,
            sack_ranges: [
                Some(((-4_i32 + 10) as u32, (-4_i32 + 20) as u32,)),
                None,
                None,
            ],
            ..RECV_TEMPL
        })
    );
}

#[test]
fn test_established_sliding_window_recv() {
    let mut s = socket_established();
    // Update our scaling parameters for a TCP with a scaled buffer.
    assert_eq!(s.rx_buffer.len(), 0);
    s.rx_buffer = SocketBuffer::new(vec![0; 262143]);
    s.assembler = Assembler::new();
    s.remote_win_scale = Some(0);
    s.remote_last_win = 65535;
    s.remote_win_shift = 2;

    // Create a TCP segment that will mostly fill an IP frame.
    let mut segment: Vec<u8> = Vec::with_capacity(1400);
    for _ in 0..100 {
        segment.extend_from_slice(b"abcdefghijklmn")
    }
    assert_eq!(segment.len(), 1400);

    // Send the frame
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &segment,
            ..SEND_TEMPL
        }
    );

    // Ensure that the received window size is shifted right by 2.
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1400),
            window_len: 65185,
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_send() {
    let mut s = socket_established();
    // First roundtrip after establishing.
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
    assert_eq!(s.tx_buffer.len(), 6);
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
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
fn test_established_send_no_ack_send() {
    let mut s = socket_established();
    s.set_nagle_enabled(false);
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
}

#[test]
fn test_established_send_buf_gt_win() {
    let mut data = [0; 32];
    for (i, elem) in data.iter_mut().enumerate() {
        *elem = i as u8
    }

    let mut s = socket_established();
    s.remote_win_len = 16;
    s.send_slice(&data[..]).unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[0..16],
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_send_window_shrink() {
    let mut s = socket_established();

    // 6 octets fit on the remote side's window, so we send them.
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
    assert_eq!(s.tx_buffer.len(), 6);

    println!(
        "local_seq_no={} remote_win_len={} remote_last_seq={}",
        s.local_seq_no, s.remote_win_len, s.remote_last_seq
    );

    // - Peer doesn't ack them yet
    // - Sends data so we need to reply with an ACK
    // - ...AND and sends a window announcement that SHRINKS the window, so data we've
    //   previously sent is now outside the window. Yes, this is allowed by TCP.
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 3,
            payload: &b"xyzxyz"[..],
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.tx_buffer.len(), 6);

    println!(
        "local_seq_no={} remote_win_len={} remote_last_seq={}",
        s.local_seq_no, s.remote_win_len, s.remote_last_seq
    );

    // More data should not get sent since it doesn't fit in the window
    s.send_slice(b"foobar").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 64 - 6,
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_receive_partially_outside_window() {
    let mut s = socket_established();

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

    // Peer decides to retransmit (perhaps because the ACK was lost)
    // and also pushed data.
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        }
    );

    s.recv(|data| {
        assert_eq!(data, b"def");
        (3, ())
    })
    .unwrap();
}

#[test]
fn test_established_receive_partially_outside_window_fin() {
    let mut s = socket_established();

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

    // Peer decides to retransmit (perhaps because the ACK was lost)
    // and also pushed data, and sent a FIN.
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            control: TcpControl::Fin,
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        }
    );

    s.recv(|data| {
        assert_eq!(data, b"def");
        (3, ())
    })
    .unwrap();

    // We should accept the FIN, because even though the last packet was partially
    // outside the receive window, there is no hole after adding its data to the assembler.
    assert_eq!(s.state, State::CloseWait);
}

#[test]
fn test_established_send_wrap() {
    let mut s = socket_established();
    let local_seq_start = TcpSeqNumber(i32::MAX - 1);
    s.local_seq_no = local_seq_start + 1;
    s.remote_last_seq = local_seq_start + 1;
    s.send_slice(b"abc").unwrap();
    recv!(s, time 1000, Ok(TcpRepr {
        seq_number: local_seq_start + 1,
        ack_number: Some(REMOTE_SEQ + 1),
        payload:    &b"abc"[..],
        ..RECV_TEMPL
    }));
}

#[test]
fn test_established_no_ack() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: None,
            ..SEND_TEMPL
        }
    );
}

#[test]
fn test_established_bad_ack() {
    let mut s = socket_established();
    // Already acknowledged data.
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(TcpSeqNumber(LOCAL_SEQ.0 - 1)),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
    // Data not yet transmitted.
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 10),
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        })
    );
    assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
}

#[test]
fn test_established_bad_seq() {
    let mut s = socket_established();
    // Data outside of receive window.
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 256,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        })
    );
    assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);

    // Challenge ACKs are rate-limited, we don't get a second one immediately.
    send!(
        s,
        time 100,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 256,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        }
    );

    // If we wait a bit, we do get a new one.
    send!(
        s,
        time 2000,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 256,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        })
    );
    assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
}

#[test]
fn test_old_data_ack_not_rate_limited() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        }
    );
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 58,
            ..RECV_TEMPL
        }]
    );
    s.recv(|data| {
        assert_eq!(data, b"abcdef");
        (6, ())
    })
    .unwrap();
    // The remote retransmits data we already acknowledged, e.g. because
    // the ACK above was lost. Each retransmission must elicit a duplicate
    // ACK, even within the challenge ACK rate limit window: withholding it
    // strands the remote in retransmission backoff.
    send!(
        s,
        time 100,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            ..RECV_TEMPL
        })
    );
    send!(
        s,
        time 200,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            ..RECV_TEMPL
        })
    );
}

#[test]
fn test_bad_seq_rst_dropped_silently() {
    let mut s = socket_established();
    // Out-of-window RSTs are silently dropped, per RFC 9293 (3.10.7.4)
    // and RFC 5961 (3.2): no challenge ACK, no state change.
    send!(
        s,
        TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1 + 256,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state, State::Established);

    // A payload doesn't make it eligible for the data segment exemption
    // from challenge ACK rate limiting either: still no reply.
    send!(
        s,
        time 100,
        TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1 + 256,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state, State::Established);
}

#[test]
fn test_bad_seq_syn_with_data_rate_limited() {
    let mut s = socket_established();
    // An out-of-window SYN carrying data must not be exempt from challenge
    // ACK rate limiting: RFC 5961 (4.2) says challenge ACKs sent in
    // response to SYNs should be throttled.
    send!(
        s,
        TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ + 1 + 256,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        })
    );

    // The second one within the rate limit window gets no reply.
    send!(
        s,
        time 100,
        TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ + 1 + 256,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state, State::Established);
}

#[test]
fn test_established_options_reduce_payload_when_local_mss_limited() {
    const EFFECTIVE_MSS: usize = 64;

    // construct socket where remote MSS is less than local MSS
    let mut s = socket_established();
    s.set_tsval_generator(Some(|| 1));
    s.remote_mss = EFFECTIVE_MSS;

    // Payload should contain 12 bytes less due to timestamp
    s.send_slice(&[0; EFFECTIVE_MSS]).unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &[0; EFFECTIVE_MSS - 12],
            timestamp: Some(TcpTimestampRepr::new(1, 0)),
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_options_reduce_payload_when_remote_mss_limited() {
    const EFFECTIVE_MSS: usize = BASE_MSS as usize;

    // construct socket where remote MSS is more than local MSS
    let mut s = socket_established_with_buffer_sizes(EFFECTIVE_MSS, 64);
    s.set_tsval_generator(Some(|| 1));
    s.remote_mss = 9999;
    s.remote_win_len = 9999;

    // Payload should contain 12 bytes less due to timestamp
    s.send_slice(&[0; EFFECTIVE_MSS]).unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &[0; EFFECTIVE_MSS - 12],
            timestamp: Some(TcpTimestampRepr::new(1, 0)),
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_tiny_mss_with_options_makes_progress() {
    // Connect with timestamps enabled to a remote advertising an absurdly
    // small MSS. Without the MIN_SND_MSS clamp, an MSS smaller than the
    // options length would result in an effective MSS of zero, sending
    // empty segments in a loop without ever making progress.
    let mut s = socket();
    s.set_tsval_generator(Some(|| 1));
    s.local_seq_no = LOCAL_SEQ;
    s.socket
        .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
        .unwrap();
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
            max_seg_size: Some(10),
            window_scale: Some(0),
            timestamp: Some(TcpTimestampRepr::new(500, 1)),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state, State::Established);
    assert_eq!(s.remote_mss, MIN_REMOTE_MSS);

    s.send_slice(&[0; 64]).unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &[0; MIN_REMOTE_MSS - 12],
            timestamp: Some(TcpTimestampRepr::new(1, 500)),
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_fin() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        }
    );
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }]
    );
    assert_eq!(s.state, State::CloseWait);
    sanity!(s, socket_close_wait());
}

#[test]
fn test_established_fin_after_missing() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1 + 6,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"123456"[..],
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        })
    );
    assert_eq!(s.state, State::Established);
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6 + 6 + 1),
            window_len: 52,
            ..RECV_TEMPL
        })
    );
    assert_eq!(s.state, State::CloseWait);
}

#[test]
fn test_established_send_fin() {
    let mut s = socket_established();
    s.send_slice(b"abcdef").unwrap();
    send!(
        s,
        TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state, State::CloseWait);
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload: &b"abcdef"[..],
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_rst() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_established_rst_no_ack() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1,
            ack_number: None,
            ..SEND_TEMPL
        }
    );
    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_established_close() {
    let mut s = socket_established();
    s.close();
    assert_eq!(s.state, State::FinWait1);
    sanity!(s, socket_fin_wait_1());
}

#[test]
fn test_established_abort() {
    let mut s = socket_established();
    s.abort();
    assert_eq!(s.state, State::Closed);
    recv!(
        s,
        [TcpRepr {
            control: TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }]
    );
}

#[test]
fn test_established_rst_bad_seq() {
    let mut s = socket_established();
    // Out-of-window RSTs are dropped silently, per RFC 9293 (3.10.7.4)
    // and RFC 5961 (3.2).
    send!(
        s,
        TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ, // Wrong seq
            ack_number: None,
            ..SEND_TEMPL
        }
    );

    assert_eq!(s.state, State::Established);

    // An in-window RST still resets the connection.
    send!(
        s,
        time 2000,
        TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1, // Correct seq
            ack_number: None,
            ..SEND_TEMPL
        }
    );

    assert_eq!(s.state, State::Closed);
}

#[test]
fn test_established_bad_seq_challenge_ack_updated() {
    let mut s = socket_established();
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ, // Wrong seq
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        })
    );

    assert_eq!(s.state, State::Established);

    // Send something to advance seq by 1
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1, // correct seq
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"a"[..],
            ..SEND_TEMPL
        }
    );

    // Send the wrong seq again, check that the challenge ack is correctly updated
    // The ack number must be updated even if we don't call dispatch on the socket
    // See https://github.com/smoltcp-rs/smoltcp/issues/338
    send!(
        s,
        time 2000,
        TcpRepr {
            seq_number: REMOTE_SEQ, // Wrong seq
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        },
        Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 2), // this has changed
            window_len: 63,
            ..RECV_TEMPL
        })
    );
}
