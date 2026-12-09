use super::*;

#[test]
fn test_set_hop_limit() {
    let mut s = socket_syn_received();

    s.set_hop_limit(Some(0x2a));
    assert_eq!(
        s.socket.dispatch(&mut s.cx, |_, _, (ip_repr, _)| {
            assert_eq!(ip_repr.hop_limit(), 0x2a);
            Ok::<_, ()>(())
        }),
        Ok(())
    );

    // assert that user-configurable settings are kept,
    // see https://github.com/smoltcp-rs/smoltcp/issues/601.
    s.reset();
    assert_eq!(s.hop_limit(), Some(0x2a));
}

#[test]
#[should_panic(expected = "the time-to-live value of a packet must not be zero")]
fn test_set_hop_limit_zero() {
    let mut s = socket_syn_received();
    s.set_hop_limit(Some(0));
}

#[test]
fn test_doesnt_accept_wrong_port() {
    let mut s = socket_established();
    s.rx_buffer = SocketBuffer::new(vec![0; 6]);
    s.assembler = Assembler::new();

    let tcp_repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1),
        dst_port: LOCAL_PORT + 1,
        ..SEND_TEMPL
    };
    assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));

    let tcp_repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1),
        src_port: REMOTE_PORT + 1,
        ..SEND_TEMPL
    };
    assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
}

#[test]
fn test_doesnt_accept_wrong_ip() {
    let mut s = socket_established();

    let tcp_repr = TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 1),
        payload: &b"abcdef"[..],
        ..SEND_TEMPL
    };

    let ip_repr = IpReprIpvX(IpvXRepr {
        src_addr: REMOTE_ADDR,
        dst_addr: LOCAL_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    });
    assert!(s.socket.accepts(&mut s.cx, &ip_repr, &tcp_repr));

    let ip_repr_wrong_src = IpReprIpvX(IpvXRepr {
        src_addr: OTHER_ADDR,
        dst_addr: LOCAL_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    });
    assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_src, &tcp_repr));

    let ip_repr_wrong_dst = IpReprIpvX(IpvXRepr {
        src_addr: REMOTE_ADDR,
        dst_addr: OTHER_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    });
    assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_dst, &tcp_repr));
}

#[test]
fn test_established_close_on_src_ip_change() {
    let mut s = socket_established();

    // Verify socket is working normally
    s.send_slice(b"abc").unwrap();
    recv!(
        s,
        [TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"abc"[..],
            ..RECV_TEMPL
        }]
    );

    // Simulate interface IP change - remove the socket's source IP
    // and add a different one.
    let new_addrs = vec![IpCidr::new(OTHER_ADDR.into(), 24)];
    s.cx.set_ip_addrs(new_addrs);

    // The socket's source IP is no longer on the interface.
    // When dispatch() runs, it should detect this and reset the socket
    // silently (no RST sent, since that would use the invalid source IP).
    s.send_slice(b"def").unwrap();
    recv_nothing!(s);
    assert_eq!(s.state, State::Closed);
}
