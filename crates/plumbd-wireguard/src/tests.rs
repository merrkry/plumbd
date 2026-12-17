use super::*;
use plumbd_core::server::DatagramSocket;
use std::{
    io,
    task::{Context, Poll},
};
use tokio::io::ReadBuf;

fn endpoint(id: u8) -> SocketAddr {
    ([127, 0, 0, id], 10000).into()
}

fn peer(id: u8, allowed: &[&str]) -> WireGuardPeer {
    WireGuardPeer {
        public_key: PublicKey::from(&StaticSecret::from([id; 32])).to_bytes(),
        preshared_key: Some([9; 32]),
        allowed_ips: allowed
            .iter()
            .map(|prefix| {
                let (ip, len) = prefix.split_once('/').unwrap();
                IpCidr::new(ip.parse::<IpAddr>().unwrap().into(), len.parse().unwrap())
            })
            .collect(),
        endpoint: Some(endpoint(id)),
        persistent_keepalive_secs: None,
    }
}

fn device(id: u8, peers: Vec<WireGuardPeer>) -> Device {
    Device::new([id; 32], peers, endpoint(id), 1420).unwrap()
}

#[test]
fn allowed_ips_use_the_longest_matching_prefix() {
    // Exercise both the inline list and the radix table with the same
    // overlapping IPv4 and IPv6 routes.
    for extra in [0, 32] {
        let mut broad = peer(2, &["10.0.0.0/8", "fd00::/8"]);
        for id in 0..extra {
            broad
                .allowed_ips
                .push(IpCidr::new(IpAddr::from([198, 51, 100, id]).into(), 32));
        }
        let device = device(1, vec![broad, peer(3, &["10.0.0.1/32", "fd00::1/128"])]);
        for (ip, owner) in [
            ("10.0.0.2", Some(0)),
            ("10.0.0.1", Some(1)),
            ("192.0.2.1", None),
            ("fd00::2", Some(0)),
            ("fd00::1", Some(1)),
            ("2001:db8::1", None),
        ] {
            assert_eq!(device.owner(ip.parse().unwrap()), owner);
        }
    }
}

fn ipv4(src: u8, dst: u8) -> Vec<u8> {
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[3] = 20;
    packet[8] = 64;
    packet[12..].copy_from_slice(&[10, 0, 0, src, 10, 0, 0, dst]);
    fill_checksum(&mut packet);
    packet
}

fn fill_checksum(packet: &mut [u8]) {
    let checksum = gotatun_packet::checksum_ipv4_with_skip(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

#[tokio::test]
async fn an_idle_interface_answers_a_handshake_without_ip_output() {
    use tokio::{net::UdpSocket, time};

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    let socket: Arc<dyn DatagramSocket> = Arc::new(socket);
    let transport = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = WireGuardConfig {
        name: "wg".into(),
        private_key: [1; 32],
        mtu: 1420,
        peers: vec![peer(2, &["10.0.0.2/32"])],
    };
    let (interface, control) = bind(config, local, move |_| Ok(socket))
        .unwrap()
        .into_parts();
    let stack = plumbd_ip::IpStack::new(vec![interface]).unwrap();
    let (admission, drain) = plumbd_core::Context::root();
    let (work, _cancel) = plumbd_core::Context::root();
    let run = tokio::spawn(stack.start(admission, work).unwrap());
    assert_eq!(
        control.peers().await.unwrap()[0].endpoint,
        Some(endpoint(2))
    );

    let mut client = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    let initiation = client.send(&ipv4(2, 1)).single(endpoint(1));
    transport.send_to(&initiation, local).await.unwrap();
    let mut response = [0; 256];
    let (len, from) = time::timeout(
        time::Duration::from_secs(5),
        transport.recv_from(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(from, local);
    // The authenticated response releases the keepalive and the waiting IP packet.
    assert_eq!(client.recv(from, &response[..len]).network.len(), 2);
    assert_eq!(
        control.peers().await.unwrap()[0].endpoint,
        Some(transport.local_addr().unwrap())
    );
    drain.cancel();
    run.await.unwrap().unwrap();
    assert!(matches!(
        control.peers().await,
        Err(plumbd_core::CoreError::Closed)
    ));
}

#[tokio::test]
async fn drain_waits_for_a_blocked_send_and_continues_after_a_peer_error() {
    use std::{sync::Mutex, task::ready};
    use tokio::sync::{Notify, mpsc, oneshot};

    struct Outer {
        started: Notify,
        release: Mutex<oneshot::Receiver<()>>,
        inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
        received: Notify,
        attempts: Mutex<Vec<SocketAddr>>,
    }

    impl DatagramSocket for Outer {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(endpoint(1))
        }

        fn poll_recv_from(
            &self,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<SocketAddr>> {
            let packet = ready!(self.inbound.lock().unwrap().poll_recv(cx)).unwrap();
            buf.put_slice(&packet);
            self.received.notify_one();
            Poll::Ready(Ok(endpoint(99)))
        }

        fn try_send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
            let mut attempts = self.attempts.lock().unwrap();
            let retry = attempts.last() == Some(&peer);
            attempts.push(peer);
            if peer == endpoint(3) {
                Err(io::ErrorKind::PermissionDenied.into())
            } else if peer == endpoint(4) && !retry {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(bytes.len())
            }
        }

        fn poll_send_to(
            &self,
            cx: &mut Context<'_>,
            bytes: &[u8],
            peer: SocketAddr,
        ) -> Poll<io::Result<usize>> {
            if peer == endpoint(3) {
                self.started.notify_one();
                let mut release = self.release.lock().unwrap();
                ready!(std::pin::Pin::new(&mut *release).poll(cx)).unwrap();
            }
            Poll::Ready(self.try_send_to(bytes, peer))
        }
    }

    let peers = 2..34;
    let config = WireGuardConfig {
        name: "wg".into(),
        private_key: [1; 32],
        mtu: 1420,
        peers: peers
            .clone()
            .map(|id| peer(id, &[&format!("10.0.0.{id}/32")]))
            .collect(),
    };
    let (release, wait) = oneshot::channel();
    let (inbound, receive) = mpsc::channel(1);
    let socket = Arc::new(Outer {
        started: Notify::new(),
        release: Mutex::new(wait),
        inbound: Mutex::new(receive),
        received: Notify::new(),
        attempts: Mutex::default(),
    });
    let transport: Arc<dyn DatagramSocket> = socket.clone();
    let (interface, control) = bind(config, endpoint(1), move |_| Ok(transport))
        .unwrap()
        .into_parts();
    let inner = |id| SocketAddr::from(([10, 0, 0, id], 5123));
    let mut routes = plumbd_ip::Routing::default();
    routes
        .add_address(interface.id(), IpCidr::new(inner(1).ip().into(), 24))
        .unwrap();
    let stack = plumbd_ip::IpStack::new(vec![interface]).unwrap();
    stack.router().apply(&routes).unwrap();
    let tx = stack.sockets().bind_udp(inner(1)).unwrap();
    let (admission, drain) = plumbd_core::Context::root();
    let (work, _cancel) = plumbd_core::Context::root();
    let mut run = tokio::spawn(stack.start(admission, work).unwrap());
    for dst in peers.clone() {
        tx.send_to(b"ping", inner(dst)).await.unwrap();
    }
    tokio::select! {
        _ = socket.started.notified() => {}
        result = &mut run => panic!("stack exited before the blocked send: {result:?}"),
    }
    // Both authenticated roaming and control must progress while TX is blocked.
    let mut client = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    let initiation = client.send(&ipv4(2, 1)).single(endpoint(1));
    inbound.send(initiation).await.unwrap();
    socket.received.notified().await;
    let snapshot = control.peers().await.unwrap();
    assert_eq!(snapshot.len(), peers.len());
    assert_eq!(snapshot[0].endpoint, Some(endpoint(99)));
    let port = control.0.upgrade().unwrap();
    drop(tx);
    drain.cancel();
    // Wait until IP ingress really stopped before unblocking the UDP writer.
    tokio::select! {
        _ = port.input.closed() => {}
        result = &mut run => panic!("stack did not drain pending writes: {result:?}"),
    }
    release.send(()).unwrap();
    run.await.unwrap().unwrap();
    let mut attempts = socket.attempts.lock().unwrap();
    assert!(attempts.contains(&endpoint(99)));
    attempts.retain(|peer| *peer != endpoint(99));
    let mut expected = peers.map(endpoint).collect::<Vec<_>>();
    expected.insert(2, endpoint(4));
    assert_eq!(*attempts, expected);
}

fn ipv6(src: u8, dst: u8) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x60;
    packet[6] = 59; // No Next Header
    packet[7] = 64;
    packet[8] = 0xfd;
    packet[23] = src;
    packet[24] = 0xfd;
    packet[39] = dst;
    packet
}

#[derive(Default, Debug)]
struct OutputLog {
    network: Vec<(SocketAddr, Vec<u8>)>,
    local: Vec<Vec<u8>>,
}

impl OutputLog {
    fn record(&mut self, (peer, packet): Datagram) {
        self.network.push((peer, packet.to_vec()));
    }

    fn single(self, expected: SocketAddr) -> Vec<u8> {
        assert!(self.local.is_empty());
        let [(to, datagram)] = self.network.try_into().unwrap();
        assert_eq!(to, expected);
        datagram
    }

    fn assert_empty(&self) {
        assert!(self.local.is_empty());
        assert!(self.network.is_empty());
    }
}

impl Device {
    fn send(&mut self, packet: &[u8]) -> OutputLog {
        let mut log = OutputLog::default();
        let mut out = vec![];
        self.outgoing(
            std::iter::once(Packet::copy_from(packet)),
            &mut vec![],
            &mut out,
        );
        for packet in out {
            log.record(packet);
        }
        log
    }

    fn recv(&mut self, from: SocketAddr, packet: &[u8]) -> OutputLog {
        let mut log = OutputLog::default();
        let mut local = vec![];
        self.incoming(
            std::iter::once((from, Packet::copy_from(packet))),
            &mut ReceiveBatch::default(),
            |out| log.record(out),
            &mut local,
        );
        log.local = local
            .iter()
            .map(|frame| frame.as_slice().to_vec())
            .collect();
        log
    }
}

fn handshake(client: &mut Device, id: u8, server: &mut Device) {
    let inner = ipv4(id, 1);
    let initial = client.send(&inner).single(endpoint(1));
    let response = server.recv(endpoint(id), &initial).single(endpoint(id));
    let accepted = client.recv(endpoint(1), &response);
    assert_eq!(accepted.network.len(), 2);
    let mut delivered = Vec::new();
    for (to, datagram) in accepted.network {
        assert_eq!(to, endpoint(1));
        delivered.extend(server.recv(endpoint(id), &datagram).local);
    }
    assert_eq!(delivered, [inner]);
}

#[test]
fn batches_keep_peer_order_and_check_each_decrypted_source() {
    let mut hub = device(
        1,
        vec![peer(2, &["10.0.0.2/32"]), peer(3, &["10.0.0.3/32"])],
    );
    let mut a = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    let mut b = device(3, vec![peer(1, &["10.0.0.1/32"])]);
    handshake(&mut a, 2, &mut hub);
    handshake(&mut b, 3, &mut hub);

    let ids = (0..20).map(|_| 2).chain([3, 2, 3]);
    let mut expected = Vec::new();
    let mut wire = Vec::new();
    for (n, id) in ids.clone().enumerate() {
        let client = if id == 2 { &mut a } else { &mut b };
        let mut ip = ipv4(id, 1);
        ip[5] = n as u8;
        fill_checksum(&mut ip);
        let packet = client.send(&ip).single(endpoint(1));
        wire.push((endpoint(id), Packet::copy_from(packet.as_slice())));
        expected.push(ip);
        if n == 4 {
            // A replay, an authenticated but foreign source, and malformed
            // input must not discard the remainder of the receive batch.
            wire.push((endpoint(id), Packet::copy_from(packet.as_slice())));
            let foreign = client.send(&ipv4(3, 1)).single(endpoint(1));
            wire.push((endpoint(id), Packet::copy_from(foreign.as_slice())));
            let mut corrupt = ipv4(id, 1);
            corrupt[10] ^= 1;
            let invalid = client.send(&corrupt).single(endpoint(1));
            wire.push((endpoint(id), Packet::copy_from(invalid.as_slice())));
            wire.push((endpoint(id), Packet::copy_from(&[0_u8; 3][..])));
        }
    }
    let mut received = vec![];
    hub.incoming(
        wire.into_iter(),
        &mut ReceiveBatch::default(),
        |_| panic!("unexpected reply"),
        &mut received,
    );
    assert_eq!(received.len(), expected.len());
    for (frame, expected) in received.iter().zip(expected) {
        assert!(frame.allocation_size >= expected.len() + 32);
        assert_eq!(frame.ip.as_ref().unwrap().packet_len(), expected.len());
        assert_eq!(frame.as_slice(), expected);
    }
    let mut replies = vec![];
    hub.outgoing(
        ids.clone()
            .map(|id| Packet::copy_from(ipv4(1, id).as_slice())),
        &mut vec![],
        &mut replies,
    );
    assert!(replies.iter().map(|(to, _)| *to).eq(ids.map(endpoint)));
}

#[test]
fn transport_padding_hides_partial_blocks_without_exceeding_the_mtu() {
    let mut hub = device(1, vec![peer(2, &["10.0.0.2/32"])]);
    let mut client = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    handshake(&mut client, 2, &mut hub);
    for (len, padded) in [(20_u16, 32), (32, 32), (1409, 1420), (1420, 1420)] {
        let mut inner = ipv4(2, 1);
        inner.resize(usize::from(len), 1);
        inner[2..4].copy_from_slice(&len.to_be_bytes());
        fill_checksum(&mut inner);
        let datagram = client.send(&inner).single(endpoint(1));
        assert_eq!(datagram.len(), 32 + padded);
        assert_eq!(hub.recv(endpoint(2), &datagram).local, [inner]);
    }
}

#[test]
fn receiver_indices_follow_overlapping_key_sessions() {
    let mut hub = device(1, vec![peer(2, &["10.0.0.2/32"])]);
    let mut client = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    handshake(&mut client, 2, &mut hub);
    let inner = ipv4(2, 1);
    let delayed = client.send(&inner).single(endpoint(1));

    // The client has forgotten the old session, but one packet is in flight.
    client.peers[0].lock().tunnel.reset();
    handshake(&mut client, 2, &mut hub);
    hub.receivers.prune();
    assert_eq!(
        hub.recv(endpoint(2), &delayed).local,
        std::slice::from_ref(&inner)
    );
    hub.recv(endpoint(2), &delayed).assert_empty();
    let fresh = client.send(&inner).single(endpoint(1));
    assert_eq!(hub.recv(endpoint(2), &fresh).local, [inner]);

    hub.peers[0].lock().tunnel.reset();
    hub.receivers.prune();
    assert!(hub.receivers.owners.lock().is_empty());
}

#[test]
fn shared_socket_uses_the_most_specific_prefix_in_both_directions() {
    let mut first = peer(2, &["10.0.0.0/8", "fd00::/8"]);
    first.endpoint = None;
    let mut hub = device(1, vec![first, peer(3, &["10.0.0.3/32", "fd00::3/128"])]);
    let mut a = device(2, vec![peer(1, &["0.0.0.0/0", "::/0"])]);
    let mut b = device(3, vec![peer(1, &["0.0.0.0/0", "::/0"])]);
    hub.send(&ipv4(1, 2)).assert_empty();
    handshake(&mut a, 2, &mut hub);
    handshake(&mut b, 3, &mut hub);
    for ip in [ipv4, ipv6] {
        let from_b = ip(3, 1);
        let wrong_peer = a.send(&from_b).single(endpoint(1));
        hub.recv(endpoint(2), &wrong_peer).assert_empty();
        let correct = b.send(&from_b).single(endpoint(1));
        assert_eq!(hub.recv(endpoint(3), &correct).local, [from_b]);
        let to_b = ip(1, 3);
        let reply = hub.send(&to_b).single(endpoint(3));
        assert_eq!(b.recv(endpoint(1), &reply).local, [to_b]);
        let to_a = ip(1, 2);
        let reply = hub.send(&to_a).single(endpoint(2));
        assert_eq!(a.recv(endpoint(1), &reply).local, [to_a]);
    }
    hub.send(&[0; 20]).assert_empty();
}

#[test]
fn endpoint_updates_preserve_the_session_and_allow_further_roaming() {
    let mut hub = device(1, vec![peer(2, &["10.0.0.2/32"])]);
    let mut remote = peer(1, &["10.0.0.1/32"]);
    remote.endpoint = None;
    let key = remote.public_key;
    let mut client = device(2, vec![remote]);

    client.send(&ipv4(2, 1)).assert_empty();
    client.update_endpoint(key, endpoint(1)).unwrap();
    // The handshake delivers only the packet that triggered it.
    handshake(&mut client, 2, &mut hub);

    client.update_endpoint(key, endpoint(3)).unwrap();
    let request = ipv4(2, 1);
    let data = client.send(&request).single(endpoint(3));
    assert_eq!(hub.recv(endpoint(2), &data).local, [request]);

    let reply = ipv4(1, 2);
    let data = hub.send(&reply).single(endpoint(2));
    assert_eq!(client.recv(endpoint(1), &data).local, [reply]);
    client.send(&ipv4(2, 1)).single(endpoint(1));
}

#[test]
fn only_fresh_authenticated_packets_can_move_the_endpoint() {
    let mut hub = device(1, vec![peer(2, &["10.0.0.2/32"])]);
    let mut a = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    handshake(&mut a, 2, &mut hub);
    let inner = ipv4(2, 1);
    let data = a.send(&inner).single(endpoint(1));
    let mut damaged = data.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for invalid in [&[][..], &damaged] {
        hub.recv(endpoint(4), invalid).assert_empty();
    }
    hub.send(&ipv4(1, 2)).single(endpoint(2));
    assert_eq!(hub.recv(endpoint(4), &data).local, [inner]);
    hub.recv(endpoint(2), &data).assert_empty();
    hub.send(&ipv4(1, 2)).single(endpoint(4));
}

#[test]
fn unknown_handshakes_and_cookie_challenges_do_not_move_a_peer() {
    let mut hub = device(1, vec![peer(2, &["10.0.0.2/32"])]);
    let mut unknown = device(3, vec![peer(1, &["10.0.0.1/32"])]);
    let init = unknown.send(&ipv4(3, 1)).single(endpoint(1));
    hub.recv(endpoint(3), &init).assert_empty();
    let mut a = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    let init = a.send(&ipv4(2, 1)).single(endpoint(1));
    hub.limiter = Arc::new(RateLimiter::new(&hub.public, 0));
    let cookie = hub.recv(endpoint(4), &init).single(endpoint(4));
    assert!(matches!(
        Packet::copy_from(cookie.as_slice()).try_into_wg(),
        Ok(WgKind::CookieReply(_))
    ));
    assert_eq!(hub.peers[0].lock().endpoint, Some(endpoint(2)));
    a.recv(endpoint(5), &cookie).assert_empty();
    assert_eq!(a.peers[0].lock().endpoint, Some(endpoint(1)));
}

#[test]
fn rejects_ambiguous_networks_and_invalid_peer_configuration() {
    let invalid = |peers| assert!(Device::new([1; 32], peers, endpoint(1), 1420).is_err());
    invalid(vec![peer(2, &["10.0.0.1/24"]), peer(3, &["10.0.0.0/24"])]);
    invalid(vec![peer(2, &[]), peer(2, &[])]);
    invalid(vec![peer(1, &[])]);
    invalid(vec![WireGuardPeer {
        public_key: [0; 32],
        ..peer(2, &[])
    }]);
    invalid(vec![WireGuardPeer {
        endpoint: Some("[::1]:1000".parse().unwrap()),
        ..peer(2, &[])
    }]);
    invalid(vec![WireGuardPeer {
        endpoint: Some("127.0.0.1:0".parse().unwrap()),
        ..peer(2, &[])
    }]);
}
