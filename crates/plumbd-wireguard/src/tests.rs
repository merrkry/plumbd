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

fn ipv4(src: u8, dst: u8) -> Vec<u8> {
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[3] = 20;
    packet[12..].copy_from_slice(&[10, 0, 0, src, 10, 0, 0, dst]);
    packet
}

#[tokio::test]
async fn drain_waits_for_a_blocked_send_and_continues_after_a_peer_error() {
    use std::{future::poll_fn, sync::Mutex, task::ready};
    use tokio::sync::{Notify, oneshot};

    struct Outer {
        started: Notify,
        release: Mutex<oneshot::Receiver<()>>,
        attempts: Mutex<Vec<SocketAddr>>,
    }

    impl DatagramSocket for Outer {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(endpoint(1))
        }

        fn poll_recv_from(
            &self,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<SocketAddr>> {
            Poll::Pending
        }

        fn try_send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
            self.attempts.lock().unwrap().push(peer);
            if peer == endpoint(2) {
                Err(io::ErrorKind::PermissionDenied.into())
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
            if peer == endpoint(2) {
                self.started.notify_one();
                let mut release = self.release.lock().unwrap();
                ready!(std::pin::Pin::new(&mut *release).poll(cx)).unwrap();
            }
            Poll::Ready(self.try_send_to(bytes, peer))
        }
    }

    let peers = 2..34;
    let hub = device(
        1,
        peers
            .clone()
            .map(|id| peer(id, &[&format!("10.0.0.{id}/32")]))
            .collect(),
    );
    let (release, wait) = oneshot::channel();
    let socket = Outer {
        started: Notify::new(),
        release: Mutex::new(wait),
        attempts: Mutex::default(),
    };
    let ((mut rx, tx), link) = plumbd_ip::memory::pair(peers.len());
    for dst in peers.clone() {
        tx.send(ipv4(1, dst).into()).await.unwrap();
    }
    let (work, _cancel) = plumbd_core::Context::root();
    let (input, incoming) = tokio::sync::mpsc::channel(1);
    let mut run = std::pin::pin!(hub.run(&work, &socket, link, &input, incoming));
    tokio::select! {
        _ = socket.started.notified() => {}
        result = &mut run => panic!("driver exited before the first send: {result:?}"),
    }
    // Close IP output while the first UDP write is still pending.
    drop(tx);
    assert!(rx.recv().await.is_none());
    poll_fn(|cx| {
        assert!(run.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    release.send(()).unwrap();
    run.await.unwrap();
    assert_eq!(
        *socket.attempts.lock().unwrap(),
        peers.map(endpoint).collect::<Vec<_>>()
    );
}

fn ipv6(src: u8, dst: u8) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x60;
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
    fn record(&mut self, out: Output) {
        match out {
            Output::Network(to, packet) => self.network.push((to, packet.to_vec())),
            Output::Stack(packet) => self.local.push(packet.to_vec()),
        }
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
        self.outgoing(Packet::copy_from(packet), |out| log.record(out));
        log
    }

    fn recv(&mut self, from: SocketAddr, packet: &[u8]) -> OutputLog {
        let mut log = OutputLog::default();
        self.incoming(from, Packet::copy_from(packet), |out| log.record(out));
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
fn transport_padding_hides_partial_blocks_without_exceeding_the_mtu() {
    let mut hub = device(1, vec![peer(2, &["10.0.0.2/32"])]);
    let mut client = device(2, vec![peer(1, &["10.0.0.1/32"])]);
    handshake(&mut client, 2, &mut hub);
    for (len, padded) in [(20_u16, 32), (32, 32), (1409, 1420), (1420, 1420)] {
        let mut inner = ipv4(2, 1);
        inner.resize(usize::from(len), 1);
        inner[2..4].copy_from_slice(&len.to_be_bytes());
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
    client.peers[0].tunnel.reset();
    handshake(&mut client, 2, &mut hub);
    hub.receivers.prune();
    assert_eq!(
        hub.recv(endpoint(2), &delayed).local,
        std::slice::from_ref(&inner)
    );
    hub.recv(endpoint(2), &delayed).assert_empty();
    let fresh = client.send(&inner).single(endpoint(1));
    assert_eq!(hub.recv(endpoint(2), &fresh).local, [inner]);

    hub.peers[0].tunnel.reset();
    hub.receivers.prune();
    assert!(hub.receivers.owners.is_empty());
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
    assert_eq!(hub.peers[0].endpoint, Some(endpoint(2)));
    a.recv(endpoint(5), &cookie).assert_empty();
    assert_eq!(a.peers[0].endpoint, Some(endpoint(1)));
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
