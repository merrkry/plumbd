//! WireGuard over one addressed UDP socket. The IP stack routes to the
//! interface, then AllowedIPs selects a peer within that interface.

mod control;
mod io;
pub use control::{WireGuardControl, WireGuardPeerInfo};
pub use io::bind;

use gotatun_noise::{
    Tunn, TunnResult, handshake::parse_handshake_anon, index_table::IndexTable,
    rate_limiter::RateLimiter,
};
use gotatun_packet::{Packet, WgKind};
use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;
use parking_lot::Mutex;
use plumbd_core::pool::PacketBuffer;
use plumbd_ip::{Attachable, IpCidr, IpInterface, IpMeta, PacketData, Received, unicast};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
    sync::Arc,
};
use x25519_dalek::{PublicKey, StaticSecret};

/// Raw keys are the 32 bytes before base64 encoding.
pub struct WireGuardConfig {
    pub name: String,
    pub mtu: u16,
    pub private_key: [u8; 32],
    pub peers: Vec<WireGuardPeer>,
}

pub struct WireGuardPeer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    /// Both the destinations owned by this peer and the sources it may send.
    pub allowed_ips: Vec<IpCidr>,
    /// Initial UDP address. A passive peer can learn this from its first handshake.
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive_secs: Option<NonZeroU16>,
}

/// An interface with a reserved UDP socket. Attach this value directly to
/// retain peer controls, or convert it to an `IpInterface` for packet I/O alone.
pub struct WireGuard {
    interface: IpInterface,
    control: WireGuardControl,
}

impl Attachable for WireGuard {
    type Control = WireGuardControl;

    fn into_parts(self) -> (IpInterface, WireGuardControl) {
        (self.interface, self.control)
    }
}

impl From<WireGuard> for IpInterface {
    fn from(device: WireGuard) -> Self {
        device.interface
    }
}

fn validate_endpoint(local: SocketAddr, addr: SocketAddr) -> Result<(), String> {
    if local.is_ipv4() != addr.is_ipv4() || addr.port() == 0 || !unicast(addr.ip().into()) {
        return Err(format!(
            "invalid WireGuard endpoint {addr} for socket {local}"
        ));
    }
    Ok(())
}

struct Peer {
    public_key: [u8; 32],
    tunnel: Tunn,
    endpoint: Option<SocketAddr>,
}

struct Device {
    private: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    by_key: HashMap<[u8; 32], usize>,
    prefixes: AllowedIps,
    peers: Vec<Mutex<Peer>>,
    local: SocketAddr,
    mtu: u16,
    receivers: Receivers,
}

// A short prefix list fits in a few cache lines. Keep the radix table
// for larger configurations, and use the same longest-match rule in both.
enum AllowedIps {
    Small(Vec<(IpNetwork, usize)>),
    Table(Box<IpNetworkTable<usize>>),
}

impl From<IpNetworkTable<usize>> for AllowedIps {
    fn from(table: IpNetworkTable<usize>) -> Self {
        let (v4, v6) = table.len();
        if v4 + v6 > 16 {
            return Self::Table(Box::new(table));
        }
        let mut entries: Vec<_> = table.iter().map(|(net, &peer)| (net, peer)).collect();
        entries.sort_unstable_by_key(|(net, _)| std::cmp::Reverse(net.netmask()));
        Self::Small(entries)
    }
}

// Each peer can have several live receiver indices during a rekey.
struct Receivers {
    indices: IndexTable,
    owners: Mutex<HashMap<u32, usize>>,
}

type Datagram = (SocketAddr, Packet);

impl Receivers {
    fn lookup(&self, index: u32) -> Option<usize> {
        self.owners.lock().get(&index).copied()
    }

    fn network(&self, peer: usize, to: SocketAddr, packet: WgKind) -> Datagram {
        // The sender index we advertise is the receiver index on replies.
        let index = match &packet {
            WgKind::HandshakeInit(p) => Some(p.sender_idx.get()),
            WgKind::HandshakeResp(p) => Some(p.sender_idx.get()),
            _ => None,
        };
        if let Some(index) = index {
            self.owners.lock().insert(index, peer);
        }
        (to, packet.into())
    }

    fn prune(&self) {
        self.owners
            .lock()
            .retain(|idx, _| self.indices.in_use(*idx));
    }
}

struct Encrypted {
    from: SocketAddr,
    allocation: usize,
    kind: WgKind,
}

#[derive(Default)]
struct ReceiveBatch {
    pending: Vec<(usize, Encrypted)>,
    decrypted: Vec<(usize, usize, Packet)>,
}

impl Device {
    fn new(
        private_key: [u8; 32],
        peers: Vec<WireGuardPeer>,
        local: SocketAddr,
        mtu: u16,
    ) -> Result<Self, String> {
        // Reserve a 16-byte transport header and a 16-byte authentication tag
        // within the maximum IPv4 UDP payload.
        if !(1280..=65507 - 32).contains(&mtu) {
            return Err("invalid WireGuard MTU".into());
        }
        if private_key == [0; 32] {
            return Err("missing WireGuard private key".into());
        }
        let indices = IndexTable::from_os_rng();
        let private = StaticSecret::from(private_key);
        let public = PublicKey::from(&private);
        let limiter = Arc::new(RateLimiter::new(&public, 100));
        let mut prefixes = IpNetworkTable::new();
        let mut by_key = HashMap::with_capacity(peers.len());
        let mut states = Vec::with_capacity(peers.len());
        for (index, peer) in peers.into_iter().enumerate() {
            let key = PublicKey::from(peer.public_key);
            if key == public || !private.diffie_hellman(&key).was_contributory() {
                return Err("invalid WireGuard peer public key".into());
            }
            if by_key.insert(peer.public_key, index).is_some() {
                return Err("duplicate WireGuard peer public key".into());
            }
            if let Some(addr) = peer.endpoint {
                validate_endpoint(local, addr)?;
            }
            for prefix in peer.allowed_ips {
                let network =
                    IpNetwork::new_truncate(IpAddr::from(prefix.address()), prefix.prefix_len())
                        .map_err(|err| err.to_string())?;
                if prefixes.insert(network, index).is_some() {
                    return Err(format!("duplicate WireGuard AllowedIPs prefix {network}"));
                }
            }
            states.push(Mutex::new(Peer {
                public_key: peer.public_key,
                endpoint: peer.endpoint,
                tunnel: Tunn::new(
                    private.clone(),
                    key,
                    peer.preshared_key.map(Into::into),
                    peer.persistent_keepalive_secs.map(NonZeroU16::get),
                    indices.clone(),
                    limiter.clone(),
                ),
            }));
        }
        Ok(Self {
            private,
            public,
            limiter,
            by_key,
            prefixes: prefixes.into(),
            peers: states,
            local,
            mtu,
            receivers: Receivers {
                indices,
                owners: Mutex::default(),
            },
        })
    }

    fn owner(&self, ip: IpAddr) -> Option<usize> {
        match &self.prefixes {
            AllowedIps::Small(entries) => entries
                .iter()
                .find(|(net, _)| net.contains(ip))
                .map(|&(_, peer)| peer),
            AllowedIps::Table(table) => table.longest_match(ip).map(|(_, &peer)| peer),
        }
    }

    // Process adjacent packets in order. Only GotaTun and the peer's
    // endpoint need serialization. Limit each turn to let RX and TX alternate.
    fn process<T>(
        &self,
        packets: &mut Vec<(usize, T)>,
        mut handle: impl FnMut(usize, &mut Peer, T),
    ) {
        let mut packets = packets.drain(..).peekable();
        while let Some(&(index, _)) = packets.peek() {
            let mut peer = self.peers[index].lock();
            for _ in 0..16 {
                let Some((_, packet)) = packets.next_if(|(i, _)| *i == index) else {
                    break;
                };
                handle(index, &mut peer, packet);
            }
        }
    }

    fn outgoing(
        &self,
        packets: impl Iterator<Item = Packet>,
        pending: &mut Vec<(usize, Packet)>,
        out: &mut Vec<Datagram>,
    ) {
        debug_assert!(pending.is_empty());
        pending.extend(packets.filter_map(|packet| {
            if packet.len() > usize::from(self.mtu) {
                return None;
            }
            let packet = packet.try_into_ip().ok()?;
            let index = self.owner(packet.destination()?)?;
            Some((index, packet.into_bytes()))
        }));
        self.process(pending, |index, peer, packet| {
            if let Some(to) = peer.endpoint
                && let Some(data) = peer.tunnel.handle_outgoing_packet(packet, || self.mtu)
            {
                out.push(self.receivers.network(index, to, data));
            }
        });
    }

    fn incoming(
        &self,
        datagrams: impl Iterator<Item = Datagram>,
        batch: &mut ReceiveBatch,
        mut reply: impl FnMut(Datagram),
        out: &mut Vec<Received>,
    ) {
        debug_assert!(batch.pending.is_empty() && batch.decrypted.is_empty());
        // Session indices can be reused after a rekey. Only cache a lookup
        // during classification, before this batch changes any peer state.
        let mut last = None;
        for (from, mut packet) in datagrams {
            // Decryption advances past the transport header. Charge the
            // original allocation, including the bytes before the IP packet.
            let allocation = packet.buf_mut().capacity();
            let kind = match self.limiter.verify_packet(from, packet) {
                Ok(valid) => valid,
                Err(TunnResult::WriteToNetwork(cookie)) => {
                    reply((from, cookie.into()));
                    continue;
                }
                Err(_) => continue,
            };
            let index = match &kind {
                WgKind::HandshakeInit(p) => parse_handshake_anon(&self.private, &self.public, p)
                    .ok()
                    .and_then(|h| self.by_key.get(&h.peer_static_public).copied()),
                WgKind::HandshakeResp(p) => self.receivers.lookup(p.receiver_idx.get()),
                WgKind::CookieReply(p) => self.receivers.lookup(p.receiver_idx.get()),
                WgKind::Data(p) => {
                    let receiver = p.header.receiver_idx.get();
                    if let Some((id, peer)) = last
                        && id == receiver
                    {
                        Some(peer)
                    } else {
                        let owner = self.receivers.lookup(receiver);
                        last = owner.map(|peer| (receiver, peer));
                        owner
                    }
                }
            };
            if let Some(index) = index {
                batch.pending.push((
                    index,
                    Encrypted {
                        from,
                        allocation,
                        kind,
                    },
                ));
            }
        }

        self.process(&mut batch.pending, |index, peer, packet| {
            let from = packet.from;
            match peer.tunnel.handle_incoming_packet(packet.kind) {
                // Cookies do not authenticate an endpoint change.
                TunnResult::Err(_) | TunnResult::Done => {}
                TunnResult::WriteToNetwork(response) => {
                    peer.endpoint = Some(from);
                    let queued = peer.tunnel.get_queued_packets(|| self.mtu);
                    for packet in std::iter::once(response).chain(queued) {
                        reply(self.receivers.network(index, from, packet));
                    }
                }
                TunnResult::WriteToTunnel(inner) => {
                    // Authenticated keepalives may also move the endpoint.
                    peer.endpoint = Some(from);
                    if !inner.is_empty() {
                        batch.decrypted.push((index, packet.allocation, inner));
                    }
                }
            }
        });

        for (index, allocation, mut packet) in batch.decrypted.drain(..) {
            let mut data = PacketBuffer::new(std::mem::take(packet.buf_mut()), allocation);
            // Use the same validated header for AllowedIPs, padding and routing.
            let Some(ip) = IpMeta::parse(&data) else {
                continue;
            };
            if self.owner(ip.source()) == Some(index) {
                data.truncate(ip.packet_len());
                let mut frame = Received::from_data(PacketData::Mutable(data), allocation);
                frame.ip = Some(ip);
                out.push(frame);
            }
        }
    }

    fn tick(&self, mut emit: impl FnMut(Datagram)) {
        self.limiter.try_reset_count();
        self.receivers.prune();
        for (index, peer) in self.peers.iter().enumerate() {
            let mut peer = peer.lock();
            if let Some(to) = peer.endpoint
                && let Ok(Some(packet)) = peer.tunnel.update_timers()
            {
                emit(self.receivers.network(index, to, packet));
            }
        }
    }
}

#[cfg(test)]
mod tests;
