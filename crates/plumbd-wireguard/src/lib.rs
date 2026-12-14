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
use plumbd_ip::{Attachable, IpCidr, IpInterface, unicast};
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
    prefixes: IpNetworkTable<usize>,
    peers: Vec<Peer>,
    local: SocketAddr,
    mtu: u16,
    receivers: Receivers,
}

// Each peer can have several live receiver indices during a rekey.
struct Receivers {
    indices: IndexTable,
    owners: HashMap<u32, usize>,
}

enum Output {
    Network(SocketAddr, Packet),
    Stack(Packet),
}

impl Receivers {
    fn network(&mut self, peer: usize, to: SocketAddr, packet: WgKind) -> Output {
        // The sender index we advertise is the receiver index on replies.
        let index = match &packet {
            WgKind::HandshakeInit(p) => Some(p.sender_idx.get()),
            WgKind::HandshakeResp(p) => Some(p.sender_idx.get()),
            _ => None,
        };
        if let Some(index) = index {
            self.owners.insert(index, peer);
        }
        Output::Network(to, packet.into())
    }

    fn prune(&mut self) {
        self.owners.retain(|idx, _| self.indices.in_use(*idx));
    }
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
        let mut by_key = HashMap::new();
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
            states.push(Peer {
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
            });
        }
        Ok(Self {
            private,
            public,
            limiter,
            by_key,
            prefixes,
            peers: states,
            local,
            mtu,
            receivers: Receivers {
                indices,
                owners: HashMap::new(),
            },
        })
    }

    fn owner(&self, ip: IpAddr) -> Option<usize> {
        self.prefixes.longest_match(ip).map(|(_, index)| *index)
    }

    fn outgoing(&mut self, packet: Packet, mut emit: impl FnMut(Output)) {
        if packet.len() > usize::from(self.mtu) {
            return;
        }
        let Ok(packet) = packet.try_into_ip() else {
            return;
        };
        let Some(index) = packet.destination().and_then(|ip| self.owner(ip)) else {
            return;
        };
        let peer = &mut self.peers[index];
        if let Some(to) = peer.endpoint
            && let Some(data) = peer
                .tunnel
                .handle_outgoing_packet(packet.into_bytes(), || self.mtu)
        {
            emit(self.receivers.network(index, to, data));
        }
    }

    fn incoming(&mut self, from: SocketAddr, packet: Packet, mut emit: impl FnMut(Output)) {
        let packet = match self.limiter.verify_packet(from, packet) {
            Ok(valid) => valid,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                emit(Output::Network(from, cookie.into()));
                return;
            }
            Err(_) => return,
        };
        let index = match &packet {
            WgKind::HandshakeInit(p) => parse_handshake_anon(&self.private, &self.public, p)
                .ok()
                .and_then(|h| self.by_key.get(&h.peer_static_public)),
            WgKind::HandshakeResp(p) => self.receivers.owners.get(&p.receiver_idx.get()),
            WgKind::CookieReply(p) => self.receivers.owners.get(&p.receiver_idx.get()),
            WgKind::Data(p) => self.receivers.owners.get(&p.header.receiver_idx.get()),
        };
        let Some(&index) = index else { return };
        let peer = &mut self.peers[index];
        match peer.tunnel.handle_incoming_packet(packet) {
            // A cookie reply cannot authenticate an endpoint change.
            TunnResult::Err(_) | TunnResult::Done => {}
            TunnResult::WriteToNetwork(response) => {
                peer.endpoint = Some(from);
                let queued = peer.tunnel.get_queued_packets(|| self.mtu);
                for packet in std::iter::once(response).chain(queued) {
                    emit(self.receivers.network(index, from, packet));
                }
            }
            TunnResult::WriteToTunnel(packet) => {
                peer.endpoint = Some(from);
                if packet.is_empty() {
                    // An authenticated keepalive can also move the endpoint.
                    return;
                }
                let Ok(ip) = packet.try_into_ipvx() else {
                    return;
                };
                let (source, packet): (IpAddr, Packet) = ip.either(
                    |v4| (v4.header.source().into(), v4.into_bytes()),
                    |v6| (v6.header.source().into(), v6.into_bytes()),
                );
                if self.owner(source) == Some(index) {
                    emit(Output::Stack(packet));
                }
            }
        }
    }

    fn tick(&mut self, mut emit: impl FnMut(Output)) {
        self.limiter.try_reset_count();
        self.receivers.prune();
        for (index, peer) in self.peers.iter_mut().enumerate() {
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
