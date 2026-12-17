use crate::{Device, Peer, validate_endpoint};
use plumbd_core::{Context, CoreError, Result};
use std::{
    net::SocketAddr,
    sync::{OnceLock, Weak},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

/// A snapshot of one peer. Counters reflect the WireGuard protocol's byte
/// counts, including handshake traffic, independently of outer UDP delivery.
#[derive(Clone, Debug)]
pub struct WireGuardPeerInfo {
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub time_since_last_handshake: Option<Duration>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl From<&Peer> for WireGuardPeerInfo {
    fn from(peer: &Peer) -> Self {
        let (time_since_last_handshake, tx, rx, _, _) = peer.tunnel.stats();
        Self {
            public_key: peer.public_key,
            endpoint: peer.endpoint,
            time_since_last_handshake,
            tx_bytes: tx as u64,
            rx_bytes: rx as u64,
        }
    }
}

// Serialize policy changes with authenticated roaming on the same task.
pub(super) enum Input {
    Peers(oneshot::Sender<Vec<WireGuardPeerInfo>>),
    UpdateEndpoint {
        key: [u8; 32],
        endpoint: SocketAddr,
        reply: oneshot::Sender<Result<()>>,
    },
}

pub(super) struct Port {
    pub(super) admission: OnceLock<Context>,
    pub(super) input: mpsc::Sender<Input>,
}

/// A cloneable, non-owning handle. Calls fail with `Closed` before the stack
/// starts and once it stops accepting work.
#[derive(Clone)]
pub struct WireGuardControl(pub(super) Weak<Port>);

impl WireGuardControl {
    /// Get the peers in configuration order, including learned endpoints.
    pub async fn peers(&self) -> Result<Vec<WireGuardPeerInfo>> {
        self.request(Input::Peers).await
    }

    /// Set a peer's current UDP address without resetting its session.
    /// Subsequent authenticated packets can move it again.
    pub async fn update_endpoint(&self, key: [u8; 32], endpoint: SocketAddr) -> Result<()> {
        self.request(|reply| Input::UpdateEndpoint {
            key,
            endpoint,
            reply,
        })
        .await?
    }

    async fn request<T>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Input) -> Result<T> {
        let port = self.0.upgrade().ok_or(CoreError::Closed)?;
        let admission = port.admission.get().ok_or(CoreError::Closed)?;
        let permit = admission
            .run(port.input.reserve())
            .await
            .map_err(|_| CoreError::Closed)?
            .map_err(|_| CoreError::Closed)?;
        let (reply, result) = oneshot::channel();
        permit.send(make(reply));
        drop(port);
        result.await.map_err(|_| CoreError::Closed)
    }
}

impl Device {
    pub(super) fn peer_snapshots(&self) -> Vec<WireGuardPeerInfo> {
        self.peers
            .iter()
            .map(|peer| WireGuardPeerInfo::from(&*peer.lock()))
            .collect()
    }

    pub(super) fn update_endpoint(&self, key: [u8; 32], endpoint: SocketAddr) -> Result<()> {
        let &index = self
            .by_key
            .get(&key)
            .ok_or_else(|| CoreError::InvalidTarget("unknown WireGuard peer".into()))?;
        validate_endpoint(self.local, endpoint).map_err(CoreError::InvalidTarget)?;
        self.peers[index].lock().endpoint = Some(endpoint);
        Ok(())
    }
}
