//! A device crosses WIT as one owned resource until attachment. Only the
//! packet interface moves into the stack, so the control can travel separately.
use crate::{PolicyState, bindings::types};
#[cfg(feature = "wireguard")]
use crate::{
    bindings::{map_engine_error, prefix_from_wit},
    host_engine::core_error,
};
#[cfg(feature = "wireguard")]
use plumbd_engine::{Attachable, WireGuardConfig, WireGuardPeer};
use plumbd_engine::{Engine, IpInterface, UdpSocket};
use wasmtime::component::{Accessor, HasSelf, Resource};

type Result<T> = std::result::Result<T, types::EngineError>;

pub struct WireGuard {
    pub(crate) link: IpInterface,
    pub(crate) control: WireGuardControl,
}

#[cfg(feature = "wireguard")]
pub use plumbd_engine::WireGuardControl;

// Keep the same component interface on hosts built without WireGuard.
#[cfg(not(feature = "wireguard"))]
#[derive(Clone)]
pub struct WireGuardControl;

#[cfg(not(feature = "wireguard"))]
fn disabled() -> types::EngineError {
    types::EngineError::Other("WireGuard requires the `wireguard` feature".into())
}

#[cfg(feature = "wireguard")]
fn key(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|_| {
        types::EngineError::InvalidConfig("WireGuard keys must contain exactly 32 bytes".into())
    })
}

#[cfg(feature = "wireguard")]
fn peer(peer: types::WireguardPeer) -> Result<WireGuardPeer> {
    Ok(WireGuardPeer {
        public_key: key(peer.public_key)?,
        preshared_key: peer.preshared_key.map(key).transpose()?,
        allowed_ips: peer
            .allowed_ips
            .into_iter()
            .map(prefix_from_wit)
            .collect::<Result<_>>()?,
        endpoint: peer.endpoint.map(Into::into),
        persistent_keepalive_secs: peer
            .persistent_keepalive_secs
            .map(|secs| {
                std::num::NonZeroU16::new(secs).ok_or_else(|| {
                    types::EngineError::InvalidConfig("WireGuard keepalive must be nonzero".into())
                })
            })
            .transpose()?,
    })
}

impl WireGuard {
    #[cfg(feature = "wireguard")]
    pub(crate) fn new(
        engine: &Engine,
        config: types::WireguardConfig,
        socket: UdpSocket,
    ) -> Result<Self> {
        let config = WireGuardConfig {
            name: config.name,
            mtu: config.mtu,
            private_key: key(config.private_key)?,
            peers: config.peers.into_iter().map(peer).collect::<Result<_>>()?,
        };
        let (link, control) = engine
            .create_wireguard(config, socket)
            .map_err(map_engine_error)?
            .into_parts();
        Ok(Self { link, control })
    }

    #[cfg(not(feature = "wireguard"))]
    pub(crate) fn new(_: &Engine, _: types::WireguardConfig, _: UdpSocket) -> Result<Self> {
        Err(disabled())
    }
}

impl types::HostWireguard for PolicyState {
    fn drop(&mut self, resource: Resource<WireGuard>) -> wasmtime::Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

impl types::HostWireguardControl for PolicyState {
    fn duplicate(
        &mut self,
        resource: Resource<WireGuardControl>,
    ) -> wasmtime::Result<Resource<WireGuardControl>> {
        let control = self.table.get(&resource)?.clone();
        Ok(self.table.push(control)?)
    }

    fn drop(&mut self, resource: Resource<WireGuardControl>) -> wasmtime::Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

impl types::HostWireguardControlWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn peers(
        accessor: &Accessor<PolicyState, Self>,
        resource: Resource<WireGuardControl>,
    ) -> Result<Vec<types::WireguardPeerInfo>> {
        #[cfg(not(feature = "wireguard"))]
        {
            let _ = (accessor, resource);
            Err(disabled())
        }
        #[cfg(feature = "wireguard")]
        {
            let (control, ctx) = accessor.with(|mut store| store.get().operation(&resource))?;
            let peers = ctx
                .run(control.peers())
                .await
                .map_err(|cause| core_error(plumbd_core::CoreError::Cancelled(cause)))?
                .map_err(core_error)?;
            Ok(peers
                .into_iter()
                .map(|peer| types::WireguardPeerInfo {
                    public_key: peer.public_key.into(),
                    endpoint: peer.endpoint.map(Into::into),
                    time_since_last_handshake_ms: peer
                        .time_since_last_handshake
                        .map(|age| age.as_millis() as u64),
                    tx_bytes: peer.tx_bytes,
                    rx_bytes: peer.rx_bytes,
                })
                .collect())
        }
    }

    async fn update_endpoint(
        accessor: &Accessor<PolicyState, Self>,
        resource: Resource<WireGuardControl>,
        public_key: Vec<u8>,
        endpoint: types::SocketAddress,
    ) -> Result<()> {
        #[cfg(not(feature = "wireguard"))]
        {
            let _ = (accessor, resource, public_key, endpoint);
            Err(disabled())
        }
        #[cfg(feature = "wireguard")]
        {
            let (control, ctx) = accessor.with(|mut store| store.get().operation(&resource))?;
            ctx.run(control.update_endpoint(key(public_key)?, endpoint.into()))
                .await
                .map_err(|cause| core_error(plumbd_core::CoreError::Cancelled(cause)))?
                .map_err(core_error)
        }
    }
}
