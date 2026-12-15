use crate::{EngineError, Outbound, engine, types};
use std::ops::Deref;

mod tailscale;
pub use tailscale::*;
pub use types::{
    IpInterface, IpStack, IpStackBuilder, TailscaleDns, TailscaleDnsResolver,
    Wireguard as WireGuard, WireguardConfig as WireGuardConfig,
    WireguardControl as WireGuardControl, WireguardPeer as WireGuardPeer,
    WireguardPeerInfo as WireGuardPeerInfo,
};

/// Transfer the interface into the builder and retain its device controls.
pub trait Attachable: Sized {
    type Control;

    fn attach_to(self, builder: &IpStackBuilder) -> Result<Attached<Self>, EngineError>;
}

impl Attachable for IpInterface {
    type Control = ();

    fn attach_to(self, builder: &IpStackBuilder) -> Result<Attached<Self>, EngineError> {
        Ok(Attached {
            link: builder.attach_interface(self)?,
            control: (),
        })
    }
}

impl Attachable for WireGuard {
    type Control = WireGuardControl;

    fn attach_to(self, builder: &IpStackBuilder) -> Result<Attached<Self>, EngineError> {
        let types::AttachedWireguard { link, control } = builder.attach_wireguard(self)?;
        Ok(Attached { link, control })
    }
}

impl IpStackBuilder {
    /// Move a device into the stack. Its ID is available immediately. Keep the
    /// running stack alive while using the returned handle or its controls.
    ///
    /// ```no_run
    /// # use plumbd_policy_sdk::{engine, types, EngineError, IpStack, UdpSocket, WireGuardConfig, WireGuardControl};
    /// # fn start(config: WireGuardConfig, udp: UdpSocket, prefix: types::IpPrefix)
    /// #     -> Result<(IpStack, WireGuardControl), EngineError> {
    /// let builder = engine::new_ip_stack()?;
    /// let wg = builder.attach(engine::create_wireguard(&config, udp)?)?;
    /// let routing = engine::new_ip_routing()?;
    /// routing.add_address(wg.id(), &prefix)?;
    /// let stack = builder.start(routing)?;
    /// let control = wg.as_ref().clone();
    /// # Ok((stack, control))
    /// # }
    /// ```
    pub fn attach<I: Attachable>(&self, device: I) -> Result<Attached<I>, EngineError> {
        device.attach_to(self)
    }

    pub fn start(self, config: types::IpRouting) -> Result<IpStack, EngineError> {
        engine::start_ip_stack(self, config)
    }
}

/// A non-owning interface handle. Clone `as_ref()` to share just the device control.
pub struct Attached<I: Attachable = IpInterface> {
    link: types::AttachedInterface,
    control: I::Control,
}

impl<I: Attachable> Attached<I> {
    pub fn id(&self) -> types::InterfaceId {
        self.link.id()
    }

    /// Force this egress, bypassing the stack's originated rules and tables.
    pub fn outbound(&self) -> Result<Outbound, EngineError> {
        self.link.outbound()
    }
}

impl<I: Attachable> Clone for Attached<I>
where
    I::Control: Clone,
{
    fn clone(&self) -> Self {
        Self {
            link: self.link.clone(),
            control: self.control.clone(),
        }
    }
}

impl<I: Attachable> AsRef<I::Control> for Attached<I> {
    fn as_ref(&self) -> &I::Control {
        &self.control
    }
}

impl<I: Attachable> Deref for Attached<I> {
    type Target = I::Control;

    fn deref(&self) -> &Self::Target {
        &self.control
    }
}
