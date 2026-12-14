//! Bind system or embedded TUN queues to the IP datapath.

mod platform;

pub use platform::{BoundTun, bind};
use plumbd_core::BoxFuture;
use plumbd_ip::{DEFAULT_UDP_IDLE_TIMEOUT, IpContext, PacketReceive, PacketSend};
use std::{io, time::Duration};

pub type Result<T> = std::result::Result<T, TunError>;

#[derive(Debug, thiserror::Error)]
pub enum TunError {
    #[error("invalid TUN configuration: {0}")]
    InvalidConfig(String),
    #[error("unsupported TUN operation: {0}")]
    Unsupported(&'static str),
    #[error("platform TUN error: {0}")]
    Platform(#[from] plumbd_core::CoreError),
    #[error("TUN I/O error: {0}")]
    Io(#[from] io::Error),
}

fn validate_runtime_params(mtu: usize, timeout: Duration, queues: usize) -> Result<()> {
    plumbd_ip::validate_runtime_params(mtu, timeout, queues)
        .map_err(|message| TunError::InvalidConfig(message.into()))
}

/// Monomorphized custom TUN queue runner for embedded harnesses and rootless tests.
pub struct CustomTun {
    name: String,
    udp_idle_timeout: Option<Duration>,
    congestion_control: plumbd_core::TcpCongestionControl,
    runner: Box<dyn FnOnce(IpContext) -> BoxFuture<'static, io::Result<()>> + Send>,
}

impl CustomTun {
    pub fn new<R, W>(
        name: impl Into<String>,
        mtu: u16,
        udp_idle_timeout: Option<Duration>,
        queues: Vec<(R, W)>,
    ) -> Result<Self>
    where
        R: PacketReceive + 'static,
        W: PacketSend + 'static,
    {
        let mtu_usize = usize::from(mtu);
        crate::validate_runtime_params(
            mtu_usize,
            udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT),
            queues.len(),
        )?;
        Ok(Self {
            name: name.into(),
            udp_idle_timeout,
            congestion_control: plumbd_core::TcpCongestionControl::default(),
            runner: Box::new(move |context| Box::pin(plumbd_ip::run(queues, mtu_usize, context))),
        })
    }

    pub fn with_congestion_control(
        mut self,
        congestion_control: plumbd_core::TcpCongestionControl,
    ) -> Self {
        self.congestion_control = congestion_control;
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn udp_idle_timeout(&self) -> Option<Duration> {
        self.udp_idle_timeout
    }

    pub fn congestion_control(&self) -> plumbd_core::TcpCongestionControl {
        self.congestion_control
    }

    pub fn into_future(self, context: IpContext) -> BoxFuture<'static, io::Result<()>> {
        (self.runner)(context)
    }
}
