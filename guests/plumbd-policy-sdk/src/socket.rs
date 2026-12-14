//! Host and userspace sockets share the same ownership and activation rules.
use crate::{StreamInput, System, TcpConnection, engine, types};
pub use engine::{TcpListener, TcpSocket, TcpUdpSockets, UdpSocket};
use std::net::SocketAddr;

type Result<T> = std::result::Result<T, types::EngineError>;

impl System {
    fn bind_source(&self) -> engine::BindSource<'_> {
        engine::BindSource::System
    }
}

impl types::IpStack {
    fn bind_source(&self) -> engine::BindSource<'_> {
        engine::BindSource::Stack(self)
    }
}

macro_rules! stack {
    ($stack:ty) => {
        impl $stack {
            /// Reserve a port without starting a TCP handshake.
            pub async fn bind_tcp(&self, address: SocketAddr) -> Result<TcpSocket> {
                engine::bind_tcp(self.bind_source(), address.into()).await
            }

            /// Receive datagrams from any peer and select a destination per send.
            pub async fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket> {
                engine::bind_udp(self.bind_source(), address.into()).await
            }

            /// Reserve one port for both transports, even when requesting port zero.
            pub async fn bind_both(&self, address: SocketAddr) -> Result<TcpUdpSockets> {
                engine::bind_both(self.bind_source(), address.into()).await
            }

            /// Bind the transports required by the server and start serving.
            pub async fn listen(
                &self,
                address: SocketAddr,
                server: &engine::Server,
            ) -> Result<types::Inbound> {
                let input = match server.transports() {
                    types::Transports::Tcp => self.bind_tcp(address).await?.into_inbound()?,
                    types::Transports::Udp => self.bind_udp(address).await?.into_inbound()?,
                    types::Transports::Both => self.bind_both(address).await?.into_inbound()?,
                };
                input.serve(server)?;
                Ok(input)
            }
        }
    };
}

stack!(System);
stack!(types::IpStack);

macro_rules! bound {
    ($socket:ty, $variant:ident) => {
        impl $socket {
            pub fn local_addr(&self) -> SocketAddr {
                self.local_address().into()
            }

            /// Transfer ownership to an inbound. Call serve to start the service.
            pub fn into_inbound(self) -> Result<types::Inbound> {
                engine::into_inbound(engine::BoundSockets::$variant(self))
            }
        }
    };
}

bound!(TcpSocket, Tcp);
bound!(UdpSocket, Udp);
bound!(TcpUdpSockets, Both);

impl types::Inbound {
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.local_address().map(Into::into)
    }

    /// Start accepting traffic, or change the service for subsequent requests.
    pub fn serve(&self, server: &engine::Server) -> Result<()> {
        engine::serve(self, server)
    }
}

impl TcpSocket {
    pub fn listen(self) -> Result<TcpListener> {
        engine::listen_tcp(self)
    }

    /// Reserve this port for an outgoing connection. The handshake is deferred.
    pub fn prepare_connect(self, peer: SocketAddr) -> Result<TcpConnection> {
        engine::prepare_connect(self, peer.into())
    }
}

impl TcpListener {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_address().into()
    }

    pub async fn accept(&self) -> Result<StreamInput> {
        let input = engine::accept_tcp(self).await?;
        Ok(StreamInput {
            stream: input.stream,
            peer: input.peer.map(Into::into),
            local: input.local.map(Into::into),
        })
    }
}

impl UdpSocket {
    pub async fn send_to(&self, data: &[u8], peer: SocketAddr) -> Result<usize> {
        Ok(engine::send_to(self, data.to_vec(), peer.into()).await? as usize)
    }

    pub async fn recv_from(&self, bytes: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let max = bytes.len().min(u16::MAX as usize);
        let packet = engine::recv_from(self, max as u32).await?;
        let size = packet.data.len();
        bytes[..size].copy_from_slice(&packet.data);
        Ok((size, packet.peer.into()))
    }
}
