//! WIT socket resources are owned. Only in-flight I/O borrows a shared handle.
use crate::{
    PolicyState,
    bindings::{borrow_handle, map_engine_error, types, wit_engine},
};
use plumbd_engine::{Engine, IpStack, TcpListener, TcpSocket, TcpUdpSockets, UdpSocket};
use std::{net::SocketAddr, sync::Arc};
use wasmtime::component::Resource;

pub type HostTcpListener = Arc<TcpListener>;
pub type HostUdpSocket = Arc<UdpSocket>;

pub(crate) enum Source {
    System(Arc<Engine>),
    Stack(IpStack),
}

impl Source {
    pub fn get(
        state: &PolicyState,
        source: wit_engine::BindSource,
    ) -> Result<Self, types::EngineError> {
        Ok(match source {
            wit_engine::BindSource::System => Self::System(state.engine.clone()),
            wit_engine::BindSource::Stack(stack) => {
                Self::Stack(borrow_handle(&state.table, &stack)?)
            }
        })
    }

    pub fn bind_tcp(&self, address: SocketAddr) -> Result<TcpSocket, types::EngineError> {
        match self {
            Self::System(engine) => engine.system().bind_tcp(address),
            Self::Stack(stack) => stack.bind_tcp(address),
        }
        .map_err(map_engine_error)
    }

    pub fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket, types::EngineError> {
        match self {
            Self::System(engine) => engine.system().bind_udp(address),
            Self::Stack(stack) => stack.bind_udp(address),
        }
        .map_err(map_engine_error)
    }

    pub fn bind_both(&self, address: SocketAddr) -> Result<TcpUdpSockets, types::EngineError> {
        match self {
            Self::System(engine) => engine.system().bind_both(address),
            Self::Stack(stack) => stack.bind_both(address),
        }
        .map_err(map_engine_error)
    }
}

macro_rules! socket {
    ($host:ident, $socket:ty) => {
        socket!(
            $host,
            $socket,
            fn id(&mut self, socket: Resource<$socket>) -> wasmtime::Result<wit_engine::SocketId> {
                Ok(self.table.get(&socket)?.id().into())
            }
        );
    };
    ($host:ident, $socket:ty, $id:item) => {
        impl wit_engine::$host for PolicyState {
            $id
            fn local_address(
                &mut self,
                socket: Resource<$socket>,
            ) -> wasmtime::Result<types::SocketAddress> {
                Ok(self.table.get(&socket)?.local_addr().into())
            }

            fn drop(&mut self, socket: Resource<$socket>) -> wasmtime::Result<()> {
                self.table.delete(socket)?;
                Ok(())
            }
        }
    };
}

socket!(HostTcpSocket, TcpSocket);
socket!(HostTcpListener, HostTcpListener);
socket!(HostUdpSocket, HostUdpSocket);
socket!(
    HostTcpUdpSockets,
    TcpUdpSockets,
    fn ids(
        &mut self,
        socket: Resource<TcpUdpSockets>,
    ) -> wasmtime::Result<(wit_engine::SocketId, wit_engine::SocketId)> {
        let (tcp, udp) = self.table.get(&socket)?.ids();
        Ok((tcp.into(), udp.into()))
    }
);
