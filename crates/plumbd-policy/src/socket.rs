//! WIT socket resources are owned. Only in-flight I/O borrows a shared handle.
use crate::{
    PolicyState,
    bindings::{borrow_handle, types, wit_engine},
};
use plumbd_engine::{Engine, IpStack, TcpListener, TcpSocket, TcpUdpSockets, UdpSocket};
use std::sync::Arc;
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
}

macro_rules! socket {
    ($host:ident, $socket:ty) => {
        impl wit_engine::$host for PolicyState {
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
socket!(HostTcpUdpSockets, TcpUdpSockets);
