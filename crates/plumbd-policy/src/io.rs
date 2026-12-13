use crate::{
    PolicyState,
    bindings::{borrow_handle, types, wit_engine},
    host_engine::core_error,
};
use bytes::BufMut;
use plumbd_core::{UdpIo, UdpIoReceiver, UdpIoSender};
use std::{pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};
use wasmtime::component::{Accessor, HasSelf, Resource};

const MAX_TCP_READ_CHUNK: usize = 256 * 1024;
// The ALPN extension and its inner list each use a two-byte length.
const MAX_ALPN_BYTES: usize = u16::MAX as usize - 2;
pub(crate) type BoxStream = Pin<Box<dyn IoStream>>;

pub(crate) trait IoStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {
    fn boxed(self) -> BoxStream
    where
        Self: Sized,
    {
        Box::pin(self)
    }
}

impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

struct TcpReader {
    half: ReadHalf<BoxStream>,
    scratch: Vec<u8>,
}

/// Split TCP connection resource stored in Wasmtime's `ResourceTable` so guest
/// tasks can read and write concurrently while staying bound to the outbound's
/// lifetime.
#[derive(Clone)]
pub struct HostTcpIo {
    reader: Arc<Mutex<TcpReader>>,
    writer: Arc<Mutex<WriteHalf<BoxStream>>>,
}

impl HostTcpIo {
    pub(crate) fn new(io: impl IoStream) -> Self {
        let (read_half, write_half) = tokio::io::split(io.boxed());
        Self {
            reader: Arc::new(Mutex::new(TcpReader {
                half: read_half,
                scratch: Vec::new(),
            })),
            writer: Arc::new(Mutex::new(write_half)),
        }
    }
}

impl wit_engine::HostTcpIo for PolicyState {
    fn drop(&mut self, rep: Resource<HostTcpIo>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl wit_engine::HostTcpIoWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn read(
        accessor: &Accessor<PolicyState, Self>,
        self_: Resource<HostTcpIo>,
        max_bytes: u32,
    ) -> Result<Vec<u8>, types::EngineError> {
        let io = accessor.with(|mut store| borrow_handle(&store.get().table, &self_))?;
        let cap = (max_bytes as usize).clamp(1, MAX_TCP_READ_CHUNK);
        let mut guard = io.reader.lock().await;
        let TcpReader { half, scratch } = &mut *guard;
        scratch.clear();
        if scratch.capacity() < cap {
            scratch.reserve(cap);
        }
        let mut limited = (&mut *scratch).limit(cap);
        let n = half.read_buf(&mut limited).await?;
        if n == 0 {
            *scratch = Vec::new();
            return Ok(Vec::new());
        }
        Ok(scratch.to_vec())
    }

    async fn write(
        accessor: &Accessor<PolicyState, Self>,
        self_: Resource<HostTcpIo>,
        data: Vec<u8>,
    ) -> Result<(), types::EngineError> {
        let io = accessor.with(|mut store| borrow_handle(&store.get().table, &self_))?;
        let mut guard = io.writer.lock().await;
        guard.write_all(&data).await?;
        guard.flush().await?;
        Ok(())
    }

    async fn shutdown(
        accessor: &Accessor<PolicyState, Self>,
        self_: Resource<HostTcpIo>,
    ) -> Result<(), types::EngineError> {
        let io = accessor.with(|mut store| borrow_handle(&store.get().table, &self_))?;
        let mut guard = io.writer.lock().await;
        guard.shutdown().await?;
        Ok(())
    }
}

impl HostTcpIo {
    pub(crate) async fn start_tls(
        self,
        config: wit_engine::TlsConfig,
    ) -> Result<tokio_rustls::client::TlsStream<BoxStream>, types::EngineError> {
        use types::{EngineError, IoErrorKind};
        let server_name = rustls::pki_types::ServerName::try_from(config.server_name)
            .map_err(|e| EngineError::InvalidConfig(e.to_string()))?;
        if config.alpn.iter().any(|id| id.is_empty() || id.len() > 255)
            || config.alpn.iter().map(|id| id.len() + 1).sum::<usize>() > MAX_ALPN_BYTES
        {
            return Err(EngineError::InvalidConfig(
                "invalid ALPN protocol list".into(),
            ));
        }
        let config = plumbd_proto::tls::client_config(config.ca_pem.as_deref(), config.alpn)
            .map_err(|e| EngineError::InvalidConfig(e.to_string()))?;
        let busy = || EngineError::Other("TCP I/O in progress".into());
        let reader = Arc::into_inner(self.reader).ok_or_else(busy)?.into_inner();
        let writer = Arc::into_inner(self.writer).ok_or_else(busy)?.into_inner();
        let stream = reader.half.unsplit(writer);
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(server_name, stream)
            .await
            .map_err(|err| {
                match err
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>())
                {
                    Some(rustls::Error::InvalidCertificate(_)) => {
                        EngineError::io(IoErrorKind::TlsCertificate, err.to_string())
                    }
                    Some(_) => EngineError::io(IoErrorKind::TlsProtocol, err.to_string()),
                    None => err.into(),
                }
            })
    }
}

#[derive(Clone)]
pub struct HostUdpIo {
    tx: UdpIoSender,
    rx: Arc<Mutex<UdpIoReceiver>>,
}

impl HostUdpIo {
    pub(crate) fn new(io: UdpIo) -> Self {
        let (tx, rx) = io.split();
        Self {
            tx,
            rx: Arc::new(Mutex::new(rx)),
        }
    }
}

impl wit_engine::HostUdpIo for PolicyState {
    fn drop(&mut self, rep: Resource<HostUdpIo>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl wit_engine::HostUdpIoWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn send(
        accessor: &Accessor<PolicyState, Self>,
        io: Resource<HostUdpIo>,
        data: Vec<u8>,
    ) -> Result<(), types::EngineError> {
        let flow = accessor.with(|mut store| borrow_handle(&store.get().table, &io))?;
        flow.tx.send(data.into()).await.map_err(core_error)
    }

    async fn recv(
        accessor: &Accessor<PolicyState, Self>,
        io: Resource<HostUdpIo>,
    ) -> Result<Option<Vec<u8>>, types::EngineError> {
        let flow = accessor.with(|mut store| borrow_handle(&store.get().table, &io))?;
        Ok(flow.rx.lock().await.recv().await.map(|p| p.to_vec()))
    }
}
