use crate::{
    engine,
    types::{EngineError, IoErrorKind},
};
use futures_util::{
    future::LocalBoxFuture,
    io::{AsyncRead, AsyncWrite},
    stream::{self, TryStreamExt},
};
use std::{
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, ready},
};

impl From<EngineError> for io::Error {
    fn from(error: EngineError) -> Self {
        use IoErrorKind as W;
        use io::ErrorKind as K;
        let kind = match &error {
            EngineError::Closed(_) => K::NotConnected,
            EngineError::InvalidConfig(_) => K::InvalidInput,
            EngineError::Io(e) => match e.kind {
                W::PermissionDenied => K::PermissionDenied,
                W::AddrInUse => K::AddrInUse,
                W::AddrNotAvailable => K::AddrNotAvailable,
                W::NetworkUnreachable => K::NetworkUnreachable,
                W::HostUnreachable => K::HostUnreachable,
                W::ConnectionRefused => K::ConnectionRefused,
                W::ConnectionReset => K::ConnectionReset,
                W::ConnectionAborted => K::ConnectionAborted,
                W::NotConnected => K::NotConnected,
                W::BrokenPipe => K::BrokenPipe,
                W::WriteZero => K::WriteZero,
                W::TimedOut => K::TimedOut,
                W::UnexpectedEof => K::UnexpectedEof,
                W::InvalidData => K::InvalidData,
                W::InvalidInput => K::InvalidInput,
                W::TlsCertificate | W::TlsProtocol => K::InvalidData,
                W::Cancelled => K::ConnectionAborted,
                W::Dns | W::Other => K::Other,
            },
            _ => K::Other,
        };
        Self::new(kind, error)
    }
}

impl engine::TcpIo {
    /// Upgrade an idle byte stream, including after a plaintext protocol handshake.
    pub async fn start_tls(
        self,
        config: engine::TlsConfig,
    ) -> Result<engine::TlsSession, EngineError> {
        engine::start_tls(self, config).await
    }

    /// Adapt the stream for futures-io protocols. Flush before dropping the
    /// stream to finish buffered writes and observe deferred errors.
    pub fn into_stream(self) -> TcpStream {
        let io = Rc::new(self);
        let reader = stream::try_unfold(io.clone(), |io| async move {
            let data = io.read(CHUNK as u32).await.map_err(io::Error::from)?;
            Ok((!data.is_empty()).then_some((data, io)))
        });
        TcpStream {
            reader: Box::pin(reader.into_async_read()),
            io,
            writer: Writer::Idle,
        }
    }
}

const CHUNK: usize = 16 * 1024;
type Operation = LocalBoxFuture<'static, io::Result<()>>;

/// A full-duplex futures-io stream with at most one buffered write.
/// Closing the writer preserves the read half.
pub struct TcpStream {
    reader: Pin<Box<dyn AsyncRead>>,
    io: Rc<engine::TcpIo>,
    writer: Writer,
}

enum Writer {
    Idle,
    Writing(Operation),
    Closing(Operation),
    Closed,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.reader.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.writer, Writer::Closing(_) | Writer::Closed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        let n = data.len().min(CHUNK);
        if n != 0 {
            let payload = data[..n].to_vec();
            let io = self.io.clone();
            self.writer = Writer::Writing(Box::pin(async move {
                io.write(payload).await.map_err(Into::into)
            }));
            if let Poll::Ready(Err(err)) = self.as_mut().poll_flush(cx) {
                return Poll::Ready(Err(err));
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Writer::Writing(write) = &mut self.writer else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(write.as_mut().poll(cx));
        self.writer = Writer::Idle;
        Poll::Ready(result)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if matches!(self.writer, Writer::Idle) {
            let io = self.io.clone();
            self.writer =
                Writer::Closing(Box::pin(
                    async move { io.shutdown().await.map_err(Into::into) },
                ));
        }
        let Writer::Closing(close) = &mut self.writer else {
            debug_assert!(matches!(self.writer, Writer::Closed));
            return Poll::Ready(Ok(()));
        };
        let result = ready!(close.as_mut().poll(cx));
        self.writer = Writer::Closed;
        Poll::Ready(result)
    }
}
