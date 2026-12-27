//! Route Hysteria 2 proxy streams before handing HTTP/3 requests to h3.
//! The proxy needs Quinn's native send half to await acknowledgement of FIN.

use crate::wire::{TCP_REQUEST_ID, decode_varint};
use bytes::{Buf, Bytes};
use futures_util::{
    StreamExt,
    stream::{self, BoxStream},
};
use h3::quic::{
    self, ConnectionErrorIncoming as ConnErr, OpenStreams, StreamErrorIncoming as StreamErr,
};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::sync::mpsc;

const H3_REQUEST_REJECTED: u32 = 0x107;
const MAX_CLASSIFYING_STREAMS: usize = 256;

type Bidi = (quinn::SendStream, quinn::RecvStream);

enum Classified {
    Tcp(Bidi),
    Http(Bidi, Bytes),
}

async fn classify((send, mut recv): Bidi) -> crate::Result<Classified> {
    // Read exactly the first varint so the native proxy stream needs no
    // replay buffer. Return even a truncated prefix to the HTTP/3 parser.
    let mut prefix = [0; 8];
    let mut len = 1;
    let mut read = 0;
    while read < len {
        let n = tokio::io::AsyncReadExt::read(&mut recv, &mut prefix[read..len]).await?;
        if n == 0 {
            break;
        }
        read += n;
        len = 1 << (prefix[0] >> 6);
    }
    let raw = &prefix[..read];
    if read == len && decode_varint(raw)?.0 == TCP_REQUEST_ID {
        Ok(Classified::Tcp((send, recv)))
    } else {
        Ok(Classified::Http((send, recv), Bytes::copy_from_slice(raw)))
    }
}

fn connection_error(error: quinn::ConnectionError) -> ConnErr {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => ConnErr::ApplicationClose {
            error_code: close.error_code.into(),
        },
        quinn::ConnectionError::ConnectionClosed(close) => ConnErr::ConnectionClosed {
            error_code: close.error_code.into(),
        },
        quinn::ConnectionError::TimedOut => ConnErr::Timeout,
        error => ConnErr::Undefined(Arc::new(error)),
    }
}

fn error_code(code: u64) -> quinn::VarInt {
    let code = quinn::VarInt::from_u64(code);
    debug_assert!(code.is_ok());
    code.unwrap_or(quinn::VarInt::MAX)
}

pub(crate) struct HttpStream {
    id: quic::StreamId,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    prefix: Bytes,
    frame: Option<quic::WriteBuf<Bytes>>,
}

impl quic::RecvStream for HttpStream {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamErr>> {
        if !self.prefix.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.prefix))));
        }
        let read = std::pin::pin!(self.recv.read_chunk(usize::MAX, true));
        read.poll(cx)
            .map_ok(|chunk| chunk.map(|c| c.bytes))
            .map_err(|error| match error {
                quinn::ReadError::Reset(code) => StreamErr::StreamTerminated {
                    error_code: code.into(),
                },
                quinn::ReadError::ConnectionLost(error) => StreamErr::ConnectionErrorIncoming {
                    connection_error: connection_error(error),
                },
                error => StreamErr::Unknown(Box::new(error)),
            })
    }

    fn stop_sending(&mut self, code: u64) {
        let _ = self.recv.stop(error_code(code));
    }

    fn recv_id(&self) -> quic::StreamId {
        self.id
    }
}

impl quic::SendStream<Bytes> for HttpStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErr>> {
        if let Some(frame) = &mut self.frame {
            while frame.has_remaining() {
                let sent = ready!(Pin::new(&mut self.send).poll_write(cx, frame.chunk())).map_err(
                    |error| match error {
                        quinn::WriteError::Stopped(code) => StreamErr::StreamTerminated {
                            error_code: code.into(),
                        },
                        quinn::WriteError::ConnectionLost(error) => {
                            StreamErr::ConnectionErrorIncoming {
                                connection_error: connection_error(error),
                            }
                        }
                        error => StreamErr::Unknown(Box::new(error)),
                    },
                )?;
                debug_assert!(sent > 0);
                frame.advance(sent);
            }
            self.frame = None;
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<quic::WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErr> {
        if self.frame.is_some() {
            return Err(StreamErr::ConnectionErrorIncoming {
                connection_error: ConnErr::InternalError("HTTP/3 frame still pending".into()),
            });
        }
        self.frame = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErr>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(
            self.send
                .finish()
                .map_err(|error| StreamErr::Unknown(Box::new(error))),
        )
    }

    fn reset(&mut self, code: u64) {
        let _ = self.send.reset(error_code(code));
    }

    fn send_id(&self) -> quic::StreamId {
        self.id
    }
}

pub(crate) struct DemuxConnection {
    control: h3_quinn::Connection,
    incoming: BoxStream<'static, Result<Option<Classified>, ConnErr>>,
    tcp_tx: mpsc::Sender<Bidi>,
    authenticated: Arc<AtomicBool>,
}

impl DemuxConnection {
    pub(crate) fn new(
        connection: quinn::Connection,
        tcp_tx: mpsc::Sender<Bidi>,
        authenticated: Arc<AtomicBool>,
        handshake_timeout: Duration,
    ) -> Self {
        let incoming = stream::try_unfold(connection.clone(), |conn| async move {
            let stream = conn.accept_bi().await.map_err(connection_error)?;
            Ok(Some((stream, conn)))
        })
        .map(move |stream| async move {
            let result = tokio::time::timeout(handshake_timeout, classify(stream?)).await;
            Ok(result.ok().and_then(Result::ok))
        })
        .buffer_unordered(MAX_CLASSIFYING_STREAMS)
        .boxed();
        Self {
            control: h3_quinn::Connection::new(connection),
            incoming,
            tcp_tx,
            authenticated,
        }
    }
}

impl quic::Connection<Bytes> for DemuxConnection {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = DemuxOpener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnErr>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.control, cx)
    }

    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<HttpStream, ConnErr>> {
        for _ in 0..32 {
            let next = ready!(self.incoming.poll_next_unpin(cx))
                .ok_or(ConnErr::ConnectionClosed { error_code: 0 })??;
            match next {
                Some(Classified::Http((send, recv), prefix)) => {
                    let id = u64::from(send.id())
                        .try_into()
                        .map_err(|_| ConnErr::InternalError("invalid QUIC stream ID".into()))?;
                    return Poll::Ready(Ok(HttpStream {
                        id,
                        send,
                        recv,
                        prefix,
                        frame: None,
                    }));
                }
                Some(Classified::Tcp(stream)) => {
                    let (mut send, mut recv) = if self.authenticated.load(Ordering::Acquire) {
                        match self.tcp_tx.try_send(stream) {
                            Ok(()) => continue,
                            Err(error) => error.into_inner(),
                        }
                    } else {
                        stream
                    };
                    let _ = send.reset(H3_REQUEST_REJECTED.into());
                    let _ = recv.stop(H3_REQUEST_REJECTED.into());
                }
                None => {}
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn opener(&self) -> Self::OpenStreams {
        DemuxOpener(quic::Connection::<Bytes>::opener(&self.control))
    }
}

#[derive(Clone)]
pub(crate) struct DemuxOpener(h3_quinn::OpenStreams);

impl OpenStreams<Bytes> for DemuxOpener {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = HttpStream;

    fn poll_open_bidi(&mut self, _: &mut Context<'_>) -> Poll<Result<HttpStream, StreamErr>> {
        Poll::Ready(Err(StreamErr::ConnectionErrorIncoming {
            connection_error: ConnErr::InternalError(
                "HTTP/3 servers cannot initiate requests".into(),
            ),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErr>> {
        OpenStreams::<Bytes>::poll_open_send(&mut self.0, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.0, code, reason);
    }
}

impl OpenStreams<Bytes> for DemuxConnection {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = HttpStream;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<HttpStream, StreamErr>> {
        quic::Connection::opener(self).poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErr>> {
        OpenStreams::<Bytes>::poll_open_send(&mut self.control, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.control, code, reason);
    }
}
