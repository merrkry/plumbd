//! Server-side HTTP/3 + Hysteria 2 `0x401` bidirectional stream demultiplexer.

use crate::{Hysteria2Error, Result, wire::TCP_REQUEST_ID};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use h3::quic::{self, BidiStream, OpenStreams, RecvStream, SendStream, SendStreamUnframed};
use plumbd_core::ProxyStream;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const H3_REQUEST_REJECTED: u64 = 0x107;
const MAX_CLASSIFYING_STREAMS: usize = 256;

type ConnErr = quic::ConnectionErrorIncoming;
type StreamErr = quic::StreamErrorIncoming;
type ClassifyFut = BoxFuture<'static, Result<(bool, DemuxStream)>>;

/// Receive half with a small prefix buffer so non-`0x401` bytes read during
/// classification are replayed losslessly to `h3`.
pub(crate) struct DemuxRecv {
    prefix: BytesMut,
    inner: h3_quinn::RecvStream,
}

impl DemuxRecv {
    fn poll_next_chunk(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<Option<Bytes>, StreamErr>> {
        if !self.prefix.is_empty() {
            return Poll::Ready(Ok(Some(self.prefix.split().freeze())));
        }
        self.inner.poll_data(cx)
    }

    async fn read_one_byte(&mut self) -> Result<Option<u8>> {
        if !self.prefix.is_empty() {
            let b = self.prefix[0];
            self.prefix.advance(1);
            return Ok(Some(b));
        }
        std::future::poll_fn(|cx| match self.inner.poll_data(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(None)),
            Poll::Ready(Ok(Some(mut chunk))) => {
                if chunk.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let b = chunk[0];
                chunk.advance(1);
                if !chunk.is_empty() {
                    self.prefix.extend_from_slice(&chunk);
                }
                Poll::Ready(Ok(Some(b)))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(Hysteria2Error::Io(io::Error::other(err)))),
        })
        .await
    }
}

impl RecvStream for DemuxRecv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<Option<Bytes>, StreamErr>> {
        self.poll_next_chunk(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.inner.stop_sending(code);
    }

    fn recv_id(&self) -> quic::StreamId {
        self.inner.recv_id()
    }
}

/// Bidirectional stream that implements both `h3::quic::BidiStream` (for HTTP/3)
/// and `tokio::io::{AsyncRead, AsyncWrite}` + `ProxyStream` (for Hysteria 2 TCP proxy).
pub(crate) struct DemuxStream {
    send: h3_quinn::SendStream<Bytes>,
    recv: DemuxRecv,
}

impl DemuxStream {
    pub(crate) fn new(stream: h3_quinn::BidiStream<Bytes>) -> Self {
        let (send, inner) = stream.split();
        Self {
            send,
            recv: DemuxRecv {
                prefix: BytesMut::new(),
                inner,
            },
        }
    }
}

impl AsyncRead for DemuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if !this.recv.prefix.is_empty() {
                let to_copy = this.recv.prefix.len().min(buf.remaining());
                buf.put_slice(&this.recv.prefix[..to_copy]);
                this.recv.prefix.advance(to_copy);
                return Poll::Ready(Ok(()));
            }
            match this.recv.inner.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(Some(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let to_copy = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..to_copy]);
                    if to_copy < chunk.len() {
                        this.recv.prefix.extend_from_slice(&chunk[to_copy..]);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for DemuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.send
            .poll_send(cx, &mut bytes)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_ready(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_finish(cx).map_err(io::Error::other)
    }
}

impl ProxyStream for DemuxStream {}

impl RecvStream for DemuxStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<Option<Bytes>, StreamErr>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.recv.stop_sending(code);
    }

    fn recv_id(&self) -> quic::StreamId {
        self.recv.recv_id()
    }
}

impl SendStream<Bytes> for DemuxStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), StreamErr>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<quic::WriteBuf<Bytes>>>(
        &mut self,
        data: T,
    ) -> std::result::Result<(), StreamErr> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), StreamErr>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> quic::StreamId {
        self.send.send_id()
    }
}

impl SendStreamUnframed<Bytes> for DemuxStream {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<std::result::Result<usize, StreamErr>> {
        self.send.poll_send(cx, buf)
    }
}

impl BidiStream<Bytes> for DemuxStream {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type RecvStream = DemuxRecv;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

async fn classify(mut stream: DemuxStream) -> Result<(bool, DemuxStream)> {
    let Some(first) = stream.recv.read_one_byte().await? else {
        return Ok((false, stream));
    };
    let len = 1usize << (first >> 6);
    let mut raw = Vec::with_capacity(len);
    raw.push(first);
    for _ in 1..len {
        let Some(b) = stream.recv.read_one_byte().await? else {
            // Prepend back and let h3 handle the truncated stream.
            let mut combined = BytesMut::with_capacity(raw.len() + stream.recv.prefix.len());
            combined.extend_from_slice(&raw);
            combined.extend_from_slice(&stream.recv.prefix);
            stream.recv.prefix = combined;
            return Ok((false, stream));
        };
        raw.push(b);
    }
    let (id, _) = crate::wire::decode_varint(&raw)?;
    if id == TCP_REQUEST_ID {
        return Ok((true, stream));
    }
    // Not a Hysteria 2 TCP proxy stream: restore consumed bytes ahead of any buffered suffix.
    let mut combined = BytesMut::with_capacity(raw.len() + stream.recv.prefix.len());
    combined.extend_from_slice(&raw);
    combined.extend_from_slice(&stream.recv.prefix);
    stream.recv.prefix = combined;
    Ok((false, stream))
}

#[derive(Clone)]
pub(crate) struct DemuxOpener(h3_quinn::OpenStreams);

impl OpenStreams<Bytes> for DemuxOpener {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = DemuxStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<DemuxStream, StreamErr>> {
        OpenStreams::<Bytes>::poll_open_bidi(&mut self.0, cx).map_ok(DemuxStream::new)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<Self::SendStream, StreamErr>> {
        OpenStreams::<Bytes>::poll_open_send(&mut self.0, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.0, code, reason);
    }
}

pub(crate) struct DemuxConnection {
    inner: h3_quinn::Connection,
    pending: FuturesUnordered<ClassifyFut>,
    tcp_tx: mpsc::Sender<DemuxStream>,
    authenticated: Arc<AtomicBool>,
    handshake_timeout: Duration,
}

impl DemuxConnection {
    pub(crate) fn new(
        connection: quinn::Connection,
        tcp_tx: mpsc::Sender<DemuxStream>,
        authenticated: Arc<AtomicBool>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            inner: h3_quinn::Connection::new(connection),
            pending: FuturesUnordered::new(),
            tcp_tx,
            authenticated,
            handshake_timeout,
        }
    }
}

impl quic::Connection<Bytes> for DemuxConnection {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = DemuxOpener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<Self::RecvStream, ConnErr>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.inner, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<DemuxStream, ConnErr>> {
        for _ in 0..32 {
            while self.pending.len() < MAX_CLASSIFYING_STREAMS {
                match quic::Connection::<Bytes>::poll_accept_bidi(&mut self.inner, cx) {
                    Poll::Ready(Ok(stream)) => {
                        let timeout = self.handshake_timeout;
                        self.pending.push(Box::pin(async move {
                            tokio::time::timeout(timeout, classify(DemuxStream::new(stream)))
                                .await
                                .map_err(|_| Hysteria2Error::Timeout)?
                        }));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => break,
                }
            }

            match self.pending.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok((false, stream)))) => return Poll::Ready(Ok(stream)),
                Poll::Ready(Some(Ok((true, mut stream)))) => {
                    if !self.authenticated.load(Ordering::Acquire) {
                        stream.reset(H3_REQUEST_REJECTED);
                        stream.stop_sending(H3_REQUEST_REJECTED);
                    } else if let Err(err) = self.tcp_tx.try_send(stream) {
                        let mut stream = err.into_inner();
                        stream.reset(H3_REQUEST_REJECTED);
                        stream.stop_sending(H3_REQUEST_REJECTED);
                    }
                }
                Poll::Ready(Some(Err(_))) => {}
                Poll::Pending | Poll::Ready(None) => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn opener(&self) -> DemuxOpener {
        DemuxOpener(quic::Connection::<Bytes>::opener(&self.inner))
    }
}

impl OpenStreams<Bytes> for DemuxConnection {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = DemuxStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<DemuxStream, StreamErr>> {
        OpenStreams::<Bytes>::poll_open_bidi(&mut self.inner, cx).map_ok(DemuxStream::new)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<Self::SendStream, StreamErr>> {
        OpenStreams::<Bytes>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.inner, code, reason);
    }
}
