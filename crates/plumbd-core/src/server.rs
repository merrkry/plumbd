//! Transport inputs for protocol servers.

use crate::{
    BoxFuture, BoxStream, CancelCause, Context, Graceful, InboundHandler, ScopedIo, queue,
};
use bytes::Bytes;
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::ReadBuf,
    net::{TcpListener, UdpSocket},
    sync::mpsc,
};

/// Reusable storage for one UDP datagram or GRO aggregate. Only slots in
/// the prefix returned by `poll_recv_batch` contain fresh results.
pub struct RecvSlot<B = Box<[u8]>> {
    pub buffer: B,
    pub meta: Option<RecvMeta>,
}

impl RecvSlot {
    pub fn new(size: usize) -> Self {
        Self {
            buffer: vec![0; size].into_boxed_slice(),
            meta: None,
        }
    }
}

/// Metadata returned for each datagram received by [`DatagramSocket::poll_recv_batch`].
#[derive(Clone, Copy, Debug)]
pub struct RecvMeta {
    /// Bytes written into the matching buffer.
    pub len: usize,
    /// Linux `UDP_GRO` segment size when coalesced, or `0` for a single datagram.
    pub segment_size: u16,
    pub peer: SocketAddr,
}

/// An addressed datagram endpoint. Each receive returns one datagram and its sender.
/// A shared ingress may discard a reply on backpressure to keep other peers moving.
pub trait DatagramSocket: Send + Sync + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn poll_recv_from(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>>;
    fn try_send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize>;
    fn poll_send_to(
        &self,
        cx: &mut TaskContext<'_>,
        data: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>>;

    /// Best-effort enable UDP Generic Receive Offload when supported by the transport.
    fn enable_gro(&self) -> io::Result<()> {
        Ok(())
    }

    /// Receive a prefix of the supplied slots. A truncated or invalid
    /// datagram occupies a slot marked `None` on transports reporting truncation.
    fn poll_recv_batch(
        &self,
        cx: &mut TaskContext<'_>,
        slots: &mut [RecvSlot],
    ) -> Poll<io::Result<usize>> {
        let Some(slot) = slots.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        let mut buf = ReadBuf::new(&mut slot.buffer);
        let peer = std::task::ready!(self.poll_recv_from(cx, &mut buf))?;
        slot.meta = Some(RecvMeta {
            len: buf.filled().len(),
            segment_size: 0,
            peer,
        });
        Poll::Ready(Ok(1))
    }

    /// Send a prefix of `packets`, returning the number of packets accepted.
    fn poll_send_batch(
        &self,
        cx: &mut TaskContext<'_>,
        packets: &[(&[u8], SocketAddr)],
        _gso: &mut bool,
    ) -> Poll<io::Result<usize>> {
        if packets.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (data, peer) = packets[0];
        if std::task::ready!(self.poll_send_to(cx, data, peer))? != data.len() {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        Poll::Ready(Ok(1))
    }
}

impl DatagramSocket for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }
    fn poll_recv_from(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        self.poll_recv_from(cx, buf)
    }
    fn try_send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.try_send_to(data, peer)
    }
    fn poll_send_to(
        &self,
        cx: &mut TaskContext<'_>,
        data: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.poll_send_to(cx, data, peer)
    }

    #[cfg(target_os = "linux")]
    fn enable_gro(&self) -> io::Result<()> {
        crate::udp_batch::prepare_socket(self)
    }

    #[cfg(target_os = "linux")]
    fn poll_recv_batch(
        &self,
        cx: &mut TaskContext<'_>,
        slots: &mut [RecvSlot],
    ) -> Poll<io::Result<usize>> {
        if slots.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            std::task::ready!(self.poll_recv_ready(cx))?;
            match self.try_io(tokio::io::Interest::READABLE, || {
                crate::udp_batch::try_recv_batch(self, slots)
            }) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn poll_send_batch(
        &self,
        cx: &mut TaskContext<'_>,
        packets: &[(&[u8], SocketAddr)],
        gso: &mut bool,
    ) -> Poll<io::Result<usize>> {
        if packets.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            std::task::ready!(self.poll_send_ready(cx))?;
            match self.try_io(tokio::io::Interest::WRITABLE, || {
                crate::udp_batch::try_send_batch(self, packets, gso)
            }) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }
}

impl dyn DatagramSocket {
    pub async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut buf = ReadBuf::new(bytes);
        let peer = poll_fn(|cx| self.poll_recv_from(cx, &mut buf)).await?;
        Ok((buf.filled().len(), peer))
    }

    pub async fn send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
        poll_fn(|cx| self.poll_send_to(cx, bytes, peer)).await
    }
}

/// Run a UDP handler and send its replies before announcing completion to the
/// ingress loop. A retained sending half must not keep the session alive.
pub async fn dispatch_udp_events<E>(
    handler: impl Future<Output = ()>,
    mut replies: queue::Receiver<Bytes>,
    events: mpsc::Sender<E>,
    reply: impl Fn(Bytes) -> E,
    finished: E,
) {
    tokio::pin!(handler);
    let pending = loop {
        let payload = tokio::select! {
            biased;
            () = &mut handler => break replies.into_pending(),
            // A busy handler can spend the entire task budget. Exempt only
            // this receive so the event send still yields to Tokio.
            payload = tokio::task::unconstrained(replies.recv()) => payload,
        };
        let Some(payload) = payload else {
            // Closing the sending half need not end the handler.
            handler.await;
            break Vec::new();
        };
        let send = events.send(reply(payload));
        tokio::pin!(send);
        tokio::select! {
            biased;
            result = &mut send => if result.is_err() { return; },
            () = &mut handler => {
                let pending = replies.into_pending();
                if send.await.is_err() {
                    return;
                }
                break pending;
            }
        }
    };
    for payload in pending {
        if events.send(reply(payload)).await.is_err() {
            return;
        }
    }
    let _ = events.send(finished).await;
}

/// A protocol that negotiates an additional UDP endpoint requests it only when needed.
pub type BindDatagram =
    Box<dyn FnOnce(SocketAddr) -> BoxFuture<'static, io::Result<Arc<dyn DatagramSocket>>> + Send>;

/// Caller-supplied transport addresses are used for protocol replies and session metadata.
pub struct StreamInput {
    pub stream: BoxStream,
    pub peer: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub bind_udp: Option<BindDatagram>,
}

impl StreamInput {
    /// A stream alone grants no permission to bind a UDP relay.
    pub fn new(stream: BoxStream) -> Self {
        Self {
            stream,
            peer: None,
            local: None,
            bind_udp: None,
        }
    }
}

/// A listener supplies the accepted stream and any related transport capabilities.
/// Return `Ok(None)` on closure or an error to retry after checking admission.
pub trait StreamListener: Send + 'static {
    fn poll_accept_stream(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<Option<StreamInput>>>;
}

impl StreamListener for TcpListener {
    fn poll_accept_stream(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<Option<StreamInput>>> {
        let (tcp, peer) = std::task::ready!(self.poll_accept(cx))?;
        let local = tcp.local_addr().ok();
        let _ = tcp.set_nodelay(true);
        Poll::Ready(Ok(Some(StreamInput {
            stream: Box::pin(tcp),
            peer: Some(peer),
            local,
            bind_udp: Some(Box::new(|addr| {
                Box::pin(async move {
                    Ok(Arc::new(UdpSocket::bind(addr).await?) as Arc<dyn DatagramSocket>)
                })
            })),
        })))
    }
}

/// Select the service synchronously on accept, before scheduling the connection task.
pub fn accept_tcp<F: Future<Output = ()> + Send + 'static>(
    mut listener: impl StreamListener,
    graceful: &Graceful,
    serve: impl Fn(Context, Context, StreamInput) -> F + Send + 'static,
) -> Result<(), CancelCause> {
    let admission = graceful.admission().clone();
    let work = graceful.work().clone();
    graceful.work().spawn_cooperative(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = admission.cancelled() => break,
                res = poll_fn(|cx| listener.poll_accept_stream(cx)) => res,
            };
            let mut input = match accepted {
                Ok(Some(input)) => input,
                Ok(None) => break,
                Err(error) => {
                    tracing::debug!(%error, "TCP accept failed");
                    continue;
                }
            };
            let (ctx, guard) = work.scoped_child();
            let Ok(stream) = ScopedIo::new(&ctx, input.stream) else {
                break;
            };
            input.stream = Box::pin(stream);
            let request = serve(ctx.clone(), admission.clone(), input);
            let _ = ctx.spawn(guard.bind(request));
        }
    })?;
    Ok(())
}

pub trait StreamServer: Send + Sync + 'static {
    /// Serve one transport connection. The caller drives the future to completion
    /// or drops it to abort. Admission cancellation stops incomplete handshakes.
    fn serve(
        &self,
        ctx: &Context,
        admission: &Context,
        input: StreamInput,
        handler: Arc<dyn InboundHandler>,
    ) -> impl Future<Output = ()> + Send;

    fn accept(
        self: Arc<Self>,
        listener: TcpListener,
        graceful: &Graceful,
        handler: Arc<dyn InboundHandler>,
    ) -> Result<(), CancelCause> {
        accept_tcp(listener, graceful, move |ctx, admission, input| {
            let server = self.clone();
            let handler = handler.clone();
            async move { server.serve(&ctx, &admission, input, handler).await }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn udp_replies_reach_the_ingress_while_uploads_stay_ready() {
        let (input, mut uploads) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        while input.try_send(Bytes::from_static(b"q")).is_ok() {}
        drop(input);

        let (tx, rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let (events, mut output) = mpsc::channel(1);
        let handler = async {
            tx.send(Bytes::from_static(b"reply")).await.unwrap();
            while uploads.recv().await.is_some() {}
            let reply = output.try_recv().expect("uploads starved a queued reply");
            assert_eq!(reply, Some(Bytes::from_static(b"reply")));
        };
        dispatch_udp_events(handler, rx, events, Some, None).await;
        assert_eq!(output.try_recv().unwrap(), None);
    }

    #[tokio::test]
    async fn udp_completion_follows_the_buffered_replies_without_waiting_for_retained_senders() {
        for finish_while_blocked in [false, true] {
            let (tx, rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
            let (events, mut output) = mpsc::channel(1);
            let (finish, ready) = tokio::sync::oneshot::channel();
            let handler = async {
                tx.send(Bytes::from_static(b"first")).await.unwrap();
                tx.send(Bytes::from_static(b"second")).await.unwrap();
                ready.await.unwrap();
                tx.send(Bytes::from_static(b"last")).await.unwrap();
            };
            let mut dispatch = std::pin::pin!(dispatch_udp_events(handler, rx, events, Some, None));
            if finish_while_blocked {
                assert!(dispatch.as_mut().now_or_never().is_none());
                assert!(!output.is_empty());
            }
            finish.send(()).unwrap();
            assert!(dispatch.as_mut().now_or_never().is_none());
            assert!(tx.is_closed());
            let receive = async {
                for expected in [b"first".as_slice(), b"second", b"last"] {
                    assert_eq!(output.recv().await.unwrap().unwrap(), expected);
                }
                assert_eq!(output.recv().await.unwrap(), None);
            };
            tokio::join!(dispatch, receive);
        }
    }
}
