//! Inbound adaptation after the carrier has authenticated a stream.
use super::{DatagramCodec, PacketBatch, ready_packets};
use bytes::Bytes;
use plumbd_core::{
    BoxFuture, BoxStream, Context, Endpoint, InboundHandler, IncomingTcp, UdpFlow, UdpFlowSender,
    queue,
    udp_mapping::{MappingTraffic, UdpScope},
};
use std::{net::SocketAddr, sync::Arc};

pub trait UotServer: Send + Sync + 'static {
    fn matches(&self, destination: &Endpoint) -> bool;

    /// Carriers with a dedicated command can pass the stream directly.
    fn serve(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        stream: BoxStream,
        handler: Arc<dyn InboundHandler>,
    ) -> impl Future<Output = ()> + Send;

    fn wrap(self, handler: Arc<dyn InboundHandler>) -> Arc<dyn InboundHandler>
    where
        Self: Sized,
    {
        Arc::new(Handler {
            protocol: Arc::new(self),
            handler,
        })
    }
}

/// Adapt a stream of big-endian u16 length-prefixed datagrams to one UDP flow.
/// Used by VLESS UDP and connected SagerNet UoT.
pub async fn serve_length_prefixed(
    ctx: &Context,
    source: Option<SocketAddr>,
    stream: BoxStream,
    handler: Arc<dyn InboundHandler>,
    target: Endpoint,
) {
    let codec = super::sing::SingCodec(Some(target.clone()));
    let (ctx, _guard) = ctx.scoped_child();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, uploads) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
    let (replies, mut rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
    let flow = UdpFlow::new(replies, uploads);
    let up = async {
        while let Ok(Some((_, payload))) = codec.read_packet(&mut reader).await {
            if tx.send(payload).await.is_err() {
                break;
            }
        }
    };
    let session = async {
        tokio::pin!(up);
        let mut handler = handler.handle_udp(&ctx, source, target.clone(), flow);
        let mut batch = PacketBatch::new();
        let pending = loop {
            let first = tokio::select! {
                () = &mut up => return,
                () = &mut handler => break rx.into_pending(),
                first = rx.recv() => first,
            };
            let Some(first) = first else { return };
            let packets = ready_packets(first, || rx.try_recv().ok());
            batch.fill(
                &codec,
                packets.map(|data| (&target, data)),
                |(peer, data)| (*peer, data),
            );
            let flush = batch.flush(&mut writer, |_| {});
            tokio::pin!(flush);
            tokio::select! {
                () = &mut up => return,
                result = &mut flush => if result.is_err() { return; },
                () = &mut handler => {
                    // Close the queue before waiting for a partial write.
                    let pending = rx.into_pending();
                    if flush.await.is_err() {
                        return;
                    }
                    break pending;
                }
            }
        };
        let mut packets = pending.into_iter().map(|data| (&target, data));
        while packets.len() != 0 {
            batch.fill(&codec, &mut packets, |(peer, data)| (*peer, data));
            if batch.flush(&mut writer, |_| {}).await.is_err() {
                return;
            }
        }
    };
    let _ = ctx.run(session).await;
}

/// Destination routes and reply queues live as long as the association.
/// Only the stream and codec change during an XUDP handover.
pub(super) struct Routes {
    ctx: Context,
    _cancel: plumbd_core::context::CancelOnDrop,
    scope: UdpScope,
    flows: ahash::AHashMap<Endpoint, UdpFlowSender>,
    replies: queue::Sender<Reply>,
    rx: queue::Receiver<Reply>,
}

impl Routes {
    pub(super) fn new(owner: &Context) -> Self {
        let (ctx, cancel) = owner.scoped_child();
        let (replies, rx) = queue::channel(queue::INITIAL_BYTES, |r: &Reply| r.payload.len());
        Self {
            ctx,
            _cancel: cancel,
            scope: UdpScope::default(),
            flows: ahash::AHashMap::new(),
            replies,
            rx,
        }
    }

    pub(super) async fn serve(
        &mut self,
        source: Option<SocketAddr>,
        stream: BoxStream,
        handler: Arc<dyn InboundHandler>,
        codec: impl DatagramCodec,
        mut first: Option<(Endpoint, Bytes)>,
    ) {
        let (mut reader, writer) = tokio::io::split(stream);
        let Self {
            ctx,
            scope,
            flows,
            replies,
            rx,
            ..
        } = self;
        let write = write_replies(rx, writer, &codec);
        let read = async {
            loop {
                let (dest, payload) = if let Some(first) = first.take() {
                    first
                } else if let Ok(Some(packet)) = codec.read_packet(&mut reader).await {
                    packet
                } else {
                    break;
                };
                if let Some(tx) = flows.get(&dest) {
                    if tx.try_send(payload.clone()).is_ok() || !tx.is_closed() {
                        continue;
                    }
                    flows.remove(&dest);
                }
                if flows.len() >= 1024 {
                    flows.retain(|_, tx| !tx.is_closed());
                    if flows.len() >= 1024 {
                        continue;
                    }
                }

                let (flow, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (in_tx, mut out_rx) = drv.split();
                let _ = in_tx.try_send(payload);
                flows.insert(dest.clone(), in_tx);

                let reply_dest = dest.clone();
                let reply_tx = replies.clone();
                let _ = ctx.spawn(async move {
                    while let Some(payload) = out_rx.recv().await {
                        if reply_tx
                            .send(Reply {
                                source: reply_dest.clone(),
                                payload,
                                alternate: None,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                // Each association owns a separate scope.
                let tx = replies.clone();
                let (flow, claim) =
                    scope.bind_association(0, &dest, flow, move |source, payload, traffic| {
                        let _ = tx.try_send(Reply {
                            source: Endpoint::Ip(source),
                            payload,
                            alternate: Some(traffic.clone()),
                        });
                    });

                let handler = handler.clone();
                let f_ctx = ctx.clone();
                let _ = ctx.spawn(async move {
                    let _claim = claim;
                    handler.handle_udp(&f_ctx, source, dest, flow).await;
                });
            }
        };
        tokio::select! {
            () = read => {}
            () = write => {}
        }
    }
}

struct Reply {
    source: Endpoint,
    payload: Bytes,
    alternate: Option<Arc<MappingTraffic>>,
}

struct ReplyBatch<'a> {
    rx: &'a mut queue::Receiver<Reply>,
    batch: PacketBatch<Reply>,
}

impl Drop for ReplyBatch<'_> {
    fn drop(&mut self) {
        // XUDP can replace a stream during a partial write. Leave the
        // untouched suffix ahead of newer replies for the next stream.
        self.rx.prepend(self.batch.take_unwritten());
    }
}

async fn write_replies(
    rx: &mut queue::Receiver<Reply>,
    mut writer: impl tokio::io::AsyncWrite + Unpin,
    codec: &impl DatagramCodec,
) {
    let mut pending = ReplyBatch {
        rx,
        batch: PacketBatch::new(),
    };
    while let Some(first) = pending.rx.recv().await {
        let replies = ready_packets(first, || pending.rx.try_recv().ok());
        pending
            .batch
            .fill(codec, replies, |reply| (&reply.source, &reply.payload));
        let sent = |reply: &Reply| {
            if let Some(traffic) = &reply.alternate {
                traffic.received(reply.payload.len());
            }
        };
        if pending.batch.flush(&mut writer, sent).await.is_err() {
            return;
        }
    }
}

struct Handler<U> {
    protocol: Arc<U>,
    handler: Arc<dyn InboundHandler>,
}

impl<U: UotServer> InboundHandler for Handler<U> {
    fn handle_tcp(&self, ctx: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
        if !self.protocol.matches(request.destination()) {
            return self.handler.handle_tcp(ctx, request);
        }
        let source = request.source();
        let ctx = ctx.clone();
        let protocol = self.protocol.clone();
        let handler = self.handler.clone();
        Box::pin(async move {
            if let Ok(stream) = request.into_datapath(&ctx).await {
                protocol.serve(&ctx, source, stream, handler).await;
            }
        })
    }

    fn handle_udp(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        destination: Endpoint,
        flow: UdpFlow,
    ) -> BoxFuture<'static, ()> {
        self.handler.handle_udp(ctx, source, destination, flow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uot::sing::SingCodec;
    use futures_util::FutureExt;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test]
    async fn handover_keeps_replies_not_started_on_the_old_stream() {
        let (tx, mut rx) = queue::channel(queue::INITIAL_BYTES, |r: &Reply| r.payload.len());
        let source = Endpoint::Ip("192.0.2.1:53".parse().unwrap());
        let codec = SingCodec(None);
        let traffic = Arc::new(MappingTraffic::default());
        let enqueue = |packet: &'static [u8]| {
            tx.try_send(Reply {
                source: source.clone(),
                payload: Bytes::from_static(packet),
                alternate: Some(traffic.clone()),
            })
            .unwrap();
        };
        enqueue(b"one");
        enqueue(b"two");
        enqueue(b"old");

        // Room for one complete frame and the first byte of the next.
        let (stream, mut peer) = duplex(13);
        {
            let writer = std::pin::pin!(write_replies(&mut rx, stream, &codec));
            assert!(writer.now_or_never().is_none());
            enqueue(b"new");
        }
        drop(tx);
        let mut old = Vec::new();
        peer.read_to_end(&mut old).await.unwrap();
        assert_eq!(old, b"\0\xc0\0\x02\x01\0\x35\0\x03one\0");
        assert_eq!(traffic.snapshot().rx_packets, 1);

        let mut replacement = Vec::new();
        write_replies(&mut rx, &mut replacement, &codec).await;
        assert_eq!(
            replacement,
            b"\0\xc0\0\x02\x01\0\x35\0\x03old\0\xc0\0\x02\x01\0\x35\0\x03new"
        );
        let received = traffic.snapshot();
        assert_eq!((received.rx_packets, received.rx_bytes), (3, 9));
    }
}
