//! Inbound adaptation after the carrier has authenticated a stream.
use super::{DatagramCodec, PacketWriter};
use bytes::Bytes;
use plumbd_core::{
    BoxFuture, BoxStream, CancelCause, Context, Endpoint, InboundHandler, IncomingTcp, UdpFlow,
    UdpFlowSender, queue,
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
    let (ctx, cancel) = ctx.child();
    let _guard = cancel.cancel_on_drop(CancelCause::Cancelled);
    let (mut reader, writer) = tokio::io::split(stream);
    let mut writer = PacketWriter::new(writer, &codec);
    let (flow, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
    let (tx, mut rx) = drv.split();
    let up = async {
        while let Ok(Some((_, payload))) = codec.read_packet(&mut reader).await {
            if tx.send(payload).await.is_err() {
                break;
            }
        }
    };
    let down = async {
        while let Some(payload) = rx.recv().await {
            if writer.send(&target, &payload).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        () = up => {}
        () = down => {}
        () = handler.handle_udp(&ctx, source, target.clone(), flow) => {}
    }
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
        let (ctx, cancel) = owner.child();
        let (replies, rx) = queue::channel(queue::INITIAL_BYTES, |r: &Reply| r.payload.len());
        Self {
            ctx,
            _cancel: cancel.cancel_on_drop(CancelCause::Cancelled),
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
        let mut writer = PacketWriter::new(writer, &codec);
        let Self {
            ctx,
            scope,
            flows,
            replies,
            rx,
            ..
        } = self;
        let write = async {
            while let Some(reply) = rx.recv().await {
                match writer.send(&reply.source, &reply.payload).await {
                    Ok(true) => {
                        if let Some(traffic) = reply.alternate {
                            traffic.received(reply.payload.len());
                        }
                    }
                    Ok(false) => continue,
                    Err(_) => break,
                }
            }
        };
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
