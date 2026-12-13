//! Bridge single-target policy routes to address-bearing protocol sessions.
//! The protocol owns one driver (and one set of packet counters) per mapping.

use super::{Mapping, MappingTraffic, UdpMappings};
use crate::{
    CancelCause, ConnMeta, Context, CoreError, Endpoint, Result, UdpConn, UdpFlow,
    context::CancelOnDrop, queue,
};
use bytes::Bytes;
use std::sync::{Arc, Weak};

pub struct Relay {
    tx: queue::Sender<(Endpoint, Bytes)>,
    ctx: Context,
    _cancel: CancelOnDrop,
}

pub enum Uploads {
    Shared(queue::Receiver<(Endpoint, Bytes)>, Arc<MappingTraffic>),
    Private(Endpoint, queue::Receiver<Bytes>),
}

impl Uploads {
    /// Count a payload once after the protocol accepts all its frames.
    pub fn sent(&self, len: usize) {
        if let Self::Shared(_, traffic) = self {
            traffic.sent(len, 1);
        }
    }

    pub async fn recv(&mut self) -> Option<(Endpoint, Bytes)> {
        match self {
            Self::Shared(rx, _) => rx.recv().await,
            Self::Private(target, rx) => Some((target.clone(), rx.recv().await?)),
        }
    }
}

/// Stable across mapping generations within one inbound scope. Protocols
/// should scope this key to their own pool before deriving a wire identifier.
#[derive(Clone, Copy, Hash)]
pub struct RelayIdentity {
    client: u64,
    outbound: Option<u64>,
}

#[derive(Clone)]
pub enum ReturnPath {
    Shared(Weak<Mapping<Relay>>, RelayIdentity),
    Private(Endpoint, queue::Sender<Bytes>),
}

impl ReturnPath {
    pub fn shared_identity(&self) -> Option<RelayIdentity> {
        match self {
            Self::Shared(_, identity) => Some(*identity),
            Self::Private(..) => None,
        }
    }

    /// Keep backpressure on a dedicated reader.
    pub async fn deliver(&self, source: Endpoint, payload: Bytes) {
        if let Some((tx, payload)) = self.route(source, payload) {
            let _ = tx.send(payload).await;
        }
    }

    /// A multiplexed reader must never stall on a single destination.
    pub fn try_deliver(&self, source: Endpoint, payload: Bytes) {
        if let Some((tx, payload)) = self.route(source, payload) {
            let _ = tx.try_send(payload);
        }
    }

    fn route(&self, source: Endpoint, payload: Bytes) -> Option<(&queue::Sender<Bytes>, Bytes)> {
        match self {
            Self::Shared(weak, _) => {
                if let (Some(mapping), Endpoint::Ip(addr)) = (weak.upgrade(), source) {
                    mapping.replies.deliver(addr, payload);
                }
                None
            }
            // A domain may have been resolved at the other end.
            Self::Private(target, tx) => {
                (!matches!(target, Endpoint::Ip(_)) || *target == source).then_some((tx, payload))
            }
        }
    }
}

impl Relay {
    async fn start<Open, Driver>(
        mapping: &Arc<Mapping<Self>>,
        scope: &Context,
        client_id: u64,
        dial: &Context,
        open: impl FnOnce(Context, Uploads, ReturnPath) -> Open,
    ) -> Result<Self>
    where
        Open: Future<Output = Result<Driver>>,
        Driver: Future<Output = ()> + Send + 'static,
    {
        // Only the handshake belongs to the first dial. The driver survives
        // individual routes but must stop when the inbound scope closes.
        let (ctx, cancel) = scope.child();
        let guard = cancel.clone().cancel_on_drop(CancelCause::Cancelled);
        let link = dial.after_cancel({
            let cancel = cancel.clone();
            move |cause| cancel.cancel_with(cause)
        });
        let (tx, rx) = queue::channel(queue::INITIAL_BYTES, |p: &(Endpoint, Bytes)| p.1.len());
        let weak = Arc::downgrade(mapping);
        let driver = open(
            ctx.clone(),
            Uploads::Shared(rx, mapping.replies.traffic.clone()),
            ReturnPath::Shared(
                weak.clone(),
                RelayIdentity {
                    client: client_id,
                    outbound: mapping.key.outbound,
                },
            ),
        )
        .await?;
        drop(link);
        ctx.spawn(async move {
            let _exit = cancel.cancel_on_drop(CancelCause::Cancelled);
            driver.await;
            if let Some(mapping) = weak.upgrade() {
                mapping.close();
            }
        })
        .map_err(CoreError::Cancelled)?;
        Ok(Self {
            tx,
            ctx,
            _cancel: guard,
        })
    }
}

impl UdpMappings<Relay> {
    /// Open a protocol driver lazily. Only unchanged IP routes can share it.
    /// The opener completes the handshake before returning the driver future.
    pub fn dial<F, Open, Driver>(self: &Arc<Self>, target: Endpoint, open: F) -> UdpConn
    where
        F: FnOnce(Context, Uploads, ReturnPath) -> Open + Send + 'static,
        Open: Future<Output = Result<Driver>> + Send + 'static,
        Driver: Future<Output = ()> + Send + 'static,
    {
        let pool = self.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        UdpConn::lazy_routed(meta, move |dial, conn, origin| {
            Box::pin(async move {
                let (ctx, cancel) = conn.child();
                let guard = cancel.clone().cancel_on_drop(CancelCause::Cancelled);
                let work = ctx.track().map_err(CoreError::Cancelled)?;
                let (tx, mut rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                let incoming = if let (Some(origin), Some(addr)) = (origin, remote_addr) {
                    let scope = origin.scope.clone();
                    let client_id = origin.client_id;
                    let (route, incoming) = pool.register(origin, addr)?;
                    let mapping = &route.mapping;
                    let relay = mapping
                        .transport(|| Relay::start(mapping, &scope, client_id, &dial, open))
                        .await?;
                    let sender = relay.tx.clone();
                    let lifetime = relay.ctx.clone();
                    ctx.spawn(async move {
                        let _guard = cancel.cancel_on_drop(CancelCause::Cancelled);
                        let _route = route;
                        let send = async {
                            while let Some(payload) = rx.recv().await {
                                if sender.send((Endpoint::Ip(addr), payload)).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let _ = lifetime.run(send).await;
                    })
                    .map_err(CoreError::Cancelled)?;
                    incoming
                } else {
                    let (reply, incoming) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
                    let link = dial.after_cancel({
                        let cancel = cancel.clone();
                        move |cause| cancel.cancel_with(cause)
                    });
                    let driver = open(
                        ctx.clone(),
                        Uploads::Private(target.clone(), rx),
                        ReturnPath::Private(target, reply),
                    )
                    .await?;
                    drop(link);
                    ctx.spawn(async move {
                        let _guard = cancel.cancel_on_drop(CancelCause::Cancelled);
                        driver.await;
                    })
                    .map_err(CoreError::Cancelled)?;
                    incoming
                };
                Ok((
                    UdpFlow::new(tx, incoming).push_lifetime(&ctx, work, guard, None),
                    remote_addr,
                ))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp_mapping::UdpScope;

    #[tokio::test]
    async fn private_ip_dial_accepts_only_the_requested_peer() {
        let target = Endpoint::Ip("192.0.2.1:8000".parse().unwrap());
        let other_port = Endpoint::Ip("192.0.2.1:8001".parse().unwrap());
        let other_ip = Endpoint::Ip("192.0.2.2:8000".parse().unwrap());
        let (tx, mut rx) = queue::channel(queue::INITIAL_BYTES, Bytes::len);
        let replies = ReturnPath::Private(target.clone(), tx);
        replies.try_deliver(other_port, Bytes::from_static(b"wrong port"));
        replies
            .deliver(other_ip, Bytes::from_static(b"wrong IP"))
            .await;
        replies.deliver(target, Bytes::new()).await;
        drop(replies);
        assert_eq!(rx.recv().await, Some(Bytes::new()));
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn scope_closes_all_protocol_sessions_including_live_routes() {
        let (ctx, _cancel) = Context::root();
        let scope = UdpScope::default();
        let pool = Arc::new(UdpMappings::<Relay>::default());
        let target = Endpoint::Ip("192.0.2.1:8000".parse().unwrap());
        let open = async |id| {
            let (mut inbound, claim) = scope.bind_association(
                id,
                &target,
                UdpFlow::pair(1024).0,
                |_, _, _| unreachable!(),
            );
            let affinity = inbound.affinity().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let conn = pool.dial(
                target.clone(),
                move |driver_ctx, mut uploads, _| async move {
                    assert!(tx.send(driver_ctx).is_ok());
                    Ok(async move { while uploads.recv().await.is_some() {} })
                },
            );
            let flow = conn.into_relay(&ctx, &target, &mut inbound).await.unwrap();
            (affinity, rx.await.unwrap(), (claim, flow))
        };
        let (a, first, _route_a) = open(1).await;
        let (b, second, _route_b) = open(2).await;
        assert_ne!(a.id(), b.id());
        assert!(!first.is_cancelled() && !second.is_cancelled());
        scope.close();
        assert!(first.is_cancelled() && second.is_cancelled());
        assert!(a.is_closed() && b.is_closed());
    }

    #[tokio::test]
    async fn slow_peer_is_isolated_but_protocol_eof_retires_all_routes() {
        let (ctx, _cancel) = Context::root();
        let scope = UdpScope::default();
        let pool = Arc::new(UdpMappings::<Relay>::default());
        let a = Endpoint::Ip("192.0.2.1:8000".parse().unwrap());
        let b = Endpoint::Ip("192.0.2.2:8000".parse().unwrap());
        let (opened, mut drivers) = tokio::sync::mpsc::unbounded_channel();
        let open = async |target: &Endpoint| {
            let (mut inbound, claim) =
                scope.bind_association(7, target, UdpFlow::pair(1024).0, |_, _, _| unreachable!());
            let affinity = inbound.affinity().unwrap();
            let opened = opened.clone();
            let conn = pool
                .dial(target.clone(), move |_, mut uploads, replies| async move {
                    opened.send(replies.clone()).unwrap();
                    Ok(async move {
                        while let Some((peer, payload)) = uploads.recv().await {
                            uploads.sent(payload.len());
                            if payload.is_empty() {
                                break;
                            }
                            replies.deliver(peer, payload).await;
                        }
                    })
                })
                .with_resource_id(42);
            let flow = conn.into_relay(&ctx, target, &mut inbound).await.unwrap();
            (affinity, claim, flow)
        };
        let (affinity, _first, mut fast) = open(&a).await;
        let (_, _second, mut slow) = open(&b).await;
        let mapping = affinity.mapping(42).unwrap();
        let old = drivers.try_recv().unwrap();
        assert!(drivers.try_recv().is_err());
        let ReturnPath::Shared(reader, _) = &old else {
            panic!("expected shared transport")
        };
        // Hold a reader across EOF to exercise a late callback on a retired generation.
        let reader = reader.upgrade().unwrap();
        // Three datagrams plus queue overhead exceed the initial budget.
        let burst = Bytes::from(vec![0; queue::INITIAL_BYTES / 3]);
        for _ in 0..3 {
            use futures_util::FutureExt;
            assert!(
                old.deliver(b.clone(), burst.clone())
                    .now_or_never()
                    .is_some()
            );
        }
        assert_eq!(mapping.traffic().rx_packets, 2);
        fast.send(Bytes::from_static(b"fast")).await.unwrap();
        assert_eq!(fast.recv().await.unwrap(), b"fast"[..]);
        assert_eq!(slow.recv().await.unwrap(), burst);
        assert_eq!(slow.recv().await.unwrap(), burst);
        fast.send(Bytes::new()).await.unwrap();
        assert_eq!(fast.recv().await, None);
        assert_eq!(slow.recv().await, None);
        assert_eq!(mapping.traffic().tx_packets, 2);
        assert!(affinity.mapping(42).is_none());
        assert!(!affinity.is_closed());

        let (_, _third, mut replacement) = open(&a).await;
        let fresh = affinity.mapping(42).unwrap();
        old.try_deliver(a, Bytes::from_static(b"late"));
        reader.close();
        replacement
            .send(Bytes::from_static(b"fresh"))
            .await
            .unwrap();
        assert_eq!(replacement.recv().await.unwrap(), b"fresh"[..]);
        assert_eq!(fresh.traffic().rx_packets, 1);
        assert_eq!(mapping.traffic().rx_packets, 3);
    }
}
