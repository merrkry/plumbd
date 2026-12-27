//! First-class internal hostname resolution decoupled from DNS wire framing.
//!
//! [`Resolver`] returns an asynchronous [`ResolveStream`] so address families
//! (such as AAAA and A) can arrive incrementally for RFC 8305 lazy Happy
//! Eyeballs and dynamic refresh without waiting for every query to finish.

use crate::{ConnectionPool, Context, CoreError, Result};
use std::{io, net::IpAddr, sync::Arc};
use tokio::sync::mpsc;

/// Incremental event yielded by a [`Resolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveEvent {
    /// One or more newly resolved IP addresses.
    Addresses(Vec<IpAddr>),
    /// Family-level or upstream error encountered while resolving.
    Error(String),
}

/// Sender half for streaming [`ResolveEvent`]s into a [`ResolveStream`].
#[derive(Clone)]
pub struct ResolveSender {
    tx: mpsc::Sender<ResolveEvent>,
    scope: Option<Context>,
}

impl ResolveSender {
    async fn send(&self, event: ResolveEvent) -> bool {
        let send = self.tx.send(event);
        match &self.scope {
            Some(ctx) => matches!(ctx.run(send).await, Ok(Ok(()))),
            None => send.await.is_ok(),
        }
    }

    pub async fn send_addresses(&self, ips: Vec<IpAddr>) -> bool {
        if ips.is_empty() {
            return !self.tx.is_closed() && !self.scope.as_ref().is_some_and(Context::is_cancelled);
        }
        self.send(ResolveEvent::Addresses(ips)).await
    }

    pub async fn send_error(&self, message: impl Into<String>) -> bool {
        self.send(ResolveEvent::Error(message.into())).await
    }
}

enum ResolveSource {
    Channel(mpsc::Receiver<ResolveEvent>),
    Once(Option<ResolveEvent>),
    Ready(std::vec::IntoIter<ResolveEvent>),
}

/// Asynchronous stream of incremental IP resolution events.
pub struct ResolveStream {
    source: ResolveSource,
    lifetime: Option<Context>,
    _guards: Vec<Box<dyn Send>>,
}

impl FromIterator<ResolveEvent> for ResolveStream {
    fn from_iter<T: IntoIterator<Item = ResolveEvent>>(events: T) -> Self {
        Self {
            source: ResolveSource::Ready(Vec::from_iter(events).into_iter()),
            lifetime: None,
            _guards: Vec::new(),
        }
    }
}

impl ResolveStream {
    pub fn channel(capacity: usize) -> (ResolveSender, Self) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            ResolveSender { tx, scope: None },
            Self {
                source: ResolveSource::Channel(rx),
                lifetime: None,
                _guards: Vec::new(),
            },
        )
    }

    /// Dropping the stream cancels its child context. Cancellation interrupts
    /// both reads and writes, including a guest blocked on a full channel.
    pub fn scoped_channel(parent: &Context, capacity: usize) -> (Context, ResolveSender, Self) {
        let (ctx, guard) = parent.scoped_child();
        let (mut tx, stream) = Self::channel(capacity);
        tx.scope = Some(ctx.clone());
        let stream = stream.until_cancelled(&ctx).with_drop_guard(guard);
        (ctx, tx, stream)
    }

    /// Attach a drop guard (such as a cancellation link or cancel-on-drop
    /// handle) without displacing existing guards.
    pub fn with_drop_guard<G: Send + 'static>(mut self, guard: G) -> Self {
        self._guards.push(Box::new(guard));
        self
    }

    /// End the stream when any owning resource cancels, even when a
    /// producer outside that resource still holds a sender.
    pub fn until_cancelled(mut self, ctx: &Context) -> Self {
        self.lifetime = Some(match self.lifetime.take() {
            None => ctx.clone(),
            Some(inner) if inner.same_as(ctx) || inner.is_descendant_of(ctx) => inner,
            Some(inner) if ctx.is_descendant_of(&inner) => ctx.clone(),
            Some(inner) => {
                let (combined, cancel) = inner.child();
                let link = ctx.link_cancel(cancel);
                self._guards.push(Box::new(link));
                combined
            }
        });
        self
    }

    /// Create an already-completed stream yielding `ips`.
    pub fn from_ips(ips: Vec<IpAddr>) -> Self {
        let event = (!ips.is_empty()).then_some(ResolveEvent::Addresses(ips));
        Self {
            source: ResolveSource::Once(event),
            lifetime: None,
            _guards: Vec::new(),
        }
    }

    /// Create an already-completed stream yielding a single error event.
    pub fn from_error(message: impl Into<String>) -> Self {
        Self {
            source: ResolveSource::Once(Some(ResolveEvent::Error(message.into()))),
            lifetime: None,
            _guards: Vec::new(),
        }
    }

    pub async fn next(&mut self) -> Option<ResolveEvent> {
        match &mut self.source {
            ResolveSource::Channel(rx) => match &self.lifetime {
                Some(ctx) => ctx.run(rx.recv()).await.ok().flatten(),
                None => rx.recv().await,
            },
            _ if self.lifetime.as_ref().is_some_and(Context::is_cancelled) => None,
            ResolveSource::Once(event) => event.take(),
            ResolveSource::Ready(events) => events.next(),
        }
    }

    pub fn with_lease(self, lease: crate::ConnLease) -> Self {
        self.until_cancelled(lease.ctx()).with_drop_guard(lease)
    }

    /// Collect all addresses until the stream finishes, deduplicating while
    /// preserving arrival order. Returns an error if no addresses were produced.
    pub async fn collect_ips(mut self, ctx: &Context) -> Result<Vec<IpAddr>> {
        let mut ips = Vec::new();
        let mut first_error = None;
        while let Some(event) = ctx.run(self.next()).await? {
            match event {
                ResolveEvent::Addresses(batch) => {
                    for ip in batch {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                ResolveEvent::Error(msg) => {
                    first_error.get_or_insert(msg);
                }
            }
        }
        if ips.is_empty() {
            return Err(CoreError::Io(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                first_error.unwrap_or_else(|| "DNS resolution returned no addresses".into()),
            )));
        }
        Ok(ips)
    }
}

/// First-class internal hostname resolver.
pub trait Resolver: Send + Sync {
    /// Expose any idle carrier leases owned by this resolver for shutdown and reset.
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        None
    }

    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream;
}

impl<R: Resolver + ?Sized> Resolver for Arc<R> {
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        (**self).connection_pool()
    }

    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        (**self).resolve(ctx, host)
    }
}

impl<R: Resolver + ?Sized> Resolver for &R {
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        (**self).connection_pool()
    }

    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        (**self).resolve(ctx, host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CancelCause;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn scoped_resolution_stops_both_ends_even_when_the_other_half_is_retained() {
        let (owner, cancel) = Context::root();
        let (_, writer, mut full) = ResolveStream::scoped_channel(&owner, 1);
        let (_, _writer, mut empty) = ResolveStream::scoped_channel(&owner, 1);
        assert!(writer.send_error("queued").await);
        let mut send = std::pin::pin!(writer.send_error("blocked"));
        let mut read = std::pin::pin!(empty.next());
        assert!(send.as_mut().now_or_never().is_none());
        assert!(read.as_mut().now_or_never().is_none());
        cancel.cancel();
        assert_eq!(send.now_or_never(), Some(false));
        assert_eq!(read.now_or_never(), Some(None));
        assert_eq!(full.next().await, None);
        assert!(!writer.send_addresses(Vec::new()).await);
    }

    #[tokio::test]
    async fn ready_results_observe_owner_and_collector_cancellation() {
        let v4 = IpAddr::from([192, 0, 2, 1]);
        let v6 = IpAddr::from([1_u16; 8]);
        let ready = || {
            [
                ResolveEvent::Addresses(vec![v6, v6]),
                ResolveEvent::Error("family error".into()),
                ResolveEvent::Addresses(vec![v4, v6]),
            ]
            .into_iter()
            .collect::<ResolveStream>()
        };
        let (owner, cancel_owner) = Context::root();
        let (caller, cancel_caller) = Context::root();
        assert_eq!(ready().collect_ips(&caller).await.unwrap(), [v6, v4]);
        let mut stream = ready().until_cancelled(&owner).until_cancelled(&owner);
        assert_eq!(
            stream.next().await,
            Some(ResolveEvent::Addresses(vec![v6, v6]))
        );
        cancel_owner.cancel();
        assert_eq!(stream.next().await, None);

        cancel_caller.cancel_with(CancelCause::DeadlineExceeded);
        assert!(matches!(
            ready().collect_ips(&caller).await,
            Err(CoreError::Cancelled(CancelCause::DeadlineExceeded))
        ));
    }

    #[test]
    fn with_drop_guard_preserves_scoped_channel_guard() {
        let (root, _cancel) = Context::root();
        let (stream_ctx, _tx, stream) = ResolveStream::scoped_channel(&root, 2);
        let (extra_ctx, extra_guard) = root.scoped_child();
        let stream = stream.with_drop_guard(extra_guard);

        assert!(!stream_ctx.is_cancelled());
        assert!(!extra_ctx.is_cancelled());
        drop(stream);
        assert!(stream_ctx.is_cancelled());
        assert!(extra_ctx.is_cancelled());
    }
}
