//! First-class internal hostname resolution decoupled from DNS wire framing.
//!
//! [`Resolver`] returns an asynchronous [`ResolveStream`] so address families
//! (such as AAAA and A) can arrive incrementally for RFC 8305 lazy Happy
//! Eyeballs and dynamic refresh without waiting for every query to finish.

use crate::{CancelCause, ConnectionPool, Context, CoreError, Result};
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
}

impl ResolveSender {
    pub async fn send_addresses(&self, ips: Vec<IpAddr>) -> bool {
        if ips.is_empty() {
            return !self.tx.is_closed();
        }
        self.tx.send(ResolveEvent::Addresses(ips)).await.is_ok()
    }

    pub async fn send_error(&self, message: impl Into<String>) -> bool {
        self.tx
            .send(ResolveEvent::Error(message.into()))
            .await
            .is_ok()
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
            ResolveSender { tx },
            Self {
                source: ResolveSource::Channel(rx),
                lifetime: None,
                _guards: Vec::new(),
            },
        )
    }

    /// Create a resolution channel paired with a child [`Context`] that cancels
    /// automatically if the consumer drops this [`ResolveStream`] early.
    pub fn scoped_channel(parent: &Context, capacity: usize) -> (Context, ResolveSender, Self) {
        let (ctx, cancel) = parent.child();
        let (tx, stream) = Self::channel(capacity);
        (
            ctx,
            tx,
            stream.with_drop_guard(cancel.cancel_on_drop(CancelCause::Cancelled)),
        )
    }

    /// Attach a drop guard (such as a cancellation link or cancel-on-drop
    /// handle) so dropping this stream tears down backing work in registration
    /// order without displacing existing guards.
    pub fn with_drop_guard<G: Send + 'static>(mut self, guard: G) -> Self {
        self._guards.push(Box::new(guard));
        self
    }

    /// End the stream when any owning resource cancels, even when a
    /// producer outside that resource still holds a sender.
    pub fn until_cancelled(mut self, ctx: &Context) -> Self {
        self.lifetime = Some(match self.lifetime.take() {
            None => ctx.clone(),
            Some(inner) if inner.same_as(ctx) => inner,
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

    async fn next_for(&mut self, ctx: &Context) -> Result<Option<ResolveEvent>> {
        // Only a channel can suspend and needs to register a cancellation waiter.
        if matches!(self.source, ResolveSource::Channel(_)) {
            return Ok(ctx.run(self.next()).await?);
        }
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        Ok(self.next().await)
    }

    /// Collect all addresses until the stream finishes, deduplicating while
    /// preserving arrival order. Returns an error if no addresses were produced.
    pub async fn collect_ips(mut self, ctx: &Context) -> Result<Vec<IpAddr>> {
        let mut ips = Vec::new();
        let mut first_error = None;
        while let Some(event) = self.next_for(ctx).await? {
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
        let (extra_ctx, extra_cancel) = root.child();
        let stream = stream.with_drop_guard(extra_cancel.cancel_on_drop(CancelCause::Cancelled));

        assert!(!stream_ctx.is_cancelled());
        assert!(!extra_ctx.is_cancelled());
        drop(stream);
        assert!(stream_ctx.is_cancelled());
        assert!(extra_ctx.is_cancelled());
    }
}
