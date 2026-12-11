//! First-class internal hostname resolution decoupled from DNS wire framing.
//!
//! [`Resolver`] returns an asynchronous [`ResolveStream`] so address families
//! (such as AAAA and A) can arrive incrementally for RFC 8305 lazy Happy
//! Eyeballs and dynamic refresh without waiting for every query to finish.

use crate::{CancelCause, Context, CoreError, Result};
use std::{io, net::IpAddr};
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

/// Asynchronous stream of incremental IP resolution events.
pub struct ResolveStream {
    rx: mpsc::Receiver<ResolveEvent>,
    _guards: Vec<Box<dyn Send>>,
}

impl ResolveStream {
    pub fn channel(capacity: usize) -> (ResolveSender, Self) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            ResolveSender { tx },
            Self {
                rx,
                _guards: Vec::new(),
            },
        )
    }

    /// Create a resolution channel paired with a child [`Context`] that cancels
    /// automatically if the consumer drops this [`ResolveStream`] early.
    pub fn scoped_channel(parent: &Context, capacity: usize) -> (Context, ResolveSender, Self) {
        let (ctx, cancel) = parent.child();
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            ctx,
            ResolveSender { tx },
            Self {
                rx,
                _guards: vec![Box::new(cancel.cancel_on_drop(CancelCause::Cancelled))],
            },
        )
    }

    /// Attach a drop guard (such as a cancellation link or cancel-on-drop
    /// handle) so dropping this stream tears down backing work in registration
    /// order without displacing existing guards.
    pub fn with_drop_guard<G: Send + 'static>(mut self, guard: G) -> Self {
        self._guards.push(Box::new(guard));
        self
    }

    /// Create an already-completed stream yielding `ips`.
    pub fn from_ips(ips: Vec<IpAddr>) -> Self {
        let (tx, rx) = mpsc::channel(1);
        if !ips.is_empty() {
            let _ = tx.try_send(ResolveEvent::Addresses(ips));
        }
        Self {
            rx,
            _guards: Vec::new(),
        }
    }

    /// Create an already-completed stream yielding a single error event.
    pub fn from_error(message: impl Into<String>) -> Self {
        let (tx, rx) = mpsc::channel(1);
        let _ = tx.try_send(ResolveEvent::Error(message.into()));
        Self {
            rx,
            _guards: Vec::new(),
        }
    }

    pub async fn next(&mut self) -> Option<ResolveEvent> {
        self.rx.recv().await
    }

    /// Collect all addresses until the stream finishes, deduplicating while
    /// preserving arrival order. Returns an error if no addresses were produced.
    pub async fn collect_ips(mut self, ctx: &Context) -> Result<Vec<IpAddr>> {
        let mut ips = Vec::new();
        let mut first_error = None;
        loop {
            let event = match ctx.run(self.next()).await {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(cause) => return Err(CoreError::Cancelled(cause)),
            };
            match event {
                ResolveEvent::Addresses(batch) => {
                    for ip in batch {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                ResolveEvent::Error(msg) => {
                    if first_error.is_none() {
                        first_error = Some(msg);
                    }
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
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream;
}

impl<R: Resolver + ?Sized> Resolver for std::sync::Arc<R> {
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        (**self).resolve(ctx, host)
    }
}

impl<R: Resolver + ?Sized> Resolver for &R {
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        (**self).resolve(ctx, host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
