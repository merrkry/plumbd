//! One multiplexed connection shared by concurrent operations.

use crate::{CancelHandle, CancelOnDrop, ConnectionPool, Context, CoreError};
use parking_lot::Mutex;
use std::{
    ops::Deref,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{runtime::Handle, sync::watch, task::AbortHandle, time::Instant};

pub struct Pool<T: Send + Sync + 'static, E: Send + Sync + 'static> {
    owner: Context,
    idle_timeout: Option<Duration>,
    state: Mutex<State<T, E>>,
}

struct State<T: Send + Sync + 'static, E: Send + Sync + 'static> {
    draining: bool,
    slot: Slot<T, E>,
}

#[derive(Default)]
enum Slot<T: Send + Sync + 'static, E: Send + Sync + 'static> {
    #[default]
    Empty,
    Connecting(Weak<Dial<T, E>>),
    Ready {
        connection: Arc<Connection<T>>,
        active: Weak<Lease<T, E>>,
        idle: Option<Idle>,
    },
}

// Only the task owns the dial. If it panics or is never polled its
// sender closes, and new callers cannot join the abandoned attempt.
struct Dial<T: Send + Sync + 'static, E: Send + Sync + 'static> {
    waiters: Weak<CancelOnDrop>,
    reset: CancelHandle,
    result: watch::Sender<Outcome<T, E>>,
}

enum Outcome<T: Send + Sync + 'static, E: Send + Sync + 'static> {
    Pending,
    Connected(Arc<Lease<T, E>>),
    Failed(E),
    Reset,
}

struct Connection<T> {
    value: T,
    _lifetime: Arc<CancelOnDrop>,
    idle: Option<(Handle, Duration)>,
}

struct Idle(AbortHandle);

impl Drop for Idle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// All concurrent borrowers share a lease. Its last release starts the idle
/// period even if the last borrower never polled the published result.
pub struct Lease<T: Send + Sync + 'static, E: Send + Sync + 'static> {
    connection: Arc<Connection<T>>,
    pool: Weak<Pool<T, E>>,
}

impl<T: Send + Sync, E: Send + Sync> Deref for Lease<T, E> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.connection.value
    }
}

impl<T: Send + Sync, E: Send + Sync> Drop for Lease<T, E> {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let lease = {
            let mut state = pool.state.lock();
            let Slot::Ready { active, .. } = &state.slot else {
                return;
            };
            if !std::ptr::eq(active.as_ptr(), self) {
                return;
            }
            if state.draining {
                // This lease still owns the connection until after unlock.
                state.slot = Slot::Empty;
                return;
            }
            active.clone()
        };
        let Some((runtime, timeout)) = &self.connection.idle else {
            return;
        };
        let Some(deadline) = Instant::now().checked_add(*timeout) else {
            return;
        };
        let weak = self.pool.clone();
        // A stream can be released outside a runtime. A timer that already
        // woke before reuse must not retire a later idle period.
        let expired = lease.clone();
        let Ok(task) = pool.owner.task(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(pool) = weak.upgrade() {
                pool.remove_if(
                    |slot| matches!(slot, Slot::Ready { active, .. } if active.ptr_eq(&expired)),
                );
            }
        }) else {
            return;
        };
        let timer = Idle(runtime.spawn(task).abort_handle());
        let mut state = pool.state.lock();
        if let Slot::Ready { active, idle, .. } = &mut state.slot
            && active.ptr_eq(&lease)
        {
            debug_assert!(idle.is_none());
            *idle = Some(timer);
        }
    }
}

impl<T: Send + Sync, E: Send + Sync> ConnectionPool for Pool<T, E> {
    fn begin_drain(&self) {
        let mut state = self.state.lock();
        state.draining = true;
        if matches!(&state.slot, Slot::Ready { active, .. } if active.strong_count() == 0) {
            let detached = std::mem::take(&mut state.slot);
            drop(state);
            drop(detached);
        }
    }

    fn reset_pools(&self) {
        let detached = std::mem::take(&mut self.state.lock().slot);
        if let Slot::Connecting(pending) = detached
            && let Some(dial) = pending.upgrade()
        {
            dial.reset.cancel();
        }
    }
}

impl<T: Send + Sync, E: Send + Sync> Pool<T, E> {
    pub fn new(owner: Context, idle_timeout: Option<Duration>) -> Arc<Self> {
        Arc::new(Self {
            owner,
            idle_timeout,
            state: Mutex::new(State {
                draining: false,
                slot: Slot::Empty,
            }),
        })
    }

    pub fn owner(&self) -> &Context {
        &self.owner
    }

    fn remove_if(&self, predicate: impl FnOnce(&Slot<T, E>) -> bool) {
        let mut state = self.state.lock();
        if predicate(&state.slot) {
            let detached = std::mem::take(&mut state.slot);
            drop(state);
            drop(detached);
        }
    }

    pub fn evict_if(&self, predicate: impl FnOnce(&T) -> bool) {
        let connection = match &self.state.lock().slot {
            Slot::Ready { connection, .. } => connection.clone(),
            _ => return,
        };
        if predicate(&connection.value) {
            self.evict_connection(&connection);
        }
    }

    fn evict_connection(&self, evicted: &Arc<Connection<T>>) {
        self.remove_if(
            |slot| matches!(slot, Slot::Ready { connection, .. } if Arc::ptr_eq(connection, evicted)),
        );
    }

    pub fn evict(&self, lease: &Lease<T, E>) {
        self.evict_connection(&lease.connection);
    }

    fn lease(self: &Arc<Self>, connection: Arc<Connection<T>>) -> Arc<Lease<T, E>> {
        Arc::new(Lease {
            connection,
            pool: Arc::downgrade(self),
        })
    }

    fn publish(self: &Arc<Self>, dial: &Arc<Dial<T, E>>, result: Result<T, E>) -> Outcome<T, E> {
        let mut state = self.state.lock();
        let Slot::Connecting(current) = &state.slot else {
            return Outcome::Reset;
        };
        if !std::ptr::eq(current.as_ptr(), Arc::as_ptr(dial)) {
            return Outcome::Reset;
        }
        state.slot = Slot::Empty;
        let value = match result {
            Ok(value) => value,
            Err(error) => return Outcome::Failed(error),
        };
        // Transfer the waiters' cancellation guard to the connection only
        // while a caller is still interested in the result.
        let Some(lifetime) = dial.waiters.upgrade() else {
            drop(state);
            return Outcome::Reset;
        };
        let connection = Arc::new(Connection {
            value,
            _lifetime: lifetime,
            idle: self
                .idle_timeout
                .map(|timeout| (Handle::current(), timeout)),
        });
        let lease = self.lease(connection.clone());
        state.slot = Slot::Ready {
            connection,
            active: Arc::downgrade(&lease),
            idle: None,
        };
        Outcome::Connected(lease)
    }

    /// The caller bounds its own wait. The dial runs under the owner's child
    /// context until its last waiter leaves, on reset or on owner cancellation.
    /// On success the same context owns the connection and its drivers.
    pub async fn acquire<F, Fut>(
        self: &Arc<Self>,
        is_usable: fn(&T) -> bool,
        mut connect: F,
        copy_error: fn(&E) -> E,
    ) -> Result<(Arc<Lease<T, E>>, bool), E>
    where
        F: FnMut(Context) -> Fut,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        E: From<CoreError>,
    {
        // A reset or peer close between publication and delivery can make
        // a dial obsolete. Bound retries even if every fresh peer closes.
        const MAX_REDIALS: usize = 2;
        for _ in 0..=MAX_REDIALS {
            self.owner.check().map_err(CoreError::Cancelled)?;
            let candidate = self.checkout(&mut connect, copy_error).await;
            self.owner.check().map_err(CoreError::Cancelled)?;
            match candidate? {
                Some((lease, reused)) if is_usable(&lease) => return Ok((lease, reused)),
                Some((lease, _)) => self.evict(&lease),
                None if self.state.lock().draining => break,
                None => {}
            }
        }
        Err(CoreError::Closed.into())
    }

    /// Take a cached lease or join a shared dial. A reset detaches the
    /// previous attempt and returns None to its waiters.
    async fn checkout<F, Fut>(
        self: &Arc<Self>,
        connect: &mut F,
        copy_error: fn(&E) -> E,
    ) -> Result<Option<(Arc<Lease<T, E>>, bool)>, E>
    where
        F: FnMut(Context) -> Fut,
        Fut: Future<Output = Result<T, E>> + Send + 'static,
        E: From<CoreError>,
    {
        let (mut result, _interest, start) = {
            let mut state = self.state.lock();
            match &mut state.slot {
                Slot::Ready {
                    connection,
                    active,
                    idle,
                } => {
                    let lease = active.upgrade().unwrap_or_else(|| {
                        idle.take();
                        let lease = self.lease(connection.clone());
                        *active = Arc::downgrade(&lease);
                        lease
                    });
                    return Ok(Some((lease, true)));
                }
                Slot::Connecting(pending)
                    if let Some(dial) = pending.upgrade()
                        && let Some(interest) = dial.waiters.upgrade() =>
                {
                    (dial.result.subscribe(), interest, None)
                }
                _ => {
                    let (ctx, guard) = self.owner.scoped_child();
                    let interest = Arc::new(guard);
                    let (tx, rx) = watch::channel(Outcome::Pending);
                    let dial = Arc::new(Dial {
                        waiters: Arc::downgrade(&interest),
                        reset: interest.handle().clone(),
                        result: tx,
                    });
                    let stale =
                        std::mem::replace(&mut state.slot, Slot::Connecting(Arc::downgrade(&dial)));
                    drop(state);
                    drop(stale);
                    (rx, interest, Some((ctx, dial)))
                }
            }
        };
        let reused = start.is_none();
        if let Some((ctx, dial)) = start {
            let pool = self.clone();
            let on_failure = dial.reset.clone().cancel_on_drop();
            let connect = connect(ctx.clone());
            self.owner
                .spawn(async move {
                    // Reset cancels only this child. The owner task still has to
                    // tell surviving waiters to join the replacement dial.
                    let result = match ctx.run(connect).await {
                        Ok(result) => result,
                        Err(cause) => Err(CoreError::Cancelled(cause).into()),
                    };
                    let outcome = pool.publish(&dial, result);
                    if matches!(outcome, Outcome::Connected(_)) {
                        on_failure.disarm();
                    } else {
                        drop(on_failure);
                    }
                    let _ = dial.result.send(outcome);
                })
                .map_err(CoreError::Cancelled)?;
        }
        result.changed().await.map_err(|_| CoreError::Closed)?;
        match &*result.borrow() {
            Outcome::Connected(lease) => Ok(Some((lease.clone(), reused))),
            Outcome::Failed(error) => Err(copy_error(error)),
            Outcome::Reset => Ok(None),
            Outcome::Pending => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use tokio::time::advance;

    type TestPool = Arc<Pool<Context, CoreError>>;

    async fn acquire(pool: &TestPool) -> (Arc<Lease<Context, CoreError>>, bool) {
        pool.acquire(
            |ctx| !ctx.is_cancelled(),
            |ctx| std::future::ready(Ok(ctx)),
            |_| unreachable!("the test dial always succeeds"),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_published_drain_result_keeps_the_session_for_unpolled_waiters() {
        let pool = Pool::new(Context::background(), None);
        let mut first = Box::pin(acquire(&pool));
        let mut second = Box::pin(acquire(&pool));
        let mut cancelled = Box::pin(acquire(&pool));
        for waiter in [&mut first, &mut second, &mut cancelled] {
            assert!(waiter.as_mut().now_or_never().is_none());
        }
        pool.begin_drain();
        pool.owner().wait().await;
        let (lease, reused) = first.await;
        assert!(!reused);
        let session = Context::clone(&lease);
        drop(lease);
        drop(cancelled);
        assert!(!session.is_cancelled());
        let (lease, reused) = second.await;
        assert!(reused && session.same_as(&lease));
        drop(lease);
        assert!(session.is_cancelled());
    }

    #[tokio::test]
    async fn a_peer_lost_before_delivery_is_replaced_for_all_waiters() {
        let pool: TestPool = Pool::new(Context::background(), None);
        let (peer, close) = Context::root();
        let mut first = Some(peer.clone());
        let mut pending = Box::pin(pool.acquire(
            |peer| !peer.is_cancelled(),
            |ctx| std::future::ready(Ok(first.take().unwrap_or(ctx))),
            |_| unreachable!(),
        ));
        assert!(pending.as_mut().now_or_never().is_none());
        let mut joined = Box::pin(acquire(&pool));
        assert!(joined.as_mut().now_or_never().is_none());
        pool.owner().wait().await;
        close.cancel();
        let (lease, reused) = pending.await.unwrap();
        assert!(!reused && !lease.is_cancelled());
        let (next, reused) = joined.await;
        assert!(reused && lease.same_as(&next));
    }

    #[tokio::test]
    async fn owner_abort_takes_priority_over_a_published_connection() {
        let (owner, abort) = Context::root();
        let pool: TestPool = Pool::new(owner.clone(), None);
        let mut pending = Box::pin(pool.acquire(
            |_| true,
            |ctx| std::future::ready(Ok(ctx)),
            |_| unreachable!(),
        ));
        assert!(pending.as_mut().now_or_never().is_none());
        owner.wait().await;
        abort.cancel_with(crate::CancelCause::Aborted);
        assert!(matches!(
            pending.await,
            Err(CoreError::Cancelled(crate::CancelCause::Aborted))
        ));
    }

    #[tokio::test]
    async fn admitted_operations_can_share_a_busy_connection_until_its_last_release() {
        let pool = Pool::new(Context::background(), None);
        let (first, _) = acquire(&pool).await;
        let session = Context::clone(&first);
        pool.begin_drain();
        let (second, reused) = acquire(&pool).await;
        assert!(reused && session.same_as(&second));
        drop(first);
        assert!(!session.is_cancelled());
        drop(second);
        assert!(session.is_cancelled());
        let (fresh, reused) = acquire(&pool).await;
        assert!(!reused && !session.same_as(&fresh));
        let other = Context::clone(&fresh);
        drop(fresh);
        assert!(other.is_cancelled());
    }

    #[tokio::test]
    async fn a_new_caller_can_dial_before_an_abandoned_attempt_runs_cleanup() {
        let pool = Pool::new(Context::background(), None);
        let mut abandoned = Box::pin(acquire(&pool));
        assert!(abandoned.as_mut().now_or_never().is_none());
        drop(abandoned);
        // No yield between the final cancellation and the next acquisition.
        let (fresh, reused) = acquire(&pool).await;
        assert!(!reused);
        pool.owner().wait().await;
        let (current, reused) = acquire(&pool).await;
        assert!(reused && current.same_as(&fresh) && !current.is_cancelled());
    }

    #[tokio::test]
    async fn reset_before_the_first_poll_redirects_waiters_and_preserves_active_leases() {
        let pool = Pool::new(Context::background(), None);
        let mut pending = Box::pin(acquire(&pool));
        assert!(pending.as_mut().now_or_never().is_none());
        pool.reset_pools();
        let (old, reused) = acquire(&pool).await;
        assert!(!reused);
        let (joined, reused) = pending.await;
        assert!(reused && old.same_as(&joined));
        drop(joined);

        pool.reset_pools();
        let (fresh, reused) = acquire(&pool).await;
        assert!(!reused && !fresh.same_as(&old));
        assert!(!old.is_cancelled());
        pool.evict(&old);
        let old_ctx = Context::clone(&old);
        drop(old);
        assert!(old_ctx.is_cancelled());
        let (current, reused) = acquire(&pool).await;
        assert!(reused && fresh.same_as(&current));
    }

    #[tokio::test(start_paused = true)]
    async fn releasing_a_stream_outside_tokio_still_retires_the_connection() {
        let pool = Pool::new(Context::background(), Some(Duration::from_secs(10)));
        let (lease, _) = acquire(&pool).await;
        let session = Context::clone(&lease);
        std::thread::spawn(move || drop(lease)).join().unwrap();
        pool.owner().wait().await;
        assert!(session.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_last_release_starts_a_new_idle_period() {
        let timeout = Duration::from_secs(12);
        let pool = Pool::new(Context::background(), Some(timeout));
        let (first, _) = acquire(&pool).await;
        let session = Context::clone(&first);
        let (second, _) = acquire(&pool).await;
        drop(first);
        advance(timeout * 2).await;
        assert!(!session.is_cancelled());
        drop(second);
        advance(timeout / 2).await;
        let (next, reused) = acquire(&pool).await;
        assert!(reused && session.same_as(&next));
        let released = Instant::now();
        drop(next);
        session.cancelled().await;
        assert!(released.elapsed() >= timeout);
        pool.owner().wait().await;
        let (_, reused) = acquire(&pool).await;
        assert!(!reused);
    }
}
