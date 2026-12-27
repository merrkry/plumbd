//! Unified Go-style structured concurrency: hierarchical cancellation with
//! cause, deadlines, `after_cancel` hooks (zero parked tasks), work tracking,
//! cross-tree completion tracking, and unified `Graceful` / `ShutdownController`
//! (joinable, deadline-tightening, abort-escalating `drain` vs `abort`).

mod scoped_io;
mod shutdown;

pub use scoped_io::{ScopedPacketIo, ScopedStream};
pub use shutdown::{Graceful, ShutdownController, ShutdownOutcome};

use ahash::AHashMap;
use parking_lot::Mutex;
use std::{
    fmt,
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    sync::Notify,
    task::{AbortHandle, JoinHandle},
    time::Instant,
};
use tracing::Instrument;

/// Why a [`Context`] was cancelled.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CancelCause {
    #[error("cancelled")]
    Cancelled,
    #[error("deadline exceeded")]
    DeadlineExceeded,
    #[error("draining")]
    Draining,
    #[error("aborted")]
    Aborted,
}

type IdleCallback = Box<dyn FnOnce() + Send>;
type CancelCallback = Box<dyn FnOnce(CancelCause) + Send>;

enum CancelState {
    Active {
        next_key: u64,
        callbacks: AHashMap<u64, CancelCallback>,
        children: AHashMap<u64, Weak<ContextNode>>,
        timer_abort: Option<AbortHandle>,
    },
    Cancelled(CancelCause),
}

impl CancelState {
    fn active() -> Self {
        Self::Active {
            next_key: 1,
            callbacks: AHashMap::new(),
            children: AHashMap::new(),
            timer_abort: None,
        }
    }
}

struct ContextNode {
    parent: Option<(Arc<ContextNode>, u64)>,
    extra_trackers: Box<[Arc<ContextNode>]>,
    cancelled: AtomicBool,
    state: Mutex<CancelState>,
    cancel_notify: Notify,
    active_work: AtomicUsize,
    idle_notify: Notify,
    idle_callbacks: OnceLock<Box<Mutex<Vec<IdleCallback>>>>,
}

impl ContextNode {
    fn new(
        parent: Option<(Arc<Self>, u64)>,
        extra_trackers: Box<[Arc<Self>]>,
        cancelled: Option<CancelCause>,
    ) -> Arc<Self> {
        let is_cancelled = cancelled.is_some();
        let state = match cancelled {
            Some(cause) => CancelState::Cancelled(cause),
            None => CancelState::active(),
        };
        Arc::new(Self {
            parent,
            extra_trackers,
            cancelled: AtomicBool::new(is_cancelled),
            state: Mutex::new(state),
            cancel_notify: Notify::new(),
            active_work: AtomicUsize::new(0),
            idle_notify: Notify::new(),
            idle_callbacks: OnceLock::new(),
        })
    }

    fn root() -> Arc<Self> {
        Self::new(None, Box::new([]), None)
    }

    fn new_child(parent: &Arc<Self>, extra_trackers: Box<[Arc<Self>]>) -> Arc<Self> {
        if let Some(cause) = Self::chain_cause(parent) {
            return Self::new(Some((parent.clone(), 0)), extra_trackers, Some(cause));
        }

        let mut parent_state = parent.state.lock();
        match &mut *parent_state {
            CancelState::Cancelled(cause) => Self::new(
                Some((parent.clone(), 0)),
                extra_trackers,
                Some(cause.clone()),
            ),
            CancelState::Active {
                next_key, children, ..
            } => {
                let key = *next_key;
                *next_key = next_key.wrapping_add(1).max(1);
                let child = Self::new(Some((parent.clone(), key)), extra_trackers, None);
                children.insert(key, Arc::downgrade(&child));
                child
            }
        }
    }

    fn new_cancelled_child(parent: &Arc<Self>, fallback_cause: CancelCause) -> Arc<Self> {
        let cause = Self::chain_cause(parent).unwrap_or(fallback_cause);
        Self::new(
            Some((parent.clone(), 0)),
            parent.extra_trackers.clone(),
            Some(cause),
        )
    }

    fn is_chain_cancelled(&self) -> bool {
        if self.cancelled.load(Ordering::Acquire) {
            return true;
        }
        let mut cursor = self.parent.as_ref().map(|(p, _)| p);
        while let Some(node) = cursor {
            if node.cancelled.load(Ordering::Acquire) {
                return true;
            }
            cursor = node.parent.as_ref().map(|(p, _)| p);
        }
        false
    }

    fn parent_chain_cause(&self) -> Option<CancelCause> {
        let mut cursor = self.parent.as_ref().map(|(p, _)| p);
        while let Some(node) = cursor {
            if node.cancelled.load(Ordering::Acquire)
                && let CancelState::Cancelled(cause) = &*node.state.lock()
            {
                return Some(cause.clone());
            }
            cursor = node.parent.as_ref().map(|(p, _)| p);
        }
        None
    }

    fn chain_cause(&self) -> Option<CancelCause> {
        if self.cancelled.load(Ordering::Acquire)
            && let CancelState::Cancelled(cause) = &*self.state.lock()
        {
            return Some(cause.clone());
        }
        self.parent_chain_cause()
    }

    fn finish_work(&self) {
        let prev = self.active_work.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0, "WorkGuard underflow");
        if prev != 1 {
            return;
        }
        self.idle_notify.notify_waiters();
        if let Some(callbacks) = self.idle_callbacks.get() {
            let pending = std::mem::take(&mut *callbacks.lock());
            for callback in pending {
                if catch_unwind(AssertUnwindSafe(callback)).is_err() {
                    tracing::error!("idle callback panicked");
                }
            }
        }
    }

    // Inherited trackers are unique and exclude the parent chain.
    fn tracked(self: &Arc<Self>) -> impl Iterator<Item = &Arc<Self>> {
        std::iter::successors(Some(self), |node| node.parent.as_ref().map(|(p, _)| p))
            .chain(&self.extra_trackers)
    }

    fn cancel_subtree(root: &Arc<Self>, cause: CancelCause) {
        let mut stack = vec![root.clone()];
        let mut pending_callbacks: Vec<CancelCallback> = Vec::new();

        while let Some(node) = stack.pop() {
            let taken = {
                let mut state = node.state.lock();
                match &mut *state {
                    CancelState::Cancelled(_) => None,
                    CancelState::Active { .. } => {
                        let prev =
                            std::mem::replace(&mut *state, CancelState::Cancelled(cause.clone()));
                        node.cancelled.store(true, Ordering::Release);
                        match prev {
                            CancelState::Active {
                                callbacks,
                                children,
                                timer_abort,
                                ..
                            } => Some((callbacks, children, timer_abort)),
                            CancelState::Cancelled(_) => None,
                        }
                    }
                }
            };

            let Some((callbacks, children, timer_abort)) = taken else {
                continue;
            };

            if let Some(abort) = timer_abort {
                abort.abort();
            }
            node.cancel_notify.notify_waiters();
            pending_callbacks.extend(callbacks.into_values());
            for weak in children.into_values() {
                if let Some(child) = weak.upgrade() {
                    stack.push(child);
                }
            }
        }

        // Isolate callback panics: every registered cleanup hook must still run,
        // and one faulty hook must never unwind into an unrelated caller (such as
        // a shared ingress loop evicting a single session).
        for callback in pending_callbacks {
            let cause_arg = cause.clone();
            if catch_unwind(AssertUnwindSafe(move || callback(cause_arg))).is_err() {
                tracing::error!(%cause, "after_cancel callback panicked");
            }
        }
    }
}

impl Drop for ContextNode {
    fn drop(&mut self) {
        if let CancelState::Active { timer_abort, .. } = self.state.get_mut()
            && let Some(abort) = timer_abort.take()
        {
            abort.abort();
        }
        if let Some((parent, key)) = self.parent.take()
            && key != 0
        {
            let mut state = parent.state.lock();
            if let CancelState::Active { children, .. } = &mut *state {
                children.remove(&key);
            }
        }
    }
}

/// Cloneable handle representing a cancellation and structured-concurrency boundary.
#[derive(Clone)]
pub struct Context {
    node: Arc<ContextNode>,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("cancelled", &self.is_cancelled())
            .field(
                "active_work",
                &self.node.active_work.load(Ordering::Relaxed),
            )
            .finish()
    }
}

/// Capability to cancel a [`Context`].
#[derive(Clone)]
pub struct CancelHandle {
    node: Arc<ContextNode>,
}

impl CancelHandle {
    pub fn cancel(&self) {
        self.cancel_with(CancelCause::Cancelled);
    }

    pub fn cancel_with(&self, cause: CancelCause) {
        ContextNode::cancel_subtree(&self.node, cause);
    }

    pub fn is_cancelled(&self) -> bool {
        self.node.is_chain_cancelled()
    }

    pub fn cause(&self) -> Option<CancelCause> {
        self.node.chain_cause()
    }

    pub fn cancel_on_drop(self, cause: CancelCause) -> CancelOnDrop {
        CancelOnDrop {
            handle: Some(self),
            cause,
        }
    }
}

/// Cancels its [`CancelHandle`] when dropped unless disarmed.
#[must_use]
pub struct CancelOnDrop {
    handle: Option<CancelHandle>,
    cause: CancelCause,
}

impl CancelOnDrop {
    pub fn disarm(mut self) {
        self.handle = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.cancel_with(self.cause.clone());
        }
    }
}

/// Registration guard returned by [`Context::after_cancel`].
#[must_use]
pub struct CancelGuard {
    registration: Option<(Arc<ContextNode>, u64)>,
}

impl CancelGuard {
    pub fn unregister(mut self) -> bool {
        self.remove()
    }

    fn remove(&mut self) -> bool {
        let Some((node, key)) = self.registration.take() else {
            return false;
        };
        let removed = {
            let mut state = node.state.lock();
            if let CancelState::Active { callbacks, .. } = &mut *state {
                callbacks.remove(&key)
            } else {
                None
            }
        };
        let was_present = removed.is_some();
        drop(removed);
        was_present
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Keeps work accounted for in [`Context::wait`] until dropped.
pub struct WorkGuard {
    node: Arc<ContextNode>,
}

impl Drop for WorkGuard {
    fn drop(&mut self) {
        for node in self.node.tracked() {
            node.finish_work();
        }
    }
}

/// Ensures the spawned future always drops strictly BEFORE its [`WorkGuard`]
/// releases completion accounting, even if the task is aborted before its first poll.
struct TrackedFuture<F> {
    future: F,
    _guard: WorkGuard,
}

impl<F: Future> Future for TrackedFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        // SAFETY: `future` is structurally pinned: `TrackedFuture` never moves
        // `future` after pinning and implements no custom `Drop`, so Rust drops
        // `future` strictly before `_guard` in declaration order.
        unsafe { self.map_unchecked_mut(|this| &mut this.future) }.poll(cx)
    }
}

impl Context {
    pub fn root() -> (Self, CancelHandle) {
        let node = ContextNode::root();
        let handle = CancelHandle { node: node.clone() };
        (Self { node }, handle)
    }

    fn child_with_trackers(&self, trackers: Box<[Arc<ContextNode>]>) -> (Self, CancelHandle) {
        let node = ContextNode::new_child(&self.node, trackers);
        let handle = CancelHandle { node: node.clone() };
        (Self { node }, handle)
    }

    pub fn child(&self) -> (Self, CancelHandle) {
        self.child_with_trackers(self.node.extra_trackers.clone())
    }

    /// Create a child context whose cancellation follows `self` while its work
    /// and descendant work also count toward `caller.wait()`.
    pub fn child_also_tracked_by(&self, caller: &Context) -> (Self, CancelHandle) {
        // Keep identities together so each comparison avoids another walk up
        // the parent chain. Both contexts retain their nodes throughout.
        let own: Vec<_> = self.node.tracked().map(Arc::as_ptr).collect();
        let additional = caller
            .node
            .tracked()
            .filter(|node| !own.contains(&Arc::as_ptr(node)));
        let inherited = &self.node.extra_trackers;
        let mut trackers = Vec::with_capacity(inherited.len() + caller.node.tracked().count());
        trackers.extend_from_slice(inherited);
        trackers.extend(additional.cloned());
        self.child_with_trackers(trackers.into_boxed_slice())
    }

    pub fn with_timeout(&self, duration: Duration) -> (Self, CancelHandle) {
        match Instant::now().checked_add(duration) {
            Some(deadline) => self.with_deadline(deadline),
            None => self.child(),
        }
    }

    pub fn with_deadline(&self, deadline: Instant) -> (Self, CancelHandle) {
        if deadline <= Instant::now() {
            let node = ContextNode::new_cancelled_child(&self.node, CancelCause::DeadlineExceeded);
            let handle = CancelHandle { node: node.clone() };
            return (Self { node }, handle);
        }

        let (child, handle) = self.child();
        if child.is_cancelled() {
            return (child, handle);
        }

        let weak = Arc::downgrade(&child.node);
        let task = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(node) = weak.upgrade() {
                ContextNode::cancel_subtree(&node, CancelCause::DeadlineExceeded);
            }
        });
        let abort_handle = task.abort_handle();
        {
            let mut state = child.node.state.lock();
            match &mut *state {
                CancelState::Active { timer_abort, .. } => {
                    *timer_abort = Some(abort_handle);
                }
                CancelState::Cancelled(_) => {
                    drop(state);
                    abort_handle.abort();
                }
            }
        }
        (child, handle)
    }

    pub fn is_cancelled(&self) -> bool {
        self.node.is_chain_cancelled()
    }

    pub fn cause(&self) -> Option<CancelCause> {
        self.node.chain_cause()
    }

    pub async fn cancelled(&self) -> CancelCause {
        loop {
            let notified = self.node.cancel_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(cause) = self.cause() {
                return cause;
            }
            notified.await;
        }
    }

    pub fn after_cancel(&self, f: impl FnOnce(CancelCause) + Send + 'static) -> CancelGuard {
        let immediate = {
            let mut state = self.node.state.lock();
            match &mut *state {
                CancelState::Cancelled(cause) => Some(cause.clone()),
                CancelState::Active {
                    next_key,
                    callbacks,
                    ..
                } => {
                    if let Some(cause) = self.node.parent_chain_cause() {
                        Some(cause)
                    } else {
                        let key = *next_key;
                        *next_key = next_key.wrapping_add(1).max(1);
                        callbacks.insert(key, Box::new(f));
                        return CancelGuard {
                            registration: Some((self.node.clone(), key)),
                        };
                    }
                }
            }
        };
        if let Some(cause) = immediate {
            f(cause);
        }
        CancelGuard { registration: None }
    }

    /// Forward cancellation of this context to `target`, returning a guard that
    /// unregisters the link when dropped.
    pub fn link_cancel(&self, target: CancelHandle) -> CancelGuard {
        self.after_cancel(move |cause| target.cancel_with(cause))
    }

    /// A sample of outstanding work guards, including work tracked by descendants.
    /// This does not acquire a guard or synchronize with completion.
    pub fn active_work(&self) -> usize {
        self.node.active_work.load(Ordering::Relaxed)
    }

    pub fn track(&self) -> Result<WorkGuard, CancelCause> {
        for node in self.node.tracked() {
            node.active_work.fetch_add(1, Ordering::SeqCst);
        }
        let guard = WorkGuard {
            node: self.node.clone(),
        };
        if let Some(cause) = self.cause() {
            drop(guard);
            return Err(cause);
        }
        Ok(guard)
    }

    pub fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.node, &other.node)
    }

    /// Whether this context inherits cancellation from `ancestor`.
    pub fn is_descendant_of(&self, ancestor: &Self) -> bool {
        let mut cursor = self.node.parent.as_ref();
        while let Some((parent, _)) = cursor {
            if Arc::ptr_eq(parent, &ancestor.node) {
                return true;
            }
            cursor = parent.parent.as_ref();
        }
        false
    }

    /// Run cleanup once tracked work reaches zero, including on threads
    /// without an async runtime. The caller must first stop new admission.
    pub fn after_idle(&self, cleanup: impl FnOnce() + Send + 'static) {
        // Pin the count during registration so we cannot miss the last release.
        self.node.active_work.fetch_add(1, Ordering::SeqCst);
        self.node
            .idle_callbacks
            .get_or_init(Default::default)
            .lock()
            .push(Box::new(cleanup));
        self.node.finish_work();
    }

    pub async fn wait(&self) {
        loop {
            let notified = self.node.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.node.active_work.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }

    pub async fn run<T>(&self, work: impl Future<Output = T>) -> Result<T, CancelCause> {
        let mut work = std::pin::pin!(work);
        loop {
            // notify_waiters covers Notified from creation, even before its first poll.
            let notified = self.node.cancel_notify.notified();
            if let Some(cause) = self.cause() {
                return Err(cause);
            }

            // Only pending work needs a waiter. On later polls, give cancellation
            // priority even when work is also ready.
            let run = std::future::poll_fn(|cx| {
                if self.node.cancelled.load(Ordering::Acquire) {
                    Poll::Pending
                } else {
                    work.as_mut().poll(cx)
                }
            });
            tokio::select! {
                biased;
                output = run => return Ok(output),
                _ = notified => {}
            }
        }
    }

    pub fn spawn<F>(
        &self,
        work: F,
    ) -> Result<JoinHandle<Result<F::Output, CancelCause>>, CancelCause>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let guard = self.track()?;
        let ctx = self.clone();
        let tracked = TrackedFuture {
            future: async move { ctx.run(work).await }.in_current_span(),
            _guard: guard,
        };
        Ok(tokio::spawn(tracked))
    }

    pub fn spawn_on<F>(
        &self,
        handle: &tokio::runtime::Handle,
        work: F,
    ) -> Result<JoinHandle<Result<F::Output, CancelCause>>, CancelCause>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let guard = self.track()?;
        let ctx = self.clone();
        let tracked = TrackedFuture {
            future: async move { ctx.run(work).await }.in_current_span(),
            _guard: guard,
        };
        Ok(handle.spawn(tracked))
    }

    pub fn spawn_unaborted<F>(&self, work: F) -> Result<JoinHandle<F::Output>, CancelCause>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let guard = self.track()?;
        let tracked = TrackedFuture {
            future: work.in_current_span(),
            _guard: guard,
        };
        Ok(tokio::spawn(tracked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parent_cancellation_propagates_cause_and_fires_after_cancel() {
        let (root, root_cancel) = Context::root();
        let (child, _child_cancel) = root.child();
        let (grandchild, _gc_cancel) = child.child();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let _guard = grandchild.after_cancel(move |cause| {
            let _ = tx.send(cause);
        });

        root_cancel.cancel_with(CancelCause::Aborted);
        assert_eq!(grandchild.cause(), Some(CancelCause::Aborted));
        assert_eq!(rx.await.unwrap(), CancelCause::Aborted);
    }

    #[tokio::test]
    async fn dropped_cancel_guard_unregisters_and_drops_captures_outside_lock() {
        let (root, cancel) = Context::root();
        let (child, child_cancel) = root.child();
        let cancel_on_drop = child_cancel.cancel_on_drop(CancelCause::Cancelled);
        let guard = root.after_cancel(move |_| {
            let _keep = &cancel_on_drop;
        });
        assert!(guard.unregister());
        assert!(child.is_cancelled());
        assert!(!root.is_cancelled());
        cancel.cancel();
    }

    #[tokio::test]
    async fn panicking_hook_is_isolated_and_still_runs_child_hooks() {
        let (root, root_cancel) = Context::root();
        let (child, _child_cancel) = root.child();

        let child_ran = Arc::new(AtomicBool::new(false));
        let child_ran_flag = child_ran.clone();
        let _g1 = root.after_cancel(|_| panic!("boom"));
        let _g2 = child.after_cancel(move |_| {
            child_ran_flag.store(true, Ordering::SeqCst);
        });

        // Must not unwind into the caller, and child cleanup hooks still run.
        root_cancel.cancel();
        assert!(child_ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn dropped_children_and_abandoned_deadlines_are_reclaimed_immediately() {
        let (root, _cancel) = Context::root();
        for _ in 0..64 {
            let (_child, _handle) = root.child();
        }
        {
            let (timed, _handle) = root.with_timeout(Duration::from_secs(3600));
            drop(timed);
        }
        let state = root.node.state.lock();
        match &*state {
            CancelState::Active { children, .. } => assert!(children.is_empty()),
            CancelState::Cancelled(_) => panic!("root should remain active"),
        }
    }

    #[tokio::test]
    async fn also_tracked_by_inherits_across_descendant_children() {
        let (carrier, carrier_cancel) = Context::root();
        let (caller, caller_cancel) = Context::root();
        let (flow, _flow_cancel) = carrier.child_also_tracked_by(&caller);
        let (grandchild, _gc_cancel) = flow.child();

        let guard = grandchild.track().unwrap();
        caller_cancel.cancel();
        assert!(!grandchild.is_cancelled());

        let waiter = tokio::spawn({
            let caller = caller.clone();
            async move { caller.wait().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        carrier_cancel.cancel();
        assert!(grandchild.is_cancelled());
        drop(guard);
        waiter.await.unwrap();
        carrier.wait().await;
    }

    #[tokio::test]
    async fn overlapping_trackers_count_each_ancestor_once() {
        let (root, _) = Context::root();
        let (left, left_cancel) = root.child();
        let (right, _) = root.child();
        let (other, _) = Context::root();
        let (owner, _) = right.child_also_tracked_by(&other);
        let (caller, _) = left.child_also_tracked_by(&owner);
        let (nested, _) = owner.child_also_tracked_by(&caller);
        let (child, _) = nested.child();

        let contexts = [
            &root, &left, &right, &other, &owner, &caller, &nested, &child,
        ];
        let guard = child.track().unwrap();
        for ctx in contexts {
            assert_eq!(ctx.node.active_work.load(Ordering::SeqCst), 1);
        }
        left_cancel.cancel();
        assert!(caller.is_cancelled());
        assert!(!child.is_cancelled());
        drop(guard);
        for ctx in contexts {
            assert_eq!(ctx.node.active_work.load(Ordering::SeqCst), 0);
            ctx.wait().await;
        }
    }

    #[tokio::test]
    async fn run_prioritizes_cancellation_even_when_work_becomes_ready() {
        use futures_util::FutureExt;

        let (ctx, cancel) = Context::root();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut running = std::pin::pin!(ctx.run(rx));
        assert!(running.as_mut().now_or_never().is_none());
        tx.send(()).unwrap();
        cancel.cancel_with(CancelCause::Aborted);
        assert!(matches!(running.await, Err(CancelCause::Aborted)));

        let skipped = ctx.run::<()>(async { panic!("cancelled work ran") });
        assert_eq!(skipped.await, Err(CancelCause::Aborted));
    }

    #[tokio::test]
    async fn run_observes_cancellation_during_the_first_poll() {
        let (ctx, cancel) = Context::root();
        let result = ctx
            .run(async {
                cancel.cancel();
                std::future::pending::<()>().await
            })
            .await;
        assert_eq!(result, Err(CancelCause::Cancelled));
    }

    #[tokio::test]
    async fn run_wakes_pending_work_on_parent_cancellation() {
        let (parent, cancel) = Context::root();
        let (child, _) = parent.child();
        let (started, waiting) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            child
                .run(async {
                    started.send(()).unwrap();
                    std::future::pending::<()>().await
                })
                .await
        });
        waiting.await.unwrap();
        cancel.cancel_with(CancelCause::Draining);
        assert_eq!(task.await.unwrap(), Err(CancelCause::Draining));
    }

    #[tokio::test]
    async fn spawned_future_drops_before_work_guard_when_aborted_before_poll() {
        struct DropOrderProbe {
            ctx: Context,
            saw_active: Arc<AtomicBool>,
        }
        impl Drop for DropOrderProbe {
            fn drop(&mut self) {
                if self.ctx.node.active_work.load(Ordering::SeqCst) > 0 {
                    self.saw_active.store(true, Ordering::SeqCst);
                }
            }
        }

        let (root, _cancel) = Context::root();
        let saw_active = Arc::new(AtomicBool::new(false));
        let probe = DropOrderProbe {
            ctx: root.clone(),
            saw_active: saw_active.clone(),
        };
        let handle = root
            .spawn_unaborted(async move {
                let _probe = probe;
                std::future::pending::<()>().await;
            })
            .unwrap();
        handle.abort();
        let _ = handle.await;
        root.wait().await;
        assert!(saw_active.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn past_deadline_cancels_synchronously_and_future_timeout_fires() {
        let (root, _cancel) = Context::root();
        let (past, _h) = root.with_deadline(Instant::now() - Duration::from_secs(1));
        assert_eq!(past.cause(), Some(CancelCause::DeadlineExceeded));

        let (timed, _handle) = root.with_timeout(Duration::from_secs(5));
        assert!(!timed.is_cancelled());
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(timed.cancelled().await, CancelCause::DeadlineExceeded);
    }
}
