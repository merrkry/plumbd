//! Unified Go-style structured concurrency: hierarchical cancellation with
//! cause, deadlines, `after_cancel` hooks (zero parked tasks), work tracking,
//! cross-tree completion tracking, and unified `Graceful` / `ShutdownController`
//! (joinable, deadline-tightening, abort-escalating `drain` vs `abort`).

mod scoped_io;
mod shutdown;

pub use scoped_io::ScopedIo;
pub use shutdown::{Drain, Graceful, ShutdownController, ShutdownOutcome, ShutdownRequest};

use ahash::AHashMap;
use futures_util::FutureExt;
use parking_lot::Mutex;
use pin_project_lite::pin_project;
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
    task::{AbortHandle, JoinError, JoinHandle},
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

#[derive(Default)]
struct IdleCallbacks {
    pending: Vec<Box<dyn FnOnce() + Send>>,
    running: bool,
}

type CancelCallback = Box<dyn FnOnce(CancelCause) + Send>;

enum CancelState {
    Active {
        next_key: u64,
        callbacks: AHashMap<u64, CancelCallback>,
        children: AHashMap<usize, Weak<ContextNode>>,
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
    parent: Option<Arc<ContextNode>>,
    extra_trackers: Box<[Arc<ContextNode>]>,
    cancelled: AtomicBool,
    state: Mutex<CancelState>,
    cancel_notify: OnceLock<Box<Notify>>,
    active_work: AtomicUsize,
    idle_notify: OnceLock<Box<Notify>>,
    idle_callbacks: OnceLock<Box<Mutex<IdleCallbacks>>>,
}

// Cancellation visits parents first and releases them last. Each descendant
// only needs to hold itself and the additional owners it introduced.
struct Cancelling {
    node: Arc<ContextNode>,
    subtree_root: bool,
}

impl Cancelling {
    fn new(node: &Arc<ContextNode>, root: &Arc<ContextNode>) -> Self {
        let hold = Self {
            node: node.clone(),
            subtree_root: Arc::ptr_eq(node, root),
        };
        for tracker in hold.trackers() {
            tracker.active_work.fetch_add(1, Ordering::SeqCst);
        }
        hold
    }

    fn trackers(&self) -> impl Iterator<Item = &Arc<ContextNode>> {
        let count = if self.subtree_root {
            usize::MAX
        } else {
            1 + self.node.extra_trackers.len()
        };
        self.node.tracked().take(count)
    }
}

impl Drop for Cancelling {
    fn drop(&mut self) {
        for tracker in self.trackers() {
            tracker.finish_work();
        }
    }
}

impl ContextNode {
    fn new(
        parent: Option<Arc<Self>>,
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
            cancel_notify: OnceLock::new(),
            active_work: AtomicUsize::new(0),
            idle_notify: OnceLock::new(),
            idle_callbacks: OnceLock::new(),
        })
    }

    fn root() -> Arc<Self> {
        Self::new(None, Box::new([]), None)
    }

    fn new_child(parent: &Arc<Self>, extra_trackers: Box<[Arc<Self>]>) -> Arc<Self> {
        let child = Self::new(Some(parent.clone()), extra_trackers, None);
        let mut state = parent.state.lock();
        if let CancelState::Active { children, .. } = &mut *state {
            let old = children.insert(child.key(), Arc::downgrade(&child));
            debug_assert!(old.is_none());
        } else {
            drop(state);
            child.finish_propagation();
        }
        child
    }

    // The Arc allocation cannot be reused until Drop removes this entry.
    fn key(&self) -> usize {
        std::ptr::from_ref(self).addr()
    }

    fn new_cancelled_child(parent: &Arc<Self>, fallback_cause: CancelCause) -> Arc<Self> {
        let cause = Self::chain_cause(parent).unwrap_or(fallback_cause);
        Self::new(Some(parent.clone()), Box::new([]), Some(cause))
    }

    fn ancestors(&self) -> impl Iterator<Item = &Self> {
        std::iter::successors(Some(self), |node| node.parent.as_deref())
    }

    fn is_chain_cancelled(&self) -> bool {
        self.ancestors()
            .any(|node| node.cancelled.load(Ordering::SeqCst))
    }

    fn parent_chain_cause(&self) -> Option<CancelCause> {
        self.parent.as_deref().and_then(Self::chain_cause)
    }

    fn chain_cause(&self) -> Option<CancelCause> {
        if !self.is_chain_cancelled() {
            return None;
        }
        // A nearer node may be choosing its cause as an ancestor publishes
        // cancellation. Synchronize with that choice before reporting either.
        for node in self.ancestors() {
            if let CancelState::Cancelled(cause) = &*node.state.lock() {
                return Some(cause.clone());
            }
        }
        unreachable!("cancellation is published after recording the cause")
    }

    // Parents keep weak references. A wakeup during propagation can release
    // the last guard before the parent reaches this node.
    fn finish_propagation(self: &Arc<Self>) {
        if !self.cancelled.load(Ordering::SeqCst)
            && let Some(cause) = self.parent_chain_cause()
        {
            Self::cancel_subtree(self, cause);
        }
    }

    fn start_work(self: &Arc<Self>) -> WorkGuard {
        for node in self.tracked() {
            node.active_work.fetch_add(1, Ordering::SeqCst);
        }
        WorkGuard { node: self.clone() }
    }

    fn is_idle(&self) -> bool {
        // Publish the idle signal to the decrement that follows this RMW.
        // If that decrement ran first, we observe its count here instead.
        self.active_work.fetch_add(0, Ordering::SeqCst) == 0
            && self.idle_callbacks.get().is_none_or(|callbacks| {
                let callbacks = callbacks.lock();
                !callbacks.running && callbacks.pending.is_empty()
            })
    }

    fn finish_work(self: &Arc<Self>) {
        let prev = self.active_work.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0, "WorkGuard underflow");
        if prev != 1 {
            return;
        }

        if let Some(callbacks) = self.idle_callbacks.get() {
            self.finish_propagation();
            let mut queue = callbacks.lock();
            if queue.running {
                return;
            }
            // Cleanup may itself register more cleanup or release another guard.
            while !queue.pending.is_empty() && self.active_work.load(Ordering::SeqCst) == 0 {
                queue.running = true;
                let pending = std::mem::take(&mut queue.pending);
                drop(queue);
                for callback in pending {
                    if catch_unwind(AssertUnwindSafe(callback)).is_err() {
                        tracing::error!("idle callback panicked");
                    }
                }
                queue = callbacks.lock();
                queue.running = false;
            }
        }
        if let Some(notify) = self.idle_notify.get() {
            notify.notify_waiters();
        }
    }

    // Visit each branch before the ancestors it shares with the parent.
    // A child only stores the caller's additional branch, never an inherited
    // copy. Releasing in this order joins cleanup on both sides of a call.
    fn tracked(self: &Arc<Self>) -> impl Iterator<Item = &Arc<Self>> {
        std::iter::successors(Some(self), |node| node.parent.as_ref())
            .flat_map(|node| std::iter::once(node).chain(&node.extra_trackers))
    }

    fn cancel_subtree(root: &Arc<Self>, mut cause: CancelCause) {
        if root.cancelled.load(Ordering::SeqCst) {
            return;
        }
        let mut stack = Vec::new();
        let mut pending = Vec::new();
        let mut current = Some(root.clone());
        while let Some(node) = current.take().or_else(|| stack.pop()) {
            let mut state = node.state.lock();
            if matches!(*state, CancelState::Cancelled(_)) {
                continue;
            }
            if Arc::ptr_eq(&node, root) {
                cause = node.parent_chain_cause().unwrap_or(cause);
            }
            let CancelState::Active {
                callbacks,
                children,
                timer_abort,
                ..
            } = std::mem::replace(&mut *state, CancelState::Cancelled(cause.clone()))
            else {
                unreachable!()
            };
            // Publish the count first, since a hook can release the last lease.
            let hold = (!children.is_empty()
                || !callbacks.is_empty()
                || node.idle_callbacks.get().is_some())
            .then(|| Cancelling::new(&node, root));
            node.cancelled.store(true, Ordering::SeqCst);
            drop(state);

            if let Some(abort) = timer_abort {
                abort.abort();
            }
            if let Some(notify) = node.cancel_notify.get() {
                notify.notify_waiters();
            }
            stack.extend(children.into_values().filter_map(|child| child.upgrade()));
            if stack.is_empty() {
                // A leaf cancellation needs no traversal buffers.
                for callback in callbacks.into_values() {
                    run_cancel_hook(callback, cause.clone());
                }
            } else if let Some(hold) = hold {
                pending.push((callbacks, hold));
            }
        }

        for (callbacks, _work) in pending.into_iter().rev() {
            for callback in callbacks.into_values() {
                run_cancel_hook(callback, cause.clone());
            }
        }
    }
}

fn run_cancel_hook(callback: impl FnOnce(CancelCause), cause: CancelCause) {
    // One faulty hook must never unwind into an unrelated caller or skip cleanup.
    if catch_unwind(AssertUnwindSafe(move || callback(cause))).is_err() {
        tracing::error!("after_cancel callback panicked");
    }
}

impl Drop for ContextNode {
    fn drop(&mut self) {
        if let CancelState::Active { timer_abort, .. } = self.state.get_mut()
            && let Some(abort) = timer_abort.take()
        {
            abort.abort();
        }
        if let Some(parent) = &self.parent {
            let mut state = parent.state.lock();
            if let CancelState::Active { children, .. } = &mut *state {
                children.remove(&self.key());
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
pub struct CancelHandle(Context);

impl CancelHandle {
    pub fn ctx(&self) -> &Context {
        &self.0
    }

    pub fn cancel(&self) {
        self.cancel_with(CancelCause::Cancelled);
    }

    pub fn cancel_with(&self, cause: CancelCause) {
        ContextNode::cancel_subtree(&self.0.node, cause);
    }

    pub fn cancel_on_drop(self) -> CancelOnDrop {
        CancelOnDrop(Some(self))
    }
}

/// Cancels its context on drop, including when a task never starts.
#[must_use]
pub struct CancelOnDrop(Option<CancelHandle>);

impl CancelOnDrop {
    pub fn handle(&self) -> &CancelHandle {
        match &self.0 {
            Some(handle) => handle,
            None => unreachable!("disarm consumes the guard"),
        }
    }

    /// Another owner has taken over cancellation of this context.
    pub(crate) fn disarm(mut self) {
        self.0.take();
    }

    /// Cancel after the future completes or is dropped.
    pub fn bind<F: Future>(self, future: F) -> impl Future<Output = F::Output> {
        Guarded {
            future,
            _guard: self,
        }
        .fuse()
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = &self.0 {
            handle.cancel();
        }
    }
}

/// Registration guard returned by [`Context::after_cancel`].
#[must_use]
pub struct CancelGuard {
    registration: Option<Registration>,
}

enum Registration {
    Active(Arc<ContextNode>, u64),
    Fired(CancelCause),
}

impl CancelGuard {
    /// Detach before cancellation takes the hook. Otherwise return the cause
    /// even if the hook has not yet forwarded it to its target.
    pub fn unregister(mut self) -> Result<(), CancelCause> {
        if let Some(Registration::Active(node, _)) = &self.registration {
            node.finish_propagation();
        }
        self.remove()
    }

    fn remove(&mut self) -> Result<(), CancelCause> {
        let (node, key) = match self.registration.take() {
            Some(Registration::Active(node, key)) => (node, key),
            Some(Registration::Fired(cause)) => return Err(cause),
            None => return Ok(()),
        };
        let removed = {
            let mut state = node.state.lock();
            match &mut *state {
                CancelState::Cancelled(cause) => return Err(cause.clone()),
                CancelState::Active { callbacks, .. } => callbacks.remove(&key),
            }
        };
        debug_assert!(removed.is_some());
        // Captures can call back into this same context on drop.
        drop(removed);
        Ok(())
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Keeps work accounted for in [`Context::wait`] until dropped.
#[must_use = "dropping the guard releases the work immediately"]
pub struct WorkGuard {
    node: Arc<ContextNode>,
}

impl WorkGuard {
    /// Keep a future counted through its destruction, including when a task
    /// set aborts it before the first poll.
    pub fn bind<F: Future>(self, future: F) -> impl Future<Output = F::Output> {
        // Release both fields on completion even if the caller retains a Pin.
        Guarded {
            future,
            _guard: self,
        }
        .fuse()
    }
}

// Keep one copy of the inner future at each layer. Moving large handshake
// futures between nested async states can exhaust the spawning thread's stack.
pin_project! {
    struct Guarded<F, G> {
        #[pin]
        future: F,
        _guard: G,
    }
}

impl<F: Future, G> Future for Guarded<F, G> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.project().future.poll(cx)
    }
}

pin_project! {
    struct Cancellable<'a, F, C> {
        ctx: &'a Context,
        #[pin]
        work: F,
        #[pin]
        cancelled: C,
    }
}

impl<F: Future, C: Future<Output = CancelCause>> Future for Cancellable<'_, F, C> {
    type Output = Result<F::Output, CancelCause>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.project();
        this.ctx.check()?;
        if let Poll::Ready(value) = this.work.poll(cx) {
            return Poll::Ready(Ok(value));
        }
        this.cancelled.poll(cx).map(Err)
    }
}

impl Drop for WorkGuard {
    fn drop(&mut self) {
        for node in self.node.tracked() {
            node.finish_work();
        }
    }
}

pub(crate) struct OwnedContext {
    pub(crate) ctx: Context,
    caller: Option<CancelGuard>,
}

impl OwnedContext {
    pub(crate) fn cancel_handle(&self) -> CancelHandle {
        CancelHandle(self.ctx.clone())
    }
}

impl Drop for OwnedContext {
    fn drop(&mut self) {
        let cause = self
            .caller
            .take()
            .and_then(|link| link.unregister().err())
            .unwrap_or(CancelCause::Cancelled);
        ContextNode::cancel_subtree(&self.ctx.node, cause);
    }
}

/// A child whose work lasts until the operation is dropped, even on abort.
/// Dropping it cancels its descendants before releasing the work guard.
#[must_use]
pub struct Operation {
    pub(crate) owner: OwnedContext,
    pub(crate) work: WorkGuard,
}

impl Operation {
    pub fn ctx(&self) -> &Context {
        &self.owner.ctx
    }

    pub fn cancel_handle(&self) -> CancelHandle {
        self.owner.cancel_handle()
    }
}

impl Context {
    /// A fresh independent root without an external cancellation owner.
    pub fn background() -> Self {
        Self {
            node: ContextNode::root(),
        }
    }

    pub fn root() -> (Self, CancelHandle) {
        Self::background().with_handle()
    }

    fn with_handle(self) -> (Self, CancelHandle) {
        (self.clone(), CancelHandle(self))
    }

    fn child_with_trackers(&self, trackers: Box<[Arc<ContextNode>]>) -> (Self, CancelHandle) {
        let node = ContextNode::new_child(&self.node, trackers);
        Self { node }.with_handle()
    }

    pub fn child(&self) -> (Self, CancelHandle) {
        self.child_with_trackers(Box::new([]))
    }

    /// A child whose lifetime ends when the returned guard is dropped.
    pub fn scoped_child(&self) -> (Self, CancelOnDrop) {
        let (ctx, handle) = self.child();
        (ctx, handle.cancel_on_drop())
    }

    /// Create a child context whose cancellation follows `self` while its work
    /// and descendant work also count toward `caller.wait()`.
    fn child_also_tracked_by(&self, caller: &Context) -> (Self, CancelHandle) {
        // A root caller contributes at most one owner, with no ancestry
        // to merge or temporary list of identities to build.
        if caller.node.parent.is_none() {
            return if self.node.tracked().any(|n| Arc::ptr_eq(n, &caller.node)) {
                self.child()
            } else {
                self.child_with_trackers(Box::new([caller.node.clone()]))
            };
        }
        // Keep identities together so each comparison avoids another walk up
        // the parent chain. Both contexts retain their nodes throughout.
        let own: Vec<_> = self.node.tracked().map(Arc::as_ptr).collect();
        let mut additional = Vec::with_capacity(caller.node.tracked().count());
        additional.extend(
            caller
                .node
                .tracked()
                .filter(|node| !own.contains(&Arc::as_ptr(node)))
                .cloned(),
        );
        self.child_with_trackers(additional.into_boxed_slice())
    }

    pub fn operation(&self) -> Result<Operation, CancelCause> {
        let (ctx, _) = self.child();
        let work = ctx.track()?;
        Ok(Operation {
            owner: OwnedContext { ctx, caller: None },
            work,
        })
    }

    /// Keep a cross-resource call and its descendants accounted to both
    /// participants. Either participant can cancel the call, never its peer.
    pub fn operation_for(&self, caller: &Context) -> Result<Operation, CancelCause> {
        if self.same_as(caller) || self.is_descendant_of(caller) {
            return self.operation();
        }
        let (ctx, cancel) = self.child_also_tracked_by(caller);
        let link = caller.link_cancel(cancel);
        let work = ctx.track()?;
        caller.check()?;
        Ok(Operation {
            owner: OwnedContext {
                ctx,
                caller: Some(link),
            },
            work,
        })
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
            return Self { node }.with_handle();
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

    /// Observe the cancellation request. Use [`Self::wait`] to join cleanup.
    pub async fn cancelled(&self) -> CancelCause {
        let notify = self.node.cancel_notify.get().unwrap_or_else(|| {
            // Serialize the first subscription with cancellation publication.
            let _state = self.node.state.lock();
            self.node.cancel_notify.get_or_init(Default::default)
        });
        loop {
            let notified = notify.notified();
            if let Some(cause) = self.cause() {
                return cause;
            }
            notified.await;
        }
    }

    /// Register synchronous cleanup. Hooks run outside the context locks in
    /// unspecified order. Registration after cancellation runs the hook inline.
    pub fn after_cancel(&self, f: impl FnOnce(CancelCause) + Send + 'static) -> CancelGuard {
        let cause = {
            let mut state = self.node.state.lock();
            match &mut *state {
                CancelState::Cancelled(cause) => cause.clone(),
                CancelState::Active {
                    next_key,
                    callbacks,
                    ..
                } => {
                    let Some(cause) = self.node.parent_chain_cause() else {
                        let key = *next_key;
                        *next_key = next_key.wrapping_add(1).max(1);
                        callbacks.insert(key, Box::new(f));
                        return CancelGuard {
                            registration: Some(Registration::Active(self.node.clone(), key)),
                        };
                    };
                    cause
                }
            }
        };
        let _work = self.node.start_work();
        run_cancel_hook(f, cause.clone());
        CancelGuard {
            registration: Some(Registration::Fired(cause)),
        }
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
        // Count first, then check. Cancellation publishes its flag before
        // checking for idle in the same SeqCst order, so both cannot miss.
        let guard = self.node.start_work();
        self.check()?;
        Ok(guard)
    }

    pub fn check(&self) -> Result<(), CancelCause> {
        self.cause().map_or(Ok(()), Err)
    }

    pub fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.node, &other.node)
    }

    /// Whether this context inherits cancellation from `ancestor`.
    pub fn is_descendant_of(&self, ancestor: &Self) -> bool {
        self.node
            .ancestors()
            .skip(1)
            .any(|node| std::ptr::eq(node, ancestor.node.as_ref()))
    }

    /// Run cleanup once tracked work reaches zero, including on threads
    /// without an async runtime. The caller must first stop new admission.
    pub fn after_idle(&self, cleanup: impl FnOnce() + Send + 'static) {
        // Pin the count during registration so we cannot miss the last release.
        let _registration = self.node.start_work();
        self.node
            .idle_callbacks
            .get_or_init(Default::default)
            .lock()
            .pending
            .push(Box::new(cleanup));
    }

    /// Wait for tracked work and its cleanup, including hooks taken during
    /// cancellation. Stop admission first if no more work should be started.
    pub async fn wait(&self) {
        let notify = self.node.idle_notify.get_or_init(Default::default);
        loop {
            self.node.finish_propagation();
            let notified = notify.notified();
            if self.node.is_idle() {
                return;
            }
            notified.await;
        }
    }

    /// Check cancellation before every poll. Only a pending operation needs
    /// a subscription, which rechecks for cancellation during the first poll.
    pub fn run<T>(
        &self,
        work: impl Future<Output = T>,
    ) -> impl Future<Output = Result<T, CancelCause>> {
        Cancellable {
            ctx: self,
            work,
            cancelled: self.cancelled(),
        }
        .fuse()
    }

    /// A local deadline returns `Ok(None)` and leaves the context usable.
    /// An owner cancellation, including its own deadline, returns its cause.
    /// Already ready work wins a tie with the local timer.
    pub async fn run_until<T>(
        &self,
        deadline: Option<Instant>,
        work: impl Future<Output = T>,
    ) -> Result<Option<T>, CancelCause> {
        tokio::select! {
            biased;
            result = self.run(work) => result.map(Some),
            () = crate::util::sleep_until(deadline) => Ok(None),
        }
    }

    /// Bound a single operation without creating a child or spawning a timer task.
    pub async fn run_timeout<T>(
        &self,
        timeout: Duration,
        work: impl Future<Output = T>,
    ) -> Result<Option<T>, CancelCause> {
        self.run_until(Instant::now().checked_add(timeout), work)
            .await
    }

    /// Spawn tracked work which is dropped when cancellation wins the race.
    /// Use [`Self::spawn_cooperative`] for tasks that must finish async cleanup.
    pub fn spawn<F>(
        &self,
        work: F,
    ) -> Result<JoinHandle<Result<F::Output, CancelCause>>, CancelCause>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        Ok(tokio::spawn(self.task(work)?))
    }

    /// Prepare a cancellable task for a specific runtime or task set.
    pub fn task<F: Future>(
        &self,
        work: F,
    ) -> Result<impl Future<Output = Result<F::Output, CancelCause>> + use<F>, CancelCause> {
        let ctx = self.clone();
        Ok(self
            .track()?
            .bind(async move { ctx.run(work).await }.in_current_span()))
    }

    /// Count a task that observes cancellation itself and may continue polling
    /// after cancellation. A task that never exits will prevent [`Self::wait`].
    pub fn spawn_cooperative<F>(&self, work: F) -> Result<JoinHandle<F::Output>, CancelCause>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        Ok(tokio::spawn(self.track()?.bind(work.in_current_span())))
    }

    /// Blocking work cannot be interrupted. A detached result is dropped
    /// before releasing the guard, so joining the context also joins cleanup.
    pub fn spawn_blocking<T, F>(
        &self,
        work: F,
    ) -> Result<impl Future<Output = Result<T, JoinError>> + use<T, F>, CancelCause>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let guard = self.track()?;
        let span = tracing::Span::current();
        let task = tokio::task::spawn_blocking(move || (span.in_scope(work), guard));
        Ok(async move { task.await.map(|(value, _guard)| value) })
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
        let (child, cancel_on_drop) = root.scoped_child();
        let guard = root.after_cancel(move |_| {
            let _keep = &cancel_on_drop;
        });
        guard.unregister().unwrap();
        assert!(child.is_cancelled());
        assert!(!root.is_cancelled());
        cancel.cancel();
    }

    #[test]
    fn lost_unregister_race_reports_the_cause_before_the_hook_returns() {
        let (root, cancel) = Context::root();
        let (started, wait) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let hook = root.after_cancel(move |_| {
            started.send(()).unwrap();
            blocked.recv().unwrap();
        });
        let task = std::thread::spawn(move || cancel.cancel_with(CancelCause::DeadlineExceeded));
        wait.recv().unwrap();
        assert_eq!(hook.unregister(), Err(CancelCause::DeadlineExceeded));
        assert!(root.wait().now_or_never().is_none());
        release.send(()).unwrap();
        task.join().unwrap();
        assert_eq!(root.wait().now_or_never(), Some(()));
        assert_eq!(
            root.after_cancel(|_| {}).unregister(),
            Err(CancelCause::DeadlineExceeded)
        );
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
        let _late = child.after_cancel(|_| panic!("already cancelled"));
    }

    #[test]
    fn wait_includes_cancellation_hooks_and_idle_cleanup_without_a_runtime() {
        let (root, cancel) = Context::root();
        let (child, _) = root.child();
        let (tx, rx) = std::sync::mpsc::channel();
        let observed = root.clone();
        let on_idle = tx.clone();
        let _hook = child.after_cancel(move |_| {
            tx.send(observed.wait().now_or_never()).unwrap();
            let waiter = observed.clone();
            observed.after_idle(move || {
                on_idle.send(waiter.wait().now_or_never()).unwrap();
            });
        });

        cancel.cancel();
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), [None, None]);
        assert_eq!(root.wait().now_or_never(), Some(()));

        // Inline registrations also run on behalf of the whole subtree.
        let (tx, rx) = std::sync::mpsc::channel();
        let observed = root.clone();
        let on_idle = tx.clone();
        child.after_idle(move || on_idle.send(observed.wait().now_or_never()).unwrap());
        let observed = root.clone();
        let _late = child.after_cancel(move |_| tx.send(observed.wait().now_or_never()).unwrap());
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), [None, None]);
        assert_eq!(root.wait().now_or_never(), Some(()));
    }

    #[tokio::test]
    async fn dropped_children_and_abandoned_deadlines_are_reclaimed_immediately() {
        let root = Context::background();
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

        let mut waiter = std::pin::pin!(caller.wait());
        assert!(waiter.as_mut().now_or_never().is_none());

        carrier_cancel.cancel();
        assert!(grandchild.is_cancelled());
        drop(guard);
        waiter.await;
        carrier.wait().await;
    }

    #[test]
    fn both_owners_wait_for_an_interrupted_operation_but_not_a_revoked_lease() {
        let carrier = Context::background();
        let (caller, cancel) = Context::root();
        let call = carrier.operation_for(&caller).unwrap();
        let (child, _) = call.ctx().child();
        let work = child.track().unwrap();
        cancel.cancel_with(CancelCause::DeadlineExceeded);
        assert_eq!(child.cause(), Some(CancelCause::DeadlineExceeded));
        assert!(!carrier.is_cancelled());
        drop(work);
        assert!(carrier.wait().now_or_never().is_none());
        assert!(caller.wait().now_or_never().is_none());
        drop(call);
        assert!(caller.wait().now_or_never().is_some());
        assert!(carrier.wait().now_or_never().is_some());

        let (caller, cancel) = Context::root();
        let lease = carrier.operation_for(&caller).unwrap().into_lease();
        cancel.cancel();
        assert!(lease.is_cancelled());
        assert!(caller.wait().now_or_never().is_some());
        assert!(carrier.wait().now_or_never().is_some());
    }

    #[tokio::test]
    async fn overlapping_trackers_count_each_ancestor_once() {
        let root = Context::background();
        let (left, left_cancel) = root.child();
        let (right, _) = root.child();
        let other = Context::background();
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

    #[test]
    fn shared_ancestors_join_cleanup_on_both_branches_of_a_call() {
        let (root, cancel) = Context::root();
        let (caller, _) = root.child();
        let (carrier, _) = root.child();
        let operation = carrier.operation_for(&caller).unwrap();
        let (child, _) = operation.ctx().child();
        let work = child.track().unwrap();
        cancel.cancel_with(CancelCause::Aborted);
        let (tx, rx) = std::sync::mpsc::channel();
        for owner in [operation.ctx(), &caller, &carrier] {
            let parent = root.clone();
            let tx = tx.clone();
            owner.after_idle(move || tx.send(parent.wait().now_or_never()).unwrap());
        }
        drop(tx);
        drop(operation);
        drop(work);
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), [None; 3]);
        assert!(root.wait().now_or_never().is_some());
    }

    #[test]
    fn cancelling_a_subtree_joins_hooks_on_each_inherited_and_new_owner() {
        let root = Context::background();
        let caller = Context::background();
        let peer = Context::background();
        let (a, stop) = root.child_also_tracked_by(&caller);
        let (b, _) = a.child_also_tracked_by(&peer);
        let (leaf, _) = b.child();
        let owners = [root, caller, peer, a, b];
        let waiting = owners.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let _hook = leaf.after_cancel(move |_| {
            tx.send(waiting.map(|owner| owner.wait().now_or_never()))
                .unwrap();
        });
        stop.cancel();
        assert_eq!(rx.recv().unwrap(), [None; 5]);
        assert!(
            owners
                .iter()
                .all(|owner| owner.wait().now_or_never().is_some())
        );
    }

    #[tokio::test]
    async fn run_prioritizes_cancellation_even_when_work_becomes_ready() {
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

    #[test]
    fn ready_work_needs_no_runtime_even_at_its_deadline() {
        let ctx = Context::background();
        let result = ctx.run_timeout(Duration::ZERO, std::future::ready(1));
        assert_eq!(result.now_or_never(), Some(Ok(Some(1))));
    }

    #[tokio::test(start_paused = true)]
    async fn local_expiry_and_owner_deadlines_are_distinct() {
        let (root, cancel) = Context::root();
        let pending = std::future::pending::<()>;
        let start = Instant::now();
        assert_eq!(
            root.run_timeout(Duration::from_secs(3), pending()).await,
            Ok(None)
        );
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        assert!(!root.is_cancelled());
        let mut operation = std::pin::pin!(root.run_timeout(Duration::MAX, pending()));
        assert!(operation.as_mut().now_or_never().is_none());
        cancel.cancel_with(CancelCause::DeadlineExceeded);
        assert_eq!(operation.await, Err(CancelCause::DeadlineExceeded));
        assert_eq!(
            root.run_until(Some(start), std::future::ready(1)).await,
            Err(CancelCause::DeadlineExceeded)
        );
    }

    #[test]
    fn parent_cancellation_joins_cleanup_even_if_only_the_last_guard_keeps_a_child_alive() {
        use std::task::{Wake, Waker};

        struct Release(Mutex<Option<WorkGuard>>);
        impl Wake for Release {
            fn wake(self: Arc<Self>) {
                drop(self.0.lock().take());
            }
        }

        let (root, cancel) = Context::root();
        let scope = Graceful::new(&root.child().0);
        let work = scope.try_admit().unwrap();
        scope.begin_drain();
        let (tx, rx) = std::sync::mpsc::channel();
        scope.work().after_idle(move || tx.send(()).unwrap());
        drop(scope);

        let waker = Waker::from(Arc::new(Release(Mutex::new(Some(work)))));
        let mut observe = std::pin::pin!(root.cancelled());
        assert!(
            observe
                .as_mut()
                .poll(&mut TaskContext::from_waker(&waker))
                .is_pending()
        );
        cancel.cancel();
        assert_eq!(root.wait().now_or_never(), Some(()));
        assert_eq!(rx.try_recv(), Ok(()));
    }

    #[test]
    fn an_operation_dropped_during_caller_abort_keeps_the_callers_cause() {
        let (caller, abort) = Context::root();
        let resource = Context::background();
        let call = resource.operation_for(&caller).unwrap();
        let observed = call.ctx().clone();
        let lease = call.into_lease();
        let _drop = caller.child().0.after_cancel(move |_| drop(lease));
        abort.cancel_with(CancelCause::Aborted);
        assert_eq!(observed.cause(), Some(CancelCause::Aborted));
        assert_eq!(resource.wait().now_or_never(), Some(()));
        assert!(!resource.is_cancelled());
    }

    #[test]
    fn parent_wakeup_cannot_race_a_child_poll_or_skip_a_descendant_hook() {
        use std::{
            sync::Barrier,
            task::{Wake, Waker},
        };
        struct Pause(Barrier);
        impl Wake for Pause {
            fn wake(self: Arc<Self>) {
                self.0.wait();
                self.0.wait();
            }
        }

        let (root, cancel) = Context::root();
        let (child, _) = root.child();
        let (grandchild, _) = child.child();
        let releasing = root.child().0;
        let last_work = releasing.track().unwrap();
        let (order, events) = std::sync::mpsc::channel();
        let inline = order.clone();
        let _release_hook = releasing.after_cancel(move |_| inline.send("cancel").unwrap());
        releasing.after_idle(move || order.send("idle").unwrap());
        let (dependent, stop) = Context::root();
        let link = child.link_cancel(stop);
        let (other, stop_other) = Context::root();
        // Only the registration keeps this sibling alive during propagation.
        let last_link = root.child().0.link_cancel(stop_other);
        let work = child.track().unwrap();
        let mut join = std::pin::pin!(child.wait());
        assert!(join.as_mut().now_or_never().is_none());
        let (hook_tx, hook_rx) = std::sync::mpsc::channel();
        let _hook = grandchild.after_cancel(move |cause| hook_tx.send(cause).unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut run = std::pin::pin!(child.run(rx));
        assert!(run.as_mut().now_or_never().is_none());
        tx.send(()).unwrap();

        let pause = Arc::new(Pause(Barrier::new(2)));
        let waker = Waker::from(pause.clone());
        let mut observe = std::pin::pin!(root.cancelled());
        assert!(
            observe
                .as_mut()
                .poll(&mut TaskContext::from_waker(&waker))
                .is_pending()
        );
        let task = std::thread::spawn(move || cancel.cancel_with(CancelCause::Aborted));
        pause.0.wait();
        drop(last_work);
        let result = run.as_mut().now_or_never();
        let detached = link.unregister();
        let last_detached = last_link.unregister();
        drop(work);
        let joined = join.as_mut().now_or_never().is_some();
        let hook_ran = hook_rx.try_recv().ok();
        pause.0.wait();
        task.join().unwrap();
        assert_eq!(events.into_iter().collect::<Vec<_>>(), ["cancel", "idle"]);
        assert!(matches!(result, Some(Err(CancelCause::Aborted))));
        assert!(!joined || hook_ran == Some(CancelCause::Aborted));
        assert_eq!(detached, Err(CancelCause::Aborted));
        assert_eq!(dependent.cause(), Some(CancelCause::Aborted));
        assert_eq!(last_detached, Err(CancelCause::Aborted));
        assert_eq!(other.cause(), Some(CancelCause::Aborted));
        assert!(child.wait().now_or_never().is_some());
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
    async fn unpolled_and_pending_tasks_drop_their_future_before_reporting_idle() {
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

        let (root, cancel) = Context::root();
        let saw_active = Arc::new(AtomicBool::new(false));
        let probe = DropOrderProbe {
            ctx: root.clone(),
            saw_active: saw_active.clone(),
        };
        let handle = root
            .spawn_cooperative(async move {
                let _probe = probe;
                std::future::pending::<()>().await;
            })
            .unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert!(root.wait().now_or_never().is_some());
        assert!(saw_active.load(Ordering::SeqCst));

        saw_active.store(false, Ordering::SeqCst);
        let probe = DropOrderProbe {
            ctx: root.clone(),
            saw_active: saw_active.clone(),
        };
        let mut task = std::pin::pin!(
            root.task(async move {
                let _probe = probe;
                std::future::pending::<()>().await;
            })
            .unwrap()
        );
        assert!(task.as_mut().now_or_never().is_none());
        cancel.cancel_with(CancelCause::Aborted);
        assert_eq!(task.await, Err(CancelCause::Aborted));
        assert!(saw_active.load(Ordering::SeqCst));
        assert!(root.wait().now_or_never().is_some());
    }

    #[tokio::test]
    async fn abandoning_blocking_work_keeps_its_captures_counted() {
        let (ctx, cancel) = Context::root();
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel();
        let task = ctx
            .spawn_blocking(move || {
                started.send(()).unwrap();
                blocked.blocking_recv().unwrap();
            })
            .unwrap();
        running.await.unwrap();
        cancel.cancel();
        drop(task);
        let joined = ctx.wait().now_or_never();
        release.send(()).unwrap();
        assert!(joined.is_none());
        ctx.wait().await;
        assert!(matches!(
            ctx.spawn_blocking(|| ()),
            Err(CancelCause::Cancelled)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn past_deadline_cancels_synchronously_and_future_timeout_fires() {
        let root = Context::background();
        let (past, _h) = root.with_deadline(Instant::now() - Duration::from_secs(1));
        assert_eq!(past.cause(), Some(CancelCause::DeadlineExceeded));

        let (timed, _handle) = root.with_timeout(Duration::from_secs(5));
        assert!(!timed.is_cancelled());
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(timed.cancelled().await, CancelCause::DeadlineExceeded);
    }
}
