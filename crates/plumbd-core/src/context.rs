//! Unified Go-style structured concurrency: hierarchical cancellation with
//! cause, deadlines, `after_cancel` hooks (zero parked tasks), work tracking,
//! cross-tree completion tracking, and unified `Graceful` / `ShutdownController`
//! (joinable, deadline-tightening, abort-escalating `drain` vs `abort`).

use ahash::AHashMap;
use futures_util::task::AtomicWaker;
use parking_lot::Mutex;
use std::{
    fmt,
    future::Future,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    ptr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering, fence},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, watch},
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

/// Result of a graceful shutdown attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    Drained,
    Aborted,
}

/// Single reusable state machine for joinable, deadline-tightening,
/// abort-escalating teardown shared by [`Graceful`], resources, and the engine.
pub struct ShutdownController {
    state: Mutex<ShutdownState>,
}

enum ShutdownState {
    Running,
    InProgress {
        done: watch::Receiver<Option<ShutdownOutcome>>,
        deadline: watch::Sender<Option<Instant>>,
        escalate: CancelHandle,
    },
    Finished(ShutdownOutcome),
}

impl Default for ShutdownController {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownController {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ShutdownState::Running),
        }
    }

    /// Start or join a caller-independent teardown.
    /// - `drain_work`: runs the graceful drain phase until completion, deadline,
    ///   or concurrent abort escalation.
    /// - `abort_work`: runs forced abort + cleanup when `immediate_abort`,
    ///   escalated by another caller, or when the drain deadline expires.
    /// - `on_complete`: runs once right before publishing the final [`ShutdownOutcome`].
    pub async fn run<DFut, AFut>(
        &self,
        timeout: Option<Duration>,
        immediate_abort: bool,
        drain_work: impl FnOnce() -> DFut + Send + 'static,
        abort_work: impl FnOnce(CancelCause) -> AFut + Send + 'static,
        on_complete: impl FnOnce(ShutdownOutcome) + Send + 'static,
    ) -> ShutdownOutcome
    where
        DFut: Future<Output = ()> + Send + 'static,
        AFut: Future<Output = ()> + Send + 'static,
    {
        let candidate_deadline = timeout.and_then(|d| Instant::now().checked_add(d));

        let (mut done_rx, escalate_now) = {
            let mut state = self.state.lock();
            match &*state {
                ShutdownState::Finished(outcome) => return *outcome,
                ShutdownState::InProgress {
                    done,
                    deadline,
                    escalate,
                } => {
                    if immediate_abort {
                        (done.clone(), Some(escalate.clone()))
                    } else {
                        if let Some(cand) = candidate_deadline {
                            deadline.send_if_modified(|slot| {
                                if slot.is_none_or(|cur| cand < cur) {
                                    *slot = Some(cand);
                                    true
                                } else {
                                    false
                                }
                            });
                        }
                        (done.clone(), None)
                    }
                }
                ShutdownState::Running => {
                    let (done_tx, done_rx) = watch::channel(None);
                    let (deadline_tx, mut deadline_rx) = watch::channel(candidate_deadline);
                    let (escalate_ctx, escalate_handle) = Context::root();
                    if immediate_abort {
                        escalate_handle.cancel_with(CancelCause::Aborted);
                    }
                    *state = ShutdownState::InProgress {
                        done: done_rx.clone(),
                        deadline: deadline_tx,
                        escalate: escalate_handle,
                    };

                    tokio::spawn(async move {
                        let abort_cause = if escalate_ctx.is_cancelled() {
                            Some(CancelCause::Aborted)
                        } else {
                            let work = drain_work();
                            tokio::pin!(work);

                            let mut watch_open = true;
                            loop {
                                let current_deadline = *deadline_rx.borrow_and_update();
                                let sleep_deadline = async {
                                    match current_deadline {
                                        Some(at) => tokio::time::sleep_until(at).await,
                                        None => std::future::pending().await,
                                    }
                                };
                                tokio::select! {
                                    biased;
                                    cause = escalate_ctx.cancelled() => break Some(cause),
                                    () = &mut work => {
                                        break escalate_ctx.cause();
                                    }
                                    () = sleep_deadline => break Some(CancelCause::DeadlineExceeded),
                                    changed = deadline_rx.changed(), if watch_open => {
                                        if changed.is_err() {
                                            watch_open = false;
                                        }
                                    }
                                }
                            }
                        };

                        let outcome = if let Some(cause) = abort_cause {
                            abort_work(cause).await;
                            ShutdownOutcome::Aborted
                        } else {
                            ShutdownOutcome::Drained
                        };

                        on_complete(outcome);
                        done_tx.send_replace(Some(outcome));
                    });

                    (done_rx, None)
                }
            }
        };

        if let Some(escalate) = escalate_now {
            escalate.cancel_with(CancelCause::Aborted);
        }

        let _ = done_rx.wait_for(Option::is_some).await;
        let outcome = done_rx.borrow().unwrap_or(ShutdownOutcome::Aborted);
        let mut state = self.state.lock();
        if matches!(*state, ShutdownState::InProgress { .. }) {
            *state = ShutdownState::Finished(outcome);
        }
        outcome
    }
}

/// Two-phase lifecycle controller built on [`Context`] and [`ShutdownController`]:
/// - `admission`: cancelled on either `drain` or `abort` (stops accepting new work).
/// - `work`: cancelled only on `abort` or when a drain deadline expires.
#[derive(Clone)]
pub struct Graceful {
    admission: Context,
    admission_cancel: CancelHandle,
    work: Context,
    work_cancel: CancelHandle,
    shutdown: Arc<ShutdownController>,
}

impl Graceful {
    pub fn new(parent: &Context) -> Self {
        let (work, work_cancel) = parent.child();
        let (admission, admission_cancel) = work.child();
        Self {
            admission,
            admission_cancel,
            work,
            work_cancel,
            shutdown: Arc::new(ShutdownController::new()),
        }
    }

    pub fn admission(&self) -> &Context {
        &self.admission
    }

    pub fn work(&self) -> &Context {
        &self.work
    }

    pub fn is_admitting(&self) -> bool {
        !self.admission.is_cancelled()
    }

    /// Stop new admission synchronously, including when the last owner drops.
    pub fn begin_drain(&self) {
        self.admission_cancel.cancel_with(CancelCause::Draining);
    }

    /// Joinable, deadline-tightening, caller-independent drain that runs
    /// `on_complete` once all work finishes and before returning the outcome.
    pub async fn drain_with(
        &self,
        timeout: Option<Duration>,
        immediate_abort: bool,
        on_complete: impl FnOnce(ShutdownOutcome) + Send + 'static,
    ) -> ShutdownOutcome {
        let drain_adm = self.admission_cancel.clone();
        let drain_work_ctx = self.work.clone();
        let abort_adm = self.admission_cancel.clone();
        let abort_work_cancel = self.work_cancel.clone();
        let abort_work_ctx = self.work.clone();

        let outcome = self
            .shutdown
            .run(
                timeout,
                immediate_abort,
                move || async move {
                    drain_adm.cancel_with(CancelCause::Draining);
                    drain_work_ctx.wait().await;
                },
                move |cause| async move {
                    abort_adm.cancel_with(cause.clone());
                    abort_work_cancel.cancel_with(cause);
                    abort_work_ctx.wait().await;
                },
                on_complete,
            )
            .await;
        if self.work.is_cancelled() {
            ShutdownOutcome::Aborted
        } else {
            outcome
        }
    }

    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        self.drain_with(timeout, false, |_| {}).await
    }

    pub async fn abort(&self) {
        let _ = self.drain_with(None, true, |_| {}).await;
    }
}

struct SlotValue<T> {
    io: T,
    _work: WorkGuard,
}

/// Lock-free ownership slot pairing an I/O handle with its [`WorkGuard`] so
/// hot-path polls acquire no mutex while `after_cancel` revokes even unpolled
/// I/O immediately and preserves strict `io`-before-`work` drop order on unwind.
struct SharedSlot<T: Send> {
    value: AtomicPtr<SlotValue<T>>,
    cause: OnceLock<CancelCause>,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl<T: Send> SharedSlot<T> {
    fn new(io: T, work: WorkGuard) -> Arc<Self> {
        let boxed = Box::into_raw(Box::new(SlotValue { io, _work: work }));
        Arc::new(Self {
            value: AtomicPtr::new(boxed),
            cause: OnceLock::new(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        })
    }

    fn closed_ptr() -> *mut SlotValue<T> {
        const {
            assert!(std::mem::align_of::<SlotValue<T>>() >= 2);
        }
        ptr::without_provenance_mut(1)
    }

    fn is_closed(&self) -> bool {
        self.value.load(Ordering::Acquire) == Self::closed_ptr()
    }

    fn take(&self) -> Option<Box<SlotValue<T>>> {
        let closed = Self::closed_ptr();
        let mut current = self.value.load(Ordering::Acquire);
        loop {
            if current.is_null() || current == closed {
                return None;
            }
            match self.value.compare_exchange_weak(
                current,
                ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                // SAFETY: CAS exclusively transfers the sole live Box owned by this slot.
                Ok(ptr) => return Some(unsafe { Box::from_raw(ptr) }),
                Err(next) => current = next,
            }
        }
    }

    fn put(&self, value: Box<SlotValue<T>>) {
        let ptr = Box::into_raw(value);
        if let Err(state) =
            self.value
                .compare_exchange(ptr::null_mut(), ptr, Ordering::Release, Ordering::Relaxed)
        {
            // SAFETY: CAS failed so `ptr` remains exclusively owned by this caller.
            // Dropping `SlotValue` drops `io` strictly before `_work`.
            drop(unsafe { Box::from_raw(ptr) });
            debug_assert_eq!(state, Self::closed_ptr(), "occupied I/O slot");
        }
    }

    fn close(&self, cause: Option<CancelCause>) {
        struct WakeWaiters<'a, T: Send>(&'a SharedSlot<T>);
        impl<T: Send> Drop for WakeWaiters<'_, T> {
            fn drop(&mut self) {
                self.0.reader.wake();
                self.0.writer.wake();
            }
        }

        if let Some(cause) = cause {
            let _ = self.cause.set(cause);
        }
        let closed = Self::closed_ptr();
        let prev = self.value.swap(closed, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        let _wake = WakeWaiters(self);
        if !prev.is_null() && prev != closed {
            // SAFETY: `swap` transferred sole ownership of the live Box.
            drop(unsafe { Box::from_raw(prev) });
        }
    }

    fn with<R>(&self, op: impl FnOnce(&mut T) -> R) -> Option<R> {
        let value = self.take()?;
        Some(self.run_checked_out(value, op))
    }

    fn run_checked_out<R>(&self, mut value: Box<SlotValue<T>>, op: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = UnwindClose::new(self);
        let result = op(&mut value.io);
        guard.disarm();
        self.put(value);
        result
    }

    fn poll_checked_out<R>(
        &self,
        waker_slot: WakerSlot,
        cx: &mut TaskContext<'_>,
        op: impl FnOnce(&mut T, &mut TaskContext<'_>) -> Poll<R>,
        on_closed: impl FnOnce(Option<&CancelCause>) -> R,
    ) -> Poll<R> {
        let waker = match waker_slot {
            WakerSlot::Read => &self.reader,
            WakerSlot::Write => &self.writer,
        };
        let value = match self.take() {
            Some(value) => value,
            None => {
                if self.is_closed() {
                    return Poll::Ready(on_closed(self.cause.get()));
                }
                waker.register(cx.waker());
                fence(Ordering::SeqCst);
                match self.take() {
                    Some(value) => value,
                    None => {
                        return if self.is_closed() {
                            Poll::Ready(on_closed(self.cause.get()))
                        } else {
                            Poll::Pending
                        };
                    }
                }
            }
        };

        let poll = self.run_checked_out(value, |io| op(io, cx));
        if poll.is_pending() {
            waker.register(cx.waker());
            fence(Ordering::SeqCst);
            if self.is_closed() {
                return Poll::Ready(on_closed(self.cause.get()));
            }
        }
        poll
    }
}

#[derive(Clone, Copy)]
enum WakerSlot {
    Read,
    Write,
}

struct UnwindClose<'a, T: Send> {
    slot: &'a SharedSlot<T>,
    armed: bool,
}

impl<'a, T: Send> UnwindClose<'a, T> {
    fn new(slot: &'a SharedSlot<T>) -> Self {
        Self { slot, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<T: Send> Drop for UnwindClose<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            self.slot.close(None);
        }
    }
}

impl<T: Send> Drop for SharedSlot<T> {
    fn drop(&mut self) {
        self.close(None);
    }
}

fn attach_slot_cancel<T: Send + 'static>(ctx: &Context, slot: &Arc<SharedSlot<T>>) -> CancelGuard {
    let weak = Arc::downgrade(slot);
    ctx.after_cancel(move |cause| {
        if let Some(slot) = weak.upgrade() {
            slot.close(Some(cause));
        }
    })
}

/// Wraps an `AsyncRead + AsyncWrite` stream with a [`Context`] using `after_cancel`:
/// when the context cancels, the underlying stream is dropped immediately (even if
/// never polled again) and any waiting reader/writer is woken, with zero mutexes
/// on the hot path, zero parked background tasks, and strict `io`-before-`work`
/// drop ordering even if an inner poll panics.
pub struct ScopedStream<T: Send + 'static> {
    ctx: Context,
    slot: Arc<SharedSlot<T>>,
    _cancel_guard: CancelGuard,
}

impl<T: Send + 'static> ScopedStream<T> {
    pub fn new(ctx: &Context, io: T) -> Result<Self, CancelCause> {
        let work = ctx.track()?;
        let slot = SharedSlot::new(io, work);
        let cancel_guard = attach_slot_cancel(ctx, &slot);
        Ok(Self {
            ctx: ctx.clone(),
            slot,
            _cancel_guard: cancel_guard,
        })
    }
}

impl<T: Send + 'static> Drop for ScopedStream<T> {
    fn drop(&mut self) {
        self.slot.close(None);
    }
}

fn stream_closed_error(kind: io::ErrorKind, cause: Option<&CancelCause>) -> io::Error {
    match cause {
        Some(cause) => io::Error::new(kind, cause.clone()),
        None => io::Error::new(kind, "stream closed"),
    }
}

impl<T: AsyncRead + Unpin + Send + 'static> AsyncRead for ScopedStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.slot.poll_checked_out(
            WakerSlot::Read,
            cx,
            |io, cx| Pin::new(io).poll_read(cx, buf),
            |cause| Err(stream_closed_error(io::ErrorKind::ConnectionAborted, cause)),
        )
    }
}

impl<T: AsyncWrite + Unpin + Send + 'static> AsyncWrite for ScopedStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_write(cx, buf),
            |cause| Err(stream_closed_error(io::ErrorKind::BrokenPipe, cause)),
        )
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_write_vectored(cx, bufs),
            |cause| Err(stream_closed_error(io::ErrorKind::BrokenPipe, cause)),
        )
    }

    fn is_write_vectored(&self) -> bool {
        self.slot.with(|io| io.is_write_vectored()).unwrap_or(false)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_flush(cx),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_shutdown(cx),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }
}

impl<T: crate::ProxyStream + 'static> crate::ProxyStream for ScopedStream<T> {
    fn poll_direct(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_direct(cx),
            |_| Ok(false),
        )
    }

    fn take_over(
        self: Pin<&mut Self>,
        prefix: &mut bytes::Bytes,
        peer: &mut Option<crate::BoxStream>,
        counters: &Arc<crate::TrafficCounters>,
    ) -> Option<crate::BoxFuture<'static, crate::TcpRelayResult>> {
        struct ScopedTakeOver<T: Send + 'static> {
            // Tuple field order drops `fut` strictly before `io`, and `SlotValue`
            // drops `(fut, io)` strictly before `_work`, even on panic or unpolled abort.
            slot: Arc<SharedSlot<(crate::BoxFuture<'static, crate::TcpRelayResult>, T)>>,
            _cancel_guard: CancelGuard,
        }

        impl<T: Send + 'static> Drop for ScopedTakeOver<T> {
            fn drop(&mut self) {
                self.slot.close(None);
            }
        }

        impl<T: Send + 'static> Future for ScopedTakeOver<T> {
            type Output = crate::TcpRelayResult;

            fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
                let poll = self.slot.poll_checked_out(
                    WakerSlot::Read,
                    cx,
                    |(fut, _io), cx| fut.as_mut().poll(cx),
                    |cause| {
                        Err(crate::TcpRelayError::Cancelled(
                            cause.cloned().unwrap_or(CancelCause::Cancelled),
                        ))
                    },
                );
                if poll.is_ready() {
                    self.slot.close(None);
                }
                poll
            }
        }

        let this = self.get_mut();
        let mut value = this.slot.take()?;
        let mut close_on_unwind = UnwindClose::new(&this.slot);
        let fut = Pin::new(&mut value.io).take_over(prefix, peer, counters);
        close_on_unwind.disarm();
        let Some(fut) = fut else {
            this.slot.put(value);
            return None;
        };
        let SlotValue { io, _work: work } = *value;
        let take_over_slot = SharedSlot::new((fut, io), work);
        let cancel_guard = attach_slot_cancel(&this.ctx, &take_over_slot);
        let scoped = ScopedTakeOver {
            slot: take_over_slot,
            _cancel_guard: cancel_guard,
        };
        this.slot.close(None);
        Some(Box::pin(scoped))
    }

    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut crate::ChunkBuffer,
    ) -> Poll<io::Result<bytes::Bytes>> {
        self.slot.poll_checked_out(
            WakerSlot::Read,
            cx,
            |io, cx| Pin::new(io).poll_read_chunk(cx, buffer),
            |cause| Err(stream_closed_error(io::ErrorKind::ConnectionAborted, cause)),
        )
    }

    fn poll_write_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &mut bytes::Bytes,
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| Pin::new(io).poll_write_chunk(cx, bytes),
            |cause| Err(stream_closed_error(io::ErrorKind::BrokenPipe, cause)),
        )
    }

    fn needs_consume_chunk(&self) -> bool {
        self.slot
            .with(|io| io.needs_consume_chunk())
            .unwrap_or(false)
    }

    fn consume_chunk(self: Pin<&mut Self>, bytes: usize) {
        let _ = self.slot.with(|io| Pin::new(io).consume_chunk(bytes));
    }

    fn prefers_chunk_io(&self) -> bool {
        self.slot.with(|io| io.prefers_chunk_io()).unwrap_or(false)
    }
}

/// Wraps a [`crate::PacketIo`] handle with a [`Context`] using the same
/// lock-free revocation slot as [`ScopedStream`].
pub struct ScopedPacketIo<T: crate::PacketIo + 'static> {
    slot: Arc<SharedSlot<T>>,
    _cancel_guard: CancelGuard,
}

impl<T: crate::PacketIo + 'static> ScopedPacketIo<T> {
    pub fn new(ctx: &Context, io: T) -> Result<Self, CancelCause> {
        let work = ctx.track()?;
        let slot = SharedSlot::new(io, work);
        let cancel_guard = attach_slot_cancel(ctx, &slot);
        Ok(Self {
            slot,
            _cancel_guard: cancel_guard,
        })
    }
}

impl<T: crate::PacketIo + 'static> Drop for ScopedPacketIo<T> {
    fn drop(&mut self) {
        self.slot.close(None);
    }
}

impl<T: crate::PacketIo + 'static> crate::PacketIo for ScopedPacketIo<T> {
    fn poll_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<bytes::Bytes>,
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Read,
            cx,
            |io, cx| io.poll_recv(cx, out),
            |_| Ok(0),
        )
    }

    fn poll_send(
        &mut self,
        cx: &mut TaskContext<'_>,
        packets: &[bytes::Bytes],
    ) -> Poll<io::Result<usize>> {
        self.slot.poll_checked_out(
            WakerSlot::Write,
            cx,
            |io, cx| io.poll_send(cx, packets),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

    #[tokio::test(start_paused = true)]
    async fn graceful_drain_waits_or_falls_back_to_abort() {
        let (root, _cancel) = Context::root();

        let graceful = Graceful::new(&root);
        let guard = graceful.work().track().unwrap();
        let drain_task = tokio::spawn({
            let graceful = graceful.clone();
            async move { graceful.drain(Some(Duration::from_secs(10))).await }
        });
        tokio::task::yield_now().await;
        assert!(!graceful.is_admitting());
        assert!(!graceful.work().is_cancelled());
        drop(guard);
        assert_eq!(drain_task.await.unwrap(), ShutdownOutcome::Drained);

        let graceful = Graceful::new(&root);
        let stalled = graceful.work().clone();
        let (released_tx, released_rx) = tokio::sync::oneshot::channel();
        graceful
            .work()
            .spawn_unaborted(async move {
                stalled.cancelled().await;
                let _ = released_tx.send(());
            })
            .unwrap();
        let outcome = graceful.drain(Some(Duration::from_secs(2))).await;
        assert_eq!(outcome, ShutdownOutcome::Aborted);
        released_rx.await.unwrap();
    }

    #[tokio::test]
    async fn scoped_stream_revokes_idle_io_allows_self_cancel_and_preserves_panic_drop_order() {
        let (root, cancel) = Context::root();
        let (client, mut peer) = tokio::io::duplex(64);
        let mut scoped = ScopedStream::new(&root, client).unwrap();

        peer.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        scoped.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        let read_task = tokio::spawn(async move {
            let mut out = [0u8; 4];
            scoped.read(&mut out).await
        });
        tokio::task::yield_now().await;

        cancel.cancel();
        let err = read_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        root.wait().await;

        struct SelfCancellingReader(Option<CancelHandle>);
        impl AsyncRead for SelfCancellingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if let Some(cancel) = self.0.take() {
                    cancel.cancel();
                }
                Poll::Pending
            }
        }
        let (ctx2, cancel2) = Context::root();
        let mut self_cancel =
            ScopedStream::new(&ctx2, SelfCancellingReader(Some(cancel2))).unwrap();
        let mut out = [0u8; 4];
        let err = self_cancel.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        ctx2.wait().await;

        struct PanickingReader {
            ctx: Context,
            saw_active_in_drop: Arc<AtomicBool>,
        }
        impl Drop for PanickingReader {
            fn drop(&mut self) {
                if self.ctx.node.active_work.load(Ordering::SeqCst) > 0 {
                    self.saw_active_in_drop.store(true, Ordering::SeqCst);
                }
            }
        }
        impl AsyncRead for PanickingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                panic!("poll failed");
            }
        }
        let (ctx3, _c3) = Context::root();
        let saw_active = Arc::new(AtomicBool::new(false));
        let mut panicking = ScopedStream::new(
            &ctx3,
            PanickingReader {
                ctx: ctx3.clone(),
                saw_active_in_drop: saw_active.clone(),
            },
        )
        .unwrap();
        let joined = tokio::spawn(async move {
            let mut out = [0u8; 4];
            let _ = panicking.read(&mut out).await;
        })
        .await;
        assert!(joined.is_err());
        ctx3.wait().await;
        assert!(saw_active.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn scoped_packet_io_revokes_unpolled_io_and_wakes_waiter_on_cancel() {
        struct IdlePacketIo(Arc<AtomicBool>);
        impl Drop for IdlePacketIo {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        impl crate::PacketIo for IdlePacketIo {
            fn poll_recv(
                &mut self,
                _cx: &mut TaskContext<'_>,
                _out: &mut Vec<bytes::Bytes>,
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_send(
                &mut self,
                _cx: &mut TaskContext<'_>,
                _packets: &[bytes::Bytes],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }

        let (ctx, cancel) = Context::root();
        let dropped = Arc::new(AtomicBool::new(false));
        let mut scoped = ScopedPacketIo::new(&ctx, IdlePacketIo(dropped.clone())).unwrap();
        cancel.cancel();
        ctx.wait().await;
        assert!(dropped.load(Ordering::Acquire));

        let mut out = Vec::new();
        assert_eq!(
            std::future::poll_fn(|cx| crate::PacketIo::poll_recv(&mut scoped, cx, &mut out))
                .await
                .unwrap(),
            0
        );
        let err = std::future::poll_fn(|cx| {
            crate::PacketIo::poll_send(&mut scoped, cx, &[bytes::Bytes::from_static(b"x")])
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_controller_keeps_drain_deadline_after_drop() {
        let controller = Arc::new(ShutdownController::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (aborted_tx, aborted_rx) = tokio::sync::oneshot::channel();
        let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();

        let runner = controller.clone();
        let task = tokio::spawn(async move {
            runner
                .run(
                    Some(Duration::from_secs(5)),
                    false,
                    move || async move {
                        let _ = started_tx.send(());
                        std::future::pending::<()>().await;
                    },
                    move |cause| async move {
                        let _ = aborted_tx.send(cause);
                    },
                    move |outcome| {
                        let _ = completed_tx.send(outcome);
                    },
                )
                .await
        });

        started_rx.await.unwrap();
        // Drop the caller future and controller handle while teardown is still draining.
        task.abort();
        let _ = task.await;
        drop(controller);

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(aborted_rx.await.unwrap(), CancelCause::DeadlineExceeded);
        assert_eq!(completed_rx.await.unwrap(), ShutdownOutcome::Aborted);
    }
}
