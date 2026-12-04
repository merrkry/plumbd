//! Unified Go-style structured concurrency: hierarchical cancellation with
//! cause, deadlines, `after_cancel` hooks (zero parked tasks), work tracking,
//! cross-tree completion tracking, and unified `Graceful` / `ShutdownController`
//! (joinable, deadline-tightening, abort-escalating `drain` vs `abort`).

use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll, Waker},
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CancelCause {
    Cancelled,
    DeadlineExceeded,
    Draining,
    Aborted,
}

impl fmt::Display for CancelCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("cancelled"),
            Self::DeadlineExceeded => f.write_str("deadline exceeded"),
            Self::Draining => f.write_str("draining"),
            Self::Aborted => f.write_str("aborted"),
        }
    }
}

impl std::error::Error for CancelCause {}

type CancelCallback = Box<dyn FnOnce(CancelCause) + Send>;

enum CancelState {
    Active {
        next_key: u64,
        callbacks: HashMap<u64, CancelCallback>,
        children: HashMap<u64, Weak<ContextNode>>,
        timer_abort: Option<AbortHandle>,
    },
    Cancelled(CancelCause),
}

impl CancelState {
    fn active() -> Self {
        Self::Active {
            next_key: 1,
            callbacks: HashMap::new(),
            children: HashMap::new(),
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
}

impl ContextNode {
    fn root() -> Arc<Self> {
        Arc::new(Self {
            parent: None,
            extra_trackers: Box::new([]),
            cancelled: AtomicBool::new(false),
            state: Mutex::new(CancelState::active()),
            cancel_notify: Notify::new(),
            active_work: AtomicUsize::new(0),
            idle_notify: Notify::new(),
        })
    }

    fn new_child(parent: &Arc<Self>, added_trackers: &[Arc<ContextNode>]) -> Arc<Self> {
        let mut combined: Vec<Arc<ContextNode>> =
            Vec::with_capacity(parent.extra_trackers.len() + added_trackers.len());
        combined.extend(parent.extra_trackers.iter().cloned());
        for extra in added_trackers {
            if !combined.iter().any(|existing| Arc::ptr_eq(existing, extra)) {
                combined.push(extra.clone());
            }
        }
        let extra_trackers = combined.into_boxed_slice();

        if let Some(cause) = Self::chain_cause(parent) {
            return Arc::new(Self {
                parent: Some((parent.clone(), 0)),
                extra_trackers,
                cancelled: AtomicBool::new(true),
                state: Mutex::new(CancelState::Cancelled(cause)),
                cancel_notify: Notify::new(),
                active_work: AtomicUsize::new(0),
                idle_notify: Notify::new(),
            });
        }

        let mut parent_state = parent.state.lock();
        match &mut *parent_state {
            CancelState::Cancelled(cause) => Arc::new(Self {
                parent: Some((parent.clone(), 0)),
                extra_trackers,
                cancelled: AtomicBool::new(true),
                state: Mutex::new(CancelState::Cancelled(cause.clone())),
                cancel_notify: Notify::new(),
                active_work: AtomicUsize::new(0),
                idle_notify: Notify::new(),
            }),
            CancelState::Active {
                next_key, children, ..
            } => {
                let key = *next_key;
                *next_key = next_key.wrapping_add(1).max(1);
                let child = Arc::new(Self {
                    parent: Some((parent.clone(), key)),
                    extra_trackers,
                    cancelled: AtomicBool::new(false),
                    state: Mutex::new(CancelState::active()),
                    cancel_notify: Notify::new(),
                    active_work: AtomicUsize::new(0),
                    idle_notify: Notify::new(),
                });
                children.insert(key, Arc::downgrade(&child));
                child
            }
        }
    }

    fn new_cancelled_child(parent: &Arc<Self>, fallback_cause: CancelCause) -> Arc<Self> {
        let cause = Self::chain_cause(parent).unwrap_or(fallback_cause);
        Arc::new(Self {
            parent: Some((parent.clone(), 0)),
            extra_trackers: parent.extra_trackers.clone(),
            cancelled: AtomicBool::new(true),
            state: Mutex::new(CancelState::Cancelled(cause)),
            cancel_notify: Notify::new(),
            active_work: AtomicUsize::new(0),
            idle_notify: Notify::new(),
        })
    }

    fn is_chain_cancelled(&self) -> bool {
        if self.cancelled.load(Ordering::SeqCst) {
            return true;
        }
        let mut cursor = self.parent.as_ref().map(|(p, _)| p);
        while let Some(node) = cursor {
            if node.cancelled.load(Ordering::SeqCst) {
                return true;
            }
            cursor = node.parent.as_ref().map(|(p, _)| p);
        }
        false
    }

    fn parent_chain_cause(&self) -> Option<CancelCause> {
        let mut cursor = self.parent.as_ref().map(|(p, _)| p);
        while let Some(node) = cursor {
            if node.cancelled.load(Ordering::SeqCst)
                && let CancelState::Cancelled(cause) = &*node.state.lock()
            {
                return Some(cause.clone());
            }
            cursor = node.parent.as_ref().map(|(p, _)| p);
        }
        None
    }

    fn chain_cause(&self) -> Option<CancelCause> {
        if self.cancelled.load(Ordering::SeqCst)
            && let CancelState::Cancelled(cause) = &*self.state.lock()
        {
            return Some(cause.clone());
        }
        self.parent_chain_cause()
    }

    fn for_each_tracked(&self, mut f: impl FnMut(&ContextNode)) {
        f(self);
        let mut cursor = self.parent.as_ref().map(|(p, _)| p);
        while let Some(node) = cursor {
            f(node);
            cursor = node.parent.as_ref().map(|(p, _)| p);
        }
        for extra in &self.extra_trackers {
            f(extra);
        }
    }

    fn collect_ancestors(start: &Arc<Self>) -> Vec<Arc<Self>> {
        let mut out = Vec::new();
        out.push(start.clone());
        let mut cursor = start.parent.as_ref().map(|(p, _)| p);
        while let Some(node) = cursor {
            out.push(node.clone());
            cursor = node.parent.as_ref().map(|(p, _)| p);
        }
        for extra in &start.extra_trackers {
            if !out.iter().any(|n| Arc::ptr_eq(n, extra)) {
                out.push(extra.clone());
            }
        }
        out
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
                        node.cancelled.store(true, Ordering::SeqCst);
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

/// Cloneable handle representing a cancellation and structured-concurrency scope.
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
        self.node.for_each_tracked(|node| {
            let prev = node.active_work.fetch_sub(1, Ordering::SeqCst);
            debug_assert!(prev > 0, "WorkGuard underflow");
            if prev == 1 {
                node.idle_notify.notify_waiters();
            }
        });
    }
}

/// Ensures the spawned future always drops strictly BEFORE its [`WorkGuard`]
/// releases completion accounting, even if the task is aborted before its first poll.
struct TrackedFuture<F> {
    future: Pin<Box<F>>,
    _guard: WorkGuard,
}

impl<F: Future> Future for TrackedFuture<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        self.future.as_mut().poll(cx)
    }
}

impl Context {
    pub fn root() -> (Self, CancelHandle) {
        let node = ContextNode::root();
        let handle = CancelHandle { node: node.clone() };
        (Self { node }, handle)
    }

    pub fn child(&self) -> (Self, CancelHandle) {
        let node = ContextNode::new_child(&self.node, &[]);
        let handle = CancelHandle { node: node.clone() };
        (Self { node }, handle)
    }

    /// Create a child context whose cancellation follows `self` while its work
    /// and descendant work also count toward `caller.wait()`.
    pub fn child_also_tracked_by(&self, caller: &Context) -> (Self, CancelHandle) {
        let own_ancestors = ContextNode::collect_ancestors(&self.node);
        let extra: Vec<Arc<ContextNode>> = ContextNode::collect_ancestors(&caller.node)
            .into_iter()
            .filter(|n| {
                !own_ancestors
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, n))
            })
            .collect();
        let node = ContextNode::new_child(&self.node, &extra);
        let handle = CancelHandle { node: node.clone() };
        (Self { node }, handle)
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

    pub fn track(&self) -> Result<WorkGuard, CancelCause> {
        self.node.for_each_tracked(|node| {
            node.active_work.fetch_add(1, Ordering::SeqCst);
        });
        let guard = WorkGuard {
            node: self.node.clone(),
        };
        if let Some(cause) = self.cause() {
            drop(guard);
            return Err(cause);
        }
        Ok(guard)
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
        tokio::select! {
            biased;
            cause = self.cancelled() => Err(cause),
            output = work => Ok(output),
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
            future: Box::pin(async move { ctx.run(work).await }.in_current_span()),
            _guard: guard,
        };
        Ok(tokio::spawn(tracked))
    }

    pub fn spawn_unaborted<F>(&self, work: F) -> Result<JoinHandle<F::Output>, CancelCause>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let guard = self.track()?;
        let tracked = TrackedFuture {
            future: Box::pin(work.in_current_span()),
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

                            loop {
                                let current_deadline = *deadline_rx.borrow();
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
                                    changed = deadline_rx.changed() => {
                                        if changed.is_err() {
                                            tokio::select! {
                                                biased;
                                                cause = escalate_ctx.cancelled() => break Some(cause),
                                                () = &mut work => break escalate_ctx.cause(),
                                            }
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

struct StreamSlot<T> {
    io: Option<T>,
    work: Option<WorkGuard>,
    closed: bool,
    cause: Option<CancelCause>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

/// Wraps an `AsyncRead + AsyncWrite` stream with a [`Context`] using `after_cancel`:
/// when the context cancels, the underlying stream is dropped immediately (even if
/// never polled again) and any waiting reader/writer is woken — with zero `unsafe`,
/// zero parked background tasks, no mutex held across inner polls, and strict
/// `io`-before-`work` drop ordering even if an inner poll panics.
pub struct ScopedStream<T: Send + 'static> {
    slot: Arc<Mutex<StreamSlot<T>>>,
    _cancel_guard: CancelGuard,
}

impl<T: Send + 'static> ScopedStream<T> {
    pub fn new(ctx: &Context, io: T) -> Result<Self, CancelCause> {
        let work = ctx.track()?;
        let slot = Arc::new(Mutex::new(StreamSlot {
            io: Some(io),
            work: Some(work),
            closed: false,
            cause: None,
            reader: None,
            writer: None,
        }));
        let weak = Arc::downgrade(&slot);
        let cancel_guard = ctx.after_cancel(move |cause| {
            let Some(slot) = weak.upgrade() else {
                return;
            };
            let (io, work, reader, writer) = {
                let mut guard = slot.lock();
                guard.closed = true;
                guard.cause.get_or_insert(cause);
                let io = guard.io.take();
                let work = if io.is_some() {
                    guard.work.take()
                } else {
                    None
                };
                (io, work, guard.reader.take(), guard.writer.take())
            };
            drop(io);
            drop(work);
            if let Some(waker) = reader {
                waker.wake();
            }
            if let Some(waker) = writer {
                waker.wake();
            }
        });
        Ok(Self {
            slot,
            _cancel_guard: cancel_guard,
        })
    }

    fn poll_checked_out<R>(
        &self,
        is_reader: bool,
        cx: &mut TaskContext<'_>,
        op: impl FnOnce(&mut T, &mut TaskContext<'_>) -> Poll<io::Result<R>>,
        on_closed: impl FnOnce(Option<&CancelCause>) -> io::Result<R>,
    ) -> Poll<io::Result<R>> {
        let io = {
            let mut guard = self.slot.lock();
            if guard.closed {
                return Poll::Ready(on_closed(guard.cause.as_ref()));
            }
            match guard.io.take() {
                Some(io) => io,
                None => {
                    if is_reader {
                        guard.reader = Some(cx.waker().clone());
                    } else {
                        guard.writer = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
            }
        };

        struct CheckedOut<'a, T> {
            io: Option<T>,
            slot: &'a Mutex<StreamSlot<T>>,
        }
        impl<T> Drop for CheckedOut<'_, T> {
            fn drop(&mut self) {
                if let Some(io) = self.io.take() {
                    drop(io);
                    let work = {
                        let mut guard = self.slot.lock();
                        guard.closed = true;
                        guard.work.take()
                    };
                    drop(work);
                }
            }
        }

        let mut checked = CheckedOut {
            io: Some(io),
            slot: &self.slot,
        };
        #[expect(clippy::expect_used, reason = "CheckedOut starts with Some(io)")]
        let poll = op(checked.io.as_mut().expect("checked-out io"), cx);
        let Some(io) = checked.io.take() else {
            return Poll::Ready(on_closed(None));
        };

        let (drop_io, drop_work, closed_result) = {
            let mut guard = self.slot.lock();
            if guard.closed {
                let res = if poll.is_pending() {
                    Some(on_closed(guard.cause.as_ref()))
                } else {
                    None
                };
                (Some(io), guard.work.take(), res)
            } else {
                guard.io = Some(io);
                if poll.is_pending() {
                    if is_reader {
                        guard.reader = Some(cx.waker().clone());
                    } else {
                        guard.writer = Some(cx.waker().clone());
                    }
                }
                (None, None, None)
            }
        };
        drop(drop_io);
        drop(drop_work);

        match closed_result {
            Some(res) => Poll::Ready(res),
            None => poll,
        }
    }
}

impl<T: Send + 'static> Drop for ScopedStream<T> {
    fn drop(&mut self) {
        let (io, work) = {
            let mut guard = self.slot.lock();
            guard.closed = true;
            (guard.io.take(), guard.work.take())
        };
        drop(io);
        drop(work);
    }
}

impl<T: AsyncRead + Unpin + Send + 'static> AsyncRead for ScopedStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_checked_out(
            true,
            cx,
            |io, cx| Pin::new(io).poll_read(cx, buf),
            |_| Ok(()),
        )
    }
}

impl<T: AsyncWrite + Unpin + Send + 'static> AsyncWrite for ScopedStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_checked_out(
            false,
            cx,
            |io, cx| Pin::new(io).poll_write(cx, buf),
            |cause| {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    cause.map_or_else(|| "stream closed".to_string(), ToString::to_string),
                ))
            },
        )
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_checked_out(
            false,
            cx,
            |io, cx| Pin::new(io).poll_write_vectored(cx, bufs),
            |cause| {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    cause.map_or_else(|| "stream closed".to_string(), ToString::to_string),
                ))
            },
        )
    }

    fn is_write_vectored(&self) -> bool {
        let guard = self.slot.lock();
        guard.io.as_ref().is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_checked_out(
            false,
            cx,
            |io, cx| Pin::new(io).poll_flush(cx),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_checked_out(
            false,
            cx,
            |io, cx| Pin::new(io).poll_shutdown(cx),
            |_| Err(io::ErrorKind::BrokenPipe.into()),
        )
    }
}

impl<T: crate::ProxyStream + 'static> crate::ProxyStream for ScopedStream<T> {
    fn poll_direct(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<bool>> {
        self.poll_checked_out(
            false,
            cx,
            |io, cx| Pin::new(io).poll_direct(cx),
            |_| Ok(false),
        )
    }

    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut crate::ChunkBuffer,
    ) -> Poll<io::Result<bytes::Bytes>> {
        self.poll_checked_out(
            true,
            cx,
            |io, cx| Pin::new(io).poll_read_chunk(cx, buffer),
            |_| Ok(bytes::Bytes::new()),
        )
    }

    fn poll_write_chunk(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &mut bytes::Bytes,
    ) -> Poll<io::Result<usize>> {
        self.poll_checked_out(
            false,
            cx,
            |io, cx| Pin::new(io).poll_write_chunk(cx, bytes),
            |cause| {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    cause.map_or_else(|| "stream closed".to_string(), ToString::to_string),
                ))
            },
        )
    }

    fn consume_chunk(self: Pin<&mut Self>, bytes: usize) {
        let mut guard = self.slot.lock();
        if let Some(io) = guard.io.as_mut() {
            Pin::new(io).consume_chunk(bytes);
        }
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
        assert_eq!(read_task.await.unwrap().unwrap(), 0);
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
        assert_eq!(self_cancel.read(&mut out).await.unwrap(), 0);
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
}
