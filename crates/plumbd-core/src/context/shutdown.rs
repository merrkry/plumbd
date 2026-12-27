use super::{CancelCause, CancelHandle, Context};
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, time::Instant};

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

#[cfg(test)]
mod tests {
    use super::*;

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
