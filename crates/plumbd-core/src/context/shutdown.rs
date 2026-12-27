use super::{CancelCause, CancelHandle, Context, WorkGuard};
use futures_util::FutureExt;
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

/// Result shared by all callers of a shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    Drained,
    Aborted,
}

/// A deadline can be tightened by later callers. Abort takes precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownRequest {
    Drain(Option<Instant>),
    Abort,
}

impl ShutdownRequest {
    pub fn drain(timeout: Option<Duration>) -> Self {
        Self::Drain(timeout.and_then(|duration| Instant::now().checked_add(duration)))
    }

    fn tighten(&mut self, request: Self) -> bool {
        match (*self, request) {
            (Self::Abort, _) | (_, Self::Drain(None)) => return false,
            (Self::Drain(Some(old)), Self::Drain(Some(new))) if old <= new => return false,
            _ => {}
        }
        *self = request;
        true
    }
}

/// A running service can observe shutdown before anyone requests it. Clones
/// share the earliest deadline, including after the requesting task exits.
#[derive(Clone, Default)]
pub struct ShutdownSignal(watch::Sender<Option<ShutdownRequest>>);

impl ShutdownSignal {
    pub fn request(&self, request: ShutdownRequest) {
        self.0.send_if_modified(|current| match current {
            Some(active) => active.tighten(request),
            None => {
                *current = Some(request);
                true
            }
        });
    }

    pub async fn requested(&self) {
        let _ = self.0.subscribe().wait_for(Option::is_some).await;
    }

    pub fn is_abort_requested(&self) -> bool {
        *self.0.borrow() == Some(ShutdownRequest::Abort)
    }

    /// Enforce the deadline in the task that owns the work. Run mandatory
    /// cleanup outside this boundary so an abort cannot interrupt it.
    pub async fn run<T>(&self, work: impl Future<Output = T>) -> Result<T, CancelCause> {
        let mut requests = self.0.subscribe();
        tokio::pin!(work);
        loop {
            let deadline = match *requests.borrow_and_update() {
                None => None,
                Some(ShutdownRequest::Drain(deadline)) => deadline,
                Some(ShutdownRequest::Abort) => return Err(CancelCause::Aborted),
            };
            tokio::select! {
                biased;
                _ = tokio::task::unconstrained(requests.changed()) => continue,
                result = &mut work => {
                    // A concurrent abort may have arrived during the final poll.
                    return if self.is_abort_requested() {
                        Err(CancelCause::Aborted)
                    } else {
                        Ok(result)
                    };
                }
                () = crate::util::sleep_until(deadline) => return Err(CancelCause::DeadlineExceeded),
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Status {
    Running,
    Finished(ShutdownOutcome),
    Panicked,
}

#[derive(Clone)]
struct Shutdown {
    signal: ShutdownSignal,
    status: watch::Receiver<Status>,
}

/// Run one shutdown driver at a time. Later requests join its result and can
/// shorten the drain or force an abort, even if the first waiter has gone.
/// If the runtime drops the driver, a surviving caller takes over with abort.
/// A panic during construction or execution is terminal for every caller.
#[derive(Default)]
pub struct ShutdownController {
    started: parking_lot::Mutex<Option<Shutdown>>,
}

impl ShutdownController {
    fn join(&self, request: ShutdownRequest) -> (Shutdown, Option<watch::Sender<Status>>) {
        let mut started = self.started.lock();
        let initial = match &*started {
            None => request,
            Some(driver)
                if driver.status.has_changed().is_err()
                    && matches!(*driver.status.borrow(), Status::Running) =>
            {
                ShutdownRequest::Abort
            }
            Some(driver) => return (driver.clone(), None),
        };
        let signal = ShutdownSignal(watch::Sender::new(Some(initial)));
        let (finish, status) = watch::channel(Status::Running);
        let driver = Shutdown { signal, status };
        *started = Some(driver.clone());
        (driver, Some(finish))
    }

    pub async fn run<F>(
        &self,
        request: ShutdownRequest,
        mut start: impl FnMut(ShutdownSignal) -> F,
    ) -> ShutdownOutcome
    where
        F: Future<Output = ShutdownOutcome> + Send + 'static,
    {
        loop {
            let (mut shutdown, launch) = self.join(request);
            if let Some(finish) = launch {
                let driver = catch_unwind(AssertUnwindSafe(|| start(shutdown.signal)))
                    .unwrap_or_else(|payload| {
                        finish.send_replace(Status::Panicked);
                        resume_unwind(payload)
                    });
                tokio::spawn(async move {
                    let result = AssertUnwindSafe(driver).catch_unwind().await;
                    finish.send_replace(result.map_or(Status::Panicked, Status::Finished));
                });
            } else {
                shutdown.signal.request(request);
            }
            if let Ok(result) = shutdown
                .status
                .wait_for(|s| !matches!(s, Status::Running))
                .await
            {
                match *result {
                    Status::Finished(outcome) => return outcome,
                    Status::Panicked => panic!("shutdown driver panicked"),
                    Status::Running => unreachable!(),
                }
            }
        }
    }
}

/// Drain closes admission and preserves accepted work. Abort also cancels
/// accepted work. Both wait for completion of the work and its cleanup.
#[derive(Clone)]
pub struct Graceful(Arc<Scope>);

struct Scope {
    admission: CancelHandle,
    work: CancelHandle,
    shutdown: ShutdownController,
}

impl Graceful {
    pub fn new(parent: &Context) -> Self {
        let (_, work) = parent.child();
        let (_, admission) = work.ctx().child();
        Self(Arc::new(Scope {
            admission,
            work,
            shutdown: ShutdownController::default(),
        }))
    }

    pub fn admission(&self) -> &Context {
        self.0.admission.ctx()
    }

    pub fn work(&self) -> &Context {
        self.0.work.ctx()
    }

    /// A snapshot for observation. Use [`Self::try_admit`] to start new work.
    pub fn is_admitting(&self) -> bool {
        !self.admission().is_cancelled()
    }

    /// Account for an operation before checking the admission boundary. Either
    /// drain sees the guard or this caller observes that admission has closed.
    pub fn try_admit(&self) -> Result<WorkGuard, CancelCause> {
        // Admission is a child of work, so one check covers both.
        let work = self.work().node.start_work();
        self.admission().check()?;
        Ok(work)
    }

    /// Stop new admission synchronously, including when the last owner drops.
    pub fn begin_drain(&self) {
        self.0.admission.cancel_with(CancelCause::Draining);
    }

    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        let request = ShutdownRequest::drain(timeout);
        self.begin_drain();
        self.0
            .shutdown
            .run(request, |drain| {
                let scope = self.clone();
                async move {
                    if let Err(cause) = drain.run(scope.work().wait()).await {
                        scope.0.work.cancel_with(cause);
                        scope.work().wait().await;
                    }
                    if scope.work().is_cancelled() {
                        ShutdownOutcome::Aborted
                    } else {
                        ShutdownOutcome::Drained
                    }
                }
            })
            .await
    }

    /// Revoke all work on the first poll. Only joining cleanup can suspend.
    pub async fn abort(&self) {
        self.0.work.cancel_with(CancelCause::Aborted);
        self.work().wait().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn deadlines_survive_busy_io() {
        async fn read_all() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut client, mut server) = tokio::io::duplex(8192);
            client.write_all(&[1; 8192]).await.unwrap();
            for _ in 0..8192 {
                assert_eq!(server.read_u8().await.unwrap(), 1);
            }
        }

        let ctx = Context::background();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut operation = std::pin::pin!(ctx.run_until(Some(deadline), read_all()));
        assert!(operation.as_mut().now_or_never().is_none());
        let activity = crate::Activity::default();
        let mut idle = std::pin::pin!(activity.until_idle(Duration::from_secs(1)));
        let mut timer = crate::util::DeadlineTimer::default();
        assert!(idle.as_mut().now_or_never().is_none());
        assert!(timer.wait(Some(deadline)).now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::select! {
            biased;
            () = read_all() => panic!("busy I/O starved the reuse timer"),
            () = timer.wait(Some(deadline)) => {}
        }
        tokio::select! {
            biased;
            () = read_all() => panic!("busy I/O starved idle expiry"),
            () = idle => {}
        }
        let request = ShutdownRequest::Drain(Some(deadline));
        let shutdown = ShutdownController::default();
        let outcome = shutdown
            .run(request, |drain| async move {
                match drain.run(read_all()).await {
                    Err(CancelCause::DeadlineExceeded) => ShutdownOutcome::Aborted,
                    Ok(()) => ShutdownOutcome::Drained,
                    Err(other) => panic!("unexpected cause: {other}"),
                }
            })
            .await;
        assert_eq!(
            (operation.await, outcome),
            (Ok(None), ShutdownOutcome::Aborted)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_service_keeps_its_deadline_across_shutdown_stages() {
        let signal = ShutdownSignal::default();
        let start = Instant::now();
        let mut running = std::pin::pin!(signal.run(signal.requested()));
        assert!(running.as_mut().now_or_never().is_none());

        signal.request(ShutdownRequest::drain(None));
        assert_eq!(running.await, Ok(()));
        signal.request(ShutdownRequest::drain(Some(Duration::from_secs(5))));
        tokio::time::advance(Duration::from_secs(2)).await;
        signal.request(ShutdownRequest::drain(None));
        assert_eq!(
            signal.run(std::future::pending::<()>()).await,
            Err(CancelCause::DeadlineExceeded)
        );
        assert_eq!(start.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn abort_during_the_final_poll_wins_even_if_the_work_returns_a_value() {
        let signal = ShutdownSignal::default();
        let result = signal
            .run(async {
                signal.request(ShutdownRequest::Abort);
                42
            })
            .await;
        assert_eq!(result, Err(CancelCause::Aborted));
        signal.request(ShutdownRequest::drain(None));
        assert!(signal.is_abort_requested());
    }

    #[tokio::test(start_paused = true)]
    async fn graceful_drain_waits_or_falls_back_to_abort() {
        let root = Context::background();

        let graceful = Graceful::new(&root);
        let guard = graceful.try_admit().unwrap();
        let mut drain = std::pin::pin!(graceful.drain(Some(Duration::from_secs(10))));
        assert!(drain.as_mut().now_or_never().is_none());
        assert!(!graceful.is_admitting());
        assert!(matches!(graceful.try_admit(), Err(CancelCause::Draining)));
        assert!(!graceful.work().is_cancelled());
        drop(guard);
        assert_eq!(drain.await, ShutdownOutcome::Drained);

        let graceful = Graceful::new(&root);
        let stalled = graceful.work().clone();
        let (released_tx, released_rx) = tokio::sync::oneshot::channel();
        graceful
            .work()
            .spawn_cooperative(async move {
                stalled.cancelled().await;
                let _ = released_tx.send(());
            })
            .unwrap();
        let outcome = graceful.drain(Some(Duration::from_secs(2))).await;
        assert_eq!(outcome, ShutdownOutcome::Aborted);
        released_rx.await.unwrap();
    }

    #[tokio::test]
    async fn abort_revokes_work_on_the_first_poll_even_if_the_waiter_leaves() {
        let scope = Graceful::new(&Context::background());
        let guard = scope.try_admit().unwrap();
        assert!(scope.abort().now_or_never().is_none());
        assert_eq!(scope.work().cause(), Some(CancelCause::Aborted));
        assert!(matches!(scope.try_admit(), Err(CancelCause::Aborted)));
        drop(guard);
        assert_eq!(scope.drain(None).await, ShutdownOutcome::Aborted);
    }

    #[tokio::test]
    async fn parent_cancellation_does_not_rewrite_a_completed_drain() {
        let (root, cancel) = Context::root();
        let graceful = Graceful::new(&root);
        assert_eq!(graceful.drain(None).await, ShutdownOutcome::Drained);
        cancel.cancel();
        assert_eq!(graceful.drain(None).await, ShutdownOutcome::Drained);
    }

    #[tokio::test]
    async fn parent_cancellation_during_drain_publishes_one_abort_outcome() {
        let (root, cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let work = graceful.work().track().unwrap();
        let mut drain = std::pin::pin!(graceful.drain(None));
        assert!(drain.as_mut().now_or_never().is_none());
        graceful.admission().cancelled().await;
        cancel.cancel_with(CancelCause::Aborted);
        drop(work);
        assert_eq!(drain.await, ShutdownOutcome::Aborted);
        assert_eq!(graceful.drain(None).await, ShutdownOutcome::Aborted);
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_waiters_can_tighten_but_never_extend_a_drain() {
        let root = Context::background();
        let graceful = Graceful::new(&root);
        let work = graceful.try_admit().unwrap();
        let start = Instant::now();
        for seconds in [10, 2, 20] {
            assert!(
                graceful
                    .drain(Some(Duration::from_secs(seconds)))
                    .now_or_never()
                    .is_none()
            );
        }
        assert_eq!(
            graceful.work().cancelled().await,
            CancelCause::DeadlineExceeded
        );
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        assert!(graceful.drain(None).now_or_never().is_none());
        drop(work);
        assert_eq!(graceful.drain(None).await, ShutdownOutcome::Aborted);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_controller_keeps_drain_deadline_after_drop() {
        let controller = Arc::new(ShutdownController::default());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (aborted_tx, aborted_rx) = tokio::sync::oneshot::channel();
        let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();

        let mut signals = Some((started_tx, aborted_tx, completed_tx));
        let runner = controller.clone();
        let task = tokio::spawn(async move {
            runner
                .run(
                    ShutdownRequest::drain(Some(Duration::from_secs(5))),
                    move |drain| {
                        let (started_tx, aborted_tx, completed_tx) = signals.take().unwrap();
                        async move {
                            let result = drain
                                .run(async move {
                                    let _ = started_tx.send(());
                                    std::future::pending::<()>().await;
                                })
                                .await;
                            let outcome = match result {
                                Err(cause) => {
                                    let _ = aborted_tx.send(cause);
                                    ShutdownOutcome::Aborted
                                }
                                Ok(()) => ShutdownOutcome::Drained,
                            };
                            let _ = completed_tx.send(outcome);
                            outcome
                        }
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

    #[tokio::test]
    async fn a_panicking_shutdown_is_never_replayed_by_another_waiter() {
        for panic_on_start in [true, false] {
            let controller = ShutdownController::default();
            let mut starts = 0;
            for _ in 0..2 {
                let join = controller.run(ShutdownRequest::Abort, |_| {
                    starts += 1;
                    assert!(!panic_on_start, "driver creation failed");
                    async { panic!("driver failed during shutdown") }
                });
                assert!(AssertUnwindSafe(join).catch_unwind().await.is_err());
            }
            assert_eq!(starts, 1);
        }
    }
}
