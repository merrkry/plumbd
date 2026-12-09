//! Platform-agnostic host shell wrapping [`Engine`] instances.
//!
//! Owns a long-lived [`PlatformHost`] across serial engine restarts, enforcing
//! ADR-0002's single-active-engine invariant even when callers cancel futures
//! or launcher callbacks panic during startup or teardown.

use parking_lot::Mutex;
use plumbd_core::{BoxFuture, CancelCause, CancelHandle, Context, PlatformHost, ShutdownOutcome};
use plumbd_engine::{Engine, EngineError, Policy};
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, time::Instant};

pub type Result<T> = std::result::Result<T, HostError>;

/// Optional teardown hook returned by [`PreparedLaunch::setup`].
///
/// Runs after entry points have drained (so already-accepted sessions still in
/// policy routing can finish) and before service resources (outbounds) are
/// drained (so policy-owned connections release outbounds cleanly). Returning
/// an error signals a fatal runtime failure instead of a clean drain.
///
/// The passed [`Context`] is cancelled with [`CancelCause::Aborted`] if the
/// shutdown deadline elapses while the hook is still running. Cooperative hooks
/// should observe that cancellation to escalate into immediate teardown and
/// finish awaiting background state (such as a policy driver or store drop)
/// before returning; if a hook still does not finish within the abort grace
/// window, [`HostRuntime`] aborts and joins the hook task before publishing
/// `Idle`.
pub type ShutdownHook = Box<dyn FnOnce(Context) -> BoxFuture<'static, Result<()>> + Send>;

/// One-shot setup callback paired with a freshly constructed [`Policy`].
///
/// `startup_ctx` is a **startup-only** cancellation context: it is cancelled
/// only if the caller drops `start()` before startup commits, never on `stop`
/// or `restart`. Long-lived tasks belonging to this engine generation must be
/// owned by resources on `engine` or stopped in the returned [`ShutdownHook`].
pub type SetupFn = Box<
    dyn FnOnce(Context, Arc<Engine>) -> BoxFuture<'static, Result<Option<ShutdownHook>>> + Send,
>;

/// Per-generation [`Policy`] and setup callback produced atomically by
/// [`EngineLauncher::prepare`].
pub struct PreparedLaunch {
    pub policy: Arc<dyn Policy>,
    pub setup: SetupFn,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum HostError {
    #[error("an engine instance is already running or transitioning")]
    AlreadyRunning,
    #[error("no engine instance is running")]
    NotRunning,
    #[error("startup failed: {0}")]
    Startup(String),
    #[error("shutdown failed: {0}")]
    Shutdown(String),
    #[error("engine error: {0}")]
    Engine(String),
}

impl From<EngineError> for HostError {
    fn from(error: EngineError) -> Self {
        Self::Engine(error.to_string())
    }
}

/// Factory invoked by [`HostRuntime`] to instantiate and configure one policy +
/// [`Engine`] pair. `HostRuntime` owns the [`Engine`] before `setup` begins so
/// a failed, panicked, or cancelled startup always aborts and releases partial
/// resources before the host returns to `Idle`.
///
/// Because [`Self::prepare`] pairs each generation's [`Policy`] with its own
/// one-shot [`SetupFn`] in a single call, the same `Arc<dyn EngineLauncher>` can
/// safely be shared across concurrent [`HostRuntime`] instances without mutable
/// handoff state.
pub trait EngineLauncher: Send + Sync + 'static {
    /// Construct a fresh [`Policy`] and its matching setup callback for one
    /// engine generation.
    fn prepare(&self) -> Result<PreparedLaunch>;
}

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub shutdown_timeout: Duration,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            shutdown_timeout: Duration::from_secs(30),
        }
    }
}

struct RunningEngine {
    engine: Arc<Engine>,
    shutdown_hook: Option<ShutdownHook>,
}

struct StartingOp {
    done: watch::Receiver<Option<Result<Arc<Engine>>>>,
}

struct StoppingOp {
    engine: Arc<Engine>,
    stop_cancel: CancelHandle,
    done: watch::Receiver<Option<Result<ShutdownOutcome>>>,
}

enum HostState {
    Idle,
    Starting(Arc<StartingOp>),
    Running(RunningEngine),
    Stopping(Arc<StoppingOp>),
}

/// Resets `HostState` back to `Idle` and publishes a fallback error if its
/// owning startup/teardown driver task exits unexpectedly.
struct TransitionGuard<T> {
    state: Arc<Mutex<HostState>>,
    done_tx: watch::Sender<Option<Result<T>>>,
    fallback: Option<HostError>,
}

impl<T> TransitionGuard<T> {
    fn complete(mut self, result: Result<T>) {
        self.fallback = None;
        self.done_tx.send_replace(Some(result));
    }
}

impl<T> Drop for TransitionGuard<T> {
    fn drop(&mut self) {
        if let Some(error) = self.fallback.take() {
            *self.state.lock() = HostState::Idle;
            self.done_tx.send_replace(Some(Err(error)));
        }
    }
}

/// Long-lived host shell managing serial engine start, restart, and stop cycles.
pub struct HostRuntime {
    config: HostConfig,
    platform: Arc<dyn PlatformHost>,
    state: Arc<Mutex<HostState>>,
}

impl HostRuntime {
    pub fn new(platform: Arc<dyn PlatformHost>, config: HostConfig) -> Self {
        Self {
            config,
            platform,
            state: Arc::new(Mutex::new(HostState::Idle)),
        }
    }

    /// Start an engine instance. Fails if an engine is already running, starting,
    /// or still stopping. If the caller drops this future mid-startup or a
    /// launcher callback panics, any partially initialized engine is aborted
    /// before the host returns to `Idle`.
    pub async fn start(&self, launcher: Arc<dyn EngineLauncher>) -> Result<Arc<Engine>> {
        let (start_ctx, start_cancel) = Context::root();
        let (done_tx, mut done_rx) = watch::channel(None);

        {
            let mut state = self.state.lock();
            if !matches!(*state, HostState::Idle) {
                return Err(HostError::AlreadyRunning);
            }
            *state = HostState::Starting(Arc::new(StartingOp {
                done: done_rx.clone(),
            }));
        }

        let state_ref = self.state.clone();
        let platform = self.platform.clone();
        let shutdown_timeout = self.config.shutdown_timeout;
        tokio::spawn(async move {
            let guard = TransitionGuard {
                state: state_ref.clone(),
                done_tx,
                fallback: Some(HostError::Startup("startup task panicked".into())),
            };

            // Isolate `prepare` in a spawned task so panics never wedge `HostState`.
            let prepared_join = tokio::spawn({
                let launcher = launcher.clone();
                async move { launcher.prepare() }
            })
            .await;

            let prepared = match prepared_join {
                Ok(Ok(prepared)) => prepared,
                Ok(Err(error)) => {
                    *state_ref.lock() = HostState::Idle;
                    guard.complete(Err(error));
                    return;
                }
                Err(join_err) => {
                    *state_ref.lock() = HostState::Idle;
                    guard.complete(Err(HostError::Startup(format!(
                        "prepare panicked: {join_err}"
                    ))));
                    return;
                }
            };

            let engine = Arc::new(Engine::new(prepared.policy, platform));

            // Isolate `setup` in a spawned task so panics are caught and `engine.abort()`
            // still runs before returning to `Idle`.
            let setup_ctx = start_ctx.clone();
            let setup_engine = engine.clone();
            let setup_fn = prepared.setup;
            let mut setup_task =
                tokio::spawn(async move { setup_fn(setup_ctx, setup_engine).await });

            let outcome: std::result::Result<
                Option<ShutdownHook>,
                (Option<ShutdownHook>, HostError),
            > = tokio::select! {
                biased;
                _ = start_ctx.cancelled() => {
                    // Let `setup` observe `startup_ctx` and complete its own cleanup
                    // (such as awaiting teardown of a policy driver and its subprocesses)
                    // within `shutdown_timeout`, falling back to `abort()` if it ignores
                    // cancellation.
                    let joined = match tokio::time::timeout(shutdown_timeout, &mut setup_task).await {
                        Ok(joined) => joined,
                        Err(_) => {
                            setup_task.abort();
                            setup_task.await
                        }
                    };
                    // If `setup` completed with a shutdown hook right before
                    // cancellation, preserve it so cancelled-startup cleanup still runs it.
                    let hook = match joined {
                        Ok(Ok(hook)) => hook,
                        _ => None,
                    };
                    Err((hook, HostError::Startup("startup cancelled".into())))
                }
                joined = &mut setup_task => match joined {
                    Ok(Ok(hook)) if !start_ctx.is_cancelled() => Ok(hook),
                    Ok(Ok(hook)) => Err((hook, HostError::Startup("startup cancelled".into()))),
                    Ok(Err(error)) => Err((None, error)),
                    Err(join_err) => Err((
                        None,
                        HostError::Startup(format!("setup panicked: {join_err}")),
                    )),
                },
            };

            match outcome {
                Ok(shutdown_hook) => {
                    let mut rejected_hook = None;
                    let committed = {
                        let mut state = state_ref.lock();
                        if !start_ctx.is_cancelled() && matches!(*state, HostState::Starting(_)) {
                            *state = HostState::Running(RunningEngine {
                                engine: engine.clone(),
                                shutdown_hook,
                            });
                            true
                        } else {
                            rejected_hook = shutdown_hook;
                            false
                        }
                    };
                    if committed {
                        guard.complete(Ok(engine));
                        return;
                    }
                    if let Some(hook) = rejected_hook {
                        let deadline = Instant::now().checked_add(shutdown_timeout);
                        let _ = run_shutdown_hook(
                            hook,
                            deadline,
                            hook_abort_grace(shutdown_timeout),
                            None,
                        )
                        .await;
                    }
                    engine.abort().await;
                    *state_ref.lock() = HostState::Idle;
                    guard.complete(Err(HostError::Startup("startup cancelled".into())));
                }
                Err((hook, error)) => {
                    if let Some(hook) = hook {
                        let deadline = Instant::now().checked_add(shutdown_timeout);
                        let _ = run_shutdown_hook(
                            hook,
                            deadline,
                            hook_abort_grace(shutdown_timeout),
                            None,
                        )
                        .await;
                    }
                    engine.abort().await;
                    *state_ref.lock() = HostState::Idle;
                    guard.complete(Err(error));
                }
            }
        });

        let cancel_on_drop = start_cancel.cancel_on_drop(CancelCause::Cancelled);
        let _ = done_rx.wait_for(Option::is_some).await;
        cancel_on_drop.disarm();
        done_rx
            .borrow()
            .clone()
            .unwrap_or_else(|| Err(HostError::Startup("startup task terminated".into())))
    }

    /// Serially drain and stop the current engine (if any), then start a fresh
    /// engine using the same long-lived [`PlatformHost`].
    pub async fn restart(
        &self,
        launcher: Arc<dyn EngineLauncher>,
    ) -> Result<(Option<ShutdownOutcome>, Arc<Engine>)> {
        let prev_outcome = match self.begin_or_join_stop(false) {
            Ok(Some(mut done_rx)) => {
                let _ = done_rx.wait_for(Option::is_some).await;
                let outcome = done_rx.borrow().clone().unwrap_or_else(|| {
                    Err(HostError::Shutdown("teardown task terminated".into()))
                })?;
                Some(outcome)
            }
            Ok(None) => None,
            Err(err) => return Err(err),
        };

        let engine = self.start(launcher).await?;
        Ok((prev_outcome, engine))
    }

    /// Gracefully stop the active engine instance. Teardown completes in the
    /// background even if the caller drops the returned future.
    pub async fn stop(&self) -> Result<ShutdownOutcome> {
        let Some(mut done_rx) = self.begin_or_join_stop(false)? else {
            return Err(HostError::NotRunning);
        };
        let _ = done_rx.wait_for(Option::is_some).await;
        done_rx
            .borrow()
            .clone()
            .unwrap_or_else(|| Err(HostError::Shutdown("teardown task terminated".into())))
    }

    /// Immediately abort the active engine instance, or escalate an in-flight
    /// [`Self::stop`] from graceful drain to immediate abort.
    pub async fn abort(&self) -> Result<ShutdownOutcome> {
        let Some(mut done_rx) = self.begin_or_join_stop(true)? else {
            return Err(HostError::NotRunning);
        };
        let _ = done_rx.wait_for(Option::is_some).await;
        done_rx
            .borrow()
            .clone()
            .unwrap_or_else(|| Err(HostError::Shutdown("teardown task terminated".into())))
    }

    /// Return the currently running (or stopping) engine without blocking across `.await`.
    pub fn active_engine(&self) -> Option<Arc<Engine>> {
        match &*self.state.lock() {
            HostState::Running(running) => Some(running.engine.clone()),
            HostState::Stopping(op) => Some(op.engine.clone()),
            HostState::Idle | HostState::Starting(_) => None,
        }
    }

    /// Evict pooled upstream connections and DNS caches on the currently running
    /// engine (if any) without disabling future pooling. Intended for platform
    /// network-change callbacks such as Android `ConnectivityManager`.
    pub fn reset_pools(&self) {
        let engine = match &*self.state.lock() {
            HostState::Running(running) => Some(running.engine.clone()),
            HostState::Idle | HostState::Starting(_) | HostState::Stopping(_) => None,
        };
        if let Some(engine) = engine {
            engine.reset_pools();
        }
    }

    /// Wait for any in-flight `Starting` or `Stopping` transition to settle.
    pub async fn wait_idle(&self) {
        loop {
            let next = {
                let state = self.state.lock();
                match &*state {
                    HostState::Idle | HostState::Running(_) => return,
                    HostState::Starting(op) => WaitTarget::Starting(op.done.clone()),
                    HostState::Stopping(op) => WaitTarget::Stopping(op.done.clone()),
                }
            };
            let settled = match next {
                WaitTarget::Starting(mut rx) => rx.wait_for(Option::is_some).await.is_ok(),
                WaitTarget::Stopping(mut rx) => rx.wait_for(Option::is_some).await.is_ok(),
            };
            if !settled {
                return;
            }
        }
    }

    fn begin_or_join_stop(
        &self,
        immediate_abort: bool,
    ) -> Result<Option<watch::Receiver<Option<Result<ShutdownOutcome>>>>> {
        let mut state = self.state.lock();
        match &*state {
            HostState::Idle => Ok(None),
            HostState::Starting(_) => Err(HostError::AlreadyRunning),
            HostState::Stopping(op) => {
                if immediate_abort {
                    op.stop_cancel.cancel_with(CancelCause::Aborted);
                }
                Ok(Some(op.done.clone()))
            }
            HostState::Running(_) => {
                let prev = std::mem::replace(&mut *state, HostState::Idle);
                let HostState::Running(mut running) = prev else {
                    unreachable!("checked Running state");
                };
                let (stop_ctx, stop_cancel) = Context::root();
                if immediate_abort {
                    stop_cancel.cancel_with(CancelCause::Aborted);
                }
                let (done_tx, done_rx) = watch::channel(None);
                let op = Arc::new(StoppingOp {
                    engine: running.engine.clone(),
                    stop_cancel,
                    done: done_rx.clone(),
                });
                *state = HostState::Stopping(op);
                drop(state);

                let state_ref = self.state.clone();
                let timeout = self.config.shutdown_timeout;
                tokio::spawn(async move {
                    let guard = TransitionGuard {
                        state: state_ref.clone(),
                        done_tx,
                        fallback: Some(HostError::Shutdown("teardown task panicked".into())),
                    };

                    let deadline = Instant::now().checked_add(timeout);
                    let remaining_now =
                        || deadline.map(|at| at.saturating_duration_since(Instant::now()));

                    // Step 1: drain entry points (stopping new admission while letting
                    // already-accepted sessions, including in-flight policy routes, finish).
                    let entry_points_drained = if stop_ctx.is_cancelled() {
                        false
                    } else {
                        tokio::select! {
                            biased;
                            _ = stop_ctx.cancelled() => false,
                            drained = running.engine.drain_entry_points(remaining_now()) => drained,
                        }
                    };

                    let result = if entry_points_drained && !stop_ctx.is_cancelled() {
                        // Step 2: stop policy/runtime state so policy-owned connections
                        // release service resources before Step 3 drains outbounds.
                        if let Some(hook) = running.shutdown_hook.take() {
                            match run_shutdown_hook(
                                hook,
                                deadline,
                                hook_abort_grace(timeout),
                                Some(&stop_ctx),
                            )
                            .await
                            {
                                HookOutcome::Completed(Ok(())) => {
                                    let remaining = remaining_now();
                                    if stop_ctx.is_cancelled()
                                        || remaining.is_some_and(|r| r.is_zero())
                                    {
                                        running.engine.abort().await;
                                        Ok(ShutdownOutcome::Aborted)
                                    } else {
                                        tokio::select! {
                                            biased;
                                            _ = stop_ctx.cancelled() => {
                                                running.engine.abort().await;
                                                Ok(ShutdownOutcome::Aborted)
                                            }
                                            outcome = running.engine.drain(remaining) => Ok(outcome),
                                        }
                                    }
                                }
                                HookOutcome::Completed(Err(err)) => {
                                    running.engine.abort().await;
                                    Err(err)
                                }
                                HookOutcome::Panicked(message) => {
                                    running.engine.abort().await;
                                    Err(HostError::Shutdown(message))
                                }
                                HookOutcome::TimedOut => {
                                    running.engine.abort().await;
                                    Ok(ShutdownOutcome::Aborted)
                                }
                            }
                        } else {
                            let remaining = remaining_now();
                            if stop_ctx.is_cancelled() || remaining.is_some_and(|r| r.is_zero()) {
                                running.engine.abort().await;
                                Ok(ShutdownOutcome::Aborted)
                            } else {
                                tokio::select! {
                                    biased;
                                    _ = stop_ctx.cancelled() => {
                                        running.engine.abort().await;
                                        Ok(ShutdownOutcome::Aborted)
                                    }
                                    outcome = running.engine.drain(remaining) => Ok(outcome),
                                }
                            }
                        }
                    } else {
                        // Entry-point drain timed out, an explicit abort escalated teardown,
                        // or the engine was already aborted (for example, after a fatal
                        // policy trap). Abort engine resources first, then run any shutdown
                        // hook so runtime state is torn down before `Idle` is published.
                        running.engine.abort().await;
                        if let Some(hook) = running.shutdown_hook.take() {
                            let hook_deadline = if stop_ctx.is_cancelled() {
                                Some(Instant::now())
                            } else {
                                remaining_now()
                                    .filter(|r| !r.is_zero())
                                    .or_else(|| Some(timeout.min(Duration::from_secs(5))))
                                    .and_then(|d| Instant::now().checked_add(d))
                            };
                            match run_shutdown_hook(
                                hook,
                                hook_deadline,
                                hook_abort_grace(timeout),
                                Some(&stop_ctx),
                            )
                            .await
                            {
                                HookOutcome::Completed(Ok(())) | HookOutcome::TimedOut => {
                                    Ok(ShutdownOutcome::Aborted)
                                }
                                HookOutcome::Completed(Err(err)) => Err(err),
                                HookOutcome::Panicked(message) => Err(HostError::Shutdown(message)),
                            }
                        } else {
                            Ok(ShutdownOutcome::Aborted)
                        }
                    };

                    *state_ref.lock() = HostState::Idle;
                    guard.complete(result);
                });

                Ok(Some(done_rx))
            }
        }
    }
}

enum WaitTarget {
    Starting(watch::Receiver<Option<Result<Arc<Engine>>>>),
    Stopping(watch::Receiver<Option<Result<ShutdownOutcome>>>),
}

enum HookOutcome {
    Completed(Result<()>),
    TimedOut,
    Panicked(String),
}

fn hook_abort_grace(shutdown_timeout: Duration) -> Duration {
    shutdown_timeout.clamp(Duration::from_millis(50), Duration::from_secs(5))
}

async fn run_shutdown_hook(
    hook: ShutdownHook,
    deadline: Option<Instant>,
    abort_grace: Duration,
    escalate: Option<&Context>,
) -> HookOutcome {
    let (hook_ctx, hook_cancel) = Context::root();
    // Invoke `hook(hook_ctx)` inside a spawned task so a panic while building or
    // polling the hook future is isolated.
    let mut hook_task = tokio::spawn(async move { hook(hook_ctx).await });
    let sleep_deadline = async {
        match deadline {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    };
    let escalate_fut = async {
        match escalate {
            Some(ctx) => {
                ctx.cancelled().await;
            }
            None => std::future::pending().await,
        }
    };

    tokio::select! {
        biased;
        joined = &mut hook_task => match joined {
            Ok(result) => HookOutcome::Completed(result),
            Err(join_err) => HookOutcome::Panicked(format!("shutdown hook failed: {join_err}")),
        },
        () = escalate_fut => {
            hook_cancel.cancel_with(CancelCause::Aborted);
            if tokio::time::timeout(abort_grace, &mut hook_task).await.is_err() {
                hook_task.abort();
                let _ = hook_task.await;
            }
            HookOutcome::TimedOut
        }
        () = sleep_deadline => {
            // Escalate cooperatively first so hooks that own background drivers
            // or stores can abort and join them cleanly before `Idle` is published.
            hook_cancel.cancel_with(CancelCause::Aborted);
            if tokio::time::timeout(abort_grace, &mut hook_task).await.is_err() {
                hook_task.abort();
                // Await the aborted hook task so its destructors finish before
                // teardown publishes `Idle` and allows another generation to start.
                let _ = hook_task.await;
            }
            HookOutcome::TimedOut
        }
    }
}
