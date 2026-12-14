//! Platform-agnostic host shell wrapping [`Engine`] instances.
//!
//! Owns a long-lived [`PlatformHost`] across serial engine restarts, enforcing
//! ADR-0002's single-active-engine invariant even when callers cancel futures
//! or launcher callbacks panic during startup or teardown.

use parking_lot::Mutex;
use plumbd_core::{BoxFuture, CancelCause, CancelHandle, Context, PlatformHost, ShutdownOutcome};
use plumbd_engine::{Engine, EngineError, EnginePhase};
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, time::Instant};

pub type Result<T> = std::result::Result<T, HostError>;

/// Teardown hook for host-managed native services.
///
/// On a graceful stop the host drains entry points before running this hook
/// and drains service resources afterwards. On abort or deadline expiry the
/// context is cancelled. The host gives the hook a bounded grace period to
/// finish cleanup before aborting and joining it.
pub type ShutdownHook = Box<dyn FnOnce(Context) -> BoxFuture<'static, Result<()>> + Send>;

/// Keep a launcher's resources alive until the host stops the engine.
pub fn hold_until_shutdown(resources: impl Send + 'static) -> Lifetime {
    Lifetime::Native(Box::new(move |_| {
        drop(resources);
        Box::pin(async { Ok(()) })
    }))
}

/// A native launcher delegates draining to the host. A program owns shutdown
/// ordering and must finish its cleanup before resolving `exit`.
pub enum Lifetime {
    Native(ShutdownHook),
    Program {
        shutdown: CancelHandle,
        abort: CancelHandle,
        exit: BoxFuture<'static, Result<ShutdownOutcome>>,
    },
}

pub type SetupFuture = BoxFuture<'static, Result<Lifetime>>;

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
    #[error("program failed: {0}")]
    Program(String),
    #[error("engine error: {0}")]
    Engine(String),
}

impl From<EngineError> for HostError {
    fn from(error: EngineError) -> Self {
        Self::Engine(error.to_string())
    }
}

/// Configure a fresh engine for each start. The host owns the engine before
/// setup begins and aborts partially created resources on failure or panic.
pub trait EngineLauncher: Send + Sync + 'static {
    /// Dropping `start()` before startup commits cancels `startup_ctx`.
    /// Track blocking startup work with [`Context::track`] so cancellation
    /// waits for it even if the setup future is aborted after the timeout.
    /// Resources on the engine or the returned [`Lifetime`] own any
    /// background tasks that must stop on shutdown or restart.
    fn setup(&self, startup_ctx: Context, engine: Arc<Engine>) -> SetupFuture;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    Run,
    Stop(Instant),
    Abort,
}

/// One generation. Clones retain its exit result across later starts.
#[derive(Clone)]
pub struct Instance {
    pub engine: Arc<Engine>,
    request: watch::Sender<Request>,
    exit: watch::Receiver<Option<Result<ShutdownOutcome>>>,
}

impl Instance {
    /// Wait for this generation's cleanup without initiating shutdown.
    pub async fn wait(&self) -> Result<ShutdownOutcome> {
        let mut exit = self.exit.clone();
        let _ = exit.wait_for(Option::is_some).await;
        exit.borrow()
            .clone()
            .unwrap_or_else(|| Err(HostError::Shutdown("supervisor exited".into())))
    }

    fn request(&self, abort: bool) {
        self.request.send_if_modified(|r| {
            if abort {
                *r = Request::Abort;
            } else if *r == Request::Run {
                *r = Request::Stop(Instant::now());
            } else {
                return false;
            }
            true
        });
    }

    pub async fn stop(&self) -> Result<ShutdownOutcome> {
        self.request(false);
        self.wait().await
    }

    pub async fn abort(&self) -> Result<ShutdownOutcome> {
        self.request(true);
        self.wait().await
    }
}

enum HostState {
    Idle,
    Starting(watch::Receiver<Option<Result<Instance>>>),
    Active(Instance),
}

/// Long-lived host shell managing serial engine start, restart, and stop cycles.
pub struct HostRuntime {
    config: HostConfig,
    platform: Arc<dyn PlatformHost>,
    state: Arc<Mutex<HostState>>,
}

impl Drop for HostRuntime {
    fn drop(&mut self) {
        if let Ok(instance) = self.current() {
            instance.request(true);
        }
    }
}

impl HostRuntime {
    pub fn new(platform: Arc<dyn PlatformHost>, config: HostConfig) -> Self {
        Self {
            config,
            platform,
            state: Arc::new(Mutex::new(HostState::Idle)),
        }
    }

    /// Start one generation. For programs this waits only for entry into the
    /// program. Observe individual services separately and await [`Instance::wait`]
    /// for errors during program execution.
    pub async fn start(&self, launcher: Arc<dyn EngineLauncher>) -> Result<Instance> {
        let (startup, cancel) = Context::root();
        let cancel = cancel.cancel_on_drop(CancelCause::Cancelled);
        let (started, mut result) = watch::channel(None);
        {
            let mut state = self.state.lock();
            if !matches!(*state, HostState::Idle) {
                return Err(HostError::AlreadyRunning);
            }
            *state = HostState::Starting(result.clone());
        }

        let engine = Arc::new(Engine::new(self.platform.clone()));
        let state = self.state.clone();
        let timeout = self.config.shutdown_timeout;
        tokio::spawn(async move {
            let setup = setup(launcher, startup.clone(), engine.clone(), timeout).await;
            let lifetime = match setup {
                Ok(lifetime) => lifetime,
                Err(err) => {
                    engine.abort().await;
                    if startup.is_cancelled() {
                        startup.wait().await;
                    }
                    *state.lock() = HostState::Idle;
                    started.send_replace(Some(Err(err)));
                    return;
                }
            };
            let (request, requests) = watch::channel(Request::Run);
            let (finish, exit) = watch::channel(None);
            let instance = Instance {
                engine: engine.clone(),
                request,
                exit,
            };
            // Cancellation can race with publishing the instance, before the
            // caller resumes to take ownership of its start result.
            let on_cancel = instance.clone();
            let _guard = startup.after_cancel(move |_| on_cancel.request(true));
            let cancelled = {
                let mut state = state.lock();
                if startup.is_cancelled() {
                    true
                } else {
                    *state = HostState::Active(instance.clone());
                    started.send_replace(Some(Ok(instance.clone())));
                    false
                }
            };
            // Isolate launcher code so a panic still runs engine cleanup.
            let joined = tokio::spawn(supervise(engine.clone(), lifetime, requests, timeout)).await;
            let outcome = match joined {
                Ok(result) => result,
                Err(err) => Err(HostError::Shutdown(format!("supervisor failed: {err}"))),
            };
            if engine.phase() != EnginePhase::Stopped {
                engine.abort().await;
            }
            let mut state = state.lock();
            *state = HostState::Idle;
            finish.send_replace(Some(outcome));
            if cancelled {
                started.send_replace(Some(Err(HostError::Startup("startup cancelled".into()))));
            }
        });
        let _ = result.wait_for(Option::is_some).await;
        cancel.disarm();
        result
            .borrow()
            .clone()
            .unwrap_or_else(|| Err(HostError::Startup("startup task exited".into())))
    }

    pub async fn restart(
        &self,
        launcher: Arc<dyn EngineLauncher>,
    ) -> Result<(Option<ShutdownOutcome>, Instance)> {
        let outcome = match self.current() {
            Ok(instance) => Some(instance.stop().await?),
            Err(HostError::NotRunning) => None,
            Err(e) => return Err(e),
        };
        Ok((outcome, self.start(launcher).await?))
    }

    fn current(&self) -> Result<Instance> {
        match &*self.state.lock() {
            HostState::Idle => Err(HostError::NotRunning),
            HostState::Starting(_) => Err(HostError::AlreadyRunning),
            HostState::Active(instance) => Ok(instance.clone()),
        }
    }

    pub async fn stop(&self) -> Result<ShutdownOutcome> {
        self.current()?.stop().await
    }

    pub async fn abort(&self) -> Result<ShutdownOutcome> {
        self.current()?.abort().await
    }

    pub fn active_engine(&self) -> Option<Arc<Engine>> {
        self.current().ok().map(|instance| instance.engine)
    }

    pub fn reset_pools(&self) {
        if let Ok(instance) = self.current()
            && *instance.request.borrow() == Request::Run
        {
            instance.engine.reset_pools();
        }
    }

    /// Wait for an in-flight start or shutdown transition to settle.
    pub async fn wait_idle(&self) {
        let mut start = match &*self.state.lock() {
            HostState::Starting(rx) => Some(rx.clone()),
            _ => None,
        };
        if let Some(rx) = &mut start {
            let _ = rx.wait_for(Option::is_some).await;
        }
        if let Ok(instance) = self.current()
            && *instance.request.borrow() != Request::Run
        {
            let _ = instance.wait().await;
        }
    }
}

async fn setup(
    launcher: Arc<dyn EngineLauncher>,
    ctx: Context,
    engine: Arc<Engine>,
    timeout: Duration,
) -> Result<Lifetime> {
    let setup_ctx = ctx.clone();
    let mut task = tokio::spawn(async move { launcher.setup(setup_ctx, engine).await });
    let joined = tokio::select! {
        result = &mut task => result,
        _ = ctx.cancelled() => {
            match tokio::time::timeout(timeout, &mut task).await {
                Ok(result) => result,
                Err(_) => {
                    task.abort();
                    task.await
                }
            }
        }
    };
    joined.map_err(|e| HostError::Startup(format!("launcher failed: {e}")))?
}

async fn supervise(
    engine: Arc<Engine>,
    lifetime: Lifetime,
    mut requests: watch::Receiver<Request>,
    timeout: Duration,
) -> Result<ShutdownOutcome> {
    let mut phase = engine.phase_subscribe();
    let (shutdown, abort, mut exit) = match lifetime {
        Lifetime::Program {
            shutdown,
            abort,
            exit,
        } => (shutdown, abort, exit),
        Lifetime::Native(hook) => {
            let (stop, shutdown) = Context::root();
            let (ctx, abort) = Context::root();
            let exit: BoxFuture<'static, Result<ShutdownOutcome>> = Box::pin(async move {
                tokio::select! {
                    _ = stop.cancelled() => (),
                    _ = ctx.cancelled() => (),
                }
                shutdown_native(&engine, hook, &ctx, hook_abort_grace(timeout)).await
            });
            (shutdown, abort, exit)
        }
    };
    let request = tokio::select! {
        result = &mut exit => return result,
        request = requests.wait_for(|r| *r != Request::Run) => request.map(|r| *r).unwrap_or(Request::Abort),
        _ = phase.wait_for(|p| *p == EnginePhase::Stopped) => Request::Abort,
    };
    if let Request::Stop(at) = request {
        shutdown.cancel_with(CancelCause::Draining);
        tokio::select! {
            biased;
            result = &mut exit => return result,
            _ = requests.wait_for(|r| *r == Request::Abort) => (),
            () = deadline(at.checked_add(timeout)) => (),
        }
    }
    abort.cancel_with(CancelCause::Aborted);
    exit.await
}

async fn deadline(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn shutdown_native(
    engine: &Engine,
    hook: ShutdownHook,
    ctx: &Context,
    grace: Duration,
) -> Result<ShutdownOutcome> {
    let drained = ctx
        .run(engine.drain_entry_points(None))
        .await
        .unwrap_or(false);
    if !drained {
        engine.abort().await;
    }
    let hook_ctx = ctx.clone();
    let mut task = tokio::spawn(async move { hook(hook_ctx).await });
    tokio::select! {
        result = &mut task => result.map_err(|err| HostError::Shutdown(format!("shutdown hook failed: {err}")))??,
        _ = ctx.cancelled() => {
            if tokio::time::timeout(grace, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
            return Ok(ShutdownOutcome::Aborted)
        }
    }
    if !drained {
        return Ok(ShutdownOutcome::Aborted);
    }
    Ok(ctx
        .run(engine.drain(None))
        .await
        .unwrap_or(ShutdownOutcome::Aborted))
}

fn hook_abort_grace(shutdown_timeout: Duration) -> Duration {
    shutdown_timeout.clamp(Duration::from_millis(50), Duration::from_secs(5))
}
