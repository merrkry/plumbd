mod bindings;
mod host_engine;
mod host_process;
mod http_transport;

use crate::{
    bindings::{PolicyBindings, route_decision_from_wit, session_info_to_wit, types},
    http_transport::PlumbdHttpHooks,
};
use parking_lot::{Mutex, RwLock};
use plumbd_core::{BoxFuture, CancelCause, Context};
use plumbd_engine::{
    Engine, EngineError, Forward, OutboundTarget, Outcome, SessionId, SessionInfo, SniffConfig,
    SniffInfo, TcpHandler, TcpSession, UdpHandler, UdpSession,
};
#[cfg(feature = "host")]
use plumbd_host::{EngineLauncher, HostError, SetupFuture, ShutdownHook};
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Condvar, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use wasmtime::{
    Config, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline,
    component::{Component, HasSelf, Linker, ResourceTable},
};
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);
const DEFAULT_MAX_IN_FLIGHT_ROUTES: usize = 4096;
const DEFAULT_MAX_MEMORY_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_MAX_TABLE_ELEMENTS: usize = 100_000;
const DEFAULT_MAX_MEMORIES: usize = 16;
const DEFAULT_MAX_TABLES: usize = 32;
const DEFAULT_MAX_INSTANCES: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("failed to load policy source: {0}")]
    Io(#[from] std::io::Error),
    #[error("wasmtime error: {0}")]
    Wasmtime(String),
    #[error("compiler backend unavailable: {0}")]
    BackendUnavailable(&'static str),
    #[error("policy startup failed: {0}")]
    Startup(String),
    #[error("policy shutdown failed: {0}")]
    Shutdown(String),
}

pub type Result<T> = std::result::Result<T, PolicyError>;

/// Compilation backend used by [`PolicyRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompilerBackend {
    /// Select Cranelift when enabled, otherwise Pulley bytecode interpretation.
    #[default]
    Auto,
    /// Native JIT compilation via Cranelift (requires `cranelift` feature).
    Cranelift,
    /// Portable Pulley bytecode execution (requires `pulley` feature; suitable for Android).
    Pulley,
}

#[derive(Debug, Clone)]
pub struct PolicyRuntimeConfig {
    pub backend: CompilerBackend,
    /// Default subprocess permission for policy instances launched from this runtime.
    pub allow_subprocess: bool,
}

impl Default for PolicyRuntimeConfig {
    fn default() -> Self {
        Self {
            backend: CompilerBackend::Auto,
            allow_subprocess: cfg!(all(
                feature = "process",
                any(all(unix, not(target_os = "android")), windows)
            )),
        }
    }
}

/// Precompiled Wasmtime component bytes produced by [`PolicyRuntime::precompile`]
/// for a matching target and Wasmtime configuration.
#[derive(Clone)]
pub struct PrecompiledComponent {
    bytes: Vec<u8>,
}

impl PrecompiledComponent {
    /// Wrap precompiled bytes created by [`PolicyRuntime::precompile`].
    ///
    /// # Safety
    ///
    /// The bytes must be a valid, trusted Wasmtime precompiled component
    /// matching the target runtime configuration. Wasmtime's deserialization
    /// executes embedded code without re-validating WebAssembly safety.
    pub unsafe fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Input artifact for launching a WASI 0.3 policy component.
#[derive(Clone)]
pub enum PolicySource {
    /// Raw WebAssembly component bytes (`.wasm`).
    Bytes(Vec<u8>),
    /// Precompiled Wasmtime component artifact (`.cwasm`).
    Precompiled(PrecompiledComponent),
    /// Path to a `.wasm` component on disk.
    File(PathBuf),
}

/// Filesystem access mode for a host directory preopened into a WASI policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirPerms {
    #[default]
    ReadOnly,
    ReadWrite,
}

/// Host directory mapping exposed to a WASI policy instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreopenedDir {
    pub host_path: PathBuf,
    pub guest_path: String,
    pub perms: DirPerms,
}

impl PreopenedDir {
    pub fn read_only(host_path: impl Into<PathBuf>, guest_path: impl Into<String>) -> Self {
        Self {
            host_path: host_path.into(),
            guest_path: guest_path.into(),
            perms: DirPerms::ReadOnly,
        }
    }

    pub fn read_write(host_path: impl Into<PathBuf>, guest_path: impl Into<String>) -> Self {
        Self {
            host_path: host_path.into(),
            guest_path: guest_path.into(),
            perms: DirPerms::ReadWrite,
        }
    }
}

/// Per-instance WASI environment, capability, and resource limit settings for a
/// policy launch.
#[derive(Debug, Clone)]
pub struct PolicyInstanceConfig {
    pub env: Vec<(String, String)>,
    pub args: Vec<String>,
    pub inherit_stdio: bool,
    pub preopened_dirs: Vec<PreopenedDir>,
    /// Override runtime-level subprocess allowance when `Some`.
    pub allow_subprocess: Option<bool>,
    /// Maximum number of queued + in-flight guest `handler.route` calls.
    pub max_in_flight_routes: usize,
    /// Upper bound on each linear WebAssembly memory instance, in bytes.
    pub max_memory_bytes: usize,
    /// Upper bound on elements in each WebAssembly table instance.
    pub max_table_elements: usize,
    /// Maximum number of linear WebAssembly memory instances in the store.
    pub max_memories: usize,
    /// Maximum number of WebAssembly table instances in the store.
    pub max_tables: usize,
    /// Maximum number of core WebAssembly module instances in the store.
    pub max_instances: usize,
}

impl Default for PolicyInstanceConfig {
    fn default() -> Self {
        Self {
            env: Vec::new(),
            args: Vec::new(),
            inherit_stdio: false,
            preopened_dirs: Vec::new(),
            allow_subprocess: None,
            max_in_flight_routes: DEFAULT_MAX_IN_FLIGHT_ROUTES,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_memories: DEFAULT_MAX_MEMORIES,
            max_tables: DEFAULT_MAX_TABLES,
            max_instances: DEFAULT_MAX_INSTANCES,
        }
    }
}

struct TickerShared {
    active_polls: AtomicUsize,
    sleeping: AtomicBool,
    stopped: std::sync::Mutex<bool>,
    cvar: Condvar,
}

/// Background OS thread that advances the Wasmtime epoch clock only while at
/// least one guest future poll is actively executing, sleeping on a condvar
/// with zero timer wakeups whenever all loaded policy stores are idle.
struct EpochTicker {
    shared: Arc<TickerShared>,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct EpochPollGuard<'a> {
    shared: &'a TickerShared,
}

impl Drop for EpochPollGuard<'_> {
    fn drop(&mut self) {
        let prev = self.shared.active_polls.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0, "EpochPollGuard underflow");
    }
}

/// Activates [`EpochTicker`] strictly around each [`Future::poll`] of a
/// Wasmtime store future so idle loaded policies cause zero background ticks,
/// while a CPU-bound guest loop keeps `active_polls > 0` and gets interrupted.
struct EpochTrackedFuture<F> {
    ticker: Arc<EpochTicker>,
    future: F,
}

impl<F: Future> Future for EpochTrackedFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        // SAFETY: `future` is structurally pinned: `EpochTrackedFuture` never moves
        // `future` after pinning and implements no custom `Drop`.
        let (ticker, future) = unsafe {
            let this = self.get_unchecked_mut();
            (&this.ticker, Pin::new_unchecked(&mut this.future))
        };
        let _guard = ticker.enter_poll();
        future.poll(cx)
    }
}

impl EpochTicker {
    fn start(engine: &Arc<wasmtime::Engine>) -> Result<Self> {
        let weak_engine = Arc::downgrade(engine);
        let shared = Arc::new(TickerShared {
            active_polls: AtomicUsize::new(0),
            sleeping: AtomicBool::new(false),
            stopped: std::sync::Mutex::new(false),
            cvar: Condvar::new(),
        });
        let shared_thread = shared.clone();

        let thread = std::thread::Builder::new()
            .name("plumbd-wasm-epoch".into())
            .spawn(move || {
                let mut stopped = match shared_thread.stopped.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                while !*stopped {
                    if shared_thread.active_polls.load(Ordering::SeqCst) == 0 {
                        shared_thread.sleeping.store(true, Ordering::SeqCst);
                        // Re-check after publishing `sleeping = true` while holding
                        // `stopped` so an `enter_poll` transition cannot miss a wakeup.
                        if shared_thread.active_polls.load(Ordering::SeqCst) == 0 {
                            stopped = match shared_thread.cvar.wait(stopped) {
                                Ok(guard) => guard,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                            shared_thread.sleeping.store(false, Ordering::SeqCst);
                            continue;
                        }
                        shared_thread.sleeping.store(false, Ordering::SeqCst);
                    }
                    let (next, _) = match shared_thread
                        .cvar
                        .wait_timeout(stopped, EPOCH_TICK_INTERVAL)
                    {
                        Ok(res) => res,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    stopped = next;
                    if *stopped {
                        break;
                    }
                    if shared_thread.active_polls.load(Ordering::SeqCst) == 0 {
                        continue;
                    }
                    let Some(engine) = weak_engine.upgrade() else {
                        break;
                    };
                    engine.increment_epoch();
                }
            })
            .map_err(PolicyError::Io)?;

        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    fn enter_poll(&self) -> EpochPollGuard<'_> {
        let prev = self.shared.active_polls.fetch_add(1, Ordering::SeqCst);
        if prev == 0 && self.shared.sleeping.load(Ordering::SeqCst) {
            let _guard = match self.shared.stopped.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            self.shared.cvar.notify_one();
        }
        EpochPollGuard {
            shared: &self.shared,
        }
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        if let Ok(mut stopped) = self.shared.stopped.lock() {
            *stopped = true;
            self.shared.cvar.notify_all();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Reusable Wasmtime runtime hosting one or more WASI 0.3 policy instances.
///
/// Works on both `current_thread` and `multi_thread` Tokio runtimes and
/// requires no host filesystem access unless explicitly configured per instance.
#[derive(Clone)]
pub struct PolicyRuntime {
    wasm_engine: Arc<wasmtime::Engine>,
    epoch_ticker: Arc<EpochTicker>,
    config: PolicyRuntimeConfig,
}

impl PolicyRuntime {
    pub fn new(config: PolicyRuntimeConfig) -> Result<Self> {
        let mut wt = Config::new();
        wt.wasm_component_model(true);
        wt.wasm_component_model_async(true);
        wt.epoch_interruption(true);

        match config.backend {
            CompilerBackend::Auto => {
                #[cfg(all(not(feature = "cranelift"), feature = "pulley"))]
                {
                    wt.target(pulley_target_name())
                        .map_err(|err| PolicyError::Wasmtime(err.to_string()))?;
                }
                #[cfg(all(not(feature = "cranelift"), not(feature = "pulley")))]
                {
                    return Err(PolicyError::BackendUnavailable(
                        "enable either the `cranelift` or `pulley` feature",
                    ));
                }
            }
            CompilerBackend::Cranelift => {
                #[cfg(not(feature = "cranelift"))]
                {
                    return Err(PolicyError::BackendUnavailable(
                        "cranelift feature is not enabled",
                    ));
                }
            }
            CompilerBackend::Pulley => {
                #[cfg(feature = "pulley")]
                {
                    wt.target(pulley_target_name())
                        .map_err(|err| PolicyError::Wasmtime(err.to_string()))?;
                }
                #[cfg(not(feature = "pulley"))]
                {
                    return Err(PolicyError::BackendUnavailable(
                        "pulley feature is not enabled",
                    ));
                }
            }
        }

        let wasm_engine = Arc::new(
            wasmtime::Engine::new(&wt).map_err(|err| PolicyError::Wasmtime(err.to_string()))?,
        );
        let epoch_ticker = Arc::new(EpochTicker::start(&wasm_engine)?);
        Ok(Self {
            wasm_engine,
            epoch_ticker,
            config,
        })
    }

    /// Precompile a WASI 0.3 `.wasm` component for this runtime's target backend.
    /// Requires the `cranelift` feature (including when targeting `CompilerBackend::Pulley`).
    pub fn precompile(&self, wasm_bytes: &[u8]) -> Result<PrecompiledComponent> {
        #[cfg(feature = "cranelift")]
        {
            let bytes = self
                .wasm_engine
                .precompile_component(wasm_bytes)
                .map_err(|err| PolicyError::Wasmtime(err.to_string()))?;
            Ok(PrecompiledComponent { bytes })
        }
        #[cfg(not(feature = "cranelift"))]
        {
            let _ = wasm_bytes;
            Err(PolicyError::BackendUnavailable(
                "precompiling .wasm requires the `cranelift` feature",
            ))
        }
    }

    /// Prepare a host-independent WASI 0.3 policy generation without requiring
    /// `plumbd-host`. Construct an [`Engine`],
    /// then call [`PreparedPolicy::start`] to compile, instantiate, and run
    /// `handler.init`.
    pub fn prepare_policy(
        &self,
        source: PolicySource,
        instance: PolicyInstanceConfig,
    ) -> PreparedPolicy {
        let max_in_flight = instance.max_in_flight_routes.max(1);
        let (tx, route_rx) = mpsc::unbounded_channel();
        let permits = Arc::new(Semaphore::new(max_in_flight));
        PreparedPolicy {
            policy: Arc::new(WasiPolicy {
                tx,
                permits,
                sniffers: Mutex::default(),
            }),
            runtime: self.clone(),
            source,
            instance,
            route_rx,
        }
    }

    /// Create an [`EngineLauncher`] that instantiates `source` inside `HostRuntime`.
    #[cfg(feature = "host")]
    pub fn launcher(
        &self,
        source: PolicySource,
        instance: PolicyInstanceConfig,
    ) -> Arc<WasiPolicyLauncher> {
        Arc::new(WasiPolicyLauncher {
            runtime: self.clone(),
            source,
            instance,
        })
    }

    fn load_component(&self, source: &PolicySource) -> Result<Component> {
        match source {
            PolicySource::Bytes(bytes) => {
                #[cfg(feature = "cranelift")]
                {
                    Component::new(&self.wasm_engine, bytes)
                        .map_err(|err| PolicyError::Wasmtime(err.to_string()))
                }
                #[cfg(not(feature = "cranelift"))]
                {
                    let _ = bytes;
                    Err(PolicyError::BackendUnavailable(
                        "compiling raw .wasm requires the `cranelift` feature; pass PolicySource::Precompiled",
                    ))
                }
            }
            PolicySource::File(path) => load_component_from_file(&self.wasm_engine, path),
            PolicySource::Precompiled(precompiled) => {
                // SAFETY: `PrecompiledComponent` enforces at construction that
                // bytes came from a trusted `PolicyRuntime::precompile` call.
                unsafe { Component::deserialize(&self.wasm_engine, &precompiled.bytes) }
                    .map_err(|err| PolicyError::Wasmtime(err.to_string()))
            }
        }
    }
}

#[cfg(feature = "pulley")]
fn pulley_target_name() -> &'static str {
    if cfg!(target_pointer_width = "64") {
        "pulley64"
    } else {
        "pulley32"
    }
}

fn load_component_from_file(engine: &wasmtime::Engine, path: &Path) -> Result<Component> {
    #[cfg(feature = "cranelift")]
    {
        let bytes = std::fs::read(path)?;
        Component::new(engine, &bytes).map_err(|err| PolicyError::Wasmtime(err.to_string()))
    }
    #[cfg(not(feature = "cranelift"))]
    {
        let _ = (engine, path);
        Err(PolicyError::BackendUnavailable(
            "compiling raw .wasm files requires the `cranelift` feature; pass PolicySource::Precompiled",
        ))
    }
}

/// Host-independent handle to a running WASI 0.3 policy driver.
///
/// Call [`Self::stop`] after draining engine entry points and before draining
/// service resources (outbounds/resolvers) so policy-owned connections release
/// outbounds cleanly.
pub struct PolicySession {
    store_terminating: Arc<AtomicBool>,
    driver_cancel: plumbd_core::CancelHandle,
    wasm_engine: Arc<wasmtime::Engine>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    driver_handle: tokio::task::JoinHandle<()>,
    fatal_error: Arc<Mutex<Option<String>>>,
}

impl PolicySession {
    /// Stop the WASI policy driver and wait for store teardown and background
    /// tasks (such as subprocess reapers) to finish. If `ctx` is cancelled while
    /// waiting, teardown escalates immediately to abort.
    pub async fn stop(mut self, ctx: Context) -> Result<()> {
        self.store_terminating.store(true, Ordering::Release);
        self.driver_cancel.cancel_with(CancelCause::Draining);
        self.wasm_engine.increment_epoch();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        tokio::select! {
            biased;
            _ = &mut self.driver_handle => {}
            _ = ctx.cancelled() => {
                self.driver_cancel.cancel_with(CancelCause::Aborted);
                self.wasm_engine.increment_epoch();
                let _ = self.driver_handle.await;
            }
        }
        if let Some(err) = self.fatal_error.lock().clone() {
            return Err(PolicyError::Shutdown(err));
        }
        Ok(())
    }
}

/// Prepared WASI 0.3 policy generation pairing a routing handle
/// with its unstarted driver state.
pub struct PreparedPolicy {
    policy: Arc<WasiPolicy>,
    runtime: PolicyRuntime,
    source: PolicySource,
    instance: PolicyInstanceConfig,
    route_rx: mpsc::UnboundedReceiver<RouteRequest>,
}

impl PreparedPolicy {
    /// Compile/deserialize the policy component, instantiate its WASI 0.3 store,
    /// run `handler.init`, and return the running [`PolicySession`].
    pub async fn start(self, startup_ctx: Context, engine: Arc<Engine>) -> Result<PolicySession> {
        let Self {
            runtime,
            source,
            instance,
            route_rx,
            policy,
        } = self;

        let runtime_for_compile = runtime.clone();
        let source_for_compile = source.clone();
        let component = startup_ctx
            .run(tokio::task::spawn_blocking(move || {
                runtime_for_compile.load_component(&source_for_compile)
            }))
            .await
            .map_err(|_| PolicyError::Startup("startup cancelled during compilation".into()))?
            .map_err(|err| PolicyError::Startup(format!("compile task failed: {err}")))??;

        let mut linker = Linker::<PolicyState>::new(&runtime.wasm_engine);
        // Link standard WASI 0.3 interfaces excluding raw `wasi:sockets` so
        // policy networking cannot bypass Plumbd's outbounds.
        wasmtime_wasi::p3::cli::add_to_linker(&mut linker)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        wasmtime_wasi::p3::clocks::add_to_linker(&mut linker)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        wasmtime_wasi::p3::filesystem::add_to_linker(&mut linker)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        wasmtime_wasi::p3::random::add_to_linker(&mut linker)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        wasmtime_wasi_http::p3::add_to_linker(&mut linker)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        bindings::wit_engine::add_to_linker::<_, HasSelf<PolicyState>>(&mut linker, |s| s)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        bindings::wit_process::add_to_linker::<_, HasSelf<PolicyState>>(&mut linker, |s| s)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;

        let mut wasi_builder = WasiCtx::builder();
        if instance.inherit_stdio {
            wasi_builder.inherit_stdio();
        }
        if !instance.args.is_empty() {
            wasi_builder.args(&instance.args);
        }
        if !instance.env.is_empty() {
            wasi_builder.envs(&instance.env);
        }
        for dir in &instance.preopened_dirs {
            let perms = match dir.perms {
                DirPerms::ReadOnly => FsPerms::ReadOnly,
                DirPerms::ReadWrite => FsPerms::ReadWrite,
            };
            wasi_builder
                .preopened_dir(&dir.host_path, &dir.guest_path, perms)
                .map_err(|err| {
                    PolicyError::Startup(format!(
                        "failed to preopen '{}': {err}",
                        dir.host_path.display()
                    ))
                })?;
        }

        let (driver_ctx, driver_cancel) = Context::root();
        let default_http_outbound = Arc::new(RwLock::new(None));
        let allow_subprocess = instance
            .allow_subprocess
            .unwrap_or(runtime.config.allow_subprocess);

        let limits = StoreLimitsBuilder::new()
            .memory_size(instance.max_memory_bytes)
            .table_elements(instance.max_table_elements)
            .memories(instance.max_memories)
            .tables(instance.max_tables)
            .instances(instance.max_instances)
            .build();

        let state = PolicyState {
            policy,
            wasi: wasi_builder.build(),
            http_ctx: WasiHttpCtx::new(),
            http_hooks: PlumbdHttpHooks {
                engine: Arc::downgrade(&engine),
                driver_ctx: driver_ctx.clone(),
                default_outbound: default_http_outbound.clone(),
            },
            table: ResourceTable::new(),
            engine: Arc::downgrade(&engine),
            driver_ctx: driver_ctx.clone(),
            default_http_outbound,
            allow_subprocess,
            limits,
        };

        let store_terminating = Arc::new(AtomicBool::new(false));
        let mut store = Store::new(&runtime.wasm_engine, state);
        store.limiter(|state| &mut state.limits);
        store.set_epoch_deadline(1);
        {
            let terminating = store_terminating.clone();
            store.epoch_deadline_callback(move |_| {
                if terminating.load(Ordering::Acquire) {
                    Ok(UpdateDeadline::Interrupt)
                } else {
                    Ok(UpdateDeadline::YieldCustom(
                        1,
                        Box::pin(tokio::task::yield_now()),
                    ))
                }
            });
        }

        let bindings = startup_ctx
            .run(EpochTrackedFuture {
                ticker: runtime.epoch_ticker.clone(),
                future: PolicyBindings::instantiate_async(&mut store, &component, &linker),
            })
            .await
            .map_err(|_| PolicyError::Startup("startup cancelled during instantiation".into()))?
            .map_err(|err| PolicyError::Startup(err.to_string()))?;

        let (init_tx, init_rx) = oneshot::channel::<std::result::Result<(), String>>();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let fatal_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let hook_driver_cancel = driver_cancel.clone();
        let driver_handle = tokio::spawn(run_policy_driver(
            store,
            bindings,
            route_rx,
            init_tx,
            shutdown_rx,
            driver_ctx,
            driver_cancel,
            store_terminating.clone(),
            fatal_error.clone(),
            Arc::downgrade(&engine),
            runtime.epoch_ticker.clone(),
        ));

        // If startup is cancelled while `handler::init` is running (including
        // inside a CPU-bound loop), interrupt the store epoch and signal shutdown.
        struct CancelDriverOnDrop {
            shutdown_tx: Option<oneshot::Sender<()>>,
            store_terminating: Arc<AtomicBool>,
            wasm_engine: Arc<wasmtime::Engine>,
            driver_cancel: plumbd_core::CancelHandle,
        }
        impl Drop for CancelDriverOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.shutdown_tx.take() {
                    self.store_terminating.store(true, Ordering::Release);
                    self.driver_cancel.cancel_with(CancelCause::Aborted);
                    self.wasm_engine.increment_epoch();
                    let _ = tx.send(());
                }
            }
        }
        let mut cancel_driver = CancelDriverOnDrop {
            shutdown_tx: Some(shutdown_tx),
            store_terminating: store_terminating.clone(),
            wasm_engine: runtime.wasm_engine.clone(),
            driver_cancel: hook_driver_cancel.clone(),
        };

        let init_result = startup_ctx.run(init_rx).await;
        match init_result {
            Ok(Ok(Ok(()))) => Ok(PolicySession {
                store_terminating,
                driver_cancel: hook_driver_cancel,
                wasm_engine: runtime.wasm_engine.clone(),
                shutdown_tx: cancel_driver.shutdown_tx.take(),
                driver_handle,
                fatal_error,
            }),
            Ok(Ok(Err(msg))) => {
                drop(cancel_driver);
                let _ = driver_handle.await;
                Err(PolicyError::Startup(format!("policy init failed: {msg}")))
            }
            Ok(Err(_)) => {
                drop(cancel_driver);
                let _ = driver_handle.await;
                Err(PolicyError::Startup(
                    "policy driver exited before completing init".into(),
                ))
            }
            Err(_) => {
                drop(cancel_driver);
                let _ = driver_handle.await;
                Err(PolicyError::Startup("startup cancelled during init".into()))
            }
        }
    }
}

/// [`EngineLauncher`] implementation backed by a WASI 0.3 component.
///
/// Each [`EngineLauncher::setup`] call creates its own route channel, so
/// several host runtimes can share the same launcher.
#[cfg(feature = "host")]
pub struct WasiPolicyLauncher {
    runtime: PolicyRuntime,
    source: PolicySource,
    instance: PolicyInstanceConfig,
}

#[cfg(feature = "host")]
impl EngineLauncher for WasiPolicyLauncher {
    fn setup(&self, startup_ctx: Context, engine: Arc<Engine>) -> SetupFuture {
        let prepared = self
            .runtime
            .prepare_policy(self.source.clone(), self.instance.clone());

        Box::pin(async move {
            let session = prepared
                .start(startup_ctx, engine)
                .await
                .map_err(|err| HostError::Startup(err.to_string()))?;
            let hook: ShutdownHook = Box::new(move |hook_ctx| {
                Box::pin(async move {
                    session
                        .stop(hook_ctx)
                        .await
                        .map_err(|err| HostError::Shutdown(err.to_string()))
                })
            });
            Ok(Some(hook))
        })
    }
}

struct RouteRequest {
    info: types::SessionInfo,
    reply_tx: oneshot::Sender<plumbd_engine::Result<Option<Forward>>>,
    permit: OwnedSemaphorePermit,
}

struct SniffRequest {
    config: SniffConfig,
    reply: oneshot::Sender<plumbd_engine::Result<Option<SniffInfo>>>,
}

struct WasiPolicy {
    tx: mpsc::UnboundedSender<RouteRequest>,
    permits: Arc<Semaphore>,
    sniffers: Mutex<std::collections::HashMap<SessionId, mpsc::Sender<SniffRequest>>>,
}

struct ActiveRoute<'a>(&'a WasiPolicy, SessionId);

impl Drop for ActiveRoute<'_> {
    fn drop(&mut self) {
        self.0.sniffers.lock().remove(&self.1);
    }
}

enum Incoming<'a, 'b> {
    Tcp(&'a mut TcpSession<'b>),
    Udp(&'a mut UdpSession<'b>),
}

impl Incoming<'_, '_> {
    async fn sniff(&mut self, config: &SniffConfig) -> plumbd_engine::Result<Option<SniffInfo>> {
        match self {
            Self::Tcp(session) => {
                session.accept().await?;
                session.sniff(config).await
            }
            Self::Udp(session) => session.sniff(config).await,
        }
    }
}

impl WasiPolicy {
    async fn route(
        &self,
        info: &SessionInfo,
        mut incoming: Incoming<'_, '_>,
    ) -> plumbd_engine::Result<Option<Forward>> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| EngineError::Policy("policy runtime is stopped".into()))?;
        let (reply_tx, mut reply_rx) = oneshot::channel();
        let (tx, mut rx) = mpsc::channel(1);
        self.sniffers.lock().insert(info.id, tx);
        let _active = ActiveRoute(self, info.id);
        self.tx
            .send(RouteRequest {
                info: session_info_to_wit(info),
                reply_tx,
                permit,
            })
            .map_err(|_| EngineError::Policy("policy runtime is stopped".into()))?;

        // The guest may outlive its route. Borrow the incoming connection only
        // inside this future so cancellation restores any buffered payload.
        let inspect = async {
            while let Some(SniffRequest { config, mut reply }) = rx.recv().await {
                tokio::select! {
                    () = reply.closed() => {},
                    value = incoming.sniff(&config) => { let _ = reply.send(value); }
                }
            }
        };
        tokio::select! {
            result = &mut reply_rx => result.map_err(|_| EngineError::Policy("policy route task terminated without returning a decision".into()))?,
            () = inspect => Err(EngineError::Closed),
        }
    }
}

impl TcpHandler for WasiPolicy {
    fn handle_tcp<'a>(
        &'a self,
        mut session: TcpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::TcpConn>>> {
        Box::pin(async move {
            match self
                .route(session.info, Incoming::Tcp(&mut session))
                .await?
            {
                Some(forward) => forward.handle_tcp(session).await,
                None => Ok(Outcome::Reject),
            }
        })
    }
}

impl UdpHandler for WasiPolicy {
    fn handle_udp<'a>(
        &'a self,
        mut session: UdpSession<'a>,
    ) -> BoxFuture<'a, plumbd_engine::Result<Outcome<plumbd_core::UdpConn>>> {
        Box::pin(async move {
            match self
                .route(session.info, Incoming::Udp(&mut session))
                .await?
            {
                Some(forward) => forward.handle_udp(session).await,
                None => Ok(Outcome::Reject),
            }
        })
    }
}

pub(crate) struct PolicyState {
    policy: Arc<WasiPolicy>,
    pub(crate) wasi: WasiCtx,
    pub(crate) http_ctx: WasiHttpCtx,
    pub(crate) http_hooks: PlumbdHttpHooks,
    pub(crate) table: ResourceTable,
    pub(crate) engine: Weak<Engine>,
    pub(crate) driver_ctx: Context,
    pub(crate) default_http_outbound: Arc<RwLock<Option<OutboundTarget>>>,
    pub(crate) allow_subprocess: bool,
    pub(crate) limits: StoreLimits,
}

impl WasiView for PolicyState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for PolicyState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            hooks: &mut self.http_hooks,
            table: &mut self.table,
            ctx: &mut self.http_ctx,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal store driver task coordinates explicit ownership across channels"
)]
async fn run_policy_driver(
    mut store: Store<PolicyState>,
    bindings: PolicyBindings,
    mut route_rx: mpsc::UnboundedReceiver<RouteRequest>,
    init_tx: oneshot::Sender<std::result::Result<(), String>>,
    mut shutdown_rx: oneshot::Receiver<()>,
    driver_ctx: Context,
    driver_cancel: plumbd_core::CancelHandle,
    store_terminating: Arc<AtomicBool>,
    fatal_error: Arc<Mutex<Option<String>>>,
    engine: Weak<Engine>,
    epoch_ticker: Arc<EpochTicker>,
) {
    let bindings = Arc::new(bindings);
    let fatal_for_loop = fatal_error.clone();
    let run_result = EpochTrackedFuture {
        ticker: epoch_ticker,
        future: store.run_concurrent(async move |accessor| {
            let init_res = tokio::select! {
                biased;
                _ = &mut shutdown_rx => {
                    let _ = init_tx.send(Err("shutdown requested during init".into()));
                    return;
                }
                res = bindings.plumbd_policy_handler().call_init(accessor) => res,
            };

            match init_res {
                Ok(Ok(())) => {
                    let _ = init_tx.send(Ok(()));
                }
                Ok(Err(err)) => {
                    let _ = init_tx.send(Err(format!("{err:?}")));
                    return;
                }
                Err(trap) => {
                    let _ = init_tx.send(Err(format!("guest trapped in init: {trap}")));
                    return;
                }
            }

            let (trap_tx, mut trap_rx) = mpsc::unbounded_channel::<String>();

            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    Some(trap_msg) = trap_rx.recv() => {
                        let mut slot = fatal_for_loop.lock();
                        if slot.is_none() {
                            *slot = Some(trap_msg);
                        }
                        break;
                    }
                    maybe_req = route_rx.recv() => {
                        let Some(first) = maybe_req else {
                            break;
                        };
                        let mut current = Some(first);
                        for _ in 0..32 {
                            let req = match current.take() {
                                Some(req) => req,
                                None => match route_rx.try_recv() {
                                    Ok(req) => req,
                                    Err(_) => break,
                                },
                            };
                            let handler_bindings = bindings.clone();
                            let reply_tx = req.reply_tx;
                            let info = req.info;
                            let permit = req.permit;
                            let task_trap_tx = trap_tx.clone();
                            if let Err(err) = accessor.spawn(async move |accessor| {
                                let _permit = permit;
                                let decision = match handler_bindings
                                    .plumbd_policy_handler()
                                    .call_route(accessor, info)
                                    .await
                                {
                                    Ok(Ok(wit_decision)) => route_decision_from_wit(wit_decision),
                                    Ok(Err(err)) => Err(EngineError::Policy(format!("{err:?}"))),
                                    Err(trap) => {
                                        let msg = format!("guest trapped in route: {trap}");
                                        let _ = task_trap_tx.send(msg.clone());
                                        Err(EngineError::Policy(msg))
                                    }
                                };
                                let _ = reply_tx.send(decision);
                                Ok(())
                            }) {
                                let msg = format!("failed to spawn guest route task: {err}");
                                let _ = trap_tx.send(msg);
                                break;
                            }
                        }
                    }
                }
            }
        }),
    }
    .await;

    if let Err(err) = run_result
        && !store_terminating.load(Ordering::Acquire)
    {
        tracing::warn!(%err, "policy concurrent driver exited with error");
        let mut slot = fatal_error.lock();
        if slot.is_none() {
            *slot = Some(format!("policy concurrent driver failed: {err}"));
        }
    }

    // Drop the Wasmtime store first so all guest-held resources (TCP sockets,
    // HTTP streams, child handles) are released, then cancel and await all
    // driver background tasks (child reapers, session event bridges).
    drop(store);
    driver_cancel.cancel_with(CancelCause::Draining);
    driver_ctx.wait().await;

    // A guest trap or unexpected driver exit is fatal for this engine generation:
    // abort the engine immediately so listeners stop admitting traffic instead of
    // accepting and resetting connections indefinitely.
    if fatal_error.lock().is_some()
        && let Some(engine) = engine.upgrade()
    {
        engine.abort().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[cfg(feature = "http-inbound")]
    #[tokio::test]
    async fn route_reply_cancels_pending_guest_sniff_before_relay() {
        use plumbd_core::{DefaultPlatformHost, SocketHints};
        use plumbd_engine::{Handlers, InboundAddress, InboundSpec, OutboundSpec};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };

        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let system = engine
            .create_outbound(OutboundSpec::System {
                hints: SocketHints::default(),
            })
            .unwrap();
        let (tx, mut routes) = mpsc::unbounded_channel();
        let policy = Arc::new(WasiPolicy {
            tx,
            permits: Arc::new(Semaphore::new(1)),
            sniffers: Mutex::default(),
        });
        let (_, InboundAddress::Socket(addr)) = engine
            .create_inbound(
                InboundSpec::Http {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    credentials: None,
                },
                Handlers::tcp(policy.clone()),
            )
            .await
            .unwrap()
        else {
            panic!("expected HTTP socket")
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let route = routes.recv().await.unwrap();
        let id = bindings::session_id_from_wit(route.info.id).unwrap();
        let sniff = policy.sniffers.lock()[&id].clone();
        let (reply, result) = oneshot::channel();
        let config = SniffConfig {
            timeout: Duration::from_secs(30),
            ..SniffConfig::default()
        };
        assert!(sniff.send(SniffRequest { config, reply }).await.is_ok());

        // The success reply proves the guest's sniff is active. The client
        // sends no payload, so only completing the route can release it.
        let success = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut response = vec![0; success.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, success);
        assert!(
            route
                .reply_tx
                .send(Ok(Some(Forward::new(OutboundTarget::Direct(system)))))
                .is_ok()
        );
        assert!(result.await.is_err());
        assert!(sniff.is_closed());
        let (mut upstream, _) = listener.accept().await.unwrap();
        upstream.write_all(b"banner").await.unwrap();
        let mut banner = [0; 6];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
        assert!(policy.sniffers.lock().is_empty());
        engine.abort().await;
    }

    fn wait_for_sleeping(ticker: &EpochTicker, expected: bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while ticker.shared.sleeping.load(Ordering::SeqCst) != expected {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for EpochTicker sleeping={expected}"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn epoch_ticker_sleeps_when_idle_and_wakes_during_active_poll() {
        let mut wt = Config::new();
        wt.epoch_interruption(true);
        let engine = Arc::new(wasmtime::Engine::new(&wt).unwrap());
        let ticker = Arc::new(EpochTicker::start(&engine).unwrap());

        // Parks on the condvar immediately when no poll guard is held.
        wait_for_sleeping(&ticker, true);

        // Entering a poll wakes the ticker thread out of sleep.
        let guard = ticker.enter_poll();
        wait_for_sleeping(&ticker, false);

        // Dropping the poll guard lets the ticker return to sleep with zero idle wakeups.
        drop(guard);
        wait_for_sleeping(&ticker, true);
    }
}
