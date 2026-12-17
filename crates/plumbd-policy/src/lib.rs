mod bindings;
mod dispatch;
mod dns;
mod host_engine;
mod host_process;
mod host_rules;
mod host_storage;
mod http_transport;
mod io;
mod network;
mod socket;
mod tailscale;
mod wireguard;

use crate::{bindings::PolicyBindings, http_transport::PlumbdHttpHooks};
use plumbd_core::{CancelCause, CancelHandle, Context, ShutdownOutcome};
use plumbd_engine::{Engine, EnginePhase};
#[cfg(feature = "host")]
use plumbd_host::{EngineLauncher, HostError, Lifetime, SetupFuture};
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Condvar,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::sync::{oneshot, watch};
use wasmtime::{
    Config, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline,
    component::{Component, HasSelf, Linker, ResourceTable},
};
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);
const EPOCH_IDLE_GRACE_TICKS: u8 = 2;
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
    #[error("policy execution failed: {0}")]
    Execution(String),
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
    /// Direct WASI sockets and host name resolution bypass Plumbd outbounds
    /// and platform socket hooks. Enabled by default on desktop hosts.
    pub allow_direct_network: bool,
}

impl Default for PolicyRuntimeConfig {
    fn default() -> Self {
        Self {
            backend: CompilerBackend::Auto,
            allow_direct_network: cfg!(any(target_os = "linux", windows, target_os = "macos")),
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
    /// Dedicated storage directory for this policy, created if missing.
    /// The host owns its layout. Policy names KV buckets and blobs independently.
    pub storage: Option<PathBuf>,
    /// Override runtime-level subprocess allowance when `Some`.
    pub allow_subprocess: Option<bool>,
    /// Override direct host networking for this instance.
    pub allow_direct_network: Option<bool>,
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
            storage: None,
            allow_subprocess: None,
            allow_direct_network: None,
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
    activity: AtomicBool,
    sleeping: AtomicBool,
    stopped: std::sync::Mutex<bool>,
    cvar: Condvar,
}

/// Advance the Wasmtime epoch only while a guest is executing. After a
/// short idle period, park the thread until the next guest poll.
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
        let engine = engine.clone();
        let shared = Arc::new(TickerShared {
            active_polls: AtomicUsize::new(0),
            activity: AtomicBool::new(false),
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
                // Allow short gaps between requests without parking the
                // ticker and waking it for every individual guest poll.
                let mut idle = EPOCH_IDLE_GRACE_TICKS;
                while !*stopped {
                    if idle == EPOCH_IDLE_GRACE_TICKS {
                        shared_thread.sleeping.store(true, Ordering::SeqCst);
                        // Publish sleeping before rechecking the count. Paired
                        // with enter_poll, this prevents a lost first wake.
                        if shared_thread.active_polls.load(Ordering::SeqCst) == 0 {
                            stopped = shared_thread
                                .cvar
                                .wait(stopped)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        shared_thread.sleeping.store(false, Ordering::SeqCst);
                        idle = 0;
                        continue;
                    }
                    (stopped, _) = shared_thread
                        .cvar
                        .wait_timeout(stopped, EPOCH_TICK_INTERVAL)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let active = shared_thread.activity.swap(false, Ordering::Relaxed);
                    if shared_thread.active_polls.load(Ordering::SeqCst) != 0 {
                        engine.increment_epoch();
                        idle = 0;
                    } else if active {
                        idle = 0;
                    } else {
                        idle += 1;
                    }
                }
            })
            .map_err(PolicyError::Io)?;

        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    fn enter_poll(&self) -> EpochPollGuard<'_> {
        self.shared.activity.store(true, Ordering::Relaxed);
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
    /// the program.
    pub fn prepare_policy(
        &self,
        source: PolicySource,
        instance: PolicyInstanceConfig,
    ) -> PreparedPolicy {
        PreparedPolicy {
            runtime: self.clone(),
            source,
            instance,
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

/// A running program. Dropping its owner requests abort.
pub struct PolicySession {
    shutdown: CancelHandle,
    abort: CancelHandle,
    exit: watch::Receiver<Option<std::result::Result<ShutdownOutcome, String>>>,
}

impl PolicySession {
    /// Observe the retained result after store, subprocess and engine cleanup.
    pub async fn wait(&self) -> Result<ShutdownOutcome> {
        let mut rx = self.exit.clone();
        let _ = rx.wait_for(Option::is_some).await;
        rx.borrow()
            .clone()
            .unwrap_or_else(|| Err("policy driver terminated".into()))
            .map_err(PolicyError::Execution)
    }

    pub async fn stop(&self, ctx: Context) -> Result<ShutdownOutcome> {
        self.shutdown.cancel_with(CancelCause::Draining);
        match ctx.run(self.wait()).await {
            Ok(result) => result,
            Err(_) => self.abort().await,
        }
    }

    pub async fn abort(&self) -> Result<ShutdownOutcome> {
        self.abort.cancel_with(CancelCause::Aborted);
        self.wait().await
    }
}

impl Drop for PolicySession {
    fn drop(&mut self) {
        self.abort.cancel_with(CancelCause::Aborted);
    }
}

/// A policy source and configuration for one engine generation.
pub struct PreparedPolicy {
    runtime: PolicyRuntime,
    source: PolicySource,
    instance: PolicyInstanceConfig,
}

impl PreparedPolicy {
    /// Instantiate the component and enter `run`. Individual services may start later.
    pub async fn start(self, startup_ctx: Context, engine: Arc<Engine>) -> Result<PolicySession> {
        let Self {
            runtime,
            source,
            instance,
        } = self;

        let runtime_for_compile = runtime.clone();
        let component = startup_ctx
            .run(tokio::task::spawn_blocking(move || {
                runtime_for_compile.load_component(&source)
            }))
            .await
            .map_err(|_| PolicyError::Startup("startup cancelled during compilation".into()))?
            .map_err(|err| PolicyError::Startup(format!("compile task failed: {err}")))??;

        let mut linker = Linker::<PolicyState>::new(&runtime.wasm_engine);
        wasmtime_wasi::p3::add_to_linker(&mut linker)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        wasmtime_wasi_http::p3::add_to_linker(&mut linker)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        bindings::types::add_to_linker::<_, HasSelf<PolicyState>>(&mut linker, |s| s)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        bindings::wit_engine::add_to_linker::<_, HasSelf<PolicyState>>(&mut linker, |s| s)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        bindings::storage::add_to_linker::<_, HasSelf<PolicyState>>(&mut linker, |s| s)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        bindings::rules::add_to_linker::<_, HasSelf<PolicyState>>(&mut linker, |s| s)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;
        bindings::wit_process::add_to_linker::<_, HasSelf<PolicyState>>(&mut linker, |s| s)
            .map_err(|err| PolicyError::Startup(err.to_string()))?;

        let mut wasi_builder = WasiCtx::builder();
        if instance
            .allow_direct_network
            .unwrap_or(runtime.config.allow_direct_network)
        {
            wasi_builder
                .inherit_network()
                .allow_tcp(true)
                .allow_udp(true)
                .allow_ip_name_lookup(true);
        }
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

        let (shutdown_requested, shutdown) = Context::root();
        let (abort_ctx, abort) = Context::root();
        let storage = match instance.storage {
            Some(path) => Some(host_storage::Storage::open(path, &startup_ctx).await?),
            None => None,
        };
        let state = PolicyState {
            storage,
            shutdown_requested,
            wasi: wasi_builder.build(),
            http_ctx: WasiHttpCtx::new(),
            http_hooks: PlumbdHttpHooks {
                pool: Default::default(),
                driver_ctx: driver_ctx.clone(),
                default_outbound: None,
            },
            table: ResourceTable::new(),
            engine: engine.clone(),
            driver_ctx: driver_ctx.clone(),
            allow_subprocess,
            limits,
        };

        let mut store = Store::new(&runtime.wasm_engine, state);
        store.limiter(|state| &mut state.limits);
        store.set_epoch_deadline(1);
        {
            let terminating = abort.clone();
            store.epoch_deadline_callback(move |_| {
                if terminating.is_cancelled() {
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

        let (started, entered) = oneshot::channel();
        let (finish, exit) = watch::channel(None);
        let session = PolicySession {
            shutdown,
            abort,
            exit,
        };
        let mut phase = engine.phase_subscribe();
        tokio::spawn(async move {
            let outcome = {
                let execution = EpochTrackedFuture {
                    ticker: runtime.epoch_ticker,
                    future: store.run_concurrent(async move |accessor| {
                        let _ = started.send(());
                        bindings.plumbd_policy_handler().call_run(accessor).await
                    }),
                };
                tokio::select! {
                    biased;
                    _ = abort_ctx.cancelled() => Ok(ShutdownOutcome::Aborted),
                    _ = phase.wait_for(|p| *p != EnginePhase::Running) => Ok(ShutdownOutcome::Aborted),
                    result = execution => match result {
                        Ok(Ok(Ok(()))) => Ok(ShutdownOutcome::Drained),
                        Ok(Ok(Err(e))) => Err(format!("{e:?}")),
                        Ok(Err(_)) | Err(_) if abort_ctx.is_cancelled() => Ok(ShutdownOutcome::Aborted),
                        Ok(Err(e)) | Err(e) => Err(format!("guest trapped: {e:#}")),
                    }
                }
            };
            let storage = store.data_mut().storage.take();
            drop(store);
            driver_cancel.cancel_with(CancelCause::Aborted);
            tokio::join!(engine.abort(), driver_ctx.wait(), async {
                if let Some(storage) = storage {
                    storage.close().await;
                }
            });
            finish.send_replace(Some(outcome));
        });

        match startup_ctx.run(entered).await {
            Ok(Ok(())) => Ok(session),
            _ => {
                let _ = session.abort().await;
                Err(PolicyError::Startup(
                    "policy stopped before entering run".into(),
                ))
            }
        }
    }
}

/// [`EngineLauncher`] implementation backed by a WASI 0.3 component.
///
/// Several host runtimes can share the same launcher.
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
            Ok(Lifetime::Program {
                shutdown: session.shutdown.clone(),
                abort: session.abort.clone(),
                exit: Box::pin(async move {
                    session
                        .wait()
                        .await
                        .map_err(|e| HostError::Program(e.to_string()))
                }),
            })
        })
    }
}

pub(crate) struct PolicyState {
    storage: Option<host_storage::Storage>,
    shutdown_requested: Context,
    pub(crate) wasi: WasiCtx,
    pub(crate) http_ctx: WasiHttpCtx,
    pub(crate) http_hooks: PlumbdHttpHooks,
    pub(crate) table: ResourceTable,
    pub(crate) engine: Arc<Engine>,
    pub(crate) driver_ctx: Context,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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
