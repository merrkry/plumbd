//! Pure Rust datapath kernel (`Engine`): owns active network resources,
//! acyclic carrier dependencies, make-before-break outbound slots, session
//! tracking, and explicit `drain`/`abort` lifecycle.

mod direct;
mod resources;
mod sessions;
mod system;
mod tun;

pub use resources::{
    InboundAddress, InboundId, InboundSpec, OutboundId, OutboundSpec, OutboundTarget, ResourceId,
    SlotId,
};
pub use sessions::{EngineEvent, SessionId, SessionSnapshot};

use plumbd_core::{
    BoxFuture, BoxStream, CancelCause, CancelHandle, ChunkBuffer, Connector, Context, CoreError,
    Endpoint, PlatformHost, ProxyStream, ScopedStream, ShutdownController, ShutdownOutcome,
    TrafficCounters, TransportProtocol, UdpFlow, relay_tcp_boxed, relay_udp_flow,
};
use resources::{ResourceGraph, Tier, cancel_on_drop_guard, link_cancel};
use sessions::SessionRegistry;
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::{broadcast, watch};
use tracing::Instrument;

pub type Result<T> = std::result::Result<T, EngineError>;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("engine is shutting down or stopped")]
    Stopped,
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("resource is closed")]
    Closed,
    #[error("resource still has {0} active dependent(s)")]
    HasDependents(usize),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error(transparent)]
    Core(#[from] CoreError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnginePhase {
    Running,
    Draining,
    Aborting,
    Stopped,
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: SessionId,
    pub inbound: InboundId,
    pub source: SocketAddr,
    pub protocol: TransportProtocol,
    pub destination: Endpoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Forward {
        outbound: OutboundTarget,
        /// Optional target override (supported for both TCP and UDP).
        destination: Option<Endpoint>,
    },
    Reject,
}

/// Pure Rust policy interface invoked by the datapath on session admission.
pub trait Policy: Send + Sync + 'static {
    fn route<'a>(
        &'a self,
        ctx: &'a Context,
        info: SessionInfo,
    ) -> BoxFuture<'a, Result<RouteDecision>>;
}

/// Owns one datapath instance and all of its active network resources.
/// Holds no process-global state.
pub struct Engine {
    inner: Arc<EngineInner>,
}

pub(crate) struct EngineInner {
    root: Context,
    root_cancel: CancelHandle,
    policy: Arc<dyn Policy>,
    platform: Arc<dyn PlatformHost>,
    phase: watch::Sender<EnginePhase>,
    shutdown: ShutdownController,
    graph: Arc<ResourceGraph>,
    sessions: SessionRegistry,
}

impl Engine {
    pub fn new(policy: Arc<dyn Policy>, platform: Arc<dyn PlatformHost>) -> Self {
        let (root, root_cancel) = Context::root();
        let (phase, _) = watch::channel(EnginePhase::Running);
        let inner = Arc::new(EngineInner {
            root,
            root_cancel,
            policy,
            platform,
            phase,
            shutdown: ShutdownController::new(),
            graph: ResourceGraph::new(),
            sessions: SessionRegistry::new(),
        });
        Self { inner }
    }

    pub fn phase(&self) -> EnginePhase {
        *self.inner.phase.borrow()
    }

    pub fn phase_subscribe(&self) -> watch::Receiver<EnginePhase> {
        self.inner.phase.subscribe()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<EngineEvent> {
        self.inner.sessions.subscribe()
    }

    pub fn sessions(&self) -> Vec<SessionSnapshot> {
        self.inner.sessions.list()
    }

    pub fn close_session(&self, id: SessionId) -> bool {
        self.inner.sessions.close(id)
    }

    pub fn inbound_address(&self, id: InboundId) -> Option<InboundAddress> {
        self.inner.graph.inbound_address(id)
    }

    pub fn resource_count(&self) -> usize {
        self.inner.graph.resource_count()
    }

    pub fn create_outbound(&self, spec: OutboundSpec) -> Result<OutboundId> {
        self.inner.create_outbound(spec)
    }

    pub async fn create_inbound(&self, spec: InboundSpec) -> Result<(InboundId, InboundAddress)> {
        self.inner.create_inbound(spec).await
    }

    /// Create an atomically swappable outbound slot for make-before-break updates.
    pub fn create_outbound_slot(&self, initial: OutboundId) -> Result<SlotId> {
        self.inner.graph.create_slot(initial)
    }

    /// Atomically redirect `slot` to `replacement`, returning the previous outbound ID.
    /// Existing sessions on the previous outbound continue undisturbed and can be drained.
    pub fn replace_outbound_slot(
        &self,
        slot: SlotId,
        replacement: OutboundId,
    ) -> Result<OutboundId> {
        self.inner.graph.replace_slot(slot, replacement)
    }

    pub fn delete_outbound_slot(&self, slot: SlotId) -> Result<OutboundId> {
        self.inner.graph.delete_slot(slot)
    }

    /// Stop accepting new work on `id` and wait for accepted work to complete.
    /// Falls back to abort if `timeout` elapses first.
    pub async fn drain_resource(
        &self,
        id: ResourceId,
        timeout: Option<Duration>,
    ) -> Result<ShutdownOutcome> {
        self.inner.graph.close_resource(id, timeout, false).await
    }

    /// Immediately abort `id` and wait for its work to release.
    pub async fn abort_resource(&self, id: ResourceId) -> Result<()> {
        let _ = self.inner.graph.close_resource(id, None, true).await?;
        Ok(())
    }

    /// Stop accepting new resources and drain all entry points (inbounds and
    /// already-accepted sessions, including in-flight policy routing calls) while
    /// keeping service resources (outbounds) alive.
    ///
    /// Returns `true` if all entry points drained before `timeout`, or `false` if
    /// `timeout` elapsed first or the engine was aborted.
    pub async fn drain_entry_points(&self, timeout: Option<Duration>) -> bool {
        if matches!(self.phase(), EnginePhase::Aborting | EnginePhase::Stopped) {
            return false;
        }
        self.inner.graph.stop_accepting();
        self.inner.phase.send_if_modified(|p| {
            if *p == EnginePhase::Running {
                *p = EnginePhase::Draining;
                true
            } else {
                false
            }
        });

        let mut phase_rx = self.inner.phase.subscribe();
        let drain_fut = self.inner.graph.drain_tier_concurrently(Tier::EntryPoint);
        let aborted_fut = async {
            let _ = phase_rx
                .wait_for(|p| matches!(*p, EnginePhase::Aborting | EnginePhase::Stopped))
                .await;
        };
        let sleep_fut = async {
            match timeout {
                Some(dur) => tokio::time::sleep(dur).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;
            () = aborted_fut => false,
            () = drain_fut => !matches!(self.phase(), EnginePhase::Aborting | EnginePhase::Stopped),
            () = sleep_fut => false,
        }
    }

    /// Gracefully drain entry points, then service resources in reverse
    /// dependency order. Falls back to abort if `timeout` elapses. Calling
    /// `drain` with an earlier timeout tightens any in-progress drain.
    pub async fn drain(&self, timeout: Option<Duration>) -> ShutdownOutcome {
        self.inner.shutdown(timeout, false).await
    }

    /// Immediately abort all resources and wait for every task to finish.
    pub async fn abort(&self) {
        let _ = self.inner.shutdown(None, true).await;
    }

    /// Return a resource-bound connector for an immutable outbound `id`.
    /// Holds only a weak engine reference (so composing carriers never creates
    /// a reference cycle) and checks live admission/tracking on every dial.
    pub fn outbound_connector(&self, id: OutboundId) -> Result<Arc<dyn Connector>> {
        self.validate_outbound_target(OutboundTarget::Direct(id))?;
        Ok(Arc::new(BoundConnector {
            engine: Arc::downgrade(&self.inner),
            id,
        }))
    }

    /// Verify that `target` currently resolves to a live, accepting outbound.
    pub fn validate_outbound_target(&self, target: OutboundTarget) -> Result<()> {
        let acquired = self
            .inner
            .graph
            .acquire_outbound(target, &self.inner.root)?;
        drop(acquired);
        Ok(())
    }

    /// Dial a TCP stream directly through `target` (a concrete outbound or a
    /// mutable slot), bound to both `ctx` and the resolved outbound's lifetime.
    pub async fn connect_tcp_via(
        &self,
        ctx: &Context,
        target: OutboundTarget,
        destination: &Endpoint,
    ) -> Result<BoxStream> {
        let acquired = self.inner.graph.acquire_outbound(target, ctx)?;
        let caller_link = link_cancel(ctx, acquired.cancel.clone());
        let cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());

        let stream = acquired
            .ctx
            .run(acquired.connector.connect_tcp(&acquired.ctx, destination))
            .await
            .map_err(CoreError::Cancelled)??;

        let scoped = ScopedStream::new(&acquired.ctx, stream).map_err(CoreError::Cancelled)?;
        Ok(Box::pin(OwnedBoundStream {
            stream: scoped,
            _cancel_on_drop: cancel_on_drop,
            _caller_link: caller_link,
        }) as BoxStream)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.inner.graph.stop_accepting();
        self.inner.root_cancel.cancel_with(CancelCause::Aborted);
    }
}

/// Resource-bound [`Connector`] returned by [`Engine::outbound_connector`].
struct BoundConnector {
    engine: Weak<EngineInner>,
    id: OutboundId,
}

impl Connector for BoundConnector {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<BoxStream>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(CoreError::Closed)?;
            let acquired = engine
                .graph
                .acquire_outbound(OutboundTarget::Direct(self.id), ctx)
                .map_err(|_| CoreError::Closed)?;
            let caller_link = link_cancel(ctx, acquired.cancel.clone());
            let cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());

            let stream = acquired
                .ctx
                .run(acquired.connector.connect_tcp(&acquired.ctx, target))
                .await
                .map_err(CoreError::Cancelled)??;

            let scoped = ScopedStream::new(&acquired.ctx, stream)?;
            Ok(Box::pin(OwnedBoundStream {
                stream: scoped,
                _cancel_on_drop: cancel_on_drop,
                _caller_link: caller_link,
            }) as BoxStream)
        })
    }

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, plumbd_core::Result<UdpFlow>> {
        Box::pin(async move {
            let engine = self.engine.upgrade().ok_or(CoreError::Closed)?;
            let acquired = engine
                .graph
                .acquire_outbound(OutboundTarget::Direct(self.id), ctx)
                .map_err(|_| CoreError::Closed)?;
            let caller_link = link_cancel(ctx, acquired.cancel.clone());
            let cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());

            let flow = acquired
                .ctx
                .run(acquired.connector.connect_udp_flow(&acquired.ctx, target))
                .await
                .map_err(CoreError::Cancelled)??;
            Ok(flow.push_lifetime(&acquired.ctx, acquired.work, cancel_on_drop, caller_link))
        })
    }
}

struct OwnedBoundStream {
    stream: ScopedStream<BoxStream>,
    _cancel_on_drop: plumbd_core::context::CancelOnDrop,
    _caller_link: plumbd_core::CancelGuard,
}

impl tokio::io::AsyncRead for OwnedBoundStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for OwnedBoundStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl ProxyStream for OwnedBoundStream {
    fn poll_direct(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<bool>> {
        std::pin::Pin::new(&mut self.stream).poll_direct(cx)
    }

    fn poll_read_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut ChunkBuffer,
    ) -> std::task::Poll<std::io::Result<bytes::Bytes>> {
        std::pin::Pin::new(&mut self.stream).poll_read_chunk(cx, buffer)
    }

    fn poll_write_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &mut bytes::Bytes,
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write_chunk(cx, bytes)
    }

    fn consume_chunk(mut self: std::pin::Pin<&mut Self>, bytes: usize) {
        std::pin::Pin::new(&mut self.stream).consume_chunk(bytes);
    }
}

impl EngineInner {
    fn create_outbound(self: &Arc<Self>, spec: OutboundSpec) -> Result<OutboundId> {
        match spec {
            OutboundSpec::System { hints } => {
                let connector: Arc<dyn Connector> =
                    Arc::new(system::SystemOutbound::new(self.platform.clone(), hints));
                self.graph
                    .register_outbound(&self.root, connector, Vec::new())
            }
            OutboundSpec::Custom { connector, uses } => {
                self.graph.register_outbound(&self.root, connector, uses)
            }
        }
    }

    async fn create_inbound(
        self: &Arc<Self>,
        spec: InboundSpec,
    ) -> Result<(InboundId, InboundAddress)> {
        match spec {
            InboundSpec::Direct {
                listen,
                destination,
                udp,
                udp_idle_timeout,
            } => {
                direct::spawn_direct_inbound(self, listen, destination, udp, udp_idle_timeout).await
            }
            InboundSpec::Tun(config) => tun::spawn_tun_inbound(self, config).await,
            InboundSpec::CustomTun(custom) => tun::spawn_custom_tun_inbound(self, custom).await,
        }
    }

    pub(crate) async fn handle_tcp_session(
        self: &Arc<Self>,
        inbound_id: InboundId,
        inbound_work: &Context,
        source: SocketAddr,
        destination: Endpoint,
        inbound_stream: BoxStream,
    ) {
        let session_id = self.sessions.next_id();
        let span = tracing::info_span!(
            "session",
            session_id = session_id.get(),
            inbound_id = inbound_id.get(),
            protocol = "tcp",
            %source,
            %destination,
        );

        async move {
            let (session_ctx, session_cancel) = inbound_work.child();
            let _cancel_on_drop = session_cancel
                .clone()
                .cancel_on_drop(CancelCause::Cancelled);
            let counters = TrafficCounters::new();

            let info = SessionInfo {
                id: session_id,
                inbound: inbound_id,
                source,
                protocol: TransportProtocol::Tcp,
                destination: destination.clone(),
            };

            let session_reg =
                self.sessions
                    .register(&info, counters.clone(), session_cancel.clone());

            let decision = match self.call_route(&session_ctx, info).await {
                Ok(decision) => decision,
                Err(error) => {
                    tracing::debug!(%error, "route failed");
                    return;
                }
            };

            let (outbound_target, target_endpoint) = match decision {
                RouteDecision::Reject => {
                    tracing::debug!("session rejected by policy");
                    return;
                }
                RouteDecision::Forward {
                    outbound,
                    destination: override_dest,
                } => (outbound, override_dest.unwrap_or(destination)),
            };

            let acquired = match self.graph.acquire_outbound(outbound_target, &session_ctx) {
                Ok(acquired) => acquired,
                Err(error) => {
                    tracing::debug!(%error, "outbound acquire failed");
                    return;
                }
            };
            session_reg.set_routed(acquired.id, target_endpoint.clone());

            let _out_cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());
            let _session_link = link_cancel(&session_ctx, acquired.cancel.clone());
            let _work = acquired.work;

            let outbound_stream = match acquired
                .ctx
                .run(
                    acquired
                        .connector
                        .connect_tcp(&acquired.ctx, &target_endpoint),
                )
                .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "outbound tcp dial failed");
                    return;
                }
                Err(cause) => {
                    tracing::debug!(%cause, "outbound tcp dial cancelled");
                    return;
                }
            };

            if let Err(error) =
                relay_tcp_boxed(&acquired.ctx, inbound_stream, outbound_stream, &counters).await
                && !error.is_closed_or_cancelled()
            {
                tracing::debug!(%error, "tcp relay ended with error");
            }
        }
        .instrument(span)
        .await;
    }

    pub(crate) async fn handle_udp_flow_session(
        self: &Arc<Self>,
        inbound_id: InboundId,
        inbound_work: &Context,
        source: SocketAddr,
        destination: Endpoint,
        inbound_flow: UdpFlow,
    ) {
        let session_id = self.sessions.next_id();
        let span = tracing::info_span!(
            "session",
            session_id = session_id.get(),
            inbound_id = inbound_id.get(),
            protocol = "udp",
            %source,
            %destination,
        );

        async move {
            let (session_ctx, session_cancel) = inbound_work.child();
            let _cancel_on_drop = session_cancel
                .clone()
                .cancel_on_drop(CancelCause::Cancelled);
            let counters = TrafficCounters::new();

            let info = SessionInfo {
                id: session_id,
                inbound: inbound_id,
                source,
                protocol: TransportProtocol::Udp,
                destination: destination.clone(),
            };

            let session_reg =
                self.sessions
                    .register(&info, counters.clone(), session_cancel.clone());

            let decision = match self.call_route(&session_ctx, info).await {
                Ok(decision) => decision,
                Err(error) => {
                    tracing::debug!(%error, "udp route failed");
                    return;
                }
            };

            let (outbound_target, target_endpoint) = match decision {
                RouteDecision::Reject => {
                    tracing::debug!("udp session rejected by policy");
                    return;
                }
                RouteDecision::Forward {
                    outbound,
                    destination: override_dest,
                } => (outbound, override_dest.unwrap_or(destination)),
            };

            let acquired = match self.graph.acquire_outbound(outbound_target, &session_ctx) {
                Ok(acquired) => acquired,
                Err(error) => {
                    tracing::debug!(%error, "udp outbound acquire failed");
                    return;
                }
            };
            session_reg.set_routed(acquired.id, target_endpoint.clone());

            let _out_cancel_on_drop = cancel_on_drop_guard(acquired.cancel.clone());
            let _session_link = link_cancel(&session_ctx, acquired.cancel.clone());
            let _work = acquired.work;

            let outbound_flow = match acquired
                .ctx
                .run(
                    acquired
                        .connector
                        .connect_udp_flow(&acquired.ctx, &target_endpoint),
                )
                .await
            {
                Ok(Ok(flow)) => flow,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "outbound udp flow failed");
                    return;
                }
                Err(cause) => {
                    tracing::debug!(%cause, "outbound udp flow cancelled");
                    return;
                }
            };

            if let Err(error) =
                relay_udp_flow(&acquired.ctx, inbound_flow, outbound_flow, &counters).await
                && !error.is_closed_or_cancelled()
            {
                tracing::debug!(%error, "udp relay ended with error");
            }
        }
        .instrument(span)
        .await;
    }

    async fn call_route(&self, ctx: &Context, info: SessionInfo) -> Result<RouteDecision> {
        match ctx.run(self.policy.route(ctx, info)).await {
            Ok(result) => result,
            Err(cause) => Err(EngineError::Core(CoreError::Cancelled(cause))),
        }
    }

    async fn shutdown(
        self: &Arc<Self>,
        timeout: Option<Duration>,
        immediate_abort: bool,
    ) -> ShutdownOutcome {
        self.graph.stop_accepting();
        if immediate_abort {
            self.phase.send_if_modified(|p| {
                if *p != EnginePhase::Stopped && *p != EnginePhase::Aborting {
                    *p = EnginePhase::Aborting;
                    true
                } else {
                    false
                }
            });
        } else {
            self.phase.send_if_modified(|p| {
                if *p == EnginePhase::Running {
                    *p = EnginePhase::Draining;
                    true
                } else {
                    false
                }
            });
        }

        let drain_engine = self.clone();
        let abort_engine = self.clone();
        let complete_engine = self.clone();

        self.shutdown
            .run(
                timeout,
                immediate_abort,
                move || async move {
                    drain_engine
                        .graph
                        .drain_tier_concurrently(Tier::EntryPoint)
                        .await;
                    drain_engine.graph.clear_slots();
                    drain_engine
                        .graph
                        .drain_tier_in_dependency_order(Tier::Service)
                        .await;
                },
                move |cause| async move {
                    abort_engine.phase.send_replace(EnginePhase::Aborting);
                    abort_engine.graph.clear_slots();
                    abort_engine.root_cancel.cancel_with(cause);
                    abort_engine.root.wait().await;
                    abort_engine.graph.release_all_on_abort();
                },
                move |_| {
                    complete_engine.phase.send_replace(EnginePhase::Stopped);
                },
            )
            .await
    }
}
