use crate::{
    PolicyState,
    bindings::{
        Inbound, dns_resolver_config_from_wit, dns_resolver_id_from_wit, dns_resolver_id_to_wit,
        endpoint_from_wit, inbound_config_from_wit, inbound_id_to_wit, map_engine_error,
        outbound_config_from_wit, outbound_id_from_wit, outbound_id_to_wit,
        outbound_target_from_wit, resource_id_from_wit, session_event_to_wit, session_id_from_wit,
        session_snapshot_to_wit, slot_id_from_wit, slot_id_to_wit, sniff_config_from_wit,
        sniff_info_to_wit, types, wit_engine,
    },
    http_transport::{http_error_to_code, send_http_via_outbound},
};
use bytes::{BufMut, Bytes};
use core::pin::Pin;
use core::task::{Context as TaskContext, Poll, Waker};
use http_body::Body;
use plumbd_core::{ShutdownOutcome, TcpIo};
use plumbd_engine::{Engine, InboundAddress};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{Mutex, mpsc, oneshot},
};
use wasmtime::{
    StoreContextMut,
    component::{
        Access, Accessor, Destination, HasSelf, Resource, StreamProducer, StreamReader,
        StreamResult, VecBuffer,
    },
};
use wasmtime_wasi_http::{
    Error as HttpError, WasiHttpView as _,
    p3::{Request as WasiRequest, Response as WasiResponse, bindings::http::types::ErrorCode},
};

const MAX_TCP_READ_CHUNK: usize = 256 * 1024;
const SESSION_EVENT_BUFFER: usize = 256;

struct TcpReader {
    half: ReadHalf<TcpIo>,
    scratch: Vec<u8>,
}

/// Split TCP connection resource stored in Wasmtime's `ResourceTable` so guest
/// tasks can read and write concurrently while staying bound to the outbound's
/// lifetime.
pub struct HostTcpConnection {
    reader: Arc<Mutex<TcpReader>>,
    writer: Arc<Mutex<WriteHalf<TcpIo>>>,
}

impl HostTcpConnection {
    pub(crate) fn new(io: TcpIo) -> Self {
        let (read_half, write_half) = tokio::io::split(io);
        Self {
            reader: Arc::new(Mutex::new(TcpReader {
                half: read_half,
                scratch: Vec::new(),
            })),
            writer: Arc::new(Mutex::new(write_half)),
        }
    }
}

struct SessionEventProducer {
    rx: mpsc::Receiver<types::SessionEvent>,
}

impl<D> StreamProducer<D> for SessionEventProducer {
    type Item = types::SessionEvent;
    type Buffer = VecBuffer<types::SessionEvent>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        mut store: StoreContextMut<'a, D>,
        mut dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let max_items = dst.remaining(&mut store)?.unwrap_or(32);
        if max_items == 0 {
            return Poll::Ready(Ok(StreamResult::Completed));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(first)) => {
                let mut batch = Vec::with_capacity(max_items.min(32));
                batch.push(first);
                while batch.len() < max_items {
                    match self.rx.try_recv() {
                        Ok(item) => batch.push(item),
                        Err(_) => break,
                    }
                }
                dst.set_buffer(batch.into());
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Poll::Ready(None) => Poll::Ready(Ok(StreamResult::Dropped)),
            Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct AbortOnDropTask(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDropTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct BodyWithKeepalive<B, K> {
    inner: B,
    _keepalive: K,
}

impl<B, K> Body for BodyWithKeepalive<B, K>
where
    B: Body<Data = Bytes> + Unpin,
    K: Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

fn upgrade_engine(state: &PolicyState) -> Result<Arc<Engine>, types::EngineError> {
    state
        .engine
        .upgrade()
        .ok_or_else(|| types::EngineError::Closed("engine has stopped".into()))
}

impl wit_engine::HostTcpConnection for PolicyState {
    fn drop(&mut self, rep: Resource<HostTcpConnection>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

impl wit_engine::HostTcpConnectionWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn read(
        accessor: &Accessor<PolicyState, Self>,
        self_: Resource<HostTcpConnection>,
        max_bytes: u32,
    ) -> Result<Vec<u8>, types::EngineError> {
        let reader = accessor.with(|mut store| {
            let state = store.get();
            state
                .table
                .get(&self_)
                .map(|conn| conn.reader.clone())
                .map_err(|_| types::EngineError::Closed("tcp connection closed".into()))
        })?;
        let cap = (max_bytes as usize).clamp(1, MAX_TCP_READ_CHUNK);
        let mut guard = reader.lock().await;
        let TcpReader { half, scratch } = &mut *guard;
        scratch.clear();
        if scratch.capacity() < cap {
            scratch.reserve(cap);
        }
        let mut limited = (&mut *scratch).limit(cap);
        let n = half
            .read_buf(&mut limited)
            .await
            .map_err(|err| types::EngineError::Io(err.to_string()))?;
        if n == 0 {
            *scratch = Vec::new();
            return Ok(Vec::new());
        }
        Ok(scratch.to_vec())
    }

    async fn write(
        accessor: &Accessor<PolicyState, Self>,
        self_: Resource<HostTcpConnection>,
        data: Vec<u8>,
    ) -> Result<(), types::EngineError> {
        let writer = accessor.with(|mut store| {
            let state = store.get();
            state
                .table
                .get(&self_)
                .map(|conn| conn.writer.clone())
                .map_err(|_| types::EngineError::Closed("tcp connection closed".into()))
        })?;
        let mut guard = writer.lock().await;
        guard
            .write_all(&data)
            .await
            .map_err(|err| types::EngineError::Io(err.to_string()))?;
        guard
            .flush()
            .await
            .map_err(|err| types::EngineError::Io(err.to_string()))?;
        Ok(())
    }

    async fn shutdown(
        accessor: &Accessor<PolicyState, Self>,
        self_: Resource<HostTcpConnection>,
    ) -> Result<(), types::EngineError> {
        let writer = accessor.with(|mut store| {
            let state = store.get();
            state
                .table
                .get(&self_)
                .map(|conn| conn.writer.clone())
                .map_err(|_| types::EngineError::Closed("tcp connection closed".into()))
        })?;
        let mut guard = writer.lock().await;
        guard
            .shutdown()
            .await
            .map_err(|err| types::EngineError::Io(err.to_string()))?;
        Ok(())
    }
}

impl wit_engine::Host for PolicyState {
    fn create_outbound(
        &mut self,
        config: types::OutboundConfig,
    ) -> Result<types::OutboundId, types::EngineError> {
        let engine = upgrade_engine(self)?;
        let spec = outbound_config_from_wit(config)?;
        let id = engine.create_outbound(spec).map_err(map_engine_error)?;
        Ok(outbound_id_to_wit(id))
    }

    fn create_dns_resolver(
        &mut self,
        config: types::DnsResolverConfig,
    ) -> Result<types::DnsResolverId, types::EngineError> {
        let engine = upgrade_engine(self)?;
        let spec = dns_resolver_config_from_wit(config)?;
        let id = engine.create_dns_resolver(spec).map_err(map_engine_error)?;
        Ok(dns_resolver_id_to_wit(id))
    }

    fn create_slot(
        &mut self,
        initial: types::OutboundId,
    ) -> Result<types::SlotId, types::EngineError> {
        let engine = upgrade_engine(self)?;
        let initial = outbound_id_from_wit(initial)?;
        let slot = engine
            .create_outbound_slot(initial)
            .map_err(map_engine_error)?;
        Ok(slot_id_to_wit(slot))
    }

    fn replace_slot(
        &mut self,
        slot_id: types::SlotId,
        next_outbound: types::OutboundId,
    ) -> Result<types::OutboundId, types::EngineError> {
        let engine = upgrade_engine(self)?;
        let slot = slot_id_from_wit(slot_id)?;
        let next = outbound_id_from_wit(next_outbound)?;
        let prev = engine
            .replace_outbound_slot(slot, next)
            .map_err(map_engine_error)?;
        Ok(outbound_id_to_wit(prev))
    }

    fn delete_slot(
        &mut self,
        slot_id: types::SlotId,
    ) -> Result<types::OutboundId, types::EngineError> {
        let engine = upgrade_engine(self)?;
        let slot = slot_id_from_wit(slot_id)?;
        let prev = engine
            .delete_outbound_slot(slot)
            .map_err(map_engine_error)?;
        Ok(outbound_id_to_wit(prev))
    }

    fn log(&mut self, level: types::LogLevel, message: String) {
        match level {
            types::LogLevel::Trace => tracing::trace!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Debug => tracing::debug!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Info => tracing::info!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Warn => tracing::warn!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Error => tracing::error!(target: "plumbd::policy", "{message}"),
        }
    }

    fn set_default_http_outbound(
        &mut self,
        target: Option<types::OutboundTarget>,
    ) -> Result<(), types::EngineError> {
        let resolved = target.map(outbound_target_from_wit).transpose()?;
        if let Some(target) = resolved {
            let engine = upgrade_engine(self)?;
            engine
                .validate_outbound_target(target)
                .map_err(map_engine_error)?;
        }
        *self.default_http_outbound.write() = resolved;
        Ok(())
    }

    fn sessions(&mut self) -> Vec<types::SessionSnapshot> {
        let Ok(engine) = upgrade_engine(self) else {
            return Vec::new();
        };
        engine
            .sessions()
            .iter()
            .map(session_snapshot_to_wit)
            .collect()
    }

    fn close_session(&mut self, session_id: types::SessionId) -> bool {
        let Ok(engine) = upgrade_engine(self) else {
            return false;
        };
        let Ok(id) = session_id_from_wit(session_id) else {
            return false;
        };
        engine.close_session(id)
    }

    fn reset_pools(&mut self) {
        if let Ok(engine) = upgrade_engine(self) {
            engine.reset_pools();
        }
    }
}

impl wit_engine::HostWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn create_inbound(
        accessor: &Accessor<PolicyState, Self>,
        config: types::InboundConfig,
    ) -> Result<types::InboundCreated, types::EngineError> {
        let (engine, policy) = accessor.with(|mut store| {
            let state = store.get();
            Ok::<_, types::EngineError>((upgrade_engine(state)?, state.policy.clone()))
        })?;
        let (id, addr) = match inbound_config_from_wit(config)? {
            Inbound::Dns {
                listen,
                udp,
                tcp,
                resolver,
            } => {
                engine
                    .create_dns_inbound(
                        listen,
                        udp,
                        tcp,
                        plumbd_engine::DnsTarget::Forward(resolver),
                    )
                    .await
            }
            Inbound::Session(spec) => {
                engine
                    .create_inbound(spec, plumbd_engine::Handlers::both(policy))
                    .await
            }
        }
        .map_err(map_engine_error)?;
        let address = match addr {
            InboundAddress::Socket(sock) => types::InboundAddress::Socket(sock.to_string()),
            InboundAddress::Tun(name) => types::InboundAddress::Tun(name),
        };
        Ok(types::InboundCreated {
            id: inbound_id_to_wit(id),
            address,
        })
    }

    async fn resolve_host(
        accessor: &Accessor<PolicyState, Self>,
        resolver_id: types::DnsResolverId,
        host: String,
    ) -> Result<Vec<String>, types::EngineError> {
        let resolver = dns_resolver_id_from_wit(resolver_id)?;
        let (engine, driver_ctx) = accessor.with(|mut store| {
            let state = store.get();
            Ok::<_, types::EngineError>((upgrade_engine(state)?, state.driver_ctx.clone()))
        })?;
        let ips = engine
            .resolve_ips(&driver_ctx, resolver, &host)
            .await
            .map_err(map_engine_error)?;
        Ok(ips.into_iter().map(|ip| ip.to_string()).collect())
    }

    async fn exchange_dns(
        accessor: &Accessor<PolicyState, Self>,
        resolver_id: types::DnsResolverId,
        query: Vec<u8>,
    ) -> Result<Vec<u8>, types::EngineError> {
        let resolver = dns_resolver_id_from_wit(resolver_id)?;
        let (engine, driver_ctx) = accessor.with(|mut store| {
            let state = store.get();
            Ok::<_, types::EngineError>((upgrade_engine(state)?, state.driver_ctx.clone()))
        })?;
        engine
            .exchange_dns(&driver_ctx, resolver, &query)
            .await
            .map_err(map_engine_error)
    }

    async fn drain_resource(
        accessor: &Accessor<PolicyState, Self>,
        resource_id: types::ResourceId,
        timeout_ms: Option<u64>,
    ) -> Result<bool, types::EngineError> {
        let id = resource_id_from_wit(resource_id)?;
        let engine = accessor.with(|mut store| upgrade_engine(store.get()))?;
        let outcome = engine
            .drain_resource(id, timeout_ms.map(Duration::from_millis))
            .await
            .map_err(map_engine_error)?;
        Ok(outcome == ShutdownOutcome::Drained)
    }

    async fn abort_resource(
        accessor: &Accessor<PolicyState, Self>,
        resource_id: types::ResourceId,
    ) -> Result<(), types::EngineError> {
        let id = resource_id_from_wit(resource_id)?;
        let engine = accessor.with(|mut store| upgrade_engine(store.get()))?;
        engine.abort_resource(id).await.map_err(map_engine_error)
    }

    async fn sniff_session(
        accessor: &Accessor<PolicyState, Self>,
        session_id: types::SessionId,
        config: types::SniffConfig,
    ) -> Result<Option<types::SniffInfo>, types::EngineError> {
        let session = session_id_from_wit(session_id)?;
        let config = sniff_config_from_wit(config);
        let tx = accessor
            .with(|mut store| store.get().policy.sniffers.lock().get(&session).cloned())
            .ok_or_else(|| {
                types::EngineError::NotFound(format!("session {session} is not awaiting routing"))
            })?;
        let (reply, result) = oneshot::channel();
        tx.send(crate::SniffRequest { config, reply })
            .await
            .map_err(|_| types::EngineError::Closed("route finished".into()))?;
        let sniffed = result
            .await
            .map_err(|_| types::EngineError::Closed("route finished".into()))?
            .map_err(map_engine_error)?;
        Ok(sniffed.as_ref().map(sniff_info_to_wit))
    }

    async fn send_http(
        accessor: &Accessor<PolicyState, Self>,
        target: types::OutboundTarget,
        req: Resource<WasiRequest>,
    ) -> Result<Resource<WasiResponse>, ErrorCode> {
        let (io_result_tx, io_result_rx) = oneshot::channel::<Result<(), HttpError>>();
        // Always consume `req` from the resource table and wire its completion
        // future first so early target/engine errors never leak the resource or
        // leave the guest's `request.new` future hanging.
        let (engine, driver_ctx, http_req, options) = match accessor.with(|mut store| {
            let wasi_req = store
                .get()
                .table
                .delete(req)
                .map_err(|err| ErrorCode::InternalError(Some(err.to_string())))?;
            let getter = store.getter();
            let (http_req, options) = wasi_req
                .into_http_with_getter(
                    &mut store,
                    async move {
                        match io_result_rx.await {
                            Ok(res) => res,
                            Err(_) => Err(HttpError::InternalError(Some(
                                "HTTP connection I/O task terminated".into(),
                            ))),
                        }
                    },
                    move |data| getter(data).http(),
                )
                .map_err(|err| match err.downcast() {
                    Ok(code) => code,
                    Err(other) => ErrorCode::InternalError(Some(other.to_string())),
                })?;
            let state = store.get();
            let engine = state
                .engine
                .upgrade()
                .ok_or(ErrorCode::ConnectionTerminated)?;
            Ok::<_, ErrorCode>((engine, state.driver_ctx.clone(), http_req, options))
        }) {
            Ok(tuple) => tuple,
            Err(code) => {
                let _ = io_result_tx.send(Err(HttpError::from(code.clone())));
                return Err(code);
            }
        };

        let target = match outbound_target_from_wit(target) {
            Ok(target) => target,
            Err(err) => {
                let code =
                    ErrorCode::InternalError(Some(format!("invalid outbound target: {err:?}")));
                let _ = io_result_tx.send(Err(HttpError::from(code.clone())));
                return Err(code);
            }
        };

        let (res, io) = match send_http_via_outbound(
            &driver_ctx,
            &engine,
            target,
            http_req,
            options.as_deref().copied(),
        )
        .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let code = http_error_to_code(&err);
                let _ = io_result_tx.send(Err(err));
                return Err(code);
            }
        };

        let mut io = Box::pin(io);
        let (parts, body) = res.into_parts();
        match io
            .as_mut()
            .poll(&mut TaskContext::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(())) => {
                let _ = io_result_tx.send(Ok(()));
                let http_res = http::Response::from_parts(parts, body);
                accessor.with(|mut store| {
                    let state = store.get();
                    let (wasi_res, _res_io) =
                        WasiResponse::from_http(&mut state.http_hooks, http_res);
                    state
                        .table
                        .push(wasi_res)
                        .map_err(|err| ErrorCode::InternalError(Some(err.to_string())))
                })
            }
            Poll::Ready(Err(err)) => {
                let code = http_error_to_code(&err);
                let _ = io_result_tx.send(Err(err));
                Err(code)
            }
            Poll::Pending => {
                let io_ctx = driver_ctx.clone();
                let (done_tx, done_rx) = oneshot::channel::<()>();
                let Ok(work_guard) = driver_ctx.track() else {
                    let _ = io_result_tx.send(Err(HttpError::ConnectionTerminated));
                    return Err(ErrorCode::ConnectionTerminated);
                };
                let handle = tokio::spawn(async move {
                    let _work_guard = work_guard;
                    let _done_tx = done_tx;
                    let res = io_ctx
                        .run(io)
                        .await
                        .unwrap_or(Err(HttpError::ConnectionTerminated));
                    let _ = io_result_tx.send(res);
                });
                let keepalive = Arc::new(AbortOnDropTask(handle));
                // Keep the connection I/O driver alive in the store until it completes
                // (matching `wasmtime_wasi_http::p3::host::handler::send`) so dropping
                // the response early does not silently abort an in-flight request upload.
                let store_keepalive = keepalive.clone();
                accessor
                    .spawn(async move |_| {
                        let _keepalive = store_keepalive;
                        let _ = done_rx.await;
                        Ok(())
                    })
                    .map_err(|err| ErrorCode::InternalError(Some(err.to_string())))?;
                let wrapped = BodyWithKeepalive {
                    inner: body,
                    _keepalive: keepalive,
                };
                let http_res = http::Response::from_parts(parts, wrapped);
                accessor.with(|mut store| {
                    let state = store.get();
                    let (wasi_res, _res_io) =
                        WasiResponse::from_http(&mut state.http_hooks, http_res);
                    state
                        .table
                        .push(wasi_res)
                        .map_err(|err| ErrorCode::InternalError(Some(err.to_string())))
                })
            }
        }
    }

    async fn connect_tcp(
        accessor: &Accessor<PolicyState, Self>,
        target: types::OutboundTarget,
        destination: types::Endpoint,
    ) -> Result<Resource<HostTcpConnection>, types::EngineError> {
        let target = outbound_target_from_wit(target)?;
        let destination = endpoint_from_wit(destination)?;
        let (engine, driver_ctx) = accessor.with(|mut store| {
            let state = store.get();
            Ok::<_, types::EngineError>((upgrade_engine(state)?, state.driver_ctx.clone()))
        })?;
        let conn = engine
            .dial_tcp_via(&driver_ctx, target, &destination)
            .await
            .map_err(map_engine_error)?;
        let io = conn
            .into_io(&driver_ctx)
            .await
            .map_err(plumbd_engine::EngineError::Core)
            .map_err(map_engine_error)?;
        accessor.with(|mut store| {
            store
                .get()
                .table
                .push(HostTcpConnection::new(io))
                .map_err(|err| types::EngineError::Other(err.to_string()))
        })
    }

    fn session_events(
        mut store: Access<'_, PolicyState, Self>,
    ) -> wasmtime::Result<StreamReader<types::SessionEvent>> {
        let rx = if let Ok(engine) = upgrade_engine(store.get()) {
            let sub = engine.subscribe_events();
            let driver_ctx = store.get().driver_ctx.clone();
            spawn_session_event_bridge(&driver_ctx, sub, SESSION_EVENT_BUFFER)
        } else {
            let (_tx, rx) = mpsc::channel(1);
            rx
        };
        StreamReader::new(&mut store, SessionEventProducer { rx })
    }
}

fn spawn_session_event_bridge(
    driver_ctx: &plumbd_core::Context,
    mut sub: tokio::sync::broadcast::Receiver<plumbd_engine::EngineEvent>,
    buffer: usize,
) -> mpsc::Receiver<types::SessionEvent> {
    let (tx, rx) = mpsc::channel(buffer);
    let _ = driver_ctx.spawn(async move {
        loop {
            let event = tokio::select! {
                biased;
                () = tx.closed() => break,
                received = sub.recv() => received,
            };
            match event {
                Ok(ev) => {
                    if tx.send(session_event_to_wit(&ev)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    if tx.send(types::SessionEvent::Lagged(skipped)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{Context, Endpoint, TrafficSnapshot, TransportProtocol};
    use plumbd_engine::{EngineEvent, InboundId, SessionId, SessionSnapshot};
    use std::num::NonZeroU64;

    fn sample_event(id: u64) -> EngineEvent {
        EngineEvent::SessionOpened(SessionSnapshot {
            id: SessionId::from_raw(NonZeroU64::new(id).unwrap()),
            inbound: InboundId::from_raw(NonZeroU64::new(1).unwrap()),
            outbound: None,
            protocol: TransportProtocol::Tcp,
            source: "127.0.0.1:40000".parse().unwrap(),
            destination: Endpoint::Ip("127.0.0.1:80".parse().unwrap()),
            traffic: TrafficSnapshot {
                tx_bytes: 0,
                rx_bytes: 0,
                tx_packets: 0,
                rx_packets: 0,
            },
        })
    }

    #[tokio::test]
    async fn session_event_bridge_emits_lagged_marker_on_broadcast_overflow() {
        let (ctx, cancel) = Context::root();
        let (btx, brx) = tokio::sync::broadcast::channel(2);

        // Overflow the broadcast buffer before the bridge drains it so recv() observes Lagged(3).
        for id in 1..=5 {
            let _ = btx.send(sample_event(id));
        }

        let mut rx = spawn_session_event_bridge(&ctx, brx, 8);
        match rx.recv().await {
            Some(types::SessionEvent::Lagged(skipped)) => assert_eq!(skipped, 3),
            other => panic!("expected Lagged(3), got {other:?}"),
        }
        match rx.recv().await {
            Some(types::SessionEvent::Opened(snap)) => assert_eq!(snap.id.raw, 4),
            other => panic!("expected Opened(4), got {other:?}"),
        }
        match rx.recv().await {
            Some(types::SessionEvent::Opened(snap)) => assert_eq!(snap.id.raw, 5),
            other => panic!("expected Opened(5), got {other:?}"),
        }

        drop(btx);
        assert!(rx.recv().await.is_none());
        cancel.cancel();
        ctx.wait().await;
    }
}
