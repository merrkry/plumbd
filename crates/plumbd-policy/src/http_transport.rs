use crate::{
    PolicyState,
    bindings::borrow_handle,
    io::{BoxStream, IoStream},
};
use bytes::Bytes;
use core::pin::Pin;
use core::task::{Context as TaskContext, Poll, Waker, ready};
use http::{Request, Response, uri::Scheme};
use http_body::Body;
use http_body_util::BodyExt as _;
use hyper::client::conn::http1;
use plumbd_core::{Context, Endpoint, TcpIo};
use plumbd_engine::{Outbound, OutboundId};
use rustls::pki_types::ServerName;
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::{Mutex, oneshot};
use wasmtime::component::{Accessor, HasSelf, Resource};
use wasmtime_wasi_http::{
    Error, RequestOptions, WasiBody, WasiHttpHooks, WasiHttpView as _,
    io::TokioIo,
    p3::{Request as WasiRequest, Response as WasiResponse, bindings::http::types::ErrorCode},
};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_BETWEEN_BYTES_TIMEOUT: Duration = Duration::from_secs(60);

fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let config = plumbd_proto::tls::client_config(None, Vec::new())
                .unwrap_or_else(|err| unreachable!("static root TLS config must be valid: {err}"));
            Arc::new(config)
        })
        .clone()
}

type Connection = (
    http1::SendRequest<WasiBody>,
    http1::Connection<TokioIo<BoxStream>, WasiBody>,
);

#[derive(PartialEq)]
struct PoolKey {
    outbound: OutboundId,
    tls: bool,
    authority: http::uri::Authority,
}

struct Idle {
    key: PoolKey,
    checkout: oneshot::Sender<oneshot::Sender<Connection>>,
}

/// A policy owns only the checkout channels. Dropping or evicting an entry
/// wakes the task watching the socket, including during store teardown.
#[derive(Clone, Default)]
pub(crate) struct HttpPool(Arc<Mutex<VecDeque<Idle>>>);

impl HttpPool {
    async fn take(&self, key: &PoolKey) -> Option<Connection> {
        loop {
            let entry = {
                let mut idle = self.0.lock().await;
                let i = idle.iter().rposition(|e| e.key == *key)?;
                idle.remove(i)?
            };
            let (tx, rx) = oneshot::channel();
            if entry.checkout.send(tx).is_ok()
                && let Ok(pair) = rx.await
            {
                return Some(pair);
            }
        }
    }

    async fn put(
        &self,
        ctx: &Context,
        key: PoolKey,
        (sender, mut conn): Connection,
        invalidated: impl Future<Output = ()> + Send + 'static,
    ) {
        const MAX_IDLE: usize = 32;
        const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
        let (checkout, request) = oneshot::channel::<oneshot::Sender<Connection>>();
        let mut idle = self.0.lock().await;
        let worker = ctx.spawn(async move {
            tokio::select! {
                biased;
                _ = invalidated => {},
                _ = &mut conn => {},
                _ = tokio::time::sleep(IDLE_TIMEOUT) => {},
                result = request => {
                    if let Ok(tx) = result {
                        let _ = tx.send((sender, conn));
                    }
                }
            }
        });
        if worker.is_ok() {
            idle.retain(|entry| !entry.checkout.is_closed());
            if idle.len() == MAX_IDLE {
                idle.pop_front();
            }
            idle.push_back(Idle { key, checkout });
        }
    }
}

/// Hooks plugged into `wasmtime_wasi_http` so standard `wasi:http/client@0.3.0`
/// calls route exclusively through the policy-configured default outbound.
/// When no default outbound is configured, requests fail with
/// `Error::ConfigurationError` instead of bypassing Plumbd onto OS sockets.
pub(crate) struct PlumbdHttpHooks {
    pub(crate) driver_ctx: Context,
    pub(crate) pool: HttpPool,
    pub(crate) default_outbound: Option<Outbound>,
}

impl WasiHttpHooks for PlumbdHttpHooks {
    fn send_request(
        &mut self,
        request: Request<WasiBody>,
        options: Option<RequestOptions>,
        fut: Box<dyn Future<Output = Result<(), Error>> + Send>,
    ) -> Box<
        dyn Future<
                Output = Result<
                    (
                        Response<WasiBody>,
                        Box<dyn Future<Output = Result<(), Error>> + Send>,
                    ),
                    Error,
                >,
            > + Send,
    > {
        let _ = fut;
        let driver_ctx = self.driver_ctx.clone();
        let target = self.default_outbound.clone();
        let pool = self.pool.clone();

        Box::new(async move {
            let Some(target) = target else {
                return Err(Error::ConfigurationError);
            };
            let (res, io) =
                send_http_via_outbound(&driver_ctx, pool, target, request, options).await?;
            Ok((
                res.map(|body| body.boxed_unsync()),
                Box::new(io) as Box<dyn Future<Output = Result<(), Error>> + Send>,
            ))
        })
    }
}

/// Incoming HTTP/1.1 response body enforcing `between_bytes_timeout`.
pub(crate) struct OutboundResponseBody {
    incoming: hyper::body::Incoming,
    timeout: tokio::time::Interval,
}

impl Body for OutboundResponseBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.as_mut().incoming).poll_frame(cx) {
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => {
                let err = if err.is_timeout() {
                    Error::HttpResponseTimeout
                } else {
                    Error::from(err)
                };
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                self.timeout.reset();
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Pending => {
                ready!(self.timeout.poll_tick(cx));
                Poll::Ready(Some(Err(Error::ConnectionReadTimeout)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.incoming.size_hint()
    }
}

/// Execute an outgoing HTTP/1.1 (or HTTPS) request over a Plumbd outbound.
/// Preserves domain names in `Endpoint::Domain` for remote-DNS outbounds and binds
/// the underlying TCP stream to both `driver_ctx` and the resolved outbound's lifecycle.
async fn send_http_via_outbound(
    driver_ctx: &Context,
    pool: HttpPool,
    target: Outbound,
    mut req: Request<WasiBody>,
    options: Option<RequestOptions>,
) -> Result<
    (
        Response<OutboundResponseBody>,
        impl Future<Output = Result<(), Error>> + Send + use<>,
    ),
    Error,
> {
    let uri = req.uri();
    let authority = uri.authority().ok_or(Error::HttpRequestUriInvalid)?;
    let use_tls = uri.scheme() == Some(&Scheme::HTTPS);
    let port = authority
        .port_u16()
        .unwrap_or(if use_tls { 443 } else { 80 });
    let raw_host = authority.host();
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);

    let endpoint = match host_unbracketed.parse::<IpAddr>() {
        Ok(ip) => Endpoint::Ip(SocketAddr::new(ip, port)),
        Err(_) => Endpoint::Domain {
            host: host_unbracketed.to_owned(),
            port,
        },
    };

    let connect_timeout = options
        .and_then(|r| r.connect_timeout)
        .unwrap_or(DEFAULT_CONNECT_TIMEOUT);
    let first_byte_timeout = options
        .and_then(|r| r.first_byte_timeout)
        .unwrap_or(DEFAULT_FIRST_BYTE_TIMEOUT);
    let between_bytes_timeout = options
        .and_then(|r| r.between_bytes_timeout)
        .unwrap_or(DEFAULT_BETWEEN_BYTES_TIMEOUT);

    let key = PoolKey {
        outbound: target.id(),
        tls: use_tls,
        authority: authority.clone(),
    };
    let invalidated = target.pool_invalidated();
    let connect = async {
        if target.is_admitting()
            && let Some(connection) = pool.take(&key).await
        {
            return Ok(connection);
        }
        let stream: TcpIo = target
            .dial_tcp(driver_ctx, &endpoint)
            .await
            .map_err(map_dial_error)?
            .into_io(driver_ctx)
            .await
            .map_err(|err| map_dial_error(plumbd_engine::EngineError::Core(err)))?;

        let stream: BoxStream = if use_tls {
            let server_name = match &endpoint {
                Endpoint::Ip(addr) => ServerName::from(addr.ip()),
                Endpoint::Domain { host, .. } => {
                    ServerName::try_from(host.clone()).map_err(|_| Error::HttpRequestUriInvalid)?
                }
            };
            let connector = tokio_rustls::TlsConnector::from(tls_client_config());
            let tls_stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|_| Error::TlsProtocolError)?;
            tls_stream.boxed()
        } else {
            stream.boxed()
        };

        hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(Error::from)
    };

    let (mut sender, mut conn) = tokio::time::timeout(connect_timeout, connect)
        .await
        .map_err(|_| Error::ConnectionTimeout)??;

    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    *req.uri_mut() = http::Uri::builder()
        .path_and_query(path_and_query)
        .build()
        .map_err(|_| Error::HttpRequestUriInvalid)?;

    let send = tokio::time::timeout(first_byte_timeout, sender.send_request(req));
    tokio::pin!(send);
    let mut finished = false;
    let res = tokio::select! {
        result = &mut send => result,
        result = &mut conn => {
            result.map_err(Error::from)?;
            finished = true;
            send.await
        }
    }
    .map_err(|_| Error::ConnectionReadTimeout)?
    .map_err(Error::from)?;
    let mut timeout = tokio::time::interval(between_bytes_timeout.max(Duration::from_nanos(1)));
    timeout.reset();
    let res = res.map(|incoming| OutboundResponseBody { incoming, timeout });
    let ctx = driver_ctx.clone();
    Ok((res, async move {
        if finished {
            return Ok(());
        }
        // Keep driving both directions until Hyper can accept a new request.
        // The WASI completion future belongs to this exchange, not the socket.
        let result = tokio::select! {
            result = &mut conn => result,
            ready = sender.ready() => {
                if ready.is_ok() {
                    pool.put(&ctx, key, (sender, conn), invalidated).await;
                    return Ok(());
                }
                conn.await
            }
        };
        result.map_err(|err| {
            if err.is_timeout() {
                Error::HttpResponseTimeout
            } else {
                err.into()
            }
        })
    }))
}

fn map_dial_error(err: plumbd_engine::EngineError) -> Error {
    match err {
        plumbd_engine::EngineError::Stopped | plumbd_engine::EngineError::Closed => {
            Error::ConnectionTerminated
        }
        plumbd_engine::EngineError::Core(plumbd_core::CoreError::Io(io)) => match io.kind() {
            std::io::ErrorKind::ConnectionRefused => Error::ConnectionRefused,
            std::io::ErrorKind::TimedOut => Error::ConnectionTimeout,
            _ => Error::InternalError(Some(io.to_string())),
        },
        other => Error::InternalError(Some(other.to_string())),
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

fn push_response<B>(
    accessor: &Accessor<PolicyState, HasSelf<PolicyState>>,
    http_res: http::Response<B>,
) -> Result<Resource<WasiResponse>, ErrorCode>
where
    B: Body<Data = Bytes, Error = Error> + Send + 'static,
{
    accessor.with(|mut store| {
        let state = store.get();
        let (wasi_res, _res_io) = WasiResponse::from_http(&mut state.http_hooks, http_res);
        state
            .table
            .push(wasi_res)
            .map_err(|err| ErrorCode::InternalError(Some(err.to_string())))
    })
}

pub(crate) async fn send_http(
    accessor: &Accessor<PolicyState, HasSelf<PolicyState>>,
    target: Resource<Outbound>,
    req: Resource<WasiRequest>,
) -> Result<Resource<WasiResponse>, ErrorCode> {
    let (io_result_tx, io_result_rx) = oneshot::channel::<Result<(), Error>>();
    // Always consume `req` from the resource table and wire its completion
    // future first so early target/engine errors never leak the resource or
    // leave the guest's `request.new` future hanging.
    let (target, driver_ctx, pool, http_req, options) = match accessor.with(|mut store| {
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
                        Err(_) => Err(Error::InternalError(Some(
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
        let target =
            borrow_handle(&state.table, &target).map_err(|_| ErrorCode::ConnectionTerminated)?;
        Ok::<_, ErrorCode>((
            target,
            state.driver_ctx.clone(),
            state.http_hooks.pool.clone(),
            http_req,
            options,
        ))
    }) {
        Ok(tuple) => tuple,
        Err(code) => {
            let _ = io_result_tx.send(Err(Error::from(code.clone())));
            return Err(code);
        }
    };

    let (res, io) = match send_http_via_outbound(
        &driver_ctx,
        pool,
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
            push_response(accessor, http::Response::from_parts(parts, body))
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
                let _ = io_result_tx.send(Err(Error::ConnectionTerminated));
                return Err(ErrorCode::ConnectionTerminated);
            };
            let handle = tokio::spawn(async move {
                let _work_guard = work_guard;
                let _done_tx = done_tx;
                let res = io_ctx
                    .run(io)
                    .await
                    .unwrap_or(Err(Error::ConnectionTerminated));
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
            push_response(accessor, http::Response::from_parts(parts, wrapped))
        }
    }
}

fn http_error_to_code(err: &Error) -> wasmtime_wasi_http::p3::bindings::http::types::ErrorCode {
    use wasmtime_wasi_http::p3::bindings::http::types::{
        DnsErrorPayload, ErrorCode, FieldSizePayload, TlsAlertReceivedPayload,
    };

    match err {
        Error::DnsTimeout => ErrorCode::DnsTimeout,
        Error::DnsError { rcode, info_code } => ErrorCode::DnsError(DnsErrorPayload {
            rcode: rcode.clone(),
            info_code: *info_code,
        }),
        Error::DestinationNotFound => ErrorCode::DestinationNotFound,
        Error::DestinationUnavailable => ErrorCode::DestinationUnavailable,
        Error::DestinationIpProhibited => ErrorCode::DestinationIpProhibited,
        Error::DestinationIpUnroutable => ErrorCode::DestinationIpUnroutable,
        Error::ConnectionRefused => ErrorCode::ConnectionRefused,
        Error::ConnectionTerminated => ErrorCode::ConnectionTerminated,
        Error::ConnectionTimeout => ErrorCode::ConnectionTimeout,
        Error::ConnectionReadTimeout => ErrorCode::ConnectionReadTimeout,
        Error::ConnectionWriteTimeout => ErrorCode::ConnectionWriteTimeout,
        Error::ConnectionLimitReached => ErrorCode::ConnectionLimitReached,
        Error::TlsProtocolError | Error::Tls(_) => ErrorCode::TlsProtocolError,
        Error::TlsCertificateError => ErrorCode::TlsCertificateError,
        Error::TlsAlertReceived {
            alert_id,
            alert_message,
        } => ErrorCode::TlsAlertReceived(TlsAlertReceivedPayload {
            alert_id: *alert_id,
            alert_message: alert_message.clone(),
        }),
        Error::HttpRequestDenied => ErrorCode::HttpRequestDenied,
        Error::HttpRequestLengthRequired => ErrorCode::HttpRequestLengthRequired,
        Error::HttpRequestBodySize(v) => ErrorCode::HttpRequestBodySize(*v),
        Error::HttpRequestMethodInvalid => ErrorCode::HttpRequestMethodInvalid,
        Error::HttpRequestUriInvalid => ErrorCode::HttpRequestUriInvalid,
        Error::HttpRequestUriTooLong => ErrorCode::HttpRequestUriTooLong,
        Error::HttpRequestHeaderSectionSize(v) => ErrorCode::HttpRequestHeaderSectionSize(*v),
        Error::HttpRequestHeaderSize {
            field_name,
            field_size,
        } => ErrorCode::HttpRequestHeaderSize(Some(FieldSizePayload {
            field_name: field_name.clone(),
            field_size: *field_size,
        })),
        Error::HttpRequestTrailerSectionSize(v) => ErrorCode::HttpRequestTrailerSectionSize(*v),
        Error::HttpRequestTrailerSize {
            field_name,
            field_size,
        } => ErrorCode::HttpRequestTrailerSize(FieldSizePayload {
            field_name: field_name.clone(),
            field_size: *field_size,
        }),
        Error::HttpResponseIncomplete => ErrorCode::HttpResponseIncomplete,
        Error::HttpResponseHeaderSectionSize(v) => ErrorCode::HttpResponseHeaderSectionSize(*v),
        Error::HttpResponseHeaderSize {
            field_name,
            field_size,
        } => ErrorCode::HttpResponseHeaderSize(FieldSizePayload {
            field_name: field_name.clone(),
            field_size: *field_size,
        }),
        Error::HttpResponseBodySize(v) => ErrorCode::HttpResponseBodySize(*v),
        Error::HttpResponseTrailerSectionSize(v) => ErrorCode::HttpResponseTrailerSectionSize(*v),
        Error::HttpResponseTrailerSize {
            field_name,
            field_size,
        } => ErrorCode::HttpResponseTrailerSize(FieldSizePayload {
            field_name: field_name.clone(),
            field_size: *field_size,
        }),
        Error::HttpResponseTransferCoding(v) => ErrorCode::HttpResponseTransferCoding(v.clone()),
        Error::HttpResponseContentCoding(v) => ErrorCode::HttpResponseContentCoding(v.clone()),
        Error::HttpResponseTimeout => ErrorCode::HttpResponseTimeout,
        Error::HttpUpgradeFailed => ErrorCode::HttpUpgradeFailed,
        Error::HttpProtocolError => ErrorCode::HttpProtocolError,
        Error::LoopDetected => ErrorCode::LoopDetected,
        Error::ConfigurationError => ErrorCode::ConfigurationError,
        Error::InternalError(msg) => ErrorCode::InternalError(msg.clone()),
        other => ErrorCode::InternalError(Some(other.to_string())),
    }
}
