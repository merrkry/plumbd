mod pool;

use crate::{
    PolicyState,
    bindings::{borrow_handle, types, wit_engine},
};
use bytes::Bytes;
use core::pin::Pin;
use core::task::{Context as TaskContext, Poll, Waker, ready};
use http::{Request, Response};
use http_body::Body;
use http_body_util::BodyExt as _;
use plumbd_core::Context;
use plumbd_engine::Outbound;
use plumbd_proto::tls;
use pool::{Connection, Pool};
use std::{sync::Arc, time::Duration};
use tokio::sync::{oneshot, watch};
use wasmtime::component::{Accessor, HasSelf, Resource};
use wasmtime_wasi_http::{
    Error, RequestOptions, WasiBody, WasiHttpHooks, WasiHttpView as _,
    p3::{Request as WasiRequest, Response as WasiResponse, bindings::http::types::ErrorCode},
};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_BETWEEN_BYTES_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct HttpTrust {
    config: Arc<rustls::ClientConfig>,
    pool: Pool,
}

impl HttpTrust {
    fn new(pem: Option<&[u8]>) -> Result<Self, types::EngineError> {
        let config = tls::client_config(pem, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .map_err(|e| types::EngineError::InvalidConfig(e.to_string()))?;
        Ok(Self {
            config: Arc::new(config),
            pool: Pool::default(),
        })
    }
}

impl Default for HttpTrust {
    fn default() -> Self {
        Self::new(None).unwrap_or_else(|err| unreachable!("built-in HTTP roots: {err:?}"))
    }
}

impl wit_engine::HostHttpTrust for PolicyState {
    fn from_pem(&mut self, ca_pem: Vec<u8>) -> Result<Resource<HttpTrust>, types::EngineError> {
        self.push(HttpTrust::new(Some(&ca_pem))?)
    }

    fn drop(&mut self, trust: Resource<HttpTrust>) -> wasmtime::Result<()> {
        self.table.delete(trust)?;
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct HttpTarget {
    outbound: Outbound,
    trust: HttpTrust,
}

impl PolicyState {
    pub(crate) fn http_target(
        &self,
        target: wit_engine::HttpTarget,
    ) -> Result<HttpTarget, types::EngineError> {
        let outbound = borrow_handle(&self.table, &target.outbound)?;
        if !outbound.is_admitting() {
            return Err(types::EngineError::Closed("outbound is closed".into()));
        }
        let trust = match target.trust {
            Some(handle) => borrow_handle(&self.table, &handle)?,
            None => self.http_hooks.builtin.clone(),
        };
        Ok(HttpTarget { outbound, trust })
    }
}

/// Hooks plugged into `wasmtime_wasi_http` so standard `wasi:http/client@0.3.0`
/// calls route exclusively through the policy-configured default outbound.
/// When no default outbound is configured, requests fail with
/// `Error::ConfigurationError` instead of bypassing Plumbd onto OS sockets.
pub(crate) struct PlumbdHttpHooks {
    pub(crate) driver_ctx: Context,
    pub(crate) builtin: HttpTrust,
    pub(crate) default_target: Option<HttpTarget>,
}

impl WasiHttpHooks for PlumbdHttpHooks {
    fn send_request(
        &mut self,
        request: Request<WasiBody>,
        options: Option<RequestOptions>,
        _fut: Completion,
    ) -> Box<dyn Future<Output = Result<(Response<WasiBody>, Completion), Error>> + Send> {
        let driver_ctx = self.driver_ctx.clone();
        let target = self.default_target.clone();

        Box::new(async move {
            let Some(target) = target else {
                return Err(Error::ConfigurationError);
            };
            let (res, io) = send_http_via_outbound(&driver_ctx, target, request, options).await?;
            Ok((res.map(|body| body.boxed_unsync()), io))
        })
    }
}

/// Incoming HTTP response body enforcing `between_bytes_timeout`.
pub(crate) struct OutboundResponseBody {
    incoming: hyper::body::Incoming,
    _activity: Option<watch::Receiver<()>>,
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

type Completion = Box<dyn Future<Output = Result<(), Error>> + Send>;

/// The HTTP/2 socket can outlive every exchange. Resolve WASI request.new
/// when Hyper consumes this upload, including trailers, even if the peer
/// sends its response before the upload finishes.
struct Upload {
    body: WasiBody,
    done: Option<oneshot::Sender<()>>,
    _activity: watch::Receiver<()>,
}

impl Body for Upload {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Error>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        if matches!(frame, Some(Err(_))) {
            self.done.take();
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if self.body.is_end_stream()
            && let Some(done) = self.done.take()
        {
            let _ = done.send(());
        }
    }
}

async fn send_http_via_outbound(
    driver_ctx: &Context,
    target: HttpTarget,
    mut req: Request<WasiBody>,
    options: Option<RequestOptions>,
) -> Result<(Response<OutboundResponseBody>, Completion), Error> {
    let mut connect_timeout = options
        .and_then(|r| r.connect_timeout)
        .unwrap_or(DEFAULT_CONNECT_TIMEOUT);
    let mut first_byte_timeout = options
        .and_then(|r| r.first_byte_timeout)
        .unwrap_or(DEFAULT_FIRST_BYTE_TIMEOUT);
    let between_bytes_timeout = options
        .and_then(|r| r.between_bytes_timeout)
        .unwrap_or(DEFAULT_BETWEEN_BYTES_TIMEOUT);

    let response = |incoming, activity| {
        let mut timeout = tokio::time::interval(between_bytes_timeout.max(Duration::from_nanos(1)));
        timeout.reset();
        OutboundResponseBody {
            incoming,
            timeout,
            _activity: activity,
        }
    };
    let mut retried = false;
    let mut connection = loop {
        let start = tokio::time::Instant::now();
        let connection =
            tokio::time::timeout(connect_timeout, target.connect(driver_ctx, req.uri()))
                .await
                .map_err(|_| Error::ConnectionTimeout)??;
        connect_timeout = connect_timeout.saturating_sub(start.elapsed());
        let (mut sender, activity) = match connection {
            Connection::Exclusive(pair) => break pair,
            Connection::Shared(sender, activity) => (sender, activity),
        };

        let host = req.headers_mut().remove(http::header::HOST);
        let version = std::mem::replace(req.version_mut(), http::Version::HTTP_2);
        let (done, completion) = oneshot::channel();
        let outgoing = req.map(|body| Upload {
            body,
            done: Some(done),
            _activity: activity.clone(),
        });
        let start = tokio::time::Instant::now();
        let mut err =
            match tokio::time::timeout(first_byte_timeout, sender.try_send_request(outgoing))
                .await
                .map_err(|_| Error::ConnectionReadTimeout)?
            {
                Ok(res) => {
                    return Ok((
                        res.map(|body| response(body, Some(activity))),
                        Box::new(async move {
                            completion.await.map_err(|_| Error::ConnectionTerminated)
                        }),
                    ));
                }
                Err(err) => err,
            };

        // GOAWAY can race checkout. Only Hyper returning the original request
        // proves it was never serialized. The next ALPN result may be HTTP/1.1.
        let Some(unsent) = err.take_message().filter(|_| !retried) else {
            return Err(err.into_error().into());
        };
        retried = true;
        first_byte_timeout = first_byte_timeout.saturating_sub(start.elapsed());
        req = unsent.map(|mut upload| {
            upload.done.take();
            std::mem::take(&mut upload.body)
        });
        *req.version_mut() = version;
        if let Some(host) = host {
            req.headers_mut().insert(http::header::HOST, host);
        }
    };

    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    *req.uri_mut() = http::Uri::builder()
        .path_and_query(path_and_query)
        .build()
        .map_err(|_| Error::HttpRequestUriInvalid)?;

    let send = tokio::time::timeout(first_byte_timeout, connection.sender.send_request(req));
    tokio::pin!(send);
    let mut finished = false;
    let res = tokio::select! {
        result = &mut send => result,
        result = &mut connection.driver => {
            result.map_err(Error::from)?;
            finished = true;
            send.await
        }
    }
    .map_err(|_| Error::ConnectionReadTimeout)?
    .map_err(Error::from)?;
    let res = res.map(|body| response(body, None));
    let ctx = driver_ctx.clone();
    let pool = target.trust.pool;
    Ok((
        res,
        Box::new(async move {
            if finished {
                return Ok(());
            }
            // Keep driving both directions until Hyper can accept a new request.
            // The WASI completion future belongs to this exchange, not the socket.
            let result = tokio::select! {
                result = &mut connection.driver => result,
                ready = connection.sender.ready() => {
                    if ready.is_ok() {
                        pool.park(&ctx, connection);
                        return Ok(());
                    }
                    connection.driver.await
                }
            };
            result.map_err(|err| {
                if err.is_timeout() {
                    Error::HttpResponseTimeout
                } else {
                    err.into()
                }
            })
        }),
    ))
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
    target: wit_engine::HttpTarget,
    req: Resource<WasiRequest>,
) -> Result<Resource<WasiResponse>, ErrorCode> {
    let (io_result_tx, io_result_rx) = oneshot::channel::<Result<(), Error>>();
    // Always consume `req` from the resource table and wire its completion
    // future first so early target/engine errors never leak the resource or
    // leave the guest's `request.new` future hanging.
    let (target, driver_ctx, http_req, options) = match accessor.with(|mut store| {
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
        let target = state
            .http_target(target)
            .map_err(|_| ErrorCode::ConnectionTerminated)?;
        Ok::<_, ErrorCode>((target, state.driver_ctx.clone(), http_req, options))
    }) {
        Ok(tuple) => tuple,
        Err(code) => {
            let _ = io_result_tx.send(Err(Error::from(code.clone())));
            return Err(code);
        }
    };

    let (res, io) =
        match send_http_via_outbound(&driver_ctx, target, http_req, options.as_deref().copied())
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let code = http_error_to_code(&err);
                let _ = io_result_tx.send(Err(err));
                return Err(code);
            }
        };

    let mut io = Box::into_pin(io);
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

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use plumbd_core::DefaultPlatformHost;
    use plumbd_engine::Engine;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

    #[tokio::test]
    async fn only_unsent_http2_requests_retry_after_goaway() {
        tokio::time::timeout(Duration::from_secs(10), rotate_connection())
            .await
            .unwrap();
    }

    async fn rotate_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let ca = identity.cert.pem();
        let accept = async |alpn: &[u8]| {
            let config = tls::server_config(
                ca.as_bytes(),
                identity.signing_key.serialize_pem().as_bytes(),
                vec![alpn.to_vec()],
            )
            .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap()
        };
        let engine = Engine::new(Arc::new(DefaultPlatformHost));
        let target = HttpTarget {
            outbound: engine.system().outbound().unwrap(),
            trust: HttpTrust::new(Some(ca.as_bytes())).unwrap(),
        };
        let (ctx, _cancel) = Context::root();
        let request = || {
            Request::post(format!("https://{authority}/post?q=1"))
                .header(http::header::HOST, &authority)
                .body(
                    Full::new(Bytes::from_static(b"payload"))
                        .map_err(|e| match e {})
                        .boxed_unsync(),
                )
                .unwrap()
        };
        let post = request();
        let uri = post.uri().clone();
        let (initial, tls) = tokio::join!(target.connect(&ctx, &uri), accept(b"h2"));
        drop(initial.unwrap());
        let mut peer = h2::server::handshake(tls).await.unwrap();

        // A reset after the peer received the request must never replay a POST.
        let reset = async {
            let (received, mut reply) = peer.accept().await.unwrap().unwrap();
            assert_eq!(received.method(), http::Method::POST);
            reply.send_reset(h2::Reason::CANCEL);
            panic!("unexpected second stream: {:?}", peer.accept().await);
        };
        tokio::select! {
            result = send_http_via_outbound(&ctx, target.clone(), request(), None) => {
                assert!(matches!(result, Err(Error::Hyper(_))));
            }
            _ = reset => unreachable!(),
        }

        // Stop polling the caller while the pool hands it a sender. A second
        // checkout on the same queue confirms the first one was served.
        let mut send = std::pin::pin!(send_http_via_outbound(&ctx, target.clone(), post, None));
        assert!(
            send.as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        let Connection::Shared(sender, _) = target.connect(&ctx, &uri).await.unwrap() else {
            panic!("expected a shared HTTP/2 connection");
        };
        peer.abrupt_shutdown(h2::Reason::NO_ERROR);
        assert!(peer.accept().await.is_none());
        ctx.wait().await;
        assert!(sender.is_closed());

        // The replacement peer only offers HTTP/1.1.
        let server = async {
            let mut socket = BufReader::new(accept(b"http/1.1").await);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(socket.read_line(&mut headers).await.unwrap(), 0);
            }
            assert!(headers.starts_with("POST /post?q=1 HTTP/1.1\r\n"));
            assert!(
                headers
                    .to_ascii_lowercase()
                    .contains(&format!("\r\nhost: {authority}\r\n"))
            );
            let mut body = [0; 7];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"payload");
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            socket.shutdown().await.unwrap();
        };
        let client = async {
            let (res, io) = send.await.unwrap();
            assert_eq!(res.status(), 204);
            Box::into_pin(io).await.unwrap();
        };
        tokio::join!(client, server);
    }
}
