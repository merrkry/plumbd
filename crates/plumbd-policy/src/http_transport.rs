mod pool;

use crate::{
    PolicyState,
    bindings::{borrow_handle, types, wit_engine},
};
use bytes::Bytes;
use core::pin::Pin;
use core::task::{Context as TaskContext, Poll, ready};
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
    Error, RequestOptions, WasiBody, WasiHttp, WasiHttpHooks, WasiHttpView,
    p3::{
        Request as WasiRequest, Response as WasiResponse,
        bindings::http::{client::HostWithStore as _, types::ErrorCode},
    },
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

// Even a rejected target goes through WASI send so it consumes the request
// and resolves request.new without falling back to the default outbound.
#[derive(Clone)]
struct ExplicitTarget(Result<HttpTarget, types::EngineError>);

/// Standard WASI requests require the policy's default outbound. Without one
/// they fail with ConfigurationError instead of using OS sockets directly.
pub(crate) struct PlumbdHttpHooks {
    pub(crate) driver_ctx: Context,
    pub(crate) builtin: HttpTrust,
    pub(crate) default_target: Option<HttpTarget>,
}

impl WasiHttpHooks for PlumbdHttpHooks {
    fn send_request(
        &mut self,
        mut request: Request<WasiBody>,
        options: Option<RequestOptions>,
        _fut: Completion,
    ) -> Box<dyn Future<Output = Result<(Response<WasiBody>, Completion), Error>> + Send> {
        let driver_ctx = self.driver_ctx.clone();
        let target = match request.extensions_mut().remove::<ExplicitTarget>() {
            Some(ExplicitTarget(target)) => target.map_err(|_| Error::ConnectionTerminated),
            None => self.default_target.clone().ok_or(Error::ConfigurationError),
        };

        Box::new(async move {
            let (res, io) = send_http_via_outbound(&driver_ctx, target?, request, options).await?;
            Ok((res.map(|body| body.boxed_unsync()), io))
        })
    }
}

/// Incoming HTTP response body enforcing `between_bytes_timeout`.
struct OutboundResponseBody {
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

fn tracked_completion(
    ctx: &Context,
    io: impl Future<Output = Result<(), Error>> + Send + 'static,
) -> Completion {
    let task = ctx.task(io);
    Box::new(async move {
        task.map_err(|_| Error::ConnectionTerminated)?
            .await
            .unwrap_or(Err(Error::ConnectionTerminated))
    })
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
                        tracked_completion(driver_ctx, async move {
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
        tracked_completion(driver_ctx, async move {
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

pub(crate) async fn send_http(
    accessor: &Accessor<PolicyState, HasSelf<PolicyState>>,
    target: wit_engine::HttpTarget,
    req: Resource<WasiRequest>,
) -> wasmtime::Result<Result<Resource<WasiResponse>, ErrorCode>> {
    accessor.with(|mut store| -> wasmtime::Result<()> {
        let state = store.get();
        let target = ExplicitTarget(state.http_target(target));
        state.table.get_mut(&req)?.extensions.insert(target);
        Ok(())
    })?;
    let http = accessor.with_getter::<WasiHttp>(WasiHttpView::http);
    Ok(match WasiHttp::send(&http, req).await {
        Ok(response) => Ok(response),
        Err(err) => Err(err.downcast()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use plumbd_core::DefaultPlatformHost;
    use plumbd_engine::Engine;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

    #[tokio::test]
    async fn policy_exit_waits_for_the_http_driver_before_its_first_poll() {
        let (ctx, cancel) = Context::root();
        let (connection, mut peer) = tokio::io::duplex(1);
        let driver = tracked_completion(&ctx, async move {
            let _connection = connection;
            std::future::pending().await
        });
        cancel.cancel();
        tokio::select! {
            biased;
            () = ctx.wait() => panic!("a pending driver still owns the connection"),
            () = std::future::ready(()) => {}
        }
        drop(driver);
        ctx.wait().await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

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
