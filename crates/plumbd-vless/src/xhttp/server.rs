//! A GET owns a split session. Uploads can arrive first or on another
//! connection. They wait for the GET under the HTTP handshake deadline.
use super::*;
use crate::server::Connection;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Limited;
use hyper::{
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::Mutex;
use plumbd_core::{BoxStream, CancelCause, box_stream};
use plumbd_proto::{HANDSHAKE_TIMEOUT, HandshakeLimiter, HandshakePermit};
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    sync::Arc,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Notify, mpsc},
};

const WINDOW: usize = 16;

enum Upload {
    Packet(u64, Bytes, HandshakePermit),
    Stream(Incoming, DuplexStream, HandshakePermit),
}

enum Session {
    Waiting(mpsc::Sender<Upload>),
    PacketUp(mpsc::Sender<Upload>),
    StreamUp,
}

impl Session {
    fn claim(&mut self, seq: Option<u64>) -> Option<mpsc::Sender<Upload>> {
        match self {
            Self::Waiting(sender) => {
                let sender = sender.clone();
                *self = if seq.is_some() {
                    Self::PacketUp(sender.clone())
                } else {
                    Self::StreamUp
                };
                Some(sender)
            }
            Self::PacketUp(sender) if seq.is_some() => Some(sender.clone()),
            _ => None,
        }
    }
}

#[derive(Default, Clone)]
pub(crate) struct Sessions(Arc<Registry>);
impl Default for Registry {
    fn default() -> Self {
        Self {
            uploads: HandshakeLimiter::new(128, UPLOADS_PER_IP),
            entries: Mutex::default(),
            changed: Notify::new(),
        }
    }
}
struct Registry {
    uploads: HandshakeLimiter,
    entries: Mutex<HashMap<String, Session>>,
    changed: Notify,
}

struct Registration(Sessions, String);
impl Drop for Registration {
    fn drop(&mut self) {
        let registry = &self.0.0;
        let mut entries = registry.entries.lock();
        let removed = entries.remove(&self.1);
        debug_assert!(removed.is_some());
        if entries.is_empty() {
            registry.changed.notify_waiters();
        }
    }
}

impl Sessions {
    // A packet-up POST can use any HTTP connection on this listener.
    // Wait for the last split session before sending GOAWAY or closing
    // HTTP/1 keep-alive. Stream-one already drains as a single HTTP request.
    async fn drained(&self, admission: &Context) {
        admission.cancelled().await;
        loop {
            let changed = self.0.changed.notified();
            if self.0.entries.lock().is_empty() {
                return;
            }
            changed.await;
        }
    }

    fn register(
        &self,
        admission: &Context,
        id: &str,
    ) -> Option<(Registration, mpsc::Receiver<Upload>)> {
        let mut entries = self.0.entries.lock();
        if admission.is_cancelled() || entries.len() >= 1024 || entries.contains_key(id) {
            return None;
        }
        let (tx, rx) = mpsc::channel(WINDOW);
        entries.insert(id.to_owned(), Session::Waiting(tx));
        self.0.changed.notify_waiters();
        Some((Registration(self.clone(), id.to_owned()), rx))
    }
    async fn uploader(
        &self,
        admission: &Context,
        id: &str,
        seq: Option<u64>,
    ) -> std::result::Result<mpsc::Sender<Upload>, StatusCode> {
        loop {
            let changed = self.0.changed.notified();
            {
                // Registration and drain can wake a waiting POST together.
                let mut entries = self.0.entries.lock();
                if let Some(session) = entries.get_mut(id) {
                    return session.claim(seq).ok_or(StatusCode::CONFLICT);
                }
                if admission.is_cancelled() {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
            let _ = admission.run(changed).await;
        }
    }
}

async fn pump(mut rx: mpsc::Receiver<Upload>, mut dest: DuplexStream) -> io::Result<()> {
    let mut next = 0u64;
    let mut pending = BTreeMap::new();
    while let Some(item) = rx.recv().await {
        match item {
            Upload::Stream(body, _response, _permit) => {
                debug_assert!(next == 0 && pending.is_empty());
                tokio::io::copy(&mut reader(body), &mut dest).await?;
                break;
            }
            Upload::Packet(seq, data, permit) if seq >= next && seq - next < WINDOW as u64 => {
                if pending.insert(seq, (data, permit)).is_some() {
                    break;
                }
                while let Some((data, _permit)) = pending.remove(&next) {
                    dest.write_all(&data).await?;
                    next += 1;
                }
            }
            _ => break,
        }
    }
    dest.shutdown().await
}

fn status(code: StatusCode) -> Response<Body> {
    let mut res = Response::new(empty_body());
    *res.status_mut() = code;
    res
}

fn ok(data: Body) -> Response<Body> {
    Response::builder()
        .header("cache-control", "no-store")
        .header("x-accel-buffering", "no")
        .header("content-type", "text/event-stream")
        .header("x-padding", padding())
        .body(data)
        .unwrap_or_else(|_| status(StatusCode::INTERNAL_SERVER_ERROR))
}

fn valid_padding<B>(req: &Request<B>) -> bool {
    let query = match req.headers().get("referer") {
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|s| s.split_once('?').map(|(_, q)| q)),
        None => req.uri().query(),
    };
    query
        .and_then(|query| query.split('&').find_map(|p| p.strip_prefix("x_padding=")))
        .is_some_and(|padding| (100..=1000).contains(&padding.len()))
}

async fn handle(mut conn: Connection, req: Request<Incoming>) -> Response<Body> {
    let Some(config) = conn.config() else {
        return status(StatusCode::NOT_FOUND);
    };
    let host = req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| req.headers().get("host")?.to_str().ok());
    if !valid_padding(&req) || !host.is_some_and(|h| h.eq_ignore_ascii_case(&config.host)) {
        return status(StatusCode::NOT_FOUND);
    }
    let Some(tail) = req.uri().path().strip_prefix(&config.path) else {
        return status(StatusCode::NOT_FOUND);
    };
    let (id, seq) = tail
        .split_once('/')
        .map_or((tail, None), |(id, seq)| (id, Some(seq)));
    if id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mode = config.mode;
    let allows = |m| mode == XhttpMode::Auto || mode == m;
    let id = id.to_owned();
    if *req.method() == Method::POST && !id.is_empty() {
        let seq = match seq.map(str::parse::<u64>).transpose() {
            Ok(Some(n)) if allows(XhttpMode::PacketUp) => Some(n),
            Ok(None) if allows(XhttpMode::StreamUp) => None,
            _ => return status(StatusCode::BAD_REQUEST),
        };
        // Retain the permit through reordering so many sessions cannot
        // independently buffer WINDOW * MAX_POST bytes before authentication.
        let Some(permit) = conn
            .sessions()
            .0
            .uploads
            .try_acquire(conn.peer.map(|p| p.ip()))
        else {
            return status(StatusCode::TOO_MANY_REQUESTS);
        };
        let sender = match conn.sessions().uploader(&conn.admission, &id, seq).await {
            Ok(sender) => sender,
            Err(code) => return status(code),
        };
        let (upload, res) = match seq {
            Some(n) => {
                let collected = tokio::select! {
                    () = sender.closed() => return status(StatusCode::CONFLICT),
                    data = Limited::new(req.into_body(), MAX_POST).collect() => data,
                };
                let Ok(data) = collected else {
                    return status(StatusCode::PAYLOAD_TOO_LARGE);
                };
                (
                    Upload::Packet(n, data.to_bytes(), permit),
                    status(StatusCode::OK),
                )
            }
            None => {
                let (read, write) = tokio::io::duplex(1);
                (
                    Upload::Stream(req.into_body(), write, permit),
                    ok(body(read)),
                )
            }
        };
        return if sender.send(upload).await.is_ok() {
            res
        } else {
            status(StatusCode::CONFLICT)
        };
    }

    if conn.admission.is_cancelled() {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let (ctx, cancel) = conn.ctx.child();
    let guard = cancel.cancel_on_drop(CancelCause::Cancelled);
    conn.ctx = ctx.clone();
    let (output, down) = tokio::io::duplex(CAPACITY);
    let stream = if *req.method() == Method::POST && tail.is_empty() && allows(XhttpMode::StreamOne)
    {
        box_stream(tokio::io::join(reader(req.into_body()), down))
    } else if *req.method() == Method::GET
        && !id.is_empty()
        && seq.is_none()
        && mode != XhttpMode::StreamOne
    {
        let Some((registration, rx)) = conn.sessions().register(&conn.admission, &id) else {
            return status(StatusCode::CONFLICT);
        };
        let (read, write) = tokio::io::duplex(CAPACITY);
        let _ = ctx.spawn(async move {
            let _registration = registration;
            let _ = pump(rx, write).await;
        });
        box_stream(tokio::io::join(read, down))
    } else {
        return status(StatusCode::BAD_REQUEST);
    };
    let _ = ctx.spawn(conn.run(stream));
    // The response body owns the session. Dropping it also cancels a
    // blocked read from a separate upload connection.
    let frames = Scoped {
        stream: data_frames(output),
        _guard: guard,
    };
    ok(StreamBody::new(frames).boxed_unsync())
}

pub(crate) async fn serve(conn: Connection, io: BoxStream, h2: bool) {
    let ctx = conn.ctx.clone();
    let admission = conn.admission.clone();
    let sessions = conn.sessions().clone();
    let drained = sessions.drained(&admission);
    tokio::pin!(drained);
    let first_request = Arc::new(Notify::new());
    let received = first_request.clone();
    let service = service_fn(move |request| {
        received.notify_one();
        let conn = conn.clone();
        async move {
            let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, handle(conn, request)).await;
            Ok::<_, Infallible>(result.unwrap_or_else(|_| status(StatusCode::REQUEST_TIMEOUT)))
        }
    });
    let io = TokioIo::new(io);
    if h2 {
        let connection = http2::Builder::new(Executor(ctx))
            .initial_connection_window_size(H2_WINDOW)
            .initial_stream_window_size(H2_WINDOW)
            .max_concurrent_streams(128)
            .serve_connection(io, service);
        tokio::pin!(connection);
        // Hyper provides a header deadline for HTTP/1 only. Bound the
        // initial H2 preface and request without timing out a live tunnel.
        tokio::select! {
            biased;
            _ = &mut connection => return,
            _ = first_request.notified() => (),
            _ = &mut drained => return,
            _ = tokio::time::sleep(HANDSHAKE_TIMEOUT) => return,
        }
        tokio::select! {
            _ = &mut connection => (),
            _ = &mut drained => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    } else {
        let connection = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HANDSHAKE_TIMEOUT)
            .serve_connection(io, service);
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => (),
            _ = &mut drained => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{Graceful, IncomingTcp};
    use tokio::io::AsyncReadExt;

    fn connection(
        graceful: &Graceful,
    ) -> Result<(Connection, mpsc::UnboundedReceiver<IncomingTcp>)> {
        use crate::server::{Prepared, VlessServerConfig};
        use plumbd_core::{BoxFuture, Endpoint, InboundHandler, UdpFlow};

        struct Accepted(mpsc::UnboundedSender<IncomingTcp>);
        impl InboundHandler for Accepted {
            fn handle_tcp(&self, _: &Context, request: IncomingTcp) -> BoxFuture<'static, ()> {
                let _ = self.0.send(request);
                Box::pin(async {})
            }
            fn handle_udp(
                &self,
                _: &Context,
                _: Option<std::net::SocketAddr>,
                _: Endpoint,
                _: UdpFlow,
            ) -> BoxFuture<'static, ()> {
                panic!("unexpected UDP flow")
            }
        }

        let (tx, accepted) = mpsc::unbounded_channel();
        let server = Arc::new(Prepared::new(VlessServerConfig {
            id: "test".into(),
            decryption: "none".into(),
            tls: None,
            xhttp: Some(XhttpConfig {
                host: "proxy.test".into(),
                path: "/".into(),
                mode: XhttpMode::Auto,
            }),
        })?)
        .attach(graceful);
        let conn = Connection {
            server,
            ctx: graceful.work().clone(),
            admission: graceful.admission().clone(),
            peer: None,
            handler: Arc::new(Accepted(tx)),
        };
        Ok((conn, accepted))
    }

    fn request(method: Method, path: &str, data: Vec<u8>) -> http::Result<Request<Body>> {
        Request::builder()
            .method(method)
            .header("host", "proxy.test")
            .uri(format!("https://proxy.test/{path}?x_padding={}", padding()))
            .body(
                http_body_util::Full::new(Bytes::from(data))
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
    }

    fn tcp_header() -> Result<Vec<u8>> {
        let mut header = vec![0];
        header.extend(crate::user_id("test")?);
        header.extend([0, 1, 0, 80, 1, 127, 0, 0, 1]);
        Ok(header)
    }

    #[tokio::test]
    async fn a_stream_upload_keeps_exclusive_use_of_its_session()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (ctx, _) = Context::root();
        let graceful = Graceful::new(&ctx);
        let (conn, mut accepted) = connection(&graceful)?;
        let (client, server) = tokio::io::duplex(CAPACITY);
        let serving = tokio::spawn(serve(conn, box_stream(server), true));
        let (mut http, driver) =
            hyper::client::conn::http2::handshake(Executor(ctx.clone()), TokioIo::new(client))
                .await?;
        let driver = tokio::spawn(driver);
        let get = http
            .send_request(request(Method::GET, "id", vec![])?)
            .await?;
        assert_eq!(get.status(), StatusCode::OK);
        let (mut write, read) = tokio::io::duplex(CAPACITY);
        write.write_all(&tcp_header()?).await?;
        let upload = http
            .send_request(request(Method::POST, "id", vec![])?.map(|_| body(read)))
            .await?;
        assert_eq!(upload.status(), StatusCode::OK);
        let mut tunnel = accepted
            .recv()
            .await
            .ok_or("no tunnel")?
            .into_datapath(&ctx)
            .await?;
        for path in ["id", "id/0"] {
            let extra = http
                .send_request(request(Method::POST, path, vec![])?)
                .await?;
            assert_eq!(extra.status(), StatusCode::CONFLICT);
        }
        write.write_u8(42).await?;
        assert_eq!(tunnel.read_u8().await?, 42);
        write.shutdown().await?;
        drop(tunnel);
        graceful.begin_drain();
        serving.await?;
        driver.await??;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn drain_keeps_packet_uploads_until_the_tunnel_finishes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (ctx, _work) = Context::root();
        let graceful = Graceful::new(&ctx);
        let (conn, mut accepted) = connection(&graceful)?;
        let (client, server) = tokio::io::duplex(CAPACITY);
        // A CDN can reuse a different HTTP/1 connection for the next POST.
        let (origin, upload) = tokio::io::duplex(CAPACITY);
        let serving_upload = tokio::spawn(serve(conn.clone(), box_stream(upload), false));
        let (mut stalled, upload) = tokio::io::duplex(CAPACITY);
        let serving_stalled = tokio::spawn(serve(conn.clone(), box_stream(upload), false));
        let (mut h1, h1_driver) =
            hyper::client::conn::http1::handshake(TokioIo::new(origin)).await?;
        let h1_driver = tokio::spawn(h1_driver);
        let serving = tokio::spawn(serve(conn, box_stream(server), true));
        let (mut http, driver) =
            hyper::client::conn::http2::handshake(Executor(ctx.clone()), TokioIo::new(client))
                .await?;
        let driver = tokio::spawn(driver);
        let get = http
            .send_request(request(Method::GET, "session", vec![])?)
            .await?;
        assert_eq!(get.status(), StatusCode::OK);
        let first = h1
            .send_request(request(Method::POST, "session/0", tcp_header()?)?)
            .await?;
        assert_eq!(first.status(), StatusCode::OK);
        let mut tunnel = accepted
            .recv()
            .await
            .ok_or("no tunnel")?
            .into_datapath(&ctx)
            .await?;
        let mut download = reader(get.into_body());
        let mut response = [0; 2];
        download.read_exact(&mut response).await?;
        assert_eq!(response, [0, 0]);

        graceful.begin_drain();
        for (method, path) in [
            (Method::GET, "new"),
            (Method::POST, ""),
            (Method::POST, "unknown/0"),
        ] {
            let rejected = http.send_request(request(method, path, vec![])?).await?;
            assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        let extra = http
            .send_request(request(Method::POST, "session", vec![])?)
            .await?;
        assert_eq!(extra.status(), StatusCode::CONFLICT);
        let upload = http
            .send_request(request(Method::POST, "session/1", vec![42])?)
            .await?;
        assert_eq!(upload.status(), StatusCode::OK);
        assert_eq!(tunnel.read_u8().await?, 42);
        h1.ready().await?;
        let upload = h1
            .send_request(request(Method::POST, "session/2", vec![43])?)
            .await?;
        assert_eq!(upload.status(), StatusCode::OK);
        assert_eq!(tunnel.read_u8().await?, 43);
        // A 100 response confirms the server is waiting for the POST body.
        let headers = format!(
            "POST /session/3?x_padding={} HTTP/1.1\r\nHost: proxy.test\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n",
            padding(),
        );
        stalled.write_all(headers.as_bytes()).await?;
        const ACK: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        let mut received = [0; ACK.len()];
        stalled.read_exact(&mut received).await?;
        assert_eq!(&received, ACK);
        let start = tokio::time::Instant::now();
        drop(tunnel);
        assert_eq!(download.read(&mut [0]).await?, 0);
        let mut response = String::new();
        stalled.read_to_string(&mut response).await?;
        assert!(response.starts_with("HTTP/1.1 409 "), "{response}");
        assert!(start.elapsed().is_zero());
        serving_stalled.await?;
        // Keep the HTTP client open so only the drained server can finish it.
        serving.await?;
        driver.await??;
        serving_upload.await?;
        h1_driver.await??;
        Ok(())
    }

    #[tokio::test]
    async fn waiting_posts_find_a_get_registered_just_before_drain() {
        use futures_util::FutureExt;
        let sessions = Sessions::default();
        let (admission, drain) = Context::root();
        let mut posts = Vec::new();
        for seq in 0..WINDOW {
            let mut post = Box::pin(sessions.uploader(&admission, "id", Some(seq as u64)));
            assert!(post.as_mut().now_or_never().is_none());
            posts.push(post);
        }
        let (_guard, _rx) = sessions.register(&admission, "id").unwrap();
        drain.cancel();
        for post in posts {
            assert!(post.await.is_ok());
        }
    }

    #[tokio::test]
    async fn posts_wait_for_get_and_reassemble_in_sequence() -> io::Result<()> {
        let sessions = Sessions::default();
        let packet = |seq, data: &'static [u8]| {
            let permit = sessions
                .0
                .uploads
                .try_acquire(None)
                .ok_or_else(|| io::Error::other("quota"))?;
            Ok::<_, io::Error>(Upload::Packet(seq, Bytes::from_static(data), permit))
        };
        let (admission, _cancel) = Context::root();
        let post = sessions.uploader(&admission, "id", Some(1));
        tokio::pin!(post);
        assert!(futures_util::FutureExt::now_or_never(&mut post).is_none());
        let (guard, rx) = sessions
            .register(&admission, "id")
            .ok_or_else(|| io::Error::other("registration"))?;
        assert!(sessions.register(&admission, "id").is_none());
        let sender = post.await.map_err(|_| io::Error::other("no uploader"))?;
        assert!(sender.send(packet(1, b"second")?).await.is_ok());
        assert!(sender.send(packet(0, b"first")?).await.is_ok());
        drop(sender);
        drop(guard);
        let (mut r, w) = tokio::io::duplex(32);
        pump(rx, w).await?;
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).await?;
        assert_eq!(buf, b"firstsecond");
        assert!(sessions.register(&admission, "id").is_some());
        Ok(())
    }
    #[test]
    fn checks_default_padding_in_referer_or_query() -> std::result::Result<(), http::Error> {
        let path = format!("/?x_padding={}", "X".repeat(100));
        assert!(valid_padding(&Request::get(&path).body(())?));
        assert!(valid_padding(
            &Request::get("/").header("referer", &path).body(())?
        ));
        assert!(!valid_padding(&Request::get("/?x_padding=X").body(())?));
        Ok(())
    }
}
