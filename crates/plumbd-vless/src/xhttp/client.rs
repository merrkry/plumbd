use super::*;
use bytes::{BufMut, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{Request, Response};
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use plumbd_core::{
    BoxStream, CancelCause, CancelOnDrop, ConnectionPool, CoreError, ScopedIo, box_stream,
};
use std::{mem, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    sync::{Notify, Semaphore, mpsc, oneshot},
    time::Instant,
};

type Sender = http2::SendRequest<Body>;

// Three POSTs cover about 50 MiB/s at 50 ms RTT.
const PIPELINE: usize = 3;

const MAX_TUNNELS: u32 = 16;
const MAX_AGE: Duration = Duration::from_secs(60);

// Hyper drives the socket on a separate task. Until SETTINGS arrives, wake
// the handshake after each driver poll, including polls with no response data.
#[derive(Clone)]
struct HandshakeExecutor(Executor, std::sync::Weak<Notify>);

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for HandshakeExecutor {
    fn execute(&self, task: F) {
        let signal = self.1.clone();
        self.0.execute(async move {
            let mut task = std::pin::pin!(task);
            std::future::poll_fn(|cx| {
                let result = task.as_mut().poll(cx);
                if let Some(signal) = signal.upgrade() {
                    signal.notify_one();
                }
                result
            })
            .await;
        });
    }
}

struct Connection {
    sender: Sender,
    _cancel: CancelOnDrop,
}

type Checkout = oneshot::Sender<Arc<Connection>>;
type Slot = mpsc::Sender<Checkout>;

#[derive(Default)]
struct Pool {
    current: Option<Slot>,
    draining: bool,
}

pub(crate) struct Client {
    base: String,
    mode: XhttpMode,
    uploaders: Semaphore,
    owner: Context,
    pool: Mutex<Pool>,
}

impl ConnectionPool for Client {
    fn begin_drain(&self) {
        let _retired = {
            let mut pool = self.pool.lock();
            pool.draining = true;
            pool.current.take()
        };
    }

    fn reset_pools(&self) {
        let _retired = self.pool.lock().current.take();
    }
}

impl Client {
    pub fn new(config: XhttpConfig, owner: Context) -> Arc<Self> {
        Arc::new(Self {
            base: format!("https://{}{}", config.host, config.path),
            mode: config.mode,
            uploaders: Semaphore::new(UPLOADS_PER_IP),
            owner,
            pool: Mutex::default(),
        })
    }

    async fn acquire(
        &self,
        dial: impl AsyncFnOnce(&Context) -> Result<BoxStream>,
    ) -> Result<Arc<Connection>> {
        let mut requests = loop {
            let slot = {
                let mut pool = self.pool.lock();
                if let Some(slot) = &pool.current
                    && !slot.is_closed()
                {
                    slot.clone()
                } else {
                    let (tx, rx) = mpsc::channel(1);
                    // A previously admitted lazy dial may finish during drain.
                    if !pool.draining {
                        pool.current = Some(tx);
                    }
                    break rx;
                }
            };
            let (reply, result) = oneshot::channel();
            if slot.send(reply).await.is_ok()
                && let Ok(conn) = result.await
            {
                return Ok(conn);
            }
        };
        let (ctx, cancel) = self.owner.child();
        let guard = cancel.cancel_on_drop(CancelCause::Cancelled);
        let io = dial(&ctx).await?;
        let progress = Arc::new(Notify::new());
        let executor = HandshakeExecutor(Executor(ctx.clone()), Arc::downgrade(&progress));
        let (sender, mut connection) = http2::Builder::new(executor)
            .initial_max_send_streams(0)
            .initial_connection_window_size(MAX_TUNNELS * H2_WINDOW)
            .initial_stream_window_size(H2_WINDOW)
            .handshake(TokioIo::new(io))
            .await
            .map_err(io::Error::other)?;
        while connection.current_max_send_streams() == 0 {
            tokio::select! {
                result = &mut connection => {
                    result.map_err(io::Error::other)?;
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
                () = progress.notified() => {}
            }
        }
        drop(progress);
        let streams = match self.mode {
            XhttpMode::StreamOne => 1,
            XhttpMode::StreamUp => 2,
            XhttpMode::Auto | XhttpMode::PacketUp => 1 + PIPELINE,
        };
        // A single packet uploader can serialize its POSTs. All split
        // modes need room for at least one POST alongside the open GET.
        if streams > 1 && connection.current_max_send_streams() < 2 {
            return Err(ProtoError::Protocol(
                "XHTTP needs concurrent upload and download".into(),
            ));
        }
        let first = Arc::new(Connection {
            sender,
            _cancel: guard,
        });
        let shared = first.clone();
        let expires = Instant::now() + MAX_AGE;
        ctx.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut connection => return,
                    _ = tokio::time::sleep_until(expires) => break,
                    request = requests.recv() => {
                        let Some(request) = request else { break };
                        // One reference belongs to this driver, the rest to tunnels.
                        let needed = Arc::strong_count(&shared);
                        if needed > MAX_TUNNELS as usize
                            || needed * streams > connection.current_max_send_streams() {
                            break;
                        }
                        let _ = request.send(shared.clone());
                    }
                }
            }
            drop(requests);
            drop(shared);
            let _ = connection.await;
        })
        .map_err(CoreError::Cancelled)?;
        Ok(first)
    }

    pub async fn open(
        self: &Arc<Self>,
        ctx: &Context,
        dial: impl AsyncFnOnce(&Context) -> Result<BoxStream>,
    ) -> Result<BoxStream> {
        let tunnel = ctx
            .operation_for(&self.owner)
            .map_err(CoreError::Cancelled)?;
        let ctx = tunnel.ctx().clone();
        let conn = ctx
            .run(self.acquire(dial))
            .await
            .map_err(CoreError::Cancelled)??;
        let mut sender = conn.sender.clone();
        let (writer, up) = tokio::io::duplex(CAPACITY);
        let req = if self.mode == XhttpMode::StreamOne {
            request(&self.base, "", body(up), true, "POST")?
        } else {
            let id = uuid::Uuid::new_v4().to_string();
            let req = request(&self.base, &id, empty_body(), false, "GET")?;
            let tx = sender.clone();
            let client = self.clone();
            let cancel = tunnel.cancel_handle();
            ctx.spawn(async move {
                if upload(tx, client, id, up).await.is_err() {
                    cancel.cancel();
                }
            })
            .map_err(CoreError::Cancelled)?;
            req
        };
        // Do not wait for a CDN to flush response headers before sending data.
        let pending = sender.send_request(req);
        let down = futures_util::stream::once(async move {
            let res = response(pending).await?;
            Ok::<_, io::Error>(res.into_data_stream().map_err(io::Error::other))
        })
        .try_flatten();
        let down = Scoped {
            stream: Box::pin(down),
            _guard: (tunnel, conn),
        };
        let io = tokio::io::join(StreamReader::new(down), writer);
        // A failed POST must also wake a pending GET on this tunnel.
        Ok(box_stream(
            ScopedIo::new(&ctx, io).map_err(CoreError::Cancelled)?,
        ))
    }
}

fn request(
    base: &str,
    path: &str,
    data: Body,
    streaming: bool,
    method: &str,
) -> Result<Request<Body>> {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{base}{path}"))
        .header("referer", format!("{base}?x_padding={}", padding()));
    if streaming {
        builder = builder.header("content-type", "application/grpc");
    }
    builder
        .body(data)
        .map_err(|e| ProtoError::InvalidConfig(e.to_string()))
}

async fn response(
    f: impl Future<Output = hyper::Result<Response<Incoming>>>,
) -> io::Result<Incoming> {
    let res = f.await.map_err(io::Error::other)?;
    if res.status() != 200 {
        return Err(io::Error::other(format!("XHTTP returned {}", res.status())));
    }
    Ok(res.into_body())
}

async fn drain_response(mut res: Incoming) -> io::Result<()> {
    while let Some(frame) = res.frame().await {
        frame.map_err(io::Error::other)?;
    }
    Ok(())
}

fn packet_window(sessions: usize) -> (usize, usize) {
    debug_assert!(sessions > 0);
    // A 200 only confirms that the server queued the body. It can still
    // hold an upload permit until the downstream accepts it. Leave half
    // the share for queued packets, and shrink bodies to one receiver
    // buffer under contention.
    let share = (UPLOADS_PER_IP / sessions).max(1);
    let width = (share / 2).clamp(1, PIPELINE);
    (width, (share * CAPACITY).min(MAX_POST))
}

async fn send_packets<F>(
    mut up: DuplexStream,
    budget: &Semaphore,
    mut send: impl FnMut(u64, Bytes) -> Result<F>,
) -> Result<()>
where
    F: Future<Output = io::Result<()>>,
{
    let mut pending = FuturesUnordered::new();
    let mut active = None;
    let mut busy = [false; PIPELINE];
    let mut queued = BytesMut::new();
    let mut eof = false;
    let mut seq = 0u64;
    while !eof || !queued.is_empty() || !pending.is_empty() {
        debug_assert_eq!(pending.len(), busy.iter().filter(|&&used| used).count());
        // A later response must not let us run past the receiver's reorder
        // window. Only the response for seq - PIPELINE frees this slot.
        let slot = (seq % PIPELINE as u64) as usize;

        let sessions = UPLOADS_PER_IP - budget.available_permits() + usize::from(active.is_none());
        let (width, limit) = packet_window(sessions);
        if !queued.is_empty() && pending.len() < width && !busy[slot] {
            // Count busy uploaders only. Never wait for another tunnel.
            if active.is_none() {
                active = budget.try_acquire().ok();
            }
            let chunk = if queued.len() <= limit {
                mem::take(&mut queued)
            } else {
                queued.split_to(limit)
            };
            let response = send(seq, chunk.freeze())?;
            busy[slot] = true;
            pending.push(async move { response.await.map(|()| slot) });
            seq += 1;
            continue;
        }

        // Fill at most the next window while replies are outstanding.
        // Small writes can go out immediately when there is a free slot.
        let space = (width * limit).saturating_sub(queued.len());
        tokio::select! {
            biased;
            Some(done) = pending.next(), if !pending.is_empty() => {
                busy[done?] = false;
                if pending.is_empty() {
                    active = None;
                }
            }
            n = async {
                // Grow beyond the pipe size only when it fills. Reserve
                // the remaining window once for a sustained upload.
                if queued.len() == queued.capacity() {
                    queued.reserve(if queued.is_empty() { space.min(CAPACITY) } else { space });
                }
                up.read_buf(&mut (&mut queued).limit(space)).await
            }, if !eof && space > 0 => {
                eof = n? == 0;
            }
        }
    }
    Ok(())
}

async fn upload(
    mut sender: Sender,
    client: Arc<Client>,
    id: String,
    up: DuplexStream,
) -> Result<()> {
    if client.mode == XhttpMode::StreamUp {
        let req = request(&client.base, &id, body(up), true, "POST")?;
        drain_response(response(sender.send_request(req)).await?).await?;
        return Ok(());
    }
    send_packets(up, &client.uploaders, |seq, chunk| {
        let data = Full::new(chunk)
            .map_err(|never| match never {})
            .boxed_unsync();
        let req = request(&client.base, &format!("{id}/{seq}"), data, false, "POST")?;
        let pending = sender.send_request(req);
        Ok(async move { drain_response(response(pending).await?).await })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::pin::pin;
    use tokio::{
        io::AsyncWriteExt,
        sync::{mpsc, oneshot},
    };

    fn client(owner: &Context, mode: XhttpMode) -> Arc<Client> {
        Client::new(
            XhttpConfig {
                host: "proxy.test".into(),
                path: "/".into(),
                mode,
            },
            owner.clone(),
        )
    }

    async fn peer_with_settings() -> (DuplexStream, DuplexStream) {
        let (io, mut peer) = tokio::io::duplex(CAPACITY);
        // Initial HTTP/2 SETTINGS without a stream limit.
        peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        (io, peer)
    }

    #[tokio::test]
    async fn pool_abort_interrupts_settings_and_queued_checkouts() {
        let (owner, abort) = Context::root();
        let (caller, _) = Context::root();
        let http = client(&owner, XhttpMode::StreamOne);
        let (io, mut peer) = tokio::io::duplex(CAPACITY);
        let mut first = pin!(http.open(&caller, async |_| Ok(box_stream(io))));
        assert!(first.as_mut().now_or_never().is_none());
        let mut preface = [0; 24];
        peer.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut waiting = pin!(http.open(&caller, async |_| panic!("redial after abort")));
        assert!(waiting.as_mut().now_or_never().is_none());

        abort.cancel_with(CancelCause::Aborted);
        for result in [waiting.now_or_never(), first.now_or_never()] {
            assert!(matches!(
                result,
                Some(Err(ProtoError::Core(CoreError::Cancelled(
                    CancelCause::Aborted
                ))))
            ));
        }
        owner.wait().await;
        assert!(!caller.is_cancelled());
    }

    #[tokio::test]
    async fn pool_abort_revokes_a_retained_tunnel_and_stops_its_uploader() {
        let (owner, abort) = Context::root();
        let (caller, _) = Context::root();
        let http = client(&owner, XhttpMode::PacketUp);
        let (io, _peer) = peer_with_settings().await;
        let mut stream = http
            .open(&caller, async |_| Ok(box_stream(io)))
            .await
            .unwrap();
        abort.cancel_with(CancelCause::Aborted);
        owner.wait().await;
        let error = stream.write_u8(42).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<CancelCause>()),
            Some(&CancelCause::Aborted)
        );
        assert!(caller.wait().now_or_never().is_some());
        assert!(!caller.is_cancelled());
    }

    #[tokio::test]
    async fn concurrent_opens_share_a_dial_and_recover_if_its_caller_leaves() {
        let (ctx, _) = Context::root();
        let http = client(&ctx, XhttpMode::StreamOne);
        let mut first = Box::pin(http.open(&ctx, async |_| std::future::pending().await));
        assert!(first.as_mut().now_or_never().is_none());

        let (io, _peer) = peer_with_settings().await;
        let mut waiting = pin!(http.open(&ctx, async |_| Ok(box_stream(io))));
        assert!(waiting.as_mut().now_or_never().is_none());
        drop(first);
        let _stream = waiting.await.unwrap();
        http.open(&ctx, async |_| panic!("duplicate dial"))
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn full_and_expired_connections_finish_active_tunnels_then_close() {
        let (ctx, _) = Context::root();
        let http = client(&ctx, XhttpMode::StreamOne);
        let (tx, mut dials) = mpsc::unbounded_channel();
        let dial = async |owner: &Context| {
            let (io, peer) = peer_with_settings().await;
            tx.send((owner.clone(), peer)).unwrap();
            Ok(box_stream(io))
        };
        let mut active = Vec::new();
        for _ in 0..MAX_TUNNELS {
            active.push(http.open(&ctx, dial).await.unwrap());
        }
        let (full, _peer) = dials.try_recv().unwrap();
        assert!(dials.is_empty());
        active.pop();
        active.push(http.open(&ctx, dial).await.unwrap());
        assert!(dials.is_empty());
        let next = http.open(&ctx, dial).await.unwrap();
        let (expiring, _peer) = dials.try_recv().unwrap();
        assert!(!full.is_cancelled());
        drop(active);
        assert!(full.is_cancelled());

        tokio::time::advance(MAX_AGE).await;
        drop(http.open(&ctx, dial).await.unwrap());
        let (idle, _peer) = dials.try_recv().unwrap();
        assert!(!expiring.is_cancelled());
        drop(next);
        assert!(expiring.is_cancelled());
        assert!(!idle.is_cancelled());
        tokio::time::advance(MAX_AGE).await;
        ctx.wait().await;
        assert!(idle.is_cancelled());
    }

    #[tokio::test]
    async fn reset_during_handshake_keeps_the_old_dial_out_of_the_new_pool() {
        let (ctx, _) = Context::root();
        let http = client(&ctx, XhttpMode::StreamOne);
        let (old, _peer) = peer_with_settings().await;
        let mut old_owner = None;
        let (ready, wait) = oneshot::channel();
        let mut pending = Box::pin(http.open(&ctx, async |owner| {
            old_owner = Some(owner.clone());
            wait.await.unwrap();
            Ok(box_stream(old))
        }));
        assert!(pending.as_mut().now_or_never().is_none());
        http.reset_pools();
        let (new, _peer) = peer_with_settings().await;
        let fresh = http
            .open(&ctx, async |_| Ok(box_stream(new)))
            .await
            .unwrap();
        ready.send(()).unwrap();
        drop(pending.await.unwrap());
        old_owner.unwrap().cancelled().await;
        drop(fresh);
        http.open(&ctx, async |_| panic!("lost fresh carrier"))
            .await
            .unwrap();
        http.begin_drain();
        ctx.wait().await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_releases_an_idle_carrier_before_expiry() {
        let (ctx, _) = Context::root();
        let http = client(&ctx, XhttpMode::StreamOne);
        let (io, peer) = peer_with_settings().await;
        let started = Instant::now();
        drop(http.open(&ctx, async |_| Ok(box_stream(io))).await.unwrap());
        drop(peer);
        ctx.wait().await;
        assert!(started.elapsed() < MAX_AGE);
        let result = http.open(&ctx, async |_| Err(ProtoError::AuthFailed)).await;
        assert!(matches!(result, Err(ProtoError::AuthFailed)));
    }

    #[tokio::test]
    async fn split_upload_rejects_a_peer_with_room_for_only_the_download() {
        let (ctx, _) = Context::root();
        let http = client(&ctx, XhttpMode::StreamUp);
        let (io, mut peer) = tokio::io::duplex(CAPACITY);
        // Initial SETTINGS_MAX_CONCURRENT_STREAMS = 1.
        peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
            .await
            .unwrap();
        let result = http.open(&ctx, async |_| Ok(box_stream(io))).await;
        assert!(matches!(result, Err(ProtoError::Protocol(_))));
    }

    #[cfg(feature = "inbound")]
    #[tokio::test]
    async fn concurrent_tunnels_respect_the_peer_stream_limit() {
        use hyper::{server::conn::http2::Builder, service::service_fn};
        let (ctx, _) = Context::root();
        let http = client(&ctx, XhttpMode::StreamOne);
        let (tx, dials) = mpsc::unbounded_channel();
        let dial = async |owner: &Context| {
            let (io, peer) = tokio::io::duplex(CAPACITY);
            tx.send(()).unwrap();
            let service = service_fn(|req: Request<Incoming>| async move {
                Ok::<_, io::Error>(Response::new(req.into_body()))
            });
            tokio::spawn(
                Builder::new(Executor(owner.clone()))
                    .max_concurrent_streams(2)
                    .serve_connection(TokioIo::new(peer), service),
            );
            Ok(box_stream(io))
        };
        let (a, b, c) = tokio::join!(
            http.open(&ctx, dial),
            http.open(&ctx, dial),
            http.open(&ctx, dial)
        );
        let mut streams = [a.unwrap(), b.unwrap(), c.unwrap()];
        assert_eq!(dials.len(), 2);
        for stream in &mut streams {
            stream.write_u8(42).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 42);
        }
    }

    #[cfg(feature = "inbound")]
    #[tokio::test]
    async fn rejected_post_wakes_its_pending_get_without_closing_other_tunnels() {
        use hyper::{server::conn::http2::Builder, service::service_fn};
        let (ctx, _) = Context::root();
        let http = client(&ctx, XhttpMode::PacketUp);
        let (io, peer) = tokio::io::duplex(CAPACITY);
        let (tx, mut downloads) = mpsc::unbounded_channel();
        let service = service_fn(move |req: Request<Incoming>| {
            let response = if req.method() == http::Method::POST {
                Response::builder().status(403).body(empty_body())
            } else {
                let (reader, writer) = tokio::io::duplex(1);
                tx.send(writer).unwrap();
                Ok(Response::new(body(reader)))
            };
            std::future::ready(response)
        });
        tokio::spawn(
            Builder::new(Executor(ctx.clone())).serve_connection(TokioIo::new(peer), service),
        );
        let mut failed = http.open(&ctx, async |_| Ok(box_stream(io))).await.unwrap();
        let _blocked = downloads.recv().await.unwrap();
        let mut sibling = http
            .open(&ctx, async |_| panic!("duplicate dial"))
            .await
            .unwrap();
        let mut other = downloads.recv().await.unwrap();
        failed.write_u8(1).await.unwrap();
        assert_eq!(
            failed.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        other.write_u8(2).await.unwrap();
        assert_eq!(sibling.read_u8().await.unwrap(), 2);
    }

    type Post = (u64, Bytes, oneshot::Sender<()>);

    fn capture(
        budget: &Semaphore,
    ) -> (
        DuplexStream,
        mpsc::UnboundedReceiver<Post>,
        impl Future<Output = Result<()>> + '_,
    ) {
        let (writer, up) = tokio::io::duplex(2 * MAX_POST);
        let (tx, rx) = mpsc::unbounded_channel();
        let upload = send_packets(up, budget, move |seq, data| {
            let (ack, done) = oneshot::channel();
            tx.send((seq, data, ack)).unwrap();
            Ok(async move { done.await.map_err(io::Error::other) })
        });
        (writer, rx, upload)
    }

    #[tokio::test]
    async fn out_of_order_replies_cannot_advance_past_the_oldest_post() {
        let budget = Semaphore::new(UPLOADS_PER_IP);
        let (mut writer, mut posts, upload) = capture(&budget);
        let mut upload = pin!(upload);
        let mut replies = Vec::new();
        for n in 0..PIPELINE {
            writer.write_all(&[n as u8]).await.unwrap();
            assert!(upload.as_mut().now_or_never().is_none());
            let (seq, data, ack) = posts.try_recv().unwrap();
            assert_eq!(seq, n as u64);
            assert_eq!(&data[..], &[n as u8]);
            replies.push(ack);
        }
        let mut tail = vec![7; MAX_POST];
        tail.extend_from_slice(b"last");
        writer.write_all(&tail).await.unwrap();
        writer.shutdown().await.unwrap();
        for ack in replies.drain(1..).rev() {
            ack.send(()).unwrap();
            assert!(upload.as_mut().now_or_never().is_none());
            assert!(posts.try_recv().is_err());
        }
        replies.pop().unwrap().send(()).unwrap();
        assert!(upload.as_mut().now_or_never().is_none());
        for (i, expected) in tail.chunks(MAX_POST).enumerate() {
            let (seq, data, ack) = posts.try_recv().unwrap();
            assert_eq!(seq, (PIPELINE + i) as u64);
            assert!(data == expected);
            ack.send(()).unwrap();
        }
        upload.now_or_never().unwrap().unwrap();
        assert_eq!(budget.available_permits(), UPLOADS_PER_IP);
    }

    #[tokio::test]
    async fn exhausted_budget_still_allows_serial_posts_and_bounds_each_body() {
        let budget = Semaphore::new(UPLOADS_PER_IP);
        let _occupied = budget.try_acquire_many(UPLOADS_PER_IP as u32).unwrap();
        let (mut writer, mut posts, upload) = capture(&budget);
        let mut upload = pin!(upload);
        let data = vec![7; 2 * MAX_POST];
        writer.write_all(&data).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut offset = 0;
        while offset < data.len() {
            assert!(upload.as_mut().now_or_never().is_none());
            let (_, chunk, ack) = posts.try_recv().unwrap();
            assert!(posts.try_recv().is_err());
            assert!((1..=CAPACITY).contains(&chunk.len()));
            assert_eq!(&chunk[..], &data[offset..offset + chunk.len()]);
            offset += chunk.len();
            ack.send(()).unwrap();
        }
        upload.now_or_never().unwrap().unwrap();
    }

    #[tokio::test]
    async fn idle_tunnels_do_not_count_toward_the_upload_budget() {
        let budget = Semaphore::new(UPLOADS_PER_IP);
        let (mut writer, mut posts, upload) = capture(&budget);
        let mut upload = pin!(upload);
        assert!(upload.as_mut().now_or_never().is_none());
        assert_eq!(budget.available_permits(), UPLOADS_PER_IP);
        for _ in 0..2 {
            writer.write_all(b"ping").await.unwrap();
            assert!(upload.as_mut().now_or_never().is_none());
            assert_eq!(budget.available_permits(), UPLOADS_PER_IP - 1);
            posts.try_recv().unwrap().2.send(()).unwrap();
            assert!(upload.as_mut().now_or_never().is_none());
            assert_eq!(budget.available_permits(), UPLOADS_PER_IP);
        }
    }

    #[tokio::test]
    async fn failure_aborts_earlier_posts_even_while_waiting_for_more_input() {
        let budget = Semaphore::new(UPLOADS_PER_IP);
        let (mut writer, mut posts, upload) = capture(&budget);
        let mut upload = pin!(upload);
        for byte in [1, 2] {
            writer.write_all(&[byte]).await.unwrap();
            assert!(upload.as_mut().now_or_never().is_none());
        }
        let (_, _, first) = posts.try_recv().unwrap();
        drop(posts.try_recv().unwrap().2);
        assert!(upload.now_or_never().unwrap().is_err());
        assert!(first.is_closed());
        assert_eq!(budget.available_permits(), UPLOADS_PER_IP);
    }
}
