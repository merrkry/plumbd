use super::*;
use bytes::{BufMut, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{Request, Response};
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::TokioIo;
use plumbd_core::{BoxStream, CancelCause, CoreError, box_stream};
use std::{mem, sync::Arc};
use tokio::{io::AsyncReadExt, sync::Semaphore};

type Sender = http2::SendRequest<Body>;

// Three POSTs cover about 50 MiB/s at 50 ms RTT.
const PIPELINE: usize = 3;

pub(crate) struct Client {
    base: String,
    mode: XhttpMode,
    uploaders: Semaphore,
}

impl Client {
    pub fn new(config: XhttpConfig) -> Arc<Self> {
        Arc::new(Self {
            base: format!("https://{}{}", config.host, config.path),
            mode: config.mode,
            uploaders: Semaphore::new(UPLOADS_PER_IP),
        })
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

pub async fn open(ctx: &Context, io: BoxStream, client: &Arc<Client>) -> Result<BoxStream> {
    let (ctx, cancel) = ctx.child();
    let guard = cancel.clone().cancel_on_drop(CancelCause::Cancelled);
    let (mut sender, connection) = http2::Builder::new(Executor(ctx.clone()))
        .initial_connection_window_size(H2_WINDOW)
        .initial_stream_window_size(H2_WINDOW)
        .handshake(TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    ctx.spawn(async move {
        let _ = connection.await;
    })
    .map_err(CoreError::Cancelled)?;
    let (writer, up) = tokio::io::duplex(CAPACITY);
    let req = if client.mode == XhttpMode::StreamOne {
        request(&client.base, "", body(up), true, "POST")?
    } else {
        let id = uuid::Uuid::new_v4().to_string();
        let req = request(&client.base, &id, empty_body(), false, "GET")?;
        let tx = sender.clone();
        let client = client.clone();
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
        _cancel: guard,
    };
    Ok(box_stream(tokio::io::join(StreamReader::new(down), writer)))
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
