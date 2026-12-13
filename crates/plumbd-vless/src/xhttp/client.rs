use super::*;
use http::{Request, Response};
use http_body_util::{Empty, Full};
use hyper::client::conn::http2;
use hyper_util::rt::TokioIo;
use plumbd_core::{BoxStream, CancelCause, CoreError};
use tokio::io::AsyncReadExt;

type Sender = http2::SendRequest<Body>;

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

async fn upload(
    mut sender: Sender,
    base: String,
    id: String,
    mut up: DuplexStream,
    mode: XhttpMode,
) -> Result<()> {
    if mode == XhttpMode::StreamUp {
        let req = request(&base, &id, body(up), true, "POST")?;
        let mut res = response(sender.send_request(req)).await?;
        while let Some(frame) = res.frame().await {
            frame.map_err(io::Error::other)?;
        }
        return Ok(());
    }
    let mut buf = vec![0; CAPACITY];
    for seq in 0u64.. {
        let n = up.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let data = Full::new(Bytes::copy_from_slice(&buf[..n]))
            .map_err(|never| match never {})
            .boxed_unsync();
        let req = request(&base, &format!("{id}/{seq}"), data, false, "POST")?;
        let mut res = response(sender.send_request(req)).await?;
        while let Some(frame) = res.frame().await {
            frame.map_err(io::Error::other)?;
        }
    }
    Ok(())
}

pub async fn open(ctx: &Context, io: BoxStream, config: &XhttpConfig) -> Result<BoxStream> {
    let (ctx, cancel) = ctx.child();
    let guard = cancel.clone().cancel_on_drop(CancelCause::Cancelled);
    let (mut sender, connection) = http2::handshake(Executor(ctx.clone()), TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    ctx.spawn(async move {
        let _ = connection.await;
    })
    .map_err(CoreError::Cancelled)?;
    let base = format!("https://{}{}", config.host, config.path);
    let (writer, up) = tokio::io::duplex(CAPACITY);
    let req = if config.mode == XhttpMode::StreamOne {
        request(&base, "", body(up), true, "POST")?
    } else {
        let id = uuid::Uuid::new_v4().to_string();
        let req = request(
            &base,
            &id,
            Empty::new().map_err(|never| match never {}).boxed_unsync(),
            false,
            "GET",
        )?;
        let tx = sender.clone();
        let mode = config.mode;
        ctx.spawn(async move {
            if upload(tx, base, id, up, mode).await.is_err() {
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
    Ok(crate::boxed(tokio::io::join(
        StreamReader::new(down),
        writer,
    )))
}
