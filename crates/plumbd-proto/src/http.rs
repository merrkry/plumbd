//! HTTP/1.1 CONNECT outbound (`http-outbound` feature) and inbound (`http-inbound` feature) proxy.

use crate::{
    Credentials, HANDSHAKE_TIMEOUT, ProtoError, Result, authority, with_handshake_timeout,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::{Bytes, BytesMut};
#[cfg(feature = "http-outbound")]
use plumbd_core::{AnyDialer, ConnMeta, Context, DomainEndpoint, TcpConn, TcpDialer};
use plumbd_core::{BoxStream, CoreError, Endpoint, prefix_stream};
#[cfg(feature = "http-outbound")]
use std::net::SocketAddr;
#[cfg(any(feature = "http-inbound", feature = "http-outbound"))]
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_HEADER: usize = 16 * 1024;

#[cfg(feature = "http-outbound")]
struct HttpInner<S, D> {
    server: S,
    carrier: D,
    credentials: Option<Credentials>,
}

/// HTTP/1.1 CONNECT outbound client chaining over a generic TCP dialer.
#[cfg(feature = "http-outbound")]
pub struct HttpConnector<S, D> {
    inner: Arc<HttpInner<S, D>>,
}

#[cfg(feature = "http-outbound")]
impl<S, D> Clone for HttpConnector<S, D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

#[cfg(feature = "http-outbound")]
impl<S, D> HttpConnector<S, D>
where
    S: Send + Sync + 'static,
    D: TcpDialer<S> + 'static,
{
    pub fn new(server: S, carrier: D, credentials: Option<Credentials>) -> Self {
        Self {
            inner: Arc::new(HttpInner {
                server,
                carrier,
                credentials,
            }),
        }
    }

    fn dial_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        let target_auth = authority::format(&target);
        authority::parse(&target_auth).map_err(CoreError::from)?;

        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target),
            remote_addr,
        };
        Ok(TcpConn::lazy(meta, move |dial_ctx, conn_ctx| {
            Box::pin(async move {
                let mut carrier_conn = inner.carrier.dial_tcp(&conn_ctx, &inner.server).await?;
                carrier_conn.establish_with(&dial_ctx, &conn_ctx).await?;
                let mut stream = carrier_conn.into_datapath(&conn_ctx).await?;
                let mut request =
                    format!("CONNECT {target_auth} HTTP/1.1\r\nHost: {target_auth}\r\n");
                if let Some(creds) = &inner.credentials {
                    let raw = format!("{}:{}", creds.username, creds.password);
                    let encoded = BASE64.encode(raw.as_bytes());
                    request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
                }
                request.push_str("\r\n");

                let trailing = with_handshake_timeout(&dial_ctx, HANDSHAKE_TIMEOUT, async {
                    stream.write_all(request.as_bytes()).await?;
                    stream.flush().await?;
                    let (head, trailing) = read_header(&mut stream).await?;
                    let status = parse_response_status(&head)?;
                    if !(200..300).contains(&status) {
                        return if status == 407 {
                            Err(ProtoError::AuthFailed)
                        } else {
                            Err(ProtoError::Protocol(format!(
                                "HTTP CONNECT rejected with status {status}"
                            )))
                        };
                    }
                    Ok(trailing)
                })
                .await
                .map_err(CoreError::from)?;

                Ok((prefix_stream(trailing, stream), remote_addr))
            })
        }))
    }
}

#[cfg(feature = "http-outbound")]
plumbd_core::impl_endpoint_dialers!(
    tcp for [S, D] HttpConnector<S, D>
    where [S: Send + Sync + 'static, D: TcpDialer<S> + 'static]
    via dial_endpoint
);

#[cfg(feature = "http-outbound")]
impl<S, D> AnyDialer for HttpConnector<S, D>
where
    S: Send + Sync + 'static,
    D: TcpDialer<S> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}

async fn read_header(stream: &mut BoxStream) -> Result<(Bytes, Bytes)> {
    let mut buf = BytesMut::with_capacity(4096);
    let mut scratch = [0u8; 4096];
    loop {
        let prev = buf.len();
        let remaining = MAX_HEADER.saturating_sub(prev);
        if remaining == 0 {
            return Err(ProtoError::Protocol("HTTP header exceeded 16 KiB".into()));
        }
        let limit = remaining.min(scratch.len());
        let n = stream.read(&mut scratch[..limit]).await?;
        if n == 0 {
            return Err(ProtoError::Protocol("unexpected EOF in HTTP header".into()));
        }
        buf.extend_from_slice(&scratch[..n]);
        let search_start = prev.saturating_sub(3);
        if let Some(pos) = buf[search_start..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let head_end = search_start + pos + 4;
            let head = buf.split_to(head_end).freeze();
            return Ok((head, buf.freeze()));
        }
    }
}

#[cfg(feature = "http-outbound")]
fn parse_response_status(head: &[u8]) -> Result<u16> {
    fn inner<'a>(head: &'a [u8], headers: &mut [httparse::Header<'a>]) -> Result<u16> {
        let mut resp = httparse::Response::new(headers);
        match resp.parse(head) {
            Ok(httparse::Status::Complete(n)) if n == head.len() => resp
                .code
                .ok_or_else(|| ProtoError::Protocol("missing HTTP status code".into())),
            Ok(_) => Err(ProtoError::Protocol(
                "incomplete or trailing bytes in HTTP response head".into(),
            )),
            Err(err) => Err(ProtoError::Protocol(format!(
                "invalid HTTP response: {err}"
            ))),
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    match inner(head, &mut headers) {
        Err(ProtoError::Protocol(msg)) if msg.contains("too many headers") => {
            let mut large = [httparse::EMPTY_HEADER; 256];
            inner(head, &mut large)
        }
        other => other,
    }
}

#[cfg(feature = "http-inbound")]
pub mod server {
    use super::*;
    use plumbd_core::{CancelCause, Graceful, InboundHandler};
    use std::{io, net::SocketAddr};
    use tokio::{net::TcpListener, sync::Semaphore};

    const MAX_CONCURRENT_HANDSHAKES: usize = 1024;

    /// Bind and spawn an HTTP/1.1 CONNECT inbound listener.
    pub async fn spawn(
        listen: SocketAddr,
        credentials: Option<Credentials>,
        graceful: Graceful,
        handler: Arc<dyn InboundHandler>,
    ) -> Result<SocketAddr> {
        let listener = TcpListener::bind(listen).await?;
        let local_addr = listener.local_addr()?;
        let admission = graceful.admission().clone();
        let work = graceful.work().clone();
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));

        work.clone()
            .spawn_unaborted(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = admission.cancelled() => break,
                        res = listener.accept() => res,
                    };
                    let (tcp, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "HTTP inbound accept failed");
                            continue;
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    let (session_ctx, session_cancel) = work.child();
                    let handler = handler.clone();
                    let credentials = credentials.clone();
                    let admission = admission.clone();
                    let task_ctx = session_ctx.clone();
                    let _ = session_ctx.spawn(async move {
                        let _cancel_on_drop = session_cancel.cancel_on_drop(CancelCause::Cancelled);
                        let mut stream: BoxStream = Box::pin(tcp);
                        let handshake =
                            with_handshake_timeout(&admission, HANDSHAKE_TIMEOUT, async {
                                handle_connect(&mut stream, credentials.as_ref()).await
                            })
                            .await;
                        drop(permit);
                        let Ok((destination, trailing)) = handshake else {
                            return;
                        };
                        let request = plumbd_core::IncomingTcp::pending(
                            peer,
                            destination,
                            stream,
                            move |mut stream, reply| {
                                Box::pin(async move {
                                    match reply {
                                        plumbd_core::TcpReply::Accept => {
                                            stream
                                                .write_all(
                                                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                                                )
                                                .await?;
                                            stream.flush().await?;
                                            Ok(prefix_stream(trailing, stream))
                                        }
                                        plumbd_core::TcpReply::Reject => {
                                            write_error(&mut stream, "403 Forbidden", false)
                                                .await?;
                                            Ok(stream)
                                        }
                                    }
                                })
                            },
                        );
                        handler.handle_tcp(&task_ctx, request).await;
                    });
                }
            })
            .map_err(|_| ProtoError::Core(CoreError::Closed))?;

        Ok(local_addr)
    }

    async fn handle_connect(
        stream: &mut BoxStream,
        expected: Option<&Credentials>,
    ) -> Result<(Endpoint, Bytes)> {
        let (head, trailing) = match read_header(stream).await {
            Ok(pair) => pair,
            Err(err) => {
                let _ = write_error(stream, "400 Bad Request", false).await;
                return Err(err);
            }
        };

        let parsed = parse_connect_request(&head, expected);
        match parsed {
            Ok(destination) => Ok((destination, trailing)),
            Err(ProtoError::AuthFailed) => {
                let _ = write_error(stream, "407 Proxy Authentication Required", true).await;
                Err(ProtoError::AuthFailed)
            }
            Err(err) => {
                let _ = write_error(stream, "400 Bad Request", false).await;
                Err(err)
            }
        }
    }

    async fn write_error(stream: &mut BoxStream, status: &str, proxy_auth: bool) -> io::Result<()> {
        let mut resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n");
        if proxy_auth {
            resp.push_str("Proxy-Authenticate: Basic realm=\"plumbd\"\r\n");
        }
        resp.push_str("\r\n");
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    }

    fn parse_connect_request(head: &[u8], expected: Option<&Credentials>) -> Result<Endpoint> {
        fn inner<'a>(
            head: &'a [u8],
            headers: &mut [httparse::Header<'a>],
            expected: Option<&Credentials>,
        ) -> Result<Endpoint> {
            let mut req = httparse::Request::new(headers);
            let consumed = match req.parse(head) {
                Ok(httparse::Status::Complete(n)) => n,
                Ok(httparse::Status::Partial) => {
                    return Err(ProtoError::Protocol("incomplete HTTP request".into()));
                }
                Err(err) => {
                    return Err(ProtoError::Protocol(format!("invalid HTTP request: {err}")));
                }
            };
            if consumed != head.len() {
                return Err(ProtoError::Protocol("smuggled HTTP request bytes".into()));
            }
            if req.method != Some("CONNECT") {
                return Err(ProtoError::Protocol("HTTP method must be CONNECT".into()));
            }
            let path = req
                .path
                .ok_or_else(|| ProtoError::Protocol("missing CONNECT target".into()))?;
            let destination = authority::parse(path)?;

            if let Some(creds) = expected {
                let auth_header = req
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
                    .and_then(|h| std::str::from_utf8(h.value).ok())
                    .map(str::trim);
                let Some(value) = auth_header else {
                    return Err(ProtoError::AuthFailed);
                };
                let Some(encoded) = value
                    .strip_prefix("Basic ")
                    .or_else(|| value.strip_prefix("basic "))
                else {
                    return Err(ProtoError::AuthFailed);
                };
                let decoded = BASE64
                    .decode(encoded.trim().as_bytes())
                    .map_err(|_| ProtoError::AuthFailed)?;
                let decoded_str =
                    std::str::from_utf8(&decoded).map_err(|_| ProtoError::AuthFailed)?;
                let Some((user, pass)) = decoded_str.split_once(':') else {
                    return Err(ProtoError::AuthFailed);
                };
                if !creds.matches(user, pass) {
                    return Err(ProtoError::AuthFailed);
                }
            }

            Ok(destination)
        }

        let mut headers = [httparse::EMPTY_HEADER; 64];
        match inner(head, &mut headers, expected) {
            Err(ProtoError::Protocol(msg)) if msg.contains("too many headers") => {
                let mut large = [httparse::EMPTY_HEADER; 256];
                inner(head, &mut large, expected)
            }
            other => other,
        }
    }
}

#[cfg(test)]
#[cfg(all(feature = "http-inbound", feature = "http-outbound"))]
mod tests {
    use super::*;
    use plumbd_core::{BoxFuture, Graceful, InboundHandler, TcpDialer, UdpFlow};
    use std::net::SocketAddr;
    use tokio::net::TcpStream;

    struct DirectTcpCarrier;
    impl TcpDialer<SocketAddr> for DirectTcpCarrier {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move {
                let tcp = TcpStream::connect(addr).await?;
                Ok(TcpConn::established(
                    Box::pin(tcp) as BoxStream,
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    struct EchoHandler;
    impl InboundHandler for EchoHandler {
        fn handle_tcp(
            &self,
            ctx: &Context,
            request: plumbd_core::IncomingTcp,
        ) -> BoxFuture<'static, ()> {
            let ctx = ctx.clone();
            Box::pin(async move {
                let destination = request.destination().clone();
                let mut stream = request.into_datapath(&ctx).await.unwrap();
                let _ = stream
                    .write_all(format!("dst={};", authority::format(&destination)).as_bytes())
                    .await;
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream.write_all(&buf[..n]).await;
                }
                let _ = stream.shutdown().await;
            })
        }

        fn handle_udp(
            &self,
            _ctx: &Context,
            _source: SocketAddr,
            _destination: Endpoint,
            _flow: UdpFlow,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn http_connect_round_trip_auth_and_smuggling_rejection() {
        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let creds = Credentials {
            username: "alice".into(),
            password: "secret".into(),
        };
        let listen = server::spawn(
            "127.0.0.1:0".parse().unwrap(),
            Some(creds.clone()),
            graceful.clone(),
            Arc::new(EchoHandler),
        )
        .await
        .unwrap();

        // 1. Valid auth + domain target round-trip.
        let client = HttpConnector::new(listen, DirectTcpCarrier, Some(creds));
        let mut stream = client
            .dial_tcp(&root, &DomainEndpoint::new("example.com", 443))
            .await
            .unwrap()
            .into_datapath(&root)
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"dst=example.com:443;hello");

        // 2. Wrong credentials rejected with 407.
        let bad_client = HttpConnector::new(
            listen,
            DirectTcpCarrier,
            Some(Credentials {
                username: "alice".into(),
                password: "wrong".into(),
            }),
        );
        let target_ip: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let mut bad_conn = bad_client.dial_tcp(&root, &target_ip).await.unwrap();
        assert!(bad_conn.establish(&root).await.is_err());

        // 3. Bare LF smuggling rejected with 400.
        let mut raw = TcpStream::connect(listen).await.unwrap();
        raw.write_all(b"CONNECT example.com:443 HTTP/1.1\nHost: example.com:443\n\n\r\n\r\n")
            .await
            .unwrap();
        let mut raw_resp = Vec::new();
        raw.read_to_end(&mut raw_resp).await.unwrap();
        assert!(raw_resp.starts_with(b"HTTP/1.1 400 Bad Request"));

        // 4. Client rejects CRLF-injected domain targets before sending any request.
        assert!(
            client
                .dial_tcp(
                    &root,
                    &DomainEndpoint::new(
                        "evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
                        443,
                    ),
                )
                .await
                .is_err()
        );

        graceful
            .drain(Some(std::time::Duration::from_secs(2)))
            .await;
    }
}
