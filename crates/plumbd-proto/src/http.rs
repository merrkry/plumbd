//! HTTP/1.1 CONNECT outbound (`http-outbound` feature) and inbound (`http-inbound` feature) proxy.

use crate::{
    Credentials, HANDSHAKE_TIMEOUT, ProtoError, Result, authority, with_handshake_timeout,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::{Bytes, BytesMut};
#[cfg(feature = "http-outbound")]
use plumbd_core::{AnyDialer, ConnMeta, Context, CoreError, DomainEndpoint, TcpConn, TcpDialer};
use plumbd_core::{BoxStream, Endpoint, prefix_stream};
#[cfg(feature = "http-outbound")]
use std::net::SocketAddr;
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
        authority::validate(&target).map_err(CoreError::from)?;
        let target_auth = authority::format(&target);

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

fn parse_with_header_retry<'a, T>(
    head: &'a [u8],
    parse: impl Fn(&'a [u8], &mut [httparse::Header<'a>]) -> std::result::Result<T, httparse::Error>,
) -> std::result::Result<T, httparse::Error> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    match parse(head, &mut headers) {
        Err(httparse::Error::TooManyHeaders) => {
            let mut large = [httparse::EMPTY_HEADER; 256];
            parse(head, &mut large)
        }
        other => other,
    }
}

#[cfg(feature = "http-outbound")]
fn parse_response_status(head: &[u8]) -> Result<u16> {
    let status = parse_with_header_retry(head, |head, headers| {
        let mut resp = httparse::Response::new(headers);
        let parsed = resp.parse(head)?;
        Ok((parsed, resp.code))
    })
    .map_err(|err| ProtoError::Protocol(format!("invalid HTTP response: {err}")))?;

    match status {
        (httparse::Status::Complete(n), Some(code)) if n == head.len() => Ok(code),
        (httparse::Status::Complete(n), None) if n == head.len() => {
            Err(ProtoError::Protocol("missing HTTP status code".into()))
        }
        _ => Err(ProtoError::Protocol(
            "incomplete or trailing bytes in HTTP response head".into(),
        )),
    }
}

#[cfg(feature = "http-inbound")]
pub mod server {
    use super::*;
    use plumbd_core::{
        Context, InboundHandler,
        server::{StreamInput, StreamServer},
    };
    use std::io;
    use tokio::sync::Semaphore;

    const MAX_CONCURRENT_HANDSHAKES: usize = 1024;

    pub struct Server {
        credentials: Option<Credentials>,
        permits: Semaphore,
    }

    impl Server {
        pub fn new(credentials: Option<Credentials>) -> Self {
            Self {
                credentials,
                permits: Semaphore::new(MAX_CONCURRENT_HANDSHAKES),
            }
        }
    }

    impl StreamServer for Server {
        async fn serve(
            &self,
            ctx: &Context,
            admission: &Context,
            input: StreamInput,
            handler: Arc<dyn InboundHandler>,
        ) {
            let Ok(permit) = self.permits.try_acquire() else {
                return;
            };
            let mut stream = input.stream;
            let peer = input.peer;
            let handshake = with_handshake_timeout(admission, HANDSHAKE_TIMEOUT, async {
                handle_connect(&mut stream, self.credentials.as_ref()).await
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
                                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                    .await?;
                                stream.flush().await?;
                                Ok(prefix_stream(trailing, stream))
                            }
                            plumbd_core::TcpReply::Reject => {
                                write_error(&mut stream, "403 Forbidden", false).await?;
                                Ok(stream)
                            }
                        }
                    })
                },
            );
            handler.handle_tcp(ctx, request).await;
        }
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
        let parsed = parse_with_header_retry(head, |head, headers| {
            let mut req = httparse::Request::new(headers);
            let status = req.parse(head)?;
            let auth = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
                .map(|h| h.value);
            Ok((status, req.method, req.path, auth))
        })
        .map_err(|err| ProtoError::Protocol(format!("invalid HTTP request: {err}")))?;

        let (status, method, path, auth_header) = parsed;
        let consumed = match status {
            httparse::Status::Complete(n) => n,
            httparse::Status::Partial => {
                return Err(ProtoError::Protocol("incomplete HTTP request".into()));
            }
        };
        if consumed != head.len() {
            return Err(ProtoError::Protocol("smuggled HTTP request bytes".into()));
        }
        if method != Some("CONNECT") {
            return Err(ProtoError::Protocol("HTTP method must be CONNECT".into()));
        }
        let path = path.ok_or_else(|| ProtoError::Protocol("missing CONNECT target".into()))?;
        let destination = authority::parse(path)?;

        if let Some(creds) = expected {
            let value = auth_header
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(str::trim)
                .ok_or(ProtoError::AuthFailed)?;
            let Some((scheme, encoded)) = value.split_once(' ') else {
                return Err(ProtoError::AuthFailed);
            };
            if !scheme.eq_ignore_ascii_case("basic") {
                return Err(ProtoError::AuthFailed);
            }
            let decoded = BASE64
                .decode(encoded.trim().as_bytes())
                .map_err(|_| ProtoError::AuthFailed)?;
            let decoded_str = std::str::from_utf8(&decoded).map_err(|_| ProtoError::AuthFailed)?;
            let Some((user, pass)) = decoded_str.split_once(':') else {
                return Err(ProtoError::AuthFailed);
            };
            if !creds.matches(user, pass) {
                return Err(ProtoError::AuthFailed);
            }
        }

        Ok(destination)
    }
}

#[cfg(test)]
#[cfg(all(feature = "http-inbound", feature = "http-outbound"))]
mod tests {
    use super::*;
    use crate::test_support::DirectCarrier;
    use plumbd_core::server::StreamServer;
    use plumbd_core::{BoxFuture, Graceful, InboundHandler, TcpDialer, UdpFlow};
    use std::net::SocketAddr;
    use tokio::net::TcpStream;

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
            _source: Option<SocketAddr>,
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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        Arc::new(server::Server::new(Some(creds.clone())))
            .accept(listener, &graceful, Arc::new(EchoHandler))
            .unwrap();

        // 1. Valid auth + domain target round-trip.
        let client = HttpConnector::new(listen, DirectCarrier, Some(creds));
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
            DirectCarrier,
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
