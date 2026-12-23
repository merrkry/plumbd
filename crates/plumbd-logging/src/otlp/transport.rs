use crate::otlp::{
    SignalKind,
    layer::IN_OTLP_EXPORTER,
    proto::{ExportLogsServiceResponse, ExportMetricsServiceResponse, ExportTraceServiceResponse},
};
use bytes::Bytes;
use http::{
    HeaderName, HeaderValue, Method, Request, Uri,
    header::{CONTENT_TYPE, HOST, USER_AGENT},
};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use rustls::{ClientConfig, RootCertStore, crypto::ring};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::VecDeque,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpSocket, TcpStream},
    sync::Mutex,
    task::JoinSet,
};
use tokio_rustls::TlsConnector;

const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;
const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";
const CONNECT_STAGGER_DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExportOutcome {
    Success,
    PartialSuccess {
        rejected: u64,
        error_message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Validated OTLP/HTTP endpoint base URL (`http://` or `https://`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpEndpoint {
    scheme: Scheme,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

impl OtlpEndpoint {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("OTLP endpoint must not be empty".into());
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!(
                "OTLP endpoint contains invalid whitespace or control characters: '{raw}'"
            ));
        }

        let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("http://") {
            (Scheme::Http, rest)
        } else if let Some(rest) = trimmed.strip_prefix("https://") {
            (Scheme::Https, rest)
        } else {
            return Err(format!(
                "OTLP endpoint must use http:// or https:// scheme: '{raw}'"
            ));
        };

        if rest.contains('?') || rest.contains('#') {
            return Err(format!(
                "OTLP endpoint must not include a query string or fragment: '{raw}'"
            ));
        }

        let (authority, raw_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        if authority.is_empty() {
            return Err(format!("OTLP endpoint is missing a host: '{raw}'"));
        }
        if authority.contains('@') {
            return Err(
                "OTLP endpoint must not embed credentials in the URL; use --otlp-header instead"
                    .into(),
            );
        }

        let (host, explicit_port) = if let Some(after_open) = authority.strip_prefix('[') {
            let Some((ip_part, tail)) = after_open.split_once(']') else {
                return Err(format!("unclosed IPv6 literal in OTLP endpoint: '{raw}'"));
            };
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|_| format!("invalid IPv6 address in OTLP endpoint: '{ip_part}'"))?;
            if !ip.is_ipv6() {
                return Err(format!(
                    "bracketed host must be an IPv6 address in OTLP endpoint: '{raw}'"
                ));
            }
            let port = if tail.is_empty() {
                None
            } else if let Some(port_str) = tail.strip_prefix(':') {
                Some(parse_port(port_str, raw)?)
            } else {
                return Err(format!("invalid authority in OTLP endpoint: '{raw}'"));
            };
            (ip.to_string(), port)
        } else if let Some((h, port_str)) = authority.rsplit_once(':') {
            if h.contains(':') {
                return Err(format!(
                    "IPv6 address in OTLP endpoint must be enclosed in brackets: '{raw}'"
                ));
            }
            (h.to_owned(), Some(parse_port(port_str, raw)?))
        } else {
            (authority.to_owned(), None)
        };

        if host.is_empty() {
            return Err(format!("OTLP endpoint is missing a host: '{raw}'"));
        }
        if scheme == Scheme::Https {
            ServerName::try_from(host.as_str())
                .map_err(|_| format!("invalid TLS server name in OTLP endpoint: '{host}'"))?;
        }

        let port = explicit_port.unwrap_or_else(|| scheme.default_port());
        let formatted_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if port == scheme.default_port() {
            formatted_host
        } else {
            format!("{formatted_host}:{port}")
        };
        HeaderValue::from_str(&host_header)
            .map_err(|_| format!("invalid Host header derived from OTLP endpoint: '{raw}'"))?;

        let base_path = raw_path.trim_end_matches('/').to_owned();
        if !base_path.is_empty() {
            let probe = format!("{base_path}/v1/logs");
            Uri::builder()
                .path_and_query(probe.as_str())
                .build()
                .map_err(|_| format!("invalid path in OTLP endpoint: '{raw}'"))?;
        }

        Ok(Self {
            scheme,
            host,
            port,
            host_header,
            base_path,
        })
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn signal_path(&self, suffix: &str) -> String {
        debug_assert!(suffix.starts_with('/'));
        format!("{}{suffix}", self.base_path)
    }
}

impl fmt::Display for OtlpEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_header,
            self.base_path
        )
    }
}

fn parse_port(port_str: &str, raw: &str) -> Result<u16, String> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port '{port_str}' in OTLP endpoint: '{raw}'"))?;
    if port == 0 {
        return Err(format!("OTLP endpoint port must be non-zero: '{raw}'"));
    }
    Ok(port)
}

/// Validated custom HTTP header for OTLP requests.
#[derive(Clone, PartialEq, Eq)]
pub struct OtlpHeader {
    name: HeaderName,
    value: HeaderValue,
}

impl fmt::Debug for OtlpHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpHeader")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl OtlpHeader {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (key, value) = raw
            .split_once('=')
            .ok_or_else(|| format!("invalid OTLP header (expected KEY=VALUE): '{raw}'"))?;
        let key = key.trim();
        if key.is_empty() {
            return Err("OTLP header name must not be empty".into());
        }
        let name = HeaderName::from_bytes(key.as_bytes())
            .map_err(|err| format!("invalid OTLP header name '{key}': {err}"))?;
        if matches!(
            name.as_str(),
            "host" | "content-length" | "transfer-encoding" | "content-type"
        ) {
            return Err(format!("OTLP header '{key}' cannot be overridden"));
        }
        let value = HeaderValue::from_str(value.trim())
            .map_err(|err| format!("invalid OTLP header value for '{key}': {err}"))?;
        Ok(Self { name, value })
    }
}

enum ClientConn {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

impl ClientConn {
    fn is_closed(&self) -> bool {
        match self {
            Self::Http1(sender) => sender.is_closed(),
            Self::Http2(sender) => sender.is_closed(),
        }
    }

    async fn send(
        &mut self,
        endpoint: &OtlpEndpoint,
        path: &str,
        headers: &[OtlpHeader],
        user_agent: &HeaderValue,
        payload: Bytes,
    ) -> Result<http::Response<hyper::body::Incoming>, hyper::Error> {
        match self {
            Self::Http1(sender) => {
                sender.ready().await?;
                let req = build_request(endpoint, path, headers, user_agent, payload, false);
                sender.send_request(req).await
            }
            Self::Http2(sender) => {
                sender.ready().await?;
                let req = build_request(endpoint, path, headers, user_agent, payload, true);
                sender.send_request(req).await
            }
        }
    }
}

fn build_request(
    endpoint: &OtlpEndpoint,
    path: &str,
    headers: &[OtlpHeader],
    user_agent: &HeaderValue,
    payload: Bytes,
    is_http2: bool,
) -> Request<Full<Bytes>> {
    let uri = if is_http2 {
        format!(
            "{}://{}{}",
            endpoint.scheme.as_str(),
            endpoint.host_header,
            path
        )
    } else {
        path.to_owned()
    };
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_PROTOBUF),
        )
        .header(USER_AGENT, user_agent.clone());
    if !is_http2 {
        builder = builder.header(HOST, endpoint.host_header.as_str());
    }
    for header in headers {
        builder = builder.header(header.name.clone(), header.value.clone());
    }
    match builder.body(Full::new(payload)) {
        Ok(req) => req,
        Err(err) => {
            debug_assert!(false, "validated OTLP request build failed: {err}");
            let mut fallback = Request::new(Full::new(Bytes::new()));
            *fallback.method_mut() = Method::POST;
            fallback
        }
    }
}

/// Direct host-socket OTLP/HTTP client that bypasses `plumbd-engine`.
#[derive(Clone)]
pub(crate) struct OtlpTransport {
    endpoint: OtlpEndpoint,
    headers: Arc<[OtlpHeader]>,
    bind_interface: Option<String>,
    mark: Option<u32>,
    tls: Option<TlsConnector>,
    request_timeout: Duration,
    user_agent: HeaderValue,
    conn: Arc<Mutex<Option<ClientConn>>>,
}

impl OtlpTransport {
    pub(crate) fn new(
        endpoint: OtlpEndpoint,
        headers: Vec<OtlpHeader>,
        bind_interface: Option<String>,
        mark: Option<u32>,
        request_timeout: Duration,
        service_version: &str,
        extra_ca_pem: Option<&[u8]>,
    ) -> Result<Self, String> {
        validate_socket_options(bind_interface.as_deref(), mark)?;
        let tls = match endpoint.scheme {
            Scheme::Http => None,
            Scheme::Https => Some(build_tls_connector(extra_ca_pem)?),
        };
        let user_agent = HeaderValue::from_str(&format!("plumbd/{service_version}"))
            .unwrap_or_else(|_| HeaderValue::from_static("plumbd"));
        Ok(Self {
            endpoint,
            headers: headers.into(),
            bind_interface,
            mark,
            tls,
            request_timeout,
            user_agent,
            conn: Arc::new(Mutex::new(None)),
        })
    }

    /// Create an independent connection handle sharing configuration for another worker.
    pub(crate) fn clone_disconnected(&self) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            headers: self.headers.clone(),
            bind_interface: self.bind_interface.clone(),
            mark: self.mark,
            tls: self.tls.clone(),
            request_timeout: self.request_timeout,
            user_agent: self.user_agent.clone(),
            conn: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) async fn post_protobuf(
        &self,
        signal: SignalKind,
        body: Vec<u8>,
    ) -> Result<ExportOutcome, String> {
        let path = self.endpoint.signal_path(signal.path_suffix());
        let payload = Bytes::from(body);
        IN_OTLP_EXPORTER
            .scope(true, async {
                tokio::time::timeout(
                    self.request_timeout,
                    self.post_inner(signal, &path, payload),
                )
                .await
                .map_err(|_| format!("OTLP export to {path} timed out"))?
            })
            .await
    }

    async fn post_inner(
        &self,
        signal: SignalKind,
        path: &str,
        payload: Bytes,
    ) -> Result<ExportOutcome, String> {
        let mut guard = self.conn.lock().await;
        // Take ownership out of the slot while sending so cancellation or timeout
        // never leaves a half-consumed HTTP/1.1 connection in the pool.
        let (mut conn, reused) = match guard.take() {
            Some(conn) if !conn.is_closed() => (conn, true),
            _ => (self.connect().await?, false),
        };

        let response = match conn
            .send(
                &self.endpoint,
                path,
                &self.headers,
                &self.user_agent,
                payload.clone(),
            )
            .await
        {
            Ok(resp) => resp,
            Err(_) if reused => {
                conn = self.connect().await?;
                conn.send(
                    &self.endpoint,
                    path,
                    &self.headers,
                    &self.user_agent,
                    payload,
                )
                .await
                .map_err(|retry_err| format!("OTLP HTTP request failed: {retry_err}"))?
            }
            Err(err) => {
                return Err(format!("OTLP HTTP request failed: {err}"));
            }
        };

        let status = response.status();
        let mut incoming = response.into_body();
        let mut drained = 0usize;
        let mut response_body = Vec::new();
        let mut body_error = None;
        let mut body_truncated = false;
        let mut reusable = true;
        while let Some(frame) = incoming.frame().await {
            match frame {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        drained = drained.saturating_add(data.len());
                        if drained > MAX_RESPONSE_BODY_BYTES {
                            reusable = false;
                            body_truncated = true;
                            break;
                        }
                        if status.is_success() {
                            response_body.extend_from_slice(data);
                        }
                    }
                }
                Err(err) => {
                    reusable = false;
                    body_error = Some(err);
                    break;
                }
            }
        }
        if reusable && !conn.is_closed() {
            *guard = Some(conn);
        }

        if !status.is_success() {
            return Err(format!("OTLP collector returned HTTP status {status}"));
        }
        if let Some(err) = body_error {
            return Err(format!("read OTLP collector response body failed: {err}"));
        }
        if body_truncated {
            return Err(format!(
                "OTLP collector response body exceeded {MAX_RESPONSE_BODY_BYTES} bytes"
            ));
        }
        decode_export_response(signal, &response_body)
    }

    async fn connect(&self) -> Result<ClientConn, String> {
        let stream = self.dial_tcp().await?;
        if let Some(tls) = &self.tls {
            let server_name = ServerName::try_from(self.endpoint.host.clone())
                .map_err(|_| format!("invalid TLS server name '{}'", self.endpoint.host))?;
            let tls_stream = tls
                .connect(server_name, stream)
                .await
                .map_err(|err| format!("OTLP TLS handshake failed: {err}"))?;
            let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
            if is_h2 {
                let (sender, conn) =
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                        .await
                        .map_err(|err| format!("OTLP HTTP/2 handshake failed: {err}"))?;
                tokio::spawn(IN_OTLP_EXPORTER.scope(true, async move {
                    let _ = conn.await;
                }));
                Ok(ClientConn::Http2(sender))
            } else {
                let (sender, conn) = http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|err| format!("OTLP HTTP/1.1 handshake failed: {err}"))?;
                tokio::spawn(IN_OTLP_EXPORTER.scope(true, async move {
                    let _ = conn.await;
                }));
                Ok(ClientConn::Http1(sender))
            }
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|err| format!("OTLP HTTP/1.1 handshake failed: {err}"))?;
            tokio::spawn(IN_OTLP_EXPORTER.scope(true, async move {
                let _ = conn.await;
            }));
            Ok(ClientConn::Http1(sender))
        }
    }

    async fn dial_tcp(&self) -> Result<TcpStream, String> {
        let addrs = resolve_host(&self.endpoint.host, self.endpoint.port).await?;
        let stagger = connect_stagger_delay(self.request_timeout);
        let bind_interface: Option<Arc<str>> = self.bind_interface.as_deref().map(Arc::from);
        let mark = self.mark;
        race_connect_addrs(addrs, stagger, move |addr| {
            let bind_interface = bind_interface.clone();
            IN_OTLP_EXPORTER.scope(true, async move {
                connect_host_socket(addr, bind_interface.as_deref(), mark).await
            })
        })
        .await
    }
}

fn decode_export_response(signal: SignalKind, body: &[u8]) -> Result<ExportOutcome, String> {
    if body.is_empty() {
        return Ok(ExportOutcome::Success);
    }
    let partial = match signal {
        SignalKind::Logs => ExportLogsServiceResponse::decode(body)
            .map_err(|err| format!("decode OTLP logs response: {err}"))?
            .partial_success
            .map(|ps| (ps.rejected_log_records, ps.error_message)),
        SignalKind::Metrics => ExportMetricsServiceResponse::decode(body)
            .map_err(|err| format!("decode OTLP metrics response: {err}"))?
            .partial_success
            .map(|ps| (ps.rejected_data_points, ps.error_message)),
        SignalKind::Traces => ExportTraceServiceResponse::decode(body)
            .map_err(|err| format!("decode OTLP traces response: {err}"))?
            .partial_success
            .map(|ps| (ps.rejected_spans, ps.error_message)),
    };
    let Some((rejected, error_message)) = partial else {
        return Ok(ExportOutcome::Success);
    };
    if rejected < 0 {
        return Err(format!(
            "OTLP {} collector returned negative rejected count ({rejected})",
            signal.as_str()
        ));
    }
    let rejected = u64::try_from(rejected).unwrap_or(0);
    if rejected == 0 && error_message.is_empty() {
        return Ok(ExportOutcome::Success);
    }
    Ok(ExportOutcome::PartialSuccess {
        rejected,
        error_message,
    })
}

fn connect_stagger_delay(request_timeout: Duration) -> Duration {
    CONNECT_STAGGER_DELAY.min(request_timeout / 4)
}

fn order_socket_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(&first) = addrs.first() else {
        return Vec::new();
    };
    let mut v6 = VecDeque::new();
    let mut v4 = VecDeque::new();
    for addr in addrs {
        let list = if addr.is_ipv6() { &mut v6 } else { &mut v4 };
        if !list.contains(&addr) {
            list.push_back(addr);
        }
    }
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let mut take_v6 = first.is_ipv6();
    while !v6.is_empty() || !v4.is_empty() {
        let next = if take_v6 {
            v6.pop_front().or_else(|| v4.pop_front())
        } else {
            v4.pop_front().or_else(|| v6.pop_front())
        };
        if let Some(addr) = next {
            ordered.push(addr);
        }
        take_v6 = !take_v6;
    }
    ordered
}

async fn race_connect_addrs<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    stagger: Duration,
    connect: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    let ordered = order_socket_addrs(addrs);
    let mut pending = ordered.into_iter();
    let Some(first) = pending.next() else {
        return Err("no resolved addresses for OTLP endpoint".into());
    };
    if pending.len() == 0 {
        return connect(first).await;
    }

    let mut in_flight: JoinSet<Result<T, String>> = JoinSet::new();
    in_flight.spawn(connect(first));

    let timer = tokio::time::sleep(stagger);
    tokio::pin!(timer);
    let mut last_err = None;

    loop {
        let has_more = pending.len() > 0;
        tokio::select! {
            biased;
            joined = in_flight.join_next(), if !in_flight.is_empty() => {
                let attempt_result = match joined {
                    Some(Ok(res)) => res,
                    Some(Err(join_err)) => Err(format!("OTLP connect task failed: {join_err}")),
                    None => {
                        debug_assert!(false, "join_next returned None while JoinSet was non-empty");
                        break;
                    }
                };
                match attempt_result {
                    Ok(stream) => return Ok(stream),
                    Err(err) => {
                        last_err = Some(err);
                        if let Some(next_addr) = pending.next() {
                            in_flight.spawn(connect(next_addr));
                            if pending.len() > 0 {
                                timer.as_mut().reset(tokio::time::Instant::now() + stagger);
                            }
                        } else if in_flight.is_empty() {
                            break;
                        }
                    }
                }
            }
            () = &mut timer, if has_more => {
                if let Some(next_addr) = pending.next() {
                    in_flight.spawn(connect(next_addr));
                    if pending.len() > 0 {
                        timer.as_mut().reset(tokio::time::Instant::now() + stagger);
                    }
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| "no resolved addresses for OTLP endpoint".into()))
}

pub(crate) fn validate_socket_options(
    bind_interface: Option<&str>,
    mark: Option<u32>,
) -> Result<(), String> {
    if let Some(interface) = bind_interface {
        if interface.is_empty() {
            return Err("OTLP bind interface name must not be empty".into());
        }
        if interface.contains('\0') {
            return Err("OTLP bind interface name must not contain NUL bytes".into());
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err("--otlp-bind-interface is only supported on Linux".into());
        }
    }
    if mark.is_some() {
        #[cfg(not(target_os = "linux"))]
        {
            return Err("--otlp-mark is only supported on Linux".into());
        }
    }
    Ok(())
}

async fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // Host-level OTLP export intentionally bypasses plumbd-engine DNS/outbounds
    // to avoid TUN/proxy routing loops.
    #[expect(
        clippy::disallowed_methods,
        reason = "OTLP exporter intentionally resolves its collector through the host OS outside plumbd-engine"
    )]
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| format!("resolve OTLP endpoint '{host}:{port}': {err}"))?;
    let addrs: Vec<SocketAddr> = resolved.collect();
    if addrs.is_empty() {
        return Err(format!(
            "OTLP endpoint '{host}:{port}' resolved to no addresses"
        ));
    }
    Ok(addrs)
}

async fn connect_host_socket(
    addr: SocketAddr,
    bind_interface: Option<&str>,
    mark: Option<u32>,
) -> Result<TcpStream, String> {
    let raw = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(|err| format!("create OTLP TCP socket: {err}"))?;
    raw.set_nonblocking(true)
        .map_err(|err| format!("configure nonblocking OTLP socket: {err}"))?;
    let _ = raw.set_tcp_nodelay(true);

    #[cfg(target_os = "linux")]
    {
        if let Some(mark) = mark {
            raw.set_mark(mark)
                .map_err(|err| format!("set SO_MARK={mark} on OTLP socket: {err}"))?;
        }
        if let Some(interface) = bind_interface {
            raw.bind_device(Some(interface.as_bytes()))
                .map_err(|err| format!("bind OTLP socket to interface '{interface}': {err}"))?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (bind_interface, mark);

    let socket = TcpSocket::from_std_stream(raw.into());
    let stream = socket
        .connect(addr)
        .await
        .map_err(|err| format!("connect to OTLP endpoint {addr}: {err}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn build_tls_connector(extra_ca_pem: Option<&[u8]>) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem) = extra_ca_pem {
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|err| format!("invalid OTLP CA PEM: {err}"))?;
            roots
                .add(cert)
                .map_err(|err| format!("invalid OTLP CA certificate: {err}"))?;
            added += 1;
        }
        if added == 0 {
            return Err("OTLP extra CA PEM contained no certificates".into());
        }
    }
    #[expect(
        deprecated,
        reason = "ring provider keeps cross-platform builds free of C/ASM toolchains"
    )]
    let provider = Arc::new(ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure OTLP TLS versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::oneshot,
    };

    #[test]
    fn order_socket_addrs_interleaves_families_and_deduplicates() {
        let v6_1: SocketAddr = "[2001:db8::1]:4318".parse().unwrap();
        let v6_2: SocketAddr = "[2001:db8::2]:4318".parse().unwrap();
        let v4_1: SocketAddr = "192.0.2.1:4318".parse().unwrap();
        let v4_2: SocketAddr = "192.0.2.2:4318".parse().unwrap();

        assert_eq!(
            order_socket_addrs(vec![v6_1, v6_2, v6_1, v4_1, v4_2, v4_1]),
            vec![v6_1, v4_1, v6_2, v4_2]
        );
        assert_eq!(
            order_socket_addrs(vec![v4_1, v4_2, v6_1]),
            vec![v4_1, v6_1, v4_2]
        );
        assert_eq!(order_socket_addrs(vec![v4_1, v4_2]), vec![v4_1, v4_2]);
        assert!(order_socket_addrs(Vec::new()).is_empty());
    }

    #[tokio::test]
    async fn race_connect_addrs_bypasses_stalled_first_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let stalled_addr: SocketAddr = "[2001:db8::1]:4318".parse().unwrap();

        let accept_task = tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            server.write_all(b"pong").await.unwrap();
        });

        struct NotifyOnDrop(Option<oneshot::Sender<()>>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let (stalled_tx, stalled_rx) = oneshot::channel();
        let stalled_tx = Arc::new(std::sync::Mutex::new(Some(stalled_tx)));
        let (cancelled_tx, cancelled_rx) = oneshot::channel();
        let cancelled_tx = Arc::new(std::sync::Mutex::new(Some(cancelled_tx)));

        let started = std::time::Instant::now();
        let mut stream = race_connect_addrs(
            vec![stalled_addr, good_addr],
            connect_stagger_delay(Duration::from_secs(10)),
            move |addr| {
                let stalled_tx = stalled_tx.clone();
                let cancelled_tx = cancelled_tx.clone();
                async move {
                    if addr == stalled_addr {
                        let _drop_guard = NotifyOnDrop(cancelled_tx.lock().unwrap().take());
                        if let Some(tx) = stalled_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::future::pending::<Result<TcpStream, String>>().await
                    } else {
                        connect_host_socket(addr, None, None).await
                    }
                }
            },
        )
        .await
        .unwrap();

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "staggered failover took too long: {:?}",
            started.elapsed()
        );
        assert_eq!(stream.peer_addr().unwrap(), good_addr);
        // First address must have been attempted before failover and cancelled once the winner connected.
        stalled_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), cancelled_rx)
            .await
            .unwrap()
            .unwrap();

        stream.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn race_connect_addrs_advances_immediately_on_fast_refusal() {
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();

        let started = std::time::Instant::now();
        let stream = race_connect_addrs(
            vec![closed_addr, good_addr],
            Duration::from_secs(5),
            |addr| connect_host_socket(addr, None, None),
        )
        .await
        .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), good_addr);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "fast failure waited for stagger timer: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn race_connect_addrs_returns_error_when_all_addresses_fail() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = a.local_addr().unwrap();
        let addr_b = b.local_addr().unwrap();
        drop((a, b));

        let err = race_connect_addrs(vec![addr_a, addr_b], Duration::from_millis(50), |addr| {
            connect_host_socket(addr, None, None)
        })
        .await
        .unwrap_err();
        assert!(err.contains("connect to OTLP endpoint"), "err={err}");
    }
}
