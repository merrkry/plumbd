use super::{MAX_BYTES, Outcome, SniffInfo, SniffProtocol};
use crate::authority;
use bytes::{Bytes, BytesMut};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, ReadBuf};

pub(super) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// Feed buffered frames first and record every subsequent read before
// h2 sees it, even if sniffing is cancelled inside the decoder.
struct Http2Input<'a, R> {
    stream: R,
    replay: &'a mut BytesMut,
    position: usize,
    error: Option<io::Error>,
}

impl<R: AsyncRead + Unpin> AsyncRead for Http2Input<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let buffered = &this.replay[this.position..];
        if !buffered.is_empty() {
            let count = buf.remaining().min(buffered.len());
            buf.put_slice(&buffered[..count]);
            this.position += count;
        } else {
            let before = buf.filled().len();
            if let Err(error) = ready!(Pin::new(&mut this.stream).poll_read(cx, buf)) {
                // Keep transport errors distinct from malformed/truncated frames.
                this.error = Some(error);
                return Poll::Ready(Ok(()));
            }
            this.replay.extend_from_slice(&buf.filled()[before..]);
            this.position = this.replay.len();
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) async fn http2(
    stream: impl AsyncRead + Unpin,
    replay: &mut BytesMut,
) -> io::Result<Option<SniffInfo>> {
    let mut reader = Http2Input {
        stream,
        replay,
        position: PREFACE.len(),
        error: None,
    };
    let info = first_request(&mut reader).await;
    match reader.error {
        Some(error) => Err(error),
        None => Ok(info),
    }
}

// Decode just the first request. The frame codec owns HPACK, padding and
// CONTINUATION handling. No server handshake or response is sent.
async fn first_request(input: impl AsyncRead + Unpin) -> Option<SniffInfo> {
    use futures_util::StreamExt;
    use h2::frame::Frame;

    let mut frames = h2::Codec::<_, Bytes>::new(tokio::io::join(input, tokio::io::sink()));
    frames.set_max_recv_header_list_size(MAX_BYTES);
    if !matches!(frames.next().await?, Ok(Frame::Settings(s)) if !s.is_ack()) {
        return None;
    }
    let headers = loop {
        match frames.next().await?.ok()? {
            Frame::Headers(h) if h.stream_id().is_client_initiated() && !h.is_over_size() => {
                break h;
            }
            Frame::Settings(_) | Frame::Priority(_) | Frame::Ping(_) => {}
            Frame::WindowUpdate(w) if w.stream_id().is_zero() && w.size_increment() != 0 => {}
            _ => return None,
        }
    };
    // These are request-level checks normally made above the frame codec.
    let mut length = None;
    for value in headers.fields().get_all(http::header::CONTENT_LENGTH) {
        let n = h2::frame::parse_u64(value.as_bytes()).ok()?;
        if (headers.is_end_stream() && n != 0) || length.is_some_and(|prev| prev != n) {
            return None;
        }
        length = Some(n);
    }
    let (pseudo, fields) = headers.into_parts();
    if pseudo.status.is_some() || pseudo.protocol.is_some() {
        return None;
    }
    if pseudo.method? == http::Method::CONNECT {
        if pseudo.path.is_some() || pseudo.scheme.is_some() || pseudo.authority.is_none() {
            return None;
        }
    } else {
        pseudo.scheme?.parse::<http::uri::Scheme>().ok()?;
        let path = pseudo.path?;
        if path.is_empty() {
            return None;
        }
        path.parse::<http::uri::PathAndQuery>().ok()?;
    }
    let domain = if let Some(value) = pseudo.authority {
        let authority = value.parse::<http::uri::Authority>().ok()?;
        domain_from_authority(authority.as_str())
    } else {
        fields
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .and_then(domain_from_authority)
    };
    Some(SniffInfo {
        protocol: SniffProtocol::Http2,
        domain,
    })
}

#[derive(Default)]
pub(super) struct Http1 {
    start: usize,
    scanned: usize,
    // None until the request line has been consumed.
    fields: Option<usize>,
}

fn http(domain: Option<String>) -> Outcome {
    Outcome::Found(SniffInfo {
        protocol: SniffProtocol::Http,
        domain,
    })
}

// RFC 9110 field values admit HTAB, SP, visible bytes and obs-text.
// A reduction lets the compiler vectorize checks on large field values.
fn valid_value(bytes: &[u8]) -> bool {
    bytes.iter().fold(true, |valid, &b| {
        valid & ((b >= b' ') | (b == b'\t')) & (b != 0x7f)
    })
}

impl Http1 {
    // Offsets always refer to the replay buffer. A line is parsed as soon
    // as it is complete, independently of any later bytes in the same read.
    pub(super) fn inspect(&mut self, bytes: &[u8]) -> Outcome {
        debug_assert!(self.start <= self.scanned && self.scanned <= bytes.len());
        while let Some(n) = memchr::memchr(b'\n', &bytes[self.scanned..]) {
            self.scanned += n + 1;
            let line = &bytes[self.start..self.scanned];
            self.start = self.scanned;
            if matches!(line, b"\r\n" | b"\n") {
                if self.fields.is_some() {
                    return http(None);
                }
                continue;
            }
            if let Some(count) = &mut self.fields {
                *count += 1;
                if *count > 256 {
                    return Outcome::Unknown;
                }
                let Some(colon) = memchr::memchr(b':', line) else {
                    return Outcome::Unknown;
                };
                // Validate only the field name here. httparse accepts an
                // unfinished value, and no header allocation is needed.
                if httparse::parse_headers(&line[..=colon], &mut [httparse::EMPTY_HEADER]).is_err()
                {
                    return Outcome::Unknown;
                }
                let value = &line[colon + 1..line.len() - 1];
                let value = value.strip_suffix(b"\r").unwrap_or(value);
                if !valid_value(value) {
                    return Outcome::Unknown;
                }
                if line[..colon].eq_ignore_ascii_case(b"host") {
                    return http(
                        std::str::from_utf8(value.trim_ascii())
                            .ok()
                            .and_then(domain_from_authority),
                    );
                }
            } else {
                let mut req = httparse::Request::new(&mut []);
                if req.parse(line).is_err() {
                    return Outcome::Unknown;
                }
                let (Some(method), Some(path), Some(_)) = (req.method, req.path, req.version)
                else {
                    return Outcome::Unknown;
                };
                if method.eq_ignore_ascii_case("CONNECT") {
                    return http(domain_from_authority(path));
                }
                if !path.starts_with('/') && path != "*" {
                    return http(
                        path.parse::<http::Uri>()
                            .ok()
                            .and_then(|uri| domain_from_authority(uri.authority()?.as_str())),
                    );
                }
                self.fields = Some(0);
            }
        }

        // Check an incomplete line early to dismiss non-HTTP streams.
        // Once it grows large, scan only new bytes for invalid controls.
        let partial = &bytes[self.start..];
        let chunk = &bytes[self.scanned..];
        self.scanned = bytes.len();
        if partial.len() <= 64 || partial.len() == chunk.len() {
            let invalid = match self.fields {
                None => httparse::Request::new(&mut []).parse(partial).is_err(),
                Some(_) => httparse::parse_headers(partial, &mut [httparse::EMPTY_HEADER]).is_err(),
            };
            if invalid {
                return Outcome::Unknown;
            }
        } else if !valid_value(chunk.strip_suffix(b"\r").unwrap_or(chunk)) {
            return Outcome::Unknown;
        }
        Outcome::NeedMore
    }
}

fn domain_from_authority(raw: &str) -> Option<String> {
    let mut host = if raw.contains(':') {
        let plumbd_core::Endpoint::Domain { host, .. } = authority::parse(raw).ok()? else {
            return None;
        };
        host
    } else {
        if !authority::is_valid_hostname(raw) {
            return None;
        }
        raw.to_ascii_lowercase()
    };
    if host.ends_with('.') {
        host.pop();
    }
    host.parse::<IpAddr>().is_err().then_some(host)
}
