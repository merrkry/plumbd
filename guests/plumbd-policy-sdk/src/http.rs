use crate::{
    HttpTarget, Outbound,
    http_types::{ErrorCode, Fields, Method, Request, RequestOptions, Response, Scheme},
    spawn_local, wit_future, wit_stream,
};
use futures_util::{Stream, TryStreamExt, stream};
use wit_bindgen::StreamReader;

type Result<T> = std::result::Result<T, ErrorCode>;

impl Copy for HttpTarget<'_> {}

impl Clone for HttpTarget<'_> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a> From<&'a Outbound> for HttpTarget<'a> {
    fn from(outbound: &'a Outbound) -> Self {
        Self {
            outbound,
            trust: None,
        }
    }
}

/// Prepare a request for the default WASI HTTP client or an explicit outbound.
/// Set headers and timeouts before providing the body.
pub struct HttpRequest<'a> {
    method: Method,
    scheme: Scheme,
    authority: &'a str,
    path_with_query: &'a str,
    pub headers: Fields,
    pub options: RequestOptions,
}

impl<'a> HttpRequest<'a> {
    pub fn new(
        method: Method,
        scheme: Scheme,
        authority: &'a str,
        path_with_query: &'a str,
    ) -> Self {
        Self {
            method,
            scheme,
            authority,
            path_with_query,
            headers: Fields::new(),
            options: RequestOptions::new(),
        }
    }

    pub fn body(self, body: Option<Vec<u8>>) -> Result<Request> {
        let contents = body.map(|payload| {
            let (mut writer, reader) = wit_stream::new();
            spawn_local(async move {
                let _ = writer.write_all(payload).await;
            });
            reader
        });
        self.build(contents)
    }

    /// Supply the body incrementally. Run the producer concurrently with the send.
    pub fn stream(self, contents: StreamReader<u8>) -> Result<Request> {
        self.build(Some(contents))
    }

    fn build(self, contents: Option<StreamReader<u8>>) -> Result<Request> {
        let (trailers_tx, trailers_rx) = wit_future::new(|| Ok(None));
        spawn_local(async move {
            let _ = trailers_tx.write(Ok(None)).await;
        });
        let (req, _done) = Request::new(self.headers, contents, trailers_rx, Some(self.options));
        req.set_method(&self.method)
            .map_err(|()| ErrorCode::HttpRequestMethodInvalid)?;
        req.set_scheme(Some(&self.scheme))
            .map_err(|()| ErrorCode::HttpRequestUriInvalid)?;
        req.set_authority(Some(self.authority))
            .map_err(|()| ErrorCode::HttpRequestUriInvalid)?;
        req.set_path_with_query(Some(self.path_with_query))
            .map_err(|()| ErrorCode::HttpRequestUriInvalid)?;
        Ok(req)
    }
}

impl Response {
    /// Stream body chunks without a cumulative size limit, including any terminal error from WASI.
    /// Read the status and headers before consuming the response.
    pub fn body_stream(self) -> impl Stream<Item = Result<Vec<u8>>> {
        self.chunks(None)
    }

    fn chunks(self, limit: Option<usize>) -> impl Stream<Item = Result<Vec<u8>>> {
        const CHUNK_SIZE: usize = 16 * 1024;
        let (done, done_rx) = wit_future::new(|| Ok(()));
        let (reader, trailers) = Self::consume_body(self, done_rx);
        stream::try_unfold(
            (reader, trailers, done, limit),
            move |(mut reader, trailers, done, mut remaining)| async move {
                // Probe one byte beyond the limit even for chunked bodies and zero limits.
                let capacity =
                    remaining.map_or(CHUNK_SIZE, |n| n.saturating_add(1).min(CHUNK_SIZE));
                let (_, chunk) = reader.read(Vec::with_capacity(capacity)).await;
                if chunk.is_empty() {
                    trailers.await?;
                    return Ok(None);
                }
                if let Some(left) = &mut remaining {
                    *left = left
                        .checked_sub(chunk.len())
                        .ok_or_else(|| ErrorCode::HttpResponseBodySize(limit.map(|n| n as u64)))?;
                }
                Ok(Some((chunk, (reader, trailers, done, remaining))))
            },
        )
    }

    /// Collect at most `limit` bytes, rejecting an oversized or truncated body.
    pub async fn read_body(self, limit: usize) -> Result<Vec<u8>> {
        self.chunks(Some(limit))
            .try_fold(Vec::new(), async |mut bytes, chunk| {
                bytes.extend_from_slice(&chunk);
                Ok(bytes)
            })
            .await
    }
}
