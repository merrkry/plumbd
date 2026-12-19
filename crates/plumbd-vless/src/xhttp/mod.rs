//! XHTTP with path-based session and sequence IDs, body uploads, and
//! the default Referer padding placement.
#[cfg(feature = "outbound")]
pub mod client;
#[cfg(feature = "inbound")]
pub mod server;

use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::{Frame, Incoming};
use plumbd_core::Context;
use plumbd_proto::{ProtoError, Result};
use std::io;
use tokio::io::DuplexStream;
use tokio_util::io::{ReaderStream, StreamReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhttpMode {
    /// Packet uploads on clients, accept all three modes on servers.
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Clone, Debug)]
pub struct XhttpConfig {
    /// HTTP authority, independent of the TLS server name.
    pub host: String,
    pub path: String,
    pub mode: XhttpMode,
}

impl XhttpConfig {
    pub(crate) fn normalize(&mut self) -> Result<()> {
        if self.host.parse::<http::uri::Authority>().is_err() || self.host.contains('@') {
            return Err(ProtoError::InvalidConfig("invalid XHTTP authority".into()));
        }
        if !self.path.starts_with('/') {
            self.path.insert(0, '/');
        }
        if !self.path.ends_with('/') {
            self.path.push('/');
        }
        if self.path.contains(['?', '#']) || self.path.parse::<http::uri::PathAndQuery>().is_err() {
            return Err(ProtoError::InvalidConfig("invalid XHTTP path".into()));
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Executor(Context);
impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Executor {
    fn execute(&self, task: F) {
        let _ = self.0.spawn(task);
    }
}

type Body = UnsyncBoxBody<Bytes, io::Error>;

fn empty_body() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn data_frames(
    reader: DuplexStream,
) -> impl futures_util::Stream<Item = io::Result<Frame<Bytes>>> + Unpin {
    ReaderStream::with_capacity(reader, 16384).map_ok(Frame::data)
}

fn body(reader: DuplexStream) -> Body {
    StreamBody::new(data_frames(reader)).boxed_unsync()
}
#[cfg(feature = "inbound")]
fn reader(body: Incoming) -> impl tokio::io::AsyncRead + Unpin + Send + 'static {
    StreamReader::new(body.into_data_stream().map_err(io::Error::other))
}
fn padding() -> String {
    "X".repeat(rand::random_range(100..=1000))
}
const CAPACITY: usize = 64 * 1024;
const MAX_POST: usize = 1_000_000;
const UPLOADS_PER_IP: usize = 64;

// At 80 MiB/s and 50 ms RTT, 4 MiB can be in flight before a window
// update arrives. Leave room for batching updates. A single stream can
// use the whole connection's credit, which all concurrent uploads share.
const H2_WINDOW: u32 = 5 * 1024 * 1024;

// The response owns the HTTP workers, including pending uploads on other
// connections. Cancel them even when the response is dropped before polling.
struct Scoped<S> {
    stream: S,
    _cancel: plumbd_core::context::CancelOnDrop,
}
impl<S: futures_util::Stream + Unpin> futures_util::Stream for Scoped<S> {
    type Item = S::Item;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::pin::Pin::new(&mut self.stream).poll_next(cx)
    }
}
