//! VLESS v0 over TLS and XHTTP, with optional VLESS Encryption.
#![cfg(any(feature = "inbound", feature = "outbound"))]

#[cfg(feature = "outbound")]
mod client;
mod encryption;
mod wire;
mod xhttp;
#[cfg(feature = "outbound")]
pub use client::{VlessClientConfig, VlessConnector};
#[cfg(feature = "inbound")]
pub mod server;
pub use xhttp::{XhttpConfig, XhttpMode};

use plumbd_core::{BoxStream, ProxyStream};
use plumbd_proto::{ProtoError, Result};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

fn user_id(id: &str) -> Result<[u8; 16]> {
    let uuid = if (1..=30).contains(&id.len()) {
        uuid::Uuid::new_v5(&uuid::Uuid::nil(), id.as_bytes())
    } else {
        uuid::Uuid::parse_str(id)
            .map_err(|_| ProtoError::InvalidConfig("invalid VLESS user ID".into()))?
    };
    Ok(uuid.into_bytes())
}

struct Stream<T>(T);
fn boxed<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: T) -> BoxStream {
    Box::pin(Stream(io))
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for Stream<T> {}
impl<T: AsyncRead + Unpin> AsyncRead for Stream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Stream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(all(test, feature = "inbound", feature = "outbound"))]
mod tests;
