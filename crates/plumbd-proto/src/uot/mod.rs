//! UDP associations carried by a reliable proxy stream.
//! A protocol negotiates the stream. Both directions share one codec per stream.
//!
//! Use `dialer.with_uot(SingUotV2)` for a SagerNet peer that accepts the
//! reserved domain or `dialer.with_uot(Xudp)` for a Mux.Cool peer.
//! On the inbound side, use `SingUotV2.wrap(handler)` or create an
//! [`XudpServer`] per authenticated principal and reuse it across connections.
mod server;
mod sing;
mod xudp;

pub use server::{UotServer, serve_length_prefixed};
pub use sing::SingUotV2;
pub use xudp::{Xudp, XudpServer};

use crate::{ProtoError, Result};
use bytes::Bytes;
use plumbd_core::{
    AnyDialer, BoxFuture, BoxStream, ConnectionPool, Context, CoreError, DomainEndpoint, Endpoint,
    TcpConn, TcpDialer, UdpConn, UdpDialer,
    udp_mapping::{
        UdpMappings,
        relay::{Relay, ReturnPath, Uploads},
    },
};
use std::{
    hash::{BuildHasher, RandomState},
    net::SocketAddr,
    sync::Arc,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Private dials accept replies from a single peer. Shared associations must
/// preserve the source address even when it differs from the original target.
#[derive(Clone, Copy, Debug)]
pub enum Association {
    Private,
    /// Opaque identifier scoped to the client, IP family and outbound.
    /// This is a local key, not a wire identifier.
    Shared(u64),
}

/// Open one association without waiting for the first datagram. The first
/// sender on a shared association may differ from the route that opened it.
pub trait Uot<D>: Send + Sync + 'static {
    type Codec: DatagramCodec;

    fn open(
        &self,
        dialer: &D,
        ctx: &Context,
        target: &Endpoint,
        association: Association,
    ) -> impl Future<Output = Result<(BoxStream, Self::Codec)>> + Send;
}

/// One reader and one writer may use this codec concurrently.
pub trait DatagramCodec: Send + Sync + 'static {
    /// Write a header into the empty buffer. On failure the packet is dropped and the
    /// next packet must still be encodable with the same codec.
    fn encode_header(&self, peer: &Endpoint, len: u16, header: &mut Vec<u8>) -> Result<()>;

    /// Consume control frames internally. None ends the association.
    fn read_packet(
        &self,
        reader: &mut (impl AsyncRead + Unpin + Send),
    ) -> impl Future<Output = Result<Option<(Endpoint, Bytes)>>> + Send;
}

pub trait UotExt: Sized + Send + Sync + 'static {
    /// Preserve TCP capabilities and use this protocol for every UDP dial.
    /// The peer must support the same protocol on the selected carrier.
    fn with_uot<U: Uot<Self>>(self, protocol: U) -> WithUot<Self, U> {
        WithUot {
            inner: Arc::new(Connector {
                identities: RandomState::new(),
                dialer: self,
                protocol,
            }),
            mappings: Arc::default(),
        }
    }
}

impl<D: Send + Sync + 'static> UotExt for D {}

struct Connector<D, U> {
    identities: RandomState,
    dialer: D,
    protocol: U,
}

pub struct WithUot<D, U> {
    inner: Arc<Connector<D, U>>,
    mappings: Arc<UdpMappings<Relay>>,
}

impl<D, U> Clone for WithUot<D, U> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            mappings: self.mappings.clone(),
        }
    }
}

impl<T, D: TcpDialer<T>, U: Uot<D>> TcpDialer<T> for WithUot<D, U> {
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a T,
    ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
        self.inner.dialer.dial_tcp(ctx, target)
    }
}

impl<D: Send + Sync + 'static, U: Uot<D>> WithUot<D, U> {
    fn dial_udp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<UdpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        let inner = self.inner.clone();
        Ok(self
            .mappings
            .dial(target.clone(), move |ctx, uploads, replies| async move {
                let association = match replies.shared_identity() {
                    Some(identity) => Association::Shared(inner.identities.hash_one(identity)),
                    None => Association::Private,
                };
                let (stream, codec) = inner
                    .protocol
                    .open(&inner.dialer, &ctx, &target, association)
                    .await?;
                Ok(drive(stream, codec, uploads, replies))
            }))
    }
}

plumbd_core::impl_endpoint_dialers!(
    udp for [D, U] WithUot<D, U>
    where [D: Send + Sync + 'static, U: Uot<D>]
    via dial_udp_endpoint
);

impl<D: AnyDialer, U: Uot<D>> ConnectionPool for WithUot<D, U> {
    fn begin_drain(&self) {
        self.mappings.begin_drain();
        if let Some(pool) = self.inner.dialer.connection_pool() {
            pool.begin_drain();
        }
    }

    fn reset_pools(&self) {
        self.mappings.reset_pools();
        if let Some(pool) = self.inner.dialer.connection_pool() {
            pool.reset_pools();
        }
    }
}

impl<D: AnyDialer, U: Uot<D>> AnyDialer for WithUot<D, U> {
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        Some(Arc::new(self.clone()))
    }
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        self.inner.dialer.as_ip_tcp()
    }
    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        self.inner.dialer.as_domain_tcp()
    }
    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }
    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

async fn read_payload(reader: &mut (impl AsyncRead + Unpin), limit: usize) -> Result<Bytes> {
    let len = usize::from(reader.read_u16().await?);
    if len > limit {
        return Err(ProtoError::Protocol("oversized UDP frame".into()));
    }
    let mut buf = vec![0; len];
    reader.read_exact(&mut buf).await?;
    Ok(Bytes::from(buf))
}

struct PacketWriter<'a, W, C> {
    stream: W,
    codec: &'a C,
    frame: Vec<u8>,
}

impl<'a, W: AsyncWrite + Unpin, C: DatagramCodec> PacketWriter<'a, W, C> {
    fn new(stream: W, codec: &'a C) -> Self {
        Self {
            stream,
            codec,
            frame: Vec::with_capacity(32),
        }
    }

    /// Invalid individual datagrams must not tear down other routes.
    async fn send(&mut self, peer: &Endpoint, payload: &[u8]) -> std::io::Result<bool> {
        let Ok(len) = u16::try_from(payload.len()) else {
            return Ok(false);
        };
        self.frame.clear();
        if self
            .codec
            .encode_header(peer, len, &mut self.frame)
            .is_err()
        {
            return Ok(false);
        }
        // Avoid emitting a separate carrier frame for the header.
        self.frame.extend_from_slice(payload);
        self.stream.write_all(&self.frame).await?;
        self.stream.flush().await?;
        Ok(true)
    }
}

async fn drive(
    stream: BoxStream,
    codec: impl DatagramCodec,
    mut uploads: Uploads,
    replies: ReturnPath,
) {
    let (mut reader, writer) = tokio::io::split(stream);
    let mut writer = PacketWriter::new(writer, &codec);
    let up = async {
        while let Some((destination, payload)) = uploads.recv().await {
            match writer.send(&destination, &payload).await {
                Ok(true) => uploads.sent(payload.len()),
                Ok(false) => continue,
                Err(_) => break,
            }
        }
        let _ = writer.stream.shutdown().await;
    };
    let down = async {
        while let Ok(Some((source, payload))) = codec.read_packet(&mut reader).await {
            replies.deliver(source, payload).await;
        }
    };
    tokio::select! {
        () = up => {}
        () = down => {}
    }
}

#[cfg(test)]
mod tests;
