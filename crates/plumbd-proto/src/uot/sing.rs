//! SagerNet UDP-over-TCP v2. The preamble uses SOCKS addresses, while
//! unconnected datagrams use a different address family numbering.
use super::{
    Association, DatagramCodec, Uot, UotServer, read_payload,
    server::{Routes, serve_length_prefixed},
};
use crate::{
    Result,
    socks5_addr::{self, AddrTags},
};
use bytes::Bytes;
use plumbd_core::{BoxStream, Context, DomainEndpoint, Endpoint, InboundHandler, TcpDialer};
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const HOST: &str = "sp.v2.udp-over-tcp.arpa";
const UNCONNECTED: u8 = 0;
const CONNECTED: u8 = 1;
const UOT_TAGS: AddrTags = AddrTags {
    ipv4: 0,
    ipv6: 1,
    domain: 2,
};

#[derive(Clone, Copy, Debug)]
pub struct SingUotV2;

pub struct SingCodec(pub(super) Option<Endpoint>);

impl<D: TcpDialer<DomainEndpoint>> Uot<D> for SingUotV2 {
    type Codec = SingCodec;

    async fn open(
        &self,
        dialer: &D,
        ctx: &Context,
        target: &Endpoint,
        association: Association,
    ) -> Result<(BoxStream, SingCodec)> {
        let fixed = matches!(association, Association::Private);
        let mut preamble = vec![if fixed { CONNECTED } else { UNCONNECTED }];
        socks5_addr::encode(target, &mut preamble)?;
        let conn = dialer.dial_tcp(ctx, &DomainEndpoint::new(HOST, 0)).await?;
        let mut stream = conn.into_datapath(ctx).await?;
        stream.write_all(&preamble).await?;
        stream.flush().await?;
        Ok((stream, SingCodec(fixed.then(|| target.clone()))))
    }
}

impl UotServer for SingUotV2 {
    fn matches(&self, destination: &Endpoint) -> bool {
        matches!(destination, Endpoint::Domain {host, port: 0} if host.eq_ignore_ascii_case(HOST))
    }

    async fn serve(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        mut stream: BoxStream,
        handler: Arc<dyn InboundHandler>,
    ) {
        let _ = ctx
            .run(async move {
                let Ok(mode @ (CONNECTED | UNCONNECTED)) = stream.read_u8().await else {
                    return;
                };
                let Ok(target) = socks5_addr::read(&mut stream).await else {
                    return;
                };
                if mode == CONNECTED {
                    serve_length_prefixed(ctx, source, stream, handler, target).await;
                } else {
                    Routes::new(ctx)
                        .serve(source, stream, handler, SingCodec(None), None)
                        .await;
                }
            })
            .await;
    }
}

impl DatagramCodec for SingCodec {
    fn encode_header(&self, peer: &Endpoint, len: u16, header: &mut Vec<u8>) -> Result<()> {
        if self.0.is_none() {
            socks5_addr::encode_with_tags(peer, UOT_TAGS, header)?;
        }
        header.extend_from_slice(&len.to_be_bytes());
        Ok(())
    }

    async fn read_packet(
        &self,
        reader: &mut (impl AsyncRead + Unpin + Send),
    ) -> Result<Option<(Endpoint, Bytes)>> {
        let peer = match &self.0 {
            Some(target) => target.clone(),
            None => socks5_addr::read_with_tags(reader, UOT_TAGS).await?,
        };
        Ok(Some((peer, read_payload(reader, u16::MAX.into()).await?)))
    }
}
