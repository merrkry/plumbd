//! SagerNet UDP-over-TCP v2. The preamble uses SOCKS addresses, while
//! unconnected datagrams use a different address family numbering.
use super::{
    Association, DatagramCodec, Uot, UotServer, read_payload,
    server::{Routes, serve_fixed},
};
use crate::{ProtoError, Result, authority, socks5_addr};
use bytes::Bytes;
use plumbd_core::{BoxStream, Context, DomainEndpoint, Endpoint, InboundHandler, TcpDialer};
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const HOST: &str = "sp.v2.udp-over-tcp.arpa";
const UNCONNECTED: u8 = 0;
const CONNECTED: u8 = 1;
const UOT_ATYP_IPV4: u8 = 0;
const UOT_ATYP_IPV6: u8 = 1;
const UOT_ATYP_DOMAIN: u8 = 2;

#[derive(Clone, Copy, Debug)]
pub struct SingUotV2;

pub struct SingCodec(Option<Endpoint>);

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
                    serve_fixed(
                        ctx,
                        source,
                        stream,
                        handler,
                        SingCodec(Some(target.clone())),
                        target,
                    )
                    .await;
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
            encode_uot_addr(peer, header)?;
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
            None => read_uot_addr(reader).await?,
        };
        Ok(Some((peer, read_payload(reader, u16::MAX.into()).await?)))
    }
}

async fn read_uot_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Endpoint> {
    let atyp = reader.read_u8().await?;
    match atyp {
        UOT_ATYP_IPV4 => {
            let mut ip = [0; 4];
            reader.read_exact(&mut ip).await?;
            Ok(Endpoint::Ip((ip, reader.read_u16().await?).into()))
        }
        UOT_ATYP_IPV6 => {
            let mut ip = [0; 16];
            reader.read_exact(&mut ip).await?;
            Ok(Endpoint::Ip((ip, reader.read_u16().await?).into()))
        }
        UOT_ATYP_DOMAIN => {
            let len = usize::from(reader.read_u8().await?);
            if len == 0 {
                return Err(ProtoError::Protocol("empty UoT domain".into()));
            }
            let mut buf = vec![0; len];
            reader.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf)
                .map_err(|_| ProtoError::Protocol("non-UTF-8 UoT domain".into()))?;
            if !authority::is_valid_hostname(&host) {
                return Err(ProtoError::Protocol("invalid UoT domain".into()));
            }
            Ok(Endpoint::Domain {
                host,
                port: reader.read_u16().await?,
            })
        }
        other => Err(ProtoError::Protocol(format!(
            "unsupported UoT ATYP {other:#x}"
        ))),
    }
}

fn encode_uot_addr(endpoint: &Endpoint, out: &mut Vec<u8>) -> Result<()> {
    match endpoint {
        Endpoint::Ip(SocketAddr::V4(v4)) => {
            out.push(UOT_ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Endpoint::Ip(SocketAddr::V6(v6)) => {
            out.push(UOT_ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        Endpoint::Domain { host, port } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ProtoError::Protocol("invalid UoT domain length".into()));
            }
            out.push(UOT_ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}
