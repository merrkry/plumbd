//! UDP-over-TCP v2 (UoT v2) framing used by AnyTLS for UDP flows.

use crate::{AnyTlsError, Result};
use bytes::Bytes;
#[cfg(feature = "outbound")]
use plumbd_core::udp_mapping::relay::{ReturnPath, Uploads};
use plumbd_core::{BoxStream, Endpoint};
#[cfg(feature = "inbound")]
use plumbd_core::{
    CancelCause, Context, UdpFlow, UdpFlowSender, queue,
    udp_mapping::{MappingTraffic, UdpScope},
};
use plumbd_proto::{authority, socks5_addr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

/// Magic destination domain that signals a UoT v2 stream over AnyTLS.
pub(crate) const UOT_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
pub(crate) const UOT_MODE_UNCONNECTED: u8 = 0;
pub(crate) const UOT_MODE_CONNECTED: u8 = 1;

const UOT_ATYP_IPV4: u8 = 0;
const UOT_ATYP_IPV6: u8 = 1;
const UOT_ATYP_DOMAIN: u8 = 2;

#[cfg(feature = "outbound")]
pub(crate) fn uot_magic_endpoint() -> Endpoint {
    Endpoint::Domain {
        host: UOT_MAGIC_HOST.to_owned(),
        port: 0,
    }
}

#[cfg(feature = "inbound")]
pub(crate) fn is_uot_magic(endpoint: &Endpoint) -> bool {
    matches!(
        endpoint,
        Endpoint::Domain { host, port: 0 } if host.eq_ignore_ascii_case(UOT_MAGIC_HOST)
    )
}

/// Connected UoT omits the address on every frame, including replies.
/// Only an explicitly single-target dial can use it.
#[cfg(feature = "outbound")]
pub(crate) async fn start_client_uot(
    mut stream: BoxStream,
    target: Endpoint,
    mut uploads: Uploads,
    replies: ReturnPath,
) -> Result<impl Future<Output = ()>> {
    let addressed = replies.is_shared();
    let mut preamble = vec![if addressed {
        UOT_MODE_UNCONNECTED
    } else {
        UOT_MODE_CONNECTED
    }];
    socks5_addr::encode(&target, &mut preamble)?;
    stream.write_all(&preamble).await?;
    stream.flush().await?;
    Ok(async move {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let up = async {
            let mut header = Vec::with_capacity(32);
            while let Some((destination, payload)) = uploads.recv().await {
                let Ok(len) = u16::try_from(payload.len()) else {
                    continue;
                };
                header.clear();
                if addressed && encode_uot_addr(&destination, &mut header).is_err() {
                    continue;
                }
                header.extend_from_slice(&len.to_be_bytes());
                if writer.write_all(&header).await.is_err()
                    || writer.write_all(&payload).await.is_err()
                    || writer.flush().await.is_err()
                {
                    break;
                }
                uploads.sent(payload.len());
            }
            let _ = writer.shutdown().await;
        };
        let down = async {
            loop {
                let source = if addressed {
                    let Ok(source) = read_uot_addr(&mut reader).await else {
                        break;
                    };
                    source
                } else {
                    target.clone()
                };
                let Ok(len) = reader.read_u16().await else {
                    break;
                };
                let mut buf = vec![0u8; usize::from(len)];
                if reader.read_exact(&mut buf).await.is_err() {
                    break;
                }
                replies.deliver(source, Bytes::from(buf)).await;
            }
        };
        tokio::select! {
            () = up => {}
            () = down => {}
        }
    })
}

#[cfg(feature = "inbound")]
pub(crate) async fn handle_server_uot(
    ctx: &Context,
    source: Option<SocketAddr>,
    mut stream: BoxStream,
    handler: std::sync::Arc<dyn plumbd_core::InboundHandler>,
) {
    let Ok(mode) = stream.read_u8().await else {
        return;
    };
    let Ok(initial_dest) = socks5_addr::read(&mut stream).await else {
        return;
    };
    if mode != UOT_MODE_CONNECTED && mode != UOT_MODE_UNCONNECTED {
        return;
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    if mode == UOT_MODE_CONNECTED {
        // Keep this a private flow. An alternate response cannot be represented
        // on this stream, so the outbound must filter it at the receiving end.
        let (flow, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
        let (in_tx, mut out_rx) = drv.split();
        let (uot_ctx, uot_cancel) = ctx.child();
        let _cancel_on_drop = uot_cancel.cancel_on_drop(CancelCause::Cancelled);

        let _ = uot_ctx.spawn(async move {
            let up = async {
                let mut len_buf = [0u8; 2];
                while reader.read_exact(&mut len_buf).await.is_ok() {
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut buf = vec![0u8; len];
                    if reader.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    if in_tx.send(Bytes::from(buf)).await.is_err() {
                        break;
                    }
                }
            };
            let down = async {
                while let Some(reply) = out_rx.recv().await {
                    let Ok(len) = u16::try_from(reply.len()) else {
                        continue;
                    };
                    if writer.write_all(&len.to_be_bytes()).await.is_err()
                        || writer.write_all(&reply).await.is_err()
                        || writer.flush().await.is_err()
                    {
                        break;
                    }
                }
                let _ = writer.shutdown().await;
            };
            tokio::select! {
                () = up => {}
                () = down => {}
            }
        });

        handler
            .handle_udp(&uot_ctx, source, initial_dest, flow)
            .await;
        return;
    }

    // Mode 0 (unconnected): each datagram carries its own destination address using UoT ATYP 0/1/2.
    struct Reply {
        source: Endpoint,
        payload: Bytes,
        alternate: Option<std::sync::Arc<MappingTraffic>>,
    }
    let scope = UdpScope::default();
    let (replies, mut rx) = queue::channel(queue::INITIAL_BYTES, |r: &Reply| r.payload.len());
    let mut flows: ahash::AHashMap<Endpoint, UdpFlowSender> = ahash::AHashMap::new();
    let (uot_ctx, uot_cancel) = ctx.child();
    let _cancel_on_drop = uot_cancel.cancel_on_drop(CancelCause::Cancelled);

    let write = async {
        let mut frame = Vec::new();
        while let Some(reply) = rx.recv().await {
            let Ok(len) = u16::try_from(reply.payload.len()) else {
                continue;
            };
            frame.clear();
            if encode_uot_addr(&reply.source, &mut frame).is_err() {
                continue;
            }
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(&reply.payload);
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                break;
            }
            if let Some(traffic) = reply.alternate {
                traffic.received(reply.payload.len());
            }
        }
    };
    let read = async {
        while let Ok(dest) = read_uot_addr(&mut reader).await {
            let Ok(len) = reader.read_u16().await else {
                break;
            };
            let mut payload = vec![0u8; usize::from(len)];
            if reader.read_exact(&mut payload).await.is_err() {
                break;
            }
            let payload = Bytes::from(payload);

            if let Some(tx) = flows.get(&dest) {
                if tx.try_send(payload.clone()).is_ok() || !tx.is_closed() {
                    continue;
                }
                flows.remove(&dest);
            }
            if flows.len() >= 1024 {
                flows.retain(|_, tx| !tx.is_closed());
                if flows.len() >= 1024 {
                    continue;
                }
            }

            let (flow, drv) = UdpFlow::pair(queue::INITIAL_BYTES);
            let (in_tx, mut out_rx) = drv.split();
            let _ = in_tx.try_send(payload);
            flows.insert(dest.clone(), in_tx);

            let reply_dest = dest.clone();
            let reply_tx = replies.clone();
            let _ = uot_ctx.spawn(async move {
                while let Some(payload) = out_rx.recv().await {
                    if reply_tx
                        .send(Reply {
                            source: reply_dest.clone(),
                            payload,
                            alternate: None,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            // The unconnected stream itself identifies one association.
            let tx = replies.clone();
            let (flow, claim) =
                scope.bind_association(0, &dest, flow, move |source, payload, traffic| {
                    let _ = tx.try_send(Reply {
                        source: Endpoint::Ip(source),
                        payload,
                        alternate: Some(traffic.clone()),
                    });
                });

            let handler = handler.clone();
            let f_ctx = uot_ctx.clone();
            let _ = uot_ctx.spawn(async move {
                let _claim = claim;
                handler.handle_udp(&f_ctx, source, dest, flow).await;
            });
        }
    };
    tokio::select! {
        () = read => {}
        () = write => {}
    }
}

async fn read_uot_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Endpoint> {
    let atyp = reader.read_u8().await?;
    match atyp {
        UOT_ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            reader.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(Endpoint::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        UOT_ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            reader.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(Endpoint::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        UOT_ATYP_DOMAIN => {
            let len = usize::from(reader.read_u8().await?);
            if len == 0 {
                return Err(AnyTlsError::Protocol("empty UoT domain".into()));
            }
            let mut buf = vec![0u8; len + 2];
            reader.read_exact(&mut buf).await?;
            let host = std::str::from_utf8(&buf[..len])
                .map_err(|_| AnyTlsError::Protocol("non-UTF-8 UoT domain".into()))?;
            if !authority::is_valid_hostname(host) {
                return Err(AnyTlsError::Protocol("invalid UoT domain".into()));
            }
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(Endpoint::Domain {
                host: host.to_owned(),
                port,
            })
        }
        other => Err(AnyTlsError::Protocol(format!(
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
                return Err(AnyTlsError::Protocol("invalid UoT domain length".into()));
            }
            out.push(UOT_ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}
