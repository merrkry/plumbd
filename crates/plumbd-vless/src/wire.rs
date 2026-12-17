//! VLESS v0, no flow addons. Mux carries a Single XUDP stream.
use plumbd_core::{BoxStream, Endpoint};
#[cfg(feature = "inbound")]
use plumbd_proto::ProtoError;
use plumbd_proto::{Result, vless_addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TCP: u8 = 1;
#[cfg(feature = "inbound")]
const UDP: u8 = 2;
const MUX: u8 = 3;

#[cfg(feature = "outbound")]
pub async fn request(mut io: BoxStream, id: &[u8; 16], target: &Endpoint) -> Result<BoxStream> {
    use futures_util::{TryStreamExt, stream};
    use tokio_util::io::{ReaderStream, StreamReader};
    let mut header = Vec::with_capacity(42);
    header.push(0);
    header.extend_from_slice(id);
    header.push(0);
    if plumbd_proto::uot::Xudp::is_destination(target) {
        header.push(MUX);
    } else {
        header.push(TCP);
        vless_addr::encode(target, &mut header)?;
    }
    io.write_all(&header).await?;
    io.flush().await?;
    // Xray may coalesce the response header with the first application bytes.
    // Allow writes immediately, even for protocols that speak first.
    let (mut reader, writer) = tokio::io::split(io);
    let response = stream::once(async move {
        if reader.read_u8().await? != 0 {
            return Err(std::io::Error::other("invalid VLESS response version"));
        }
        let len = usize::from(reader.read_u8().await?);
        reader.read_exact(&mut [0; 255][..len]).await?;
        Ok(ReaderStream::new(reader))
    })
    .try_flatten();
    Ok(plumbd_core::box_stream(tokio::io::join(
        StreamReader::new(Box::pin(response)),
        writer,
    )))
}

#[cfg(feature = "inbound")]
pub enum Command {
    Tcp(Endpoint),
    Udp(Endpoint),
    Xudp,
}

#[cfg(feature = "inbound")]
pub async fn accept(io: &mut BoxStream, id: &[u8; 16]) -> Result<Command> {
    use subtle::ConstantTimeEq;
    let mut header = [0; 19];
    io.read_exact(&mut header).await?;
    if header[0] != 0 || !bool::from(header[1..17].ct_eq(id)) {
        return Err(ProtoError::AuthFailed);
    }
    if header[17] != 0 {
        return Err(ProtoError::Protocol("unsupported VLESS flow addons".into()));
    }
    let command = match header[18] {
        TCP => Command::Tcp(vless_addr::read(io).await?),
        UDP => Command::Udp(vless_addr::read(io).await?),
        MUX => Command::Xudp,
        _ => return Err(ProtoError::Protocol("unsupported VLESS command".into())),
    };
    io.write_all(&[0, 0]).await?;
    io.flush().await?;
    Ok(command)
}
