//! AnyTLS v2 7-byte frame codec, settings map codec, and SHA-256 auth preamble.

use crate::{AnyTlsError, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use sha2::{Digest, Sha256};
#[cfg(feature = "inbound")]
use std::collections::BTreeMap;
#[cfg(feature = "inbound")]
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};
#[cfg(feature = "outbound")]
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub(crate) const HEADER_LEN: usize = 7;

pub(crate) const CMD_WASTE: u8 = 0;
pub(crate) const CMD_SYN: u8 = 1;
pub(crate) const CMD_PUSH: u8 = 2;
pub(crate) const CMD_FIN: u8 = 3;
pub(crate) const CMD_SETTINGS: u8 = 4;
pub(crate) const CMD_ALERT: u8 = 5;
pub(crate) const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub(crate) const CMD_SYN_ACK: u8 = 7;
pub(crate) const CMD_HEART_REQUEST: u8 = 8;
pub(crate) const CMD_HEART_RESPONSE: u8 = 9;
pub(crate) const CMD_SERVER_SETTINGS: u8 = 10;

#[derive(Debug, Clone)]
pub(crate) enum Frame {
    Waste,
    Syn { sid: u32 },
    Push { sid: u32, data: Bytes },
    Fin { sid: u32 },
    Settings(Bytes),
    Alert(String),
    UpdatePaddingScheme(Bytes),
    SynAck { sid: u32, error: Option<String> },
    HeartRequest,
    HeartResponse,
    ServerSettings(Bytes),
    Unknown,
}

pub(crate) fn password_hash(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(feature = "outbound")]
pub(crate) async fn write_auth_preamble<W: AsyncWrite + Unpin>(
    writer: &mut W,
    hash: &[u8; 32],
    padding_len: u16,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(32 + 2 + usize::from(padding_len));
    buf.extend_from_slice(hash);
    buf.extend_from_slice(&padding_len.to_be_bytes());
    buf.resize(buf.len() + usize::from(padding_len), 0);
    writer.write_all(&buf).await?;
    writer.flush().await
}

#[cfg(feature = "inbound")]
pub(crate) async fn verify_auth_preamble<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_hash: &[u8; 32],
) -> Result<()> {
    let mut head = [0u8; 34];
    reader.read_exact(&mut head).await?;
    if !bool::from(head[..32].ct_eq(expected_hash)) {
        return Err(AnyTlsError::AuthFailed);
    }
    let pad_len = usize::from(u16::from_be_bytes([head[32], head[33]]));
    discard_exact(reader, pad_len).await?;
    Ok(())
}

#[cfg(feature = "inbound")]
async fn discard_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut len: usize,
) -> std::io::Result<()> {
    let mut scratch = [0u8; 4096];
    while len > 0 {
        let take = len.min(scratch.len());
        reader.read_exact(&mut scratch[..take]).await?;
        len -= take;
    }
    Ok(())
}

pub(crate) fn encode_frame(frame: &Frame, out: &mut BytesMut) {
    match frame {
        Frame::Waste => {}
        Frame::Syn { sid } => write_raw(out, CMD_SYN, *sid, &[]),
        Frame::Push { sid, data } => {
            debug_assert!(data.len() <= u16::MAX as usize);
            write_raw(out, CMD_PUSH, *sid, data);
        }
        Frame::Fin { sid } => write_raw(out, CMD_FIN, *sid, &[]),
        Frame::Settings(data) => write_raw(out, CMD_SETTINGS, 0, data),
        Frame::Alert(msg) => write_raw(out, CMD_ALERT, 0, msg.as_bytes()),
        Frame::UpdatePaddingScheme(raw) => write_raw(out, CMD_UPDATE_PADDING_SCHEME, 0, raw),
        Frame::SynAck { sid, error } => {
            let payload = error.as_deref().map(str::as_bytes).unwrap_or(&[]);
            write_raw(out, CMD_SYN_ACK, *sid, payload);
        }
        Frame::HeartRequest => write_raw(out, CMD_HEART_REQUEST, 0, &[]),
        Frame::HeartResponse => write_raw(out, CMD_HEART_RESPONSE, 0, &[]),
        Frame::ServerSettings(data) => write_raw(out, CMD_SERVER_SETTINGS, 0, data),
        Frame::Unknown => {}
    }
}

fn write_raw(out: &mut BytesMut, cmd: u8, sid: u32, payload: &[u8]) {
    let len = payload.len().min(u16::MAX as usize) as u16;
    out.reserve(HEADER_LEN + usize::from(len));
    out.put_u8(cmd);
    out.put_u32(sid);
    out.put_u16(len);
    out.put_slice(&payload[..usize::from(len)]);
}

/// Cancel-safe incremental AnyTLS v2 frame reader.
///
/// Buffers incoming bytes in `self.buf` via `AsyncReadExt::read_buf` and only
/// consumes a frame once its full header and payload are available, so dropping
/// a `read_next` future inside `tokio::select!` never loses mid-frame bytes.
pub(crate) struct FrameReader<R> {
    reader: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader,
            buf: BytesMut::with_capacity(8 * 1024),
        }
    }

    pub(crate) async fn read_next(&mut self) -> Result<Option<Frame>> {
        loop {
            if self.buf.len() >= HEADER_LEN {
                let cmd = self.buf[0];
                let sid = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]);
                let len = usize::from(u16::from_be_bytes([self.buf[5], self.buf[6]]));
                let total = HEADER_LEN + len;
                if self.buf.len() >= total {
                    let frame = decode_frame(cmd, sid, &self.buf[HEADER_LEN..total]);
                    self.buf.advance(total);
                    return frame.map(Some);
                }
                self.buf.reserve(total - self.buf.len());
            } else {
                self.buf.reserve(HEADER_LEN - self.buf.len());
            }

            let n = self.reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(AnyTlsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated AnyTLS frame",
                )));
            }
        }
    }
}

fn decode_frame(cmd: u8, sid: u32, payload: &[u8]) -> Result<Frame> {
    let len = payload.len();
    match cmd {
        CMD_WASTE => Ok(Frame::Waste),
        CMD_SYN => {
            if sid == 0 || len != 0 {
                return Err(AnyTlsError::Protocol("malformed SYN frame".into()));
            }
            Ok(Frame::Syn { sid })
        }
        CMD_PUSH => {
            if sid == 0 {
                return Err(AnyTlsError::Protocol("PUSH frame with sid=0".into()));
            }
            // Copy into an exact-size allocation so held Push payloads never
            // pin FrameReader's shared read buffer.
            Ok(Frame::Push {
                sid,
                data: Bytes::copy_from_slice(payload),
            })
        }
        CMD_FIN => {
            if sid == 0 || len != 0 {
                return Err(AnyTlsError::Protocol("malformed FIN frame".into()));
            }
            Ok(Frame::Fin { sid })
        }
        CMD_SETTINGS => {
            if sid != 0 || len == 0 {
                return Err(AnyTlsError::Protocol("malformed Settings frame".into()));
            }
            Ok(Frame::Settings(Bytes::copy_from_slice(payload)))
        }
        CMD_ALERT => {
            if sid != 0 {
                return Err(AnyTlsError::Protocol(
                    "Alert frame with non-zero sid".into(),
                ));
            }
            let msg = String::from_utf8_lossy(payload).into_owned();
            Ok(Frame::Alert(msg))
        }
        CMD_UPDATE_PADDING_SCHEME => {
            if sid != 0 || len == 0 {
                return Err(AnyTlsError::Protocol(
                    "malformed UpdatePaddingScheme frame".into(),
                ));
            }
            Ok(Frame::UpdatePaddingScheme(Bytes::copy_from_slice(payload)))
        }
        CMD_SYN_ACK => {
            if sid == 0 {
                return Err(AnyTlsError::Protocol("SynAck frame with sid=0".into()));
            }
            let error = if len == 0 {
                None
            } else {
                Some(String::from_utf8_lossy(payload).into_owned())
            };
            Ok(Frame::SynAck { sid, error })
        }
        CMD_HEART_REQUEST => {
            if sid != 0 || len != 0 {
                return Err(AnyTlsError::Protocol("malformed HeartRequest frame".into()));
            }
            Ok(Frame::HeartRequest)
        }
        CMD_HEART_RESPONSE => {
            if sid != 0 || len != 0 {
                return Err(AnyTlsError::Protocol(
                    "malformed HeartResponse frame".into(),
                ));
            }
            Ok(Frame::HeartResponse)
        }
        CMD_SERVER_SETTINGS => {
            if sid != 0 || len == 0 {
                return Err(AnyTlsError::Protocol(
                    "malformed ServerSettings frame".into(),
                ));
            }
            Ok(Frame::ServerSettings(Bytes::copy_from_slice(payload)))
        }
        _ => Ok(Frame::Unknown),
    }
}

pub(crate) fn encode_settings(entries: &[(&str, &str)]) -> Bytes {
    let mut out = String::new();
    for (idx, (k, v)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    Bytes::from(out)
}

#[cfg(feature = "inbound")]
pub(crate) fn decode_settings(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| AnyTlsError::Protocol("non-UTF-8 settings frame".into()))?;
    let mut map = BTreeMap::new();
    for line in text.split('\n') {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn small_push_payloads_do_not_pin_reader_buffer() {
        let mut wire = Vec::new();
        let waste_len = usize::from(u16::MAX);
        let pairs = 32usize;
        for i in 0..pairs {
            // 1-byte Push frame
            wire.push(CMD_PUSH);
            wire.extend_from_slice(&1u32.to_be_bytes());
            wire.extend_from_slice(&1u16.to_be_bytes());
            wire.push(i as u8);
            // 65535-byte Waste frame to force read buffer growth if shared
            wire.push(CMD_WASTE);
            wire.extend_from_slice(&0u32.to_be_bytes());
            wire.extend_from_slice(&u16::MAX.to_be_bytes());
            wire.resize(wire.len() + waste_len, 0xAA);
        }

        let mut reader = FrameReader::new(std::io::Cursor::new(wire));
        let mut held = Vec::with_capacity(pairs);
        for i in 0..pairs {
            match reader.read_next().await.unwrap() {
                Some(Frame::Push { sid: 1, data }) => {
                    assert_eq!(&data[..], &[i as u8]);
                    held.push(data);
                }
                other => panic!("expected Push frame, got {other:?}"),
            }
            assert!(matches!(
                reader.read_next().await.unwrap(),
                Some(Frame::Waste)
            ));
        }
        assert!(reader.read_next().await.unwrap().is_none());

        // Each held Push payload must own a 1-byte allocation instead of pinning
        // FrameReader's ~64 KiB read buffer.
        for payload in held {
            let owned = payload
                .try_into_mut()
                .expect("Push payload must be uniquely owned");
            assert_eq!(owned.capacity(), 1);
        }
        assert!(reader.buf.capacity() <= 256 * 1024);
    }
}
