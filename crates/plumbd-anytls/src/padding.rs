//! AnyTLS v2 padding scheme parser and packet shaper (`docs/conformance/anytls.md`).

#[cfg(any(feature = "inbound", feature = "outbound"))]
use crate::FRAME_HEADER_LEN as HEADER_LEN;
use crate::{AnyTlsError, Result};
use md5::{Digest, Md5};
use rand::RngExt;
use std::collections::BTreeMap;
#[cfg(any(feature = "inbound", feature = "outbound"))]
use tokio::io::{AsyncWrite, AsyncWriteExt};

const MAX_STOP: u32 = 64;
const MAX_SEGMENTS_PER_PACKET: usize = 32;
const MAX_PACKET_PADDING_BYTES: usize = u16::MAX as usize;

/// Official default AnyTLS v2 padding scheme (MD5 `75cff2ad89aadf5e257059ee571ebe11`).
pub const DEFAULT_PADDING_SCHEME: &str = "\
stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    Check,
    Record { min: u16, max: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingScheme {
    raw: Vec<u8>,
    md5_hex: String,
    stop: u32,
    packets: BTreeMap<u32, Vec<Segment>>,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME.as_bytes())
            .unwrap_or_else(|_| unreachable!("built-in default padding scheme is valid"))
    }
}

impl PaddingScheme {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > u16::MAX as usize {
            return Err(AnyTlsError::InvalidConfig(
                "padding scheme exceeds 65535 bytes".into(),
            ));
        }
        let text = std::str::from_utf8(raw)
            .map_err(|_| AnyTlsError::InvalidConfig("padding scheme must be valid UTF-8".into()))?;

        let mut stop: Option<u32> = None;
        let mut packets: BTreeMap<u32, Vec<Segment>> = BTreeMap::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(AnyTlsError::InvalidConfig(format!(
                    "malformed padding scheme line '{line}'"
                )));
            };
            let key = k.trim();
            let val = v.trim();
            if key == "stop" {
                let parsed: u32 = val.parse().map_err(|_| {
                    AnyTlsError::InvalidConfig(format!("invalid stop value '{val}'"))
                })?;
                if parsed > MAX_STOP {
                    return Err(AnyTlsError::InvalidConfig(format!(
                        "padding scheme stop={parsed} exceeds {MAX_STOP}"
                    )));
                }
                stop = Some(parsed);
                continue;
            }
            let packet_idx: u32 = key.parse().map_err(|_| {
                AnyTlsError::InvalidConfig(format!("invalid padding packet key '{key}'"))
            })?;
            let mut segments = Vec::new();
            let mut max_total = 0usize;
            for part in val.split(',') {
                let token = part.trim();
                if token.is_empty() {
                    return Err(AnyTlsError::InvalidConfig(format!(
                        "empty segment in packet {packet_idx}"
                    )));
                }
                if segments.len() >= MAX_SEGMENTS_PER_PACKET {
                    return Err(AnyTlsError::InvalidConfig(format!(
                        "packet {packet_idx} exceeds {MAX_SEGMENTS_PER_PACKET} segments"
                    )));
                }
                if token == "c" {
                    if packet_idx == 0 {
                        return Err(AnyTlsError::InvalidConfig(
                            "check segment 'c' is forbidden on packet 0".into(),
                        ));
                    }
                    segments.push(Segment::Check);
                } else {
                    let Some((a_str, b_str)) = token.split_once('-') else {
                        return Err(AnyTlsError::InvalidConfig(format!(
                            "invalid padding segment '{token}'"
                        )));
                    };
                    let a: u16 = a_str.trim().parse().map_err(|_| {
                        AnyTlsError::InvalidConfig(format!("invalid padding bound '{a_str}'"))
                    })?;
                    let b: u16 = b_str.trim().parse().map_err(|_| {
                        AnyTlsError::InvalidConfig(format!("invalid padding bound '{b_str}'"))
                    })?;
                    if a == 0 || b == 0 {
                        return Err(AnyTlsError::InvalidConfig(
                            "padding bounds must be positive".into(),
                        ));
                    }
                    let (min, max) = (a.min(b), a.max(b));
                    max_total = max_total.saturating_add(usize::from(max));
                    if max_total > MAX_PACKET_PADDING_BYTES {
                        return Err(AnyTlsError::InvalidConfig(format!(
                            "packet {packet_idx} total max padding exceeds {MAX_PACKET_PADDING_BYTES}"
                        )));
                    }
                    segments.push(Segment::Record { min, max });
                }
            }
            packets.insert(packet_idx, segments);
        }

        let Some(stop) = stop else {
            return Err(AnyTlsError::InvalidConfig(
                "padding scheme missing required 'stop' key".into(),
            ));
        };

        let digest = Md5::digest(raw);
        let mut md5_hex = String::with_capacity(32);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut md5_hex, "{byte:02x}");
        }

        Ok(Self {
            raw: raw.to_vec(),
            md5_hex,
            stop,
            packets,
        })
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn md5_hex(&self) -> &str {
        &self.md5_hex
    }

    pub fn stop(&self) -> u32 {
        self.stop
    }

    pub fn segments(&self, packet: u32) -> Option<&[Segment]> {
        self.packets.get(&packet).map(Vec::as_slice)
    }

    /// Sample auth preamble padding length from packet `0`'s first `Record` segment.
    pub fn sample_auth_padding_len(&self) -> u16 {
        let Some(segs) = self.segments(0) else {
            return 0;
        };
        for seg in segs {
            if let Segment::Record { min, max } = *seg {
                return rand::rng().random_range(min..=max);
            }
        }
        0
    }
}

/// Write `payload` shaped according to `scheme` for `packet` (`packet >= 1`),
/// following `docs/conformance/anytls.md`:
/// - When `payload` is exhausted, a `Record` writes a `Waste` frame with payload
///   length `size` (`7 + size` bytes total on the wire).
#[cfg(any(feature = "inbound", feature = "outbound"))]
pub(crate) async fn write_shaped_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut payload: &[u8],
    scheme: &PaddingScheme,
    packet: u32,
) -> std::io::Result<()> {
    let Some(segments) = scheme.segments(packet) else {
        if !payload.is_empty() {
            writer.write_all(payload).await?;
        }
        return Ok(());
    };

    let mut scratch = Vec::new();
    for seg in segments {
        match *seg {
            Segment::Check => {
                if payload.is_empty() {
                    break;
                }
            }
            Segment::Record { min, max } => {
                let size = usize::from(rand::rng().random_range(min..=max));
                if payload.len() > size {
                    writer.write_all(&payload[..size]).await?;
                    payload = &payload[size..];
                } else if !payload.is_empty() {
                    if let Some(pad) = size.checked_sub(payload.len() + HEADER_LEN)
                        && pad > 0
                    {
                        scratch.clear();
                        scratch.reserve(size);
                        scratch.extend_from_slice(payload);
                        append_waste_frame(&mut scratch, pad as u16);
                        writer.write_all(&scratch).await?;
                    } else {
                        writer.write_all(payload).await?;
                    }
                    payload = &[];
                } else {
                    // Per docs/conformance/anytls.md: carry full `size` payload in Waste frame
                    // (total `7 + size` bytes on the wire), matching official `anytls-go` clients.
                    scratch.clear();
                    scratch.reserve(HEADER_LEN + size);
                    append_waste_frame(&mut scratch, size as u16);
                    writer.write_all(&scratch).await?;
                }
            }
        }
    }

    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    Ok(())
}

#[cfg(any(feature = "inbound", feature = "outbound"))]
fn append_waste_frame(out: &mut Vec<u8>, len: u16) {
    out.push(0); // cmd = Waste
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.resize(out.len() + usize::from(len), 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_padding_scheme_matches_official_md5_and_validation_rules() {
        let scheme = PaddingScheme::default();
        assert_eq!(scheme.md5_hex(), "75cff2ad89aadf5e257059ee571ebe11");
        assert_eq!(scheme.stop(), 8);
        assert_eq!(scheme.sample_auth_padding_len(), 30);

        assert!(PaddingScheme::parse(b"0=10-20").is_err()); // missing stop
        assert!(PaddingScheme::parse(b"stop=2\n0=c").is_err()); // c on packet 0
        assert!(PaddingScheme::parse(b"stop=2\n1=0-10").is_err()); // zero bound
        assert!(PaddingScheme::parse(b"stop=65\n0=10-10").is_err()); // stop > 64
    }

    #[cfg(feature = "outbound")]
    #[tokio::test]
    async fn waste_frame_after_exhausted_payload_has_full_size_payload() {
        let scheme = PaddingScheme::parse(b"stop=3\n1=10-10,20-20").unwrap();
        let mut out = Vec::new();
        // Payload is 2 bytes: fits inside first 10-byte record with 1-byte Waste (2 + 7 + 1 = 10),
        // then second 20-byte record sees empty payload and emits 7 + 20 = 27 bytes!
        write_shaped_packet(&mut out, b"hi", &scheme, 1)
            .await
            .unwrap();
        assert_eq!(out.len(), 10 + 27);
        assert_eq!(&out[0..2], b"hi");
        assert_eq!(&out[2..9], &[0, 0, 0, 0, 0, 0, 1]); // Waste(len=1)
        assert_eq!(&out[10..17], &[0, 0, 0, 0, 0, 0, 20]); // Waste(len=20)
    }
}
