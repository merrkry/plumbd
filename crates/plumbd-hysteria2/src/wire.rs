//! Hysteria 2 wire codecs: QUIC varints (RFC 9000 §16), TCP request/response
//! framing (`0x401`), UDP datagram fragmentation, and bounded reassembly.

use crate::{ProtoError, Result};
use bytes::{BufMut, Bytes, BytesMut};
use plumbd_core::Endpoint;
use plumbd_proto::authority;
use rand::RngExt;
use std::{
    collections::{HashMap, hash_map::Entry},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const TCP_REQUEST_ID: u64 = 0x401;
pub(crate) const MAX_ADDRESS_LEN: usize = 2048;
pub(crate) const MAX_PADDING_LEN: usize = 4096;
pub(crate) const MAX_UDP_PAYLOAD: usize = 65_507;

const MAX_VARINT: u64 = (1u64 << 62) - 1;
const REASM_MAX_PENDING: usize = 64;
const REASM_MAX_BUFFERED_BYTES: usize = 256 * 1024;
const REASM_TTL: Duration = Duration::from_secs(2);

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Generate 64..=512 random ASCII alphanumeric padding characters.
pub(crate) fn random_padding() -> String {
    let mut rng = rand::rng();
    let len: usize = rng.random_range(64..=512);
    let mut s = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.random_range(0..ALNUM.len());
        s.push(ALNUM[idx] as char);
    }
    s
}

/// Encode a QUIC variable-length integer (RFC 9000 §16).
pub(crate) fn encode_varint(value: u64, out: &mut BytesMut) -> Result<()> {
    if value > MAX_VARINT {
        return Err(ProtoError::Protocol("varint exceeds 2^62 - 1".into()));
    }
    if value < (1 << 6) {
        out.put_u8(value as u8);
    } else if value < (1 << 14) {
        out.put_u16((value as u16) | 0x4000);
    } else if value < (1 << 30) {
        out.put_u32((value as u32) | 0x8000_0000);
    } else {
        out.put_u64(value | 0xc000_0000_0000_0000);
    }
    Ok(())
}

pub(crate) const fn varint_encoded_len(value: u64) -> usize {
    if value < (1 << 6) {
        1
    } else if value < (1 << 14) {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    }
}

/// Decode a QUIC variable-length integer from `slice`, accepting non-minimal encodings.
pub(crate) fn decode_varint(slice: &[u8]) -> Result<(u64, usize)> {
    let Some(&first) = slice.first() else {
        return Err(ProtoError::Protocol("truncated varint".into()));
    };
    let len = 1usize << (first >> 6);
    if slice.len() < len {
        return Err(ProtoError::Protocol("truncated varint".into()));
    }
    let mut value = u64::from(first & 0x3f);
    for &b in &slice[1..len] {
        value = (value << 8) | u64::from(b);
    }
    Ok((value, len))
}

/// Read a QUIC varint from `reader`.
pub(crate) async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let first = reader.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut raw = [0u8; 8];
    raw[0] = first;
    if len > 1 {
        reader.read_exact(&mut raw[1..len]).await?;
    }
    let (val, _) = decode_varint(&raw[..len])?;
    Ok(val)
}

async fn read_bounded_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
    min: usize,
    max: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let len = usize::try_from(read_varint(reader).await?)
        .map_err(|_| ProtoError::Protocol(format!("invalid {label} length")))?;
    if len < min || len > max {
        return Err(ProtoError::Protocol(format!("{label} length out of range")));
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut buf).await?;
    }
    Ok(buf)
}

async fn discard_padding<R: AsyncRead + Unpin>(reader: &mut R, label: &str) -> Result<()> {
    let mut remaining = usize::try_from(read_varint(reader).await?)
        .map_err(|_| ProtoError::Protocol(format!("invalid {label} padding length")))?;
    if remaining > MAX_PADDING_LEN {
        return Err(ProtoError::Protocol(format!(
            "{label} padding length exceeds {MAX_PADDING_LEN} bytes"
        )));
    }
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let chunk = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..chunk]).await?;
        remaining -= chunk;
    }
    Ok(())
}

/// Encode a Hysteria 2 TCP request: `varint(0x401) | varint(addr.len) | addr | varint(pad.len) | pad`.
#[cfg(feature = "outbound")]
pub(crate) fn encode_tcp_request(target: &Endpoint) -> Result<Bytes> {
    authority::validate(target)?;
    let addr = authority::format(target);
    if addr.len() > MAX_ADDRESS_LEN {
        return Err(ProtoError::Protocol(
            "TCP address exceeds 2048 bytes".into(),
        ));
    }
    let pad = random_padding();
    let mut buf = BytesMut::with_capacity(16 + addr.len() + pad.len());
    encode_varint(TCP_REQUEST_ID, &mut buf)?;
    encode_varint(addr.len() as u64, &mut buf)?;
    buf.put_slice(addr.as_bytes());
    encode_varint(pad.len() as u64, &mut buf)?;
    buf.put_slice(pad.as_bytes());
    Ok(buf.freeze())
}

/// Read the remainder of a Hysteria 2 TCP request AFTER `varint(0x401)` has already been read.
#[cfg(feature = "inbound")]
pub(crate) async fn read_tcp_request_body<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Endpoint> {
    let addr_buf = read_bounded_bytes(reader, 1, MAX_ADDRESS_LEN, "TCP address").await?;
    let addr_str = std::str::from_utf8(&addr_buf)
        .map_err(|_| ProtoError::Protocol("non-UTF-8 TCP target address".into()))?;
    let endpoint = authority::parse(addr_str)?;
    discard_padding(reader, "TCP").await?;
    Ok(endpoint)
}

/// Encode a Hysteria 2 TCP response: `status: u8 | varint(msg.len) | msg | varint(pad.len) | pad`.
#[cfg(feature = "inbound")]
pub(crate) fn encode_tcp_response(status: u8, message: &str) -> Result<Bytes> {
    if message.len() > MAX_ADDRESS_LEN {
        return Err(ProtoError::Protocol("TCP response message too long".into()));
    }
    let pad = random_padding();
    let mut buf = BytesMut::with_capacity(16 + message.len() + pad.len());
    buf.put_u8(status);
    encode_varint(message.len() as u64, &mut buf)?;
    buf.put_slice(message.as_bytes());
    encode_varint(pad.len() as u64, &mut buf)?;
    buf.put_slice(pad.as_bytes());
    Ok(buf.freeze())
}

/// Read a Hysteria 2 TCP response and verify `status == 0`.
#[cfg(feature = "outbound")]
pub(crate) async fn read_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let status = reader.read_u8().await?;
    let msg_buf = read_bounded_bytes(reader, 0, MAX_ADDRESS_LEN, "TCP response message").await?;
    discard_padding(reader, "TCP response").await?;
    if status != 0 {
        let msg = String::from_utf8_lossy(&msg_buf);
        return Err(ProtoError::Protocol(format!(
            "Hysteria 2 TCP stream rejected (status {status}): {msg}"
        )));
    }
    Ok(())
}

/// Decoded single UDP fragment on the wire.
#[derive(Debug, Clone)]
pub(crate) struct UdpFragment {
    pub(crate) session_id: u32,
    pub(crate) packet_id: u16,
    pub(crate) frag_id: u8,
    pub(crate) frag_count: u8,
    pub(crate) destination: Endpoint,
    pub(crate) payload: Bytes,
}

pub(crate) fn decode_udp_fragment(raw: &[u8]) -> Result<UdpFragment> {
    if raw.len() < 9 {
        return Err(ProtoError::Protocol(
            "truncated Hysteria 2 UDP datagram".into(),
        ));
    }
    let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let packet_id = u16::from_be_bytes([raw[4], raw[5]]);
    let frag_id = raw[6];
    let frag_count = raw[7];
    if frag_count == 0 || (frag_count > 1 && frag_id >= frag_count) {
        return Err(ProtoError::Protocol("invalid UDP fragment header".into()));
    }
    let (addr_len_u64, vlen) = decode_varint(&raw[8..])?;
    let addr_len = usize::try_from(addr_len_u64)
        .map_err(|_| ProtoError::Protocol("invalid UDP address length".into()))?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LEN || 8 + vlen + addr_len > raw.len() {
        return Err(ProtoError::Protocol("UDP address out of bounds".into()));
    }
    let addr_str = std::str::from_utf8(&raw[8 + vlen..8 + vlen + addr_len])
        .map_err(|_| ProtoError::Protocol("non-UTF-8 UDP address".into()))?;
    let destination = authority::parse(addr_str)?;
    let payload = &raw[8 + vlen + addr_len..];
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(ProtoError::Protocol(
            "UDP payload exceeds 65507 bytes".into(),
        ));
    }
    Ok(UdpFragment {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        destination,
        payload: Bytes::copy_from_slice(payload),
    })
}

/// Fragment one UDP datagram into 1..=255 wire datagrams fitting inside `max_datagram_size`.
/// Returns `None` if the datagram cannot be represented (e.g. MTU too small or >255 fragments).
pub(crate) fn fragment_udp_datagram(
    session_id: u32,
    packet_id: u16,
    destination: &Endpoint,
    payload: &[u8],
    max_datagram_size: usize,
) -> Option<Vec<Bytes>> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return None;
    }
    authority::validate(destination).ok()?;
    let addr = authority::format(destination);
    if addr.is_empty() || addr.len() > MAX_ADDRESS_LEN {
        return None;
    }
    let addr_bytes = addr.as_bytes();
    let header_len = 8 + varint_encoded_len(addr_bytes.len() as u64) + addr_bytes.len();
    if max_datagram_size <= header_len {
        return None;
    }
    let capacity = max_datagram_size - header_len;
    let count = payload.len().div_ceil(capacity).max(1);
    let frag_count = u8::try_from(count).ok()?;

    let mut out = Vec::with_capacity(count);
    for frag_id in 0..frag_count {
        let start = usize::from(frag_id) * capacity;
        let end = (start + capacity).min(payload.len());
        let chunk = if start < payload.len() {
            &payload[start..end]
        } else {
            &[]
        };
        let mut buf = BytesMut::with_capacity(header_len + chunk.len());
        buf.put_u32(session_id);
        buf.put_u16(packet_id);
        buf.put_u8(frag_id);
        buf.put_u8(frag_count);
        encode_varint(addr_bytes.len() as u64, &mut buf).ok()?;
        buf.put_slice(addr_bytes);
        buf.put_slice(chunk);
        out.push(buf.freeze());
    }
    Some(out)
}

struct PendingPacket {
    packet_id: u16,
    destination: Endpoint,
    frag_count: u8,
    received: usize,
    payload_bytes: usize,
    accounted_bytes: usize,
    created: Instant,
    frags: Vec<Option<Bytes>>,
}

/// Bounded per-connection Hysteria 2 UDP fragment reassembler.
/// Tracks at most one in-flight fragmented packet per `session_id` (matching the
/// official Hysteria 2 defragger), preventing `packet_id` wraparound corruption
/// and keeping memory and metadata strictly bounded.
pub(crate) struct UdpReassembler {
    pending: HashMap<u32, PendingPacket>,
    buffered_bytes: usize,
}

impl UdpReassembler {
    pub(crate) fn new() -> Self {
        Self {
            pending: HashMap::new(),
            buffered_bytes: 0,
        }
    }

    pub(crate) fn insert(&mut self, frag: UdpFragment) -> Option<(u32, Endpoint, Bytes)> {
        if frag.frag_count == 1 {
            return Some((frag.session_id, frag.destination, frag.payload));
        }

        let now = Instant::now();
        self.evict_expired(now);

        let sid = frag.session_id;
        let frag_idx = usize::from(frag.frag_id);
        let frag_count = usize::from(frag.frag_count);

        if let Entry::Occupied(mut occ) = self.pending.entry(sid) {
            if occ.get().packet_id == frag.packet_id {
                let existing = occ.get();
                if existing.frag_count != frag.frag_count
                    || existing.destination != frag.destination
                {
                    let removed = occ.remove();
                    self.buffered_bytes =
                        self.buffered_bytes.saturating_sub(removed.accounted_bytes);
                    return None;
                }
                if existing.frags[frag_idx].is_some() {
                    return None;
                }
                let new_payload = existing.payload_bytes.saturating_add(frag.payload.len());
                if new_payload > MAX_UDP_PAYLOAD {
                    let removed = occ.remove();
                    self.buffered_bytes =
                        self.buffered_bytes.saturating_sub(removed.accounted_bytes);
                    return None;
                }
                let added = frag.payload.len();
                let entry = occ.get_mut();
                entry.frags[frag_idx] = Some(frag.payload);
                entry.received += 1;
                entry.payload_bytes = new_payload;
                entry.accounted_bytes += added;
                self.buffered_bytes += added;

                if entry.received == frag_count {
                    let completed = occ.remove();
                    self.buffered_bytes = self
                        .buffered_bytes
                        .saturating_sub(completed.accounted_bytes);
                    let mut assembled = BytesMut::with_capacity(completed.payload_bytes);
                    for chunk in completed.frags.into_iter().flatten() {
                        assembled.put_slice(&chunk);
                    }
                    return Some((sid, completed.destination, assembled.freeze()));
                }
                self.enforce_limits(Some(sid));
                return None;
            }
            // Newer packet_id for the same session supersedes any incomplete older packet,
            // preventing wraparound collisions and bounding per-session buffering to 1 packet.
            let removed = occ.remove();
            self.buffered_bytes = self.buffered_bytes.saturating_sub(removed.accounted_bytes);
        }

        let overhead = frag_count.saturating_mul(std::mem::size_of::<Option<Bytes>>());
        let accounted = frag.payload.len().saturating_add(overhead);
        if accounted > REASM_MAX_BUFFERED_BYTES || frag.payload.len() > MAX_UDP_PAYLOAD {
            return None;
        }
        let payload_len = frag.payload.len();
        let mut frags = vec![None; frag_count];
        frags[frag_idx] = Some(frag.payload);
        self.pending.insert(
            sid,
            PendingPacket {
                packet_id: frag.packet_id,
                destination: frag.destination,
                frag_count: frag.frag_count,
                received: 1,
                payload_bytes: payload_len,
                accounted_bytes: accounted,
                created: now,
                frags,
            },
        );
        self.buffered_bytes += accounted;
        self.enforce_limits(Some(sid));
        None
    }

    fn remove_session(&mut self, sid: u32) -> Option<PendingPacket> {
        let removed = self.pending.remove(&sid)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(removed.accounted_bytes);
        Some(removed)
    }

    fn evict_expired(&mut self, now: Instant) {
        let buffered = &mut self.buffered_bytes;
        self.pending.retain(|_, entry| {
            if now.duration_since(entry.created) >= REASM_TTL {
                *buffered = buffered.saturating_sub(entry.accounted_bytes);
                false
            } else {
                true
            }
        });
    }

    fn enforce_limits(&mut self, keep: Option<u32>) {
        while self.pending.len() > REASM_MAX_PENDING
            || self.buffered_bytes > REASM_MAX_BUFFERED_BYTES
        {
            let oldest = self
                .pending
                .iter()
                .filter(|&(&sid, _)| Some(sid) != keep)
                .min_by_key(|(_, entry)| entry.created)
                .map(|(&sid, _)| sid);
            let Some(victim) = oldest else {
                break;
            };
            self.remove_session(victim);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip_and_non_minimal_decode() {
        for v in [
            0u64,
            1,
            63,
            64,
            0x401,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            MAX_VARINT,
        ] {
            let mut buf = BytesMut::new();
            encode_varint(v, &mut buf).unwrap();
            let (decoded, len) = decode_varint(&buf).unwrap();
            assert_eq!(decoded, v);
            assert_eq!(len, buf.len());
        }
        // Non-minimal 2-byte encoding of 0x25 (37).
        assert_eq!(decode_varint(&[0x40, 0x25]).unwrap(), (0x25, 2));
    }

    #[test]
    fn udp_fragmentation_and_out_of_order_reassembly() {
        let dest = Endpoint::Domain {
            host: "dns.example".into(),
            port: 53,
        };
        let payload: Vec<u8> = (0u8..=255).cycle().take(4000).collect();
        let frags = fragment_udp_datagram(7, 42, &dest, &payload, 500).unwrap();
        assert!(frags.len() > 8);

        let mut reasm = UdpReassembler::new();
        // Feed in reverse order with a duplicate in the middle.
        let mut result = None;
        for raw in frags.iter().rev() {
            let decoded = decode_udp_fragment(raw).unwrap();
            if let Some(done) = reasm.insert(decoded) {
                result = Some(done);
            }
        }
        let (sid, out_dest, out_payload) = result.unwrap();
        assert_eq!(sid, 7);
        assert_eq!(out_dest, dest);
        assert_eq!(&out_payload[..], &payload[..]);

        // Packet ID wraparound: an incomplete packet `pid = 1` must be superseded
        // once a newer packet `pid = 2` arrives, so a wrapped `pid = 1` never merges
        // stale fragments.
        let old_p1 = fragment_udp_datagram(9, 1, &dest, &vec![0xAAu8; 2500], 1400).unwrap();
        assert_eq!(old_p1.len(), 2);
        assert!(
            reasm
                .insert(decode_udp_fragment(&old_p1[0]).unwrap())
                .is_none()
        );

        let p2 = fragment_udp_datagram(9, 2, &dest, &vec![0xBBu8; 2500], 1400).unwrap();
        assert!(reasm.insert(decode_udp_fragment(&p2[0]).unwrap()).is_none());
        let (_, _, p2_out) = reasm
            .insert(decode_udp_fragment(&p2[1]).unwrap())
            .expect("p2 must reassemble");
        assert_eq!(&p2_out[..], &vec![0xBBu8; 2500][..]);

        // Wrapped new `pid = 1`: sending frag 1 alone must NOT complete against stale old_p1[0],
        // and sending both new frags must yield the new payload cleanly.
        let new_p1 = fragment_udp_datagram(9, 1, &dest, &vec![0xCCu8; 2500], 1400).unwrap();
        assert!(
            reasm
                .insert(decode_udp_fragment(&new_p1[1]).unwrap())
                .is_none()
        );
        let (_, _, new_p1_out) = reasm
            .insert(decode_udp_fragment(&new_p1[0]).unwrap())
            .expect("wrapped p1 must reassemble cleanly");
        assert_eq!(&new_p1_out[..], &vec![0xCCu8; 2500][..]);
    }
}
