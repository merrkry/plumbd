//! QUIC Initial packet decryption and CRYPTO frame reassembly for SNI sniffing.

use super::{MAX_BYTES, Outcome, SniffProtocol, tls};
use crate::tls::crypto_provider;
use rustls::{
    Side,
    quic::{Keys, Version},
};
use std::collections::BTreeMap;

pub(super) struct Inspector {
    crypto: BTreeMap<usize, Vec<u8>>,
    contiguous: Vec<u8>,
    largest_pn: Option<u64>,
    dcid: Option<Vec<u8>>,
    version: Option<u32>,
}

impl Inspector {
    pub(super) fn new() -> Self {
        Self {
            crypto: BTreeMap::new(),
            contiguous: Vec::new(),
            largest_pn: None,
            dcid: None,
            version: None,
        }
    }

    pub(super) fn feed(&mut self, datagram: &[u8]) -> Outcome {
        let mut offset = 0usize;
        let mut saw_initial = false;
        while offset < datagram.len() {
            let first = datagram[offset];
            // Short header (1-RTT) cannot carry Initial CRYPTO frames; stop scanning coalesced packets.
            if (first & 0x80) == 0 {
                break;
            }
            // Fixed bit (0x40) must be set on QUIC v1/v2/draft long headers.
            if (first & 0x40) == 0 {
                return Outcome::Unknown;
            }
            let Some((consumed, is_initial)) = self.parse_long_packet(&datagram[offset..]) else {
                return if saw_initial {
                    Outcome::NeedMore
                } else {
                    Outcome::Unknown
                };
            };
            if is_initial {
                saw_initial = true;
            }
            offset += consumed;
            if let outcome @ (Outcome::Found(_) | Outcome::Unknown) =
                tls::handshake(&self.contiguous, SniffProtocol::Quic)
            {
                return outcome;
            }
        }
        if saw_initial || self.dcid.is_some() {
            Outcome::NeedMore
        } else {
            Outcome::Unknown
        }
    }

    fn parse_long_packet(&mut self, packet: &[u8]) -> Option<(usize, bool)> {
        if packet.len() < 7 {
            return None;
        }
        let first = packet[0];
        let version_raw = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let (quic_version, initial_type, skippable_types) = match version_raw {
            0x0000_0001 => (Version::V1, 0u8, [1u8, 2u8]),
            0x6b33_43cf => (Version::V2, 1u8, [2u8, 3u8]),
            0xff00_001d..=0xff00_0020 => (Version::V1Draft, 0u8, [1u8, 2u8]),
            _ => return None,
        };
        let packet_type = (first >> 4) & 0x03;

        let mut cur = Cursor::new(&packet[5..]);
        let dcid_len = usize::from(cur.u8()?);
        if dcid_len > 20 {
            return None;
        }
        let dcid = cur.bytes(dcid_len)?;
        let scid_len = usize::from(cur.u8()?);
        if scid_len > 20 {
            return None;
        }
        let _scid = cur.bytes(scid_len)?;

        if packet_type != initial_type {
            // Skip coalesced 0-RTT or Handshake packets once an Initial has been seen.
            if self.dcid.is_some() && skippable_types.contains(&packet_type) {
                let len = usize::try_from(cur.varint()?).ok()?;
                let _ = cur.bytes(len)?;
                return Some((5 + cur.pos, false));
            }
            return None;
        }

        let token_len = usize::try_from(cur.varint()?).ok()?;
        let _token = cur.bytes(token_len)?;
        let length = usize::try_from(cur.varint()?).ok()?;
        let pn_offset = 5 + cur.pos;
        let total_len = pn_offset.checked_add(length)?;
        if total_len > packet.len() || length < 20 {
            return None;
        }

        if let Some(expected_dcid) = &self.dcid {
            if expected_dcid.as_slice() != dcid || self.version != Some(version_raw) {
                return None;
            }
        } else {
            self.dcid = Some(dcid.to_vec());
            self.version = Some(version_raw);
        }

        let keys = initial_keys(quic_version, dcid)?;
        let mut buf = packet[..total_len].to_vec();
        let (header, rest) = buf.split_at_mut(pn_offset);
        if rest.len() < 20 {
            return None;
        }
        let sample_offset = 4;
        let sample = rest.get(sample_offset..sample_offset + 16)?.to_vec();
        let (pn_bytes, _) = rest.split_at_mut(4);
        let first_byte = &mut header[0];
        keys.remote
            .header
            .decrypt_in_place(&sample, first_byte, pn_bytes)
            .ok()?;

        // RFC 9000 section 17.2: reserved bits (0x0c) must be zero after header protection removal.
        if (*first_byte & 0x0c) != 0 {
            return None;
        }
        let pn_len = usize::from((*first_byte & 0x03) + 1);
        let mut truncated_pn = 0u64;
        for &b in &rest[..pn_len] {
            truncated_pn = (truncated_pn << 8) | u64::from(b);
        }
        let pn = decode_packet_number(self.largest_pn.unwrap_or(0), truncated_pn, pn_len * 8);

        let aad_end = pn_offset + pn_len;
        let (aad, ciphertext) = buf.split_at_mut(aad_end);
        let plaintext = keys
            .remote
            .packet
            .decrypt_in_place(pn, aad, ciphertext)
            .ok()?;
        if self.largest_pn.is_none_or(|prev| pn > prev) {
            self.largest_pn = Some(pn);
        }

        self.parse_frames(plaintext)?;
        Some((total_len, true))
    }

    fn parse_frames(&mut self, plaintext: &[u8]) -> Option<()> {
        let mut cur = Cursor::new(plaintext);
        while cur.remaining() > 0 {
            let frame_type = cur.varint()?;
            match frame_type {
                // PADDING
                0x00 => {}
                // PING
                0x01 => {}
                // ACK / ACK_ECN
                0x02 | 0x03 => {
                    let _largest = cur.varint()?;
                    let _delay = cur.varint()?;
                    let range_count = cur.varint()?;
                    let _first_range = cur.varint()?;
                    for _ in 0..range_count {
                        let _gap = cur.varint()?;
                        let _ack_range = cur.varint()?;
                    }
                    if frame_type == 0x03 {
                        let _ect0 = cur.varint()?;
                        let _ect1 = cur.varint()?;
                        let _ecn_ce = cur.varint()?;
                    }
                }
                // CRYPTO
                0x06 => {
                    let offset = usize::try_from(cur.varint()?).ok()?;
                    let len = usize::try_from(cur.varint()?).ok()?;
                    let end = offset.checked_add(len)?;
                    if end > MAX_BYTES {
                        return None;
                    }
                    let data = cur.bytes(len)?;
                    self.insert_crypto(offset, data)?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn insert_crypto(&mut self, offset: usize, data: &[u8]) -> Option<()> {
        if data.is_empty() {
            return Some(());
        }
        let end = offset.checked_add(data.len())?;
        if end > MAX_BYTES {
            return None;
        }
        // Check overlap against already contiguous bytes.
        let overlap_end = end.min(self.contiguous.len());
        if offset < overlap_end {
            let existing = &self.contiguous[offset..overlap_end];
            let incoming = &data[..overlap_end - offset];
            if existing != incoming {
                return None;
            }
        }
        if end <= self.contiguous.len() {
            return Some(());
        }

        let start = offset.max(self.contiguous.len());
        let slice = &data[start - offset..];
        if start == self.contiguous.len() {
            self.contiguous.extend_from_slice(slice);
        } else {
            // Validate against overlapping pending chunks before inserting.
            for (&seg_off, seg_data) in &self.crypto {
                let seg_end = seg_off + seg_data.len();
                let ov_start = start.max(seg_off);
                let ov_end = end.min(seg_end);
                if ov_start < ov_end
                    && seg_data[ov_start - seg_off..ov_end - seg_off]
                        != slice[ov_start - start..ov_end - start]
                {
                    return None;
                }
            }
            match self.crypto.entry(start) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(slice.to_vec());
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    if slice.len() > entry.get().len() {
                        entry.insert(slice.to_vec());
                    }
                }
            }
        }

        // Advance contiguous buffer across any now-adjacent pending segments.
        while let Some((&seg_off, _)) = self.crypto.first_key_value() {
            if seg_off > self.contiguous.len() {
                break;
            }
            let Some((_, seg_data)) = self.crypto.pop_first() else {
                break;
            };
            let seg_end = seg_off + seg_data.len();
            let ov_end = seg_end.min(self.contiguous.len());
            if seg_data[..ov_end - seg_off] != self.contiguous[seg_off..ov_end] {
                return None;
            }
            if seg_end > self.contiguous.len() {
                self.contiguous
                    .extend_from_slice(&seg_data[self.contiguous.len() - seg_off..]);
            }
        }
        Some(())
    }
}

fn initial_keys(version: Version, dcid: &[u8]) -> Option<Keys> {
    let provider = crypto_provider();
    let suite = provider
        .cipher_suites
        .iter()
        .find_map(|suite| match suite {
            rustls::SupportedCipherSuite::Tls13(s)
                if s.common.suite == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 =>
            {
                s.quic_suite()
            }
            _ => None,
        })?;
    Some(suite.keys(dcid, Side::Server, version))
}

/// RFC 9000 Appendix A.3 packet number reconstruction.
fn decode_packet_number(largest_pn: u64, truncated_pn: u64, pn_nbits: usize) -> u64 {
    let expected_pn = largest_pn.saturating_add(1);
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate_pn = (expected_pn & !pn_mask) | truncated_pn;
    if candidate_pn + pn_hwin <= expected_pn && candidate_pn < (1u64 << 62) - pn_win {
        candidate_pn + pn_win
    } else if candidate_pn > expected_pn + pn_hwin && candidate_pn >= pn_win {
        candidate_pn - pn_win
    } else {
        candidate_pn
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn varint(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let tag = first >> 6;
        let len = 1usize << tag;
        let mut val = u64::from(first & 0x3f);
        for _ in 1..len {
            val = (val << 8) | u64::from(self.u8()?);
        }
        Some(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorter_retransmission_retains_longer_pending_crypto_fragment() {
        let full: Vec<u8> = (0u8..200).collect();
        let mut inspector = Inspector::new();
        assert!(inspector.insert_crypto(100, &full[100..200]).is_some());
        assert!(inspector.insert_crypto(100, &full[100..150]).is_some());
        assert!(inspector.insert_crypto(0, &full[0..100]).is_some());
        assert_eq!(inspector.contiguous, full);
    }
}
