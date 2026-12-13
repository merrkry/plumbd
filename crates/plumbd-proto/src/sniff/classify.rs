//! Protocol-only hints. DNS question names identify the subject of a lookup,
//! not the resolver at the other end of the connection.

use super::{MAX_BYTES, Outcome, SniffInfo, SniffProtocol};
use hickory_proto::{
    op::{Message, Query},
    serialize::binary::{BinDecodable, BinDecoder},
};
use plumbd_core::TransportProtocol;

fn identified(protocol: SniffProtocol) -> Outcome {
    Outcome::Found(SniffInfo {
        protocol,
        domain: None,
    })
}

// A two-byte DNS length can also be the first two bytes of any other
// protocol. Reject impossible query headers before waiting for that length.
fn query_prefix(bytes: &[u8]) -> bool {
    bytes.get(2).is_none_or(|flags| flags & 0xf8 == 0)
        && bytes.get(3).is_none_or(|flags| flags & 0x4f == 0)
        && bytes.get(4).is_none_or(|&b| b == 0)
        && bytes.get(5).is_none_or(|&b| b == 1)
}

pub(super) fn dns(bytes: &[u8], transport: TransportProtocol) -> Outcome {
    let packet = if transport == TransportProtocol::Tcp {
        let [hi, lo, payload @ ..] = bytes else {
            return Outcome::NeedMore;
        };
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        if !(17..=MAX_BYTES - 2).contains(&len) || !query_prefix(payload) {
            return Outcome::Unknown;
        }
        let Some(packet) = payload.get(..len) else {
            return Outcome::NeedMore;
        };
        packet
    } else {
        if bytes.len() < 17 || !query_prefix(bytes) {
            return Outcome::Unknown;
        }
        bytes
    };

    // A single question with no resource records requires neither a
    // message allocation nor any record sections. Keep the original
    // decoder offsets for compressed names.
    let mut decoder = BinDecoder::new(packet);
    let valid = if packet[6..12] == [0; 6] {
        decoder.read_slice(12).is_ok() && Query::read(&mut decoder).is_ok()
    } else {
        Message::read(&mut decoder).is_ok()
    };
    if valid && decoder.is_empty() {
        identified(SniffProtocol::Dns)
    } else {
        Outcome::Unknown
    }
}

pub(super) fn stun(bytes: &[u8], transport: TransportProtocol) -> Outcome {
    const COOKIE: &[u8] = b"\x21\x12\xa4\x42";
    if bytes.first().is_none_or(|b| b & 0xc0 != 0) {
        return Outcome::Unknown;
    }
    let [_, _, hi, lo, rest @ ..] = bytes else {
        return Outcome::NeedMore;
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo]));
    if !len.is_multiple_of(4)
        || len + 20 > MAX_BYTES
        || !rest.starts_with(COOKIE) && !COOKIE.starts_with(rest)
        || transport == TransportProtocol::Udp && bytes.len() != 20 + len
    {
        return Outcome::Unknown;
    }
    let Some(mut attributes) = bytes.get(20..20 + len) else {
        return Outcome::NeedMore;
    };
    while !attributes.is_empty() {
        let [_, _, hi, lo, value @ ..] = attributes else {
            return Outcome::Unknown;
        };
        let size = usize::from(u16::from_be_bytes([*hi, *lo]));
        let Some(next) = value.get(size.next_multiple_of(4)..) else {
            return Outcome::Unknown;
        };
        attributes = next;
    }
    identified(SniffProtocol::Stun)
}

pub(super) fn ssh(bytes: &[u8]) -> Outcome {
    for version in [b"SSH-2.0-".as_slice(), b"SSH-1.99-"] {
        if version.starts_with(bytes) {
            return Outcome::NeedMore;
        }
        let Some(rest) = bytes.strip_prefix(version) else {
            continue;
        };
        let limit = 255 - version.len();
        let line = &rest[..rest.len().min(limit)];
        let Some(end) = line.iter().position(|&b| b == b'\n') else {
            return if line.len() == limit {
                Outcome::Unknown
            } else {
                Outcome::NeedMore
            };
        };
        let Some(id) = line[..end].strip_suffix(b"\r") else {
            return Outcome::Unknown;
        };
        if id.first().is_some_and(u8::is_ascii_graphic) && !id.iter().any(u8::is_ascii_control) {
            return identified(SniffProtocol::Ssh);
        }
    }
    Outcome::Unknown
}

pub(super) fn peer(bytes: &[u8]) -> Outcome {
    const HANDSHAKE: &[u8] = b"\x13BitTorrent protocol";
    if bytes.starts_with(HANDSHAKE) {
        identified(SniffProtocol::BitTorrent)
    } else if HANDSHAKE.starts_with(bytes) {
        Outcome::NeedMore
    } else {
        Outcome::Unknown
    }
}

pub(super) fn torrent_datagram(bytes: &[u8]) -> Outcome {
    // BEP 15 tracker connect request (protocol ID, action, transaction ID).
    if bytes.len() >= 16 && bytes.starts_with(b"\x00\x00\x04\x17\x27\x10\x19\x80\0\0\0\0") {
        return identified(SniffProtocol::BitTorrent);
    }

    // BEP 29 uTP v1 SYN. A SYN contains a header and optional extensions,
    // with no payload or prior timestamp difference.
    if bytes.len() < 20 || bytes[0] != 0x41 || bytes[8..12] != [0; 4] {
        return Outcome::Unknown;
    }
    let mut extension = bytes[1];
    let mut rest = &bytes[20..];
    while extension != 0 {
        let [next, len, data @ ..] = rest else {
            return Outcome::Unknown;
        };
        let Some(tail) = data.get(usize::from(*len)..) else {
            return Outcome::Unknown;
        };
        extension = *next;
        rest = tail;
    }
    if rest.is_empty() {
        identified(SniffProtocol::BitTorrent)
    } else {
        Outcome::Unknown
    }
}
