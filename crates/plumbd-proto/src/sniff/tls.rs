//! Read a ClientHello prefix from TLS records or contiguous QUIC CRYPTO data.

use super::{MAX_BYTES, Outcome, SniffInfo, SniffProtocol};
use rustls_pki_types::ServerName;

#[derive(Default)]
pub(super) struct Records {
    consumed: usize,
    record_end: usize,
    joined: Vec<u8>,
}

impl Records {
    /// `bytes` is the accumulated TCP replay buffer. Only copy payloads if
    /// the first record cannot hold the bytes needed for sniffing.
    pub(super) fn inspect(&mut self, bytes: &[u8]) -> Outcome {
        debug_assert!(self.consumed <= bytes.len());
        while self.consumed < bytes.len() {
            if self.consumed == self.record_end {
                let [kind, major, _, hi, lo, ..] = &bytes[self.consumed..] else {
                    return Outcome::NeedMore;
                };
                let len = usize::from(u16::from_be_bytes([*hi, *lo]));
                if *kind != 22 || *major != 3 || !(1..=16384).contains(&len) {
                    return Outcome::Unknown;
                }
                self.consumed += 5;
                self.record_end = self.consumed + len;
            }

            let end = bytes.len().min(self.record_end);
            let message = if self.joined.is_empty() {
                &bytes[5..end]
            } else {
                self.joined.extend_from_slice(&bytes[self.consumed..end]);
                &self.joined[..]
            };
            self.consumed = end;
            let outcome = handshake(message, SniffProtocol::Tls);
            if !matches!(outcome, Outcome::NeedMore) || end < self.record_end {
                return outcome;
            }
            if self.joined.is_empty() {
                self.joined.extend_from_slice(&bytes[5..end]);
            }
        }
        Outcome::NeedMore
    }
}

pub(super) fn handshake(message: &[u8], protocol: SniffProtocol) -> Outcome {
    match client_hello(message) {
        Ok(domain) => Outcome::Found(SniffInfo { protocol, domain }),
        Err(ParseError::Incomplete) => Outcome::NeedMore,
        Err(ParseError::Invalid) => Outcome::Unknown,
    }
}

enum ParseError {
    Incomplete,
    Invalid,
}

// Distinguish an incomplete prefix from a field that cannot fit within
// the declared handshake, even if another record follows it.
struct Prefix<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl<'a> Prefix<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        self.remaining = self.remaining.checked_sub(len).ok_or(ParseError::Invalid)?;
        self.bytes.split_off(..len).ok_or(ParseError::Incomplete)
    }

    fn u16(&mut self) -> Result<usize, ParseError> {
        let bytes = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    }
}

fn client_hello(message: &[u8]) -> Result<Option<String>, ParseError> {
    let [kind, hi, mid, lo, bytes @ ..] = message else {
        return Err(ParseError::Incomplete);
    };
    let len = u32::from_be_bytes([0, *hi, *mid, *lo]) as usize;
    if *kind != 1 || len + 4 > MAX_BYTES {
        return Err(ParseError::Invalid);
    }
    let mut hello = Prefix {
        bytes,
        remaining: len,
    };
    if hello.take(2)?[0] != 3 {
        return Err(ParseError::Invalid);
    }
    hello.take(32)?; // random
    let session_id = usize::from(hello.take(1)?[0]);
    if session_id > 32 {
        return Err(ParseError::Invalid);
    }
    hello.take(session_id)?;
    let ciphers = hello.u16()?;
    if ciphers == 0 || !ciphers.is_multiple_of(2) {
        return Err(ParseError::Invalid);
    }
    hello.take(ciphers)?;
    let compression = usize::from(hello.take(1)?[0]);
    if !hello.take(compression)?.contains(&0) {
        return Err(ParseError::Invalid);
    }
    if hello.remaining == 0 {
        return Ok(None);
    }
    let extensions = hello.u16()?;
    if extensions != hello.remaining {
        return Err(ParseError::Invalid);
    }
    while hello.remaining != 0 {
        let kind = hello.u16()?;
        let len = hello.u16()?;
        let data = hello.take(len)?;
        if kind == 0 {
            return server_name(data);
        }
    }
    Ok(None)
}

fn server_name(data: &[u8]) -> Result<Option<String>, ParseError> {
    let [hi, lo, 0, name_hi, name_lo, name @ ..] = data else {
        return Err(ParseError::Invalid);
    };
    if usize::from(u16::from_be_bytes([*hi, *lo])) != name.len() + 3
        || usize::from(u16::from_be_bytes([*name_hi, *name_lo])) != name.len()
        || name.is_empty()
    {
        return Err(ParseError::Invalid);
    }
    match ServerName::try_from(name) {
        Ok(ServerName::DnsName(name)) => Ok(Some(name.as_ref().to_ascii_lowercase())),
        Ok(ServerName::IpAddress(_)) => Ok(None),
        _ => Err(ParseError::Invalid),
    }
}
