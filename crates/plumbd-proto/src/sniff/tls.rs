//! Incremental TLS ClientHello SNI extraction via `rustls::server::Acceptor`.

use super::{Outcome, SniffInfo, SniffProtocol};
use rustls::server::Acceptor;

/// Inspect TLS record bytes fed incrementally into `acceptor`.
pub(super) fn records(acceptor: &mut Acceptor, bytes: &[u8], fed: &mut usize) -> Outcome {
    if *fed < bytes.len() {
        let mut cursor = &bytes[*fed..];
        let Ok(read) = acceptor.read_tls(&mut cursor) else {
            return Outcome::Unknown;
        };
        *fed += read;
    }
    match acceptor.accept() {
        Ok(Some(accepted)) => Outcome::Found(SniffInfo {
            protocol: SniffProtocol::Tls,
            domain: accepted
                .client_hello()
                .server_name()
                .map(str::to_ascii_lowercase),
        }),
        Ok(None) => Outcome::NeedMore,
        Err(_) => Outcome::Unknown,
    }
}

/// Inspect a raw TLS handshake message (e.g. from QUIC CRYPTO frames) by framing
/// it into 16 KiB TLS 1.2 handshake records for `rustls::server::Acceptor`.
pub(super) fn handshake(message: &[u8]) -> Outcome {
    if message.len() < 4 {
        return Outcome::NeedMore;
    }
    // HandshakeType::ClientHello == 1
    if message[0] != 1 {
        return Outcome::Unknown;
    }
    let body_len = ((usize::from(message[1])) << 16)
        | ((usize::from(message[2])) << 8)
        | usize::from(message[3]);
    let total = 4 + body_len;
    if total > super::MAX_BYTES {
        return Outcome::Unknown;
    }
    if message.len() < total {
        return Outcome::NeedMore;
    }

    let mut acceptor = Acceptor::default();
    for chunk in message[..total].chunks(16384) {
        let len = chunk.len() as u16;
        let mut record = Vec::with_capacity(5 + chunk.len());
        record.extend_from_slice(&[22, 3, 3]);
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(chunk);
        let mut cursor = record.as_slice();
        if acceptor.read_tls(&mut cursor).is_err() {
            return Outcome::Unknown;
        }
    }
    match acceptor.accept() {
        Ok(Some(accepted)) => Outcome::Found(SniffInfo {
            protocol: SniffProtocol::Quic,
            domain: accepted
                .client_hello()
                .server_name()
                .map(str::to_ascii_lowercase),
        }),
        Ok(None) => Outcome::NeedMore,
        Err(_) => Outcome::Unknown,
    }
}
