//! SIP022/SIP023 UDP packet codec.

#[cfg(feature = "outbound")]
use crate::KeyChain;
use crate::{
    AEAD_TAG_LEN, CipherMethod, MAX_PADDING_LEN, ProtoError, RawKey, Result,
    crypto::{
        StreamAead, aes_ecb_decrypt_block, aes_ecb_encrypt_block, derive_session_subkey,
        unix_timestamp_secs, user_key_hash, validate_timestamp, xchacha_open_in_place,
        xchacha_seal_in_place,
    },
    window::PACKET_LIMIT,
};
use bytes::Bytes;
use plumbd_core::Endpoint;
use plumbd_proto::socks5_addr;
use rand::RngExt;
use std::sync::Arc;

const HEADER_TYPE_CLIENT_PACKET: u8 = 0;
const HEADER_TYPE_SERVER_PACKET: u8 = 1;
const MAX_UDP_WIRE: usize = 65_507;

/// One direction of a UDP association. AES-GCM derives one key per session ID.
/// XChaCha20-Poly1305 uses the user key directly.
#[derive(Clone)]
pub(crate) struct UdpSession {
    id: u64,
    aead: Option<Arc<StreamAead>>,
}

impl UdpSession {
    pub(crate) fn new(method: CipherMethod, key: &RawKey, id: u64) -> Result<Self> {
        let aead = match method {
            CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
                let subkey = derive_session_subkey(method, key, &id.to_be_bytes());
                Some(Arc::new(StreamAead::new(method, &subkey)?))
            }
            CipherMethod::ChaCha20Poly1305 => None,
        };
        Ok(Self { id, aead })
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    fn aes(&self) -> Result<&StreamAead> {
        self.aead.as_deref().ok_or(ProtoError::AuthFailed)
    }
}

/// Decoded SIP022/SIP023 client UDP packet (server side).
#[cfg(feature = "inbound")]
pub(crate) struct DecodedClientPacket {
    pub(crate) session_key: RawKey,
    pub(crate) user_hash: [u8; 16],
    pub(crate) session: UdpSession,
    pub(crate) packet_id: u64,
    pub(crate) destination: Endpoint,
    pub(crate) payload: Bytes,
}

/// Decoded SIP022/SIP023 server UDP reply packet (client side).
#[cfg(feature = "outbound")]
pub(crate) struct DecodedServerPacket {
    pub(crate) session: UdpSession,
    pub(crate) source: Endpoint,
    pub(crate) packet_id: u64,
    pub(crate) client_session_id: u64,
    pub(crate) payload: Bytes,
}

fn encode_udp_body(
    header_type: u8,
    ts: u64,
    reply_client_session_id: Option<u64>,
    endpoint: &Endpoint,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let pad_len: usize = if payload.is_empty() {
        rand::rng().random_range(1..=64)
    } else {
        0
    };
    out.push(header_type);
    out.extend_from_slice(&ts.to_be_bytes());
    if let Some(cid) = reply_client_session_id {
        out.extend_from_slice(&cid.to_be_bytes());
    }
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        rand::rng().fill(&mut out[start..]);
    }
    socks5_addr::encode(endpoint, out)?;
    out.extend_from_slice(payload);
    Ok(())
}

struct UdpEncodeParams<'a> {
    method: CipherMethod,
    outer_key: &'a RawKey,
    session_key: &'a RawKey,
    eih_keys: &'a [RawKey],
    header_type: u8,
    session: &'a UdpSession,
    packet_id: u64,
    reply_client_session_id: Option<u64>,
    endpoint: &'a Endpoint,
    payload: &'a [u8],
}

fn encode_udp_packet(params: UdpEncodeParams<'_>) -> Result<Bytes> {
    let UdpEncodeParams {
        method,
        outer_key,
        session_key,
        eih_keys,
        header_type,
        session,
        packet_id,
        reply_client_session_id,
        endpoint,
        payload,
    } = params;
    if packet_id >= PACKET_LIMIT {
        return Err(ProtoError::Protocol(
            "UDP packet counter reached PACKET_LIMIT".into(),
        ));
    }
    let ts = unix_timestamp_secs();

    let wire = match method {
        CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
            let mut sep_hdr = [0u8; 16];
            sep_hdr[..8].copy_from_slice(&session.id.to_be_bytes());
            sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());
            let enc_sep_hdr = aes_ecb_encrypt_block(method, outer_key, sep_hdr)?;

            let mut body =
                Vec::with_capacity(1 + 8 + 8 + 2 + 64 + 64 + payload.len() + AEAD_TAG_LEN);
            encode_udp_body(
                header_type,
                ts,
                reply_client_session_id,
                endpoint,
                payload,
                &mut body,
            )?;

            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);
            session.aes()?.seal_in_place(&nonce, &mut body)?;

            let eih_layers = eih_keys.len().saturating_sub(1);
            let total = 16 + eih_layers * 16 + body.len();
            if total > MAX_UDP_WIRE {
                return Err(ProtoError::Protocol(
                    "encoded Shadowsocks 2022 UDP packet exceeds 65507 bytes".into(),
                ));
            }
            let mut wire = Vec::with_capacity(total);
            wire.extend_from_slice(&enc_sep_hdr);
            #[cfg(feature = "outbound")]
            for i in 0..eih_layers {
                let mut xored = user_key_hash(&eih_keys[i + 1]);
                for (b, s) in xored.iter_mut().zip(&sep_hdr) {
                    *b ^= *s;
                }
                let eih_block = aes_ecb_encrypt_block(method, &eih_keys[i], xored)?;
                wire.extend_from_slice(&eih_block);
            }
            #[cfg(not(feature = "outbound"))]
            debug_assert_eq!(eih_layers, 0);
            wire.extend_from_slice(&body);
            wire
        }
        CipherMethod::ChaCha20Poly1305 => {
            let mut nonce = [0u8; 24];
            rand::rng().fill(&mut nonce);
            let mut body =
                Vec::with_capacity(16 + 1 + 8 + 8 + 2 + 64 + 64 + payload.len() + AEAD_TAG_LEN);
            body.extend_from_slice(&session.id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
            encode_udp_body(
                header_type,
                ts,
                reply_client_session_id,
                endpoint,
                payload,
                &mut body,
            )?;
            xchacha_seal_in_place(session_key, &nonce, &mut body)?;

            let total = 24 + body.len();
            if total > MAX_UDP_WIRE {
                return Err(ProtoError::Protocol(
                    "encoded Shadowsocks 2022 UDP packet exceeds 65507 bytes".into(),
                ));
            }
            let mut wire = Vec::with_capacity(total);
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&body);
            wire
        }
    };
    Ok(Bytes::from(wire))
}

fn decode_udp_body(
    body: &[u8],
    expected_type: u8,
    has_reply_client_session_id: bool,
) -> Result<(Option<u64>, Endpoint, Bytes)> {
    let fixed = 1 + 8 + if has_reply_client_session_id { 8 } else { 0 } + 2;
    if body.len() < fixed || body[0] != expected_type {
        return Err(ProtoError::AuthFailed);
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().map_err(|_| ProtoError::AuthFailed)?);
    validate_timestamp(ts)?;
    let (reply_cid, pad_offset) = if has_reply_client_session_id {
        let cid = u64::from_be_bytes(body[9..17].try_into().map_err(|_| ProtoError::AuthFailed)?);
        (Some(cid), 17)
    } else {
        (None, 9)
    };
    let pad_len = usize::from(u16::from_be_bytes([body[pad_offset], body[pad_offset + 1]]));
    let addr_start = pad_offset + 2 + pad_len;
    if pad_len > MAX_PADDING_LEN || body.len() < addr_start {
        return Err(ProtoError::AuthFailed);
    }
    let after_pad = &body[addr_start..];
    let (endpoint, addr_len) = socks5_addr::decode(after_pad)?;
    let payload = Bytes::copy_from_slice(&after_pad[addr_len..]);
    Ok((reply_cid, endpoint, payload))
}

fn split_sep_header(bytes: &[u8]) -> Result<(u64, u64)> {
    let sid = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| ProtoError::AuthFailed)?);
    let pid = u64::from_be_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| ProtoError::AuthFailed)?,
    );
    Ok((sid, pid))
}

fn decrypt_aes_udp(
    method: CipherMethod,
    key: &RawKey,
    header: &[u8; 16],
    ciphertext: &[u8],
    lookup: impl FnOnce(u64) -> Option<UdpSession>,
) -> Result<(UdpSession, u64, Vec<u8>)> {
    let (id, packet_id) = split_sep_header(header)?;
    let session = match lookup(id) {
        Some(session) => session,
        None => UdpSession::new(method, key, id)?,
    };
    debug_assert_eq!(session.id, id);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&header[4..]);
    let mut body = ciphertext.to_vec();
    session.aes()?.open_vec_in_place(&nonce, &mut body)?;
    Ok((session, packet_id, body))
}

fn decrypt_xchacha_udp(
    key: &RawKey,
    wire: &[u8],
    min_body_len: usize,
) -> Result<(UdpSession, u64, Vec<u8>)> {
    if wire.len() < 24 + 16 + min_body_len + AEAD_TAG_LEN {
        return Err(ProtoError::AuthFailed);
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&wire[..24]);
    let mut body = wire[24..].to_vec();
    xchacha_open_in_place(key, &nonce, &mut body)?;
    if body.len() < 16 {
        return Err(ProtoError::AuthFailed);
    }
    let (id, packet_id) = split_sep_header(&body)?;
    Ok((UdpSession { id, aead: None }, packet_id, body))
}

#[cfg(feature = "outbound")]
pub(crate) fn encode_client_udp_packet(
    method: CipherMethod,
    keys: &KeyChain,
    session: &UdpSession,
    packet_id: u64,
    target: &Endpoint,
    payload: &[u8],
) -> Result<Bytes> {
    encode_udp_packet(UdpEncodeParams {
        method,
        outer_key: keys.outer_key(),
        session_key: keys.session_key(),
        eih_keys: keys.all_keys(),
        header_type: HEADER_TYPE_CLIENT_PACKET,
        session,
        packet_id,
        reply_client_session_id: None,
        endpoint: target,
        payload,
    })
}

#[cfg(feature = "outbound")]
pub(crate) fn decode_server_udp_packet(
    method: CipherMethod,
    session_key: &RawKey,
    wire: &[u8],
    lookup: impl FnOnce(u64) -> Option<UdpSession>,
) -> Result<DecodedServerPacket> {
    let (session, packet_id, body, offset) = match method {
        CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
            if wire.len() < 16 + 1 + 8 + 8 + 2 + AEAD_TAG_LEN {
                return Err(ProtoError::AuthFailed);
            }
            let mut enc_hdr = [0u8; 16];
            enc_hdr.copy_from_slice(&wire[..16]);
            let sep_hdr = aes_ecb_decrypt_block(method, session_key, enc_hdr)?;
            let (session, packet_id, body) =
                decrypt_aes_udp(method, session_key, &sep_hdr, &wire[16..], lookup)?;
            (session, packet_id, body, 0)
        }
        CipherMethod::ChaCha20Poly1305 => {
            let (session, packet_id, body) = decrypt_xchacha_udp(session_key, wire, 1 + 8 + 8 + 2)?;
            (session, packet_id, body, 16)
        }
    };
    let (client_session_id, source, payload) =
        decode_udp_body(&body[offset..], HEADER_TYPE_SERVER_PACKET, true)?;
    Ok(DecodedServerPacket {
        source,
        session,
        packet_id,
        client_session_id: client_session_id.ok_or(ProtoError::AuthFailed)?,
        payload,
    })
}

#[cfg(feature = "inbound")]
pub(crate) fn decode_client_udp_packet(
    method: CipherMethod,
    outer_psk: &RawKey,
    users: &crate::server::UserDirectory,
    wire: &[u8],
    lookup: impl FnOnce([u8; 16], u64, &RawKey) -> Option<UdpSession>,
) -> Result<DecodedClientPacket> {
    let (session_key, user_hash, session, packet_id, body, offset) = match method {
        CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
            let eih_len = if users.is_multi_user() { 16 } else { 0 };
            if wire.len() < 16 + eih_len + 1 + 8 + 2 + AEAD_TAG_LEN {
                return Err(ProtoError::AuthFailed);
            }
            let mut enc_hdr = [0u8; 16];
            enc_hdr.copy_from_slice(&wire[..16]);
            let sep_hdr = aes_ecb_decrypt_block(method, outer_psk, enc_hdr)?;
            let (session_key, user_hash) = if users.is_multi_user() {
                let mut eih_enc = [0u8; 16];
                eih_enc.copy_from_slice(&wire[16..32]);
                let mut xored = aes_ecb_decrypt_block(method, outer_psk, eih_enc)?;
                for (b, s) in xored.iter_mut().zip(&sep_hdr) {
                    *b ^= *s;
                }
                (
                    users.lookup_by_hash(&xored).ok_or(ProtoError::AuthFailed)?,
                    xored,
                )
            } else {
                (outer_psk, user_key_hash(outer_psk))
            };

            let (session, packet_id, body) =
                decrypt_aes_udp(method, session_key, &sep_hdr, &wire[16 + eih_len..], |id| {
                    lookup(user_hash, id, session_key)
                })?;
            (session_key, user_hash, session, packet_id, body, 0)
        }
        CipherMethod::ChaCha20Poly1305 => {
            let (session, packet_id, body) = decrypt_xchacha_udp(outer_psk, wire, 1 + 8 + 2)?;
            (
                outer_psk,
                user_key_hash(outer_psk),
                session,
                packet_id,
                body,
                16,
            )
        }
    };
    let (_, destination, payload) =
        decode_udp_body(&body[offset..], HEADER_TYPE_CLIENT_PACKET, false)?;
    Ok(DecodedClientPacket {
        session_key: session_key.clone(),
        user_hash,
        session,
        packet_id,
        destination,
        payload,
    })
}

#[cfg(feature = "inbound")]
pub(crate) fn encode_server_udp_packet(
    method: CipherMethod,
    session_key: &RawKey,
    session: &UdpSession,
    packet_id: u64,
    client_session_id: u64,
    source: &Endpoint,
    payload: &[u8],
) -> Result<Bytes> {
    encode_udp_packet(UdpEncodeParams {
        method,
        outer_key: session_key,
        session_key,
        eih_keys: &[],
        header_type: HEADER_TYPE_SERVER_PACKET,
        session,
        packet_id,
        reply_client_session_id: Some(client_session_id),
        endpoint: source,
        payload,
    })
}
