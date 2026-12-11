//! SIP022/SIP023 UDP packet codec and client `Ss2022Connector` (`Connector`).

#[cfg(feature = "outbound")]
use crate::crypto::user_key_hash;
use crate::{
    AEAD_TAG_LEN, CipherMethod, MAX_PADDING_LEN, RawKey, Result, Ss2022Error,
    crypto::{
        StreamAead, aes_ecb_decrypt_block, aes_ecb_encrypt_block, derive_session_subkey,
        unix_timestamp_secs, validate_timestamp, xchacha_open_in_place, xchacha_seal_in_place,
    },
    window::PACKET_LIMIT,
};
#[cfg(feature = "outbound")]
use crate::{HANDSHAKE_TIMEOUT, KeyChain, tcp::Ss2022TcpStream, window::PacketWindowFilter};
use bytes::Bytes;
use plumbd_core::Endpoint;
#[cfg(feature = "outbound")]
use plumbd_core::{
    AnyDialer, BoxStream, CancelCause, ConnMeta, Context, CoreError, DomainEndpoint, NoTransport,
    TcpConn, TcpDialer, Transport, UdpConn, UdpDialer, UdpFlow, queue,
};
use plumbd_proto::socks5_addr;
#[cfg(feature = "outbound")]
use plumbd_proto::with_handshake_timeout;
use rand::RngExt;
#[cfg(feature = "outbound")]
use std::sync::Arc;

const HEADER_TYPE_CLIENT_PACKET: u8 = 0;
const HEADER_TYPE_SERVER_PACKET: u8 = 1;
const MAX_UDP_WIRE: usize = 65_507;
#[cfg(feature = "outbound")]
const MAX_SERVER_WINDOWS: usize = 64;

/// Decoded SIP022/SIP023 client UDP packet (server side).
#[cfg(feature = "inbound")]
pub(crate) struct DecodedClientPacket {
    pub(crate) session_key: RawKey,
    pub(crate) client_session_id: u64,
    pub(crate) packet_id: u64,
    pub(crate) destination: Endpoint,
    pub(crate) payload: Bytes,
}

/// Decoded SIP022/SIP023 server UDP reply packet (client side).
#[cfg(feature = "outbound")]
pub(crate) struct DecodedServerPacket {
    pub(crate) server_session_id: u64,
    pub(crate) packet_id: u64,
    pub(crate) client_session_id: u64,
    pub(crate) payload: Bytes,
}

#[cfg(feature = "outbound")]
pub(crate) fn encode_client_udp_packet(
    method: CipherMethod,
    keys: &KeyChain,
    client_session_id: u64,
    packet_id: u64,
    target: &Endpoint,
    payload: &[u8],
) -> Result<Bytes> {
    if packet_id >= PACKET_LIMIT {
        return Err(Ss2022Error::Protocol(
            "UDP packet counter reached PACKET_LIMIT".into(),
        ));
    }
    let ts = unix_timestamp_secs();
    let pad_len: usize = if payload.is_empty() {
        rand::rng().random_range(1..=64)
    } else {
        0
    };

    match method {
        CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
            let mut sep_hdr = [0u8; 16];
            sep_hdr[..8].copy_from_slice(&client_session_id.to_be_bytes());
            sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());

            let enc_sep_hdr = aes_ecb_encrypt_block(method, keys.outer_key(), sep_hdr)?;

            let mut body =
                Vec::with_capacity(1 + 8 + 2 + pad_len + 64 + payload.len() + AEAD_TAG_LEN);
            body.push(HEADER_TYPE_CLIENT_PACKET);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                let start = body.len();
                body.resize(start + pad_len, 0);
                rand::rng().fill(&mut body[start..]);
            }
            socks5_addr::encode(target, &mut body)?;
            body.extend_from_slice(payload);

            let subkey = derive_session_subkey(method, keys.session_key(), &sep_hdr[..8]);
            let aead = StreamAead::new(method, &subkey)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);
            aead.seal_in_place(&nonce, &mut body)?;

            let all = keys.all_keys();
            let eih_layers = all.len() - 1;
            let total = 16 + eih_layers * 16 + body.len();
            if total > MAX_UDP_WIRE {
                return Err(Ss2022Error::Protocol(
                    "encoded Shadowsocks 2022 UDP packet exceeds 65507 bytes".into(),
                ));
            }
            let mut wire = Vec::with_capacity(total);
            wire.extend_from_slice(&enc_sep_hdr);
            for i in 0..eih_layers {
                let mut xored = user_key_hash(&all[i + 1]);
                for (b, s) in xored.iter_mut().zip(&sep_hdr) {
                    *b ^= *s;
                }
                let eih_block = aes_ecb_encrypt_block(method, &all[i], xored)?;
                wire.extend_from_slice(&eih_block);
            }
            wire.extend_from_slice(&body);
            Ok(Bytes::from(wire))
        }
        CipherMethod::ChaCha20Poly1305 => {
            let mut nonce = [0u8; 24];
            rand::rng().fill(&mut nonce);
            let mut body =
                Vec::with_capacity(8 + 8 + 1 + 8 + 2 + pad_len + 64 + payload.len() + AEAD_TAG_LEN);
            body.extend_from_slice(&client_session_id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
            body.push(HEADER_TYPE_CLIENT_PACKET);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                let start = body.len();
                body.resize(start + pad_len, 0);
                rand::rng().fill(&mut body[start..]);
            }
            socks5_addr::encode(target, &mut body)?;
            body.extend_from_slice(payload);
            xchacha_seal_in_place(keys.session_key(), &nonce, &mut body)?;

            let total = 24 + body.len();
            if total > MAX_UDP_WIRE {
                return Err(Ss2022Error::Protocol(
                    "encoded Shadowsocks 2022 UDP packet exceeds 65507 bytes".into(),
                ));
            }
            let mut wire = Vec::with_capacity(total);
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&body);
            Ok(Bytes::from(wire))
        }
    }
}

#[cfg(feature = "outbound")]
pub(crate) fn decode_server_udp_packet(
    method: CipherMethod,
    session_key: &RawKey,
    wire: &[u8],
) -> Result<DecodedServerPacket> {
    match method {
        CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
            if wire.len() < 16 + 1 + 8 + 8 + 2 + AEAD_TAG_LEN {
                return Err(Ss2022Error::AuthFailed);
            }
            let mut enc_hdr = [0u8; 16];
            enc_hdr.copy_from_slice(&wire[..16]);
            let sep_hdr = aes_ecb_decrypt_block(method, session_key, enc_hdr)?;
            let server_session_id = u64::from_be_bytes(
                sep_hdr[..8]
                    .try_into()
                    .map_err(|_| Ss2022Error::AuthFailed)?,
            );
            let packet_id = u64::from_be_bytes(
                sep_hdr[8..16]
                    .try_into()
                    .map_err(|_| Ss2022Error::AuthFailed)?,
            );

            let subkey = derive_session_subkey(method, session_key, &sep_hdr[..8]);
            let aead = StreamAead::new(method, &subkey)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);
            let mut body = wire[16..].to_vec();
            aead.open_in_place(&nonce, &mut body)?;

            parse_server_udp_body(&body, server_session_id, packet_id)
        }
        CipherMethod::ChaCha20Poly1305 => {
            if wire.len() < 24 + 8 + 8 + 1 + 8 + 8 + 2 + AEAD_TAG_LEN {
                return Err(Ss2022Error::AuthFailed);
            }
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&wire[..24]);
            let mut body = wire[24..].to_vec();
            xchacha_open_in_place(session_key, &nonce, &mut body)?;
            if body.len() < 16 {
                return Err(Ss2022Error::AuthFailed);
            }
            let server_session_id =
                u64::from_be_bytes(body[..8].try_into().map_err(|_| Ss2022Error::AuthFailed)?);
            let packet_id = u64::from_be_bytes(
                body[8..16]
                    .try_into()
                    .map_err(|_| Ss2022Error::AuthFailed)?,
            );
            parse_server_udp_body(&body[16..], server_session_id, packet_id)
        }
    }
}

#[cfg(feature = "outbound")]
fn parse_server_udp_body(
    body: &[u8],
    server_session_id: u64,
    packet_id: u64,
) -> Result<DecodedServerPacket> {
    if body.len() < 1 + 8 + 8 + 2 || body[0] != HEADER_TYPE_SERVER_PACKET {
        return Err(Ss2022Error::AuthFailed);
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().map_err(|_| Ss2022Error::AuthFailed)?);
    validate_timestamp(ts)?;
    let client_session_id = u64::from_be_bytes(
        body[9..17]
            .try_into()
            .map_err(|_| Ss2022Error::AuthFailed)?,
    );
    let pad_len = usize::from(u16::from_be_bytes([body[17], body[18]]));
    if pad_len > MAX_PADDING_LEN || body.len() < 19 + pad_len {
        return Err(Ss2022Error::AuthFailed);
    }
    let after_pad = &body[19 + pad_len..];
    let (_source, addr_len) = socks5_addr::decode(after_pad)?;
    let payload = Bytes::copy_from_slice(&after_pad[addr_len..]);
    Ok(DecodedServerPacket {
        server_session_id,
        packet_id,
        client_session_id,
        payload,
    })
}

#[cfg(feature = "inbound")]
pub(crate) fn decode_client_udp_packet(
    method: CipherMethod,
    outer_psk: &RawKey,
    users: &crate::server::UserDirectory,
    wire: &[u8],
) -> Result<DecodedClientPacket> {
    match method {
        CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
            let eih_len = if users.is_multi_user() { 16 } else { 0 };
            if wire.len() < 16 + eih_len + 1 + 8 + 2 + AEAD_TAG_LEN {
                return Err(Ss2022Error::AuthFailed);
            }
            let mut enc_hdr = [0u8; 16];
            enc_hdr.copy_from_slice(&wire[..16]);
            let sep_hdr = aes_ecb_decrypt_block(method, outer_psk, enc_hdr)?;
            let client_session_id = u64::from_be_bytes(
                sep_hdr[..8]
                    .try_into()
                    .map_err(|_| Ss2022Error::AuthFailed)?,
            );
            let packet_id = u64::from_be_bytes(
                sep_hdr[8..16]
                    .try_into()
                    .map_err(|_| Ss2022Error::AuthFailed)?,
            );

            let session_key = if users.is_multi_user() {
                let mut eih_enc = [0u8; 16];
                eih_enc.copy_from_slice(&wire[16..32]);
                let mut xored = aes_ecb_decrypt_block(method, outer_psk, eih_enc)?;
                for (b, s) in xored.iter_mut().zip(&sep_hdr) {
                    *b ^= *s;
                }
                users
                    .lookup_by_hash(&xored)
                    .ok_or(Ss2022Error::AuthFailed)?
                    .clone()
            } else {
                outer_psk.clone()
            };

            let subkey = derive_session_subkey(method, &session_key, &sep_hdr[..8]);
            let aead = StreamAead::new(method, &subkey)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);
            let mut body = wire[16 + eih_len..].to_vec();
            aead.open_in_place(&nonce, &mut body)?;

            parse_client_udp_body(&body, session_key, client_session_id, packet_id)
        }
        CipherMethod::ChaCha20Poly1305 => {
            if wire.len() < 24 + 8 + 8 + 1 + 8 + 2 + AEAD_TAG_LEN {
                return Err(Ss2022Error::AuthFailed);
            }
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&wire[..24]);
            let mut body = wire[24..].to_vec();
            xchacha_open_in_place(outer_psk, &nonce, &mut body)?;
            if body.len() < 16 {
                return Err(Ss2022Error::AuthFailed);
            }
            let client_session_id =
                u64::from_be_bytes(body[..8].try_into().map_err(|_| Ss2022Error::AuthFailed)?);
            let packet_id = u64::from_be_bytes(
                body[8..16]
                    .try_into()
                    .map_err(|_| Ss2022Error::AuthFailed)?,
            );
            parse_client_udp_body(&body[16..], outer_psk.clone(), client_session_id, packet_id)
        }
    }
}

#[cfg(feature = "inbound")]
fn parse_client_udp_body(
    body: &[u8],
    session_key: RawKey,
    client_session_id: u64,
    packet_id: u64,
) -> Result<DecodedClientPacket> {
    if body.len() < 1 + 8 + 2 || body[0] != HEADER_TYPE_CLIENT_PACKET {
        return Err(Ss2022Error::AuthFailed);
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().map_err(|_| Ss2022Error::AuthFailed)?);
    validate_timestamp(ts)?;
    let pad_len = usize::from(u16::from_be_bytes([body[9], body[10]]));
    if pad_len > MAX_PADDING_LEN || body.len() < 11 + pad_len {
        return Err(Ss2022Error::AuthFailed);
    }
    let after_pad = &body[11 + pad_len..];
    let (destination, addr_len) = socks5_addr::decode(after_pad)?;
    let payload = Bytes::copy_from_slice(&after_pad[addr_len..]);
    Ok(DecodedClientPacket {
        session_key,
        client_session_id,
        packet_id,
        destination,
        payload,
    })
}

#[cfg(feature = "inbound")]
pub(crate) fn encode_server_udp_packet(
    method: CipherMethod,
    session_key: &RawKey,
    server_session_id: u64,
    packet_id: u64,
    client_session_id: u64,
    source: &Endpoint,
    payload: &[u8],
) -> Result<Bytes> {
    if packet_id >= PACKET_LIMIT {
        return Err(Ss2022Error::Protocol(
            "server UDP packet counter reached PACKET_LIMIT".into(),
        ));
    }
    let ts = unix_timestamp_secs();
    let pad_len: usize = if payload.is_empty() {
        rand::rng().random_range(1..=64)
    } else {
        0
    };

    match method {
        CipherMethod::Aes128Gcm | CipherMethod::Aes256Gcm => {
            let mut sep_hdr = [0u8; 16];
            sep_hdr[..8].copy_from_slice(&server_session_id.to_be_bytes());
            sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());
            let enc_sep_hdr = aes_ecb_encrypt_block(method, session_key, sep_hdr)?;

            let mut body =
                Vec::with_capacity(1 + 8 + 8 + 2 + pad_len + 64 + payload.len() + AEAD_TAG_LEN);
            body.push(HEADER_TYPE_SERVER_PACKET);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&client_session_id.to_be_bytes());
            body.extend_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                let start = body.len();
                body.resize(start + pad_len, 0);
                rand::rng().fill(&mut body[start..]);
            }
            socks5_addr::encode(source, &mut body)?;
            body.extend_from_slice(payload);

            let subkey = derive_session_subkey(method, session_key, &sep_hdr[..8]);
            let aead = StreamAead::new(method, &subkey)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);
            aead.seal_in_place(&nonce, &mut body)?;

            let total = 16 + body.len();
            if total > MAX_UDP_WIRE {
                return Err(Ss2022Error::Protocol(
                    "encoded Shadowsocks 2022 server UDP packet exceeds 65507 bytes".into(),
                ));
            }
            let mut wire = Vec::with_capacity(total);
            wire.extend_from_slice(&enc_sep_hdr);
            wire.extend_from_slice(&body);
            Ok(Bytes::from(wire))
        }
        CipherMethod::ChaCha20Poly1305 => {
            let mut nonce = [0u8; 24];
            rand::rng().fill(&mut nonce);
            let mut body = Vec::with_capacity(
                8 + 8 + 1 + 8 + 8 + 2 + pad_len + 64 + payload.len() + AEAD_TAG_LEN,
            );
            body.extend_from_slice(&server_session_id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
            body.push(HEADER_TYPE_SERVER_PACKET);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&client_session_id.to_be_bytes());
            body.extend_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                let start = body.len();
                body.resize(start + pad_len, 0);
                rand::rng().fill(&mut body[start..]);
            }
            socks5_addr::encode(source, &mut body)?;
            body.extend_from_slice(payload);
            xchacha_seal_in_place(session_key, &nonce, &mut body)?;

            let total = 24 + body.len();
            if total > MAX_UDP_WIRE {
                return Err(Ss2022Error::Protocol(
                    "encoded Shadowsocks 2022 server UDP packet exceeds 65507 bytes".into(),
                ));
            }
            let mut wire = Vec::with_capacity(total);
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&body);
            Ok(Bytes::from(wire))
        }
    }
}

/// MRU table of server UDP session replay windows (bounded to 64 active server sessions).
#[cfg(feature = "outbound")]
struct ServerWindows {
    entries: Vec<(u64, PacketWindowFilter)>,
}

#[cfg(feature = "outbound")]
impl ServerWindows {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn check_and_record(&mut self, server_session_id: u64, packet_id: u64) -> bool {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(sid, _)| *sid == server_session_id)
        {
            let entry = self.entries.remove(pos);
            self.entries.insert(0, entry);
            return self.entries[0].1.check_and_record(packet_id);
        }
        let mut filter = PacketWindowFilter::new();
        if !filter.check_and_record(packet_id) {
            return false;
        }
        if self.entries.len() >= MAX_SERVER_WINDOWS {
            self.entries.pop();
        }
        self.entries.insert(0, (server_session_id, filter));
        true
    }
}

#[cfg(feature = "outbound")]
struct Ss2022Inner<S, T, U> {
    server: S,
    method: CipherMethod,
    keys: KeyChain,
    tcp_carrier: T,
    udp_carrier: U,
}

/// Shadowsocks 2022 outbound supporting generic TCP and/or UDP carriers.
#[cfg(feature = "outbound")]
pub struct Ss2022Connector<S, T, U = NoTransport> {
    inner: Arc<Ss2022Inner<S, T, U>>,
}

#[cfg(feature = "outbound")]
impl<S, T, U> Clone for Ss2022Connector<S, T, U> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

#[cfg(feature = "outbound")]
impl<S, D> Ss2022Connector<S, Transport<D>, Transport<D>>
where
    D: Clone,
{
    pub fn new(server: S, method: CipherMethod, password: &str, carrier: D) -> Result<Self> {
        Self::with_transports(server, method, password, carrier.clone(), carrier)
    }
}

#[cfg(feature = "outbound")]
impl<S, T> Ss2022Connector<S, Transport<T>, NoTransport> {
    pub fn tcp_only(
        server: S,
        method: CipherMethod,
        password: &str,
        tcp_carrier: T,
    ) -> Result<Self> {
        Self::build(
            server,
            method,
            password,
            Transport(tcp_carrier),
            NoTransport,
        )
    }
}

#[cfg(feature = "outbound")]
impl<S, U> Ss2022Connector<S, NoTransport, Transport<U>> {
    pub fn udp_only(
        server: S,
        method: CipherMethod,
        password: &str,
        udp_carrier: U,
    ) -> Result<Self> {
        Self::build(
            server,
            method,
            password,
            NoTransport,
            Transport(udp_carrier),
        )
    }
}

#[cfg(feature = "outbound")]
impl<S, T, U> Ss2022Connector<S, Transport<T>, Transport<U>> {
    pub fn with_transports(
        server: S,
        method: CipherMethod,
        password: &str,
        tcp_carrier: T,
        udp_carrier: U,
    ) -> Result<Self> {
        Self::build(
            server,
            method,
            password,
            Transport(tcp_carrier),
            Transport(udp_carrier),
        )
    }
}

#[cfg(feature = "outbound")]
impl<S, T, U> Ss2022Connector<S, T, U> {
    fn build(
        server: S,
        method: CipherMethod,
        password: &str,
        tcp_carrier: T,
        udp_carrier: U,
    ) -> Result<Self> {
        let keys = KeyChain::parse(method, password)?;
        Ok(Self {
            inner: Arc::new(Ss2022Inner {
                server,
                method,
                keys,
                tcp_carrier,
                udp_carrier,
            }),
        })
    }
}

#[cfg(feature = "outbound")]
impl<S, T, U> Ss2022Connector<S, Transport<T>, U>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: Send + Sync + 'static,
{
    fn dial_tcp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        socks5_addr::encoded_len(&target)
            .map_err(|err| CoreError::InvalidTarget(err.to_string()))?;
        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        Ok(TcpConn::lazy(meta, move |dial_ctx, conn_ctx| {
            Box::pin(async move {
                let mut carrier_conn = inner
                    .tcp_carrier
                    .0
                    .dial_tcp(&conn_ctx, &inner.server)
                    .await?;
                carrier_conn.establish_with(&dial_ctx, &conn_ctx).await?;
                let carrier_stream = carrier_conn.into_datapath(&conn_ctx).await?;
                let ss_stream = with_handshake_timeout(&dial_ctx, HANDSHAKE_TIMEOUT, async {
                    Ss2022TcpStream::connect_client(
                        carrier_stream,
                        inner.method,
                        &inner.keys,
                        &target,
                    )
                    .await
                    .map_err(|err| plumbd_proto::ProtoError::Core(CoreError::from(err)))
                })
                .await
                .map_err(CoreError::from)?;
                Ok((Box::pin(ss_stream) as BoxStream, remote_addr))
            })
        }))
    }
}

#[cfg(feature = "outbound")]
impl<S, T, U> Ss2022Connector<S, T, Transport<U>>
where
    S: Send + Sync + 'static,
    T: Send + Sync + 'static,
    U: UdpDialer<S> + 'static,
{
    fn dial_udp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<UdpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        socks5_addr::encoded_len(&target)
            .map_err(|err| CoreError::InvalidTarget(err.to_string()))?;
        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        Ok(UdpConn::lazy(meta, move |dial_ctx, conn_ctx| {
            Box::pin(async move {
                let (flow_ctx, flow_cancel) = conn_ctx.child();
                let tracking = flow_ctx.track().map_err(CoreError::Cancelled)?;
                let dial_link = dial_ctx.after_cancel({
                    let cancel = flow_cancel.clone();
                    move |cause| cancel.cancel_with(cause)
                });
                let carrier_flow = inner
                    .udp_carrier
                    .0
                    .dial_udp(&flow_ctx, &inner.server)
                    .await?
                    .into_datapath(&flow_ctx)
                    .await?;
                drop(dial_link);
                let (carrier_tx, mut carrier_rx) = carrier_flow.split();

                let (app_flow, driver_flow) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (app_tx, mut app_rx) = driver_flow.split();

                let client_session_id: u64 = rand::rng().random();
                let session_key = inner.keys.session_key().clone();
                let method = inner.method;
                let task_cancel = flow_cancel.clone();

                flow_ctx
                    .spawn(async move {
                        // Cancel `flow_ctx` on driver exit (for example when a chained
                        // carrier closes) so `app_flow` closes both queues and releases
                        // its internal tracking guard immediately.
                        let _cancel_on_exit = task_cancel.cancel_on_drop(CancelCause::Cancelled);
                        let up = async {
                            let mut packet_id: u64 = 1;
                            while let Some(payload) = app_rx.recv().await {
                                if packet_id >= PACKET_LIMIT {
                                    break;
                                }
                                let Ok(wire) = encode_client_udp_packet(
                                    method,
                                    &inner.keys,
                                    client_session_id,
                                    packet_id,
                                    &target,
                                    &payload,
                                ) else {
                                    continue;
                                };
                                packet_id = packet_id.saturating_add(1);
                                if carrier_tx.send(wire).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async {
                            let mut windows = ServerWindows::new();
                            while let Some(wire) = carrier_rx.recv().await {
                                let Ok(decoded) =
                                    decode_server_udp_packet(method, &session_key, &wire)
                                else {
                                    continue;
                                };
                                if decoded.client_session_id != client_session_id {
                                    continue;
                                }
                                if !windows
                                    .check_and_record(decoded.server_session_id, decoded.packet_id)
                                {
                                    continue;
                                }
                                if app_tx.send(decoded.payload).await.is_err() {
                                    break;
                                }
                            }
                        };
                        tokio::select! {
                            () = up => {}
                            () = down => {}
                        }
                    })
                    .map_err(CoreError::Cancelled)?;

                let cancel_on_drop = flow_cancel.cancel_on_drop(CancelCause::Cancelled);
                Ok((
                    app_flow.push_lifetime(&flow_ctx, tracking, cancel_on_drop, None),
                    remote_addr,
                ))
            })
        }))
    }
}

#[cfg(feature = "outbound")]
plumbd_core::impl_endpoint_dialers!(
    tcp for [S, T, U] Ss2022Connector<S, Transport<T>, U>
    where [S: Send + Sync + 'static, T: TcpDialer<S> + 'static, U: Send + Sync + 'static]
    via dial_tcp_endpoint
);

#[cfg(feature = "outbound")]
plumbd_core::impl_endpoint_dialers!(
    udp for [S, T, U] Ss2022Connector<S, T, Transport<U>>
    where [S: Send + Sync + 'static, T: Send + Sync + 'static, U: UdpDialer<S> + 'static]
    via dial_udp_endpoint
);

#[cfg(feature = "outbound")]
impl<S, T, U> AnyDialer for Ss2022Connector<S, Transport<T>, Transport<U>>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: UdpDialer<S> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

#[cfg(feature = "outbound")]
impl<S, T> AnyDialer for Ss2022Connector<S, Transport<T>, NoTransport>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}

#[cfg(feature = "outbound")]
impl<S, U> AnyDialer for Ss2022Connector<S, NoTransport, Transport<U>>
where
    S: Send + Sync + 'static,
    U: UdpDialer<S> + 'static,
{
    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

#[cfg(all(test, feature = "outbound"))]
mod outbound_tests {
    use super::*;
    use plumbd_core::BoxFuture;
    use std::net::SocketAddr;

    #[derive(Clone, Copy)]
    struct TypedOnlyCarrier;

    impl TcpDialer<SocketAddr> for TypedOnlyCarrier {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _target: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async { Err(CoreError::Closed) })
        }
    }

    impl UdpDialer<SocketAddr> for TypedOnlyCarrier {
        fn dial_udp<'a>(
            &'a self,
            _ctx: &'a Context,
            _target: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async { Err(CoreError::Closed) })
        }
    }

    #[test]
    fn ss2022_connector_erases_typed_only_carriers_to_any_dialer() {
        let server: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let psk = "AAAAAAAAAAAAAAAAAAAAAA==";
        let both =
            Ss2022Connector::new(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier).unwrap();
        let tcp_only =
            Ss2022Connector::tcp_only(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier)
                .unwrap();
        let udp_only =
            Ss2022Connector::udp_only(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier)
                .unwrap();

        let both_any: &dyn AnyDialer = &both;
        let tcp_any: &dyn AnyDialer = &tcp_only;
        let udp_any: &dyn AnyDialer = &udp_only;
        assert!(both_any.as_domain_tcp().is_some() && both_any.as_domain_udp().is_some());
        assert!(tcp_any.as_domain_tcp().is_some() && tcp_any.as_domain_udp().is_none());
        assert!(udp_any.as_domain_tcp().is_none() && udp_any.as_domain_udp().is_some());
    }

    #[tokio::test]
    async fn ss2022_connector_rejects_oversized_domain_target_immediately() {
        let server: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let psk = "AAAAAAAAAAAAAAAAAAAAAA==";
        let conn =
            Ss2022Connector::new(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier).unwrap();
        let (root, _cancel) = Context::root();
        let oversized = DomainEndpoint::new("a".repeat(256), 443);
        assert!(matches!(
            conn.dial_tcp(&root, &oversized).await,
            Err(CoreError::InvalidTarget(_))
        ));
        assert!(matches!(
            conn.dial_udp(&root, &oversized).await,
            Err(CoreError::InvalidTarget(_))
        ));
    }
}
