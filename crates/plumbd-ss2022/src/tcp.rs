//! Clean-room SIP022/SIP023 TCP stream cipher implementing `AsyncRead`,
//! `AsyncWrite`, and `ProxyStream` with zero partial-write corruption.

use crate::{
    AEAD_TAG_LEN, CipherMethod, MAX_PADDING_LEN, RawKey, Result, Ss2022Error,
    crypto::{
        CounterNonce, StreamAead, derive_identity_subkey, derive_session_subkey,
        unix_timestamp_secs, validate_timestamp,
    },
};
#[cfg(feature = "outbound")]
use crate::{
    KeyChain,
    crypto::{aes_ecb_encrypt_block, user_key_hash},
};
use plumbd_core::{BoxStream, Endpoint, ProxyStream};
use plumbd_proto::socks5_addr;
use rand::RngExt;
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
#[cfg(feature = "outbound")]
use subtle::ConstantTimeEq;
#[cfg(feature = "inbound")]
use tokio::io::AsyncReadExt;
#[cfg(feature = "outbound")]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const HEADER_TYPE_CLIENT_STREAM: u8 = 0;
const HEADER_TYPE_SERVER_STREAM: u8 = 1;
const CLIENT_FIXED_HDR_PLAIN_LEN: usize = 1 + 8 + 2; // type + ts + var_len
const MAX_TCP_CHUNK: usize = 16 * 1024;

#[cfg(feature = "inbound")]
pub(crate) struct ServerHandshakeResult {
    pub(crate) destination: Endpoint,
    pub(crate) stream: Ss2022TcpStream,
}

enum ReadPhase {
    /// Client waiting for `resp_salt || AEAD(server_fixed_header)`.
    #[cfg(feature = "outbound")]
    ClientRespHeader {
        method: CipherMethod,
        session_key: RawKey,
        expected_request_salt: [u8; 32],
        salt_len: usize,
    },
    /// Reading `[AEAD(payload_len: u16 BE)]` (18 bytes).
    ChunkLen,
    /// Reading `[AEAD(payload)]` (`len + 16` bytes).
    Payload(usize),
    /// Clean EOF reached at a chunk boundary.
    Eof,
    /// Authentication or framing failure latched permanently.
    Failed,
}

enum WriteHeaderState {
    Sent,
    #[cfg(feature = "inbound")]
    ServerPending {
        method: CipherMethod,
        session_key: RawKey,
        request_salt: [u8; 32],
        salt_len: usize,
    },
}

/// Authenticated SIP022/SIP023 bidirectional TCP stream.
pub(crate) struct Ss2022TcpStream {
    inner: BoxStream,
    // Read side
    read_phase: ReadPhase,
    read_aead: Option<StreamAead>,
    read_nonce: CounterNonce,
    read_wire: Vec<u8>,
    read_plain: Vec<u8>,
    read_plain_pos: usize,
    // Write side
    write_header: WriteHeaderState,
    write_aead: Option<StreamAead>,
    write_nonce: CounterNonce,
    write_wire: Vec<u8>,
    write_wire_pos: usize,
}

impl Ss2022TcpStream {
    /// Perform the SIP022/SIP023 client TCP request header write and return an
    /// active encrypted stream.
    #[cfg(feature = "outbound")]
    pub(crate) async fn connect_client(
        mut inner: BoxStream,
        method: CipherMethod,
        keys: &KeyChain,
        target: &Endpoint,
    ) -> Result<Self> {
        let key_len = method.key_len();
        let mut salt = [0u8; 32];
        rand::rng().fill(&mut salt[..key_len]);

        let session_key = keys.session_key().clone();
        let subkey = derive_session_subkey(method, &session_key, &salt[..key_len]);
        let write_aead = StreamAead::new(method, &subkey)?;
        let mut write_nonce = CounterNonce::new();

        // Encode variable-length header: SOCKS5 addr || padding_len (1..=900) || random padding.
        let mut var_plain = Vec::with_capacity(64 + 128);
        socks5_addr::encode(target, &mut var_plain)?;
        let pad_len: usize = rand::rng().random_range(1..=MAX_PADDING_LEN);
        var_plain.extend_from_slice(&(pad_len as u16).to_be_bytes());
        let pad_start = var_plain.len();
        var_plain.resize(pad_start + pad_len, 0);
        rand::rng().fill(&mut var_plain[pad_start..]);

        let var_len = u16::try_from(var_plain.len())
            .map_err(|_| Ss2022Error::Protocol("variable header exceeds u16::MAX".into()))?;

        // Fixed-length header (nonce 0).
        let mut fixed_buf = Vec::with_capacity(CLIENT_FIXED_HDR_PLAIN_LEN + AEAD_TAG_LEN);
        fixed_buf.push(HEADER_TYPE_CLIENT_STREAM);
        fixed_buf.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        fixed_buf.extend_from_slice(&var_len.to_be_bytes());
        let n0 = write_nonce.next()?;
        write_aead.seal_in_place(&n0, &mut fixed_buf)?;

        // Variable-length header (nonce 1).
        var_plain.reserve(AEAD_TAG_LEN);
        let n1 = write_nonce.next()?;
        write_aead.seal_in_place(&n1, &mut var_plain)?;

        // Assemble salt || optional EIH blocks || fixed_hdr || var_hdr into one write.
        let all = keys.all_keys();
        let eih_layers = all.len() - 1;
        let mut wire =
            Vec::with_capacity(key_len + eih_layers * 16 + fixed_buf.len() + var_plain.len());
        wire.extend_from_slice(&salt[..key_len]);
        for i in 0..eih_layers {
            let id_subkey = derive_identity_subkey(method, &all[i], &salt[..key_len]);
            let next_hash = user_key_hash(&all[i + 1]);
            let block = aes_ecb_encrypt_block(method, &id_subkey, next_hash)?;
            wire.extend_from_slice(&block);
        }
        wire.extend_from_slice(&fixed_buf);
        wire.extend_from_slice(&var_plain);

        inner.write_all(&wire).await?;
        inner.flush().await?;

        Ok(Self {
            inner,
            read_phase: ReadPhase::ClientRespHeader {
                method,
                session_key,
                expected_request_salt: salt,
                salt_len: key_len,
            },
            read_aead: None,
            read_nonce: CounterNonce::new(),
            read_wire: Vec::with_capacity(key_len + 1 + 8 + key_len + 2 + AEAD_TAG_LEN),
            read_plain: Vec::new(),
            read_plain_pos: 0,
            write_header: WriteHeaderState::Sent,
            write_aead: Some(write_aead),
            write_nonce,
            write_wire: Vec::new(),
            write_wire_pos: 0,
        })
    }

    /// Authenticate an incoming SIP022/SIP023 TCP request on the server side.
    #[cfg(feature = "inbound")]
    pub(crate) async fn accept_server(
        mut inner: BoxStream,
        method: CipherMethod,
        outer_psk: &RawKey,
        users: &crate::server::UserDirectory,
        salt_filter: &crate::window::salt::SaltFilter,
    ) -> Result<ServerHandshakeResult> {
        use crate::crypto::aes_ecb_decrypt_block;

        let key_len = method.key_len();
        let eih_len = if users.is_multi_user() { 16 } else { 0 };
        let fixed_wire_len = CLIENT_FIXED_HDR_PLAIN_LEN + AEAD_TAG_LEN;
        let initial_len = key_len + eih_len + fixed_wire_len;

        // Read salt + optional EIH + fixed header together to avoid length-oracle partial reads.
        let mut head = vec![0u8; initial_len];
        inner.read_exact(&mut head).await?;

        let salt_slice = &head[..key_len];
        let mut request_salt = [0u8; 32];
        request_salt[..key_len].copy_from_slice(salt_slice);

        // Resolve session key (single-user PSK or multi-user EIH lookup).
        let session_key = if users.is_multi_user() {
            let id_subkey = derive_identity_subkey(method, outer_psk, salt_slice);
            let mut eih_block = [0u8; 16];
            eih_block.copy_from_slice(&head[key_len..key_len + 16]);
            let user_hash = aes_ecb_decrypt_block(method, &id_subkey, eih_block)?;
            users
                .lookup_by_hash(&user_hash)
                .ok_or(Ss2022Error::AuthFailed)?
                .clone()
        } else {
            outer_psk.clone()
        };

        let subkey = derive_session_subkey(method, &session_key, salt_slice);
        let read_aead = StreamAead::new(method, &subkey)?;
        let mut read_nonce = CounterNonce::new();

        let mut fixed_buf = head[key_len + eih_len..].to_vec();
        let n0 = read_nonce.next()?;
        read_aead.open_in_place(&n0, &mut fixed_buf)?;

        if fixed_buf.len() != CLIENT_FIXED_HDR_PLAIN_LEN
            || fixed_buf[0] != HEADER_TYPE_CLIENT_STREAM
        {
            return Err(Ss2022Error::AuthFailed);
        }
        let ts = u64::from_be_bytes(
            fixed_buf[1..9]
                .try_into()
                .map_err(|_| Ss2022Error::AuthFailed)?,
        );
        validate_timestamp(ts)?;
        if !salt_filter.check_and_insert(salt_slice) {
            return Err(Ss2022Error::AuthFailed);
        }

        let var_len = usize::from(u16::from_be_bytes([fixed_buf[9], fixed_buf[10]]));
        if var_len < 7 {
            return Err(Ss2022Error::Protocol(
                "variable header too short for target address".into(),
            ));
        }

        let mut var_buf = vec![0u8; var_len + AEAD_TAG_LEN];
        inner.read_exact(&mut var_buf).await?;
        let n1 = read_nonce.next()?;
        read_aead.open_in_place(&n1, &mut var_buf)?;

        let (destination, addr_len) = socks5_addr::decode(&var_buf)?;
        if var_buf.len() < addr_len + 2 {
            return Err(Ss2022Error::Protocol(
                "truncated Shadowsocks 2022 padding length".into(),
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes([
            var_buf[addr_len],
            var_buf[addr_len + 1],
        ]));
        if pad_len > MAX_PADDING_LEN || var_buf.len() < addr_len + 2 + pad_len {
            return Err(Ss2022Error::Protocol(
                "invalid Shadowsocks 2022 request padding".into(),
            ));
        }
        let initial_payload = var_buf[addr_len + 2 + pad_len..].to_vec();
        if initial_payload.is_empty() && pad_len == 0 {
            return Err(Ss2022Error::Protocol(
                "Shadowsocks 2022 request without payload requires non-zero padding".into(),
            ));
        }

        Ok(ServerHandshakeResult {
            destination,
            stream: Self {
                inner,
                read_phase: ReadPhase::ChunkLen,
                read_aead: Some(read_aead),
                read_nonce,
                read_wire: Vec::with_capacity(2 + AEAD_TAG_LEN),
                read_plain: initial_payload,
                read_plain_pos: 0,
                write_header: WriteHeaderState::ServerPending {
                    method,
                    session_key,
                    request_salt,
                    salt_len: key_len,
                },
                write_aead: None,
                write_nonce: CounterNonce::new(),
                write_wire: Vec::new(),
                write_wire_pos: 0,
            },
        })
    }

    fn flush_write_wire(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_wire_pos < this.write_wire.len() {
            let pos = this.write_wire_pos;
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_wire[pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying Shadowsocks 2022 stream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_wire_pos += n;
                }
            }
        }
        this.write_wire.clear();
        this.write_wire_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn encrypt_chunk(&mut self, data: &[u8]) -> Result<()> {
        debug_assert!(!data.is_empty() && data.len() <= u16::MAX as usize);
        match &self.write_header {
            #[cfg(feature = "inbound")]
            WriteHeaderState::ServerPending {
                method,
                session_key,
                request_salt,
                salt_len,
            } => {
                let method = *method;
                let salt_len = *salt_len;
                let mut resp_salt = [0u8; 32];
                rand::rng().fill(&mut resp_salt[..salt_len]);
                let subkey = derive_session_subkey(method, session_key, &resp_salt[..salt_len]);
                let aead = StreamAead::new(method, &subkey)?;

                // Server fixed response header (nonce 0): type=1 || ts || request_salt || first_chunk_len.
                let mut hdr = Vec::with_capacity(1 + 8 + salt_len + 2 + AEAD_TAG_LEN);
                hdr.push(HEADER_TYPE_SERVER_STREAM);
                hdr.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
                hdr.extend_from_slice(&request_salt[..salt_len]);
                hdr.extend_from_slice(&(data.len() as u16).to_be_bytes());
                let n0 = self.write_nonce.next()?;
                aead.seal_in_place(&n0, &mut hdr)?;

                // First payload chunk (nonce 1).
                let mut chunk = Vec::with_capacity(data.len() + AEAD_TAG_LEN);
                chunk.extend_from_slice(data);
                let n1 = self.write_nonce.next()?;
                aead.seal_in_place(&n1, &mut chunk)?;

                self.write_wire.clear();
                self.write_wire_pos = 0;
                self.write_wire.reserve(salt_len + hdr.len() + chunk.len());
                self.write_wire.extend_from_slice(&resp_salt[..salt_len]);
                self.write_wire.extend_from_slice(&hdr);
                self.write_wire.extend_from_slice(&chunk);

                self.write_aead = Some(aead);
                self.write_header = WriteHeaderState::Sent;
                Ok(())
            }
            WriteHeaderState::Sent => {
                let Some(aead) = self.write_aead.as_ref() else {
                    return Err(Ss2022Error::Protocol("missing write AEAD state".into()));
                };
                let mut len_buf = Vec::with_capacity(2 + AEAD_TAG_LEN);
                len_buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
                let nl = self.write_nonce.next()?;
                aead.seal_in_place(&nl, &mut len_buf)?;

                let mut payload_buf = Vec::with_capacity(data.len() + AEAD_TAG_LEN);
                payload_buf.extend_from_slice(data);
                let np = self.write_nonce.next()?;
                aead.seal_in_place(&np, &mut payload_buf)?;

                self.write_wire.clear();
                self.write_wire_pos = 0;
                self.write_wire.reserve(len_buf.len() + payload_buf.len());
                self.write_wire.extend_from_slice(&len_buf);
                self.write_wire.extend_from_slice(&payload_buf);
                Ok(())
            }
        }
    }

    fn poll_fill_wire(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        target_len: usize,
        allow_clean_eof_at_zero: bool,
    ) -> Poll<io::Result<bool>> {
        while self.read_wire.len() < target_len {
            let need = target_len - self.read_wire.len();
            let mut scratch = [0u8; 4096];
            let cap = need.min(scratch.len());
            let mut rbuf = ReadBuf::new(&mut scratch[..cap]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    self.read_phase = ReadPhase::Failed;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if allow_clean_eof_at_zero && self.read_wire.is_empty() {
                            self.read_phase = ReadPhase::Eof;
                            return Poll::Ready(Ok(false));
                        }
                        self.read_phase = ReadPhase::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated Shadowsocks 2022 TCP frame",
                        )));
                    }
                    self.read_wire.extend_from_slice(filled);
                }
            }
        }
        Poll::Ready(Ok(true))
    }
}

impl AsyncRead for Ss2022TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_plain_pos < self.read_plain.len() {
                let avail = &self.read_plain[self.read_plain_pos..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                self.read_plain_pos += to_copy;
                if self.read_plain_pos == self.read_plain.len() {
                    self.read_plain.clear();
                    self.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match &self.read_phase {
                ReadPhase::Eof => return Poll::Ready(Ok(())),
                ReadPhase::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Shadowsocks 2022 stream authentication failed",
                    )));
                }
                #[cfg(feature = "outbound")]
                ReadPhase::ClientRespHeader { salt_len, .. } => {
                    let salt_len = *salt_len;
                    let target_len = salt_len + 1 + 8 + salt_len + 2 + AEAD_TAG_LEN;
                    match self.as_mut().poll_fill_wire(cx, target_len, true) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let ReadPhase::ClientRespHeader {
                        method,
                        session_key,
                        expected_request_salt,
                        salt_len,
                    } = std::mem::replace(&mut self.read_phase, ReadPhase::Failed)
                    else {
                        unreachable!()
                    };
                    let resp_salt = &self.read_wire[..salt_len];
                    let subkey = derive_session_subkey(method, &session_key, resp_salt);
                    let aead = match StreamAead::new(method, &subkey) {
                        Ok(a) => a,
                        Err(err) => return Poll::Ready(Err(io::Error::other(err))),
                    };
                    let mut hdr = self.read_wire[salt_len..].to_vec();
                    self.read_wire.clear();

                    let n0 = match self.read_nonce.next() {
                        Ok(n) => n,
                        Err(err) => return Poll::Ready(Err(io::Error::other(err))),
                    };
                    if aead.open_in_place(&n0, &mut hdr).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            Ss2022Error::AuthFailed,
                        )));
                    }
                    if hdr.len() != 1 + 8 + salt_len + 2 || hdr[0] != HEADER_TYPE_SERVER_STREAM {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            Ss2022Error::AuthFailed,
                        )));
                    }
                    let Ok(ts_bytes) = hdr[1..9].try_into() else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            Ss2022Error::AuthFailed,
                        )));
                    };
                    let ts = u64::from_be_bytes(ts_bytes);
                    if validate_timestamp(ts).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            Ss2022Error::AuthFailed,
                        )));
                    }
                    let echoed_salt = &hdr[9..9 + salt_len];
                    if !bool::from(echoed_salt.ct_eq(&expected_request_salt[..salt_len])) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            Ss2022Error::AuthFailed,
                        )));
                    }
                    let first_len =
                        usize::from(u16::from_be_bytes([hdr[9 + salt_len], hdr[10 + salt_len]]));
                    self.read_aead = Some(aead);
                    self.read_phase = if first_len == 0 {
                        ReadPhase::ChunkLen
                    } else {
                        ReadPhase::Payload(first_len)
                    };
                }
                ReadPhase::ChunkLen => {
                    let target_len = 2 + AEAD_TAG_LEN;
                    match self.as_mut().poll_fill_wire(cx, target_len, true) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let mut len_buf = std::mem::take(&mut self.read_wire);
                    let n = match self.read_nonce.next() {
                        Ok(n) => n,
                        Err(err) => {
                            self.read_phase = ReadPhase::Failed;
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                    };
                    let Some(aead) = self.read_aead.as_ref() else {
                        self.read_phase = ReadPhase::Failed;
                        return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                    };
                    if aead.open_in_place(&n, &mut len_buf).is_err() || len_buf.len() != 2 {
                        self.read_phase = ReadPhase::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            Ss2022Error::AuthFailed,
                        )));
                    }
                    let payload_len = usize::from(u16::from_be_bytes([len_buf[0], len_buf[1]]));
                    self.read_phase = if payload_len == 0 {
                        ReadPhase::ChunkLen
                    } else {
                        ReadPhase::Payload(payload_len)
                    };
                }
                ReadPhase::Payload(payload_len) => {
                    let target_len = *payload_len + AEAD_TAG_LEN;
                    match self.as_mut().poll_fill_wire(cx, target_len, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let mut payload = std::mem::take(&mut self.read_wire);
                    let n = match self.read_nonce.next() {
                        Ok(n) => n,
                        Err(err) => {
                            self.read_phase = ReadPhase::Failed;
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                    };
                    let Some(aead) = self.read_aead.as_ref() else {
                        self.read_phase = ReadPhase::Failed;
                        return Poll::Ready(Err(io::Error::other("missing read AEAD")));
                    };
                    if aead.open_in_place(&n, &mut payload).is_err() {
                        self.read_phase = ReadPhase::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            Ss2022Error::AuthFailed,
                        )));
                    }
                    self.read_plain = payload;
                    self.read_plain_pos = 0;
                    self.read_phase = ReadPhase::ChunkLen;
                }
            }
        }
    }
}

impl AsyncWrite for Ss2022TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_wire_pos < self.write_wire.len() {
            match self.as_mut().flush_write_wire(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }

        let to_encrypt = buf.len().min(MAX_TCP_CHUNK);
        if let Err(err) = self.encrypt_chunk(&buf[..to_encrypt]) {
            return Poll::Ready(Err(io::Error::other(err)));
        }
        // Best-effort eager flush; any remainder is flushed on subsequent writes/flush/shutdown.
        if let Poll::Ready(Err(err)) = self.as_mut().flush_write_wire(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(to_encrypt))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().flush_write_wire(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().flush_write_wire(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyStream for Ss2022TcpStream {}
