//! SIP022/SIP023 TCP stream cipher implementing `AsyncRead`, `AsyncWrite`,
//! and `ProxyStream`.

use crate::{
    AEAD_TAG_LEN, CipherMethod, MAX_PADDING_LEN, ProtoError, RawKey, Result,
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

enum Expecting {
    /// Reading `[AEAD(payload_len: u16 BE)]` (18 bytes).
    ChunkLen,
    /// Reading `[AEAD(payload)]` (`len + 16` bytes).
    Payload(usize),
}

enum ReadState {
    /// Client waiting for `resp_salt || AEAD(server_fixed_header)`.
    #[cfg(feature = "outbound")]
    ClientRespHeader {
        method: CipherMethod,
        session_key: RawKey,
        expected_request_salt: [u8; 32],
        salt_len: usize,
    },
    Active {
        aead: Box<StreamAead>,
        nonce: CounterNonce,
        expecting: Expecting,
    },
    /// Clean EOF reached at a chunk boundary.
    Eof,
    /// Authentication or framing failure latched permanently.
    Failed,
}

enum WriteState {
    #[cfg(feature = "inbound")]
    ServerPending {
        method: CipherMethod,
        session_key: RawKey,
        request_salt: [u8; 32],
        salt_len: usize,
    },
    Active {
        aead: Box<StreamAead>,
        nonce: CounterNonce,
    },
}

fn auth_failed_io() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, ProtoError::AuthFailed)
}

/// Authenticated SIP022/SIP023 bidirectional TCP stream.
pub(crate) struct Ss2022TcpStream {
    inner: BoxStream,
    read_state: ReadState,
    read_wire: Vec<u8>,
    read_plain: Vec<u8>,
    read_plain_pos: usize,
    write_state: WriteState,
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
            .map_err(|_| ProtoError::Protocol("variable header exceeds u16::MAX".into()))?;

        // Assemble salt || optional EIH blocks || fixed_hdr (nonce 0) || var_hdr (nonce 1).
        let all = keys.all_keys();
        let eih_layers = all.len() - 1;
        let mut wire = Vec::with_capacity(
            key_len
                + eih_layers * 16
                + CLIENT_FIXED_HDR_PLAIN_LEN
                + AEAD_TAG_LEN
                + var_plain.len()
                + AEAD_TAG_LEN,
        );
        wire.extend_from_slice(&salt[..key_len]);
        for i in 0..eih_layers {
            let id_subkey = derive_identity_subkey(method, &all[i], &salt[..key_len]);
            let next_hash = user_key_hash(&all[i + 1]);
            let block = aes_ecb_encrypt_block(method, &id_subkey, next_hash)?;
            wire.extend_from_slice(&block);
        }

        let mut fixed_plain = [0u8; CLIENT_FIXED_HDR_PLAIN_LEN];
        fixed_plain[0] = HEADER_TYPE_CLIENT_STREAM;
        fixed_plain[1..9].copy_from_slice(&unix_timestamp_secs().to_be_bytes());
        fixed_plain[9..11].copy_from_slice(&var_len.to_be_bytes());
        let n0 = write_nonce.next()?;
        write_aead.seal_into(&n0, &fixed_plain, &mut wire)?;

        let n1 = write_nonce.next()?;
        write_aead.seal_into(&n1, &var_plain, &mut wire)?;

        inner.write_all(&wire).await?;
        inner.flush().await?;

        Ok(Self {
            inner,
            read_state: ReadState::ClientRespHeader {
                method,
                session_key,
                expected_request_salt: salt,
                salt_len: key_len,
            },
            read_wire: Vec::with_capacity(key_len + 1 + 8 + key_len + 2 + AEAD_TAG_LEN),
            read_plain: Vec::new(),
            read_plain_pos: 0,
            write_state: WriteState::Active {
                aead: Box::new(write_aead),
                nonce: write_nonce,
            },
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
        let mut head = [0u8; 32 + 16 + CLIENT_FIXED_HDR_PLAIN_LEN + AEAD_TAG_LEN];
        let head = &mut head[..initial_len];
        inner.read_exact(head).await?;

        let mut request_salt = [0u8; 32];
        request_salt[..key_len].copy_from_slice(&head[..key_len]);
        let salt_slice = &request_salt[..key_len];

        // Resolve session key (single-user PSK or multi-user EIH lookup).
        let session_key = if users.is_multi_user() {
            let id_subkey = derive_identity_subkey(method, outer_psk, salt_slice);
            let mut eih_block = [0u8; 16];
            eih_block.copy_from_slice(&head[key_len..key_len + 16]);
            let user_hash = aes_ecb_decrypt_block(method, &id_subkey, eih_block)?;
            users
                .lookup_by_hash(&user_hash)
                .ok_or(ProtoError::AuthFailed)?
                .clone()
        } else {
            outer_psk.clone()
        };

        let subkey = derive_session_subkey(method, &session_key, salt_slice);
        let read_aead = StreamAead::new(method, &subkey)?;
        let mut read_nonce = CounterNonce::new();

        let n0 = read_nonce.next()?;
        let fixed_buf = read_aead.open_in_place(&n0, &mut head[key_len + eih_len..])?;

        if fixed_buf.len() != CLIENT_FIXED_HDR_PLAIN_LEN
            || fixed_buf[0] != HEADER_TYPE_CLIENT_STREAM
        {
            return Err(ProtoError::AuthFailed);
        }
        let ts = u64::from_be_bytes(
            fixed_buf[1..9]
                .try_into()
                .map_err(|_| ProtoError::AuthFailed)?,
        );
        validate_timestamp(ts)?;
        if !salt_filter.check_and_insert(salt_slice) {
            return Err(ProtoError::AuthFailed);
        }

        let var_len = usize::from(u16::from_be_bytes([fixed_buf[9], fixed_buf[10]]));
        if var_len < 7 {
            return Err(ProtoError::Protocol(
                "variable header too short for target address".into(),
            ));
        }

        let mut var_buf = vec![0u8; var_len + AEAD_TAG_LEN];
        inner.read_exact(&mut var_buf).await?;
        let n1 = read_nonce.next()?;
        read_aead.open_vec_in_place(&n1, &mut var_buf)?;

        let (destination, addr_len) = socks5_addr::decode(&var_buf)?;
        if var_buf.len() < addr_len + 2 {
            return Err(ProtoError::Protocol(
                "truncated Shadowsocks 2022 padding length".into(),
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes([
            var_buf[addr_len],
            var_buf[addr_len + 1],
        ]));
        if pad_len > MAX_PADDING_LEN || var_buf.len() < addr_len + 2 + pad_len {
            return Err(ProtoError::Protocol(
                "invalid Shadowsocks 2022 request padding".into(),
            ));
        }
        let initial_payload = var_buf[addr_len + 2 + pad_len..].to_vec();
        if initial_payload.is_empty() && pad_len == 0 {
            return Err(ProtoError::Protocol(
                "Shadowsocks 2022 request without payload requires non-zero padding".into(),
            ));
        }

        Ok(ServerHandshakeResult {
            destination,
            stream: Self {
                inner,
                read_state: ReadState::Active {
                    aead: Box::new(read_aead),
                    nonce: read_nonce,
                    expecting: Expecting::ChunkLen,
                },
                read_wire: Vec::with_capacity(2 + AEAD_TAG_LEN),
                read_plain: initial_payload,
                read_plain_pos: 0,
                write_state: WriteState::ServerPending {
                    method,
                    session_key,
                    request_salt,
                    salt_len: key_len,
                },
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
        self.write_wire.clear();
        self.write_wire_pos = 0;

        match &mut self.write_state {
            #[cfg(feature = "inbound")]
            WriteState::ServerPending {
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
                let mut nonce = CounterNonce::new();

                // Server fixed response header (nonce 0): type=1 || ts || request_salt || first_chunk_len.
                let mut hdr_plain = [0u8; 1 + 8 + 32 + 2];
                let hdr_len = 1 + 8 + salt_len + 2;
                hdr_plain[0] = HEADER_TYPE_SERVER_STREAM;
                hdr_plain[1..9].copy_from_slice(&unix_timestamp_secs().to_be_bytes());
                hdr_plain[9..9 + salt_len].copy_from_slice(&request_salt[..salt_len]);
                hdr_plain[9 + salt_len..hdr_len]
                    .copy_from_slice(&(data.len() as u16).to_be_bytes());

                self.write_wire
                    .reserve(salt_len + hdr_len + AEAD_TAG_LEN + data.len() + AEAD_TAG_LEN);
                self.write_wire.extend_from_slice(&resp_salt[..salt_len]);
                let n0 = nonce.next()?;
                aead.seal_into(&n0, &hdr_plain[..hdr_len], &mut self.write_wire)?;

                let n1 = nonce.next()?;
                aead.seal_into(&n1, data, &mut self.write_wire)?;

                self.write_state = WriteState::Active {
                    aead: Box::new(aead),
                    nonce,
                };
                Ok(())
            }
            WriteState::Active { aead, nonce } => {
                self.write_wire
                    .reserve(2 + AEAD_TAG_LEN + data.len() + AEAD_TAG_LEN);
                let nl = nonce.next()?;
                aead.seal_into(
                    &nl,
                    &(data.len() as u16).to_be_bytes(),
                    &mut self.write_wire,
                )?;
                let np = nonce.next()?;
                aead.seal_into(&np, data, &mut self.write_wire)?;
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
                    self.read_state = ReadState::Failed;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if allow_clean_eof_at_zero && self.read_wire.is_empty() {
                            self.read_state = ReadState::Eof;
                            return Poll::Ready(Ok(false));
                        }
                        self.read_state = ReadState::Failed;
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

            let target = match &self.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Failed => return Poll::Ready(Err(auth_failed_io())),
                #[cfg(feature = "outbound")]
                ReadState::ClientRespHeader { salt_len, .. } => {
                    (*salt_len + 1 + 8 + *salt_len + 2 + AEAD_TAG_LEN, true)
                }
                ReadState::Active {
                    expecting: Expecting::ChunkLen,
                    ..
                } => (2 + AEAD_TAG_LEN, true),
                ReadState::Active {
                    expecting: Expecting::Payload(payload_len),
                    ..
                } => (*payload_len + AEAD_TAG_LEN, false),
            };

            match self.as_mut().poll_fill_wire(cx, target.0, target.1) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(true)) => {}
            }

            let this = self.as_mut().get_mut();
            match &mut this.read_state {
                #[cfg(feature = "outbound")]
                ReadState::ClientRespHeader { .. } => {
                    let ReadState::ClientRespHeader {
                        method,
                        session_key,
                        expected_request_salt,
                        salt_len,
                    } = std::mem::replace(&mut this.read_state, ReadState::Failed)
                    else {
                        unreachable!()
                    };
                    let subkey =
                        derive_session_subkey(method, &session_key, &this.read_wire[..salt_len]);
                    let aead = match StreamAead::new(method, &subkey) {
                        Ok(a) => a,
                        Err(err) => return Poll::Ready(Err(io::Error::other(err))),
                    };
                    let mut nonce = CounterNonce::new();
                    let n0 = match nonce.next() {
                        Ok(n) => n,
                        Err(err) => return Poll::Ready(Err(io::Error::other(err))),
                    };
                    let hdr = match aead.open_in_place(&n0, &mut this.read_wire[salt_len..]) {
                        Ok(hdr) => hdr,
                        Err(_) => return Poll::Ready(Err(auth_failed_io())),
                    };
                    let valid = hdr.len() == 1 + 8 + salt_len + 2
                        && hdr[0] == HEADER_TYPE_SERVER_STREAM
                        && hdr[1..9]
                            .try_into()
                            .ok()
                            .is_some_and(|b| validate_timestamp(u64::from_be_bytes(b)).is_ok())
                        && bool::from(
                            hdr[9..9 + salt_len].ct_eq(&expected_request_salt[..salt_len]),
                        );
                    if !valid {
                        return Poll::Ready(Err(auth_failed_io()));
                    }
                    let first_len =
                        usize::from(u16::from_be_bytes([hdr[9 + salt_len], hdr[10 + salt_len]]));
                    this.read_wire.clear();
                    this.read_state = ReadState::Active {
                        aead: Box::new(aead),
                        nonce,
                        expecting: if first_len == 0 {
                            Expecting::ChunkLen
                        } else {
                            Expecting::Payload(first_len)
                        },
                    };
                }
                ReadState::Active {
                    aead,
                    nonce,
                    expecting: expecting @ Expecting::ChunkLen,
                } => {
                    let n = match nonce.next() {
                        Ok(n) => n,
                        Err(err) => {
                            this.read_state = ReadState::Failed;
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                    };
                    let Ok(plain) = aead.open_in_place(&n, &mut this.read_wire) else {
                        this.read_state = ReadState::Failed;
                        return Poll::Ready(Err(auth_failed_io()));
                    };
                    if plain.len() != 2 {
                        this.read_state = ReadState::Failed;
                        return Poll::Ready(Err(auth_failed_io()));
                    }
                    let payload_len = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
                    this.read_wire.clear();
                    *expecting = if payload_len == 0 {
                        Expecting::ChunkLen
                    } else {
                        Expecting::Payload(payload_len)
                    };
                }
                ReadState::Active {
                    aead,
                    nonce,
                    expecting: expecting @ Expecting::Payload(_),
                } => {
                    let n = match nonce.next() {
                        Ok(n) => n,
                        Err(err) => {
                            this.read_state = ReadState::Failed;
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                    };
                    if aead.open_vec_in_place(&n, &mut this.read_wire).is_err() {
                        this.read_state = ReadState::Failed;
                        return Poll::Ready(Err(auth_failed_io()));
                    }
                    std::mem::swap(&mut this.read_plain, &mut this.read_wire);
                    this.read_wire.clear();
                    this.read_plain_pos = 0;
                    *expecting = Expecting::ChunkLen;
                }
                ReadState::Eof | ReadState::Failed => unreachable!(),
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
