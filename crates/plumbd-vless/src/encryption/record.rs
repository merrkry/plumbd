//! VLESS Encryption uses a binary BLAKE3 context and big-endian counters.
//! Only the record header is masked in random mode. The unmasked header is AAD.
use aes::cipher::{KeyIvInit, StreamCipher};
use bytes::{Buf, Bytes, BytesMut};
use plumbd_core::BoxStream;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::io;
use tc_digest::Digest;
use tokio_util::{
    codec::{Decoder, Encoder, Framed},
    io::{SinkWriter, StreamReader},
};
use zeroize::Zeroizing;

type Mask = ctr::Ctr128BE<aes::Aes256>;

fn key(context: &[u8], material: &[u8]) -> Zeroizing<[u8; 32]> {
    // blake3::derive_key takes a UTF-8 string. These contexts include raw
    // ML-KEM public keys and ciphertexts and must never be transcoded.
    let mut hash = tc_blake::Blake3Digest::with_derive_key(256, context);
    hash.update(material);
    let mut output = Zeroizing::new([0; 32]);
    hash.do_final(output.as_mut());
    output
}

pub(super) fn mask(material: &[u8], iv: &[u8; 16]) -> Mask {
    Mask::new((&*key(b"VLESS", material)).into(), iv.into())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid VLESS Encryption record",
    )
}

pub(super) struct Cipher {
    key: Box<LessSafeKey>,
    sequence: u128,
    mask: Option<Box<Mask>>,
}

impl Cipher {
    pub fn new(
        context: &[u8],
        material: &[u8],
        algorithm: &'static aead::Algorithm,
    ) -> io::Result<Self> {
        let key =
            UnboundKey::new(algorithm, key(context, material).as_ref()).map_err(|_| invalid())?;
        Ok(Self {
            key: Box::new(LessSafeKey::new(key)),
            sequence: 0,
            mask: None,
        })
    }

    pub fn mask_header(&mut self, material: &[u8], iv: &[u8; 16]) {
        self.mask = Some(Box::new(mask(material, iv)));
    }

    fn header(&mut self, header: &mut [u8]) {
        if let Some(mask) = &mut self.mask {
            mask.apply_keystream(header);
        }
    }

    fn next(&mut self) -> io::Result<Nonce> {
        self.sequence += 1;
        if self.sequence >= 1 << 96 {
            return Err(invalid());
        }
        Nonce::try_assume_unique_for_key(&self.sequence.to_be_bytes()[4..]).map_err(|_| invalid())
    }

    pub fn seal(&mut self, data: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let mut buf = data.to_vec();
        let nonce = self.next()?;
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| invalid())?;
        Ok(buf)
    }

    fn seal_into(&mut self, data: &[u8], aad: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        let nonce = self.next()?;
        let start = dst.len();
        dst.reserve(data.len() + 16);
        dst.extend_from_slice(data);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut dst[start..])
            .map_err(|_| invalid())?;
        dst.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub fn open<'a>(&mut self, data: &'a mut [u8], aad: &[u8]) -> io::Result<&'a mut [u8]> {
        let nonce = self.next()?;
        self.key
            .open_in_place(nonce, Aad::from(aad), data)
            .map_err(|_| invalid())
    }

    // The server's key exchange is the sole message with a fixed nonce.
    #[cfg(feature = "inbound")]
    pub fn seal_exchange(&self, buf: &mut Vec<u8>) -> io::Result<()> {
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key([255; 12]), Aad::empty(), buf)
            .map_err(|_| invalid())
    }
    #[cfg(feature = "outbound")]
    pub fn open_exchange<'a>(&self, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
        self.key
            .open_in_place(Nonce::assume_unique_for_key([255; 12]), Aad::empty(), buf)
            .map(|p| &*p)
            .map_err(|_| invalid())
    }
}

enum Stage {
    Header,
    Body { header: [u8; 5], len: usize },
}

enum Receive {
    Ready {
        cipher: Cipher,
        stage: Stage,
    },
    #[cfg(feature = "outbound")]
    AwaitRandom {
        key: Zeroizing<Vec<u8>>,
        masked: bool,
    },
}

#[cfg(feature = "outbound")]
pub(super) fn resume(
    io: BoxStream,
    send: Cipher,
    key: Zeroizing<Vec<u8>>,
    masked: bool,
    attempt: super::client::Attempt,
) -> BoxStream {
    stream(
        io,
        Records {
            send,
            recv: Receive::AwaitRandom { key, masked },
            attempt: Some(attempt),
        },
    )
}

struct Records {
    send: Cipher,
    recv: Receive,
    #[cfg(feature = "outbound")]
    attempt: Option<super::client::Attempt>,
}

pub(super) fn wrap(io: BoxStream, send: Cipher, recv: Cipher) -> BoxStream {
    stream(
        io,
        Records {
            send,
            recv: Receive::Ready {
                cipher: recv,
                stage: Stage::Header,
            },
            #[cfg(feature = "outbound")]
            attempt: None,
        },
    )
}

fn stream(io: BoxStream, records: Records) -> BoxStream {
    plumbd_core::box_stream(SinkWriter::new(StreamReader::new(Framed::new(io, records))))
}

impl Encoder<&[u8]> for Records {
    type Error = io::Error;
    fn encode(&mut self, data: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        for block in data.chunks(8192) {
            let [hi, lo] = ((block.len() + 16) as u16).to_be_bytes();
            let aad = [23, 3, 3, hi, lo];
            let mut masked_header = aad;
            self.send.header(&mut masked_header);
            dst.reserve(5 + block.len() + 16);
            dst.extend_from_slice(&masked_header);
            self.send.seal_into(block, &aad, dst)?;
        }
        Ok(())
    }
}

impl Decoder for Records {
    type Item = Bytes;
    type Error = io::Error;
    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<Bytes>> {
        // The resumed request must be writable before the server replies.
        let (cipher, stage) = loop {
            match &mut self.recv {
                #[cfg(feature = "outbound")]
                Receive::AwaitRandom { key, masked } => {
                    if src.len() < 16 {
                        return Ok(None);
                    }
                    let mut random = [0; 16];
                    src.copy_to_slice(&mut random);
                    let mut cipher = Cipher::new(&random, key, &aead::AES_256_GCM)?;
                    if *masked {
                        cipher.mask_header(key, &random);
                    }
                    self.recv = Receive::Ready {
                        cipher,
                        stage: Stage::Header,
                    };
                }
                Receive::Ready { cipher, stage } => break (cipher, stage),
            }
        };
        let (header, len) = loop {
            match *stage {
                Stage::Header => {
                    if src.len() < 5 {
                        return Ok(None);
                    }
                    let mut header = [0; 5];
                    src.copy_to_slice(&mut header);
                    cipher.header(&mut header);
                    let [23, 3, 3, hi, lo] = header else {
                        return Err(invalid());
                    };
                    let len = usize::from(u16::from_be_bytes([hi, lo]));
                    if !(17..=16640).contains(&len) {
                        return Err(invalid());
                    }
                    *stage = Stage::Body { header, len };
                }
                Stage::Body { header, len } => break (header, len),
            }
        };
        if src.len() < len {
            src.reserve(len - src.len());
            return Ok(None);
        }
        *stage = Stage::Header;
        let mut frame = src.split_to(len);
        cipher.open(&mut frame, &header)?;
        #[cfg(feature = "outbound")]
        if let Some(mut attempt) = self.attempt.take() {
            attempt.authenticated = true;
        }
        frame.truncate(len - 16);
        Ok(Some(frame.freeze()))
    }
    fn decode_eof(&mut self, src: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let frame = self.decode(src)?;
        let mid_frame = matches!(
            self.recv,
            Receive::Ready {
                stage: Stage::Body { .. },
                ..
            }
        );
        if frame.is_none() && (!src.is_empty() || mid_frame) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn records() -> io::Result<Records> {
        let cipher = || Cipher::new(&[0xff; 32], &[7; 96], &aead::AES_256_GCM);
        Ok(Records {
            send: cipher()?,
            recv: Receive::Ready {
                cipher: cipher()?,
                stage: Stage::Header,
            },
            #[cfg(feature = "outbound")]
            attempt: None,
        })
    }
    #[test]
    fn rejects_tampered_and_truncated_records() -> io::Result<()> {
        let mut records = records()?;
        let mut frame = BytesMut::new();
        records.encode(b"hello", &mut frame)?;
        let mut truncated = frame.split_off(5);
        assert!(records.decode(&mut frame)?.is_none());
        truncated[0] ^= 1;
        assert!(records.decode(&mut truncated).is_err());
        records.encode(b"hello", &mut frame)?;
        frame.truncate(5);
        assert!(records.decode_eof(&mut frame).is_err());
        Ok(())
    }
}
