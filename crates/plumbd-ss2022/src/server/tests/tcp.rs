use super::*;
use crate::{AEAD_TAG_LEN, KeyChain};
use plumbd_core::box_stream;
use tokio::io;

async fn pair(method: CipherMethod, response_limit: u64) -> (Ss2022TcpStream, Ss2022TcpStream) {
    let keys = KeyChain::parse(method, &random_key_b64(method)).unwrap();
    let users = UserDirectory::build(method, &[]).unwrap();
    let salts = SaltFilter::new();
    let target = Endpoint::Ip("127.0.0.1:80".parse().unwrap());
    let (client, server) = io::duplex(128);
    let (reader, writer) = io::split(client);
    let client = box_stream(io::join(reader.take(response_limit), writer));
    let (client, server) = tokio::join!(
        Ss2022TcpStream::connect_client(client, method, &keys, &target),
        Ss2022TcpStream::accept_server(Box::pin(server), method, keys.outer_key(), &users, &salts),
    );
    (client.unwrap(), server.unwrap().stream)
}

#[tokio::test]
async fn fragmented_frames_survive_backpressure_short_reads_and_half_close() {
    use std::{pin::Pin, task::Waker};
    use tokio::io::AsyncWrite;

    let payload: Vec<u8> = (0..=250).cycle().take(65_537).collect();
    let transfer =
        async |writer: &mut Ss2022TcpStream, reader: &mut Ss2022TcpStream, cap: usize| {
            let send = async {
                assert_eq!(writer.write(&[]).await.unwrap(), 0);
                let first = writer.write(&payload).await.unwrap();
                assert_eq!(first, 16 * 1024);
                // The 128-byte pipe cannot drain the first frame until the reader runs.
                let mut cx = std::task::Context::from_waker(Waker::noop());
                let pending = Pin::new(&mut *writer).poll_write(&mut cx, b"discard");
                assert!(pending.is_pending());
                let next = writer.write(&payload[first..]).await.unwrap();
                assert_eq!(next, cap);
                writer.write_all(&payload[first + next..]).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let receive = async {
                let mut buf = [0; 73];
                for expected in payload.chunks(buf.len()) {
                    reader.read_exact(&mut buf[..expected.len()]).await.unwrap();
                    assert_eq!(&buf[..expected.len()], expected);
                }
                assert_eq!(reader.read(&mut buf).await.unwrap(), 0);
            };
            tokio::join!(send, receive);
        };
    for (method, response_limit) in [
        (CipherMethod::Aes128Gcm, 32 * 1024),
        (CipherMethod::Aes256Gcm, 32 * 1024),
        (CipherMethod::ChaCha20Poly1305, 16 * 1024),
    ] {
        let (mut client, mut server) = pair(method, u64::MAX).await;
        transfer(&mut client, &mut server, 32 * 1024).await;
        transfer(&mut server, &mut client, response_limit).await;
    }
}

#[tokio::test]
async fn request_payload_precedes_a_full_size_peer_frame() {
    use crate::crypto::{CounterNonce, StreamAead, derive_session_subkey, unix_timestamp_secs};

    // The local client sends padding only and writes smaller chunks. A peer
    // can include data in the request and use the full u16 payload length.
    let method = CipherMethod::Aes128Gcm;
    let key = RawKey::from_slice(method, &[0x11; 16]).unwrap();
    let salt = [0x22; 16];
    let aead = StreamAead::new(method, &derive_session_subkey(method, &key, &salt)).unwrap();
    let mut nonce = CounterNonce::new();
    let mut wire = salt.to_vec();
    let target = Endpoint::Ip("127.0.0.1:80".parse().unwrap());
    let mut variable = Vec::new();
    plumbd_proto::socks5_addr::encode(&target, &mut variable).unwrap();
    variable.extend_from_slice(&1u16.to_be_bytes());
    variable.push(0);
    variable.extend_from_slice(b"early");
    let mut fixed = vec![0];
    fixed.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
    fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());
    let payload = vec![0x5a; u16::MAX as usize];
    for frame in [&fixed[..], &variable, &u16::MAX.to_be_bytes(), &payload] {
        aead.seal_into(&nonce.next().unwrap(), frame, &mut wire)
            .unwrap();
    }

    let (mut client, server) = io::duplex(128);
    let send = async {
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
    };
    let receive = async {
        let users = UserDirectory::build(method, &[]).unwrap();
        let mut accepted = Ss2022TcpStream::accept_server(
            Box::pin(server),
            method,
            &key,
            &users,
            &SaltFilter::new(),
        )
        .await
        .unwrap();
        assert_eq!(accepted.destination, target);
        let mut output = Vec::new();
        accepted.stream.read_to_end(&mut output).await.unwrap();
        assert_eq!(&output[..5], b"early");
        assert!(output[5..] == payload);
    };
    tokio::join!(send, receive);
}

#[tokio::test]
async fn truncated_response_does_not_expose_partial_plaintext() {
    let salt = CipherMethod::Aes128Gcm.key_len();
    let header = salt + 1 + 8 + salt + 2 + AEAD_TAG_LEN;
    let payload = b"first";
    for cut in [
        1,
        header - 1,
        header,
        header + payload.len() + AEAD_TAG_LEN - 1,
    ] {
        let (mut client, mut server) = pair(CipherMethod::Aes128Gcm, cut as u64).await;
        server.write_all(payload).await.unwrap();
        server.shutdown().await.unwrap();

        let mut output = Vec::new();
        let err = client.read_to_end(&mut output).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(output.is_empty());
        let err = client.read(&mut [0]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
