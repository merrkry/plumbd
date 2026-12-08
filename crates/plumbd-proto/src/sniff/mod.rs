//! Lossless protocol sniffer for TCP (TLS SNI, HTTP/1.x Host) and UDP (QUIC Initial SNI).

mod quic;
mod tls;

use crate::authority;
use bytes::{Bytes, BytesMut};
use plumbd_core::{BoxStream, Context, UdpFlow, prefix_stream};
use rustls::server::Acceptor;
use std::{io, net::IpAddr, time::Duration};
use tokio::io::AsyncReadExt;

pub const MAX_BYTES: usize = 64 * 1024;
pub const MAX_PACKETS: usize = 32;
pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Tls,
    Http,
    Quic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffInfo {
    pub protocol: SniffProtocol,
    pub domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffConfig {
    pub protocols: Vec<SniffProtocol>,
    pub timeout: Duration,
}

impl SniffConfig {
    pub fn has(&self, protocol: SniffProtocol) -> bool {
        self.protocols.contains(&protocol)
    }
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            protocols: vec![SniffProtocol::Tls, SniffProtocol::Http, SniffProtocol::Quic],
            timeout: DEFAULT_SNIFF_TIMEOUT,
        }
    }
}

pub(super) enum Outcome {
    Found(SniffInfo),
    NeedMore,
    Unknown,
}

/// Losslessly inspect the opening bytes of a TCP stream stored in `stream_slot`
/// for TLS SNI or HTTP/1.x Host.
///
/// Cancellation-safe: even if the returned future is dropped mid-flight or an
/// I/O error occurs, every byte already read is synchronously prepended ahead
/// of subsequent reads via [`prefix_stream`] and restored into `stream_slot`.
pub async fn tcp_in_place(
    ctx: &Context,
    config: &SniffConfig,
    stream_slot: &mut Option<BoxStream>,
) -> io::Result<Option<SniffInfo>> {
    let want_tls = config.has(SniffProtocol::Tls);
    let want_http = config.has(SniffProtocol::Http);
    if !want_tls && !want_http {
        return Ok(None);
    }

    struct TcpReplayGuard<'a> {
        slot: &'a mut Option<BoxStream>,
        stream: Option<BoxStream>,
        bytes: BytesMut,
    }

    impl Drop for TcpReplayGuard<'_> {
        fn drop(&mut self) {
            if let Some(stream) = self.stream.take() {
                *self.slot = Some(if self.bytes.is_empty() {
                    stream
                } else {
                    prefix_stream(self.bytes.split().freeze(), stream)
                });
            }
        }
    }

    let stream = stream_slot
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "stream unavailable"))?;
    let mut guard = TcpReplayGuard {
        slot: stream_slot,
        stream: Some(stream),
        bytes: BytesMut::with_capacity(1024),
    };
    let mut scratch = [0u8; 4096];
    let mut acceptor = Acceptor::default();
    let mut fed = 0usize;
    let deadline = tokio::time::Instant::now().checked_add(config.timeout);

    let info = loop {
        let remaining = MAX_BYTES.saturating_sub(guard.bytes.len());
        if remaining == 0 {
            break None;
        }
        let to_read = remaining.min(scratch.len());
        let Some(stream) = guard.stream.as_mut() else {
            debug_assert!(false, "stream held by replay guard");
            break None;
        };
        let read_fut = async {
            match deadline {
                Some(at) => tokio::time::timeout_at(at, stream.read(&mut scratch[..to_read]))
                    .await
                    .ok(),
                None => Some(stream.read(&mut scratch[..to_read]).await),
            }
        };
        let read_res = tokio::select! {
            biased;
            _ = ctx.cancelled() => break None,
            res = read_fut => match res {
                Some(io_res) => io_res?,
                None => break None,
            },
        };
        if read_res == 0 {
            break None;
        }
        guard.bytes.extend_from_slice(&scratch[..read_res]);

        let outcome = if guard.bytes[0] == 22 {
            if want_tls {
                tls::records(&mut acceptor, &guard.bytes, &mut fed)
            } else {
                Outcome::Unknown
            }
        } else if want_http {
            inspect_http(&guard.bytes)
        } else {
            Outcome::Unknown
        };

        match outcome {
            Outcome::Found(info) => break Some(info),
            Outcome::Unknown => break None,
            Outcome::NeedMore => {}
        }
    };

    drop(guard);
    Ok(info)
}

/// Losslessly inspect the opening bytes of a TCP stream for TLS SNI or HTTP/1.x Host.
/// Every byte read from `stream` is always replayed ahead of subsequent I/O via [`prefix_stream`].
pub async fn tcp(
    ctx: &Context,
    config: &SniffConfig,
    stream: BoxStream,
) -> io::Result<(Option<SniffInfo>, BoxStream)> {
    let mut slot = Some(stream);
    let info = tcp_in_place(ctx, config, &mut slot).await?;
    let Some(stream) = slot else {
        debug_assert!(false, "tcp_in_place always restores stream");
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "stream unavailable",
        ));
    };
    Ok((info, stream))
}

/// Losslessly inspect the opening datagrams of a UDP flow for a QUIC Initial ClientHello SNI.
///
/// Cancellation-safe: even if the returned future is dropped mid-flight, every
/// inspected datagram is synchronously replayed in arrival order via [`UdpFlow::prepend`].
pub async fn udp(ctx: &Context, config: &SniffConfig, flow: &mut UdpFlow) -> Option<SniffInfo> {
    if !config.has(SniffProtocol::Quic) {
        return None;
    }

    struct UdpReplayGuard<'a> {
        flow: &'a mut UdpFlow,
        packets: Vec<Bytes>,
    }

    impl Drop for UdpReplayGuard<'_> {
        fn drop(&mut self) {
            if !self.packets.is_empty() {
                self.flow.prepend(std::mem::take(&mut self.packets));
            }
        }
    }

    let mut guard = UdpReplayGuard {
        flow,
        packets: Vec::new(),
    };
    let mut total_bytes = 0usize;
    let mut inspector = quic::Inspector::new();
    let deadline = tokio::time::Instant::now().checked_add(config.timeout);

    let info = loop {
        if guard.packets.len() >= MAX_PACKETS || total_bytes >= MAX_BYTES {
            break None;
        }
        let recv_fut = async {
            match deadline {
                Some(at) => tokio::time::timeout_at(at, guard.flow.recv()).await.ok(),
                None => Some(guard.flow.recv().await),
            }
        };
        let next = tokio::select! {
            biased;
            _ = ctx.cancelled() => break None,
            res = recv_fut => match res {
                Some(Some(pkt)) => pkt,
                Some(None) | None => break None,
            },
        };
        total_bytes = total_bytes.saturating_add(next.len());
        let outcome = inspector.feed(&next);
        guard.packets.push(next);
        match outcome {
            Outcome::Found(info) => break Some(info),
            Outcome::Unknown => break None,
            Outcome::NeedMore => {}
        }
    };

    drop(guard);
    info
}

fn inspect_http(bytes: &[u8]) -> Outcome {
    fn parse_with<'a>(bytes: &'a [u8], headers: &mut [httparse::Header<'a>]) -> Outcome {
        let mut req = httparse::Request::new(headers);
        match req.parse(bytes) {
            Ok(httparse::Status::Complete(_)) => {
                let method = req.method.unwrap_or("");
                let path = req.path.unwrap_or("");
                let domain = if method.eq_ignore_ascii_case("CONNECT") {
                    domain_from_authority(path)
                } else if !path.starts_with('/') && path != "*" {
                    path.parse::<http::Uri>()
                        .ok()
                        .and_then(|uri| uri.authority().map(|a| a.as_str().to_owned()))
                        .and_then(|auth| domain_from_authority(&auth))
                } else {
                    req.headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("host"))
                        .and_then(|h| std::str::from_utf8(h.value).ok())
                        .and_then(|val| domain_from_authority(val.trim()))
                };
                Outcome::Found(SniffInfo {
                    protocol: SniffProtocol::Http,
                    domain,
                })
            }
            Ok(httparse::Status::Partial) => Outcome::NeedMore,
            Err(httparse::Error::TooManyHeaders) => Outcome::NeedMore,
            Err(_) => Outcome::Unknown,
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(bytes) {
        Err(httparse::Error::TooManyHeaders) => {
            let mut large = [httparse::EMPTY_HEADER; 256];
            parse_with(bytes, &mut large)
        }
        _ => parse_with(bytes, &mut headers),
    }
}

fn domain_from_authority(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip optional bracketed IPv6 or :port suffix.
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next()?
    } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            // Unbracketed IPv6 literal.
            return None;
        }
        h
    } else {
        trimmed
    };
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let normalized = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    authority::is_valid_hostname(&normalized).then_some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls as proto_tls;
    use rustls_pki_types::ServerName;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn tcp_sniffs_http_host_and_replays_every_byte() {
        let (ctx, _cancel) = Context::root();
        let (mut client, server) = tokio::io::duplex(4096);
        let req = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\nbody";
        client.write_all(&req[..15]).await.unwrap();

        let writer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            client.write_all(&req[15..]).await.unwrap();
            client.shutdown().await.unwrap();
        });

        let (info, mut stream) = tcp(&ctx, &SniffConfig::default(), Box::pin(server))
            .await
            .unwrap();
        assert_eq!(
            info,
            Some(SniffInfo {
                protocol: SniffProtocol::Http,
                domain: Some("example.com".into()),
            })
        );
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, req);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_sniffs_tls_sni_and_replays_client_hello() {
        let (ctx, _cancel) = Context::root();
        let (client_io, server_io) = tokio::io::duplex(16384);
        let cfg = Arc::new(proto_tls::client_config(None, vec![]).unwrap());
        let connector = tokio_rustls::TlsConnector::from(cfg);
        let sni = ServerName::try_from("tls.example.org".to_owned()).unwrap();

        let client_task = tokio::spawn(async move {
            let _ = connector.connect(sni, client_io).await;
        });

        let (info, mut stream) = tcp(&ctx, &SniffConfig::default(), Box::pin(server_io))
            .await
            .unwrap();
        assert_eq!(
            info,
            Some(SniffInfo {
                protocol: SniffProtocol::Tls,
                domain: Some("tls.example.org".into()),
            })
        );
        let mut first = [0u8; 1];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], 22);
        drop(stream);
        let _ = client_task.await;
    }

    #[tokio::test]
    async fn udp_sniffs_quic_v1_and_v2_initial_sni_and_replays_packets_in_order() {
        for version in [rustls::quic::Version::V1, rustls::quic::Version::V2] {
            let (ctx, _cancel) = Context::root();
            let (mut sender, mut receiver) = UdpFlow::pair(plumbd_core::queue::INITIAL_BYTES);

            // Capture a real TLS ClientHello handshake payload from rustls.
            let cfg = Arc::new(proto_tls::client_config(None, vec![b"h3".to_vec()]).unwrap());
            let mut conn = rustls::ClientConnection::new(
                cfg,
                ServerName::try_from("quic.example.net".to_owned()).unwrap(),
            )
            .unwrap();
            let mut tls_records = Vec::new();
            conn.write_tls(&mut tls_records).unwrap();
            // Strip 5-byte TLS record header to obtain raw ClientHello handshake message.
            let client_hello = &tls_records[5..];

            let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
            let split = client_hello.len() / 2;
            let pkt_second = build_quic_initial(version, dcid, 1, split, &client_hello[split..]);
            let pkt_first = build_quic_initial(version, dcid, 0, 0, &client_hello[..split]);

            // Send out-of-order CRYPTO fragments to test reassembly and exact replay order.
            sender.send(pkt_second.clone()).await.unwrap();
            sender.send(pkt_first.clone()).await.unwrap();

            let info = udp(&ctx, &SniffConfig::default(), &mut receiver).await;
            assert_eq!(
                info,
                Some(SniffInfo {
                    protocol: SniffProtocol::Quic,
                    domain: Some("quic.example.net".into()),
                })
            );
            assert_eq!(receiver.recv().await.unwrap(), pkt_second);
            assert_eq!(receiver.recv().await.unwrap(), pkt_first);
        }
    }

    fn build_quic_initial(
        version: rustls::quic::Version,
        dcid: &[u8],
        pn: u64,
        crypto_offset: usize,
        crypto_data: &[u8],
    ) -> Bytes {
        let provider = proto_tls::crypto_provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find_map(|s| match s {
                rustls::SupportedCipherSuite::Tls13(s)
                    if s.common.suite == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 =>
                {
                    s.quic_suite()
                }
                _ => None,
            })
            .unwrap();
        let keys = suite.keys(dcid, rustls::Side::Client, version);

        let mut payload = Vec::new();
        payload.push(0x06); // CRYPTO
        encode_varint(crypto_offset as u64, &mut payload);
        encode_varint(crypto_data.len() as u64, &mut payload);
        payload.extend_from_slice(crypto_data);
        while payload.len() < 32 {
            payload.push(0x00); // PADDING
        }

        let (version_bytes, first_byte) = match version {
            rustls::quic::Version::V1 => (0x0000_0001u32.to_be_bytes(), 0xc3u8),
            rustls::quic::Version::V2 => (0x6b33_43cfu32.to_be_bytes(), 0xd3u8),
            _ => unreachable!(),
        };
        let pn_bytes = (pn as u32).to_be_bytes();
        let tag_len = keys.local.packet.tag_len();
        let length = (pn_bytes.len() + payload.len() + tag_len) as u64;

        let mut header = Vec::new();
        header.push(first_byte);
        header.extend_from_slice(&version_bytes);
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid len
        header.push(0); // token len
        encode_varint(length, &mut header);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let tag = keys
            .local
            .packet
            .encrypt_in_place(pn, &header, &mut payload)
            .unwrap();
        let mut packet = header;
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(tag.as_ref());

        let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
        let (first_slice, rest) = packet.split_at_mut(pn_offset);
        keys.local
            .header
            .encrypt_in_place(&sample, &mut first_slice[0], &mut rest[..4])
            .unwrap();
        Bytes::from(packet)
    }

    fn encode_varint(v: u64, out: &mut Vec<u8>) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    #[tokio::test]
    async fn tcp_and_udp_sniff_handle_overflowing_timeout_without_panicking() {
        let (ctx, _cancel) = Context::root();
        let cfg = SniffConfig {
            timeout: Duration::MAX,
            ..SniffConfig::default()
        };

        let (mut client, server) = tokio::io::duplex(4096);
        let req = b"GET / HTTP/1.1\r\nHost: max-timeout.example\r\n\r\n";
        client.write_all(req).await.unwrap();
        let (info, _replayed) = tcp(&ctx, &cfg, Box::pin(server)).await.unwrap();
        assert_eq!(
            info,
            Some(SniffInfo {
                protocol: SniffProtocol::Http,
                domain: Some("max-timeout.example".into()),
            })
        );

        let (tx_out, _rx_out) = plumbd_core::queue::channel(65536, Bytes::len);
        let (tx_in, rx_in) = plumbd_core::queue::channel(65536, Bytes::len);
        let (udp_ctx, udp_cancel) = Context::root();
        udp_cancel.cancel();
        let mut flow = UdpFlow::new(tx_out, rx_in);
        let _keep = tx_in;
        assert_eq!(udp(&udp_ctx, &cfg, &mut flow).await, None);
    }

    #[tokio::test]
    async fn dropping_sniff_futures_mid_flight_restores_partial_tcp_and_udp_payloads() {
        let (ctx, _cancel) = Context::root();
        let cfg = SniffConfig {
            timeout: Duration::from_secs(10),
            ..SniffConfig::default()
        };

        // 1. TCP: send partial HTTP headers, poll sniff_in_place until it blocks
        //    waiting for more bytes, then drop the future and verify lossless replay.
        let (mut client, server) = tokio::io::duplex(4096);
        let req = b"GET /partial HTTP/1.1\r\nHost: cancel.example\r\n\r\nbody";
        client.write_all(&req[..12]).await.unwrap();

        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        {
            let mut sniff_fut = std::pin::pin!(tcp_in_place(&ctx, &cfg, &mut slot));
            tokio::select! {
                _ = &mut sniff_fut => panic!("partial HTTP request should keep waiting"),
                _ = tokio::task::yield_now() => {}
            }
        }
        let mut restored = slot
            .take()
            .expect("dropping tcp_in_place must restore stream into slot");
        let writer = tokio::spawn(async move {
            client.write_all(&req[12..]).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut replayed = Vec::new();
        restored.read_to_end(&mut replayed).await.unwrap();
        assert_eq!(replayed, req);
        writer.await.unwrap();

        // 2. UDP: send one incomplete QUIC Initial fragment, drop udp() mid-flight,
        //    and verify the datagram is prepended back in arrival order.
        let (mut sender, mut receiver) = UdpFlow::pair(plumbd_core::queue::INITIAL_BYTES);
        let cfg_tls = Arc::new(proto_tls::client_config(None, vec![b"h3".to_vec()]).unwrap());
        let mut conn = rustls::ClientConnection::new(
            cfg_tls,
            ServerName::try_from("cancel-quic.example".to_owned()).unwrap(),
        )
        .unwrap();
        let mut tls_records = Vec::new();
        conn.write_tls(&mut tls_records).unwrap();
        let client_hello = &tls_records[5..];
        let dcid = b"\x11\x22\x33\x44\x55\x66\x77\x88";
        let split = client_hello.len() / 2;
        let pkt_part = build_quic_initial(
            rustls::quic::Version::V1,
            dcid,
            0,
            0,
            &client_hello[..split],
        );
        sender.send(pkt_part.clone()).await.unwrap();

        {
            let mut sniff_fut = std::pin::pin!(udp(&ctx, &cfg, &mut receiver));
            tokio::select! {
                _ = &mut sniff_fut => panic!("incomplete QUIC ClientHello should keep waiting"),
                _ = tokio::task::yield_now() => {}
            }
        }
        let pkt_later = Bytes::from_static(b"second-datagram");
        sender.send(pkt_later.clone()).await.unwrap();
        assert_eq!(receiver.recv().await.unwrap(), pkt_part);
        assert_eq!(receiver.recv().await.unwrap(), pkt_later);
    }
}
