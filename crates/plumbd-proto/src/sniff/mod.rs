//! Lossless protocol identification and destination hints for TCP and UDP.

mod classify;
mod http;
mod quic;
mod tls;

use bytes::{Bytes, BytesMut};
use plumbd_core::{BoxStream, Context, TransportProtocol, UdpFlow, prefix_stream};
use std::{future::poll_fn, io, pin::pin, task::Poll, time::Duration};
use tokio::io::AsyncReadExt;

pub const MAX_BYTES: usize = 64 * 1024;
pub const MAX_PACKETS: usize = 32;
pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Tls,
    Http,
    Quic,
    /// Cleartext HTTP/2 with the client connection preface.
    Http2,
    Dns,
    Stun,
    BitTorrent,
    Ssh,
}

/// A routing hint. A complete request target, Host field or SNI can be
/// reported before the remaining headers or handshake arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffInfo {
    pub protocol: SniffProtocol,
    /// Destination from HTTP authority, Host or SNI. Excludes DNS question names.
    pub domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffConfig {
    pub protocols: Vec<SniffProtocol>,
    pub timeout: Duration,
}

impl SniffConfig {
    fn supports(&self, transport: TransportProtocol) -> bool {
        self.protocols.iter().any(|p| match p {
            SniffProtocol::Tls
            | SniffProtocol::Http
            | SniffProtocol::Http2
            | SniffProtocol::Ssh => transport == TransportProtocol::Tcp,
            SniffProtocol::Quic => transport == TransportProtocol::Udp,
            SniffProtocol::Dns | SniffProtocol::Stun | SniffProtocol::BitTorrent => true,
        })
    }

    pub fn has(&self, protocol: SniffProtocol) -> bool {
        self.protocols.contains(&protocol)
    }
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            protocols: vec![
                SniffProtocol::Tls,
                SniffProtocol::Http,
                SniffProtocol::Quic,
                SniffProtocol::Http2,
                SniffProtocol::Dns,
                SniffProtocol::Stun,
                SniffProtocol::BitTorrent,
                SniffProtocol::Ssh,
            ],
            timeout: DEFAULT_SNIFF_TIMEOUT,
        }
    }
}

pub(super) enum Outcome {
    Found(SniffInfo),
    NeedMore,
    Unknown,
}

// Start the single timeout before any reads. Only subscribe to cancellation
// if I/O actually suspends. The subscription rechecks cancellation on poll.
async fn inspect<T>(ctx: &Context, timeout: Duration, work: impl Future<Output = T>) -> Option<T> {
    let deadline = tokio::time::Instant::now().checked_add(timeout);
    let mut work = pin!(work);
    let mut cancelled = pin!(ctx.cancelled());
    let mut expired = pin!(async {
        match deadline {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    });
    poll_fn(|cx| {
        if ctx.is_cancelled() {
            return Poll::Ready(None);
        }
        if let Poll::Ready(result) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(result));
        }
        if cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        expired.as_mut().poll(cx).map(|()| None)
    })
    .await
}

/// Losslessly inspect the opening bytes of a TCP stream.
///
/// Cancellation-safe: even if the returned future is dropped mid-flight or an
/// I/O error occurs, every byte already read is synchronously prepended ahead
/// of subsequent reads via [`prefix_stream`] and restored into `stream_slot`.
pub async fn tcp(
    ctx: &Context,
    config: &SniffConfig,
    stream_slot: &mut Option<BoxStream>,
) -> io::Result<Option<SniffInfo>> {
    if !config.supports(TransportProtocol::Tcp) {
        return Ok(None);
    }

    struct TcpReplayGuard<'a> {
        slot: &'a mut Option<BoxStream>,
        bytes: BytesMut,
    }

    impl Drop for TcpReplayGuard<'_> {
        fn drop(&mut self) {
            if !self.bytes.is_empty()
                && let Some(stream) = self.slot.take()
            {
                *self.slot = Some(prefix_stream(
                    std::mem::take(&mut self.bytes).freeze(),
                    stream,
                ));
            }
        }
    }

    let mut guard = TcpReplayGuard {
        slot: stream_slot,
        bytes: BytesMut::with_capacity(4096),
    };
    let stream = guard
        .slot
        .as_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "stream unavailable"))?;
    inspect(
        ctx,
        config.timeout,
        inspect_tcp(config, stream, &mut guard.bytes),
    )
    .await
    .unwrap_or(Ok(None))
}

async fn inspect_tcp(
    config: &SniffConfig,
    stream: &mut BoxStream,
    bytes: &mut BytesMut,
) -> io::Result<Option<SniffInfo>> {
    let mut stream = stream.take(MAX_BYTES as u64);
    let mut records = tls::Records::default();
    let mut request = http::Http1::default();
    let mut active = u32::MAX;
    while stream.read_buf(bytes).await? != 0 {
        // Several protocols can share a prefix, notably the length of a
        // DNS message. Poll each remaining parser once, in policy order.
        let mut pending = 0;
        for &protocol in &config.protocols {
            let bit = 1u32 << protocol as u32;
            if active & bit == 0 {
                continue;
            }
            active &= !bit;
            let outcome = match protocol {
                SniffProtocol::Tls if bytes[0] == 22 => records.inspect(bytes),
                SniffProtocol::Http
                    if bytes[0].is_ascii_graphic() || matches!(bytes[0], b'\r' | b'\n') =>
                {
                    request.inspect(bytes)
                }
                SniffProtocol::Http2 if bytes.starts_with(http::PREFACE) => {
                    return http::http2(stream, bytes).await;
                }
                SniffProtocol::Http2 if http::PREFACE.starts_with(bytes) => Outcome::NeedMore,
                SniffProtocol::Dns => classify::dns(bytes, TransportProtocol::Tcp),
                SniffProtocol::Stun => classify::stun(bytes, TransportProtocol::Tcp),
                SniffProtocol::BitTorrent => classify::peer(bytes),
                SniffProtocol::Ssh => classify::ssh(bytes),
                _ => continue,
            };
            match outcome {
                Outcome::Found(info) => return Ok(Some(info)),
                Outcome::NeedMore => pending |= bit,
                Outcome::Unknown => {}
            }
        }
        if pending == 0 {
            break;
        }
        active = pending;
    }
    Ok(None)
}

/// Losslessly inspect the opening datagrams of a UDP flow.
///
/// Cancellation-safe: even if the returned future is dropped mid-flight, every
/// inspected datagram is synchronously replayed in arrival order via [`UdpFlow::prepend`].
pub async fn udp(ctx: &Context, config: &SniffConfig, flow: &mut UdpFlow) -> Option<SniffInfo> {
    if !config.supports(TransportProtocol::Udp) {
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
    inspect(ctx, config.timeout, async {
        while guard.packets.len() < MAX_PACKETS && total_bytes < MAX_BYTES {
            let packet = guard.flow.recv().await?;
            total_bytes += packet.len();
            let outcome = if guard.packets.is_empty() {
                inspect_first_packet(config, &packet, &mut inspector)
            } else {
                // Only QUIC CRYPTO data can span multiple datagrams.
                inspector.feed(&packet)
            };
            guard.packets.push(packet);
            match outcome {
                Outcome::Found(info) => return Some(info),
                Outcome::Unknown => return None,
                Outcome::NeedMore => {}
            }
        }
        None
    })
    .await
    .flatten()
}

fn inspect_first_packet(
    config: &SniffConfig,
    packet: &[u8],
    quic: &mut quic::Inspector,
) -> Outcome {
    for protocol in &config.protocols {
        let result = match protocol {
            SniffProtocol::Dns => classify::dns(packet, TransportProtocol::Udp),
            SniffProtocol::Stun => classify::stun(packet, TransportProtocol::Udp),
            SniffProtocol::BitTorrent => classify::torrent_datagram(packet),
            _ => continue,
        };
        if let Outcome::Found(_) = result {
            return result;
        }
    }
    if config.has(SniffProtocol::Quic) {
        quic.feed(packet)
    } else {
        Outcome::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls as proto_tls;
    use futures_util::FutureExt;
    use rustls_pki_types::ServerName;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    async fn assert_early_tcp_sniff(
        bytes: &[u8],
        end: usize,
        protocol: SniffProtocol,
        domain: &str,
    ) {
        let (ctx, _cancel) = Context::root();
        let (mut client, server) = tokio::io::duplex(4096);
        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        let cfg = SniffConfig::default();
        client.write_all(&bytes[..end - 1]).await.unwrap();
        {
            let mut sniff = std::pin::pin!(tcp(&ctx, &cfg, &mut slot));
            assert!(sniff.as_mut().now_or_never().is_none());
            client.write_all(&bytes[end - 1..end]).await.unwrap();
            let info = sniff.await.unwrap().unwrap();
            assert_eq!(info.protocol, protocol);
            assert_eq!(info.domain.as_deref(), Some(domain));
        }
        client.write_all(&bytes[end..]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut replayed = Vec::new();
        slot.unwrap().read_to_end(&mut replayed).await.unwrap();
        assert_eq!(replayed, bytes);
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_sniffs_complete_host_line_and_replays_every_byte() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\nbody";
        let host_end = req.len() - b"\r\nbody".len();
        assert_early_tcp_sniff(req, host_end, SniffProtocol::Http, "example.com").await;
    }

    async fn sniff_available(input: &[u8]) -> Option<SniffInfo> {
        let (ctx, _cancel) = Context::root();
        let (mut client, server) = tokio::io::duplex(input.len());
        client.write_all(input).await.unwrap();
        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        tcp(&ctx, &SniffConfig::default(), &mut slot)
            .now_or_never()
            .expect("sniff should finish with the available bytes")
            .unwrap()
    }

    #[tokio::test]
    async fn http_prefers_request_authority_and_requires_valid_ports() {
        for (request, domain) in [
            ("CONNECT Target.test:443 HTTP/1.1\r\n", Some("target.test")),
            (
                "GET http://target.test/ HTTP/1.1\r\nHost: other.test\r\n",
                Some("target.test"),
            ),
            ("GET / HTTP/1.1\r\nHost: bad.test:invalid\r\n", None),
            ("GET / HTTP/1.1\r\nHost: [::1]:80\r\n", None),
            ("GET / HTTP/1.0\r\n\r\n", None),
        ] {
            let info = sniff_available(request.as_bytes()).await.unwrap();
            assert_eq!(info.protocol, SniffProtocol::Http);
            assert_eq!(info.domain.as_deref(), domain, "{request}");
        }
    }

    #[tokio::test]
    async fn http_finds_a_late_host_but_stops_when_headers_exceed_capacity() {
        let request = format!(
            "GET / HTTP/1.1\r\n{}Host: late.test\r\n",
            "X: y\r\n".repeat(90)
        );
        let info = sniff_available(request.as_bytes()).await.unwrap();
        assert_eq!(info.domain.as_deref(), Some("late.test"));
        let oversized = format!("GET / HTTP/1.1\r\n{}", "X: y\r\n".repeat(300));
        assert_eq!(sniff_available(oversized.as_bytes()).await, None);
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

        let mut slot: Option<BoxStream> = Some(Box::pin(server_io));
        let info = tcp(&ctx, &SniffConfig::default(), &mut slot).await.unwrap();
        let mut stream = slot.take().unwrap();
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

    // The remaining 12 bytes of padding are deliberately withheld. Use a
    // fixed extension order since rustls randomizes the position of SNI.
    fn hello_through_sni() -> Vec<u8> {
        let mut hello = vec![1, 0, 0, 84, 3, 3];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[
            0, 0, 2, 0xc0, 0x2f, 1, 0, // session ID, cipher suites and compression
            0, 41, // extensions
            0, 13, 0, 4, 0, 2, 4, 1, // signature algorithms
            0, 0, 0, 17, 0, 15, 0, 0, 12, // server_name
        ]);
        hello.extend_from_slice(b"Example.test");
        hello
    }

    #[tokio::test(start_paused = true)]
    async fn sni_across_records_does_not_wait_for_the_rest_of_the_client_hello() {
        let hello = hello_through_sni();
        let split = hello.len() - 3;
        let mut records = vec![22, 3, 1, 0, split as u8];
        records.extend_from_slice(&hello[..split]);
        records.extend_from_slice(&[22, 3, 1, 0, 15]);
        records.extend_from_slice(&hello[split..]);
        let end = records.len();
        records.extend_from_slice(&[0, 21, 0, 8]);
        records.extend_from_slice(&[0; 8]);
        assert_early_tcp_sniff(&records, end, SniffProtocol::Tls, "example.test").await;
    }

    #[tokio::test]
    async fn tls_rejects_inconsistent_lengths_without_waiting_for_more_records() {
        let mut record = vec![22, 3, 1, 0, 88];
        record.extend_from_slice(&hello_through_sni());
        let name_start = record.len() - b"Example.test".len();
        for index in [8, name_start - 6, name_start - 1] {
            let mut invalid = record.clone();
            invalid[index] -= 1;
            assert_eq!(sniff_available(&invalid).await, None);
        }
    }

    #[tokio::test]
    async fn tls_without_sni_still_identifies_the_protocol() {
        let cfg = proto_tls::client_config(None, vec![]).unwrap();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            ServerName::try_from("192.0.2.1").unwrap(),
        )
        .unwrap();
        let mut records = Vec::new();
        conn.write_tls(&mut records).unwrap();
        assert_eq!(
            sniff_available(&records).await,
            Some(SniffInfo {
                protocol: SniffProtocol::Tls,
                domain: None,
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn udp_sniffs_a_large_quic_client_hello_and_replays_in_arrival_order() {
        for version in [rustls::quic::Version::V1, rustls::quic::Version::V2] {
            let (ctx, _cancel) = Context::root();
            let (mut sender, mut receiver) = UdpFlow::pair(plumbd_core::queue::INITIAL_BYTES);
            let cfg = proto_tls::client_config_tls13(None, vec![b"h3".to_vec()]).unwrap();
            // An unknown transport parameter spanning multiple Initial packets.
            let mut params = vec![0x21, 0x50, 0x00];
            params.extend_from_slice(&[0; 4096]);
            let mut conn = rustls::quic::ClientConnection::new(
                Arc::new(cfg),
                version,
                ServerName::try_from("quic.example.net").unwrap(),
                params,
            )
            .unwrap();
            let mut hello = Vec::new();
            conn.write_hs(&mut hello);
            let mut packets = Vec::new();
            for (i, data) in hello.chunks(1100).enumerate().rev() {
                let packet = build_quic_initial(version, b"abcdefgh", i as u64, i * 1100, data);
                sender.send(packet.clone()).await.unwrap();
                packets.push(packet);
            }
            let info = udp(&ctx, &SniffConfig::default(), &mut receiver).await;
            assert_eq!(
                info,
                Some(SniffInfo {
                    protocol: SniffProtocol::Quic,
                    domain: Some("quic.example.net".into()),
                })
            );
            for packet in packets {
                assert_eq!(receiver.recv().await.unwrap(), packet);
            }
        }
    }

    #[test]
    fn quic_reassembly_is_bound_to_the_initial_connection() {
        use rustls::quic::Version::{V1, V2};
        let hello = hello_through_sni();
        let first = build_quic_initial(V1, b"abcdefgh", 0, 0, &hello[..30]);
        for (version, id) in [(V1, b"12345678"), (V2, b"abcdefgh")] {
            let mut inspector = quic::Inspector::new();
            assert!(matches!(inspector.feed(&first), Outcome::NeedMore));
            let other = build_quic_initial(version, id, 1, 30, &hello[30..]);
            assert!(matches!(inspector.feed(&other), Outcome::Unknown));
        }
    }

    #[tokio::test]
    async fn http_host_at_capacity_is_independent_of_read_boundaries() {
        let request = format!(
            "GET / HTTP/1.1\r\n{}Host: ok.test\r\nExtra: v\r\n\r\n",
            "X: y\r\n".repeat(255)
        );
        assert_eq!(
            sniff_available(request.as_bytes())
                .await
                .unwrap()
                .domain
                .as_deref(),
            Some("ok.test")
        );
        let end = request.find("Extra:").unwrap();
        assert_early_tcp_sniff(request.as_bytes(), end, SniffProtocol::Http, "ok.test").await;

        let oversized = format!(
            "GET / HTTP/1.1\r\n{}Host: late.test\r\n",
            "X: y\r\n".repeat(256)
        );
        assert_eq!(sniff_available(oversized.as_bytes()).await, None);
    }

    #[tokio::test]
    async fn http_rejects_bad_fields_before_host_and_accepts_obs_text() {
        for field in [
            ": empty",
            "Bad Name: v",
            "X: a\0b",
            "X: \x7f",
            "X: bad\rdata",
        ] {
            let request = format!("GET / HTTP/1.1\r\n{field}\r\nHost: test.io\r\n");
            assert_eq!(sniff_available(request.as_bytes()).await, None, "{field:?}");
        }
        let request = b"GET / HTTP/1.1\r\nX: \x80\t\xff\r\nHost: \tExample.ORG.:80\t\r\n";
        assert_early_tcp_sniff(request, request.len(), SniffProtocol::Http, "example.org").await;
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
        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        let info = tcp(&ctx, &cfg, &mut slot).await.unwrap();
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

        // 1. TCP: send partial HTTP headers, poll tcp until it blocks
        //    waiting for more bytes, then drop the future and verify lossless replay.
        let (mut client, server) = tokio::io::duplex(4096);
        let req = b"GET /partial HTTP/1.1\r\nHost: cancel.example\r\n\r\nbody";
        client.write_all(&req[..12]).await.unwrap();

        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        assert!(tcp(&ctx, &cfg, &mut slot).now_or_never().is_none());
        let mut restored = slot
            .take()
            .expect("dropping tcp must restore stream into slot");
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
        let client_hello = hello_through_sni();
        let dcid = b"abcdefgh";
        let split = client_hello.len() - 1;
        let pkt_part = build_quic_initial(
            rustls::quic::Version::V1,
            dcid,
            0,
            0,
            &client_hello[..split],
        );
        sender.send(pkt_part.clone()).await.unwrap();

        assert!(udp(&ctx, &cfg, &mut receiver).now_or_never().is_none());
        // Retrying needs only the last byte of SNI, even without the padding.
        let pkt_later = build_quic_initial(
            rustls::quic::Version::V1,
            dcid,
            1,
            split,
            &client_hello[split..],
        );
        sender.send(pkt_later.clone()).await.unwrap();
        let info = udp(&ctx, &cfg, &mut receiver)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(info.protocol, SniffProtocol::Quic);
        assert_eq!(info.domain.as_deref(), Some("example.test"));
        assert_eq!(receiver.recv().await.unwrap(), pkt_part);
        assert_eq!(receiver.recv().await.unwrap(), pkt_later);
    }
}

#[cfg(test)]
mod protocols_test;
