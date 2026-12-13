//! Lossless protocol sniffer for TCP (TLS SNI, HTTP/1.x Host) and UDP (QUIC Initial SNI).

mod quic;
mod tls;

use crate::authority;
use bytes::{Bytes, BytesMut};
use plumbd_core::{BoxStream, Context, UdpFlow, prefix_stream};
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

/// A routing hint. A complete request target, Host field or SNI can be
/// reported before the remaining headers or handshake arrive.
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
pub async fn tcp(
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
    let mut records = tls::Records::default();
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
                records.inspect(&guard.bytes)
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
    fn parse<'a>(
        bytes: &'a [u8],
        headers: &mut [httparse::Header<'a>],
    ) -> Result<Outcome, httparse::Error> {
        let mut req = httparse::Request::new(headers);
        let status = req.parse(bytes)?;
        let (Some(method), Some(path), Some(_)) = (req.method, req.path, req.version) else {
            return Ok(Outcome::NeedMore);
        };

        // Absolute-form and CONNECT carry their own authority, even when
        // a different Host field follows the request line.
        let domain = if method.eq_ignore_ascii_case("CONNECT") {
            domain_from_authority(path)
        } else if !path.starts_with('/') && path != "*" {
            path.parse::<http::Uri>()
                .ok()
                .and_then(|uri| domain_from_authority(uri.authority()?.as_str()))
        } else {
            // httparse fills each slot only after the field's newline. On
            // Partial, unused slots still contain EMPTY_HEADER.
            let host = req
                .headers
                .iter()
                .take_while(|h| !h.name.is_empty())
                .find(|h| h.name.eq_ignore_ascii_case("host"));
            if host.is_none() && status.is_partial() {
                return Ok(Outcome::NeedMore);
            }
            host.and_then(|h| std::str::from_utf8(h.value).ok())
                .and_then(domain_from_authority)
        };
        Ok(Outcome::Found(SniffInfo {
            protocol: SniffProtocol::Http,
            domain,
        }))
    }

    match parse(bytes, &mut [httparse::EMPTY_HEADER; 64]) {
        Err(httparse::Error::TooManyHeaders) => parse(bytes, &mut [httparse::EMPTY_HEADER; 256]),
        result => result,
    }
    .unwrap_or(Outcome::Unknown)
}

fn domain_from_authority(raw: &str) -> Option<String> {
    let mut host = if raw.contains(':') {
        let plumbd_core::Endpoint::Domain { host, .. } = authority::parse(raw).ok()? else {
            return None;
        };
        host
    } else {
        if !authority::is_valid_hostname(raw) {
            return None;
        }
        raw.to_ascii_lowercase()
    };
    if host.ends_with('.') {
        host.pop();
    }
    host.parse::<IpAddr>().is_err().then_some(host)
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
