use super::*;
use futures_util::FutureExt;
use tokio::io::AsyncWriteExt;

// RFC 7541 C.4.1, with the Huffman-encoded authority split across frames.
const HTTP2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
    \x00\x00\x00\x04\x00\x00\x00\x00\x00\
    \x00\x00\x08\x01\x01\x00\x00\x00\x01\x82\x86\x84\x41\x8c\xf1\xe3\xc2\
    \x00\x00\x09\x09\x04\x00\x00\x00\x01\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff";

const DNS: &[u8] = b"\xc3\x11\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
    \x07example\x04test\x00\x00\x01\x00\x01";
const STUN: &[u8] = b"\x00\x01\x00\x08\x21\x12\xa4\x42abcdefghijkl\
    \x80\x22\x00\x03foo\x00";

#[tokio::test]
async fn identifies_fragmented_streams_without_writing_to_the_client() {
    let dns = [&(DNS.len() as u16).to_be_bytes()[..], DNS].concat();
    for (request, protocol, domain) in [
        (HTTP2, SniffProtocol::Http2, Some("www.example.com")),
        (&dns, SniffProtocol::Dns, None),
        (STUN, SniffProtocol::Stun, None),
        (b"SSH-2.0-OpenSSH_9.6 example\r\n", SniffProtocol::Ssh, None),
        (b"\x13BitTorrent protocol", SniffProtocol::BitTorrent, None),
    ] {
        let (ctx, _cancel) = Context::root();
        let (mut client, server) = tokio::io::duplex(1024);
        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        let config = SniffConfig::default();
        let (last, prefix) = request.split_last().unwrap();
        client.write_all(prefix).await.unwrap();
        {
            let mut sniff = std::pin::pin!(tcp(&ctx, &config, &mut slot));
            assert!(sniff.as_mut().now_or_never().is_none(), "{protocol:?}");
            client.write_all(&[*last]).await.unwrap();
            let info = sniff.now_or_never().unwrap().unwrap().unwrap();
            assert_eq!(info.protocol, protocol);
            assert_eq!(info.domain.as_deref(), domain);
        }
        assert!(client.read(&mut [0]).now_or_never().is_none());
        let mut replayed = vec![0; request.len()];
        slot.unwrap().read_exact(&mut replayed).await.unwrap();
        assert_eq!(replayed, request);
    }
}

#[tokio::test]
async fn cancelled_http2_sniff_replays_data_read_by_the_frame_decoder() {
    let (ctx, _cancel) = Context::root();
    let (mut client, server) = tokio::io::duplex(1024);
    let mut slot: Option<BoxStream> = Some(Box::pin(server));
    let config = SniffConfig::default();
    {
        let mut sniff = std::pin::pin!(tcp(&ctx, &config, &mut slot));
        for chunk in HTTP2[..HTTP2.len() - 1].chunks(12) {
            client.write_all(chunk).await.unwrap();
            assert!(sniff.as_mut().now_or_never().is_none());
        }
    }
    client
        .write_all(HTTP2.last_chunk::<1>().unwrap())
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut replayed = Vec::new();
    slot.unwrap().read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, HTTP2);
}

#[tokio::test]
async fn udp_classifies_one_datagram_and_preserves_its_boundary() {
    let tracker = b"\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00abcd";
    let syn = b"\x41\x00ab1234\x00\x00\x00\x00abcd\x00\x01\x00\x00";
    for (packet, protocol) in [
        (DNS, Some(SniffProtocol::Dns)),
        (STUN, Some(SniffProtocol::Stun)),
        (syn, Some(SniffProtocol::BitTorrent)),
        (tracker, Some(SniffProtocol::BitTorrent)),
        (&DNS[..DNS.len() - 1], None),
        (&STUN[..20], None),
        (
            b"\x00\x01\x00\x04\x21\x12\xa4\x42abcdefghijkl\x80\x22\x00\x03",
            None,
        ),
        (b"\x41\x01ab1234\x00\x00\x00\x00abcd\x00\x01\x00\x00", None),
        (&syn[..19], None),
        (&tracker[..12], None),
    ] {
        let (ctx, _cancel) = Context::root();
        let (mut sender, mut receiver) = UdpFlow::pair(plumbd_core::queue::INITIAL_BYTES);
        sender.send(Bytes::from_static(packet)).await.unwrap();
        let info = udp(&ctx, &SniffConfig::default(), &mut receiver)
            .now_or_never()
            .unwrap();
        assert_eq!(
            info,
            protocol.map(|protocol| SniffInfo {
                protocol,
                domain: None
            })
        );
        assert_eq!(receiver.recv().await.unwrap(), packet);
    }
}

#[tokio::test]
async fn respects_protocol_selection_and_rejects_similar_prefixes() {
    for (input, enabled) in [
        (HTTP2, SniffProtocol::Http),
        (
            b"GET / HTTP/1.1\r\nHost: example.test\r\n",
            SniffProtocol::Http2,
        ),
        (b"SSH-2.0-\r\n", SniffProtocol::Ssh),
        (b"\x13BitTorrent protocol", SniffProtocol::Ssh),
        (b"\x13BitTorrent protocoX", SniffProtocol::BitTorrent),
        (b"\0\x01\0\0abcd123456789012", SniffProtocol::Stun),
        (
            b"\x7f\xff\x12\x34\x81\x80\0\x01\0\0\0\0\0\0",
            SniffProtocol::Dns,
        ),
    ] {
        let config = SniffConfig {
            protocols: vec![enabled],
            ..SniffConfig::default()
        };
        let (ctx, _cancel) = Context::root();
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(input).await.unwrap();
        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        assert_eq!(
            tcp(&ctx, &config, &mut slot)
                .now_or_never()
                .unwrap()
                .unwrap(),
            None,
            "{enabled:?}"
        );
    }
}

#[tokio::test]
async fn http2_at_eof_requires_a_complete_header_block() {
    for (input, expected) in [
        (HTTP2, Some("www.example.com")),
        (&HTTP2[..HTTP2.len() - 1], None),
    ] {
        let (ctx, _cancel) = Context::root();
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        let info = tcp(&ctx, &SniffConfig::default(), &mut slot).await.unwrap();
        assert_eq!(info.as_ref().and_then(|s| s.domain.as_deref()), expected);
        assert_eq!(info.is_some(), expected.is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn timeout_is_shared_across_reads_and_replays_the_entire_prefix() {
    use tokio::time::{Instant, advance};

    let (ctx, _cancel) = Context::root();
    let (mut client, server) = tokio::io::duplex(128);
    let mut slot: Option<BoxStream> = Some(Box::pin(server));
    let config = SniffConfig::default();
    let start = Instant::now();
    {
        let mut sniff = std::pin::pin!(tcp(&ctx, &config, &mut slot));
        for part in HTTP2[..40].chunks(10) {
            client.write_all(part).await.unwrap();
            assert!(sniff.as_mut().now_or_never().is_none());
            advance(config.timeout / 4).await;
        }
        assert_eq!(sniff.await.unwrap(), None);
    }
    assert_eq!(start.elapsed(), config.timeout);
    client.write_all(&HTTP2[40..]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut replayed = Vec::new();
    slot.unwrap().read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, HTTP2);
}

#[tokio::test]
async fn cancelling_a_pending_read_wins_over_newly_available_data() {
    let (ctx, cancel) = Context::root();
    let (mut client, server) = tokio::io::duplex(128);
    let mut slot: Option<BoxStream> = Some(Box::pin(server));
    let config = SniffConfig::default();
    {
        client.write_all(&HTTP2[..40]).await.unwrap();
        let mut sniff = std::pin::pin!(tcp(&ctx, &config, &mut slot));
        assert!(sniff.as_mut().now_or_never().is_none());
        cancel.cancel();
        client.write_all(&HTTP2[40..]).await.unwrap();
        assert_eq!(sniff.now_or_never().unwrap().unwrap(), None);
    }
    client.shutdown().await.unwrap();
    let mut replayed = Vec::new();
    slot.unwrap().read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, HTTP2);
}

#[tokio::test]
async fn http2_validates_request_headers_and_falls_back_to_host() {
    let settings = &HTTP2[..http::PREFACE.len() + 9];
    let regular = b"\x82\x86\x84\x0f\x17\x0bexample.org";
    let padded = [&b"\x02\0\0\0\0\x01"[..], regular, b"\0\0"].concat();
    for (flags, stream, block, expected) in [
        (0x2c, 1, padded.as_slice(), Some("example.org")),
        (4, 2, regular.as_slice(), None),
        // Nonzero Content-Length with END_STREAM, and conflicting lengths.
        (5, 1, b"\x82\x86\x84\x0f\x0d\x011", None),
        (4, 1, b"\x82\x86\x84\x0f\x0d\x011\x0f\x0d\x012", None),
        (4, 1, &regular[1..], None),
        (4, 1, b"\x82\x86\x84\x00\x04Host\x0bexample.org", None),
        (4, 1, b"\x82\x86\x84\x01\x81\xff", None),
        (
            4,
            1,
            b"\x82\x86\x84\x01\x0bexample.org\x01\x0bexample.net",
            None,
        ),
    ] {
        let head = [0, 0, block.len() as u8, 1, flags, 0, 0, 0, stream];
        let input = [settings, &head, block].concat();
        let (ctx, _cancel) = Context::root();
        let (mut client, server) = tokio::io::duplex(256);
        let mut slot: Option<BoxStream> = Some(Box::pin(server));
        client.write_all(&input).await.unwrap();
        let info = tcp(&ctx, &SniffConfig::default(), &mut slot)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(
            info,
            expected.map(|domain| SniffInfo {
                protocol: SniffProtocol::Http2,
                domain: Some(domain.into())
            }),
            "{block:?}"
        );
    }
}

#[test]
fn dns_checks_the_whole_question_and_any_records_that_follow() {
    let mut edns = DNS.to_vec();
    edns[11] = 1;
    edns.extend_from_slice(b"\0\0\x29\x04\xd0\0\0\0\0\0\0");
    let mut extra = DNS.to_vec();
    extra.push(0);
    let mut looped = DNS[..12].to_vec();
    looped.extend_from_slice(b"\xc0\x0c\0\x01\0\x01");
    for (packet, expected) in [
        (DNS, true),
        (&edns, true),
        (&edns[..edns.len() - 1], false),
        (&extra, false),
        (&looped, false),
    ] {
        let result = classify::dns(packet, TransportProtocol::Udp);
        assert_eq!(
            matches!(
                result,
                Outcome::Found(SniffInfo {
                    protocol: SniffProtocol::Dns,
                    domain: None
                })
            ),
            expected
        );
    }
}
