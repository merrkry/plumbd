use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use plumbd_core::{Endpoint, box_stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use x25519_dalek::{PublicKey, StaticSecret};

#[test]
fn xray_maps_short_ids_to_uuid_v5() -> Result<()> {
    // xray uuid -i plumbd
    assert_eq!(
        user_id("plumbd")?,
        user_id("47569301-7060-5482-b97c-82d9f24498ca")?
    );
    assert!(user_id("").is_err());
    assert!(user_id(&"a".repeat(31)).is_err());
    Ok(())
}

#[tokio::test]
async fn request_allows_writes_before_response_and_preserves_coalesced_payload() -> Result<()> {
    for target in [
        Endpoint::domain("example.org", 443),
        Endpoint::Ip(([127, 0, 0, 1], 8080).into()),
        Endpoint::Ip(([0, 0, 0, 0, 0, 0, 0, 1], 53).into()),
        Endpoint::domain("v1.mux.cool", 666),
    ] {
        let (a, b) = duplex(128);
        let mut client = wire::request(box_stream(a), &[7; 16], &target).await?;
        client.write_all(b"ping").await?;
        let mut server = box_stream(b);
        match wire::accept(&mut server, &[7; 16]).await? {
            wire::Command::Tcp(peer) => assert_eq!(peer, target),
            wire::Command::Xudp => assert!(plumbd_proto::uot::Xudp::is_destination(&target)),
            wire::Command::Udp(_) => panic!("unexpected native UDP request"),
        }
        let mut buf = [0; 4];
        server.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").await?;
        client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"pong");
    }
    Ok(())
}

#[tokio::test]
async fn rejects_bad_authentication_flow_and_command_without_response() -> Result<()> {
    for (index, value) in [(0, 1), (3, 1), (17, 1), (18, 4)] {
        let mut header = [0; 19];
        header[18] = 3;
        header[index] = value;
        let (mut client, server) = duplex(64);
        client.write_all(&header).await?;
        client.shutdown().await?;
        assert!(
            wire::accept(&mut box_stream(server), &[0; 16])
                .await
                .is_err()
        );
        assert_eq!(client.read(&mut [0]).await?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn native_udp_leaves_datagram_prefix_intact() -> Result<()> {
    let (mut client, server) = duplex(64);
    let mut request = vec![0; 18];
    request.extend([2, 0, 53, 1, 1, 2, 3, 4, 0, 1, 42]);
    client.write_all(&request).await?;
    let mut server = box_stream(server);
    let wire::Command::Udp(peer) = wire::accept(&mut server, &[0; 16]).await? else {
        panic!("expected UDP")
    };
    assert_eq!(peer, Endpoint::Ip(([1, 2, 3, 4], 53).into()));
    assert_eq!(server.read_u16().await?, 1);
    assert_eq!(server.read_u8().await?, 42);
    Ok(())
}

fn peers(mode: &str) -> Result<(encryption::Client, encryption::Server)> {
    let key = StaticSecret::random();
    let prefix = format!("mlkem768x25519plus.{mode}");
    let public = URL_SAFE_NO_PAD.encode(PublicKey::from(&key).as_bytes());
    let private = URL_SAFE_NO_PAD.encode(key.to_bytes());
    let client = encryption::Client::new(&format!("{prefix}.0rtt.{public}"))?
        .ok_or(ProtoError::AuthFailed)?;
    let server = encryption::Server::new(&format!("{prefix}.600s.{private}"))?
        .ok_or(ProtoError::AuthFailed)?;
    Ok((client, server))
}

async fn exchange(client: &encryption::Client, server: &encryption::Server) -> Result<()> {
    let (a, b) = duplex(8192);
    let (mut up, mut down) =
        tokio::try_join!(client.connect(box_stream(a)), server.accept(box_stream(b)))?;
    up.write_all(b"first").await?;
    up.flush().await?;
    let mut buf = [0; 5];
    down.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"first");
    down.write_all(b"reply").await?;
    down.flush().await?;
    up.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"reply");
    Ok(())
}

#[tokio::test]
async fn resumed_hello_replays_are_rejected_and_stale_tickets_are_forgotten() -> Result<()> {
    let (client, server) = peers("random")?;
    exchange(&client, &server).await?;
    exchange(&client, &server).await?;
    let (a, mut b) = duplex(8192);
    // A resumed connection can write before receiving a single byte.
    let mut early = futures_util::FutureExt::now_or_never(client.connect(box_stream(a)))
        .ok_or(ProtoError::AuthFailed)??;
    early.write_all(b"early").await?;
    early.flush().await?;
    let mut hello = [0; 16 + 32 + 18 + 32];
    b.read_exact(&mut hello).await?;
    let (mut a, replay) = duplex(8192);
    a.write_all(&hello).await?;
    a.shutdown().await?;
    let (mut proxy, recipient) = duplex(8192);
    proxy.write_all(&hello).await?;
    let _accepted = server.accept(box_stream(recipient)).await?;
    assert!(server.accept(box_stream(replay)).await.is_err());
    drop(b);
    assert!(early.read_exact(&mut [0; 1]).await.is_err());
    drop(early);
    // Without a cached ticket the next connect needs the server exchange.
    let (fresh, _peer) = duplex(8192);
    assert!(futures_util::FutureExt::now_or_never(client.connect(box_stream(fresh))).is_none());
    exchange(&client, &server).await?;
    Ok(())
}

#[tokio::test]
async fn mismatched_static_keys_fail_before_application_data() -> Result<()> {
    let (client, _) = peers("native")?;
    let (_, server) = peers("native")?;
    let (a, b) = duplex(8192);
    let (a, b) = tokio::join!(client.connect(box_stream(a)), server.accept(box_stream(b)));
    assert!(a.is_err() && b.is_err());
    Ok(())
}

#[test]
fn encryption_profiles_reject_unsupported_options_and_malformed_keys() {
    for config in [
        "",
        "mlkem768x25519plus.native.0rtt.bad!",
        "mlkem768x25519plus.native.600s.eA",
        "other.native.1rtt.eA",
    ] {
        assert!(encryption::Client::new(config).is_err());
        assert!(encryption::Server::new(config).is_err());
    }
}
