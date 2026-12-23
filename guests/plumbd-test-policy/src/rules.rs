use plumbd_policy_sdk::{
    Blob,
    filesystem::{Descriptor, DescriptorFlags, OpenFlags, PathFlags},
    preopens,
    rules::{
        DomainSet, FetchError, Format, Geoip, Geosite, IpSet, LoadError, Remote, RuleSet,
        Subscription, input_limit,
    },
    storage::StorageError,
    types::Outbound,
};

pub struct Allow {
    pub domains: DomainSet,
    pub ips: IpSet,
}

async fn read_rule(dir: &Descriptor, name: &str) -> Result<Blob, FetchError> {
    let file = dir
        .open_at(
            PathFlags::empty(),
            name.into(),
            OpenFlags::empty(),
            DescriptorFlags::READ,
        )
        .await
        .map_err(|e| LoadError::Io(format!("{e:?}")))?;
    Ok(Blob::from_file(&file, input_limit()).await?)
}

pub async fn load(outbound: &Outbound, authority: &str) -> Result<Allow, FetchError> {
    let (dir, _) = preopens::get_directories()
        .into_iter()
        .find(|(_, path)| path == "/rules")
        .ok_or_else(|| LoadError::Io("missing /rules".into()))?;
    let data = read_rule(&dir, "geoip.dat").await?;
    let ips = Geoip::load(&data).await?.select(["test"]).await?;

    let data = read_rule(&dir, "adguard.srs").await?;
    let adguard = DomainSet::load(Format::Srs, &data).await?;
    for _ in 0..2 {
        assert!(adguard.matches("www.example.org"));
        assert!(!adguard.matches("allow.example.org"));
        assert!(adguard.matches("ex123le.io"));
        assert!(!adguard.matches("notexample.org"));
    }

    let data = read_rule(&dir, "mixed.srs").await?;
    let mixed = RuleSet::load(Format::Srs, &data).await?;
    drop(data);
    for _ in 0..2 {
        assert!(mixed.matches_domain("WWW.EXAMPLE.ORG."));
        assert!(!mixed.matches_domain("skip.example.org"));
        assert!(mixed.matches_ip([198, 51, 100, 42].into()));
        assert!(!mixed.matches_ip([198, 51, 100, 128].into()));
        assert!(mixed.matches_ip([0x2001, 0xdb8, 1, 0, 0, 0, 0, 1].into()));
        // Identical key bytes in the two caches must give independent answers.
        assert!(mixed.matches_domain("abcd"));
        assert!(!mixed.matches_ip((*b"abcd").into()));
    }

    let db = Remote::new(&format!("http://{authority}/geosite.dat"))?
        .via(outbound)
        .load(Geosite::load)
        .await?;
    let truncated = Remote::new(&format!("http://{authority}/truncated"))?
        .via(outbound)
        .load(Geosite::load)
        .await;
    assert!(matches!(
        truncated,
        Err(FetchError::Storage(StorageError::Io(_)))
    ));
    let first = db.select(["one"]).await?;
    let second = db.select(["two"]).await?;
    assert!(first.matches("a.local"));
    assert!(!second.matches("a.local"));
    let domains = DomainSet::union([&first, &second]).await?;
    assert!(domains.matches("a.local"));
    Ok(Allow { domains, ips })
}

pub async fn updates(outbound: &Outbound, url: &str, phase: &str) -> Result<(), FetchError> {
    let mut feed = Subscription::cached("sites", async |source| {
        Geosite::load(source).await?.select(["one"]).await
    })?;
    if phase == "offline" {
        let Some(restored) = feed.restore().await? else {
            panic!("missing replacement");
        };
        assert!(restored.matches("b.local"));

        // A custom producer can parse and install the same bytes offline.
        let (mut writer, reader) = plumbd_policy_sdk::wit_stream::new();
        plumbd_policy_sdk::spawn_local(async move {
            let bytes = b"\x0a\x12\x0a\x03ONE\x12\x0b\x08\x03\x12\x07c.local";
            assert!(writer.write_all(bytes.to_vec()).await.is_empty());
        });
        let blob = Blob::read(reader, input_limit()).await?;
        let db = Geosite::load(&blob).await?;
        assert!(db.select(["one"]).await?.matches("c.local"));
        let installed = feed.install(&blob).await?;
        assert!(installed.matches("c.local"));
        assert!(
            feed.restore()
                .await?
                .is_some_and(|set| set.matches("c.local"))
        );
        return Ok(());
    }
    let request = Remote::new(url)?
        .via(outbound)
        .header("X-Feed", "test")
        .basic_auth("user", "p:ass")?
        .query("key", "a &+?");
    let initial = feed.load(&request).await?;
    assert!(initial.matches("a.local"));
    assert!(feed.last_checked().is_some());
    match phase {
        "write" => {
            let last_success = feed.last_checked();
            assert!(matches!(
                feed.refresh(&request).await,
                Err(FetchError::Load(LoadError::NotFound(_)))
            ));
            assert!(matches!(
                feed.refresh(&request.clone().size_limit(4)).await,
                Err(FetchError::Storage(StorageError::LimitExceeded))
            ));
            assert!(matches!(
                feed.refresh(&request).await,
                Err(FetchError::Status(401))
            ));
            assert_eq!(feed.last_checked(), last_success);
        }
        "update" => {
            assert!(feed.refresh(&request).await?.is_none());
            let Some(replacement) = feed.refresh(&request).await? else {
                panic!("expected a new rule set");
            };
            assert!(replacement.matches("b.local"));
            assert!(!replacement.matches("a.local"));
            assert!(initial.matches("a.local"));
            assert!(feed.refresh(&request).await?.is_none());
        }
        _ => panic!("unknown rule update phase"),
    }
    Ok(())
}
