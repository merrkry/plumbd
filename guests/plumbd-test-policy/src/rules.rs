use plumbd_policy_sdk::{
    HttpRequest, engine,
    filesystem::{DescriptorFlags, OpenFlags, PathFlags},
    http_types::{Method, Scheme},
    preopens,
    rules::{DomainSet, Geoip, Geosite, IpSet, LoadError, Source},
    types::Outbound,
};

pub struct Allow {
    pub domains: DomainSet,
    pub ips: IpSet,
}

pub async fn load(outbound: &Outbound, authority: &str) -> Result<Allow, LoadError> {
    let (dir, _) = preopens::get_directories()
        .into_iter()
        .find(|(_, path)| path == "/rules")
        .ok_or_else(|| LoadError::Io("missing /rules".into()))?;
    let file = dir
        .open_at(
            PathFlags::empty(),
            "geoip.dat".into(),
            OpenFlags::empty(),
            DescriptorFlags::READ,
        )
        .await
        .map_err(|e| LoadError::Io(format!("{e:?}")))?;
    let ips = Geoip::load(Source::File(&file))
        .await?
        .select(vec!["test".into()])
        .await?;

    let db = fetch(outbound, authority, "/geosite.dat").await?;
    if fetch(outbound, authority, "/truncated").await.is_ok() {
        return Err(LoadError::Io("truncated HTTP response accepted".into()));
    }
    let first = db.select(vec!["one".into()]).await?;
    let second = db.select(vec!["two".into()]).await?;
    assert!(first.matches("a.local"));
    assert!(!second.matches("a.local"));
    let domains = DomainSet::union(vec![&first, &second]).await?;
    assert!(domains.matches("a.local"));
    Ok(Allow { domains, ips })
}

async fn fetch(outbound: &Outbound, authority: &str, path: &str) -> Result<Geosite, LoadError> {
    let req = HttpRequest::new(Method::Get, Scheme::Http, authority, path)
        .body(None)
        .map_err(|e| LoadError::Io(format!("{e:?}")))?;
    let response = engine::send_http(outbound, req)
        .await
        .map_err(|e| LoadError::Io(format!("{e:?}")))?;
    Geosite::load(Source::Http(response)).await
}
