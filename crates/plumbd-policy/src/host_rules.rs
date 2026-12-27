use crate::{
    PolicyState,
    bindings::rules::{self, LoadError},
};
use bytes::Bytes;
use plumbd_rules::{DomainSet, Error, Format, GeoIp, GeoSite, IpSet, MAX_INPUT, RuleSet, Selector};
use wasmtime::component::{Accessor, HasSelf, Resource};

type Store = Accessor<PolicyState, HasSelf<PolicyState>>;
type Result<T> = std::result::Result<T, LoadError>;

impl From<Error> for LoadError {
    fn from(err: Error) -> Self {
        match err {
            Error::Unsupported(msg) => Self::Unsupported(msg.into()),
            Error::NotFound(key) => Self::NotFound(key),
            Error::Limit(msg) => Self::LimitExceeded(msg.into()),
            _ => Self::InvalidData(err.to_string()),
        }
    }
}

impl From<rules::Format> for Format {
    fn from(format: rules::Format) -> Self {
        match format {
            rules::Format::Mrs => Self::Mrs,
            rules::Format::Srs => Self::Srs,
        }
    }
}

fn io(err: impl std::fmt::Display) -> LoadError {
    LoadError::Io(err.to_string())
}

fn input(store: &Store, blob: Resource<Bytes>) -> Result<Bytes> {
    store
        .with(|mut ctx| ctx.get().table.get(&blob).cloned())
        .map_err(io)
}

async fn build<T: Send + 'static>(
    store: &Store,
    work: impl FnOnce() -> std::result::Result<T, Error> + Send + 'static,
) -> Result<Resource<T>> {
    let task = store
        .with(|mut ctx| ctx.get().driver_ctx.spawn_blocking(work))
        .map_err(io)?;
    let item = task.await.map_err(io)??;
    store.with(|mut ctx| ctx.get().table.push(item)).map_err(io)
}

impl rules::Host for PolicyState {
    fn input_limit(&mut self) -> u64 {
        MAX_INPUT as u64
    }
}

impl rules::HostWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn load_geosite(store: &Store, blob: Resource<Bytes>) -> Result<Resource<GeoSite>> {
        let data = input(store, blob)?;
        build(store, move || GeoSite::load(data)).await
    }

    async fn load_geoip(store: &Store, blob: Resource<Bytes>) -> Result<Resource<GeoIp>> {
        let data = input(store, blob)?;
        build(store, move || GeoIp::load(data)).await
    }

    async fn load_domains(
        store: &Store,
        format: rules::Format,
        blob: Resource<Bytes>,
    ) -> Result<Resource<DomainSet>> {
        let data = input(store, blob)?;
        build(store, move || DomainSet::load(format.into(), &data)).await
    }

    async fn load_ips(
        store: &Store,
        format: rules::Format,
        blob: Resource<Bytes>,
    ) -> Result<Resource<IpSet>> {
        let data = input(store, blob)?;
        build(store, move || IpSet::load(format.into(), &data)).await
    }

    async fn load_rules(
        store: &Store,
        format: rules::Format,
        blob: Resource<Bytes>,
    ) -> Result<Resource<RuleSet>> {
        let data = input(store, blob)?;
        build(store, move || RuleSet::load(format.into(), &data)).await
    }
}

impl rules::HostRuleSet for PolicyState {
    fn drop(&mut self, r: Resource<RuleSet>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }

    fn matches_domain(&mut self, r: Resource<RuleSet>, domain: String) -> wasmtime::Result<bool> {
        Ok(self.table.get(&r)?.matches_domain(&domain))
    }

    fn matches_ip(&mut self, r: Resource<RuleSet>, ip: rules::IpAddress) -> wasmtime::Result<bool> {
        Ok(self.table.get(&r)?.matches_ip(ip.into()))
    }
}

impl rules::HostGeosite for PolicyState {
    fn drop(&mut self, r: Resource<GeoSite>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }
}

impl rules::HostGeoip for PolicyState {
    fn drop(&mut self, r: Resource<GeoIp>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }
}

impl rules::HostGeositeWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn select(
        store: &Store,
        r: Resource<GeoSite>,
        selectors: Vec<rules::Selector>,
    ) -> Result<Resource<DomainSet>> {
        let db = store
            .with(|mut ctx| ctx.get().table.get(&r).cloned())
            .map_err(io)?;
        build(store, move || {
            let categories = selectors
                .into_iter()
                .map(|s| Selector {
                    category: s.category,
                    attributes: s.attributes,
                })
                .collect::<Vec<_>>();
            db.select(&categories)
        })
        .await
    }
}

impl rules::HostGeoipWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn select(
        store: &Store,
        r: Resource<GeoIp>,
        categories: Vec<String>,
    ) -> Result<Resource<IpSet>> {
        let db = store
            .with(|mut ctx| ctx.get().table.get(&r).cloned())
            .map_err(io)?;
        build(store, move || db.select(&categories)).await
    }
}

impl rules::HostDomainSet for PolicyState {
    fn drop(&mut self, r: Resource<DomainSet>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }

    fn matches(&mut self, r: Resource<DomainSet>, domain: String) -> wasmtime::Result<bool> {
        Ok(self.table.get(&r)?.matches(&domain))
    }
}

impl rules::HostIpSet for PolicyState {
    fn drop(&mut self, r: Resource<IpSet>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }

    fn matches(&mut self, r: Resource<IpSet>, ip: rules::IpAddress) -> wasmtime::Result<bool> {
        Ok(self.table.get(&r)?.matches(ip.into()))
    }
}

fn inputs<T: Clone + Send + 'static>(store: &Store, sets: Vec<Resource<T>>) -> Result<Vec<T>> {
    store.with(|mut ctx| {
        let table = &ctx.get().table;
        sets.iter()
            .map(|r| table.get(r).cloned().map_err(io))
            .collect()
    })
}

impl rules::HostDomainSetWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn union(store: &Store, sets: Vec<Resource<DomainSet>>) -> Result<Resource<DomainSet>> {
        let sets = inputs(store, sets)?;
        build(store, move || Ok(DomainSet::union(&sets))).await
    }
}

impl rules::HostIpSetWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn union(store: &Store, sets: Vec<Resource<IpSet>>) -> Result<Resource<IpSet>> {
        let sets = inputs(store, sets)?;
        build(store, move || Ok(IpSet::union(&sets))).await
    }
}
