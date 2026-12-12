use crate::{
    PolicyState,
    bindings::rules::{self, LoadError},
};
use plumbd_rules::{DomainSet, Error, Format, GeoIp, GeoSite, IpSet, MAX_INPUT, Selector};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::oneshot;
use wasmtime::{
    StoreContextMut,
    component::{Accessor, HasSelf, Resource, Source, StreamConsumer, StreamReader, StreamResult},
};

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

struct Input {
    data: Vec<u8>,
    done: Option<oneshot::Sender<Result<Vec<u8>>>>,
}

impl StreamConsumer<PolicyState> for Input {
    type Item = u8;
    fn poll_consume<'a>(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        store: StoreContextMut<'a, PolicyState>,
        source: Source<'a, u8>,
        _: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let mut src = source.as_direct(store);
        let chunk = src.remaining()?;
        if chunk.len() > MAX_INPUT - self.data.len() {
            if let Some(tx) = self.done.take() {
                let _ = tx.send(Err(LoadError::LimitExceeded("input".into())));
            }
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        let n = chunk.len();
        self.data.extend_from_slice(chunk);
        src.mark_read(n);
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

// Wasmtime drops the consumer when the producer closes its stream.
impl Drop for Input {
    fn drop(&mut self) {
        if let Some(tx) = self.done.take() {
            let _ = tx.send(Ok(std::mem::take(&mut self.data)));
        }
    }
}

async fn read(store: &Store, stream: StreamReader<u8>) -> Result<Vec<u8>> {
    let (tx, rx) = oneshot::channel();
    store
        .with(|mut ctx| {
            stream.pipe(
                &mut ctx,
                Input {
                    data: Vec::new(),
                    done: Some(tx),
                },
            )
        })
        .map_err(io)?;
    rx.await.map_err(io)?
}

async fn build<T: Send + 'static>(
    store: &Store,
    work: impl FnOnce() -> std::result::Result<T, Error> + Send + 'static,
) -> Result<Resource<T>> {
    let item = tokio::task::spawn_blocking(work).await.map_err(io)??;
    store.with(|mut ctx| ctx.get().table.push(item)).map_err(io)
}

impl rules::Host for PolicyState {}

impl rules::HostWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn load_geosite(store: &Store, stream: StreamReader<u8>) -> Result<Resource<GeoSite>> {
        let data = read(store, stream).await?;
        build(store, move || GeoSite::load(data.into())).await
    }

    async fn load_geoip(store: &Store, stream: StreamReader<u8>) -> Result<Resource<GeoIp>> {
        let data = read(store, stream).await?;
        build(store, move || GeoIp::load(data.into())).await
    }

    async fn load_domains(
        store: &Store,
        format: rules::Format,
        stream: StreamReader<u8>,
    ) -> Result<Resource<DomainSet>> {
        let data = read(store, stream).await?;
        build(store, move || DomainSet::load(format.into(), &data)).await
    }

    async fn load_ips(
        store: &Store,
        format: rules::Format,
        stream: StreamReader<u8>,
    ) -> Result<Resource<IpSet>> {
        let data = read(store, stream).await?;
        build(store, move || IpSet::load(format.into(), &data)).await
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
        let ip = match ip {
            rules::IpAddress::V4(v) => Ipv4Addr::from_bits(v).into(),
            rules::IpAddress::V6((hi, lo)) => {
                Ipv6Addr::from_bits((u128::from(hi) << 64) | u128::from(lo)).into()
            }
        };
        Ok(self.table.get(&r)?.matches(ip))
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
