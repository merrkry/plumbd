//! A stopped node is a normal terminal state for policy tasks.
use crate::{PolicyState, bindings::types};
use wasmtime::component::{Accessor, HasSelf, Resource};

#[cfg(feature = "tailscale")]
pub use plumbd_engine::tailscale::Tailnet as Control;

#[cfg(not(feature = "tailscale"))]
#[derive(Clone)]
pub enum Control {}

#[cfg(not(feature = "tailscale"))]
pub(crate) fn disabled() -> types::EngineError {
    types::EngineError::Other("Tailscale requires the `tailscale` feature".into())
}

#[cfg(feature = "tailscale")]
impl From<plumbd_engine::tailscale::NetworkState> for types::TailscaleNetwork {
    fn from(network: plumbd_engine::tailscale::NetworkState) -> Self {
        use plumbd_engine::tailscale::State;
        use types::TailscaleState as W;
        let state = match network.state {
            State::Connecting => W::Connecting,
            State::LoginRequired(url) => W::LoginRequired(url),
            State::Authorized => W::Authorized,
            State::Ready { ipv4, ipv6 } => {
                let bits = ipv6.to_bits();
                W::Ready(types::TailscaleAddresses {
                    ipv4: ipv4.to_bits(),
                    ipv6: ((bits >> 64) as u64, bits as u64),
                })
            }
            State::Unauthorized => W::Unauthorized,
            State::Stopped => W::Stopped,
        };
        Self {
            version: network.version,
            state,
        }
    }
}

#[cfg(feature = "tailscale")]
impl From<plumbd_engine::tailscale::DnsState> for types::TailscaleDns {
    fn from(dns: plumbd_engine::tailscale::DnsState) -> Self {
        fn servers(
            list: Vec<plumbd_engine::tailscale::DnsResolver>,
        ) -> Vec<types::TailscaleDnsResolver> {
            list.into_iter()
                .map(|r| types::TailscaleDnsResolver {
                    address: r.address,
                    bootstrap: r.bootstrap.into_iter().map(Into::into).collect(),
                    use_with_exit_node: r.use_with_exit_node,
                })
                .collect()
        }
        let c = dns.config;
        Self {
            version: dns.version,
            stopped: dns.stopped,
            magic_dns: c.magic_dns,
            resolvers: servers(c.resolvers),
            fallback: servers(c.fallback),
            routes: c
                .routes
                .into_iter()
                .map(|(suffix, list)| (suffix, servers(list)))
                .collect(),
            search_domains: c.search_domains,
            records: c.records,
            cert_domains: c.cert_domains,
            exit_node_filtered_set: c.exit_node_filtered_set,
        }
    }
}

impl types::HostTailscaleControl for PolicyState {
    fn duplicate(&mut self, r: Resource<Control>) -> wasmtime::Result<Resource<Control>> {
        let control = self.table.get(&r)?;
        #[cfg(feature = "tailscale")]
        {
            Ok(self.table.push(control.clone())?)
        }
        #[cfg(not(feature = "tailscale"))]
        match *control {}
    }

    fn resolver(
        &mut self,
        r: Resource<Control>,
    ) -> Result<Resource<plumbd_engine::ResolverHandle>, types::EngineError> {
        #[cfg(feature = "tailscale")]
        {
            let (control, _) = self.operation(&r)?;
            let resolver = self
                .engine
                .create_resolver(std::sync::Arc::new(control))
                .map_err(crate::bindings::map_engine_error)?;
            self.push(resolver)
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = r;
            Err(disabled())
        }
    }

    fn network(&mut self, r: Resource<Control>) -> wasmtime::Result<types::TailscaleNetwork> {
        let control = self.table.get(&r)?;
        #[cfg(feature = "tailscale")]
        {
            Ok(control.network().into())
        }
        #[cfg(not(feature = "tailscale"))]
        match *control {}
    }

    fn dns(&mut self, r: Resource<Control>) -> wasmtime::Result<types::TailscaleDns> {
        let control = self.table.get(&r)?;
        #[cfg(feature = "tailscale")]
        {
            Ok(control.dns().into())
        }
        #[cfg(not(feature = "tailscale"))]
        match *control {}
    }

    fn drop(&mut self, r: Resource<Control>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }
}

impl types::HostTailscaleControlWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn wait_network(
        accessor: &Accessor<PolicyState, Self>,
        r: Resource<Control>,
        version: u64,
    ) -> types::TailscaleNetwork {
        #[cfg(feature = "tailscale")]
        if let Ok((control, ctx)) = accessor.with(|mut store| store.get().operation(&r))
            && let Ok(network) = ctx.run(control.wait_network(version)).await
        {
            return network.into();
        }
        #[cfg(not(feature = "tailscale"))]
        let _ = (accessor, r);
        types::TailscaleNetwork {
            version,
            state: types::TailscaleState::Stopped,
        }
    }

    async fn wait_dns(
        accessor: &Accessor<PolicyState, Self>,
        r: Resource<Control>,
        version: u64,
    ) -> types::TailscaleDns {
        #[cfg(feature = "tailscale")]
        if let Ok((control, ctx)) = accessor.with(|mut store| store.get().operation(&r))
            && let Ok(dns) = ctx.run(control.wait_dns(version)).await
        {
            return dns.into();
        }
        #[cfg(not(feature = "tailscale"))]
        let _ = (accessor, r);
        types::TailscaleDns {
            version,
            stopped: true,
            magic_dns: false,
            resolvers: vec![],
            fallback: vec![],
            routes: vec![],
            search_domains: vec![],
            records: vec![],
            cert_domains: vec![],
            exit_node_filtered_set: vec![],
        }
    }
}
