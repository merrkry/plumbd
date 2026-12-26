use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::sync::watch;
use ts_runtime::network::{Addresses, Observer, dns};

/// Only changes that affect this interface, independent of path and peer churn.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Connecting,
    LoginRequired(String),
    Authorized,
    Ready {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
    },
    Unauthorized,
    Stopped,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkState {
    pub version: u64,
    pub state: State,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResolver {
    pub address: String,
    pub bootstrap: Vec<IpAddr>,
    pub use_with_exit_node: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsConfig {
    pub resolvers: Vec<DnsResolver>,
    pub fallback: Vec<DnsResolver>,
    pub routes: BTreeMap<String, Vec<DnsResolver>>,
    pub magic_dns: bool,
    pub search_domains: Vec<String>,
    pub records: Vec<(String, String, String)>,
    pub cert_domains: Vec<String>,
    pub exit_node_filtered_set: Vec<String>,
}

impl From<&dns::Config> for DnsConfig {
    fn from(config: &dns::Config) -> Self {
        fn servers(list: &[dns::Resolver]) -> Vec<DnsResolver> {
            list.iter()
                .map(|r| DnsResolver {
                    address: r.addr.clone(),
                    bootstrap: r.bootstrap.clone(),
                    use_with_exit_node: r.use_with_exit_node,
                })
                .collect()
        }
        Self {
            resolvers: servers(&config.resolvers),
            fallback: servers(&config.fallback),
            routes: config
                .routes
                .iter()
                .map(|(suffix, list)| (suffix.clone(), servers(list)))
                .collect(),
            magic_dns: config.magic_dns,
            search_domains: config.search_domains.clone(),
            records: config.records.clone(),
            cert_domains: config.cert_domains.clone(),
            exit_node_filtered_set: config.exit_node_filtered_set.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsState {
    pub version: u64,
    pub config: DnsConfig,
    pub stopped: bool,
}

#[derive(Default)]
pub(super) struct Snapshot {
    pub network: NetworkState,
    pub dns: DnsState,
}

pub(super) struct Publisher(pub watch::Sender<Snapshot>);

impl Publisher {
    fn update(&self, state: Option<State>, config: Option<DnsConfig>) {
        self.0.send_if_modified(|s| {
            if s.network.state == State::Stopped {
                return false;
            }
            let mut changed = false;
            if let Some(state) = state
                && state != s.network.state
                && !(state == State::Authorized && matches!(s.network.state, State::Ready { .. }))
            {
                s.network.state = state;
                s.network.version += 1;
                changed = true;
            }
            let stopped = s.network.state == State::Stopped;
            let config = match s.network.state {
                State::Stopped | State::Unauthorized | State::LoginRequired(_) => {
                    Some(DnsConfig::default())
                }
                _ => config,
            };
            if let Some(config) = config
                && (config != s.dns.config || stopped)
            {
                s.dns = DnsState {
                    version: s.dns.version + 1,
                    config,
                    stopped,
                };
                changed = true;
            }
            changed
        });
    }

    pub fn stop(&self) {
        self.update(Some(State::Stopped), None);
    }
}

impl Observer for Publisher {
    fn login(&self, url: &str) {
        self.update(Some(State::LoginRequired(url.to_owned())), None);
    }

    fn unauthorized(&self) {
        self.update(Some(State::Unauthorized), None);
    }

    fn authorized(&self) {
        self.update(Some(State::Authorized), None);
    }

    fn configure(&self, addresses: Option<Addresses>, dns: Option<&dns::Config>) {
        self.update(
            addresses.map(|(ipv4, ipv6)| State::Ready { ipv4, ipv6 }),
            dns.map(Into::into),
        );
    }
}

impl super::Tailnet {
    pub fn network(&self) -> NetworkState {
        self.updates.borrow().network.clone()
    }

    pub fn dns(&self) -> DnsState {
        self.updates.borrow().dns.clone()
    }

    /// Return the latest snapshot even if several updates occurred before this call.
    pub async fn wait_network(&self, version: u64) -> NetworkState {
        let mut rx = self.updates.clone();
        match rx
            .wait_for(|s| s.network.version != version || s.network.state == State::Stopped)
            .await
        {
            Ok(s) => s.network.clone(),
            Err(_) => NetworkState {
                version,
                state: State::Stopped,
            },
        }
    }

    pub async fn wait_dns(&self, version: u64) -> DnsState {
        let mut rx = self.updates.clone();
        match rx
            .wait_for(|s| s.dns.version != version || s.dns.stopped)
            .await
        {
            Ok(s) => s.dns.clone(),
            Err(_) => DnsState {
                version,
                stopped: true,
                ..Default::default()
            },
        }
    }
}
