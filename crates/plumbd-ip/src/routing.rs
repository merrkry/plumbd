//! Configuration is compiled before publication. Packet lookup and socket
//! source selection each read one consistent view of the stack.
use crate::{Handler, InterfaceId, IpCidr, stack::Decision, unicast};
use parking_lot::RwLock;
use plumbd_netstack::wire::IpAddress;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// Validate incoming source addresses against the stack's current originated routes.
/// Loose accepts any unicast return path. Strict requires the receiving interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RpFilter {
    #[default]
    Disabled,
    Loose,
    Strict,
}

/// A policy-chosen number in one stack. Replacing a table preserves its ID.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TableId(u32);

impl TableId {
    pub const LOCAL: Self = Self(255);
    pub const MAIN: Self = Self(254);

    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub destination: IpCidr,
    pub interface: InterfaceId,
}

impl Route {
    pub fn new(destination: IpCidr, interface: impl Into<InterfaceId>) -> Self {
        Self {
            destination,
            interface: interface.into(),
        }
    }

    pub fn default_v4(interface: impl Into<InterfaceId>) -> Self {
        Self::new(IpCidr::new(Ipv4Addr::UNSPECIFIED.into(), 0), interface)
    }

    pub fn default_v6(interface: impl Into<InterfaceId>) -> Self {
        Self::new(IpCidr::new(Ipv6Addr::UNSPECIFIED.into(), 0), interface)
    }
}

/// Longest prefix wins. Equally specific routes retain insertion order.
#[derive(Clone, Default)]
pub struct RouteTable(Vec<Route>);

impl RouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, route: Route) {
        self.0.push(route);
    }

    pub fn routes(&self) -> &[Route] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    All,
    From(InterfaceId),
    Originated,
}

#[derive(Clone)]
pub enum Action<H> {
    Lookup(TableId),
    Intercept(H),
    Drop,
}

/// A matching rule drops traffic unless given a lookup or interception action.
/// Interception applies only to ingress, even with an all-origins selector.
#[derive(Clone)]
pub struct Rule<H> {
    pub origin: Origin,
    pub destination: Option<IpCidr>,
    pub action: Action<H>,
}

impl<H> Rule<H> {
    pub fn all() -> Self {
        Self {
            origin: Origin::All,
            destination: None,
            action: Action::Drop,
        }
    }

    pub fn from(interface: impl Into<InterfaceId>) -> Self {
        Self {
            origin: Origin::From(interface.into()),
            ..Self::all()
        }
    }

    pub fn originated() -> Self {
        Self {
            origin: Origin::Originated,
            ..Self::all()
        }
    }

    pub fn to(mut self, prefix: IpCidr) -> Self {
        self.destination = Some(prefix);
        self
    }

    pub fn lookup(mut self, table: TableId) -> Self {
        self.action = Action::Lookup(table);
        self
    }

    pub fn intercept(mut self, handler: impl Into<H>) -> Self {
        self.action = Action::Intercept(handler.into());
        self
    }
}

/// A complete configuration. An unsuccessful lookup continues to the next
/// matching rule. Unmatched traffic is dropped except for existing interceptions.
/// Explicit drops and reverse path checks also apply to existing interceptions.
#[derive(Clone)]
pub struct Routing<H> {
    filters: HashMap<InterfaceId, RpFilter>,
    addresses: Vec<(InterfaceId, IpCidr)>,
    tables: BTreeMap<TableId, RouteTable>,
    rules: Vec<Rule<H>>,
}

impl<H> Default for Routing<H> {
    fn default() -> Self {
        Self {
            filters: Default::default(),
            addresses: Vec::new(),
            tables: BTreeMap::new(),
            rules: vec![
                Rule::all().lookup(TableId::LOCAL),
                Rule::originated().lookup(TableId::MAIN),
            ],
        }
    }
}

impl<H> Routing<H> {
    pub fn intercept_all(handler: impl Into<H>) -> Self {
        let mut routing = Self::default();
        routing.replace_rules([Rule::all().intercept(handler)]);
        routing
    }

    pub fn set_rp_filter(&mut self, interface: impl Into<InterfaceId>, filter: RpFilter) {
        self.filters.insert(interface.into(), filter);
    }

    pub fn rp_filter(&self, interface: impl Into<InterfaceId>) -> RpFilter {
        self.filters
            .get(&interface.into())
            .copied()
            .unwrap_or_default()
    }

    pub fn addresses(&self) -> &[(InterfaceId, IpCidr)] {
        &self.addresses
    }

    pub fn add_address(
        &mut self,
        interface: impl Into<InterfaceId>,
        prefix: IpCidr,
    ) -> Result<(), String> {
        let interface = interface.into();
        if !unicast(prefix.address()) {
            return Err("local IP address must be unicast".into());
        }
        if self
            .addresses
            .iter()
            .any(|(id, addr)| *id == interface && addr.address() == prefix.address())
        {
            return Err("duplicate local IP address on interface".into());
        }
        self.addresses.push((interface, prefix));
        Ok(())
    }

    pub fn remove_address(&mut self, interface: impl Into<InterfaceId>, prefix: IpCidr) {
        let interface = interface.into();
        self.addresses.retain(|entry| *entry != (interface, prefix));
    }

    pub fn table(&self, id: TableId) -> Option<&RouteTable> {
        self.tables.get(&id)
    }

    /// Only explicit routes are replaced. Address-derived routes are rebuilt on apply.
    pub fn replace_table(&mut self, id: TableId, table: RouteTable) {
        self.tables.insert(id, table);
    }

    pub fn rules(&self) -> &[Rule<H>] {
        &self.rules
    }

    pub fn replace_rules(&mut self, rules: impl IntoIterator<Item = Rule<H>>) {
        self.rules = rules.into_iter().collect();
    }
}

struct Compiled {
    filters: Vec<RpFilter>,
    addresses: Vec<Vec<IpAddress>>,
    tables: BTreeMap<TableId, Vec<(IpCidr, usize)>>,
    rules: Vec<Rule<Handler>>,
}

impl Compiled {
    fn egress(&self, peer: IpAddress) -> Option<usize> {
        match self.lookup(Origin::Originated, peer) {
            Decision::Forward(index) => Some(index),
            _ => None,
        }
    }

    fn accepts(&self, ingress: usize, source: IpAddress) -> bool {
        match self.filters[ingress] {
            RpFilter::Disabled => true,
            RpFilter::Loose => self.egress(source).is_some(),
            RpFilter::Strict => self.egress(source) == Some(ingress),
        }
    }

    fn lookup(&self, origin: Origin, destination: IpAddress) -> Decision {
        for rule in &self.rules {
            if (rule.origin != Origin::All && rule.origin != origin)
                || rule
                    .destination
                    .is_some_and(|p| !p.contains_addr(&destination))
            {
                continue;
            }
            match &rule.action {
                Action::Drop => return Decision::Reject,
                Action::Intercept(handler) => return Decision::Intercept(handler.clone()),
                Action::Lookup(TableId::LOCAL) => {
                    if self
                        .addresses
                        .iter()
                        .any(|addresses| addresses.contains(&destination))
                    {
                        return Decision::Local;
                    }
                }
                Action::Lookup(id) => {
                    if let Some((_, index)) = self.tables.get(id).and_then(|routes| {
                        routes
                            .iter()
                            .find(|(prefix, _)| prefix.contains_addr(&destination))
                    }) {
                        return Decision::Forward(*index);
                    }
                }
            }
        }
        Decision::Drop
    }
}

#[derive(Clone)]
pub struct Router {
    interfaces: Arc<[InterfaceId]>,
    current: Arc<RwLock<Compiled>>,
    can_reject: Arc<AtomicBool>,
    changes: tokio::sync::watch::Sender<()>,
}

impl Router {
    pub(crate) fn new(interfaces: Arc<[InterfaceId]>) -> Self {
        let current = Compiled {
            filters: vec![RpFilter::Disabled; interfaces.len()],
            addresses: vec![Vec::new(); interfaces.len()],
            tables: BTreeMap::new(),
            rules: Vec::new(),
        };
        Self {
            interfaces,
            current: Arc::new(RwLock::new(current)),
            can_reject: Arc::new(AtomicBool::new(false)),
            changes: tokio::sync::watch::Sender::new(()),
        }
    }

    pub fn interfaces(&self) -> impl Iterator<Item = InterfaceId> + '_ {
        self.interfaces.iter().copied()
    }

    pub(crate) fn index(&self, id: InterfaceId) -> Option<usize> {
        self.interfaces().position(|i| i == id)
    }

    pub fn apply(&self, routing: &Routing<Handler>) -> Result<(), String> {
        self.apply_with(routing, |handler, _| handler.clone())
    }

    /// Bind intercepted sessions to their actual ingress at publication time.
    pub fn apply_with<H>(
        &self,
        routing: &Routing<H>,
        bind: impl Fn(&H, InterfaceId) -> Handler,
    ) -> Result<(), String> {
        let index = |id| {
            self.index(id)
                .ok_or_else(|| format!("unknown IP interface {}", id.get()))
        };
        let mut next = Compiled {
            filters: vec![RpFilter::Disabled; self.interfaces.len()],
            addresses: vec![Vec::new(); self.interfaces.len()],
            tables: BTreeMap::new(),
            rules: Vec::with_capacity(routing.rules.len()),
        };
        for (&id, &filter) in &routing.filters {
            next.filters[index(id)?] = filter;
        }
        for (&id, table) in &routing.tables {
            if id == TableId::LOCAL {
                return Err("the local table is derived from assigned addresses".into());
            }
            let entries = next.tables.entry(id).or_default();
            for route in table.routes() {
                entries.push((route.destination, index(route.interface)?));
            }
        }
        for &(id, prefix) in &routing.addresses {
            let i = index(id)?;
            next.addresses[i].push(prefix.address());
            next.tables
                .entry(TableId::MAIN)
                .or_default()
                .push((prefix, i));
        }
        for entries in next.tables.values_mut() {
            entries.sort_by_key(|(prefix, _)| Reverse(prefix.prefix_len()));
        }
        for rule in routing.rules() {
            if let Origin::From(id) = rule.origin {
                index(id)?;
            }
            let action = match &rule.action {
                Action::Lookup(id) => Action::Lookup(*id),
                Action::Drop => Action::Drop,
                Action::Intercept(handler) => match rule.origin {
                    Origin::Originated => {
                        return Err("only incoming packets can be intercepted".into());
                    }
                    Origin::All => {
                        next.rules.extend(self.interfaces().map(|id| Rule {
                            origin: Origin::From(id),
                            destination: rule.destination,
                            action: Action::Intercept(bind(handler, id)),
                        }));
                        continue;
                    }
                    Origin::From(id) => Action::Intercept(bind(handler, id)),
                },
            };
            next.rules.push(Rule {
                origin: rule.origin,
                destination: rule.destination,
                action,
            });
        }
        let can_reject = next.filters.iter().any(|f| *f != RpFilter::Disabled)
            || next
                .rules
                .iter()
                .any(|rule| matches!(rule.action, Action::Drop));
        let old = {
            let mut current = self.current.write();
            let old = std::mem::replace(&mut *current, next);
            // Publish under the same lock so concurrent updates cannot reorder the flag.
            self.can_reject.store(can_reject, Ordering::Release);
            old
        };
        self.changes.send_replace(());
        drop(old);
        Ok(())
    }

    /// Only explicit drops and source validation can override a live interception.
    pub(crate) fn rejects_interception(
        &self,
        ingress: usize,
        ip: &plumbd_netstack::wire::IpRepr,
    ) -> bool {
        self.can_reject.load(Ordering::Acquire)
            && matches!(
                self.ingress(ingress, ip.src_addr(), ip.dst_addr()),
                Decision::Reject
            )
    }

    pub(crate) fn ingress(
        &self,
        ingress: usize,
        source: IpAddress,
        destination: IpAddress,
    ) -> Decision {
        let config = self.current.read();
        if !config.accepts(ingress, source) {
            return Decision::Reject;
        }
        config.lookup(Origin::From(self.interfaces[ingress]), destination)
    }

    pub(crate) fn egress(&self, peer: IpAddr) -> io::Result<usize> {
        self.current
            .read()
            .egress(peer.into())
            .ok_or(io::ErrorKind::NetworkUnreachable.into())
    }

    /// Subscribe before rechecking the path so an update cannot strand a
    /// socket on the old queue. Pinned sockets only wait for queue capacity.
    pub(crate) fn writable(
        &self,
        tx: plumbd_core::queue::Sender<crate::transmit::Transmit>,
        bytes: usize,
        routed_peer: Option<IpAddr>,
        index: Option<usize>,
    ) -> plumbd_core::BoxFuture<'static, io::Result<()>> {
        let mut changes = self.changes.subscribe();
        if let Some(peer) = routed_peer
            && self.egress(peer).ok() != index
        {
            return Box::pin(std::future::ready(Ok(())));
        }
        Box::pin(async move {
            tokio::select! {
                permit = tx.reserve(bytes) => permit.map(|_| ()).map_err(|_| io::ErrorKind::NotConnected.into()),
                _ = changes.changed(), if routed_peer.is_some() => Ok(()),
            }
        })
    }

    pub(crate) fn owner(&self, ip: IpAddr) -> Option<usize> {
        self.current
            .read()
            .addresses
            .iter()
            .position(|a| a.contains(&ip.into()))
    }

    pub(crate) fn has_address(&self, index: usize, ip: IpAddr) -> bool {
        self.current.read().addresses[index].contains(&ip.into())
    }

    pub(crate) fn select(
        &self,
        bound: Option<usize>,
        peer: IpAddr,
        preferred: Option<IpAddr>,
    ) -> io::Result<(usize, IpAddr)> {
        let current = self.current.read();
        let index = match bound {
            Some(index) => index,
            None => current
                .egress(peer.into())
                .ok_or(io::ErrorKind::NetworkUnreachable)?,
        };
        if let Some(ip) = preferred
            && bound.is_none()
            && ip.is_ipv4() == peer.is_ipv4()
            && current
                .addresses
                .iter()
                .any(|addresses| addresses.contains(&ip.into()))
        {
            return Ok((index, ip));
        }
        let source = current.addresses[index]
            .iter()
            .copied()
            .map(IpAddr::from)
            .find(|ip| ip.is_ipv4() == peer.is_ipv4() && preferred.is_none_or(|addr| addr == *ip))
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        Ok((index, source))
    }
}
