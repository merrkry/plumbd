//! Configuration is compiled before publication. Packet lookup and socket
//! source selection each read one consistent view of the stack.
use crate::{Handler, InterfaceId, IpCidr, stack::Decision, unicast};
use plumbd_netstack::wire::IpAddress;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    sync::Arc,
};
use tokio::sync::watch;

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

#[derive(Clone, Copy, PartialEq)]
enum CompiledOrigin {
    All,
    From(usize),
    Originated,
}

#[derive(Clone, Copy)]
enum CompiledPrefix {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl CompiledPrefix {
    fn from_cidr(cidr: IpCidr) -> Self {
        match cidr.address() {
            IpAddress::Ipv4(ip) => {
                let len = cidr.prefix_len();
                let mask = if len == 0 { 0 } else { !0u32 << (32 - len) };
                Self::V4 {
                    net: u32::from(ip) & mask,
                    mask,
                }
            }
            IpAddress::Ipv6(ip) => {
                let len = cidr.prefix_len();
                let mask = if len == 0 { 0 } else { !0u128 << (128 - len) };
                Self::V6 {
                    net: u128::from(ip) & mask,
                    mask,
                }
            }
        }
    }

    fn matches(self, addr: IpAddress) -> bool {
        match (self, addr) {
            (Self::V4 { net, mask }, IpAddress::Ipv4(ip)) => u32::from(ip) & mask == net,
            (Self::V6 { net, mask }, IpAddress::Ipv6(ip)) => u128::from(ip) & mask == net,
            _ => false,
        }
    }
}

enum CompiledTable {
    Linear(Box<[(CompiledPrefix, usize)]>),
    Indexed { v4: Ipv4Ranges, v6: Ranges<u128> },
}

// Each boundary records the selected interface until the next boundary.
// None marks an unrouted gap, where policy lookup continues with the next rule.
struct Ranges<T>(Box<[(T, Option<NonZeroU32>)]>);

#[inline]
fn encode_target(index: usize) -> Option<NonZeroU32> {
    u32::try_from(index)
        .ok()
        .and_then(|i| i.checked_add(1))
        .and_then(NonZeroU32::new)
}

#[inline]
fn decode_target(target: Option<NonZeroU32>) -> Option<usize> {
    target.map(|i| (i.get() - 1) as usize)
}

impl<T: Ord + Copy> Ranges<T> {
    fn new(mut boundaries: Vec<(T, Option<NonZeroU32>)>) -> Self {
        // CIDRs are disjoint or nested. End old prefixes before starting
        // new ones at the same address, preserving the order of starts.
        boundaries.sort_by_key(|&(addr, route)| (addr, route.is_some()));
        let mut active = Vec::new();
        let mut ranges: Vec<(T, Option<NonZeroU32>)> = Vec::with_capacity(boundaries.len());
        for group in boundaries.chunk_by(|a, b| a.0 == b.0) {
            for &(_, route) in group {
                if let Some(index) = route {
                    active.push(index);
                } else {
                    let removed = active.pop();
                    debug_assert!(removed.is_some());
                }
            }
            let selected = active.last().copied();
            if ranges
                .last()
                .map_or(selected.is_some(), |&(_, prev)| prev != selected)
            {
                ranges.push((group[0].0, selected));
            }
        }
        Self(ranges.into_boxed_slice())
    }

    #[inline]
    fn lookup(&self, addr: T) -> Option<usize> {
        let end = self.0.partition_point(|&(start, _)| start <= addr);
        decode_target(self.0[..end].last()?.1)
    }
}

struct Ipv4Buckets {
    min: u32,
    base: u32,
    shift: u32,
    offsets: Box<[u32]>,
}

impl Ipv4Buckets {
    fn new(entries: &[(u32, Option<NonZeroU32>)]) -> Option<Self> {
        if entries.len() < 64 || entries.len() > u32::MAX as usize {
            return None;
        }
        let tail = entries.len() / 64;
        let base = entries[tail].0;
        let span = entries[entries.len() - 1 - tail].0 - base;
        let limit = entries.len() as u32 / 4;
        let shift = (span / limit).checked_ilog2().map_or(0, |bits| bits + 1);
        let count = (span >> shift) + 1;
        debug_assert!(count <= limit);
        let mut offsets = Vec::with_capacity(count as usize + 1);
        offsets.push(0);
        let mut cursor = 0usize;
        for i in 1..count {
            let start = u64::from(base) + (u64::from(i) << shift);
            while cursor + 1 < entries.len() && u64::from(entries[cursor + 1].0) <= start {
                cursor += 1;
            }
            offsets.push(cursor as u32);
        }
        offsets.push(entries.len() as u32 - 1);
        if offsets.windows(2).any(|pair| pair[1] - pair[0] >= limit) {
            return None;
        }
        Some(Self {
            min: entries[0].0,
            base,
            shift,
            offsets: offsets.into_boxed_slice(),
        })
    }

    #[inline]
    fn candidates(&self, addr: u32) -> std::ops::RangeInclusive<usize> {
        let i = (addr.saturating_sub(self.base) >> self.shift) as usize;
        let i = i.min(self.offsets.len() - 2);
        self.offsets[i] as usize..=self.offsets[i + 1] as usize
    }
}

struct Ipv4Ranges {
    entries: Ranges<u32>,
    buckets: Option<Ipv4Buckets>,
}

impl Ipv4Ranges {
    fn new(boundaries: Vec<(u32, Option<NonZeroU32>)>) -> Self {
        let entries = Ranges::new(boundaries);
        let buckets = Ipv4Buckets::new(&entries.0);
        Self { entries, buckets }
    }

    #[inline]
    fn lookup(&self, addr: u32) -> Option<usize> {
        let Some(buckets) = &self.buckets else {
            return self.entries.lookup(addr);
        };
        if addr < buckets.min {
            return None;
        }
        let slice = &self.entries.0[buckets.candidates(addr)];
        let end = slice.partition_point(|&(start, _)| start <= addr);
        decode_target(slice[..end].last()?.1)
    }
}

impl CompiledTable {
    fn new(mut entries: Vec<(IpCidr, usize)>) -> Self {
        entries.sort_by_key(|(prefix, _)| Reverse(prefix.prefix_len()));
        // Short scans avoid the extra loads of a binary search.
        if entries.len() <= 32 {
            return Self::Linear(
                entries
                    .into_iter()
                    .map(|(prefix, index)| (CompiledPrefix::from_cidr(prefix), index))
                    .collect(),
            );
        }

        // At a shared start, push the longest prefix last. Reverse traversal
        // also puts the first route on top for identical networks.
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (prefix, index) in entries.into_iter().rev() {
            let target = encode_target(index);
            debug_assert!(target.is_some());
            match CompiledPrefix::from_cidr(prefix) {
                CompiledPrefix::V4 { net, mask } => {
                    v4.push((net, target));
                    if let Some(after) = (net | !mask).checked_add(1) {
                        v4.push((after, None));
                    }
                }
                CompiledPrefix::V6 { net, mask } => {
                    v6.push((net, target));
                    if let Some(after) = (net | !mask).checked_add(1) {
                        v6.push((after, None));
                    }
                }
            }
        }
        Self::Indexed {
            v4: Ipv4Ranges::new(v4),
            v6: Ranges::new(v6),
        }
    }

    #[inline]
    fn lookup(&self, destination: IpAddress) -> Option<usize> {
        match self {
            Self::Linear(entries) => entries
                .iter()
                .find_map(|&(prefix, index)| prefix.matches(destination).then_some(index)),
            Self::Indexed { v4, v6 } => match destination {
                IpAddress::Ipv4(ip) => v4.lookup(ip.to_bits()),
                IpAddress::Ipv6(ip) => v6.lookup(ip.to_bits()),
            },
        }
    }
}

enum CompiledAction {
    LookupLocal,
    LookupTable(usize),
    Noop,
    Intercept(Handler),
    Drop,
}

struct CompiledRule {
    origin: CompiledOrigin,
    destination: Option<CompiledPrefix>,
    action: CompiledAction,
}

pub(crate) struct Compiled {
    filters: Vec<RpFilter>,
    addresses: Vec<Vec<IpAddress>>,
    local: Vec<IpAddress>,
    tables: Vec<CompiledTable>,
    rules: Vec<CompiledRule>,
    can_reject: bool,
}

impl Compiled {
    pub(crate) fn egress(&self, peer: IpAddress) -> Option<usize> {
        match self.lookup(CompiledOrigin::Originated, peer) {
            Decision::Forward(index) => Some(index),
            _ => None,
        }
    }

    #[inline]
    fn accepts(&self, ingress: usize, source: IpAddress) -> bool {
        match self.filters[ingress] {
            RpFilter::Disabled => true,
            RpFilter::Loose => self.egress(source).is_some(),
            RpFilter::Strict => self.egress(source) == Some(ingress),
        }
    }

    #[inline]
    pub(crate) fn ingress(
        &self,
        ingress: usize,
        source: IpAddress,
        destination: IpAddress,
    ) -> Decision {
        if !self.accepts(ingress, source) {
            return Decision::Reject;
        }
        self.lookup(CompiledOrigin::From(ingress), destination)
    }

    #[inline]
    pub(crate) fn rejects_interception(
        &self,
        ingress: usize,
        source: IpAddress,
        destination: IpAddress,
    ) -> bool {
        self.can_reject && matches!(self.ingress(ingress, source, destination), Decision::Reject)
    }

    fn lookup(&self, origin: CompiledOrigin, destination: IpAddress) -> Decision {
        for rule in &self.rules {
            if (rule.origin != CompiledOrigin::All && rule.origin != origin)
                || rule.destination.is_some_and(|p| !p.matches(destination))
            {
                continue;
            }
            match &rule.action {
                CompiledAction::Drop => return Decision::Reject,
                CompiledAction::Intercept(handler) => return Decision::Intercept(handler.clone()),
                CompiledAction::LookupLocal if self.local.contains(&destination) => {
                    return Decision::Local;
                }
                CompiledAction::LookupTable(slot) => {
                    if let Some(index) = self.tables[*slot].lookup(destination) {
                        return Decision::Forward(index);
                    }
                }
                CompiledAction::LookupLocal | CompiledAction::Noop => {}
            }
        }
        Decision::Drop
    }
}

// Use the same publication for socket wakeups and worker snapshots. A hit
// only checks the watch version, and never holds a read lock across I/O.
pub(crate) struct RouteCache {
    updates: watch::Receiver<Arc<Compiled>>,
    compiled: Arc<Compiled>,
}

impl RouteCache {
    pub(crate) fn new(router: &Router) -> Self {
        let mut updates = router.current.subscribe();
        let compiled = updates.borrow_and_update().clone();
        Self { updates, compiled }
    }

    pub(crate) fn get(&mut self) -> &Compiled {
        if self.updates.has_changed().unwrap_or(false) {
            self.compiled = self.updates.borrow_and_update().clone();
        }
        &self.compiled
    }

    // Idle workers must release handlers removed by a policy update too.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<Compiled>> {
        self.updates.clone()
    }
}

#[derive(Clone)]
pub struct Router {
    interfaces: Arc<[InterfaceId]>,
    current: watch::Sender<Arc<Compiled>>,
}

impl Router {
    pub(crate) fn new(interfaces: Arc<[InterfaceId]>) -> Self {
        let current = Arc::new(Compiled {
            filters: vec![RpFilter::Disabled; interfaces.len()],
            addresses: vec![Vec::new(); interfaces.len()],
            local: Vec::new(),
            tables: Vec::new(),
            rules: Vec::new(),
            can_reject: false,
        });
        Self {
            interfaces,
            current: watch::Sender::new(current),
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
        let mut filters = vec![RpFilter::Disabled; self.interfaces.len()];
        let mut addresses = vec![Vec::new(); self.interfaces.len()];
        let mut local = Vec::new();
        let mut raw_tables: BTreeMap<TableId, Vec<(IpCidr, usize)>> = BTreeMap::new();
        let mut rules = Vec::with_capacity(routing.rules.len());

        for (&id, &filter) in &routing.filters {
            filters[index(id)?] = filter;
        }
        for (&id, table) in &routing.tables {
            if id == TableId::LOCAL {
                return Err("the local table is derived from assigned addresses".into());
            }
            let entries = raw_tables.entry(id).or_default();
            for route in table.routes() {
                entries.push((route.destination, index(route.interface)?));
            }
        }
        for &(id, prefix) in &routing.addresses {
            let i = index(id)?;
            let addr = prefix.address();
            addresses[i].push(addr);
            local.push(addr);
            raw_tables
                .entry(TableId::MAIN)
                .or_default()
                .push((prefix, i));
        }

        let mut table_slots = HashMap::with_capacity(raw_tables.len());
        let mut tables = Vec::with_capacity(raw_tables.len());
        for (id, entries) in raw_tables {
            table_slots.insert(id, tables.len());
            tables.push(CompiledTable::new(entries));
        }

        for rule in routing.rules() {
            let origin = match rule.origin {
                Origin::All => CompiledOrigin::All,
                Origin::Originated => CompiledOrigin::Originated,
                Origin::From(id) => CompiledOrigin::From(index(id)?),
            };
            let destination = rule.destination.map(CompiledPrefix::from_cidr);
            let action = match &rule.action {
                Action::Lookup(TableId::LOCAL) => CompiledAction::LookupLocal,
                Action::Lookup(id) => table_slots
                    .get(id)
                    .copied()
                    .map_or(CompiledAction::Noop, CompiledAction::LookupTable),
                Action::Drop => CompiledAction::Drop,
                Action::Intercept(handler) => match rule.origin {
                    Origin::Originated => {
                        return Err("only incoming packets can be intercepted".into());
                    }
                    Origin::All => {
                        rules.extend(self.interfaces().enumerate().map(|(i, id)| CompiledRule {
                            origin: CompiledOrigin::From(i),
                            destination,
                            action: CompiledAction::Intercept(bind(handler, id)),
                        }));
                        continue;
                    }
                    Origin::From(id) => CompiledAction::Intercept(bind(handler, id)),
                },
            };
            rules.push(CompiledRule {
                origin,
                destination,
                action,
            });
        }
        let can_reject = filters.iter().any(|f| *f != RpFilter::Disabled)
            || rules
                .iter()
                .any(|rule| matches!(rule.action, CompiledAction::Drop));
        let next = Arc::new(Compiled {
            filters,
            addresses,
            local,
            tables,
            rules,
            can_reject,
        });
        self.current.send_replace(next);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn ingress(
        &self,
        ingress: usize,
        source: IpAddress,
        destination: IpAddress,
    ) -> Decision {
        self.current.borrow().ingress(ingress, source, destination)
    }

    pub(crate) fn egress(&self, peer: IpAddr) -> io::Result<usize> {
        self.current
            .borrow()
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
        let mut changes = self.current.subscribe();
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
            .borrow()
            .addresses
            .iter()
            .position(|a| a.contains(&ip.into()))
    }

    pub(crate) fn has_address(&self, index: usize, ip: IpAddr) -> bool {
        self.current.borrow().addresses[index].contains(&ip.into())
    }

    pub(crate) fn select(
        &self,
        bound: Option<usize>,
        peer: IpAddr,
        preferred: Option<IpAddr>,
    ) -> io::Result<(usize, IpAddr)> {
        let current = self.current.borrow();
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
