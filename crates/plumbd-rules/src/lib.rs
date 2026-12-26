//! Immutable membership queries. Loading and selecting can block. Matching never does I/O.

mod binary;
mod cache;
mod geo;
mod trie;

use ahash::AHashSet;
use aho_corasick::AhoCorasick;
use cache::Compiled;
pub use geo::{GeoIp, GeoSite, Selector};
pub use plumbd_address::{
    domain::{is_strict_subdomain, is_subdomain},
    ip::{
        is_cgnat, is_lan, is_link_local, is_loopback, is_private_use, is_special_purpose,
        is_unique_local,
    },
};
use regex::bytes::{RegexSet, RegexSetBuilder};
use std::{net::IpAddr, sync::Arc};
use trie::Trie;

/// Applies before decoding, including to a stream being received.
pub const MAX_INPUT: usize = 64 << 20;
const MAX_ENTRIES: usize = 2_000_000;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid rule data: {0}")]
    Invalid(&'static str),
    #[error("invalid protobuf: {0}")]
    Protobuf(#[from] prost::DecodeError),
    #[error("invalid compressed data: {0}")]
    Compression(#[from] std::io::Error),
    #[error("invalid regular expression: {0}")]
    Regex(#[from] regex::Error),
    #[error("unsupported rule: {0}")]
    Unsupported(&'static str),
    #[error("unknown category: {0}")]
    NotFound(String),
    #[error("rule set limit exceeded: {0}")]
    Limit(&'static str),
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy)]
pub enum Format {
    Mrs,
    Srs,
}

#[derive(Clone)]
pub struct DomainSet(Index<Domain>);

#[derive(Clone)]
pub struct IpSet(Index<Ips>);

/// An immutable rule tree evaluated with one domain or destination IP at a time.
/// Conditions on the other input are false before grouping and inversion.
/// For example, a negated IP condition matches any valid domain. A conjunction
/// requiring both inputs never matches. Queries perform no DNS lookups.
#[derive(Clone)]
pub struct RuleSet(Arc<Compiled<AddressRule>>);

struct AddressRule {
    domain: Option<Box<Domain>>,
    ip: Option<Box<Ips>>,
}

impl RuleSet {
    pub fn load(format: Format, data: &[u8]) -> Result<Self> {
        binary::load_root(&cache::RULES, format, data).map(Self)
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        plumbd_address::domain::normalize(domain).is_some_and(|name| {
            self.0.rule.matches(&|leaf| {
                leaf.domain
                    .as_ref()
                    .is_some_and(|index| index.matches(&name))
            })
        })
    }

    #[inline]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        if let (IpAddr::V4(v4), Rule::Leaf(leaf)) = (ip, &self.0.rule) {
            return leaf
                .ip
                .as_deref()
                .is_some_and(|index| index.matches_v4(v4.to_bits()));
        }
        self.matches_ip_slow(ip)
    }

    #[inline(never)]
    fn matches_ip_slow(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0
            .rule
            .matches(&|leaf| leaf.ip.as_ref().is_some_and(|index| index.matches(ip)))
    }
}

impl DomainSet {
    pub fn load(format: Format, data: &[u8]) -> Result<Self> {
        binary::load(&cache::DOMAINS, format, data).map(Self)
    }

    pub fn union(sets: &[Self]) -> Self {
        Self(Index::union(sets, |set| &set.0))
    }

    /// Accepts DNS names with an optional final dot. No DNS or IDNA conversion.
    pub fn matches(&self, domain: &str) -> bool {
        plumbd_address::domain::normalize(domain)
            .is_some_and(|name| self.0.matches(|index| index.matches(&name)))
    }
}

impl IpSet {
    pub fn load(format: Format, data: &[u8]) -> Result<Self> {
        binary::load(&cache::IPS, format, data).map(Self)
    }

    pub fn union(sets: &[Self]) -> Self {
        Self(Index::union(sets, |set| &set.0))
    }

    #[inline]
    pub fn matches(&self, ip: IpAddr) -> bool {
        if let (IpAddr::V4(v4), Lookup::Single(root)) = (ip, &self.0.lookup)
            && let Rule::Leaf(index) = &root.rule
        {
            return index.matches_v4(v4.to_bits());
        }
        self.matches_slow(ip)
    }

    #[inline(never)]
    fn matches_slow(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.matches(|index| index.matches(ip))
    }
}

type Roots<T> = Arc<[Arc<Compiled<T>>]>;

enum Lookup<T: 'static> {
    Single(Arc<Compiled<T>>),
    Many(Roots<T>),
}

impl<T> Clone for Lookup<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Single(root) => Self::Single(root.clone()),
            Self::Many(roots) => Self::Many(roots.clone()),
        }
    }
}

impl<T> std::ops::Deref for Lookup<T> {
    type Target = [Arc<Compiled<T>>];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Single(root) => std::slice::from_ref(root),
            Self::Many(roots) => roots,
        }
    }
}

// A union retains the original roots for cache sharing and deduplication
// when building further unions. Queries can use a shorter list.
struct Index<T: 'static> {
    roots: Roots<T>,
    lookup: Lookup<T>,
}

impl<T> Clone for Index<T> {
    fn clone(&self) -> Self {
        Self {
            roots: self.roots.clone(),
            lookup: self.lookup.clone(),
        }
    }
}

trait Merge: Sized {
    // None leaves this rule on the ordinary matching path.
    fn mergeable_entries(&self) -> Option<usize>;
    fn merge(leaves: &[&Self], count: usize) -> Self;
}

impl<T: Merge> Index<T> {
    fn new(roots: Roots<T>) -> Self {
        let lookup = Compiled::combine(&roots).unwrap_or_else(|| roots.clone());
        let lookup = match &*lookup {
            [only] => Lookup::Single(only.clone()),
            _ => Lookup::Many(lookup),
        };
        Self { roots, lookup }
    }

    fn union<S>(sets: &[S], index: impl Fn(&S) -> &Self) -> Self {
        if let [only] = sets {
            return index(only).clone();
        }
        let mut seen = AHashSet::new();
        Self::new(
            sets.iter()
                .flat_map(|set| index(set).roots.iter())
                .filter(|root| seen.insert(Arc::as_ptr(root)))
                .cloned()
                .collect(),
        )
    }

    #[inline]
    fn matches(&self, test: impl Fn(&T) -> bool) -> bool {
        match &self.lookup {
            Lookup::Single(root) => root.rule.matches(&test),
            Lookup::Many(roots) => roots.iter().any(|root| root.rule.matches(&test)),
        }
    }
}

enum Rule<T> {
    Leaf(T),
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
}

impl<T> Rule<T> {
    #[inline]
    fn matches(&self, test: &impl Fn(&T) -> bool) -> bool {
        match self {
            Self::Leaf(index) => test(index),
            _ => self.matches_tree(test),
        }
    }

    fn matches_tree(&self, test: &impl Fn(&T) -> bool) -> bool {
        match self {
            Self::Leaf(index) => test(index),
            Self::All(items) => items.iter().all(|item| item.matches_tree(test)),
            Self::Any(items) => items.iter().any(|item| item.matches_tree(test)),
            Self::Not(item) => !item.matches_tree(test),
        }
    }

    fn invert_if(self, invert: bool) -> Self {
        if invert {
            Self::Not(Box::new(self))
        } else {
            self
        }
    }
}

#[derive(Default)]
struct Domain {
    exact: AHashSet<Arc<str>>,
    suffix: AHashSet<Arc<str>>,
    suffix_dots: u64,
    trie: Option<Trie>,
    patterns: Vec<Arc<Pattern>>,
}

enum Pattern {
    AdGuard(Trie),
    Keywords(AhoCorasick),
    Regex(RegexSet),
}

impl Merge for Domain {
    fn mergeable_entries(&self) -> Option<usize> {
        let names = self.exact.len() + self.suffix.len();
        (self.trie.is_none() && names > 0).then_some(names)
    }

    fn merge(leaves: &[&Self], count: usize) -> Self {
        let exact = leaves.iter().map(|leaf| leaf.exact.len()).sum();
        let mut names = Self {
            exact: AHashSet::with_capacity(exact),
            suffix: AHashSet::with_capacity(count - exact),
            ..Self::default()
        };
        for leaf in leaves {
            names.exact.extend(leaf.exact.iter().cloned());
            names.suffix.extend(leaf.suffix.iter().cloned());
            names.suffix_dots |= leaf.suffix_dots;
            names.patterns.extend(leaf.patterns.iter().cloned());
        }
        names.exact.shrink_to_fit();
        names.suffix.shrink_to_fit();
        names
    }
}

impl Domain {
    fn insert_exact(&mut self, value: String) {
        self.exact.insert(value.into());
    }

    fn insert_suffix(&mut self, value: String) {
        let dots = value.bytes().filter(|&b| b == b'.').count().min(63);
        self.suffix_dots |= 1u64 << dots;
        self.suffix.insert(value.into());
    }

    fn compile(mut self, keywords: Vec<String>, patterns: Vec<String>) -> Result<Self> {
        if !keywords.is_empty() {
            let matcher =
                AhoCorasick::new(keywords).map_err(|_| Error::Limit("keyword automaton"))?;
            self.patterns.push(Arc::new(Pattern::Keywords(matcher)));
        }
        if !patterns.is_empty() {
            // Go's Perl character classes (such as \w) are ASCII.
            let matcher = RegexSetBuilder::new(patterns).unicode(false).build()?;
            self.patterns.push(Arc::new(Pattern::Regex(matcher)));
        }
        self.exact.shrink_to_fit();
        self.suffix.shrink_to_fit();
        Ok(self)
    }

    fn matches(&self, name: &str) -> bool {
        if self.trie.as_ref().is_some_and(|trie| trie.matches(name))
            || (!self.exact.is_empty() && self.exact.contains(name))
        {
            return true;
        }
        if self.suffix_dots != 0 {
            let min_dots = self.suffix_dots.trailing_zeros() as usize;
            let mut dots = name.bytes().filter(|&b| b == b'.').count();
            let mut part = name;
            while dots >= min_dots {
                if self.suffix_dots & (1u64 << dots.min(63)) != 0 && self.suffix.contains(part) {
                    return true;
                }
                let Some((_, rest)) = part.split_once('.') else {
                    break;
                };
                dots -= 1;
                part = rest;
            }
        }
        self.patterns.iter().any(|pattern| match &**pattern {
            Pattern::AdGuard(trie) => trie.matches_adguard(name),
            Pattern::Keywords(kw) => kw.is_match(name),
            Pattern::Regex(re) => re.is_match(name.as_bytes()),
        })
    }
}

struct Ips {
    v4: Box<[(u32, u32)]>,
    buckets: Option<Ipv4Buckets>,
    v6: Box<[(u128, u128)]>,
}

// Each interior offset points to the last range starting at or before
// a bucket boundary. Include it on both sides to cover spanning ranges.
struct Ipv4Buckets {
    min: u32,
    max: u32,
    base: u32,
    shift: u32,
    offsets: Box<[u32]>,
}

impl Ipv4Buckets {
    fn new(ranges: &[(u32, u32)]) -> Option<Self> {
        if ranges.len() < 64 {
            return None;
        }
        // Fold the tails into the first and last buckets so a few
        // isolated addresses cannot dictate the width of every bucket.
        let tail = ranges.len() / 64;
        let base = ranges[tail].0;
        let span = ranges[ranges.len() - 1 - tail].1 - base;

        // Round the width up to a power of two. Budget one u32 per
        // four disjoint ranges plus a sentinel.
        debug_assert!(ranges.len() <= MAX_ENTRIES);
        let limit = ranges.len() as u32 / 4;
        debug_assert!(span >= limit);
        let shift = (span / limit).ilog2() + 1;
        let count = (span >> shift) + 1;
        debug_assert!(count <= limit);
        let mut offsets = Vec::with_capacity(count as usize + 1);
        offsets.push(0);
        let mut cursor = 0;
        for i in 1..count {
            let start = base + (i << shift);
            while cursor + 1 < ranges.len() && ranges[cursor + 1].0 <= start {
                cursor += 1;
            }
            offsets.push(cursor as u32);
        }
        offsets.push(ranges.len() as u32 - 1);
        // Keep the ordinary binary search if a bucket would still
        // have to search more than a quarter of the table.
        if offsets.windows(2).any(|pair| pair[1] - pair[0] >= limit) {
            return None;
        }
        Some(Self {
            min: ranges[0].0,
            max: ranges[ranges.len() - 1].1,
            base,
            shift,
            offsets: offsets.into_boxed_slice(),
        })
    }

    #[inline]
    fn candidates(&self, value: u32) -> std::ops::RangeInclusive<usize> {
        let i = (value.saturating_sub(self.base) >> self.shift) as usize;
        let i = i.min(self.offsets.len() - 2);
        self.offsets[i] as usize..=self.offsets[i + 1] as usize
    }
}

fn compact_ranges<T: Ord + Copy>(
    mut ranges: Vec<(T, T)>,
    next_after: impl Fn(T) -> T,
) -> Box<[(T, T)]> {
    ranges.sort_unstable();
    ranges.dedup_by(|next, prev| {
        if next.0 <= next_after(prev.1) {
            prev.1 = prev.1.max(next.1);
            true
        } else {
            false
        }
    });
    ranges.into_boxed_slice()
}

fn contains_range<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    let i = ranges.partition_point(|&(start, _)| start <= value);
    i != 0 && value <= ranges[i - 1].1
}

impl Merge for Ips {
    fn mergeable_entries(&self) -> Option<usize> {
        Some(self.v4.len() + self.v6.len())
    }

    fn merge(leaves: &[&Self], count: usize) -> Self {
        let v4_count = leaves.iter().map(|leaf| leaf.v4.len()).sum();
        let mut v4 = Vec::with_capacity(v4_count);
        let mut v6 = Vec::with_capacity(count - v4_count);
        for leaf in leaves {
            v4.extend_from_slice(&leaf.v4);
            v6.extend_from_slice(&leaf.v6);
        }
        Self::from_ranges(v4, v6)
    }
}

impl Ips {
    fn new(ranges: Vec<(IpAddr, IpAddr)>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (start, end) in ranges {
            match (start, end) {
                (IpAddr::V4(s), IpAddr::V4(e)) => v4.push((s.to_bits(), e.to_bits())),
                (IpAddr::V6(s), IpAddr::V6(e)) => v6.push((s.to_bits(), e.to_bits())),
                _ => debug_assert!(false, "mixed IP address families in range"),
            }
        }
        Self::from_ranges(v4, v6)
    }

    fn from_ranges(v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) -> Self {
        let v4 = compact_ranges(v4, |v| v.saturating_add(1));
        Self {
            buckets: Ipv4Buckets::new(&v4),
            v4,
            v6: compact_ranges(v6, |v| v.saturating_add(1)),
        }
    }

    #[inline]
    fn matches_v4(&self, value: u32) -> bool {
        let Some(buckets) = &self.buckets else {
            return contains_range(&self.v4, value);
        };
        if value < buckets.min || value > buckets.max {
            return false;
        }
        contains_range(&self.v4[buckets.candidates(value)], value)
    }

    #[inline]
    fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.matches_v4(ip.to_bits()),
            IpAddr::V6(ip) => contains_range(&self.v6, ip.to_bits()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adjacent_ip_ranges_compact_without_overflow_at_max_addresses() {
        let mut ranges = Vec::new();
        for (start, end) in [(256, 511), (0, 255)] {
            ranges.push((
                std::net::Ipv4Addr::from_bits(start).into(),
                std::net::Ipv4Addr::from_bits(end).into(),
            ));
            ranges.push((
                std::net::Ipv6Addr::from_bits(start.into()).into(),
                std::net::Ipv6Addr::from_bits(end.into()).into(),
            ));
        }
        for max in [IpAddr::from([255; 4]), IpAddr::from([255; 16])] {
            ranges.extend([(max, max); 2]);
        }
        let ips = Ips::new(ranges);
        assert_eq!(&*ips.v4, &[(0, 511), (u32::MAX, u32::MAX)]);
        assert_eq!(&*ips.v6, &[(0, 511), (u128::MAX, u128::MAX)]);
        for addr in [
            "0.0.1.255",
            "::1ff",
            "255.255.255.255",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(ips.matches(addr.parse().unwrap()));
        }
        for addr in ["0.0.2.0", "::200"] {
            assert!(!ips.matches(addr.parse().unwrap()));
        }
    }

    #[test]
    fn domain_suffix_bitmask_handles_zero_and_over_63_dot_labels() {
        let mut domain = Domain::default();
        domain.insert_suffix("org".into());
        domain.insert_suffix("a.b.example".into());
        let deep = vec!["x"; 66].join(".");
        domain.insert_suffix(deep.clone());
        let domain = domain.compile(Vec::new(), Vec::new()).unwrap();

        assert!(domain.matches("org"));
        assert!(domain.matches("sub.org"));
        assert!(!domain.matches("notorg"));
        assert!(domain.matches("a.b.example"));
        assert!(domain.matches("z.a.b.example"));
        assert!(!domain.matches("b.example"));
        assert!(domain.matches(&deep));
        assert!(domain.matches(&format!("leaf.{deep}")));
        assert!(!domain.matches(&vec!["x"; 65].join(".")));
    }
}
