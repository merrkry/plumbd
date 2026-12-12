//! Immutable membership queries. Loading and selecting can block. Matching never does I/O.

mod binary;
mod geo;
mod trie;

use ahash::AHashSet;
use aho_corasick::AhoCorasick;
pub use geo::{GeoIp, GeoSite, Selector};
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

impl DomainSet {
    pub fn load(format: Format, data: &[u8]) -> Result<Self> {
        binary::load(format, data).map(Self)
    }

    pub fn union(sets: &[Self]) -> Self {
        Self(Index::union(sets.iter().map(|set| &set.0)))
    }

    /// Accepts DNS names with an optional final dot. No DNS or IDNA conversion.
    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.is_empty()
            || domain.len() > 253
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
        {
            return false;
        }
        let lower;
        let name = if domain
            .bytes()
            .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
        {
            lower = domain.to_lowercase();
            &lower
        } else {
            domain
        };
        self.0.matches(|index| index.matches(name))
    }
}

impl IpSet {
    pub fn load(format: Format, data: &[u8]) -> Result<Self> {
        binary::load(format, data).map(Self)
    }

    pub fn union(sets: &[Self]) -> Self {
        Self(Index::union(sets.iter().map(|set| &set.0)))
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.matches(|index| index.matches(ip))
    }
}

// Unions share compiled roots and never introduce additional nesting.
struct Index<T>(Arc<[Arc<Rule<T>>]>);

impl<T> Clone for Index<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Index<T> {
    fn union<'a>(sets: impl Iterator<Item = &'a Self>) -> Self
    where
        T: 'a,
    {
        let mut seen = AHashSet::new();
        Self(
            sets.flat_map(|set| set.0.iter())
                .filter(|root| seen.insert(Arc::as_ptr(root)))
                .cloned()
                .collect(),
        )
    }

    fn matches(&self, test: impl Fn(&T) -> bool) -> bool {
        self.0.iter().any(|rule| rule.matches(&test))
    }
}

enum Rule<T> {
    Leaf(T),
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
}

impl<T> Rule<T> {
    fn matches(&self, test: &impl Fn(&T) -> bool) -> bool {
        match self {
            Self::Leaf(index) => test(index),
            Self::All(items) => items.iter().all(|item| item.matches(test)),
            Self::Any(items) => items.iter().any(|item| item.matches(test)),
            Self::Not(item) => !item.matches(test),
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
    exact: AHashSet<String>,
    suffix: AHashSet<String>,
    trie: Option<Trie>,
    keywords: Option<AhoCorasick>,
    regex: Option<RegexSet>,
}

impl Domain {
    fn compile(mut self, keywords: Vec<String>, patterns: Vec<String>) -> Result<Self> {
        if !keywords.is_empty() {
            self.keywords =
                Some(AhoCorasick::new(keywords).map_err(|_| Error::Limit("keyword automaton"))?);
        }
        if !patterns.is_empty() {
            // Go's Perl character classes (such as \w) are ASCII.
            self.regex = Some(RegexSetBuilder::new(patterns).unicode(false).build()?);
        }
        Ok(self)
    }

    fn matches(&self, name: &str) -> bool {
        if self.trie.as_ref().is_some_and(|trie| trie.matches(name)) || self.exact.contains(name) {
            return true;
        }
        if !self.suffix.is_empty() {
            let mut part = name;
            loop {
                if self.suffix.contains(part) {
                    return true;
                }
                let Some((_, rest)) = part.split_once('.') else {
                    break;
                };
                part = rest;
            }
        }
        self.keywords.as_ref().is_some_and(|kw| kw.is_match(name))
            || self
                .regex
                .as_ref()
                .is_some_and(|re| re.is_match(name.as_bytes()))
    }
}

struct Ips(Vec<(IpAddr, IpAddr)>);

impl Ips {
    fn new(mut ranges: Vec<(IpAddr, IpAddr)>) -> Self {
        ranges.sort_unstable();
        ranges.dedup_by(|next, prev| {
            if next.0 <= prev.1 {
                prev.1 = prev.1.max(next.1);
                true
            } else {
                false
            }
        });
        Self(ranges)
    }

    fn matches(&self, ip: IpAddr) -> bool {
        let i = self.0.partition_point(|&(start, _)| start <= ip);
        i != 0 && ip <= self.0[i - 1].1
    }
}
