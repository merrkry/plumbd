use crate::{
    Compiled, Domain, DomainSet, Error, Index, IpSet, Ips, MAX_ENTRIES, MAX_INPUT, Result, Rule,
    cache::{self, Cache},
};
use ahash::AHashMap;
use bytes::Bytes;
use parking_lot::Mutex;
use prost::{
    Message,
    encoding::{self, WireType},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Weak},
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Selector {
    pub category: String,
    /// All listed attribute keys must be present on an entry.
    pub attributes: Vec<String>,
}

#[derive(Clone)]
pub struct GeoSite(Arc<Database<Domain>>);
#[derive(Clone)]
pub struct GeoIp(Arc<Database<Ips>>);

struct Database<T: 'static> {
    entries: AHashMap<String, Bytes>,
    compiled: Mutex<AHashMap<Selector, Weak<Compiled<T>>>>,
}

impl GeoSite {
    pub fn load(data: Bytes) -> Result<Self> {
        Database::load(data).map(Self)
    }

    pub fn select(&self, selectors: &[Selector]) -> Result<DomainSet> {
        self.0
            .select(selectors.iter().cloned(), &cache::DOMAINS, domain_rules)
            .map(DomainSet)
    }
}

impl GeoIp {
    pub fn load(data: Bytes) -> Result<Self> {
        Database::load(data).map(Self)
    }

    pub fn select(&self, categories: &[String]) -> Result<IpSet> {
        self.0
            .select(
                categories.iter().map(|category| Selector {
                    category: category.clone(),
                    attributes: Vec::new(),
                }),
                &cache::IPS,
                ip_rules,
            )
            .map(IpSet)
    }
}

// Both V2Ray lists contain length-delimited categories. Keep slices of the
// input so selecting a category never allocates entries for the other ones.
fn messages(mut data: Bytes, field: u32, mut visit: impl FnMut(Bytes) -> Result<()>) -> Result<()> {
    let mut count = 0;
    while !data.is_empty() {
        let (tag, wire) = encoding::decode_key(&mut data)?;
        if tag != field {
            encoding::skip_field(wire, tag, &mut data, Default::default())?;
            continue;
        }
        encoding::check_wire_type(WireType::LengthDelimited, wire)?;
        let len = encoding::decode_varint(&mut data)?;
        if len > data.len() as u64 {
            return Err(Error::Invalid("truncated message"));
        }
        count += 1;
        if count > MAX_ENTRIES {
            return Err(Error::Limit("entry count"));
        }
        visit(data.split_to(len as usize))?;
    }
    Ok(())
}

#[derive(Message)]
struct Category {
    #[prost(string, tag = "1")]
    name: String,
}

impl<T: crate::Merge + 'static> Database<T> {
    fn load(data: Bytes) -> Result<Arc<Self>> {
        if data.len() > MAX_INPUT {
            return Err(Error::Limit("input"));
        }
        let mut entries = AHashMap::new();
        messages(data, 1, |entry| {
            let category = Category::decode(entry.clone())?.name.to_ascii_lowercase();
            if category.is_empty() || entries.insert(category, entry).is_some() {
                return Err(Error::Invalid("empty or duplicate category"));
            }
            Ok(())
        })?;
        if entries.is_empty() {
            return Err(Error::Invalid("empty database"));
        }
        Ok(Arc::new(Self {
            entries,
            compiled: Mutex::default(),
        }))
    }

    fn select(
        &self,
        selectors: impl Iterator<Item = Selector>,
        shared: &'static Cache<T>,
        build: fn(Bytes, &[String]) -> Result<Rule<T>>,
    ) -> Result<Index<T>> {
        let mut roots = Vec::new();
        let mut seen = ahash::AHashSet::new();
        for mut key in selectors {
            key.category.make_ascii_lowercase();
            for attr in &mut key.attributes {
                attr.make_ascii_lowercase();
            }
            key.attributes.sort_unstable();
            key.attributes.dedup();
            if !seen.insert(key.clone()) {
                continue;
            }
            let entry = self
                .entries
                .get(&key.category)
                .ok_or_else(|| Error::NotFound(key.category.clone()))?;
            let cached = self.compiled.lock().get(&key).and_then(Weak::upgrade);
            if let Some(root) = cached {
                roots.push(root);
                continue;
            }
            let root = shared.get_or_compile(cache::Source::Geo(&key.attributes), entry, || {
                build(entry.clone(), &key.attributes)
            })?;
            let mut cache = self.compiled.lock();
            if cache.len() >= cache::MAX_INDEXES {
                cache.retain(|_, v| v.strong_count() > 0);
            }
            if cache.len() < cache::MAX_INDEXES {
                cache.insert(key, Arc::downgrade(&root));
            }
            roots.push(root);
        }
        Ok(Index::new(roots.into()))
    }
}

#[derive(Message)]
struct Entry {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<Attribute>,
}

#[derive(Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

fn domain_rules(data: Bytes, attrs: &[String]) -> Result<Rule<Domain>> {
    let mut index = Domain::default();
    let mut keywords = Vec::new();
    let mut patterns = Vec::new();
    messages(data, 2, |entry| {
        let rule = Entry::decode(entry)?;
        if !attrs.iter().all(|key| {
            rule.attributes
                .iter()
                .any(|a| a.key.eq_ignore_ascii_case(key))
        }) {
            return Ok(());
        }
        if rule.value.is_empty() {
            return Err(Error::Invalid("empty domain rule"));
        }
        match rule.kind {
            0 => keywords.push(rule.value.to_lowercase()),
            1 => patterns.push(rule.value),
            2 => index.insert_suffix(rule.value.to_lowercase()),
            3 => index.insert_exact(rule.value.to_lowercase()),
            _ => return Err(Error::Unsupported("GeoSite domain type")),
        }
        Ok(())
    })?;
    Ok(Rule::Leaf(index.compile(keywords, patterns)?))
}

#[derive(Message)]
struct GeoFlags {
    #[prost(bool, tag = "3")]
    inverse: bool,
}

#[derive(Message)]
struct Cidr {
    #[prost(bytes = "bytes", tag = "1")]
    ip: Bytes,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

pub(super) fn address(bytes: &[u8]) -> Result<IpAddr> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        Ok(Ipv4Addr::from(octets).into())
    } else if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
        Ok(Ipv6Addr::from(octets).into())
    } else {
        Err(Error::Invalid("IP length"))
    }
}

fn ip_rules(data: Bytes, _: &[String]) -> Result<Rule<Ips>> {
    let inverse = GeoFlags::decode(data.clone())?.inverse;
    let mut ranges = Vec::new();
    messages(data, 2, |entry| {
        let cidr = Cidr::decode(entry)?;
        let range = match address(&cidr.ip)?.to_canonical() {
            IpAddr::V4(ip) if cidr.prefix <= 32 => {
                let mask = u32::MAX.checked_shr(cidr.prefix).unwrap_or(0);
                (
                    IpAddr::V4((ip.to_bits() & !mask).into()),
                    IpAddr::V4((ip.to_bits() | mask).into()),
                )
            }
            IpAddr::V6(ip) if cidr.prefix <= 128 => {
                let mask = u128::MAX.checked_shr(cidr.prefix).unwrap_or(0);
                (
                    IpAddr::V6((ip.to_bits() & !mask).into()),
                    IpAddr::V6((ip.to_bits() | mask).into()),
                )
            }
            _ => return Err(Error::Invalid("CIDR prefix")),
        };
        ranges.push(range);
        Ok(())
    })?;
    Ok(Rule::Leaf(Ips::new(ranges)).invert_if(inverse))
}
