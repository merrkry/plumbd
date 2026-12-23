use crate::{
    Compiled, Domain, DomainSet, Error, Index, IpSet, Ips, MAX_ENTRIES, MAX_INPUT, Result, Rule,
    cache::{self, Cache},
};
use ahash::AHashMap;
use bytes::Bytes;
use parking_lot::Mutex;
use prost::encoding::{self, WireType};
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

#[inline(always)]
fn decode_varint(buf: &mut &[u8]) -> Result<u64> {
    if let Some((&first, rest)) = buf.split_first()
        && first < 0x80
    {
        *buf = rest;
        return Ok(u64::from(first));
    }
    decode_varint_slow(buf)
}

#[cold]
#[inline(never)]
fn decode_varint_slow(buf: &mut &[u8]) -> Result<u64> {
    Ok(encoding::decode_varint(buf)?)
}

#[inline(always)]
fn decode_key(buf: &mut &[u8]) -> Result<(u32, WireType)> {
    let key = decode_varint(buf)?;
    let tag = (key >> 3) as u32;
    if key > u64::from(u32::MAX) || tag == 0 {
        return Err(Error::Invalid("protobuf key"));
    }
    let wire = WireType::try_from(key & 7).map_err(|_| Error::Invalid("protobuf wire type"))?;
    Ok((tag, wire))
}

#[inline(always)]
fn read_bytes<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = decode_varint(buf)?;
    let len = usize::try_from(len).map_err(|_| Error::Invalid("truncated message"))?;
    buf.split_off(..len)
        .ok_or(Error::Invalid("truncated message"))
}

#[inline(always)]
fn read_str<'a>(buf: &mut &'a [u8]) -> Result<&'a str> {
    std::str::from_utf8(read_bytes(buf)?).map_err(|_| Error::Invalid("UTF-8"))
}

#[inline(always)]
fn skip_field(wire: WireType, tag: u32, buf: &mut &[u8]) -> Result<()> {
    match wire {
        WireType::LengthDelimited => {
            read_bytes(buf)?;
        }
        WireType::Varint => {
            decode_varint(buf)?;
        }
        WireType::SixtyFourBit => {
            buf.split_off(..8)
                .ok_or(Error::Invalid("truncated message"))?;
        }
        WireType::ThirtyTwoBit => {
            buf.split_off(..4)
                .ok_or(Error::Invalid("truncated message"))?;
        }
        WireType::StartGroup | WireType::EndGroup => skip_group(wire, tag, buf)?,
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn skip_group(wire: WireType, tag: u32, buf: &mut &[u8]) -> Result<()> {
    encoding::skip_field(wire, tag, buf, Default::default())?;
    Ok(())
}

fn decode_category_name(mut buf: &[u8]) -> Result<String> {
    let mut name = "";
    while !buf.is_empty() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == 1 {
            encoding::check_wire_type(WireType::LengthDelimited, wire)?;
            name = read_str(&mut buf)?;
        } else {
            skip_field(wire, tag, &mut buf)?;
        }
    }
    Ok(name.to_ascii_lowercase())
}

impl<T: crate::Merge + 'static> Database<T> {
    // Both V2Ray lists contain length-delimited categories. Keep slices of the
    // input so selecting a category never allocates entries for the other ones.
    fn load(data: Bytes) -> Result<Arc<Self>> {
        if data.len() > MAX_INPUT {
            return Err(Error::Limit("input"));
        }
        let mut entries = AHashMap::new();
        let mut cursor = data.as_ref();
        let mut count = 0usize;
        while !cursor.is_empty() {
            let (tag, wire) = decode_key(&mut cursor)?;
            if tag != 1 {
                skip_field(wire, tag, &mut cursor)?;
                continue;
            }
            encoding::check_wire_type(WireType::LengthDelimited, wire)?;
            let entry = read_bytes(&mut cursor)?;
            count += 1;
            if count > MAX_ENTRIES {
                return Err(Error::Limit("entry count"));
            }
            let category = decode_category_name(entry)?;
            if category.is_empty() || entries.insert(category, data.slice_ref(entry)).is_some() {
                return Err(Error::Invalid("empty or duplicate category"));
            }
        }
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
        build: fn(&[u8], &[String]) -> Result<Rule<T>>,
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
                build(entry, &key.attributes)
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

fn parse_attribute_key(mut buf: &[u8]) -> Result<&str> {
    let mut key = "";
    while !buf.is_empty() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == 1 {
            encoding::check_wire_type(WireType::LengthDelimited, wire)?;
            key = read_str(&mut buf)?;
        } else {
            skip_field(wire, tag, &mut buf)?;
        }
    }
    Ok(key)
}

#[inline]
fn is_lowercase_ascii(value: &str) -> bool {
    !value
        .bytes()
        .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
}

fn lowercase_arc(value: &str) -> Arc<str> {
    if is_lowercase_ascii(value) {
        return Arc::from(value);
    }
    if value.is_ascii() && value.len() <= 256 {
        let mut buf = [0u8; 256];
        let dst = &mut buf[..value.len()];
        dst.copy_from_slice(value.as_bytes());
        dst.make_ascii_lowercase();
        if let Ok(lower) = std::str::from_utf8(dst) {
            return Arc::from(lower);
        }
    }
    Arc::from(value.to_lowercase())
}

fn lowercase_string(value: &str) -> String {
    if is_lowercase_ascii(value) {
        value.to_owned()
    } else {
        value.to_lowercase()
    }
}

fn domain_rules(mut data: &[u8], attrs: &[String]) -> Result<Rule<Domain>> {
    let mut index = Domain::default();
    let mut keywords = Vec::new();
    let mut patterns = Vec::new();
    let mut count = 0usize;
    let mut attr_matched = Vec::new();
    while !data.is_empty() {
        let (tag, wire) = decode_key(&mut data)?;
        if tag != 2 {
            skip_field(wire, tag, &mut data)?;
            continue;
        }
        encoding::check_wire_type(WireType::LengthDelimited, wire)?;
        let mut entry = read_bytes(&mut data)?;
        count += 1;
        if count > MAX_ENTRIES {
            return Err(Error::Limit("entry count"));
        }
        let mut kind = 0i32;
        let mut value = "";
        let mut mask = 0u64;
        if attrs.len() > 64 {
            attr_matched.clear();
            attr_matched.resize(attrs.len(), false);
        }
        while !entry.is_empty() {
            let (tag, wire) = decode_key(&mut entry)?;
            match tag {
                1 => {
                    encoding::check_wire_type(WireType::Varint, wire)?;
                    kind = decode_varint(&mut entry)? as i32;
                }
                2 => {
                    encoding::check_wire_type(WireType::LengthDelimited, wire)?;
                    value = read_str(&mut entry)?;
                }
                3 if !attrs.is_empty() => {
                    encoding::check_wire_type(WireType::LengthDelimited, wire)?;
                    let key = parse_attribute_key(read_bytes(&mut entry)?)?;
                    if attrs.len() <= 64 {
                        for (i, want) in attrs.iter().enumerate() {
                            if key.eq_ignore_ascii_case(want) {
                                mask |= 1u64 << i;
                            }
                        }
                    } else {
                        for (flag, want) in attr_matched.iter_mut().zip(attrs) {
                            if !*flag && key.eq_ignore_ascii_case(want) {
                                *flag = true;
                            }
                        }
                    }
                }
                _ => skip_field(wire, tag, &mut entry)?,
            }
        }
        if !attrs.is_empty() {
            let matched = if attrs.len() <= 64 {
                let all = if attrs.len() == 64 {
                    u64::MAX
                } else {
                    (1u64 << attrs.len()) - 1
                };
                mask == all
            } else {
                attr_matched.iter().all(|&flag| flag)
            };
            if !matched {
                continue;
            }
        }
        if value.is_empty() {
            return Err(Error::Invalid("empty domain rule"));
        }
        match kind {
            0 => keywords.push(lowercase_string(value)),
            1 => patterns.push(value.to_owned()),
            2 => index.insert_suffix(lowercase_arc(value)),
            3 => index.insert_exact(lowercase_arc(value)),
            _ => return Err(Error::Unsupported("GeoSite domain type")),
        }
    }
    Ok(Rule::Leaf(index.compile(keywords, patterns)?))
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

fn parse_cidr(mut buf: &[u8]) -> Result<(&[u8], u32)> {
    let mut ip = &[][..];
    let mut prefix = 0u32;
    while !buf.is_empty() {
        let (tag, wire) = decode_key(&mut buf)?;
        match tag {
            1 => {
                encoding::check_wire_type(WireType::LengthDelimited, wire)?;
                ip = read_bytes(&mut buf)?;
            }
            2 => {
                encoding::check_wire_type(WireType::Varint, wire)?;
                prefix = decode_varint(&mut buf)? as u32;
            }
            _ => skip_field(wire, tag, &mut buf)?,
        }
    }
    Ok((ip, prefix))
}

fn ip_rules(mut data: &[u8], _: &[String]) -> Result<Rule<Ips>> {
    let mut inverse = false;
    let mut count = 0usize;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    while !data.is_empty() {
        let (tag, wire) = decode_key(&mut data)?;
        match tag {
            2 => {
                encoding::check_wire_type(WireType::LengthDelimited, wire)?;
                let entry = read_bytes(&mut data)?;
                count += 1;
                if count > MAX_ENTRIES {
                    return Err(Error::Limit("entry count"));
                }
                let (ip, prefix) = parse_cidr(entry)?;
                match address(ip)?.to_canonical() {
                    IpAddr::V4(ip) if prefix <= 32 => {
                        let bits = ip.to_bits();
                        let mask = u32::MAX.checked_shr(prefix).unwrap_or(0);
                        v4.push((bits & !mask, bits | mask));
                    }
                    IpAddr::V6(ip) if prefix <= 128 => {
                        let bits = ip.to_bits();
                        let mask = u128::MAX.checked_shr(prefix).unwrap_or(0);
                        v6.push((bits & !mask, bits | mask));
                    }
                    _ => return Err(Error::Invalid("CIDR prefix")),
                }
            }
            3 => {
                encoding::check_wire_type(WireType::Varint, wire)?;
                inverse = decode_varint(&mut data)? != 0;
            }
            _ => skip_field(wire, tag, &mut data)?,
        }
    }
    Ok(Rule::Leaf(Ips::from_ranges(v4, v6)).invert_if(inverse))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encoding::encode_varint(v, &mut out);
        out
    }

    fn ld(tag: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = varint(u64::from(tag << 3 | 2));
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    fn key(tag: u32, wire: u32) -> Vec<u8> {
        varint(u64::from((tag << 3) | wire))
    }

    #[test]
    fn wire_decoder_handles_repeated_fields_unknown_wire_types_and_errors() {
        // Unknown fields (64-bit tag 9, 32-bit tag 10, varint tag 11, bytes tag 12),
        // plus repeated name (last wins: "FIRST" -> "second") and inverse flag at end.
        let mut cidr = Vec::new();
        cidr.extend(ld(1, &[192, 0, 2, 1]));
        cidr.extend(ld(1, &[198, 51, 100, 1])); // last ip wins
        cidr.extend(key(2, 0));
        cidr.extend(varint(16));
        cidr.extend(key(2, 0));
        cidr.extend(varint(24)); // last prefix wins
        cidr.extend(key(10, 5));
        cidr.extend([0u8; 4]); // unknown 32-bit field

        let mut cat = Vec::new();
        cat.extend(ld(1, b"FIRST"));
        cat.extend(key(9, 1));
        cat.extend([0u8; 8]); // unknown 64-bit field
        cat.extend(ld(2, &cidr));
        cat.extend(ld(1, b"SECOND")); // last name wins
        cat.extend(key(3, 0));
        cat.extend(varint(1)); // inverse = true after entries

        let db = GeoIp::load(ld(1, &cat).into()).unwrap();
        assert!(matches!(
            db.select(&["first".into()]),
            Err(Error::NotFound(_))
        ));
        let set = db.select(&["second".into()]).unwrap();
        assert!(!set.matches(Ipv4Addr::new(198, 51, 100, 42).into()));
        assert!(set.matches(Ipv4Addr::new(192, 0, 2, 1).into()));

        // Malformed wire payloads must be rejected.
        assert!(GeoIp::load(Bytes::from_static(b"\x00")).is_err()); // tag 0
        assert!(GeoIp::load(Bytes::from_static(b"\x0a\x05abc")).is_err()); // truncated
        assert!(GeoSite::load(ld(1, &ld(1, &[0xff, 0xfe])).into()).is_err()); // bad UTF-8
    }

    #[test]
    fn geosite_attribute_filter_handles_uppercase_and_over_64_attributes() {
        let mut attrs = Vec::new();
        let mut entry = Vec::new();
        entry.extend(key(1, 0));
        entry.extend(varint(2)); // suffix
        entry.extend(ld(2, b"EXAMPLE.ORG"));
        for i in 0..66 {
            let name = format!("a{i}");
            let attr = ld(1, name.as_bytes());
            entry.extend(ld(3, &attr));
            attrs.push(name);
        }
        let mut cat = ld(1, b"big");
        cat.extend(ld(2, &entry));
        let db = GeoSite::load(ld(1, &cat).into()).unwrap();

        let matched = db
            .select(&[Selector {
                category: "big".into(),
                attributes: attrs.clone(),
            }])
            .unwrap();
        assert!(matched.matches("sub.example.org"));

        attrs.push("missing".into());
        let unmatched = db
            .select(&[Selector {
                category: "big".into(),
                attributes: attrs,
            }])
            .unwrap();
        assert!(!unmatched.matches("sub.example.org"));
    }
}
