use crate::{Domain, Format, Ips, Result, Rule};
use ahash::AHashMap;
use parking_lot::Mutex;
use std::sync::{Arc, LazyLock, Weak};

pub(super) const MAX_INDEXES: usize = 4096;
pub(super) static DOMAINS: LazyLock<Cache<Domain>> = LazyLock::new(Default::default);
pub(super) static IPS: LazyLock<Cache<Ips>> = LazyLock::new(Default::default);

pub(super) struct Cache<T: 'static>(Mutex<AHashMap<blake3::Hash, Weak<Compiled<T>>>>);

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

pub(super) struct Compiled<T: 'static> {
    key: blake3::Hash,
    cache: &'static Cache<T>,
    pub rule: Rule<T>,
}

impl<T> Drop for Compiled<T> {
    fn drop(&mut self) {
        let mut map = self.cache.0.lock();
        // Another load may already have replaced this entry.
        if map
            .get(&self.key)
            .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self))
        {
            map.remove(&self.key);
            if map.capacity() > 64 && map.len() * 4 < map.capacity() {
                map.shrink_to_fit();
            }
        }
    }
}

pub(super) enum Source<'a> {
    Binary(Format),
    Geo(&'a [String]),
}

impl<T> Cache<T> {
    pub fn get_or_compile(
        &'static self,
        source: Source<'_>,
        data: &[u8],
        compile: impl FnOnce() -> Result<Rule<T>>,
    ) -> Result<Arc<Compiled<T>>> {
        // Each payload type has its own cache. Frame the variable-length inputs
        // so neither data nor attribute boundaries can alias another selection.
        let mut hash = blake3::Hasher::new();
        let (tag, attributes): (_, &[String]) = match source {
            Source::Binary(Format::Mrs) => (b"mrs", &[]),
            Source::Binary(Format::Srs) => (b"srs", &[]),
            Source::Geo(attrs) => (b"geo", attrs),
        };
        hash.update(tag);
        for part in std::iter::once(data).chain(attributes.iter().map(String::as_bytes)) {
            hash.update(&(part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        let key = hash.finalize();
        if let Some(existing) = self.0.lock().get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        // Compile outside the lock and publish only one winner.
        let rule = compile()?;
        let mut map = self.0.lock();
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let root = Arc::new(Compiled {
            key,
            cache: self,
            rule,
        });
        if map.len() < MAX_INDEXES {
            map.insert(key, Arc::downgrade(&root));
        }
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GeoSite, IpSet, Selector};
    use std::net::Ipv4Addr;

    fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
        assert!(bytes.len() < 128);
        [&[tag << 3 | 2, bytes.len() as u8], bytes].concat()
    }

    fn category(name: &str, entries: &[&[u8]]) -> Vec<u8> {
        let mut data = field(1, name.as_bytes());
        for e in entries {
            data.extend(field(2, e));
        }
        field(1, &data)
    }

    fn mrs_ip(ranges: &[(Ipv4Addr, Ipv4Addr)]) -> Vec<u8> {
        let mut body = vec![1];
        body.extend((ranges.len() as u64).to_be_bytes());
        for &(start, end) in ranges {
            body.extend(start.to_ipv6_mapped().octets());
            body.extend(end.to_ipv6_mapped().octets());
        }
        let mut bytes = b"MRS\x01".to_vec();
        bytes.push(1);
        bytes.extend((ranges.len() as u64).to_be_bytes());
        bytes.extend(0_u64.to_be_bytes());
        bytes.extend(body);
        zstd::encode_all(bytes.as_slice(), 1).unwrap()
    }

    #[test]
    fn shared_cache_reuses_indexes_across_databases_and_reclaims_on_drop() {
        let geosite_bytes = category(
            "shared-test",
            &[
                b"\x08\x02\x12\x0bexample.org\x1a\x04\x0a\x02cn\x1a\x05\x0a\x03ads",
                b"\x08\x03\x12\x09exact.dev",
            ],
        );
        let db1 = GeoSite::load(geosite_bytes.clone().into()).unwrap();
        let db2 = GeoSite::load(geosite_bytes.into()).unwrap();
        let s1 = db1
            .select(&[Selector {
                category: "SHARED-TEST".into(),
                attributes: vec!["CN".into(), "ads".into()],
            }])
            .unwrap();
        let s2 = db2
            .select(&[Selector {
                category: "shared-test".into(),
                attributes: vec!["ads".into(), "cn".into(), "CN".into()],
            }])
            .unwrap();
        assert!(Arc::ptr_eq(&s1.0.0[0], &s2.0.0[0]));
        let unfiltered = db2
            .select(&[Selector {
                category: "shared-test".into(),
                attributes: vec![],
            }])
            .unwrap();
        assert!(unfiltered.matches("exact.dev"));
        assert!(!s1.matches("exact.dev"));
        let geo_key = s1.0.0[0].key;
        assert!(DOMAINS.0.lock().contains_key(&geo_key));
        let weak_geo = Arc::downgrade(&s1.0.0[0]);
        drop((s1, s2, db1, db2));
        assert!(weak_geo.upgrade().is_none());
        assert!(!DOMAINS.0.lock().contains_key(&geo_key));
    }

    #[test]
    fn union_keeps_binary_index_shared_until_last_drop() {
        let mrs_bytes = mrs_ip(&[(
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 9),
        )]);
        let ip1 = IpSet::load(Format::Mrs, &mrs_bytes).unwrap();
        assert!(IpSet::load(Format::Srs, &mrs_bytes).is_err());
        let ip2 = IpSet::load(Format::Mrs, &mrs_bytes).unwrap();
        assert!(Arc::ptr_eq(&ip1.0.0[0], &ip2.0.0[0]));
        let mrs_key = ip1.0.0[0].key;
        assert!(IPS.0.lock().contains_key(&mrs_key));
        let union = IpSet::union(&[ip1]);
        drop(ip2);
        // Keeping only the union alive still preserves cache sharing on reload.
        let ip3 = IpSet::load(Format::Mrs, &mrs_bytes).unwrap();
        assert!(Arc::ptr_eq(&union.0.0[0], &ip3.0.0[0]));
        let weak_mrs = Arc::downgrade(&union.0.0[0]);
        drop((union, ip3));
        assert!(weak_mrs.upgrade().is_none());
        assert!(!IPS.0.lock().contains_key(&mrs_key));
    }
}
