//! cargo bench -p plumbd-rules --bench rules -- [--runs N] [filter]
#[path = "../../bench/suite.rs"]
mod bench;

use bench::{Result, Suite};
use bytes::Bytes;
use plumbd_rules::{GeoIp, GeoSite, Selector};
use prost::Message;
use std::{hint::black_box, net::Ipv4Addr, time::Instant};

// Both formats use a repeated list of length-delimited categories and entries.
#[derive(Message)]
struct Database {
    #[prost(message, repeated, tag = "1")]
    categories: Vec<Category>,
}

#[derive(Message)]
struct Category {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(bytes = "vec", repeated, tag = "2")]
    entries: Vec<Vec<u8>>,
}

#[derive(Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    name: String,
}

#[derive(Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

fn database(count: u32, size: u32, entry: impl Fn(u32, u32) -> Vec<u8>) -> Bytes {
    Database {
        categories: (0..count)
            .map(|c| Category {
                name: format!("group-{c}"),
                entries: (0..size).map(|i| entry(c, i)).collect(),
            })
            .collect(),
    }
    .encode_to_vec()
    .into()
}

fn domain(c: u32, i: u32) -> Vec<u8> {
    Domain {
        kind: if i.is_multiple_of(10) { 3 } else { 2 },
        name: format!("s{i}.c{c}.example.net"),
    }
    .encode_to_vec()
}

fn lookups<T>(queries: &[(T, bool)], rounds: usize, matches: impl Fn(&T) -> bool) -> f64 {
    for (q, expected) in queries {
        assert_eq!(matches(q), *expected);
    }
    let start = Instant::now();
    let mut hits = 0;
    for _ in 0..rounds {
        for (q, _) in queries {
            hits += usize::from(matches(black_box(q)));
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(hits, queries.len() * rounds / 2);
    (queries.len() * rounds) as f64 / elapsed.as_secs_f64() / 1e6
}

fn main() -> Result {
    let mut suite = Suite::new()?;
    suite.measure("geosite-load-500cats-100k", "ms", || {
        let data = database(500, 200, domain);
        let start = Instant::now();
        let db = GeoSite::load(data)?;
        let elapsed = start.elapsed();
        let last = db.select(&[Selector {
            category: "group-499".into(),
            attributes: vec![],
        }])?;
        assert!(last.matches("s199.c499.example.net"));
        Ok(elapsed.as_secs_f64() * 1e3)
    })?;
    let groups: Vec<_> = (0..20).map(|i| format!("group-{i}")).collect();
    // Leave holes between /24s so adjacent ranges cannot collapse into one.
    let network = |i| u32::from(Ipv4Addr::new(10, 0, 0, 0)) + i * 1024u32;
    let ips = GeoIp::load(database(20, 1000, |c, i| {
        Cidr {
            ip: network(c * 1000 + i).to_be_bytes().to_vec(),
            prefix: 24,
        }
        .encode_to_vec()
    }))?;
    let domains = GeoSite::load(database(20, 2000, domain))?;
    let selectors: Vec<_> = groups
        .iter()
        .map(|category| Selector {
            category: category.clone(),
            attributes: vec![],
        })
        .collect();

    // Track the cost of building the selected indexes separately. No sets
    // survive between samples, so the weak caches cannot satisfy a selection.
    suite.measure("geoip-select-20cats-20k", "ms", || {
        let start = Instant::now();
        let set = ips.select(&groups)?;
        let elapsed = start.elapsed();
        assert!(set.matches(Ipv4Addr::from(network(19_999)).into()));
        Ok(elapsed.as_secs_f64() * 1e3)
    })?;
    suite.measure("geosite-select-20cats-40k", "ms", || {
        let start = Instant::now();
        let set = domains.select(&selectors)?;
        let elapsed = start.elapsed();
        assert!(set.matches("s1999.c19.example.net"));
        Ok(elapsed.as_secs_f64() * 1e3)
    })?;
    for (name, count, near) in [
        ("ipset-1cat-1k", 1, false),
        ("ipset-union-20cats-20k", 20, false),
        ("ipset-union-20cats-20k-near-misses", 20, true),
    ] {
        suite.measure(name, "Mops/s", || {
            let set = ips.select(&groups[..count])?;
            let queries: Vec<_> = (0..4096u32)
                .map(|i| {
                    let hit = i % 2 == 0;
                    let prefix = network(i * 97 % (count as u32 * 1000));
                    let ip = if hit {
                        prefix + 42
                    } else if near {
                        prefix + 256
                    } else {
                        u32::from(Ipv4Addr::new(198, 51, 0, 0)) + i
                    };
                    (Ipv4Addr::from(ip), hit)
                })
                .collect();
            Ok(lookups(&queries, 500, |ip| set.matches((*ip).into())))
        })?;
    }
    for (name, count) in [("domainset-1cat-2k", 1), ("domainset-union-20cats-40k", 20)] {
        suite.measure(name, "Mops/s", || {
            let set = domains.select(&selectors[..count])?;
            let queries: Vec<_> = (0..2048)
                .map(|i| {
                    let c = (i / 2) % count;
                    match i % 4 {
                        0 => (
                            format!("api.edge.s{}.c{c}.example.net", i * 31 % 2000 + 1),
                            true,
                        ),
                        1 => (format!("cdn{i}.sub.unmatched.test"), false),
                        2 => (format!("s{}.c{c}.example.net", i * 31 % 2000), true),
                        _ => (format!("edge.s{}.c{c}.example.net", i % 200 * 10), false),
                    }
                })
                .collect();
            Ok(lookups(&queries, 100, |name| set.matches(name)))
        })?;
    }
    suite.finish()
}
