#![expect(
    clippy::unwrap_used,
    reason = "test encoders write to in-memory buffers"
)]
use flate2::{Compression, write::ZlibEncoder};
use plumbd_rules::{DomainSet, Error, Format, GeoIp, GeoSite, IpSet, RuleSet, Selector};
use std::{io::Write, net::Ipv4Addr};

fn mrs(behavior: u8, count: u64, body: &[u8]) -> Vec<u8> {
    let mut bytes = b"MRS\x01".to_vec();
    bytes.push(behavior);
    bytes.extend(count.to_be_bytes());
    bytes.extend(0_u64.to_be_bytes());
    bytes.extend(body);
    zstd::encode_all(bytes.as_slice(), 1).unwrap()
}

fn srs(version: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = b"SRS".to_vec();
    data.push(version);
    let mut zlib = ZlibEncoder::new(data, Compression::fast());
    zlib.write_all(payload).unwrap();
    zlib.finish().unwrap()
}

#[test]
fn mihomo_wildcards_distinguish_root_single_and_multiple_labels() {
    // Mihomo DomainSetBuilder for a.b, +.x.y, *.c.d and .z.q.
    let mut trie = vec![
        1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 7, 18, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 30,
        170, 181, 85, 80, 0, 0, 0, 0, 0, 0, 0, 18,
    ];
    trie.extend(b"bdqy....aczx...*++");
    let bytes = mrs(0, 4, &trie);
    let set = DomainSet::load(Format::Mrs, &bytes).unwrap();
    let rules = RuleSet::load(Format::Mrs, &bytes).unwrap();
    assert!(rules.matches_domain("a.b"));
    assert!(!rules.matches_ip(Ipv4Addr::LOCALHOST.into()));
    for hit in ["A.B.", "x.y", "a.b.x.y", "test.c.d", "a.b.z.q"] {
        assert!(set.matches(hit), "{hit}");
    }
    for miss in ["test.a.b", "ax.y", "c.d", "a.b.c.d", "z.q"] {
        assert!(!set.matches(miss), "{miss}");
    }
    assert!(matches!(
        IpSet::load(Format::Mrs, &bytes),
        Err(Error::Unsupported(_))
    ));
    trie[32] = 255;
    assert!(DomainSet::load(Format::Mrs, &mrs(0, 4, &trie)).is_err());
}

#[test]
fn sing_suffix_encodings_and_truncated_streams() {
    // sing/domain.NewMatcher with exact a.b, suffixes x.y and .z.q.
    for (version, trie) in [
        (
            1,
            &b"\x00\x01\0\0\0\0\0\0\x32\x80\x01\0\0\0\0\x07\x55\xaa\xa8\x0dbqy...azx..\r\r"[..],
        ),
        (
            2,
            &b"\x00\x01\0\0\0\0\0\0\x18\x80\x01\0\0\0\0\x01\xd5\xaa\xa8\x0cbqy...azx.\n\r"[..],
        ),
    ] {
        let data = srs(version, &[&[1, 0, 2][..], trie, &[255, 0]].concat());
        let set = DomainSet::load(Format::Srs, &data).unwrap();
        for hit in ["a.b", "x.y", "a.x.y", "a.b.z.q"] {
            assert!(set.matches(hit), "{version}: {hit}");
        }
        for miss in ["a.a.b", "notx.y", "z.q"] {
            assert!(!set.matches(miss), "{version}: {miss}");
        }
        assert!(DomainSet::load(Format::Srs, &data[..data.len() - 1]).is_err());
    }
}

#[test]
fn logical_srs_preserves_negation_and_rejects_mixed_conditions() {
    // contains "ad" AND NOT /^safe/
    let data = srs(
        5,
        b"\x01\x01\0\x02\0\x03\x01\x02ad\xff\0\0\x04\x01\x05^safe\xff\x01\0",
    );
    let set = DomainSet::load(Format::Srs, &data).unwrap();
    assert!(set.matches("ads.test"));
    assert!(!set.matches("safe.ads.test"));
    assert!(!set.matches("other.test"));
    let mixed = srs(3, b"\x01\0\x03\x01\x02ad\x09\x01\x01\xbb\xff\0");
    assert!(matches!(
        DomainSet::load(Format::Srs, &mixed),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn mixed_srs_preserves_domain_and_ip_exceptions_and_multiple_roots() {
    // Generated with sing-box rule-set compile mixed.json.
    let data = include_bytes!("data/mixed.srs");
    let rules = RuleSet::load(Format::Srs, data).unwrap();
    for hit in ["example.org", "WWW.EXAMPLE.ORG.", "abcd"] {
        assert!(rules.matches_domain(hit), "{hit}");
    }
    for miss in ["skip.example.org", "other.org", "bad..example.org"] {
        assert!(!rules.matches_domain(miss), "{miss}");
    }
    for hit in [
        "198.51.100.42",
        "::ffff:198.51.100.127",
        "2001:db8:1::1",
        "203.0.113.1",
    ] {
        assert!(rules.matches_ip(hit.parse().unwrap()), "{hit}");
    }
    for miss in ["198.51.100.128", "2001:db8:2::1", "97.98.99.100"] {
        assert!(!rules.matches_ip(miss.parse().unwrap()), "{miss}");
    }
    assert!(matches!(
        DomainSet::load(Format::Srs, data),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        IpSet::load(Format::Srs, data),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn missing_input_is_false_before_grouping_and_negation() {
    let keyword = &b"\x03\x01\x02ad"[..];
    let cidr = &b"\x06\x01\0\0\0\0\0\0\0\x01\x04\x0a\0\0\0\x04\x0a\0\0\xff"[..];
    let load = |parts: &[&[u8]]| RuleSet::load(Format::Srs, &srs(2, &parts.concat())).unwrap();
    let ip = Ipv4Addr::new(10, 0, 0, 42).into();
    let other = Ipv4Addr::LOCALHOST.into();

    let default_rule = |invert: u8| load(&[&[1, 0], cidr, keyword, &[255, invert]]);
    // One logical group with a domain child and a destination IP child.
    let group = |mode: u8, invert: u8| {
        load(&[
            &[1, 1, mode, 2, 0],
            keyword,
            &[255, 0, 0],
            cidr,
            &[255, 0, invert],
        ])
    };
    let not_ip = load(&[b"\x01\0", cidr, b"\xff\x01"]);
    let not_domain = load(&[b"\x01\0", keyword, b"\xff\x01"]);
    // Invalid input is rejected before evaluation, even under NOT.
    assert!(!not_ip.matches_domain("bad..test"));

    for (name, rules, expected) in [
        ("NOT ip", not_ip, [true, true, false, true]),
        ("NOT domain", not_domain, [false, true, true, true]),
        ("AND", group(0, 0), [false; 4]),
        ("NOT AND", group(0, 1), [true; 4]),
        ("OR", group(1, 0), [true, false, true, false]),
        ("NOT OR", group(1, 1), [false, true, false, true]),
        ("default", default_rule(0), [true, false, true, false]),
        (
            "inverted default",
            default_rule(1),
            [false, true, false, true],
        ),
    ] {
        let actual = [
            rules.matches_domain("ad.test"),
            rules.matches_domain("other.test"),
            rules.matches_ip(ip),
            rules.matches_ip(other),
        ];
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn mixed_loader_rejects_empty_duplicate_and_unsupported_conditions() {
    for payload in [
        &b"\x01\0\xff\0"[..],
        b"\x01\0\x03\0\xff\0",
        b"\x01\0\x06\x01\0\0\0\0\0\0\0\0\xff\0",
        b"\x01\0\x03\x01\x01a\x03\x01\x01b\xff\0",
    ] {
        assert!(matches!(
            RuleSet::load(Format::Srs, &srs(2, payload)),
            Err(Error::Invalid(_))
        ));
    }
    let port = srs(3, b"\x01\0\x03\x01\x02ad\x09\x01\x01\xbb\xff\0");
    assert!(matches!(
        RuleSet::load(Format::Srs, &port),
        Err(Error::Unsupported(_))
    ));
}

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

#[test]
fn selected_attributes_are_local_to_each_category_and_survive_union() {
    let data = [
        category(
            "ONE",
            &[
                b"\x08\x02\x12\x03a.b\x1a\x04\x0a\x02cn",
                b"\x08\x02\x12\x03c.d",
            ],
        ),
        category(
            "TWO",
            &[
                b"\x08\x03\x12\x03x.y",
                b"\x12\x03key",
                b"\x08\x01\x12\x04^re$",
            ],
        ),
    ]
    .concat();
    let db = GeoSite::load(data.into()).unwrap();
    let select = |s: &str| Selector {
        category: s.to_owned(),
        attributes: vec![],
    };
    assert!(matches!(
        db.select(&[select("missing")]),
        Err(Error::NotFound(_))
    ));
    let view = db
        .select(&[
            Selector {
                attributes: vec!["CN".into()],
                ..select("one")
            },
            select("two"),
        ])
        .unwrap();
    let unfiltered = db.select(&[select("one"), select("two")]).unwrap();
    assert!(unfiltered.matches("c.d"));
    let extra = DomainSet::load(Format::Srs, &srs(3, b"\x01\0\x03\x01\x02zz\xff\0")).unwrap();
    let all = DomainSet::union(&[view.clone(), extra]);
    drop(db);
    assert!(!view.matches("zzz"));
    for hit in ["www.a.b", "X.Y.", "xkeyz", "re", "zzz"] {
        assert!(all.matches(hit), "{hit}");
    }
    for miss in ["x.x.y", "c.d", "rare", "bad..a.b"] {
        assert!(!all.matches(miss), "{miss}");
    }
}

fn ipv4_set(ranges: &[(u32, u32)]) -> IpSet {
    let count = ranges.len() as u64;
    let mut body = vec![1];
    body.extend(count.to_be_bytes());
    for &(start, end) in ranges {
        for addr in [start, end] {
            body.extend(Ipv4Addr::from_bits(addr).to_ipv6_mapped().octets());
        }
    }
    IpSet::load(Format::Mrs, &mrs(1, count, &body)).unwrap()
}

#[test]
fn ipv4_ranges_preserve_gaps_and_spanning_intervals_at_both_address_extremes() {
    let mut ranges: Vec<_> = (0..=u16::MAX)
        .step_by(97)
        .filter(|start| !(40_000..50_000).contains(start))
        .map(|start| (start, start.saturating_add(start % 31)))
        .collect();
    ranges.extend([(3800, 14_300), (14_000, 17_000), (u16::MAX, u16::MAX)]);
    let mut expected = vec![false; 1 << 16];
    for &(start, end) in &ranges {
        expected[usize::from(start)..=usize::from(end)].fill(true);
    }

    // Cover two dense /16s and the same ranges spread across all of IPv4.
    for (base, stride) in [(0, 1), (0xffff_0000, 1), (0, 0x0001_0001)] {
        let address = |i: u16| base + u32::from(i) * stride;
        let mapped: Vec<_> = ranges
            .iter()
            .map(|&(a, b)| (address(a), address(b)))
            .collect();
        let set = ipv4_set(&mapped);
        for i in 0..=u16::MAX {
            let ip = Ipv4Addr::from_bits(address(i));
            assert_eq!(set.matches(ip.into()), expected[usize::from(i)], "{ip}");
        }
    }
}

#[test]
fn both_address_families_ranges_and_inverse_categories() {
    let address = |last| Ipv4Addr::new(192, 0, 2, last).to_bits();
    let mrs = ipv4_set(&[(address(10), address(20))]);
    let srs = IpSet::load(
        Format::Srs,
        &srs(
            2,
            b"\x01\0\x06\x01\0\0\0\0\0\0\0\x01\x04\x0a\0\0\0\x04\x0a\0\0\xff\xff\0",
        ),
    )
    .unwrap();
    let mut prefix = field(
        1,
        &"2001:db8::".parse::<std::net::Ipv6Addr>().unwrap().octets(),
    );
    prefix.extend([16, 32]);
    let db = GeoIp::load(
        [
            category("v6", &[&prefix]),
            field(1, b"\x0a\x03inv\x12\x06\x0a\x04\0\0\0\0\x18\x01"),
        ]
        .concat()
        .into(),
    )
    .unwrap();
    let inv = db.select(&["inv".into()]).unwrap();
    assert!(!inv.matches("1.2.3.4".parse().unwrap()));
    assert!(inv.matches("::1".parse().unwrap()));
    let set = IpSet::union(&[mrs, srs, db.select(&["V6".into()]).unwrap()]);
    for hit in [
        "192.0.2.10",
        "::ffff:192.0.2.20",
        "10.0.0.255",
        "2001:db8::1",
    ] {
        assert!(set.matches(hit.parse().unwrap()), "{hit}");
    }
    for miss in ["192.0.2.9", "192.0.2.21", "10.0.1.0", "2001:db9::1"] {
        assert!(!set.matches(miss.parse().unwrap()), "{miss}");
    }
    let mixed = IpSet::union(&[inv, set.clone()]);
    assert!(mixed.matches("::1".parse().unwrap()));
    assert!(mixed.matches("::ffff:192.0.2.10".parse().unwrap()));
    assert!(!mixed.matches("192.0.2.21".parse().unwrap()));
    assert!(!set.matches("::1".parse().unwrap()));
}

#[test]
fn adguard_srs_matches_anchors_wildcards_exceptions_and_important_rules() {
    // Generated with sing-box rule-set convert --type adguard adguard.txt.
    let data = include_bytes!("data/adguard.srs");
    let set = DomainSet::load(Format::Srs, data).unwrap();
    let rules = RuleSet::load(Format::Srs, data).unwrap();
    assert!(matches!(
        IpSet::load(Format::Srs, data),
        Err(Error::Unsupported(_))
    ));
    let hits = [
        "sagernet.org",
        "WWW.SAGERNET.ORG.",
        "sub.sing-box.sagernet.org",
        "example.org",
        "www.example.org",
        "sub.allow.example.org",
        "example.com",
        "example.net",
        "isexample.net",
        "example.edu",
        "example.edu.cn",
        "example.edutest",
        "www.example.edu",
        "example.gov",
        "example.gov.cn",
        "example.govtest",
        "example.arpa",
        "www.example.arpa.cn",
        "exile.io",
        "exle.io",
        "ex123le.io",
        "www.exile.io",
        "wild.dev",
        "mywild.dev",
        "sub.wild.dev",
        "a.subonly.dev",
        "a.b.subonly.dev",
        "app.com",
        "app.co.uk",
        "www.app.net",
        "ad42.regex.test",
    ];
    let misses = [
        "sing-box.sagernet.org",
        "allow.example.org",
        "notexample.org",
        "example.org.cn",
        "www.example.com",
        "example.net.cn",
        "notexample.edu",
        "www.example.gov",
        "exile.io.cn",
        "wild.dev.cn",
        "subonly.dev",
        "notsubonly.dev",
        "notapp.com",
        "adx.regex.test",
        "",
        "bad..example.org",
    ];
    for hit in hits {
        assert!(set.matches(hit), "expected hit: {hit}");
        assert!(rules.matches_domain(hit), "expected hit: {hit}");
    }
    for miss in misses {
        assert!(!set.matches(miss), "expected miss: {miss}");
        assert!(!rules.matches_domain(miss), "expected miss: {miss}");
    }

    let extra = DomainSet::load(Format::Srs, &srs(2, b"\x01\0\x03\x01\x06extra!\xff\0")).unwrap();
    let combined = DomainSet::union(&[set, extra]);
    assert!(combined.matches("www.example.org"));
    assert!(!combined.matches("allow.example.org"));
    assert!(combined.matches("my.extra!.test"));
}

#[test]
fn adguard_items_share_a_rule_with_domain_conditions_and_reject_invalid_data() {
    // One edge labelled 'a' ending in a leaf.
    let trie = b"\0\x01\0\0\0\0\0\0\0\x02\x01\0\0\0\0\0\0\0\x06\x01a";
    let load = |items: &[&[u8]]| DomainSet::load(Format::Srs, &srs(2, &items.concat()));
    let start = &b"\x01\0\x10"[..];
    let end = &b"\xff\0"[..];
    let set = load(&[start, trie, b"\x03\x01\x03foo", end]).unwrap();
    assert!(set.matches("a"));
    assert!(set.matches("sub.foo"));
    assert!(!set.matches("sub.a"));
    assert!(matches!(
        load(&[start, trie, b"\x10", trie, end]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        load(&[start, &trie[..trie.len() - 1]]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        load(&[start, b"\x01", &trie[1..], end]),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        load(&[start, b"\0\0\0\0", end]),
        Err(Error::Limit(_))
    ));
    assert!(matches!(
        load(&[start, trie, b"\x06", end]),
        Err(Error::Unsupported(_))
    ));
}
