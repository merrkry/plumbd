use super::{Trie, bit};
use crate::Format;
use ahash::AHashMap;

// SRS encodes AdGuard anchors as edges in a reversed domain trie.
const SUFFIX: u8 = b'\x08';
const ROOT: u8 = b'\n';
const PREFIX: u8 = b'\r';
const ANY: u8 = b'*';
const MAX_DEPTH: usize = 100;

impl Trie {
    pub(crate) fn matches_adguard(&self, name: &str) -> bool {
        debug_assert!(matches!(self.format, Format::Srs));
        debug_assert!(!name.is_empty());
        // Reserve one byte for the suffix marker used on retries.
        if name.is_ascii() {
            debug_assert!(name.len() <= 253);
            let mut buf = [0; 254];
            let key = &mut buf[..=name.len()];
            key[1..].copy_from_slice(name.as_bytes());
            key[1..].reverse();
            self.match_reversed(key)
        } else {
            let mut key = String::from("\x08");
            key.extend(name.chars().rev());
            self.match_reversed(&mut key.into_bytes())
        }
    }

    fn match_reversed(&self, key: &mut [u8]) -> bool {
        let mut search = Search::default();
        if search.walk(self, 0, &key[1..], 0) {
            return true;
        }

        // sing-box also tries an explicit suffix marker at each label boundary.
        // On ordinary names a leading SUFFIX edge has already tried every
        // suffix, unless the wildcard depth limit cut off a branch.
        let root = &self.labels[..self.starts[1] as usize];
        if !root
            .iter()
            .any(|label| matches!(*label, SUFFIX | ANY | PREFIX))
        {
            return false;
        }
        if root.first() == Some(&SUFFIX) && key[1] != SUFFIX && !search.depth_capped {
            return false;
        }
        for i in 0..key.len() {
            if i == 0 || key[i] == b'.' {
                key[i] = SUFFIX;
                if Search::default().walk(self, 0, &key[i..], 0) {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Default)]
struct Search {
    // At a wildcard, trying a suffix also tries every shorter suffix. Record
    // the longest one explored at each depth to avoid exponential retries.
    tried: AHashMap<(usize, usize), usize>,
    depth_capped: bool,
}

impl Search {
    fn walk(&mut self, trie: &Trie, mut node: usize, mut key: &[u8], depth: usize) -> bool {
        if depth > MAX_DEPTH {
            self.depth_capped = true;
            return false;
        }
        loop {
            let start = trie.starts[node] as usize;
            let edges = &trie.labels[start..trie.starts[node + 1] as usize];
            if key.is_empty() {
                if bit(&trie.leaves, node) {
                    return true;
                }
                for (i, &label) in edges.iter().enumerate() {
                    match label {
                        PREFIX | ROOT | SUFFIX => return true,
                        ANY => return self.walk(trie, start + i + 1, key, depth + 1),
                        _ if label > ANY => break,
                        _ => {}
                    }
                }
                return false;
            }

            let ch = key[0];
            for (i, &label) in edges.iter().enumerate() {
                let child = start + i + 1;
                match label {
                    PREFIX => return true,
                    ROOT if ch == b'.' && bit(&trie.leaves, child) => return true,
                    // The first exact edge takes precedence over later wildcards.
                    _ if label == ch || label > ANY => break,
                    ANY | SUFFIX => {
                        // Only nested wildcards can revisit an edge.
                        let mut count = key.len() + 1;
                        if depth != 0 {
                            let tried = self.tried.entry((child, depth)).or_default();
                            if *tried >= count {
                                continue;
                            }
                            count -= std::mem::replace(tried, count);
                        }
                        for offset in 0..count {
                            if self.walk(trie, child, &key[offset..], depth + 1) {
                                return true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            let Ok(i) = edges.binary_search(&ch) else {
                return false;
            };
            node = start + i + 1;
            key = &key[1..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // One encoded path with a single terminal leaf.
    fn path(pattern: &str) -> Trie {
        let labels = pattern.chars().rev().collect::<String>().into_bytes();
        let n = labels.len();
        let mut leaves = vec![0; n / 64 + 1];
        leaves[n / 64] |= 1 << (n % 64);
        let mut bitmap = vec![0; (2 * n) / 64 + 1];
        for i in (1..2 * n).step_by(2).chain([2 * n]) {
            bitmap[i / 64] |= 1 << (i % 64);
        }
        let Ok(trie) = Trie::new(Format::Srs, leaves, &bitmap, &labels) else {
            panic!("invalid single-path trie");
        };
        trie
    }

    #[test]
    fn unicode_labels_and_literal_wildcard_queries() {
        let unicode = path("\nbücher.test");
        assert!(unicode.matches_adguard("shop.bücher.test"));
        assert!(!unicode.matches_adguard("notbücher.test"));
        let wildcard = path("\nexample.*");
        assert!(wildcard.matches_adguard("www.example.co.uk"));
        assert!(wildcard.matches_adguard("example.*"));
        assert!(wildcard.matches_adguard("example.!test"));
        assert!(!wildcard.matches_adguard("notexample.com"));
    }

    #[test]
    fn nested_wildcards_reuse_suffixes_and_respect_the_sing_box_depth_limit() {
        let wild = path(&format!("x{}y.test", "*".repeat(20)));
        assert!(wild.matches_adguard("xy.test"));
        assert!(wild.matches_adguard("x.a.by.test"));
        assert!(!wild.matches_adguard(&format!("{}y.test", "a".repeat(247))));
        let limit = path(&"*".repeat(MAX_DEPTH));
        assert!(limit.matches_adguard("a"));
        let too_deep = path(&"*".repeat(MAX_DEPTH + 1));
        assert!(!too_deep.matches_adguard("a"));
    }
}
