mod adguard;

use crate::{Error, Format, Result};

/// Breadth-first edges in both formats are numbered one below their child.
/// Decode the unary degrees once, keeping the labels in their original order.
pub(super) struct Trie {
    format: Format,
    labels: Box<[u8]>,
    starts: Vec<u32>,
    leaves: Vec<u64>,
}

impl Trie {
    pub fn new(format: Format, leaves: Vec<u64>, bitmap: &[u64], labels: &[u8]) -> Result<Self> {
        let edges = labels.len();
        if edges == 0 || edges > 16_000_000 {
            return Err(Error::Limit("trie size"));
        }
        let nodes = edges + 1;
        if leaves.len() != nodes.div_ceil(64)
            || bitmap.len() != (edges + nodes).div_ceil(64)
            || leaves[0] & 1 != 0
        {
            return Err(Error::Invalid("trie dimensions"));
        }
        let mut starts = Vec::with_capacity(nodes + 1);
        starts.push(0);
        let mut pos = 0;
        for node in 0..nodes {
            let start = pos - node;
            if start < node {
                return Err(Error::Invalid("disconnected trie"));
            }
            while pos < edges + nodes && !bit(bitmap, pos) {
                pos += 1;
            }
            let end = pos - node;
            if end > edges
                || pos == edges + nodes
                || end - start > 256
                || (start == end && !bit(&leaves, node))
                || labels[start..end].windows(2).any(|p| p[0] >= p[1])
            {
                return Err(Error::Invalid("trie edges"));
            }
            starts.push(end as u32);
            pos += 1;
        }
        if pos != edges + nodes {
            return Err(Error::Invalid("trie edge count"));
        }
        Ok(Self {
            format,
            leaves,
            starts,
            labels: labels.into(),
        })
    }

    pub fn matches(&self, name: &str) -> bool {
        if name.is_ascii() {
            return self.walk(0, name.as_bytes());
        }
        // Both upstream writers reverse code points, not UTF-8 bytes.
        let mut reversed: Vec<u8> = name.chars().rev().collect::<String>().into_bytes();
        reversed.reverse();
        self.walk(0, &reversed)
    }

    fn walk(&self, mut node: usize, mut key: &[u8]) -> bool {
        loop {
            let start = self.starts[node] as usize;
            let end = self.starts[node + 1] as usize;
            let edges = &self.labels[start..end];
            let next = key.last().copied();
            match self.format {
                Format::Srs => {
                    if edges.first() == Some(&b'\r')
                        || (matches!(next, None | Some(b'.')) && edges.first() == Some(&b'\n'))
                    {
                        return true;
                    }
                }
                Format::Mrs if next.is_some() => {
                    // Edges are sorted. Ordinary domain characters follow both
                    // wildcard markers, so most nodes need only one comparison.
                    for (i, &label) in edges.iter().enumerate() {
                        if label > b'+' {
                            break;
                        }
                        if label == b'+' {
                            return true;
                        }
                        if label == b'*' {
                            let remaining =
                                key.iter().rposition(|&b| b == b'.').map_or(0, |j| j + 1);
                            if remaining < key.len() && self.walk(start + i + 1, &key[..remaining])
                            {
                                return true;
                            }
                        }
                    }
                }
                _ => {}
            }
            let Some((&ch, rest)) = key.split_last() else {
                return bit(&self.leaves, node);
            };
            if matches!(self.format, Format::Mrs) && ch == b'*' {
                return false;
            }
            let Ok(i) = edges.binary_search(&ch) else {
                return false;
            };
            node = start + i + 1;
            key = rest;
        }
    }
}

fn bit(words: &[u64], i: usize) -> bool {
    words[i / 64] & (1 << (i % 64)) != 0
}
