use crate::{
    Domain, Error, Format, Index, Ips, MAX_ENTRIES, MAX_INPUT, Pattern, Result, Rule,
    cache::{Cache, Source},
    geo::address,
    trie::Trie,
};
use flate2::{Decompress, FlushDecompress, Status};
use std::{io::Read, net::IpAddr, sync::Arc};

const MAX_DECODED: usize = 128 << 20;

pub(super) fn load<T: Payload>(
    cache: &'static Cache<T>,
    format: Format,
    data: &[u8],
) -> Result<Index<T>> {
    if data.len() > MAX_INPUT {
        return Err(Error::Limit("input"));
    }
    let root = cache.get_or_compile(Source::Binary(format), data, || decode_rule(format, data))?;
    Ok(Index::new(Arc::from([root])))
}

fn decode_rule<T: Payload>(format: Format, data: &[u8]) -> Result<Rule<T>> {
    let mut bytes = Vec::new();
    match format {
        Format::Mrs => {
            let mut decoder = zstd::Decoder::with_buffer(data)?;
            decoder.window_log_max(27)?;
            decoder
                .take(MAX_DECODED as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_DECODED {
                return Err(Error::Limit("uncompressed data"));
            }
            let mut reader = Reader::new(&bytes, format);
            if reader.take(4)? != b"MRS\x01" {
                return Err(Error::Invalid("MRS header"));
            }
            if reader.byte()? != T::BEHAVIOR {
                return Err(Error::Unsupported("MRS behavior"));
            }
            let count = reader.fixed()?;
            if count == 0 || count > MAX_ENTRIES {
                return Err(Error::Invalid("MRS rule count"));
            }
            let extra = reader.fixed()?;
            reader.take(extra)?;
            let index = T::mrs(&mut reader)?;
            reader.end()?;
            Ok(Rule::Leaf(index))
        }
        Format::Srs => {
            let [b'S', b'R', b'S', version, compressed @ ..] = data else {
                return Err(Error::Invalid("SRS header"));
            };
            if !(1..=5).contains(version) {
                return Err(Error::Unsupported("SRS version"));
            }
            inflate(compressed, &mut bytes)?;
            let mut reader = Reader::new(&bytes, format);
            let count = reader.varint()?;
            if count == 0 {
                return Err(Error::Invalid("empty SRS"));
            }
            let mut roots = Vec::new();
            for _ in 0..count {
                roots.push(reader.rule::<T>(0)?);
            }
            reader.end()?;
            if roots.len() == 1 {
                Ok(roots.swap_remove(0))
            } else {
                Ok(Rule::Any(roots))
            }
        }
    }
}

// Read through the zlib trailer. EOF alone does not distinguish a truncated
// download from a stream with a verified checksum.
fn inflate(input: &[u8], output: &mut Vec<u8>) -> Result<()> {
    let mut decoder = Decompress::new(true);
    let mut chunk = [0; 16 * 1024];
    loop {
        let before = decoder.total_in() as usize;
        let status = decoder
            .decompress(&input[before..], &mut chunk, FlushDecompress::None)
            .map_err(|_| Error::Invalid("zlib stream"))?;
        let n = decoder.total_out() as usize - output.len();
        if output.len() + n > MAX_DECODED {
            return Err(Error::Limit("uncompressed data"));
        }
        output.extend_from_slice(&chunk[..n]);
        if status == Status::StreamEnd && decoder.total_in() == input.len() as u64 {
            return Ok(());
        }
        if status == Status::StreamEnd || (n == 0 && decoder.total_in() as usize == before) {
            return Err(Error::Invalid("zlib length"));
        }
    }
}

pub(super) struct Reader<'a> {
    data: &'a [u8],
    format: Format,
    rules: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], format: Format) -> Self {
        Self {
            data,
            format,
            rules: 0,
        }
    }

    fn end(&self) -> Result<()> {
        if !self.data.is_empty() {
            return Err(Error::Invalid("trailing data"));
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        self.data
            .split_off(..n)
            .ok_or(Error::Invalid("truncated payload"))
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn fixed(&mut self) -> Result<usize> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| Error::Invalid("truncated payload"))?;
        u64::from_be_bytes(bytes)
            .try_into()
            .map_err(|_| Error::Limit("length"))
    }

    fn varint(&mut self) -> Result<usize> {
        prost::encoding::decode_varint(&mut self.data)?
            .try_into()
            .map_err(|_| Error::Limit("length"))
    }

    fn slice(&mut self, width: usize) -> Result<&'a [u8]> {
        let n = match self.format {
            Format::Mrs => self.fixed()?,
            Format::Srs => self.varint()?,
        };
        self.take(n.checked_mul(width).ok_or(Error::Limit("length"))?)
    }

    fn words(&mut self) -> Result<Vec<u64>> {
        Ok(self
            .slice(8)?
            .as_chunks::<8>()
            .0
            .iter()
            .map(|bytes| u64::from_be_bytes(*bytes))
            .collect())
    }

    fn trie(&mut self) -> Result<Trie> {
        if self.byte()? != u8::from(matches!(self.format, Format::Mrs)) {
            return Err(Error::Unsupported("trie version"));
        }
        let leaves = self.words()?;
        let bitmap = self.words()?;
        let labels = self.slice(1)?;
        Trie::new(self.format, leaves, &bitmap, labels)
    }

    fn strings(&mut self) -> Result<Vec<String>> {
        let count = self.varint()?;
        if count > MAX_ENTRIES {
            return Err(Error::Limit("string count"));
        }
        let mut result = Vec::new();
        for _ in 0..count {
            let value = std::str::from_utf8(self.slice(1)?).map_err(|_| Error::Invalid("UTF-8"))?;
            if value.is_empty() {
                return Err(Error::Invalid("empty string"));
            }
            result.push(value.to_owned());
        }
        Ok(result)
    }

    fn ip(&mut self) -> Result<IpAddr> {
        match self.format {
            Format::Mrs => Ok(address(self.take(16)?)?.to_canonical()),
            Format::Srs => address(self.slice(1)?),
        }
    }

    fn rule<T: Payload>(&mut self, depth: usize) -> Result<Rule<T>> {
        self.rules += 1;
        if depth > 32 || self.rules > 65536 {
            return Err(Error::Limit("SRS complexity"));
        }
        let rule = match self.byte()? {
            0 => Rule::Leaf(T::srs(self)?),
            1 => {
                let mode = self.byte()?;
                let count = self.varint()?;
                if count == 0 {
                    return Err(Error::Invalid("empty logical rule"));
                }
                let mut rules = Vec::new();
                for _ in 0..count {
                    rules.push(self.rule(depth + 1)?);
                }
                match mode {
                    0 => Rule::All(rules),
                    1 => Rule::Any(rules),
                    _ => return Err(Error::Invalid("logical mode")),
                }
            }
            _ => return Err(Error::Unsupported("SRS rule type")),
        };
        match self.byte()? {
            0 => Ok(rule),
            1 => Ok(Rule::Not(Box::new(rule))),
            _ => Err(Error::Invalid("invert flag")),
        }
    }
}

pub(super) trait Payload: crate::Merge {
    const BEHAVIOR: u8;
    fn mrs(reader: &mut Reader<'_>) -> Result<Self>;
    fn srs(reader: &mut Reader<'_>) -> Result<Self>;
}

impl Payload for Domain {
    const BEHAVIOR: u8 = 0;

    fn mrs(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            trie: Some(reader.trie()?),
            ..Self::default()
        })
    }

    fn srs(reader: &mut Reader<'_>) -> Result<Self> {
        let mut index = Self::default();
        let mut adguard = None;
        let mut keywords = Vec::new();
        let mut patterns = Vec::new();
        loop {
            match reader.byte()? {
                2 if index.trie.is_none() => index.trie = Some(reader.trie()?),
                3 if keywords.is_empty() => keywords = reader.strings()?,
                4 if patterns.is_empty() => patterns = reader.strings()?,
                16 if adguard.is_none() => adguard = Some(reader.trie()?),
                16 => return Err(Error::Invalid("duplicate SRS AdGuard domain item")),
                255 => break,
                _ => return Err(Error::Unsupported("expected only SRS domain conditions")),
            }
        }
        if let Some(trie) = adguard {
            index.patterns.push(Arc::new(Pattern::AdGuard(trie)));
        } else if index.trie.is_none() && keywords.is_empty() && patterns.is_empty() {
            return Err(Error::Invalid("empty domain rule"));
        }
        index.compile(keywords, patterns)
    }
}

impl Payload for Ips {
    const BEHAVIOR: u8 = 1;

    fn mrs(reader: &mut Reader<'_>) -> Result<Self> {
        if reader.byte()? != 1 {
            return Err(Error::Unsupported("IP set version"));
        }
        let count = reader.fixed()?;
        if count > MAX_ENTRIES {
            return Err(Error::Limit("IP range count"));
        }
        let mut ranges = Vec::new();
        for _ in 0..count {
            let start = reader.ip()?;
            let end = reader.ip()?;
            if start > end || start.is_ipv4() != end.is_ipv4() {
                return Err(Error::Invalid("IP range"));
            }
            ranges.push((start, end));
        }
        Ok(Self::new(ranges))
    }

    fn srs(reader: &mut Reader<'_>) -> Result<Self> {
        if reader.byte()? != 6 {
            return Err(Error::Unsupported("expected SRS destination IP"));
        }
        let index = Self::mrs(reader)?;
        if reader.byte()? != 255 {
            return Err(Error::Unsupported("additional SRS conditions"));
        }
        Ok(index)
    }
}
