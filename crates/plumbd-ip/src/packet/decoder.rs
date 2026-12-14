use super::{
    Fragment, FragmentKey, IpMeta, Packet, TransportProtocol, complete_transport_header, parse,
};
use crate::reassembly::{Lease, Limits};
use ahash::AHashMap as HashMap;
use bytes::Bytes;
use plumbd_netstack::wire::IpProtocol;
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

pub(crate) const REASSEMBLY_LIFETIME: Duration = Duration::from_secs(60);
const MAX_ACTIVE_ASSEMBLIES: usize = 1024;
const MAX_FRAGMENTS_PER_DATAGRAM: usize = 128;

struct Assembly {
    binding: Option<Arc<crate::fragments::Binding>>,
    lease: Lease,
    expires: Instant,
    ranges: plumbd_netstack::storage::Assembler,
    data: Vec<u8>,
    protocol: IpProtocol,
    prefix_len: usize,
    total: Option<usize>,
    fragments: usize,
}

const ASSEMBLY_METADATA: usize = std::mem::size_of::<(FragmentKey, Assembly)>();

/// Per-worker IP datagram reassembler holding only active in-progress assemblies.
pub(crate) struct Decoder {
    fragments: HashMap<FragmentKey, Assembly>,
    limits: Limits,
    max_assemblies: usize,
    next_expiry: Option<Instant>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl Decoder {
    pub fn new(limits: Limits) -> Self {
        Self {
            fragments: HashMap::new(),
            limits,
            max_assemblies: MAX_ACTIVE_ASSEMBLIES,
            next_expiry: None,
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        if self.fragments.is_empty() {
            None
        } else {
            self.next_expiry
        }
    }

    fn remove_assembly(&mut self, key: &FragmentKey) -> Option<Assembly> {
        let assembly = self.fragments.remove(key)?;
        if self.fragments.is_empty() {
            self.next_expiry = None;
        }
        Some(assembly)
    }

    pub fn discard_oldest(&mut self) -> Option<Arc<crate::fragments::Binding>> {
        let key = self
            .fragments
            .iter()
            .min_by_key(|(_, assembly)| {
                let rejected = assembly
                    .binding
                    .as_ref()
                    .is_some_and(|binding| binding.is_rejected());
                (!rejected, assembly.expires)
            })
            .map(|(key, _)| *key)?;
        self.remove_assembly(&key)?.binding
    }

    pub fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_some_and(|at| at <= now) {
            self.fragments.retain(|_, a| {
                a.expires > now
                    && !a
                        .binding
                        .as_ref()
                        .is_some_and(|binding| binding.is_rejected())
            });
            self.next_expiry = self.fragments.values().map(|a| a.expires).min();
        }
    }

    #[cfg(test)]
    pub fn decode<'a>(&mut self, data: &'a [u8], now: Instant) -> Option<Packet<'a>> {
        parse(data)?.decode(self, now)
    }

    pub fn decode_received<'a>(
        &mut self,
        data: &'a [u8],
        ip: Option<&IpMeta>,
        now: Instant,
    ) -> Option<Packet<'a>> {
        let parsed = match ip {
            Some(meta) => meta.bind(data),
            None => parse(data)?,
        };
        parsed.decode(self, now)
    }

    #[cfg(test)]
    pub fn decode_fragment<'a>(
        &mut self,
        data: &'a [u8],
        now: Instant,
        binding: &Arc<crate::fragments::Binding>,
    ) -> Option<Packet<'a>> {
        self.decode_fragment_with_meta(data, None, now, binding)
    }

    pub fn decode_fragment_with_meta<'a>(
        &mut self,
        data: &'a [u8],
        ip: Option<&IpMeta>,
        now: Instant,
        binding: &Arc<crate::fragments::Binding>,
    ) -> Option<Packet<'a>> {
        if binding.is_rejected() {
            if self.fragments.get(&binding.key).is_some_and(|assembly| {
                assembly
                    .binding
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, binding))
            }) {
                self.remove_assembly(&binding.key);
            }
            return None;
        }
        if !binding.active(now) {
            return None;
        }
        let parsed = match ip {
            Some(meta) => meta.bind(data),
            None => parse(data)?,
        };
        debug_assert_eq!(parsed.fragment_key(), Some(binding.key));
        if self.fragments.get(&binding.key).is_some_and(|assembly| {
            assembly
                .binding
                .as_ref()
                .is_none_or(|old| !Arc::ptr_eq(old, binding))
        }) {
            self.remove_assembly(&binding.key);
        }
        parsed.decode_with(self, now, Some(binding))
    }

    pub fn retains(&self, binding: &Arc<crate::fragments::Binding>) -> bool {
        self.fragments.get(&binding.key).is_some_and(|assembly| {
            assembly
                .binding
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, binding))
        })
    }

    fn reject_ipv6(&mut self, key: FragmentKey, binding: Option<&Arc<crate::fragments::Binding>>) {
        self.remove_assembly(&key);
        if let Some(binding) = binding {
            binding.reject();
        }
    }

    pub(super) fn reassemble(
        &mut self,
        key: FragmentKey,
        protocol: IpProtocol,
        fragment: Fragment,
        data: &[u8],
        now: Instant,
        binding: Option<&Arc<crate::fragments::Binding>>,
    ) -> Option<Bytes> {
        let offset = usize::from(fragment.offset);
        let more = fragment.more;
        let prefix_len = usize::from(fragment.prefix_len);
        debug_assert!(prefix_len <= 65535);
        debug_assert!(offset <= 0xfff8 && offset.is_multiple_of(8));
        self.expire(now);

        let ipv4 = key.is_ipv4();
        if !self.fragments.contains_key(&key) {
            TransportProtocol::from_ip(protocol)?;
            if !ipv4 && offset == 0 && !complete_transport_header(protocol, data) {
                if let Some(binding) = binding {
                    binding.reject();
                }
                return None;
            }
            if self.fragments.len() >= self.max_assemblies {
                self.fragments.retain(|_, a| {
                    !a.binding
                        .as_ref()
                        .is_some_and(|binding| binding.is_rejected())
                });
                if self.fragments.is_empty() {
                    self.next_expiry = None;
                }
                if self.fragments.len() >= self.max_assemblies {
                    return None;
                }
            }
            let lease = self.limits.reserve(ASSEMBLY_METADATA, now)?;
            let expires = binding
                .as_ref()
                .map_or(now + REASSEMBLY_LIFETIME, |binding| binding.expires);
            self.next_expiry = Some(self.next_expiry.map_or(expires, |at| at.min(expires)));
            self.fragments.insert(
                key,
                Assembly {
                    binding: binding.cloned(),
                    lease,
                    expires,
                    ranges: plumbd_netstack::storage::Assembler::new(),
                    data: Vec::new(),
                    protocol,
                    prefix_len,
                    total: None,
                    fragments: 0,
                },
            );
        }
        let assembly = self.fragments.get_mut(&key)?;
        let assembly_binding = assembly.binding.clone();

        let end = offset + data.len();
        if ipv4 {
            assembly.prefix_len = assembly.prefix_len.max(prefix_len);
        }
        let prefix_len = if ipv4 {
            assembly.prefix_len
        } else {
            prefix_len
        };
        if data.is_empty()
            || end > 65535 - prefix_len
            || prefix_len != assembly.prefix_len
            || (!ipv4 && offset == 0 && !complete_transport_header(protocol, data))
            || protocol != assembly.protocol
            || (more && !data.len().is_multiple_of(8))
            || assembly.fragments >= MAX_FRAGMENTS_PER_DATAGRAM
            || assembly
                .total
                .is_some_and(|total| end > total || (!more && end != total))
            || (!more && assembly.data.len() > end)
            || (!ipv4
                && assembly
                    .ranges
                    .iter_data()
                    .any(|(start, stop)| start < end && stop > offset))
            || assembly.data.len() > 65535 - prefix_len
        {
            if ipv4 {
                self.remove_assembly(&key);
            } else {
                self.reject_ipv6(key, binding.or(assembly_binding.as_ref()));
            }
            return None;
        }

        let length = assembly.data.len().max(end);
        if length > assembly.data.capacity() {
            let max_len = if !more {
                end
            } else {
                assembly.total.unwrap_or(65535 - prefix_len)
            };
            let target = length.next_power_of_two().min(max_len);
            let reserve_to =
                if target > length && assembly.lease.try_resize(ASSEMBLY_METADATA + target, now) {
                    target
                } else if assembly.lease.resize(ASSEMBLY_METADATA + length, now) {
                    length
                } else {
                    self.remove_assembly(&key);
                    return None;
                };
            assembly
                .data
                .reserve_exact(reserve_to - assembly.data.len());
            if assembly.data.capacity() > reserve_to
                && !assembly
                    .lease
                    .resize(ASSEMBLY_METADATA + assembly.data.capacity(), now)
            {
                self.remove_assembly(&key);
                return None;
            }
        }

        if assembly.ranges.add(offset, data.len()).is_err() {
            if ipv4 {
                self.remove_assembly(&key);
            } else {
                self.reject_ipv6(key, binding.or(assembly_binding.as_ref()));
            }
            return None;
        }
        assembly.fragments += 1;
        if !more {
            assembly.total = Some(end);
        }

        debug_assert!(assembly.data.capacity() >= length);
        if offset == assembly.data.len() {
            assembly.data.extend_from_slice(data);
        } else if offset > assembly.data.len() {
            assembly.data.resize(offset, 0);
            assembly.data.extend_from_slice(data);
        } else {
            if length > assembly.data.len() {
                assembly.data.resize(length, 0);
            }
            debug_assert!(offset <= end && end <= assembly.data.len());
            debug_assert_eq!(end - offset, data.len());
            assembly.data[offset..end].copy_from_slice(data);
        }
        if assembly.total != Some(assembly.ranges.peek_front()) {
            return None;
        }
        let assembly = self.remove_assembly(&key)?;
        if binding.is_some_and(|binding| binding.is_rejected()) {
            return None;
        }
        assembly.lease.complete(now);
        Some(Bytes::from(assembly.data.into_boxed_slice()))
    }
}
