//! Bind IP datagrams to their transport worker when the offset-zero fragment arrives.
//! Earlier fragments retain their receive blocks under the shared reassembly budget.

use crate::{
    Received,
    packet::{FlowKey, FragmentKey, REASSEMBLY_LIFETIME, RouteKey, TransportProtocol},
    reassembly::{Lease, Limits},
};
use ahash::AHashMap as HashMap;
use std::{
    mem::size_of,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{sync::Notify, time::Instant};

const MAX_PENDING_FRAGMENTS: usize = 128;
const MAX_ENTRIES_PER_SHARD: usize = 1024;
const MAX_IPV6_IDENTITIES_PER_SHARD: usize = 1024;

// Noninitial fragments lack ports. Only defer a transit packet until offset
// zero if a live session between these addresses might own the datagram.
type Pair = (TransportProtocol, std::net::IpAddr, std::net::IpAddr);
type Counts = Arc<parking_lot::Mutex<HashMap<Pair, usize>>>;

pub(crate) struct Session {
    counts: Counts,
    pair: Pair,
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut counts = self.counts.lock();
        if let Some(count) = counts.get_mut(&self.pair) {
            debug_assert!(*count > 0);
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.pair);
            }
        }
    }
}

pub(crate) struct Binding {
    pub key: FragmentKey,
    pub expires: Instant,
    shard: usize,
    active: AtomicBool,
    rejected: AtomicBool,
    _lease: Lease,
}

impl Binding {
    pub fn active(&self, now: Instant) -> bool {
        now < self.expires && self.active.load(Ordering::Acquire)
    }

    pub fn reject(&self) -> bool {
        !self.rejected.swap(true, Ordering::AcqRel)
    }

    pub fn is_rejected(&self) -> bool {
        self.rejected.load(Ordering::Acquire)
    }
}

pub(crate) struct Pending {
    pub frames: Vec<Received>,
    retained: usize,
    lease: Lease,
}

impl Pending {
    fn push(&mut self, frame: Received, now: Instant) -> bool {
        debug_assert!(frame.allocation_size >= frame.as_slice().len());
        if self.frames.len() >= MAX_PENDING_FRAGMENTS {
            return false;
        }
        let retained = self.retained + frame.allocation_size;
        if self.frames.len() == self.frames.capacity() {
            let exact = self.frames.len() + 1;
            let step = if self.frames.capacity() == 0 {
                4
            } else {
                (self.frames.capacity() * 2).min(MAX_PENDING_FRAGMENTS)
            };
            let target = if step > exact
                && self
                    .lease
                    .try_resize(retained + step * size_of::<Received>(), now)
            {
                step
            } else if self
                .lease
                .resize(retained + exact * size_of::<Received>(), now)
            {
                exact
            } else {
                return false;
            };
            self.frames.reserve_exact(target - self.frames.len());
            if self.frames.capacity() > target
                && !self.lease.resize(
                    retained + self.frames.capacity() * size_of::<Received>(),
                    now,
                )
            {
                return false;
            }
        } else if !self.lease.resize(
            retained + self.frames.capacity() * size_of::<Received>(),
            now,
        ) {
            return false;
        }
        self.retained = retained;
        self.frames.push(frame);
        true
    }

    fn size(&self) -> usize {
        self.retained + self.frames.capacity() * size_of::<Received>()
    }
}

pub(crate) struct Delivery {
    pub owner: usize,
    pub flow: RouteKey,
    pub binding: Arc<Binding>,
    pub frame: Received,
    pub pending: Option<Pending>,
}

impl Delivery {
    pub fn size(&self) -> usize {
        self.frame.allocation_size + self.pending.as_ref().map_or(0, Pending::size)
    }
}

struct Entry {
    binding: Arc<Binding>,
    owner: Option<(usize, RouteKey)>,
    transit_ranges: plumbd_netstack::storage::Assembler,
    transit_len: Option<usize>,
    pending: Option<Pending>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.binding.active.store(false, Ordering::Release);
    }
}

const ENTRY_BYTES: usize =
    size_of::<(FragmentKey, Entry)>() + size_of::<Binding>() + 2 * size_of::<usize>();

#[derive(Default)]
struct Shard {
    entries: HashMap<FragmentKey, Entry>,
    active_ipv6: usize,
    next_expiry: Option<Instant>,
    rejected: HashMap<FragmentKey, Instant>,
    next_rejected_expiry: Option<Instant>,
}

impl Shard {
    fn insert_entry(&mut self, key: FragmentKey, entry: Entry) {
        let replaced = self.entries.insert(key, entry);
        debug_assert!(replaced.is_none());
        if key.is_ipv6() {
            self.active_ipv6 += 1;
        }
    }

    fn remove_entry(&mut self, key: &FragmentKey) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        if key.is_ipv6() {
            debug_assert!(self.active_ipv6 > 0);
            self.active_ipv6 -= 1;
        }
        if self.entries.is_empty() {
            self.next_expiry = None;
        }
        Some(entry)
    }

    fn is_rejected(&mut self, key: &FragmentKey, now: Instant) -> bool {
        let Some(&expires) = self.rejected.get(key) else {
            return false;
        };
        if expires <= now {
            self.expire(now);
            return false;
        }
        true
    }

    fn record_rejected(&mut self, key: FragmentKey, expires: Instant, now: Instant) -> bool {
        if !key.is_ipv6() || expires <= now || self.rejected.contains_key(&key) {
            return false;
        }
        self.rejected.insert(key, expires);
        let earlier = self.next_rejected_expiry.is_none_or(|at| expires < at);
        if earlier {
            self.next_rejected_expiry = Some(expires);
        }
        earlier
    }

    fn next_deadline(&self) -> Option<Instant> {
        let active = if self.entries.is_empty() {
            None
        } else {
            self.next_expiry
        };
        let rejected = if self.rejected.is_empty() {
            None
        } else {
            self.next_rejected_expiry
        };
        match (active, rejected) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_some_and(|at| at <= now) {
            self.entries.retain(|key, entry| {
                let keep = entry.binding.expires > now;
                if !keep && key.is_ipv6() {
                    debug_assert!(self.active_ipv6 > 0);
                    self.active_ipv6 -= 1;
                }
                keep
            });
            self.next_expiry = self
                .entries
                .values()
                .map(|entry| entry.binding.expires)
                .min();
        }
        if self.next_rejected_expiry.is_some_and(|at| at <= now) {
            self.rejected.retain(|_, &mut expires| expires > now);
            self.next_rejected_expiry = self.rejected.values().copied().min();
        }
    }
}

pub(crate) struct Routes {
    sessions: Counts,
    shards: Vec<Mutex<Shard>>,
    limits: Limits,
    max_entries: usize,
    max_ipv6_identities: usize,
    changed: Notify,
}

impl Routes {
    pub fn new(count: usize, limits: Limits) -> Self {
        Self::with_caps(
            count,
            limits,
            MAX_ENTRIES_PER_SHARD,
            MAX_IPV6_IDENTITIES_PER_SHARD,
        )
    }

    pub(crate) fn with_caps(
        count: usize,
        limits: Limits,
        max_entries: usize,
        max_ipv6_identities: usize,
    ) -> Self {
        debug_assert!(count > 0);
        Self {
            sessions: Default::default(),
            shards: (0..count).map(|_| Mutex::new(Shard::default())).collect(),
            limits,
            max_entries,
            max_ipv6_identities,
            changed: Notify::new(),
        }
    }

    pub fn register(&self, protocol: TransportProtocol, flow: FlowKey) -> Session {
        let pair = (protocol, flow.source.ip(), flow.destination.ip());
        *self.sessions.lock().entry(pair).or_default() += 1;
        Session {
            counts: self.sessions.clone(),
            pair,
        }
    }

    pub fn may_own(&self, meta: &crate::IpMeta) -> bool {
        meta.transport().is_some_and(|protocol| {
            self.sessions.lock().contains_key(&(
                protocol,
                meta.ip.src_addr().into(),
                meta.ip.dst_addr().into(),
            ))
        })
    }

    fn lock(&self, shard: usize) -> MutexGuard<'_, Shard> {
        debug_assert!(shard < self.shards.len());
        #[expect(
            clippy::expect_used,
            reason = "only internal routing/accounting runs under this shard lock; poisoning is fatal"
        )]
        self.shards[shard]
            .lock()
            .expect("fragment routing poisoned")
    }

    pub fn route(
        &self,
        shard: usize,
        key: FragmentKey,
        first_owner: Option<(usize, RouteKey)>,
        admit_new: bool,
        frame: Received,
        now: Instant,
    ) -> Option<Delivery> {
        let mut state = self.lock(shard);
        state.expire(now);

        if key.is_ipv6() && state.is_rejected(&key, now) {
            return None;
        }

        if !state.entries.contains_key(&key) {
            if !admit_new || state.entries.len() >= self.max_entries {
                return None;
            }
            if key.is_ipv6() && state.active_ipv6 + state.rejected.len() >= self.max_ipv6_identities
            {
                return None;
            }
            let lease = self.limits.reserve(ENTRY_BYTES, now)?;
            let expires = now + REASSEMBLY_LIFETIME;
            state.insert_entry(
                key,
                Entry {
                    binding: Arc::new(Binding {
                        key,
                        expires,
                        shard,
                        active: AtomicBool::new(true),
                        rejected: AtomicBool::new(false),
                        _lease: lease,
                    }),
                    owner: None,
                    transit_ranges: plumbd_netstack::storage::Assembler::new(),
                    transit_len: None,
                    pending: None,
                },
            );
            debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
            if state.next_expiry.is_none_or(|at| expires < at) {
                state.next_expiry = Some(expires);
                self.changed.notify_one();
            }
        }

        if !admit_new {
            #[expect(
                clippy::expect_used,
                reason = "missing-key branch above returns early when !admit_new"
            )]
            let entry = state.remove_entry(&key).expect("fragment route entry");
            let newly_rejected = entry.binding.reject();
            if state.record_rejected(key, entry.binding.expires, now) {
                self.changed.notify_one();
            }
            debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
            return newly_rejected
                .then_some(entry.owner)
                .flatten()
                .map(|(owner, flow)| Delivery {
                    owner,
                    flow,
                    binding: entry.binding.clone(),
                    frame: Received::new(bytes::Bytes::new(), 0),
                    pending: None,
                });
        }

        #[expect(
            clippy::expect_used,
            reason = "key was found or inserted above under the same shard lock"
        )]
        if state
            .entries
            .get(&key)
            .expect("fragment route entry")
            .binding
            .is_rejected()
        {
            #[expect(
                clippy::expect_used,
                reason = "entry presence was checked immediately above under the same lock"
            )]
            let entry = state.remove_entry(&key).expect("fragment route entry");
            if state.record_rejected(key, entry.binding.expires, now) {
                self.changed.notify_one();
            }
            debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
            return None;
        }

        #[expect(
            clippy::expect_used,
            reason = "entry remains present under the same shard lock"
        )]
        let entry = state.entries.get_mut(&key).expect("fragment route entry");
        if entry.owner.is_none() {
            entry.owner = first_owner;
        }
        if let Some((owner, flow)) = entry.owner {
            return Some(Delivery {
                owner,
                flow,
                binding: entry.binding.clone(),
                frame,
                pending: entry.pending.take(),
            });
        }

        let pending = match entry.pending.as_mut() {
            Some(pending) => pending,
            None => entry.pending.insert(Pending {
                frames: Vec::new(),
                retained: 0,
                lease: self.limits.reserve(0, now)?,
            }),
        };
        if !pending.push(frame, now) {
            state.remove_entry(&key);
        }
        None
    }

    // When the ports select transit, keep only the ranges until the last
    // missing piece arrives. Release the ID without waiting for expiry.
    pub fn settle_transit(&self, delivery: &Delivery) {
        let binding = &delivery.binding;
        let mut state = self.lock(binding.shard);
        let Some(entry) = state
            .entries
            .get_mut(&binding.key)
            .filter(|entry| Arc::ptr_eq(&entry.binding, binding))
        else {
            return;
        };
        let pending = delivery
            .pending
            .iter()
            .flat_map(|pending| pending.frames.iter());
        for frame in pending.chain(std::iter::once(&delivery.frame)) {
            let Some(meta) = &frame.ip else { continue };
            let Some(fragment) = meta.fragment else {
                continue;
            };
            let offset = usize::from(fragment.offset);
            let len = meta.ip.payload_len();
            if !fragment.more {
                entry.transit_len = Some(offset + len);
            }
            if entry.transit_ranges.add(offset, len).is_err() {
                // Leave unusually sparse datagrams to the bounded expiry table.
                return;
            }
        }
        if Some(entry.transit_ranges.peek_front()) == entry.transit_len {
            state.remove_entry(&binding.key);
        }
    }

    pub fn settle(&self, binding: &Arc<Binding>, decoder: &crate::packet::Decoder, now: Instant) {
        if binding.is_rejected() {
            self.reject(binding, now);
        } else if !decoder.retains(binding) {
            self.finish(binding);
        }
    }

    fn finish(&self, binding: &Arc<Binding>) {
        let mut state = self.lock(binding.shard);
        if state
            .entries
            .get(&binding.key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.binding, binding))
        {
            state.remove_entry(&binding.key);
        }
    }

    fn reject(&self, binding: &Arc<Binding>, now: Instant) {
        let mut state = self.lock(binding.shard);
        state.expire(now);
        binding.reject();
        let removed = state
            .entries
            .get(&binding.key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.binding, binding))
            && state.remove_entry(&binding.key).is_some();
        if removed && state.record_rejected(binding.key, binding.expires, now) {
            self.changed.notify_one();
        }
        debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
    }

    pub fn discard_oldest_pending(&self, shard: usize) -> bool {
        let mut state = self.lock(shard);
        let key = state
            .entries
            .iter()
            .filter(|(_, entry)| entry.pending.is_some())
            .min_by_key(|(_, entry)| entry.binding.expires)
            .map(|(key, _)| *key);
        if let Some(key) = key {
            state.remove_entry(&key);
            true
        } else {
            false
        }
    }

    pub async fn expire(&self) {
        loop {
            let next = self
                .shards
                .iter()
                .enumerate()
                .filter_map(|(index, _)| self.lock(index).next_deadline())
                .min();
            tokio::select! {
                _ = self.changed.notified() => {},
                _ = async {
                    match next {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let now = Instant::now();
                    for index in 0..self.shards.len() {
                        self.lock(index).expire(now);
                    }
                    return;
                }
            }
        }
    }
}
