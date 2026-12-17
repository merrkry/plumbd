//! Keep a flow pinned from the first packet waiting in an inbox until the
//! last session or in-flight assignment disappears. Queue load is advisory.
use crate::packet::RouteKey;
use ahash::AHashMap;
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
};

#[derive(Default)]
struct Load {
    active: AtomicUsize,
    bytes: AtomicU64,
}

struct Assignment {
    queue: usize,
    refs: usize,
}

pub(super) struct FlowDirectory {
    hash: ahash::RandomState,
    shards: [Mutex<AHashMap<RouteKey, Assignment>>; 16],
    load: Vec<Load>,
}

impl FlowDirectory {
    pub(super) fn new(queues: usize) -> Arc<Self> {
        debug_assert!(queues > 1);
        Arc::new(Self {
            hash: ahash::RandomState::new(),
            shards: Default::default(),
            load: (0..queues).map(|_| Load::default()).collect(),
        })
    }

    fn shard(&self, key: RouteKey) -> &Mutex<AHashMap<RouteKey, Assignment>> {
        &self.shards[self.hash.hash_one(key) as usize % self.shards.len()]
    }

    pub(super) fn record(&self, queue: usize, bytes: u64) {
        self.load[queue].bytes.fetch_add(bytes, Relaxed);
    }

    fn least_loaded(&self, preferred: usize) -> usize {
        let score = |queue: usize| {
            let load = &self.load[queue];
            let active = load.active.load(Relaxed);
            // Prefer a local queue when idle. Break ties between busy queues
            // using traffic volume to keep sparse flows away from bulk traffic.
            (
                active,
                if active == 0 {
                    0
                } else {
                    load.bytes.load(Relaxed)
                },
            )
        };
        let mut best = preferred;
        let mut min = score(best);
        for queue in 0..self.load.len() {
            let next = score(queue);
            if next < min {
                best = queue;
                min = next;
            }
        }
        best
    }

    pub(super) fn lookup(&self, key: RouteKey) -> Option<usize> {
        self.shard(key).lock().get(&key).map(|a| a.queue)
    }

    pub(super) fn assign(self: &Arc<Self>, key: RouteKey, preferred: usize) -> QueueOwner {
        let mut shard = self.shard(key).lock();
        let assignment = shard.entry(key).or_insert_with(|| Assignment {
            queue: self.least_loaded(preferred),
            refs: 0,
        });
        assignment.refs += 1;
        let queue = assignment.queue;
        self.load[queue].active.fetch_add(1, Relaxed);
        QueueOwner {
            directory: self.clone(),
            key,
            queue,
            active: true,
        }
    }
}

pub(crate) struct QueueOwner {
    directory: Arc<FlowDirectory>,
    key: RouteKey,
    pub(super) queue: usize,
    active: bool,
}

impl QueueOwner {
    /// TIME_WAIT still owns its tuple, but no longer competes for bandwidth.
    pub(crate) fn mark_idle(&mut self) {
        if std::mem::take(&mut self.active) {
            let old = self.directory.load[self.queue].active.fetch_sub(1, Relaxed);
            debug_assert!(old > 0);
        }
    }
}

impl Drop for QueueOwner {
    fn drop(&mut self) {
        self.mark_idle();
        let mut shard = self.directory.shard(self.key).lock();
        if let Some(assignment) = shard.get_mut(&self.key) {
            debug_assert_eq!(assignment.queue, self.queue);
            debug_assert!(assignment.refs > 0);
            assignment.refs -= 1;
            if assignment.refs == 0 {
                shard.remove(&self.key);
            }
        } else {
            debug_assert!(false, "live queue owner missing");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::FlowKey;

    fn flow(port: u16) -> RouteKey {
        RouteKey::tcp(FlowKey {
            source: ([192, 0, 2, 1], port).into(),
            destination: ([192, 0, 2, 2], 443).into(),
        })
    }

    #[test]
    fn assignment_survives_inbox_reordering_and_time_wait() {
        let dir = FlowDirectory::new(2);
        let first = dir.assign(flow(1), 0);
        let mut session = dir.assign(flow(1), 1);
        assert_eq!(session.queue, 0);
        drop(first);
        let second = dir.assign(flow(2), 0);
        assert_eq!(second.queue, 1);
        dir.record(0, 1000);
        assert_eq!(dir.assign(flow(3), 0).queue, 1);
        session.mark_idle();
        session.mark_idle();
        assert_eq!(dir.assign(flow(4), 1).queue, 0);
        assert_eq!(dir.lookup(flow(1)), Some(0));
        drop(session);
        assert_eq!(dir.lookup(flow(1)), None);
    }
}
