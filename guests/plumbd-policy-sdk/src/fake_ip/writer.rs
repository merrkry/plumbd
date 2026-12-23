use super::pool::Reservation;
use crate::{BucketChange, BucketError, TypedBucket, spawn_local, time, types::LogLevel};
use futures_util::{
    future::{AbortHandle, abortable},
    lock::Mutex,
};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    net::IpAddr,
    rc::{Rc, Weak},
    time::Duration,
};

const FLUSH_INTERVAL: Duration = Duration::from_millis(100);
const FLUSH_THRESHOLD: usize = 64;
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

type Bucket = TypedBucket<IpAddr, (String, u32)>;

trait CommitSink {
    async fn commit(&mut self, batch: &Changes) -> Result<(), BucketError>;
}

impl CommitSink for Bucket {
    async fn commit(&mut self, batch: &Changes) -> Result<(), BucketError> {
        TypedBucket::commit(self, batch.changes()).await
    }
}

// Keep at most the removals from the previous snapshot and the live
// assignments. A small pool may walk a very large prefix during an outage.
#[derive(Default)]
struct Changes {
    removed: HashSet<IpAddr>,
    added: HashMap<IpAddr, (String, u32)>,
}

impl Changes {
    fn record(&mut self, reservation: Reservation, name: &str, ttl: u32) {
        if let Some(old) = reservation.evicted
            && self.added.remove(&old).is_none()
        {
            self.removed.insert(old);
        }
        let previous = self.added.insert(reservation.ip, (name.to_owned(), ttl));
        debug_assert!(previous.is_none());
    }

    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }

    fn len(&self) -> usize {
        self.added.len() + self.removed.len()
    }

    // Emit each touched address once: removals superseded by a reassignment in
    // the same batch collapse into a single Put while staying in `removed` so a
    // later eviction before commit still deletes the original snapshot entry.
    fn changes(&self) -> impl Iterator<Item = BucketChange<'_, IpAddr, (String, u32)>> {
        let removed = self
            .removed
            .iter()
            .filter(|ip| !self.added.contains_key(ip))
            .map(BucketChange::Remove);
        let added = self
            .added
            .iter()
            .map(|(ip, mapping)| BucketChange::Put(ip, mapping));
        removed.chain(added)
    }
}

#[derive(Default)]
enum Worker {
    #[default]
    Idle,
    Waiting(AbortHandle),
    Active,
}

struct State<S> {
    sink: S,
    in_flight: Option<Changes>,
}

impl<S: CommitSink> State<S> {
    async fn commit_in_flight(&mut self) -> Result<(), BucketError> {
        if let Some(batch) = &self.in_flight {
            debug_assert!(!batch.is_empty());
            self.sink.commit(batch).await?;
            self.in_flight = None;
        }
        Ok(())
    }

    async fn flush(&mut self, pending: &RefCell<Changes>) -> Result<(), BucketError> {
        // A failed or cancelled commit may already have reached the host.
        // Replay it before taking newer changes so pending evictions still
        // fold in bounded memory during outages.
        self.commit_in_flight().await?;
        let batch = pending.take();
        if batch.is_empty() {
            return Ok(());
        }
        self.in_flight = Some(batch);
        self.commit_in_flight().await
    }
}

struct Core<S> {
    state: Mutex<State<S>>,
    pending: RefCell<Changes>,
}

impl<S: CommitSink> Core<S> {
    fn new(sink: S) -> Self {
        Self {
            state: Mutex::new(State {
                sink,
                in_flight: None,
            }),
            pending: RefCell::default(),
        }
    }

    async fn flush(&self) -> Result<(), BucketError> {
        self.state.lock().await.flush(&self.pending).await
    }
}

pub(super) struct Writer {
    core: Core<Bucket>,
    worker: RefCell<Worker>,
}

impl Writer {
    pub(super) fn new(bucket: Bucket) -> Rc<Self> {
        Rc::new(Self {
            core: Core::new(bucket),
            worker: RefCell::default(),
        })
    }

    pub(super) async fn flush(&self) -> Result<(), BucketError> {
        self.core.flush().await
    }

    pub(super) fn record(self: &Rc<Self>, reservation: Reservation, name: &str, ttl: u32) {
        let mut pending = self.core.pending.borrow_mut();
        pending.record(reservation, name, ttl);
        let mut worker = self.worker.borrow_mut();
        match &*worker {
            Worker::Idle => {
                *worker = Worker::Active;
                spawn_local(Self::run(Rc::downgrade(self)));
            }
            Worker::Waiting(timer) if pending.len() >= FLUSH_THRESHOLD => timer.abort(),
            _ => {}
        }
    }

    async fn run(owner: Weak<Self>) {
        let mut failed = false;
        loop {
            // A timer must not hold the exclusive bucket open after the
            // last handle is dropped. A write in progress can finish.
            if failed {
                time::sleep(RETRY_INTERVAL).await;
            } else if let Some(writer) = owner.upgrade()
                && writer.core.pending.borrow().len() < FLUSH_THRESHOLD
            {
                let (delay, timer) = abortable(time::sleep(FLUSH_INTERVAL));
                writer.worker.replace(Worker::Waiting(timer));
                drop(writer);
                let _ = delay.await;
            }
            let Some(writer) = owner.upgrade() else {
                return;
            };
            writer.worker.replace(Worker::Active);
            // An explicit flush takes precedence. Do not retain the bucket
            // while waiting behind the final flush during shutdown.
            let Some(mut state) = writer.core.state.try_lock() else {
                drop(writer);
                time::sleep(FLUSH_INTERVAL).await;
                continue;
            };
            match state.flush(&writer.core.pending).await {
                Ok(()) if writer.core.pending.borrow().is_empty() => {
                    debug_assert!(state.in_flight.is_none());
                    writer.worker.replace(Worker::Idle);
                    return;
                }
                Ok(()) => failed = false,
                Err(error) => {
                    if !failed {
                        crate::log!(
                            LogLevel::Warn,
                            "fake_ip_storage_failed",
                            "Fake IP storage failed",
                            error = error.to_string()
                        );
                    }
                    failed = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::StorageError;
    use futures_util::FutureExt;
    use std::{
        collections::VecDeque,
        future::poll_fn,
        net::Ipv6Addr,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    enum Action {
        Ok,
        Err,
        // Pause on the first poll, optionally applying the batch to the host
        // store first to model a commit that reached disk before cancellation.
        Pause { applied_before_cancel: bool },
    }

    #[derive(Default)]
    struct SharedStore {
        entries: HashMap<IpAddr, (String, u32)>,
        actions: VecDeque<Action>,
        commits: usize,
        release_paused: bool,
    }

    struct FakeSink(Rc<RefCell<SharedStore>>);

    impl FakeSink {
        fn new(
            initial: impl IntoIterator<Item = (IpAddr, (&'static str, u32))>,
        ) -> (Self, Rc<RefCell<SharedStore>>) {
            let store = Rc::new(RefCell::new(SharedStore {
                entries: initial
                    .into_iter()
                    .map(|(ip, (name, ttl))| (ip, (name.to_owned(), ttl)))
                    .collect(),
                ..Default::default()
            }));
            (Self(store.clone()), store)
        }
    }

    fn apply(store: &mut HashMap<IpAddr, (String, u32)>, batch: &Changes) {
        let mut seen = HashSet::new();
        for change in batch.changes() {
            match change {
                BucketChange::Remove(ip) => {
                    assert!(seen.insert(*ip), "duplicate key {ip} in batch");
                    store.remove(ip);
                }
                BucketChange::Put(ip, mapping) => {
                    assert!(seen.insert(*ip), "duplicate key {ip} in batch");
                    store.insert(*ip, mapping.clone());
                }
            }
        }
    }

    impl CommitSink for FakeSink {
        async fn commit(&mut self, batch: &Changes) -> Result<(), BucketError> {
            let action = {
                let mut store = self.0.borrow_mut();
                store.commits += 1;
                store.actions.pop_front().unwrap_or(Action::Ok)
            };
            match action {
                Action::Ok => {
                    apply(&mut self.0.borrow_mut().entries, batch);
                    Ok(())
                }
                Action::Err => Err(BucketError::Storage(StorageError::Io("disk".into()))),
                Action::Pause {
                    applied_before_cancel,
                } => {
                    if applied_before_cancel {
                        apply(&mut self.0.borrow_mut().entries, batch);
                    }
                    let mut yielded = false;
                    poll_fn(|_| {
                        let mut store = self.0.borrow_mut();
                        if !yielded || !store.release_paused {
                            yielded = true;
                            return Poll::Pending;
                        }
                        store.release_paused = false;
                        if !applied_before_cancel {
                            apply(&mut store.entries, batch);
                        }
                        Poll::Ready(())
                    })
                    .await;
                    Ok(())
                }
            }
        }
    }

    fn v6(n: u128) -> IpAddr {
        IpAddr::from(Ipv6Addr::from(n))
    }

    fn flush_now(writer: &Core<FakeSink>) -> Result<(), BucketError> {
        let Some(result) = writer.flush().now_or_never() else {
            panic!("expected synchronous flush completion");
        };
        result
    }

    #[test]
    fn a_recycled_slot_keeps_only_the_original_removal_and_latest_assignment() {
        let original = v6(1);
        let mut last = original;
        let mut pending = Changes::default();
        for i in 2u128..=1024 {
            let ip = v6(i);
            pending.record(
                Reservation {
                    ip,
                    evicted: Some(last),
                },
                "temporary.test",
                1,
            );
            assert_eq!(pending.len(), 2);
            last = ip;
        }
        // Wrap around, then reuse the same address in a full pool.
        for (old, name) in [(last, "recycled.test"), (original, "final.test")] {
            pending.record(
                Reservation {
                    ip: original,
                    evicted: Some(old),
                },
                name,
                30,
            );
        }
        assert_eq!(pending.removed, HashSet::from([original]));
        assert_eq!(
            pending.added,
            HashMap::from([(original, ("final.test".to_owned(), 30))])
        );
        let emitted: Vec<_> = pending.changes().collect();
        let expected = ("final.test".to_owned(), 30);
        assert_eq!(emitted, vec![BucketChange::Put(&original, &expected)]);
    }

    #[test]
    fn recycled_slot_evicted_again_retains_removal() {
        let original = v6(1);
        let middle = v6(2);
        let final_ip = v6(3);
        let mut pending = Changes::default();
        pending.record(
            Reservation {
                ip: middle,
                evicted: Some(original),
            },
            "mid.test",
            1,
        );
        pending.record(
            Reservation {
                ip: original,
                evicted: Some(middle),
            },
            "reused.test",
            1,
        );
        pending.record(
            Reservation {
                ip: final_ip,
                evicted: Some(original),
            },
            "final.test",
            10,
        );
        let mut store = HashMap::from([(original, ("old.test".to_owned(), 1))]);
        apply(&mut store, &pending);
        assert_eq!(
            store,
            HashMap::from([(final_ip, ("final.test".to_owned(), 10))])
        );
    }

    #[test]
    fn failed_commit_retries_in_flight_while_folding_pending_in_bounded_memory() {
        let (sink, store) = FakeSink::new([(v6(1), ("initial.test", 1))]);
        store
            .borrow_mut()
            .actions
            .extend([Action::Err, Action::Err, Action::Err]);
        let writer = Core::new(sink);

        writer.pending.borrow_mut().record(
            Reservation {
                ip: v6(2),
                evicted: Some(v6(1)),
            },
            "first.test",
            5,
        );
        assert!(matches!(
            flush_now(&writer),
            Err(BucketError::Storage(StorageError::Io(_)))
        ));

        // Walk 100 addresses during the outage while retries keep failing.
        let mut last = v6(2);
        for i in 3u128..=102 {
            let ip = v6(i);
            writer.pending.borrow_mut().record(
                Reservation {
                    ip,
                    evicted: Some(last),
                },
                "outage.test",
                5,
            );
            assert_eq!(writer.pending.borrow().len(), 2);
            last = ip;
        }
        assert!(matches!(
            flush_now(&writer),
            Err(BucketError::Storage(StorageError::Io(_)))
        ));
        assert!(matches!(
            flush_now(&writer),
            Err(BucketError::Storage(StorageError::Io(_)))
        ));
        // The in-flight batch stays frozen at the original two entries while
        // storage is down.
        let Some(state) = writer.state.try_lock() else {
            panic!("writer state should be unlocked");
        };
        assert_eq!(state.in_flight.as_ref().map(Changes::len), Some(2));
        drop(state);

        // Once storage recovers, replay in-flight and then commit pending.
        let Ok(()) = flush_now(&writer) else {
            panic!("expected recovery flush to succeed");
        };
        assert_eq!(
            store.borrow().entries,
            HashMap::from([(last, ("outage.test".to_owned(), 5))])
        );
        let Some(state) = writer.state.try_lock() else {
            panic!("writer state should be unlocked");
        };
        assert!(state.in_flight.is_none());
        assert!(writer.pending.borrow().is_empty());
        assert_eq!(writer.pending.borrow().added.capacity(), 0);
        assert_eq!(writer.pending.borrow().removed.capacity(), 0);
        drop(state);

        // An idle flush makes no storage calls.
        let before = store.borrow().commits;
        let Ok(()) = flush_now(&writer) else {
            panic!("idle flush should succeed");
        };
        assert_eq!(store.borrow().commits, before);
    }

    #[test]
    fn cancelled_commit_replays_idempotently_and_merges_newer_changes() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        for applied_before_cancel in [false, true] {
            // Case 1: new mapping cancelled, then evicted for a different IP.
            let (sink, store) = FakeSink::new([]);
            store.borrow_mut().actions.push_back(Action::Pause {
                applied_before_cancel,
            });
            let writer = Core::new(sink);
            writer.pending.borrow_mut().record(
                Reservation {
                    ip: v6(1),
                    evicted: None,
                },
                "first.test",
                10,
            );
            {
                let mut flush = pin!(writer.flush());
                assert!(matches!(flush.as_mut().poll(&mut cx), Poll::Pending));
            }
            writer.pending.borrow_mut().record(
                Reservation {
                    ip: v6(2),
                    evicted: Some(v6(1)),
                },
                "second.test",
                20,
            );
            let Ok(()) = flush_now(&writer) else {
                panic!("recovery flush failed");
            };
            assert_eq!(
                store.borrow().entries,
                HashMap::from([(v6(2), ("second.test".to_owned(), 20))])
            );

            // Case 2: eviction cancelled, then original IP reassigned; second
            // batch also cancelled before a third eviction arrives.
            let (sink, store) = FakeSink::new([(v6(1), ("v0.test", 1))]);
            store.borrow_mut().actions.extend([
                Action::Pause {
                    applied_before_cancel,
                },
                Action::Ok,
                Action::Pause {
                    applied_before_cancel,
                },
            ]);
            let writer = Core::new(sink);
            writer.pending.borrow_mut().record(
                Reservation {
                    ip: v6(2),
                    evicted: Some(v6(1)),
                },
                "v1.test",
                2,
            );
            {
                let mut flush = pin!(writer.flush());
                assert!(matches!(flush.as_mut().poll(&mut cx), Poll::Pending));
            }
            writer.pending.borrow_mut().record(
                Reservation {
                    ip: v6(1),
                    evicted: Some(v6(2)),
                },
                "v2.test",
                3,
            );
            {
                // Replays batch 1 (Ok), then pauses & cancels inside batch 2.
                let mut flush = pin!(writer.flush());
                assert!(matches!(flush.as_mut().poll(&mut cx), Poll::Pending));
            }
            // Reuse v6(1) in place with a new name while batch 2 is unconfirmed.
            writer.pending.borrow_mut().record(
                Reservation {
                    ip: v6(1),
                    evicted: Some(v6(1)),
                },
                "v3.test",
                4,
            );
            let Ok(()) = flush_now(&writer) else {
                panic!("final flush failed");
            };
            assert_eq!(
                store.borrow().entries,
                HashMap::from([(v6(1), ("v3.test".to_owned(), 4))])
            );

            // Case 3: cancelled commit with no subsequent mutations still
            // replays on the next flush.
            let (sink, store) = FakeSink::new([]);
            store.borrow_mut().actions.push_back(Action::Pause {
                applied_before_cancel,
            });
            let writer = Core::new(sink);
            writer.pending.borrow_mut().record(
                Reservation {
                    ip: v6(9),
                    evicted: None,
                },
                "solo.test",
                7,
            );
            {
                let mut flush = pin!(writer.flush());
                assert!(matches!(flush.as_mut().poll(&mut cx), Poll::Pending));
            }
            let Ok(()) = flush_now(&writer) else {
                panic!("retry flush failed");
            };
            assert_eq!(
                store.borrow().entries,
                HashMap::from([(v6(9), ("solo.test".to_owned(), 7))])
            );
        }
    }

    #[test]
    fn concurrent_flush_commits_mutations_recorded_during_in_flight_write() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let (sink, store) = FakeSink::new([]);
        store.borrow_mut().actions.push_back(Action::Pause {
            applied_before_cancel: false,
        });
        let writer = Core::new(sink);
        writer.pending.borrow_mut().record(
            Reservation {
                ip: v6(1),
                evicted: None,
            },
            "first.test",
            10,
        );

        let mut flush1 = pin!(writer.flush());
        assert!(matches!(flush1.as_mut().poll(&mut cx), Poll::Pending));

        // Record an eviction + assignment and queue a second flush while
        // flush1 holds the writer mutex mid-commit.
        writer.pending.borrow_mut().record(
            Reservation {
                ip: v6(2),
                evicted: Some(v6(1)),
            },
            "second.test",
            20,
        );
        let mut flush2 = pin!(writer.flush());
        assert!(matches!(flush2.as_mut().poll(&mut cx), Poll::Pending));

        // Release flush1; flush2 then takes the queued eviction/assignment.
        store.borrow_mut().release_paused = true;
        assert!(matches!(flush1.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(
            store.borrow().entries,
            HashMap::from([(v6(1), ("first.test".to_owned(), 10))])
        );
        assert!(matches!(flush2.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(
            store.borrow().entries,
            HashMap::from([(v6(2), ("second.test".to_owned(), 20))])
        );
    }
}
