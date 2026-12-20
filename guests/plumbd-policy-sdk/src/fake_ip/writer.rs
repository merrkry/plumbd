use super::pool::Reservation;
use crate::{PersistentMap, spawn_local, storage::MapError, time, types::LogLevel};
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

type Records = PersistentMap<IpAddr, (String, u32)>;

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

    fn len(&self) -> usize {
        self.added.len() + self.removed.len()
    }
}

#[derive(Default)]
enum Worker {
    #[default]
    Idle,
    Waiting(AbortHandle),
    Active,
}

pub(super) struct Writer {
    records: Mutex<Records>,
    pending: RefCell<Changes>,
    worker: RefCell<Worker>,
}

impl Writer {
    pub(super) fn new(records: Records) -> Rc<Self> {
        Rc::new(Self {
            records: Mutex::new(records),
            pending: RefCell::default(),
            worker: RefCell::default(),
        })
    }

    pub(super) fn record(self: &Rc<Self>, reservation: Reservation, name: &str, ttl: u32) {
        let mut pending = self.pending.borrow_mut();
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

    pub(super) async fn flush(&self) -> Result<(), MapError> {
        let mut records = self.records.lock().await;
        self.commit(&mut records).await
    }

    async fn commit(&self, records: &mut Records) -> Result<(), MapError> {
        // A failed or cancelled flush keeps its changes in PersistentMap.
        // Finish that transaction before taking another batch.
        records.flush().await?;
        let batch = self.pending.take();
        for ip in batch.removed {
            records.remove(&ip);
        }
        for (ip, mapping) in batch.added {
            records.insert(ip, mapping);
        }
        records.flush().await
    }

    async fn run(owner: Weak<Self>) {
        let mut failed = false;
        loop {
            // A timer must not hold the exclusive bucket open after the
            // last handle is dropped. A write in progress can finish.
            if failed {
                time::sleep(RETRY_INTERVAL).await;
            } else if let Some(writer) = owner.upgrade()
                && writer.pending.borrow().len() < FLUSH_THRESHOLD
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
            let Some(mut records) = writer.records.try_lock() else {
                drop(writer);
                time::sleep(FLUSH_INTERVAL).await;
                continue;
            };
            match writer.commit(&mut records).await {
                Ok(()) if writer.pending.borrow().len() == 0 => {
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
    use std::net::Ipv6Addr;

    #[test]
    fn a_recycled_slot_keeps_only_the_original_removal_and_latest_assignment() {
        let original = IpAddr::from(Ipv6Addr::from(1u128));
        let mut last = original;
        let mut pending = Changes::default();
        for i in 2u128..=1024 {
            let ip = IpAddr::from(Ipv6Addr::from(i));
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
    }
}
