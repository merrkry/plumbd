use super::{CacheHandle, CacheKey, Generation, cache_key};
use crate::{Message, Result};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::watch;

type Receiver = watch::Receiver<Option<Result<Message>>>;

pub(super) type Queries = Mutex<HashMap<CacheKey, Receiver>>;

pub(crate) enum Admission {
    Independent,
    Join(Reply),
    Start(PendingQuery, Reply),
}

pub(crate) struct Reply(Receiver);

pub(crate) struct PendingQuery {
    registration: Registration,
    tx: watch::Sender<Option<Result<Message>>>,
}

struct Registration {
    generation: Arc<Generation>,
    key: CacheKey,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let removed = self.generation.pending.lock().remove(&self.key);
        debug_assert!(removed.is_some());
    }
}

impl PendingQuery {
    pub(crate) fn finish(self, result: Result<Message>) {
        // Publish to the cache first, then retire the query before waking
        // callers so an immediate retry never joins a completed failure.
        drop(self.registration);
        let _ = self.tx.send(Some(result));
    }
}

impl CacheHandle {
    pub(crate) fn subscribe(&self, request: &Message) -> Admission {
        let Some(generation) = &self.cache else {
            return Admission::Independent;
        };
        let Some(key) = cache_key(request) else {
            return Admission::Independent;
        };
        let mut queries = generation.pending.lock();
        if let Some(rx) = queries.get(&key) {
            return Admission::Join(Reply(rx.clone()));
        }
        let (tx, rx) = watch::channel(None);
        queries.insert(key.clone(), rx.clone());
        let registration = Registration {
            generation: generation.clone(),
            key,
        };
        Admission::Start(PendingQuery { registration, tx }, Reply(rx))
    }
}

impl Reply {
    pub(crate) async fn wait(mut self) -> Option<Result<Message>> {
        self.0.changed().await.ok()?;
        self.0.borrow().as_ref().map(|result| match result {
            Ok(response) => Ok(response.clone()),
            Err(err) => Err(err.for_waiter()),
        })
    }
}
