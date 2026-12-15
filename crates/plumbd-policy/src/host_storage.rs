mod blob;
pub use blob::BlobSlot;

use crate::{
    PolicyError, PolicyState,
    bindings::storage::{self, Change, Entry, StorageError},
};
use plumbd_core::Context;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, TableError};
use std::{collections::HashSet, ops::Bound, path::PathBuf, sync::Arc};
use tokio::{sync::Mutex, task::spawn_blocking};
use wasmtime::component::{Accessor, HasSelf, Resource};

type Store = Accessor<PolicyState, HasSelf<PolicyState>>;
type Result<T> = std::result::Result<T, StorageError>;
pub struct Bucket(Arc<str>);

pub(crate) struct Storage {
    db: Arc<Mutex<Database>>,
    blobs: Arc<Mutex<PathBuf>>,
    slots: HashSet<Arc<str>>,
    open: HashSet<Arc<str>>,
}

impl Storage {
    pub(crate) async fn open(path: PathBuf, startup: &Context) -> crate::Result<Self> {
        let work = startup
            .track()
            .map_err(|_| PolicyError::Startup("startup cancelled before opening storage".into()))?;
        // Always join the open. If the host aborts setup on timeout, the
        // detached result must drop the database before releasing the guard.
        let (storage, _work) = spawn_blocking(move || (Self::open_blocking(path), work))
            .await
            .map_err(|err| PolicyError::Startup(format!("storage task failed: {err}")))?;
        storage
    }

    fn open_blocking(path: PathBuf) -> crate::Result<Self> {
        std::fs::create_dir_all(&path).map_err(|e| {
            PolicyError::Startup(format!("cannot create storage '{}': {e}", path.display()))
        })?;
        let db = Database::builder()
            .set_cache_size(1024 * 1024)
            .create(path.join("kv.redb"))
            .map_err(|error| {
                PolicyError::Startup(format!("cannot open storage '{}': {error}", path.display()))
            })?;
        // The database lock excludes other instances while we recover the directory.
        let blobs = path.join("blobs");
        blob::prepare(&blobs).map_err(|e| {
            PolicyError::Startup(format!(
                "cannot open blob directory '{}': {e}",
                blobs.display()
            ))
        })?;
        Ok(Self {
            blobs: Arc::new(Mutex::new(blobs)),
            slots: HashSet::new(),
            db: Arc::new(Mutex::new(db)),
            open: HashSet::new(),
        })
    }

    pub(crate) async fn close(self) {
        // Wait for cancelled callers' blocking work before releasing the file
        // to the next instance. Closing redb can itself write metadata.
        let _blobs = self.blobs.lock_owned().await;
        let guard = self.db.lock_owned().await;
        if let Err(error) = spawn_blocking(move || drop(guard)).await {
            tracing::warn!(%error, "failed to close policy storage");
        }
    }
}

fn io(error: impl std::fmt::Display) -> StorageError {
    StorageError::Io(error.to_string())
}

impl storage::Host for PolicyState {
    fn open(&mut self, name: String) -> Result<Resource<Bucket>> {
        let storage = self.storage.as_mut().ok_or(StorageError::NotGranted)?;
        if name.is_empty() {
            return Err(StorageError::InvalidName);
        }
        let name = Arc::<str>::from(name);
        if storage.open.contains(&name) {
            return Err(StorageError::Busy);
        }
        let bucket = self.table.push(Bucket(name.clone())).map_err(io)?;
        storage.open.insert(name);
        Ok(bucket)
    }
}

impl storage::HostBucket for PolicyState {
    fn drop(&mut self, bucket: Resource<Bucket>) -> wasmtime::Result<()> {
        let bucket = self.table.delete(bucket)?;
        let removed = self
            .storage
            .as_mut()
            .is_some_and(|storage| storage.open.remove(&bucket.0));
        debug_assert!(removed);
        Ok(())
    }
}

async fn access<T: Send + 'static>(
    store: &Store,
    bucket: Resource<Bucket>,
    operation: impl FnOnce(&Database, TableDefinition<'_, &[u8], &[u8]>) -> redb::Result<T, redb::Error>
    + Send
    + 'static,
) -> Result<T> {
    let (db, name) = store.with(|mut ctx| {
        let state = ctx.get();
        let storage = state.storage.as_ref().ok_or(StorageError::NotGranted)?;
        let bucket = state.table.get(&bucket).map_err(io)?;
        Ok((storage.db.clone(), bucket.0.clone()))
    })?;
    // Acquire before dispatch and hold through completion. Cancelling the guest
    // waiter must never let a retry overtake an in-flight blocking commit.
    let guard = db.lock_owned().await;
    spawn_blocking(move || operation(&guard, TableDefinition::new(&name)))
        .await
        .map_err(io)?
        .map_err(io)
}

impl storage::HostBucketWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn scan(
        store: &Store,
        bucket: Resource<Bucket>,
        after: Option<Vec<u8>>,
    ) -> Result<Vec<Entry>> {
        access(store, bucket, move |db, entries| {
            let tx = db.begin_read()?;
            let table = match tx.open_table(entries) {
                Ok(table) => table,
                Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
                Err(error) => return Err(error.into()),
            };
            let start = after.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
            let mut page = Vec::new();
            let mut bytes = 0;
            // Bound both payload and list overhead, always returning at least
            // one remaining entry even when it exceeds the page target.
            for row in table.range((start, Bound::Unbounded))?.take(1024) {
                let (key, value) = row?;
                bytes += key.value().len() + value.value().len();
                page.push(Entry {
                    key: key.value().to_vec(),
                    value: value.value().to_vec(),
                });
                if bytes >= 256 * 1024 {
                    break;
                }
            }
            Ok(page)
        })
        .await
    }

    async fn commit(store: &Store, bucket: Resource<Bucket>, changes: Vec<Change>) -> Result<()> {
        access(store, bucket, move |db, entries| {
            let tx = db.begin_write()?;
            {
                let mut table = tx.open_table(entries)?;
                for Change { key, value } in changes {
                    match value {
                        Some(value) => {
                            table.insert(key.as_slice(), value.as_slice())?;
                        }
                        None => {
                            table.remove(key.as_slice())?;
                        }
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{runtime::Builder, sync::oneshot};

    #[test]
    fn aborted_open_releases_file_before_startup_work_finishes() {
        let runtime = Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state");
            let (startup, cancel) = Context::root();

            // Occupy the only blocking thread so we can drop the setup future
            // after it queues the open but before the database is created.
            let (release, blocked) = oneshot::channel::<()>();
            let barrier = spawn_blocking(move || blocked.blocking_recv());
            tokio::select! {
                biased;
                _ = Storage::open(path.clone(), &startup) => panic!("open bypassed barrier"),
                () = std::future::ready(()) => {}
            }
            cancel.cancel();
            tokio::select! {
                biased;
                () = startup.wait() => panic!("queued open was detached from startup"),
                () = std::future::ready(()) => {}
            }
            release.send(()).unwrap();
            barrier.await.unwrap().unwrap();
            startup.wait().await;
            assert!(path.join("kv.redb").is_file());
            Storage::open_blocking(path).unwrap().close().await;
        });
    }
}
