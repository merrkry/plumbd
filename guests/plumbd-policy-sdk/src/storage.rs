//! Immutable host bytes and persistent policy state.
//!
//! Use [`Blob`] for a reusable input. It can be read from a custom stream,
//! file, or HTTP response without any persistence grant. [`BlobSlot`] stores
//! one blob and its metadata together, independently of other slots and maps.
//! Use [`PersistentMap`] for frequent reads and edits of small records.
//!
//! Grant storage with `plumbd --storage state policy.wasm`. The policy can open
//! multiple buckets and slots by name without access to the host filesystem.
//!
//! ```no_run
//! # use plumbd_policy_sdk::{Blob, BlobSlot, storage::StorageError};
//! # async fn example(data: &Blob) -> Result<(), StorageError> {
//! let slot = BlobSlot::open("catalog")?;
//! slot.put(data, b"v1".to_vec()).await?;
//! if let Some(saved) = slot.get(32 << 20).await? {
//!     let stream = saved.data.stream();
//!     assert_eq!(saved.metadata, b"v1");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ```no_run
//! use plumbd_policy_sdk::{PersistentMap, storage::MapError};
//!
//! # async fn example() -> Result<(), MapError> {
//! let mut nodes = PersistentMap::<String, u64>::open("nodes").await?;
//! *nodes.entry("local".into()).or_default() += 1;
//! nodes.flush().await?;
//! # Ok(())
//! # }
//! ```

use crate::bindings::plumbd::policy::storage::{self, Bucket, Change};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet, hash_map},
    hash::Hash,
    ops::Deref,
};
pub use storage::{Blob, BlobSlot, StorageError, StoredBlob};

impl Blob {
    /// Read from offset zero and verify the file transfer completed.
    pub async fn from_file(
        file: &crate::filesystem::Descriptor,
        limit: u64,
    ) -> Result<Self, StorageError> {
        let (stream, done) = file.read_via_stream(0);
        let data = Self::read(stream, limit).await?;
        done.await.map_err(|e| StorageError::Io(format!("{e:?}")))?;
        Ok(data)
    }

    /// Read the body and verify its completion, including trailers.
    /// Check the response status before calling this method.
    pub async fn from_response(
        response: crate::http_types::Response,
        limit: u64,
    ) -> Result<Self, StorageError> {
        let (_done, rx) = crate::wit_future::new(|| Ok(()));
        let (stream, trailers) = crate::http_types::Response::consume_body(response, rx);
        let data = Self::read(stream, limit).await?;
        trailers
            .await
            .map_err(|e| StorageError::Io(format!("{e:?}")))?;
        Ok(data)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MapError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("map serialization failed: {0}")]
    Codec(#[from] postcard::Error),
    #[error("map entry has trailing bytes or a non-canonical or duplicate key")]
    InvalidEntry,
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, MapError> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(MapError::InvalidEntry);
    }
    Ok(value)
}

/// An exclusive bucket mirrored in guest memory. Reads use the shared
/// [`HashMap`] interface. Mutations stay local until [`flush`](Self::flush).
/// Dropping the map discards unflushed changes.
///
/// Keys and values use Serde with Postcard. Use a stable schema for each
/// bucket. Equal keys must have identical encodings and distinct keys must
/// encode differently. Mutate values through the map so changes are tracked.
/// Memory must accommodate the map and one encoded batch of pending changes.
pub struct PersistentMap<K, V> {
    bucket: Bucket,
    entries: HashMap<K, V>,
    dirty: HashSet<K>,
}

impl<K, V> Deref for PersistentMap<K, V> {
    type Target = HashMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl<'a, K, V> IntoIterator for &'a PersistentMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = hash_map::Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl<K, V> PersistentMap<K, V>
where
    K: Clone + Eq + Hash + Serialize + DeserializeOwned,
    V: Serialize + DeserializeOwned,
{
    /// Restore the named bucket in pages. New buckets start empty.
    /// Names must be nonempty. Only one map can hold a given bucket at a time.
    pub async fn open(name: &str) -> Result<Self, MapError> {
        let bucket = storage::open(name)?;
        let mut entries = HashMap::new();
        let mut after = None;
        loop {
            let page = bucket.scan(after).await?;
            if page.is_empty() {
                break;
            }
            after = None;
            for entry in page {
                let key: K = decode(&entry.key)?;
                let value = decode(&entry.value)?;
                if postcard::to_stdvec(&key)? != entry.key || entries.insert(key, value).is_some() {
                    return Err(MapError::InvalidEntry);
                }
                after = Some(entry.key);
            }
        }
        Ok(Self {
            bucket,
            entries,
            dirty: HashSet::new(),
        })
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.dirty.insert(key.clone());
        self.entries.insert(key, value)
    }

    /// Taking mutable access marks this key for the next flush.
    pub fn entry(&mut self, key: K) -> hash_map::Entry<'_, K, V> {
        self.dirty.insert(key.clone());
        self.entries.entry(key)
    }

    pub fn get_mut<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let (stored, _) = self.entries.get_key_value(key)?;
        self.dirty.insert(stored.clone());
        self.entries.get_mut(key)
    }

    pub fn remove<Q: ?Sized + Eq + Hash>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let (key, value) = self.entries.remove_entry(key)?;
        self.dirty.insert(key);
        Some(value)
    }

    pub fn clear(&mut self) {
        self.dirty.extend(self.entries.drain().map(|(key, _)| key));
    }

    /// Commit the latest value or deletion for each touched key in one
    /// durable transaction. An error or cancellation leaves the keys pending
    /// for retry, even if the host has already committed the batch.
    pub async fn flush(&mut self) -> Result<(), MapError> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        let mut changes = Vec::with_capacity(self.dirty.len());
        for key in &self.dirty {
            changes.push(Change {
                key: postcard::to_stdvec(key)?,
                value: self.entries.get(key).map(postcard::to_stdvec).transpose()?,
            });
        }
        self.bucket.commit(changes).await?;
        // HashSet iteration scans its capacity. Release a large batch so
        // subsequent small flushes don't keep scanning its empty slots.
        self.dirty = HashSet::new();
        Ok(())
    }
}
