//! Immutable host bytes and persistent policy state.
//!
//! Use [`Blob`] for a reusable input. It can be read from a custom stream,
//! file, or HTTP response without any persistence grant. [`BlobSlot`] stores
//! one blob and its metadata together, independently of other slots and
//! buckets. Use [`TypedBucket`] to decode pages directly into custom indexes
//! and commit atomic batches without an extra map. Use [`PersistentMap`] when
//! a local [`HashMap`] mirror with dirty tracking and explicit flushes fits
//! the policy.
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
//! use plumbd_policy_sdk::{BucketChange, BucketError, TypedBucket};
//!
//! # async fn example() -> Result<(), BucketError> {
//! let mut nodes = TypedBucket::<String, u64>::open("nodes")?;
//! let mut total = 0;
//! nodes.for_each(|_, count| total += count).await?;
//! let key = String::from("local");
//! let next = total + 1;
//! nodes.commit([BucketChange::Put(&key, &next)]).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ```no_run
//! use plumbd_policy_sdk::{BucketError, PersistentMap};
//!
//! # async fn example() -> Result<(), BucketError> {
//! let mut nodes = PersistentMap::<String, u64>::open("nodes").await?;
//! *nodes.entry("local".into()).or_default() += 1;
//! nodes.flush().await?;
//! # Ok(())
//! # }
//! ```

use crate::bindings::plumbd::policy::storage::{self, Bucket, Change, Entry};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet, hash_map},
    future::Future,
    hash::Hash,
    marker::PhantomData,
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
pub enum BucketError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("bucket serialization failed: {0}")]
    Codec(#[from] postcard::Error),
    #[error("bucket entry has trailing bytes or a non-canonical or duplicate key")]
    InvalidEntry,
}

/// One typed write or deletion submitted to [`TypedBucket::commit`].
#[derive(Debug, PartialEq, Eq)]
pub enum BucketChange<'a, K, V> {
    Put(&'a K, &'a V),
    Remove(&'a K),
}

impl<K, V> Clone for BucketChange<'_, K, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K, V> Copy for BucketChange<'_, K, V> {}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, BucketError> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(BucketError::InvalidEntry);
    }
    Ok(value)
}

fn decode_entry<K, V>(entry: &Entry) -> Result<(K, V), BucketError>
where
    K: Serialize + DeserializeOwned,
    V: DeserializeOwned,
{
    let key: K = decode(&entry.key)?;
    if postcard::to_stdvec(&key)? != entry.key {
        return Err(BucketError::InvalidEntry);
    }
    let value: V = decode(&entry.value)?;
    Ok((key, value))
}

fn encode_changes<'a, K, V>(
    changes: impl IntoIterator<Item = BucketChange<'a, K, V>>,
) -> Result<Vec<Change>, BucketError>
where
    K: Serialize + 'a,
    V: Serialize + 'a,
{
    let iter = changes.into_iter();
    let mut raw = Vec::with_capacity(iter.size_hint().0);
    for change in iter {
        let (key, value) = match change {
            BucketChange::Put(key, value) => {
                (postcard::to_stdvec(key)?, Some(postcard::to_stdvec(value)?))
            }
            BucketChange::Remove(key) => (postcard::to_stdvec(key)?, None),
        };
        raw.push(Change { key, value });
    }
    Ok(raw)
}

async fn try_for_each_with<K, V, E, Fut>(
    mut scan_page: impl FnMut(Option<Vec<u8>>) -> Fut,
    mut visit: impl FnMut(K, V) -> Result<(), E>,
) -> Result<Result<(), E>, BucketError>
where
    K: Serialize + DeserializeOwned,
    V: DeserializeOwned,
    Fut: Future<Output = Result<Vec<Entry>, StorageError>>,
{
    let mut after = None;
    loop {
        let page = scan_page(after.take()).await?;
        if page.is_empty() {
            return Ok(Ok(()));
        }
        for entry in page {
            let (key, value) = decode_entry(&entry)?;
            after = Some(entry.key);
            if let Err(err) = visit(key, value) {
                return Ok(Err(err));
            }
        }
        debug_assert!(after.is_some());
    }
}

/// An exclusive typed handle to a named storage bucket.
///
/// Keys and values use Serde with Postcard. Use a stable schema for each
/// bucket. Keys must encode canonically so each decoded key re-encodes to the
/// exact stored bytes. Scans return entries in encoded key byte order without
/// retaining a guest-side copy.
pub struct TypedBucket<K, V> {
    bucket: Bucket,
    _key: PhantomData<fn(K) -> K>,
    _value: PhantomData<fn(V) -> V>,
}

impl<K, V> TypedBucket<K, V> {
    /// Exclusively open the named bucket. New buckets start empty.
    /// Names must be nonempty. Only one handle can hold a given name at a time.
    pub fn open(name: &str) -> Result<Self, BucketError> {
        Ok(Self {
            bucket: storage::open(name)?,
            _key: PhantomData,
            _value: PhantomData,
        })
    }
}

impl<K, V> TypedBucket<K, V>
where
    K: Serialize + DeserializeOwned,
    V: DeserializeOwned,
{
    /// Read one page of entries whose encoded keys sort strictly after `after`
    /// in byte order. Pass the last key from the previous page to continue; an
    /// empty page ends the scan. Each call sees the latest commit.
    pub async fn scan(&self, after: Option<&K>) -> Result<Vec<(K, V)>, BucketError> {
        let after = after.map(postcard::to_stdvec).transpose()?;
        let page = self.bucket.scan(after).await?;
        page.iter().map(decode_entry).collect()
    }

    /// Scan all pages in encoded key byte order, decoding each entry directly
    /// into `visit` without building an intermediate map.
    pub async fn for_each(&self, mut visit: impl FnMut(K, V)) -> Result<(), BucketError> {
        let Ok(()) = self
            .try_for_each::<std::convert::Infallible>(|key, value| {
                visit(key, value);
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Scan all pages in encoded key byte order, stopping on the first error
    /// from storage, entry validation, or `visit`.
    pub async fn try_for_each<E>(
        &self,
        visit: impl FnMut(K, V) -> Result<(), E>,
    ) -> Result<Result<(), E>, BucketError> {
        try_for_each_with(|after| self.bucket.scan(after), visit).await
    }
}

impl<K, V> TypedBucket<K, V>
where
    K: Serialize,
    V: Serialize,
{
    /// Atomically apply all changes in order in one durable transaction.
    /// An empty batch returns immediately without calling the host.
    /// On error or cancellation, the host may already have committed the batch.
    pub async fn commit<'a>(
        &mut self,
        changes: impl IntoIterator<Item = BucketChange<'a, K, V>>,
    ) -> Result<(), BucketError>
    where
        K: 'a,
        V: 'a,
    {
        let raw = encode_changes(changes)?;
        if raw.is_empty() {
            return Ok(());
        }
        self.bucket.commit(raw).await?;
        Ok(())
    }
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
    bucket: TypedBucket<K, V>,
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
    /// Names must be nonempty. Only one map or bucket can hold a given name at a time.
    pub async fn open(name: &str) -> Result<Self, BucketError> {
        let bucket = TypedBucket::open(name)?;
        let mut entries = HashMap::new();
        bucket
            .try_for_each(|key, value| {
                if entries.insert(key, value).is_some() {
                    return Err(BucketError::InvalidEntry);
                }
                Ok(())
            })
            .await??;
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
    pub async fn flush(&mut self) -> Result<(), BucketError> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        self.bucket
            .commit(self.dirty.iter().map(|key| match self.entries.get(key) {
                Some(value) => BucketChange::Put(key, value),
                None => BucketChange::Remove(key),
            }))
            .await?;
        // HashSet iteration scans its capacity. Release a large batch so
        // subsequent small flushes don't keep scanning its empty slots.
        self.dirty = HashSet::new();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::{future::ready, net::IpAddr};

    #[derive(Debug, PartialEq, Eq)]
    struct LowerKey(String);

    impl Serialize for LowerKey {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&self.0)
        }
    }

    impl<'de> Deserialize<'de> for LowerKey {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            Ok(Self(
                String::deserialize(deserializer)?.to_ascii_lowercase(),
            ))
        }
    }

    struct FailingValue;

    impl Serialize for FailingValue {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("cannot encode"))
        }
    }

    fn raw_entry<K: Serialize, V: Serialize>(key: &K, value: &V) -> Result<Entry, BucketError> {
        Ok(Entry {
            key: postcard::to_stdvec(key)?,
            value: postcard::to_stdvec(value)?,
        })
    }

    #[test]
    fn encode_and_decode_round_trip() -> Result<(), BucketError> {
        let ip: IpAddr = "198.18.0.1"
            .parse()
            .map_err(|_| BucketError::InvalidEntry)?;
        let mapping = (String::from("example.test"), 30u32);
        let removed: IpAddr = "2001:2::1".parse().map_err(|_| BucketError::InvalidEntry)?;
        let raw = encode_changes([
            BucketChange::Put(&ip, &mapping),
            BucketChange::Remove(&removed),
        ])?;
        assert_eq!(raw.len(), 2);
        assert_eq!(raw[0].key, postcard::to_stdvec(&ip)?);
        let Some(value) = raw[0].value.clone() else {
            panic!("expected encoded value for Put");
        };
        assert_eq!(raw[1].key, postcard::to_stdvec(&removed)?);
        assert!(raw[1].value.is_none());

        let decoded: (IpAddr, (String, u32)) = decode_entry(&Entry {
            key: raw[0].key.clone(),
            value,
        })?;
        assert_eq!(decoded, (ip, mapping));
        Ok(())
    }

    #[test]
    fn encode_changes_propagates_codec_errors() {
        let key = String::from("bad");
        assert!(matches!(
            encode_changes([BucketChange::Put(&key, &FailingValue)]),
            Err(BucketError::Codec(_))
        ));
    }

    #[test]
    fn decode_entry_rejects_trailing_bytes_and_malformed_data() -> Result<(), BucketError> {
        let valid = raw_entry(&String::from("k"), &42u64)?;

        let mut trailing_key = valid.clone();
        trailing_key.key.push(0);
        assert!(matches!(
            decode_entry::<String, u64>(&trailing_key),
            Err(BucketError::InvalidEntry)
        ));

        let mut trailing_value = valid.clone();
        trailing_value.value.push(0);
        assert!(matches!(
            decode_entry::<String, u64>(&trailing_value),
            Err(BucketError::InvalidEntry)
        ));

        let truncated_key = Entry {
            key: vec![0x80],
            value: valid.value.clone(),
        };
        assert!(matches!(
            decode_entry::<String, u64>(&truncated_key),
            Err(BucketError::Codec(_))
        ));

        let truncated_value = Entry {
            key: valid.key,
            value: vec![0x80],
        };
        assert!(matches!(
            decode_entry::<String, u64>(&truncated_value),
            Err(BucketError::Codec(_))
        ));
        Ok(())
    }

    #[test]
    fn decode_entry_rejects_non_canonical_keys() -> Result<(), BucketError> {
        let canonical = raw_entry(&String::from("lower"), &1u64)?;
        assert_eq!(
            decode_entry::<LowerKey, u64>(&canonical)?,
            (LowerKey("lower".into()), 1)
        );

        let non_canonical = raw_entry(&String::from("UPPER"), &1u64)?;
        assert!(matches!(
            decode_entry::<LowerKey, u64>(&non_canonical),
            Err(BucketError::InvalidEntry)
        ));
        Ok(())
    }

    fn entry(n: u8) -> Entry {
        Entry {
            key: vec![n],
            value: vec![n],
        }
    }

    #[test]
    fn scan_resumes_after_the_last_encoded_key_until_an_empty_page() {
        let mut visited = Vec::new();
        let mut pages = [
            (None, vec![entry(1), entry(2)]),
            (Some(vec![2]), vec![entry(3)]),
            (Some(vec![3]), vec![]),
        ]
        .into_iter();
        let result = try_for_each_with::<u8, u8, (), _>(
            |after| {
                let Some((expected, page)) = pages.next() else {
                    panic!("scan past end");
                };
                assert_eq!(after, expected);
                ready(Ok(page))
            },
            |key, value| {
                visited.push((key, value));
                Ok(())
            },
        )
        .now_or_never();
        assert!(matches!(result, Some(Ok(Ok(())))));
        assert_eq!(pages.len(), 0);
        assert_eq!(visited, [(1, 1), (2, 2), (3, 3)]);
    }

    #[test]
    fn visitor_error_stops_before_decoding_more_entries_or_fetching_more_pages() {
        let result = try_for_each_with::<u8, u8, _, _>(
            |after| {
                assert!(after.is_none());
                ready(Ok(vec![
                    entry(1),
                    Entry {
                        key: vec![],
                        value: vec![],
                    },
                ]))
            },
            |_, _| Err("stop"),
        )
        .now_or_never();
        assert!(matches!(result, Some(Ok(Err("stop")))));
    }

    #[test]
    fn scan_propagates_errors_on_later_pages() {
        let scan = |second_page| {
            let mut pages = [Ok(vec![entry(1)]), second_page].into_iter();
            try_for_each_with::<u8, u8, (), _>(
                |_| {
                    let Some(page) = pages.next() else {
                        panic!("scan past error");
                    };
                    ready(page)
                },
                |_, _| Ok(()),
            )
            .now_or_never()
        };
        let invalid = Entry {
            key: vec![2],
            value: vec![1, 2],
        };
        assert!(matches!(
            scan(Ok(vec![invalid])),
            Some(Err(BucketError::InvalidEntry))
        ));
        assert!(matches!(
            scan(Err(StorageError::Io("disk".into()))),
            Some(Err(BucketError::Storage(StorageError::Io(_))))
        ));
    }
}
