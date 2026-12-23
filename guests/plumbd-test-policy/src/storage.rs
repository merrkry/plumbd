use futures_util::FutureExt;
use plumbd_policy_sdk::{
    Blob, BlobSlot, BucketChange, BucketError, PersistentMap, TypedBucket, spawn_local,
    storage::StorageError, wit_stream,
};
use std::collections::HashMap;

type Map = PersistentMap<String, u64>;

// Read existing counters, but reject zero on write. The bucket already
// contains a zero, so a full rewrite would fail even after fixing the update.
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct Counter(u64);

impl serde::Serialize for Counter {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0 == 0 {
            return Err(serde::ser::Error::custom("zero counter"));
        }
        serializer.serialize_u64(self.0)
    }
}

struct LowerKey(String);

impl serde::Serialize for LowerKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for LowerKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(
            String::deserialize(deserializer)?.to_ascii_lowercase(),
        ))
    }
}

pub async fn exercise(phase: &str) -> Result<(), BucketError> {
    if phase == "denied" {
        assert!(matches!(
            BlobSlot::open("nodes"),
            Err(StorageError::NotGranted)
        ));
        assert!(matches!(
            Map::open("nodes").await,
            Err(BucketError::Storage(StorageError::NotGranted))
        ));
        return Ok(());
    }
    assert!(matches!(
        Map::open("").await,
        Err(BucketError::Storage(StorageError::InvalidName))
    ));
    let mut map = Map::open("nodes").await?;
    assert!(matches!(
        Map::open("nodes").await,
        Err(BucketError::Storage(StorageError::Busy))
    ));
    // A blob and a map can share a name without sharing data or ownership.
    exercise_blobs(phase).await?;
    let mut stats = Map::open("stats").await?;
    if phase != "write" {
        assert_eq!(stats["0"], 99);
    }
    match phase {
        "write" => {
            assert!(map.is_empty());
            for n in 0..2500 {
                map.insert(n.to_string(), n);
            }
            stats.insert("0".into(), 99);
            stats.flush().await?;
            map.flush().await?;
            map.clear();
            map.insert("discard".into(), 1);
        }
        "update" => {
            assert_eq!(map.len(), 2500);
            for n in 0..2500 {
                assert_eq!(map[&n.to_string()], n);
            }
            assert_eq!(map.remove("1"), Some(1));
            assert_eq!(map.insert("2".into(), 12), Some(2));
            assert_eq!(map.insert("2".into(), 22), Some(12));
            *map.entry("new".into()).or_default() += 1;
            let Some(value) = map.get_mut("3") else {
                panic!("missing counter");
            };
            *value += 10;
            // Abandon the first commit without relying on whether it completed.
            if let Some(result) = map.flush().now_or_never() {
                result?;
            }
            map.insert("2".into(), 32);
            map.flush().await?;
            drop(map);

            let mut counters = PersistentMap::<String, Counter>::open("nodes").await?;
            counters.remove("4");
            counters.insert("5".into(), Counter(0));
            assert!(matches!(counters.flush().await, Err(BucketError::Codec(_))));
            counters.insert("5".into(), Counter(55));
            counters.flush().await?;
        }
        "check" => {
            assert_eq!(map.len(), 2499);
            assert!(!map.contains_key("4"));
            assert_eq!(map["5"], 55);
            assert_eq!(map["0"], 0);
            assert!(!map.contains_key("1"));
            assert_eq!(map["2"], 32);
            assert_eq!(map["3"], 13);
            assert_eq!(map["new"], 1);
            assert_eq!(map["2499"], 2499);
            map.clear();
            map.insert("only".into(), 42);
            map.flush().await?;
            drop(map);
            assert!(matches!(
                PersistentMap::<String, ()>::open("nodes").await,
                Err(BucketError::InvalidEntry)
            ));
            let restored = Map::open("nodes").await?;
            assert_eq!(restored.len(), 1);
            assert_eq!(restored["only"], 42);
        }
        _ => panic!("unknown persistent map test phase"),
    }
    Ok(())
}

pub async fn exercise_typed_bucket(phase: &str) -> Result<(), BucketError> {
    if phase == "denied" {
        assert!(matches!(
            TypedBucket::<String, u64>::open("items"),
            Err(BucketError::Storage(StorageError::NotGranted))
        ));
        return Ok(());
    }
    assert!(matches!(
        TypedBucket::<String, u64>::open(""),
        Err(BucketError::Storage(StorageError::InvalidName))
    ));
    let mut bucket = TypedBucket::<String, u64>::open("items")?;
    assert!(matches!(
        TypedBucket::<String, u64>::open("items"),
        Err(BucketError::Storage(StorageError::Busy))
    ));
    assert!(matches!(
        Map::open("items").await,
        Err(BucketError::Storage(StorageError::Busy))
    ));
    match phase {
        "write" => {
            assert!(bucket.scan(None).await?.is_empty());
            bucket
                .for_each(|_, _| panic!("new bucket should be empty"))
                .await?;
            bucket.commit([]).await?;

            let entries: Vec<(String, u64)> = (0..2500).map(|n| (n.to_string(), n)).collect();
            bucket
                .commit(entries.iter().map(|(k, v)| BucketChange::Put(k, v)))
                .await?;

            // Manually paginate with `scan(after)` across multiple host pages.
            let mut after = None;
            let mut pages = 0usize;
            let mut seen = 0usize;
            loop {
                let page = bucket.scan(after.as_ref()).await?;
                if page.is_empty() {
                    break;
                }
                pages += 1;
                seen += page.len();
                after = page.last().map(|(k, _)| k.clone());
                for (k, v) in page {
                    assert_eq!(k, v.to_string());
                }
            }
            assert!(pages >= 3);
            assert_eq!(seen, 2500);

            // `try_for_each` stops immediately on caller error.
            let mut visited = 0usize;
            let stopped = bucket
                .try_for_each(|_, _| {
                    visited += 1;
                    if visited == 5 { Err(5usize) } else { Ok(()) }
                })
                .await?;
            assert_eq!(stopped, Err(5));
            assert_eq!(visited, 5);
        }
        "update" => {
            let mut count = 0usize;
            bucket
                .for_each(|k, v| {
                    assert_eq!(k, v.to_string());
                    count += 1;
                })
                .await?;
            assert_eq!(count, 2500);

            let (k1, k2, k3, k4, knew) = (
                String::from("1"),
                String::from("2"),
                String::from("3"),
                String::from("4"),
                String::from("new"),
            );
            bucket
                .commit([
                    BucketChange::Remove(&k1),
                    BucketChange::Put(&k2, &22),
                    BucketChange::Put(&k3, &13),
                    BucketChange::Put(&knew, &7),
                ])
                .await?;

            // Abandon a commit mid-flight, then overwrite/remove idempotently.
            if let Some(result) = bucket
                .commit([BucketChange::Put(&k2, &32), BucketChange::Remove(&k4)])
                .now_or_never()
            {
                result?;
            }
            bucket
                .commit([BucketChange::Put(&k2, &42), BucketChange::Remove(&k4)])
                .await?;
            drop(bucket);

            // A codec error must abort the whole batch before host commit.
            let mut counters = TypedBucket::<String, Counter>::open("items")?;
            let (k5, k6) = (String::from("5"), String::from("6"));
            assert!(matches!(
                counters
                    .commit([
                        BucketChange::Remove(&k5),
                        BucketChange::Put(&k6, &Counter(0)),
                    ])
                    .await,
                Err(BucketError::Codec(_))
            ));
            let mut saw_k5 = false;
            counters
                .for_each(|k, v| {
                    if k == "5" {
                        assert_eq!(v.0, 5);
                        saw_k5 = true;
                    }
                })
                .await?;
            assert!(saw_k5);
            counters
                .commit([
                    BucketChange::Remove(&k5),
                    BucketChange::Put(&k6, &Counter(66)),
                ])
                .await?;
        }
        "check" => {
            let mut restored = HashMap::new();
            bucket
                .for_each(|k, v| {
                    assert!(restored.insert(k, v).is_none());
                })
                .await?;
            assert_eq!(restored.len(), 2498);
            assert_eq!(restored["0"], 0);
            assert!(!restored.contains_key("1"));
            assert_eq!(restored["2"], 42);
            assert_eq!(restored["3"], 13);
            assert!(!restored.contains_key("4"));
            assert!(!restored.contains_key("5"));
            assert_eq!(restored["6"], 66);
            assert_eq!(restored["new"], 7);
            assert_eq!(restored["2499"], 2499);
            drop(bucket);

            // Trailing value bytes are rejected on both paged and full scans.
            let wrong_value = TypedBucket::<String, ()>::open("items")?;
            assert!(matches!(
                wrong_value.scan(None).await,
                Err(BucketError::InvalidEntry)
            ));
            assert!(matches!(
                wrong_value.for_each(|_, _| {}).await,
                Err(BucketError::InvalidEntry)
            ));
            drop(wrong_value);

            // Non-canonical keys are rejected on both paged and full scans.
            let mut canon = TypedBucket::<String, u64>::open("canon")?;
            let upper = String::from("UPPER");
            canon.commit([BucketChange::Put(&upper, &1)]).await?;
            drop(canon);
            let lower = TypedBucket::<LowerKey, u64>::open("canon")?;
            assert!(matches!(
                lower.scan(None).await,
                Err(BucketError::InvalidEntry)
            ));
            assert!(matches!(
                lower.for_each(|_, _| {}).await,
                Err(BucketError::InvalidEntry)
            ));
            drop(lower);

            // PersistentMap shares the exact wire format with TypedBucket.
            let map = Map::open("items").await?;
            assert_eq!(map.len(), 2498);
            assert_eq!(map["2"], 42);
            assert_eq!(map["6"], 66);
            assert_eq!(map["new"], 7);
        }
        _ => panic!("unknown typed bucket test phase"),
    }
    Ok(())
}

async fn exercise_blobs(phase: &str) -> Result<(), StorageError> {
    let slot = BlobSlot::open("nodes")?;
    assert!(matches!(BlobSlot::open("nodes"), Err(StorageError::Busy)));
    let other = BlobSlot::open("../kv.redb")?;
    match phase {
        "write" => {
            let (mut writer, reader) = wit_stream::new();
            spawn_local(async move {
                assert!(writer.write_all(vec![1, 2, 3]).await.is_empty());
            });
            let data = Blob::read(reader, 3).await?;
            slot.put(&data, vec![7]).await?;
            other.put(&data, vec![8]).await?;
        }
        "update" => {
            assert!(matches!(
                slot.get(2).await,
                Err(StorageError::LimitExceeded)
            ));
            let Some(saved) = slot.get(3).await? else {
                panic!("missing blob")
            };
            assert_eq!(saved.metadata, [7]);
            assert_eq!(saved.data.size(), 3);
            // Dropping a pending write may leave host I/O in progress.
            if let Some(result) = slot.put(&saved.data, vec![9]).now_or_never() {
                result?;
            }
            slot.remove().await?;
            let (_, chunk) = saved.data.stream().read(Vec::with_capacity(3)).await;
            assert_eq!(chunk, [1, 2, 3]);
        }
        "check" => {
            assert!(slot.get(3).await?.is_none());
            assert!(
                other
                    .get(3)
                    .await?
                    .is_some_and(|entry| entry.metadata == [8])
            );
            other.remove().await?;
        }
        _ => unreachable!(),
    }
    Ok(())
}
