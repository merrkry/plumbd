use futures_util::FutureExt;
use plumbd_policy_sdk::{
    Blob, BlobSlot, PersistentMap, spawn_local,
    storage::{MapError, StorageError},
    wit_stream,
};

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

pub async fn exercise(phase: &str) -> Result<(), MapError> {
    if phase == "denied" {
        assert!(matches!(
            BlobSlot::open("nodes"),
            Err(StorageError::NotGranted)
        ));
        assert!(matches!(
            Map::open("nodes").await,
            Err(MapError::Storage(StorageError::NotGranted))
        ));
        return Ok(());
    }
    assert!(matches!(
        Map::open("").await,
        Err(MapError::Storage(StorageError::InvalidName))
    ));
    let mut map = Map::open("nodes").await?;
    assert!(matches!(
        Map::open("nodes").await,
        Err(MapError::Storage(StorageError::Busy))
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
            assert!(matches!(counters.flush().await, Err(MapError::Codec(_))));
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
                Err(MapError::InvalidEntry)
            ));
            let restored = Map::open("nodes").await?;
            assert_eq!(restored.len(), 1);
            assert_eq!(restored["only"], 42);
        }
        _ => panic!("unknown persistent map test phase"),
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
