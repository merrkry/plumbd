use futures_util::FutureExt;
use plumbd_policy_sdk::{
    PersistentMap,
    storage::{MapError, StorageError},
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
