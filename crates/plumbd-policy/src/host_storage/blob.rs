use super::{Result, StorageError, Store, io, storage};
use crate::PolicyState;
use bytes::Bytes;
use std::{
    fs::{self, File},
    io::{self as fs_io, Read, Write},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{sync::oneshot, task::spawn_blocking};
use wasmtime::{
    StoreContextMut,
    component::{Access, HasSelf, Resource, Source, StreamConsumer, StreamReader, StreamResult},
};

const MAX_BLOB: u64 = 256 << 20;

struct Input {
    limit: usize,
    data: Vec<u8>,
    done: Option<oneshot::Sender<Result<Vec<u8>>>>,
}

impl StreamConsumer<PolicyState> for Input {
    type Item = u8;
    fn poll_consume<'a>(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        store: StoreContextMut<'a, PolicyState>,
        source: Source<'a, u8>,
        _: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let mut src = source.as_direct(store);
        let chunk = src.remaining()?;
        if chunk.len() > self.limit - self.data.len() {
            if let Some(tx) = self.done.take() {
                let _ = tx.send(Err(StorageError::LimitExceeded));
            }
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        let n = chunk.len();
        self.data.extend_from_slice(chunk);
        src.mark_read(n);
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

// Wasmtime drops the consumer when the producer closes its stream.
impl Drop for Input {
    fn drop(&mut self) {
        if let Some(tx) = self.done.take() {
            let _ = tx.send(Ok(std::mem::take(&mut self.data)));
        }
    }
}

impl storage::HostBlob for PolicyState {
    fn size(&mut self, blob: Resource<Bytes>) -> wasmtime::Result<u64> {
        Ok(self.table.get(&blob)?.len() as u64)
    }

    fn drop(&mut self, blob: Resource<Bytes>) -> wasmtime::Result<()> {
        self.table.delete(blob)?;
        Ok(())
    }
}

impl storage::HostBlobWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn read(store: &Store, stream: StreamReader<u8>, limit: u64) -> Result<Resource<Bytes>> {
        let (tx, rx) = oneshot::channel();
        store
            .with(|mut ctx| {
                stream.pipe(
                    &mut ctx,
                    Input {
                        limit: limit.min(MAX_BLOB) as usize,
                        data: Vec::new(),
                        done: Some(tx),
                    },
                )
            })
            .map_err(io)?;
        let data = rx.await.map_err(io)??;
        store
            .with(|mut ctx| ctx.get().table.push(Bytes::from(data)))
            .map_err(io)
    }

    fn stream(
        mut store: Access<'_, PolicyState, Self>,
        blob: Resource<Bytes>,
    ) -> wasmtime::Result<StreamReader<u8>> {
        let data = store.get().table.get(&blob)?.clone();
        StreamReader::new(&mut store, data)
    }
}

pub struct BlobSlot(Arc<str>);

impl storage::HostBlobSlot for PolicyState {
    fn open(&mut self, name: String) -> Result<Resource<BlobSlot>> {
        let storage = self.storage.as_mut().ok_or(StorageError::NotGranted)?;
        if name.is_empty() {
            return Err(StorageError::InvalidName);
        }
        // Names are opaque keys, never paths supplied by the guest.
        let key: Arc<str> = blake3::hash(name.as_bytes()).to_hex().as_str().into();
        if storage.slots.contains(&key) {
            return Err(StorageError::Busy);
        }
        let slot = self.table.push(BlobSlot(key.clone())).map_err(io)?;
        storage.slots.insert(key);
        Ok(slot)
    }

    fn drop(&mut self, slot: Resource<BlobSlot>) -> wasmtime::Result<()> {
        let slot = self.table.delete(slot)?;
        let removed = self
            .storage
            .as_mut()
            .is_some_and(|s| s.slots.remove(&slot.0));
        debug_assert!(removed);
        Ok(())
    }
}

async fn access<T: Send + 'static>(
    store: &Store,
    slot: Resource<BlobSlot>,
    operation: impl FnOnce(&Path, &Path) -> Result<T> + Send + 'static,
) -> Result<T> {
    let (dir, key) = store.with(|mut ctx| {
        let state = ctx.get();
        let storage = state.storage.as_ref().ok_or(StorageError::NotGranted)?;
        let slot = state.table.get(&slot).map_err(io)?;
        Ok((storage.blobs.clone(), slot.0.clone()))
    })?;
    // A cancelled write must finish before a retry or the next instance.
    // Blob I/O does not hold the database lock used for KV transactions.
    let dir = dir.lock_owned().await;
    spawn_blocking(move || operation(&dir, &dir.join(&*key)))
        .await
        .map_err(io)?
}

impl storage::HostBlobSlotWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn get(
        store: &Store,
        slot: Resource<BlobSlot>,
        limit: u64,
    ) -> Result<Option<storage::StoredBlob>> {
        let Some((bytes, metadata)) = access(store, slot, move |_, path| read(path, limit)).await?
        else {
            return Ok(None);
        };
        let data = store
            .with(|mut ctx| ctx.get().table.push(bytes))
            .map_err(io)?;
        Ok(Some(storage::StoredBlob { data, metadata }))
    }

    async fn put(
        store: &Store,
        slot: Resource<BlobSlot>,
        data: Resource<Bytes>,
        metadata: Vec<u8>,
    ) -> Result<()> {
        let bytes = store
            .with(|mut ctx| ctx.get().table.get(&data).cloned())
            .map_err(io)?;
        access(store, slot, move |dir, path| {
            write(dir, path, &bytes, &metadata)
        })
        .await
    }

    async fn remove(store: &Store, slot: Resource<BlobSlot>) -> Result<()> {
        access(store, slot, |dir, path| match fs::remove_file(path) {
            Ok(()) => sync_dir(dir).map_err(io),
            Err(err) if err.kind() == fs_io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io(err)),
        })
        .await
    }
}

const PENDING: &str = ".pending-";
const MAX_METADATA: usize = 1 << 20;
const MAGIC: &[u8; 4] = b"PLB1";
const HEADER_SIZE: u64 = (4 + 4 + blake3::OUT_LEN) as u64;

fn checksum(metadata: &[u8], data: &[u8]) -> blake3::Hash {
    blake3::Hasher::new()
        .update(&(metadata.len() as u32).to_le_bytes())
        .update(metadata)
        .update(data)
        .finalize()
}

pub(super) fn prepare(dir: &Path) -> fs_io::Result<()> {
    fs::create_dir_all(dir)?;
    // A killed process cannot run the temporary file's destructor.
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(PENDING.as_bytes())
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn sync_dir(_dir: &Path) -> fs_io::Result<()> {
    #[cfg(unix)]
    File::open(_dir)?.sync_all()?;
    Ok(())
}

// The envelope and payload share a rename, so readers can never pair
// metadata from one generation with bytes from another.
fn write(dir: &Path, path: &Path, data: &[u8], metadata: &[u8]) -> Result<()> {
    if metadata.len() > MAX_METADATA {
        return Err(StorageError::LimitExceeded);
    }
    let mut pending = tempfile::Builder::new()
        .prefix(PENDING)
        .tempfile_in(dir)
        .map_err(io)?;
    pending.write_all(MAGIC).map_err(io)?;
    pending
        .write_all(&(metadata.len() as u32).to_le_bytes())
        .map_err(io)?;
    pending
        .write_all(checksum(metadata, data).as_bytes())
        .map_err(io)?;
    pending.write_all(metadata).map_err(io)?;
    pending.write_all(data).map_err(io)?;
    pending.as_file().sync_all().map_err(io)?;
    pending.persist(path).map_err(io)?;
    sync_dir(dir).map_err(io)
}

fn read(path: &Path, limit: u64) -> Result<Option<(Bytes, Vec<u8>)>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == fs_io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io(err)),
    };
    let len = file.metadata().map_err(io)?.len();
    if len < HEADER_SIZE {
        return Err(StorageError::InvalidData);
    }
    let mut magic = [0; 4];
    let mut meta = [0; 4];
    let mut digest = [0; blake3::OUT_LEN];
    file.read_exact(&mut magic).map_err(io)?;
    file.read_exact(&mut meta).map_err(io)?;
    file.read_exact(&mut digest).map_err(io)?;
    let meta = u32::from_le_bytes(meta) as usize;
    if &magic != MAGIC || meta > MAX_METADATA || HEADER_SIZE + meta as u64 > len {
        return Err(StorageError::InvalidData);
    }
    let body = len - HEADER_SIZE - meta as u64;
    if body > limit.min(MAX_BLOB) {
        return Err(StorageError::LimitExceeded);
    }
    let mut metadata = vec![0; meta];
    file.read_exact(&mut metadata).map_err(io)?;
    let mut data = vec![0; body as usize];
    file.read_exact(&mut data).map_err(io)?;
    if checksum(&metadata, &data).as_bytes() != &digest {
        return Err(StorageError::InvalidData);
    }
    Ok(Some((data.into(), metadata)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_discards_partial_writes_and_rejects_corruption() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let path = dir.join("key");
        write(dir, &path, b"old", b"v1").unwrap();
        let pending = dir.join(format!("{PENDING}partial"));
        fs::write(&pending, b"new").unwrap();
        prepare(dir).unwrap();
        assert!(!pending.exists());
        assert_eq!(
            read(&path, 3).unwrap(),
            Some((Bytes::from_static(b"old"), b"v1".to_vec()))
        );
        let mut bytes = fs::read(&path).unwrap();
        bytes[HEADER_SIZE as usize] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(matches!(read(&path, 3), Err(StorageError::InvalidData)));
        write(dir, &path, b"new", b"v2").unwrap();
        assert_eq!(
            read(&path, 3).unwrap(),
            Some((Bytes::from_static(b"new"), b"v2".to_vec()))
        );
    }
}
