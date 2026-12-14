//! Adding files: chunking, storing the chunks (or not), building the index.
use super::index::Builder;
use super::{ChunkStore, FileRef, IndexFormat, chunk};
use crate::error::{NetError, Result};
use sha2::Digest;
use std::io::Read;

/// How [`add_reader_with`] adds a file.
/// Sees every byte of a file once, in order, as it is added.
pub type ByteObserver<'a> = &'a mut (dyn FnMut(&[u8]) + Send);

#[non_exhaustive]
pub struct AddOptions<'a> {
    pub format: IndexFormat,
    /// Keep the chunks in the store (`false`: only the index, for a file the application keeps
    /// elsewhere or a store that reads the file in place).
    pub store_chunks: bool,
    /// Also hash the bytes with SHA-256 ([`AddReport::sha256`]).
    pub sha256: bool,
    /// Sees every byte of the file, in order, as it is read.
    pub observer: Option<ByteObserver<'a>>,
}

impl Default for AddOptions<'_> {
    fn default() -> Self {
        AddOptions { format: IndexFormat::Compat, store_chunks: true, sha256: false, observer: None }
    }
}

impl<'a> AddOptions<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn format(mut self, f: IndexFormat) -> Self {
        self.format = f;
        self
    }

    pub fn store_chunks(mut self, on: bool) -> Self {
        self.store_chunks = on;
        self
    }

    pub fn sha256(mut self, on: bool) -> Self {
        self.sha256 = on;
        self
    }

    pub fn observer(mut self, f: &'a mut (dyn FnMut(&[u8]) + Send)) -> Self {
        self.observer = Some(f);
        self
    }
}

impl std::fmt::Debug for AddOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddOptions")
            .field("format", &self.format)
            .field("store_chunks", &self.store_chunks)
            .field("sha256", &self.sha256)
            .field("observer", &self.observer.is_some())
            .finish()
    }
}

/// What [`add_reader_with`] made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AddReport {
    pub file: FileRef,
    /// The file's SHA-256, if asked for.
    pub sha256: Option<[u8; 32]>,
}

/// Chunk `r` into `store` as `opts` say; the index nodes are stored either way.
pub fn add_reader_with<R: Read>(store: &dyn ChunkStore, r: R, mut opts: AddOptions<'_>) -> Result<AddReport> {
    let mut b = Builder::new(store, opts.format);
    let mut sha = opts.sha256.then(sha2::Sha256::new);
    let mut err = None;
    chunk::chunks(r, |c| {
        if let Some(f) = opts.observer.as_mut() {
            f(c);
        }
        if let Some(s) = sha.as_mut() {
            s.update(c);
        }
        let h = *blake3::hash(c).as_bytes();
        if opts.store_chunks && !store.has(&h) {
            store.put(&h, c)?;
        }
        if let Err(e) = b.push(c.len() as u32, h) {
            err = Some(e);
            return Err(std::io::Error::other("index"));
        }
        Ok(())
    })
    .map_err(|e| err.take().unwrap_or_else(|| NetError::net(e)))?;
    Ok(AddReport { file: b.finish()?, sha256: sha.map(|s| s.finalize().into()) })
}

/// Chunk `r` into `store` ([`IndexFormat::Compat`]); returns the file (its index is stored
/// under its root).
pub fn add_reader<R: Read>(store: &dyn ChunkStore, r: R) -> Result<FileRef> {
    Ok(add_reader_with(store, r, AddOptions::default())?.file)
}

pub fn add_bytes(store: &dyn ChunkStore, b: &[u8]) -> Result<FileRef> {
    add_reader(store, b)
}
