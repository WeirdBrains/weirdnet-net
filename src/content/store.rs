//! Where the bytes live: the application's [`ChunkStore`]. Chunks and file indexes are kept
//! under their BLAKE3 hashes and are checked before they're stored.
use super::{Hash, hex};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

/// One chunk of a file: where it sits and what it hashes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkRef {
    /// Its position among the file's chunks (0 first).
    pub ordinal: u64,
    /// Its first byte's offset in the file.
    pub offset: u64,
    pub len: u32,
    pub hash: Hash,
}

/// A chunk of a known file: the file's root and the chunk's place in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkAt {
    pub root: Hash,
    pub chunk: ChunkRef,
}

/// Which of a file's chunks a store has, one bit per chunk ordinal.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HaveMap {
    chunks: u64,
    bits: Vec<u8>,
}

impl HaveMap {
    /// A map of `chunks` chunks, none of them here.
    pub fn new(chunks: u64) -> Self {
        HaveMap { chunks, bits: vec![0; chunks.div_ceil(8) as usize] }
    }

    /// A map from [`as_bytes`](Self::as_bytes) (bits past `chunks` are ignored); `None` if
    /// `bytes` is too short.
    pub fn from_bytes(chunks: u64, bytes: &[u8]) -> Option<Self> {
        let n = chunks.div_ceil(8) as usize;
        if bytes.len() < n {
            return None;
        }
        let mut m = HaveMap { chunks, bits: bytes[..n].to_vec() };
        if !chunks.is_multiple_of(8)
            && let Some(last) = m.bits.last_mut()
        {
            *last &= (1u8 << (chunks % 8)) - 1;
        }
        Some(m)
    }

    /// The bits, chunk 0 in the lowest bit of the first byte.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// How many chunks the file has.
    pub fn len(&self) -> u64 {
        self.chunks
    }

    pub fn is_empty(&self) -> bool {
        self.chunks == 0
    }

    pub fn has(&self, ordinal: u64) -> bool {
        ordinal < self.chunks && self.bits[(ordinal / 8) as usize] & (1 << (ordinal % 8)) != 0
    }

    /// Mark a chunk here (`true`) or not; ordinals past the end are ignored.
    pub fn set(&mut self, ordinal: u64, here: bool) {
        if ordinal >= self.chunks {
            return;
        }
        let (byte, bit) = ((ordinal / 8) as usize, 1u8 << (ordinal % 8));
        if here {
            self.bits[byte] |= bit;
        } else {
            self.bits[byte] &= !bit;
        }
    }

    /// How many chunks are here.
    pub fn count(&self) -> u64 {
        self.bits.iter().map(|b| b.count_ones() as u64).sum()
    }

    /// Whether every chunk is here.
    pub fn is_complete(&self) -> bool {
        self.count() == self.chunks
    }
}

pub trait ChunkStore: Send + Sync + 'static {
    fn get(&self, h: &Hash) -> Option<Vec<u8>>;
    /// Keep `bytes` under `h` (the caller has checked `h` is their hash).
    fn put(&self, h: &Hash, bytes: &[u8]) -> std::io::Result<()>;
    fn has(&self, h: &Hash) -> bool {
        self.get(h).is_some()
    }
    /// A chunk of a known file, by its place in the file. Stores that keep files whole can
    /// read it from there; the default looks the hash up with [`get`](Self::get).
    fn get_at(&self, at: &ChunkAt) -> Option<Vec<u8>> {
        self.get(&at.chunk.hash)
    }
    /// Keep a chunk of a known file (checked against its hash, like [`put`](Self::put)).
    /// Fetches call this for the chunks they get; the default is [`put`](Self::put).
    fn put_at(&self, at: &ChunkAt, bytes: &[u8]) -> std::io::Result<()> {
        self.put(&at.chunk.hash, bytes)
    }
    /// Which chunks of the file `root` are here, if the store tracks that; `None` (the
    /// default) means "ask chunk by chunk" with [`has`](Self::has).
    fn have_map(&self, root: &Hash) -> Option<HaveMap> {
        let _ = root;
        None
    }
}

/// Chunks in memory.
#[derive(Default)]
pub struct MemoryStore(Mutex<HashMap<Hash, Vec<u8>>>);

impl MemoryStore {
    pub fn len(&self) -> usize {
        self.0.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ChunkStore for MemoryStore {
    fn get(&self, h: &Hash) -> Option<Vec<u8>> {
        self.0.lock().ok()?.get(h).cloned()
    }
    fn put(&self, h: &Hash, bytes: &[u8]) -> std::io::Result<()> {
        if let Ok(mut m) = self.0.lock() {
            m.entry(*h).or_insert_with(|| bytes.to_vec());
        }
        Ok(())
    }
    fn has(&self, h: &Hash) -> bool {
        self.0.lock().map(|m| m.contains_key(h)).unwrap_or(false)
    }
}

/// Chunks as files under a directory (`ab/abcdef…`), written to a temporary name and renamed,
/// so a crash leaves no half chunk.
pub struct DirStore(PathBuf);

impl DirStore {
    pub fn new(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let d = dir.into();
        std::fs::create_dir_all(&d)?;
        Ok(DirStore(d))
    }

    fn path(&self, h: &Hash) -> PathBuf {
        let x = hex(h);
        self.0.join(&x[..2]).join(x)
    }
}

impl ChunkStore for DirStore {
    fn get(&self, h: &Hash) -> Option<Vec<u8>> {
        std::fs::read(self.path(h)).ok()
    }
    fn put(&self, h: &Hash, bytes: &[u8]) -> std::io::Result<()> {
        let p = self.path(h);
        if p.exists() {
            return Ok(());
        }
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = p.with_extension(format!("tmp{}", std::process::id()));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(tmp, p)
    }
    fn has(&self, h: &Hash) -> bool {
        self.path(h).exists()
    }
}
