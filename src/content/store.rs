//! Where the bytes live: the application's [`ChunkStore`]. Chunks and file indexes are kept
//! under their BLAKE3 hashes and are checked before they're stored.
use super::{Hash, hex};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

/// One chunk of a file: where it sits and what it hashes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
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
#[non_exhaustive]
pub struct ChunkAt {
    pub root: Hash,
    pub chunk: ChunkRef,
}

impl ChunkRef {
    pub fn new(ordinal: u64, offset: u64, len: u32, hash: Hash) -> Self {
        ChunkRef { ordinal, offset, len, hash }
    }
}

impl ChunkAt {
    pub fn new(root: Hash, chunk: ChunkRef) -> Self {
        ChunkAt { root, chunk }
    }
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

/// Where chunks and index nodes are kept.
///
/// A store that wraps another (a cache, a meter, an `Arc` newtype) must forward
/// [`put_at`](Self::put_at), [`get_at`](Self::get_at) and [`have_map`](Self::have_map) as
/// well as the required methods: the defaults go by hash, so a wrapper that leaves them out
/// silently turns a placed store into a hash-keyed one (and loses its have-map).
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

/// Open file handles for stores that keep files whole: at most `max_open` at once, least
/// recently used closed first, read by position so one handle serves concurrent readers. A
/// handle is re-checked (size, modification time) at most every [`HandleCache::RECHECK`]
/// and reopened if the file changed; callers verify what they read against its hash either way.
pub struct HandleCache {
    max_open: usize,
    inner: Mutex<HandleLru>,
}

#[derive(Default)]
struct HandleLru {
    tick: u64,
    open: HashMap<PathBuf, Handle>,
}

struct Handle {
    file: std::sync::Arc<std::fs::File>,
    used: u64,
    checked: std::time::Instant,
    seen: (u64, Option<std::time::SystemTime>),
}

fn stamp(m: &std::fs::Metadata) -> (u64, Option<std::time::SystemTime>) {
    (m.len(), m.modified().ok())
}

#[cfg(unix)]
fn pread(f: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, offset)
}

#[cfg(windows)]
fn pread(f: &std::fs::File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(f, buf, offset) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn pread(f: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = f;
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(buf)
}

impl HandleCache {
    /// How often a handle in use is checked against its file.
    pub const RECHECK: std::time::Duration = std::time::Duration::from_secs(30);

    pub fn new(max_open: usize) -> Self {
        HandleCache { max_open: max_open.max(1), inner: Mutex::new(HandleLru::default()) }
    }

    pub fn max_open(&self) -> usize {
        self.max_open
    }

    /// How many handles are open.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|l| l.open.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn handle(&self, path: &std::path::Path) -> std::io::Result<std::sync::Arc<std::fs::File>> {
        let mut l = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        l.tick += 1;
        let tick = l.tick;
        if let Some(h) = l.open.get_mut(path) {
            let fresh = h.checked.elapsed() < Self::RECHECK || h.file.metadata().is_ok_and(|m| stamp(&m) == h.seen);
            if fresh {
                h.used = tick;
                h.checked = std::time::Instant::now();
                return Ok(h.file.clone());
            }
            l.open.remove(path);
        }
        let file = std::fs::File::open(path)?;
        let seen = stamp(&file.metadata()?);
        let file = std::sync::Arc::new(file);
        if l.open.len() >= self.max_open
            && let Some(old) = l.open.iter().min_by_key(|(_, h)| h.used).map(|(p, _)| p.clone())
        {
            l.open.remove(&old);
        }
        l.open.insert(path.to_path_buf(), Handle { file: file.clone(), used: tick, checked: std::time::Instant::now(), seen });
        Ok(file)
    }

    /// Fill `buf` from `path` at `offset`.
    pub fn read_at(&self, path: &std::path::Path, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let f = self.handle(path)?;
        pread(&f, buf, offset)
    }

    /// Close `path`'s handle (the file was replaced or removed).
    pub fn invalidate(&self, path: &std::path::Path) {
        if let Ok(mut l) = self.inner.lock() {
            l.open.remove(path);
        }
    }

    /// Close every handle.
    pub fn clear(&self) {
        if let Ok(mut l) = self.inner.lock() {
            l.open.clear();
        }
    }
}
