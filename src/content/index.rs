//! A file's index. Small files (and the leaves of large ones) use the flat `WNCIDX01` form: the
//! file's size and each chunk's length and BLAKE3 hash. Large files use a tree of `WNCIDX02`
//! nodes over full leaves, so no file is too large to index and no node is larger than a chunk.
//! The file's root is the BLAKE3 hash of its top node (the flat index, or the tree's top).
//!
//! The layout is frozen, so the same bytes give the same root for every publisher:
//!
//! - [`IndexFormat::Compat`] (the default) writes the flat index whenever it is at most
//!   [`COMPAT_MAX_INDEX`] bytes ([`COMPAT_MAX_CHUNKS`] chunks), so every root an earlier release
//!   made is unchanged and earlier peers can fetch it; larger files get a tree.
//! - A tree's leaves are flat indexes of [`LEAF_CHUNKS`] consecutive chunks, filled from the
//!   left (only the last may be short). Each interior level groups up to [`FANOUT`] nodes of the
//!   level below, filled from the left, and levels are added until one node is left, with at
//!   least one interior level: the smallest depth that fits.
//! - `WNCIDX02 | size u64 | chunks u64 | depth u8 | n u32 | n × (size u64, chunks u64, hash)`,
//!   all big-endian; `depth` is 1 for a node over leaves.
use super::{ChunkRef, ChunkStore, Hash, hex};
use crate::error::{NetError, Result};
use std::sync::Mutex;

const MAGIC: &[u8; 8] = b"WNCIDX01";
const TREE_MAGIC: &[u8; 8] = b"WNCIDX02";
const TREE_HEAD: usize = 29;
const TREE_ENTRY: usize = 48;

/// Chunks per tree leaf (a leaf is a flat index of 589,848 bytes).
pub const LEAF_CHUNKS: usize = 16_384;
/// Children per interior node (786,461 bytes).
pub const FANOUT: usize = 16_384;
/// The deepest tree accepted (four levels cover far more chunks than any disk holds).
pub const MAX_DEPTH: u8 = 4;
/// Frozen: the largest flat index [`IndexFormat::Compat`] writes, in bytes. Files whose flat
/// index would be larger get a tree. Separate from [`MAX_INDEX`](super::MAX_INDEX), which is
/// what a fetcher accepts.
pub const COMPAT_MAX_INDEX: usize = 67_108_864;
/// Frozen: the most chunks a flat index written by [`IndexFormat::Compat`] holds.
pub const COMPAT_MAX_CHUNKS: u64 = 1_864_134;

/// Which index a file gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum IndexFormat {
    /// Flat up to [`COMPAT_MAX_CHUNKS`] chunks (the roots earlier releases make), a tree past it.
    #[default]
    Compat,
    /// Always a tree (earlier releases can't fetch these roots).
    Tree,
}

/// A stored file: its root, size and chunk count, whatever the index format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileRef {
    pub root: Hash,
    pub size: u64,
    pub chunks: u64,
    /// Whether the index is a tree (earlier releases can't fetch it).
    pub tree: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIndex {
    pub size: u64,
    /// Each chunk's length and BLAKE3 hash, in order.
    pub chunks: Vec<(u32, Hash)>,
}

impl FileIndex {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(24 + self.chunks.len() * 36);
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&self.size.to_be_bytes());
        v.extend_from_slice(&(self.chunks.len() as u64).to_be_bytes());
        for (len, h) in &self.chunks {
            v.extend_from_slice(&len.to_be_bytes());
            v.extend_from_slice(h);
        }
        v
    }

    pub fn decode(b: &[u8]) -> Result<FileIndex> {
        let bad = |m: &str| NetError::invalid("file index", m.to_string());
        if b.len() < 24 || &b[..8] != MAGIC {
            return Err(bad("not an index"));
        }
        let size = u64::from_be_bytes(b[8..16].try_into().unwrap_or_default());
        let n = u64::from_be_bytes(b[16..24].try_into().unwrap_or_default()) as usize;
        if b.len() != 24 + n.checked_mul(36).ok_or_else(|| bad("too many chunks"))? {
            return Err(bad("wrong length"));
        }
        let mut chunks = Vec::with_capacity(n);
        let mut sum = 0u64;
        for c in b[24..].as_chunks::<36>().0 {
            let len = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
            if len == 0 || len as usize > super::MAX_CHUNK_ACCEPTED {
                return Err(bad("bad chunk length"));
            }
            sum += len as u64;
            let mut h = [0u8; 32];
            h.copy_from_slice(&c[4..]);
            chunks.push((len, h));
        }
        if sum != size {
            return Err(bad("chunk lengths do not add up to the size"));
        }
        Ok(FileIndex { size, chunks })
    }

    /// The BLAKE3 hash of the encoded index (the file's root when the index is flat).
    pub fn root(&self) -> Hash {
        *blake3::hash(&self.encode()).as_bytes()
    }

    pub fn root_hex(&self) -> String {
        hex(&self.root())
    }

    /// Each chunk with its ordinal and offset, in order.
    pub fn chunk_refs(&self) -> impl Iterator<Item = ChunkRef> + '_ {
        let mut at = 0u64;
        self.chunks.iter().enumerate().map(move |(i, (len, hash))| {
            let c = ChunkRef { ordinal: i as u64, offset: at, len: *len, hash: *hash };
            at += *len as u64;
            c
        })
    }

    /// The chunks covering `offset..offset + len`: (index, the chunk's offset in the file).
    pub fn covering(&self, offset: u64, len: u64) -> Vec<(usize, u64)> {
        let end = offset.saturating_add(len).min(self.size);
        let mut out = vec![];
        let mut at = 0u64;
        for (i, (l, _)) in self.chunks.iter().enumerate() {
            let next = at + *l as u64;
            if next > offset && at < end {
                out.push((i, at));
            }
            if at >= end {
                break;
            }
            at = next;
        }
        out
    }
}

/// One child of a tree node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Child {
    pub size: u64,
    pub chunks: u64,
    pub hash: Hash,
}

/// An interior tree node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeNode {
    pub size: u64,
    pub chunks: u64,
    pub depth: u8,
    pub children: Vec<Child>,
}

impl TreeNode {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(TREE_HEAD + self.children.len() * TREE_ENTRY);
        v.extend_from_slice(TREE_MAGIC);
        v.extend_from_slice(&self.size.to_be_bytes());
        v.extend_from_slice(&self.chunks.to_be_bytes());
        v.push(self.depth);
        v.extend_from_slice(&(self.children.len() as u32).to_be_bytes());
        for c in &self.children {
            v.extend_from_slice(&c.size.to_be_bytes());
            v.extend_from_slice(&c.chunks.to_be_bytes());
            v.extend_from_slice(&c.hash);
        }
        v
    }

    pub fn decode(b: &[u8]) -> Result<TreeNode> {
        let bad = |m: &str| NetError::invalid("index node", m.to_string());
        if b.len() < TREE_HEAD || &b[..8] != TREE_MAGIC {
            return Err(bad("not an index node"));
        }
        let u = |r: std::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().unwrap_or_default());
        let (size, chunks, depth) = (u(8..16), u(16..24), b[24]);
        let n = u32::from_be_bytes(b[25..29].try_into().unwrap_or_default()) as usize;
        if depth == 0 || depth > MAX_DEPTH {
            return Err(bad("bad depth"));
        }
        if n > FANOUT || b.len() != TREE_HEAD + n * TREE_ENTRY {
            return Err(bad("wrong length"));
        }
        let mut children = Vec::with_capacity(n);
        let (mut s, mut c) = (0u64, 0u64);
        for e in b[TREE_HEAD..].as_chunks::<TREE_ENTRY>().0 {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&e[16..]);
            let ch = Child {
                size: u64::from_be_bytes(e[..8].try_into().unwrap_or_default()),
                chunks: u64::from_be_bytes(e[8..16].try_into().unwrap_or_default()),
                hash,
            };
            if ch.chunks == 0 {
                return Err(bad("an empty child"));
            }
            s = s.checked_add(ch.size).ok_or_else(|| bad("sizes overflow"))?;
            c = c.checked_add(ch.chunks).ok_or_else(|| bad("chunk counts overflow"))?;
            children.push(ch);
        }
        if s != size || c != chunks {
            return Err(bad("children do not add up"));
        }
        Ok(TreeNode { size, chunks, depth, children })
    }
}

/// Whether [`IndexFormat::Compat`] writes a flat index for this many chunks.
pub fn compat_is_flat(chunks: u64) -> bool {
    chunks <= COMPAT_MAX_CHUNKS
}

/// Builds a file's index from its chunks as they come, storing index nodes as it goes.
pub(crate) struct Builder<'a> {
    store: &'a dyn ChunkStore,
    leaf: usize,
    fanout: usize,
    /// Chunks not yet in a leaf (all of them while the index may still be flat).
    pending: Vec<(u32, Hash)>,
    pending_size: u64,
    /// Finished leaves.
    leaves: Vec<Child>,
    tree: bool,
    size: u64,
    chunks: u64,
}

impl<'a> Builder<'a> {
    pub fn new(store: &'a dyn ChunkStore, format: IndexFormat) -> Self {
        Self::with_shape(store, format, LEAF_CHUNKS, FANOUT)
    }

    /// Other leaf and fanout sizes (tests of deep trees only; roots differ from real ones).
    pub fn with_shape(store: &'a dyn ChunkStore, format: IndexFormat, leaf: usize, fanout: usize) -> Self {
        Builder { store, leaf, fanout, pending: vec![], pending_size: 0, leaves: vec![], tree: format == IndexFormat::Tree, size: 0, chunks: 0 }
    }

    pub fn push(&mut self, len: u32, hash: Hash) -> Result<()> {
        self.pending.push((len, hash));
        self.pending_size += len as u64;
        self.size += len as u64;
        self.chunks += 1;
        if !self.tree && !compat_is_flat(self.chunks) {
            self.tree = true;
        }
        if self.tree {
            while self.pending.len() >= self.leaf {
                self.flush_leaf(self.leaf)?;
            }
        }
        Ok(())
    }

    fn flush_leaf(&mut self, n: usize) -> Result<()> {
        let rest = self.pending.split_off(n);
        let chunks = std::mem::replace(&mut self.pending, rest);
        let size: u64 = chunks.iter().map(|c| c.0 as u64).sum();
        self.pending_size -= size;
        let leaf = FileIndex { size, chunks };
        let bytes = leaf.encode();
        let hash = *blake3::hash(&bytes).as_bytes();
        self.store.put(&hash, &bytes).map_err(NetError::net)?;
        self.leaves.push(Child { size, chunks: leaf.chunks.len() as u64, hash });
        Ok(())
    }

    pub fn finish(mut self) -> Result<FileRef> {
        if !self.tree {
            let idx = FileIndex { size: self.size, chunks: std::mem::take(&mut self.pending) };
            let bytes = idx.encode();
            let root = *blake3::hash(&bytes).as_bytes();
            self.store.put(&root, &bytes).map_err(NetError::net)?;
            return Ok(FileRef { root, size: self.size, chunks: self.chunks, tree: false });
        }
        if !self.pending.is_empty() {
            self.flush_leaf(self.pending.len())?;
        }
        let mut level = std::mem::take(&mut self.leaves);
        let mut depth = 0u8;
        loop {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(NetError::invalid("file index", "too many chunks for a tree"));
            }
            let mut up = vec![];
            let groups: Vec<&[Child]> = if level.is_empty() { vec![&[][..]] } else { level.chunks(self.fanout).collect() };
            for g in groups {
                let node = TreeNode { size: g.iter().map(|c| c.size).sum(), chunks: g.iter().map(|c| c.chunks).sum(), depth, children: g.to_vec() };
                let bytes = node.encode();
                let hash = *blake3::hash(&bytes).as_bytes();
                self.store.put(&hash, &bytes).map_err(NetError::net)?;
                up.push(Child { size: node.size, chunks: node.chunks, hash });
            }
            if up.len() == 1 {
                return Ok(FileRef { root: up[0].hash, size: self.size, chunks: self.chunks, tree: true });
            }
            level = up;
        }
    }
}

/// A node of a file's index, as stored.
enum Node {
    Leaf(FileIndex),
    Tree(TreeNode),
}

fn load(store: &dyn ChunkStore, h: &Hash) -> Result<Node> {
    let b = store.get(h).ok_or_else(|| NetError::invalid("content", format!("index node {} is not here", hex(h))))?;
    if *blake3::hash(&b).as_bytes() != *h {
        return Err(NetError::invalid("content", format!("index node {} does not match its hash", hex(h))));
    }
    if b.starts_with(TREE_MAGIC) { Ok(Node::Tree(TreeNode::decode(&b)?)) } else { Ok(Node::Leaf(FileIndex::decode(&b)?)) }
}

/// A leaf in use: its first ordinal and offset, and each chunk's offset.
struct Leaf {
    first: u64,
    offset: u64,
    index: FileIndex,
    offsets: Vec<u64>,
}

impl Leaf {
    fn new(first: u64, offset: u64, index: FileIndex) -> Leaf {
        let mut at = offset;
        let offsets = index
            .chunks
            .iter()
            .map(|(l, _)| {
                let o = at;
                at += *l as u64;
                o
            })
            .collect();
        Leaf { first, offset, index, offsets }
    }

    fn get(&self, ordinal: u64) -> Option<ChunkRef> {
        let i = ordinal.checked_sub(self.first)? as usize;
        let (len, hash) = *self.index.chunks.get(i)?;
        Some(ChunkRef { ordinal, offset: self.offsets[i], len, hash })
    }

    fn holds_offset(&self, off: u64) -> bool {
        off >= self.offset && off < self.offset + self.index.size
    }
}

/// Reads a file's index (flat or tree) from a store, a leaf at a time. Every node is checked
/// against its hash and its parent's entry as it is read.
pub struct IndexReader<'a> {
    store: &'a dyn ChunkStore,
    file: FileRef,
    top: TopNode,
    leaf: Mutex<Option<std::sync::Arc<Leaf>>>,
}

enum TopNode {
    Flat(std::sync::Arc<Leaf>),
    Tree(TreeNode),
}

impl<'a> IndexReader<'a> {
    /// The index of `root` (its top node must be in the store).
    pub fn open(store: &'a dyn ChunkStore, root: &Hash) -> Result<Self> {
        let (file, top) = match load(store, root)? {
            Node::Leaf(i) => (
                FileRef { root: *root, size: i.size, chunks: i.chunks.len() as u64, tree: false },
                TopNode::Flat(std::sync::Arc::new(Leaf::new(0, 0, i))),
            ),
            Node::Tree(t) => (FileRef { root: *root, size: t.size, chunks: t.chunks, tree: true }, TopNode::Tree(t)),
        };
        Ok(IndexReader { store, file, top, leaf: Mutex::new(None) })
    }

    pub fn file(&self) -> FileRef {
        self.file
    }

    /// The leaf holding `ordinal` (by chunk count) or byte `off` (by size).
    fn leaf_for(&self, by: impl Fn(&Child, u64, u64) -> bool) -> Result<std::sync::Arc<Leaf>> {
        let t = match &self.top {
            TopNode::Flat(l) => return Ok(l.clone()),
            TopNode::Tree(t) => t,
        };
        let bad = || NetError::invalid("content", "index nodes disagree");
        let (mut node, mut first, mut offset) = (t.clone(), 0u64, 0u64);
        loop {
            let mut pick = None;
            let (mut f, mut o) = (first, offset);
            for c in &node.children {
                if by(c, f, o) {
                    pick = Some((*c, f, o));
                    break;
                }
                f += c.chunks;
                o += c.size;
            }
            let Some((c, f, o)) = pick else { return Err(NetError::invalid("content", "past the end of the file")) };
            match load(self.store, &c.hash)? {
                Node::Leaf(i) if node.depth == 1 => {
                    if i.size != c.size || i.chunks.len() as u64 != c.chunks {
                        return Err(bad());
                    }
                    let leaf = std::sync::Arc::new(Leaf::new(f, o, i));
                    *self.leaf.lock().unwrap_or_else(|e| e.into_inner()) = Some(leaf.clone());
                    return Ok(leaf);
                }
                Node::Tree(n) if node.depth > 1 && n.depth == node.depth - 1 && n.size == c.size && n.chunks == c.chunks => {
                    (node, first, offset) = (n, f, o);
                }
                _ => return Err(bad()),
            }
        }
    }

    fn cached(&self) -> Option<std::sync::Arc<Leaf>> {
        match &self.top {
            TopNode::Flat(l) => Some(l.clone()),
            TopNode::Tree(_) => self.leaf.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    /// Chunk `ordinal` of the file.
    pub fn chunk(&self, ordinal: u64) -> Result<ChunkRef> {
        if ordinal >= self.file.chunks {
            return Err(NetError::invalid("content", "past the end of the file"));
        }
        if let Some(c) = self.cached().and_then(|l| l.get(ordinal)) {
            return Ok(c);
        }
        let leaf = self.leaf_for(|c, f, _| ordinal < f + c.chunks)?;
        leaf.get(ordinal).ok_or_else(|| NetError::invalid("content", "index nodes disagree"))
    }

    /// Every chunk, in order.
    pub fn chunks(&self) -> impl Iterator<Item = Result<ChunkRef>> + '_ {
        (0..self.file.chunks).map(move |i| self.chunk(i))
    }

    /// The chunks covering `range` (bytes), in order.
    pub fn covering(&self, range: std::ops::Range<u64>) -> Result<Vec<ChunkRef>> {
        let end = range.end.min(self.file.size);
        let mut out = vec![];
        if range.start >= end {
            return Ok(out);
        }
        let leaf = match self.cached().filter(|l| l.holds_offset(range.start)) {
            Some(l) => l,
            None => self.leaf_for(|c, _, o| range.start < o + c.size)?,
        };
        let i = leaf.offsets.partition_point(|o| *o <= range.start).saturating_sub(1);
        let mut ord = leaf.first + i as u64;
        while ord < self.file.chunks {
            let c = self.chunk(ord)?;
            if c.offset >= end {
                break;
            }
            out.push(c);
            ord += 1;
        }
        Ok(out)
    }

    /// Index nodes (interior and leaves) not yet in the store. A missing interior node's
    /// children aren't known, so a fetcher asks again after getting it.
    pub fn missing_nodes(&self) -> Result<Vec<Hash>> {
        self.missing_nodes_in(0..u64::MAX)
    }

    /// Index nodes not yet in the store that a read of `range` (bytes) needs: only the
    /// paths down to the leaves covering it, so a range read never needs the whole index.
    pub fn missing_nodes_in(&self, range: std::ops::Range<u64>) -> Result<Vec<Hash>> {
        let TopNode::Tree(t) = &self.top else { return Ok(vec![]) };
        let mut out = vec![];
        if range.start >= range.end {
            return Ok(out);
        }
        let mut stack = vec![(t.clone(), 0u64)];
        while let Some((n, mut o)) = stack.pop() {
            for c in &n.children {
                let overlaps = o < range.end && o.saturating_add(c.size) > range.start;
                let at = o;
                o += c.size;
                if !overlaps {
                    continue;
                }
                if !self.store.has(&c.hash) {
                    out.push(c.hash);
                } else if n.depth > 1 {
                    match load(self.store, &c.hash)? {
                        Node::Tree(t) if t.depth == n.depth - 1 => stack.push((t, at)),
                        _ => return Err(NetError::invalid("content", "index nodes disagree")),
                    }
                }
            }
        }
        Ok(out)
    }

    /// Every index node of the file that is in the store, top first (to serve or copy them).
    pub fn nodes(&self) -> Result<Vec<Hash>> {
        let mut out = vec![self.file.root];
        let TopNode::Tree(t) = &self.top else { return Ok(out) };
        let mut level = vec![t.clone()];
        while !level.is_empty() {
            let mut next = vec![];
            for n in level {
                for c in &n.children {
                    if self.store.has(&c.hash) {
                        out.push(c.hash);
                        if n.depth > 1
                            && let Node::Tree(t) = load(self.store, &c.hash)?
                        {
                            next.push(t);
                        }
                    }
                }
            }
            level = next;
        }
        Ok(out)
    }
}
