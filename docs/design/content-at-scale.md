# Content at scale: design

Draft, 2026-12-14. Branch `design/content-at-scale`. This is a design for the next
breaking release of the [content module](../../src/content/mod.rs) (expected 0.9.0), plus the
additive steps that can ship before it. It covers model and dataset files of one gigabyte to
many terabytes. The measurements behind it come from the
[`content_bench` example](../../examples/content_bench.rs) on this branch.

## Contents

1. [What was measured](#1-what-was-measured)
2. [No per-file ceiling: a hierarchical index](#2-no-per-file-ceiling-a-hierarchical-index)
3. [Protocol 2: pipelined, root-scoped requests](#3-protocol-2-pipelined-root-scoped-requests)
4. [A file-backed chunk store](#4-a-file-backed-chunk-store)
5. [Scheduling](#5-scheduling)
6. [Bandwidth caps](#6-bandwidth-caps)
7. [Have-maps and partial seeds](#7-have-maps-and-partial-seeds)
8. [Providers at scale](#8-providers-at-scale)
9. [Paths: direct first, bulk relays only](#9-paths-direct-first-bulk-relays-only)
10. [Access: the serve policy, memberships and sealed resources](#10-access-the-serve-policy-memberships-and-sealed-resources)
11. [Multi-signer manifests](#11-multi-signer-manifests)
12. [Async fetch, ranges and progress](#12-async-fetch-ranges-and-progress)
13. [Chunking speed](#13-chunking-speed)
14. [Relay external addresses](#14-relay-external-addresses)
15. [Requests mapped to this design](#15-requests-mapped-to-this-design)
16. [API changes and what breaks](#16-api-changes-and-what-breaks)
17. [Dependents](#17-dependents)
18. [Implementation order](#18-implementation-order)
19. [Downstream API review: what 0.9.0 ships](#19-downstream-api-review-2026-12-14-what-090-ships)

## 1. What was measured

Synthetic random files, weirdnet-net 0.8.3, release build, one Linux desktop, loopback TCP,
store on one local disk, runs at low CPU and I/O priority. Every number comes from
`content_bench`, which prints user and system CPU and peak resident memory with each run.

**Index and the per-file ceiling**

| File | Chunks | Average chunk | Index bytes | Share of `MAX_INDEX` |
|---|---|---|---|---|
| 1 GiB | 13,371 | 80,303 B | 481,380 | 0.7% |
| 10 GiB | 134,792 | 79,659 B | 4,852,536 | 7.2% |
| 150 GiB | 2,023,192 | 79,607 B | 72,834,936 | 108.5% |

The 150 GiB file crosses the 64 MiB index limit at byte 148,426,026,563 (138.2 GiB), as the
arithmetic in section 2 predicts. `add_reader` writes it without complaint, so the root
gets published. A fetch of that root then fails in 0.08 s with "no source has <root>":
the fetcher refuses the 72.8 MB index as "chunk too large", and that shows up as every
source missing it.

**Chunking and hashing** (one core): content-defined chunking 354 to 366 MiB/s,
chunking plus BLAKE3 322 to 341 MiB/s (BLAKE3 is about 0.22 s of CPU per GiB, so the
rolling checksum is the cost; see section 13). Reading the 10 GiB file cold from disk:
392 MiB/s.

**`DirStore`**

| File | Files written | Disk overhead | `add_reader` | Read back | Peak RSS |
|---|---|---|---|---|---|
| 1 GiB | 13,372 | 2.5% | 79.3 MiB/s | 2,806 MiB/s (page cache) | 14 MiB |
| 10 GiB | 134,793 | 2.5% | 23.2 MiB/s (441 s) | 15.2 MiB/s cold (671 s) | 17 MiB |

One file per chunk is fine for a gigabyte and falls apart at ten: writes drop to a
third, and a cold read is seek-bound, 25 times slower than reading the same bytes as
one file.

**Fetch throughput** (MiB/s; "no store" keeps only the index, so it measures the
protocol and the fetcher)

| File, destination | 1 source | 2 sources | 3 sources |
|---|---|---|---|
| 1 GiB, `DirStore` | 49.4 | 86.2 | 67.2 |
| 1 GiB, no store | 646 | 1,097 | 1,391 |
| 10 GiB, `DirStore` | 11.7 (872 s) | | |
| 10 GiB, no store (sources' stores warm) | 575 | 1,020 | 1,326 |
| 10 GiB, no store (first run, sources' stores cold) | 135 | | |

- CPU: the fetcher spends about 1.6 to 1.8 s per GiB (10 GiB, 3 sources: 12.3 s user,
  2.7 s system over 7.7 s), so over loopback it is CPU-bound only above about 600 MiB/s
  per core. Into `DirStore` the time is I/O: one file created and written per
  80 KB chunk, then the same seek pattern on read. A serving process spent about
  68 s of CPU (half system) sending 10 GiB three times over.
- Memory: fetcher peak RSS 21 to 31 MiB at 1 GiB and 105 to 119 MiB at 10 GiB (62 MiB
  into `DirStore`), growing with the chunk list; sources 23 to 40 MiB.
- On a real link the batch-of-16, stop-and-wait fetcher moves about 1.27 MB per round
  trip and source, about 25 MiB/s per source at 50 ms (section 3).
- Resume: a 1 GiB fetch killed after 3 s had 4,726 chunks stored; the rerun fetched only
  the other 8,645 and the file hashed the same.

**Providers**: 1,100 `provide` calls on 0.8.3: the 1,025th failed ("the store cannot
contain any more provider records"). Fixed in 0.8.4 (section 8).

**Relay reservations**: a relay listening on loopback only, with no external address,
granted 0 reservations; given an external address, it granted one (section 14).

## 2. No per-file ceiling: a hierarchical index

Today a file's index (`WNCIDX01`) is one blob: a 24-byte header and 36 bytes per chunk.
The root is the BLAKE3 hash of that blob, and a fetcher accepts it only up to
`MAX_INDEX` (64 MiB), which is 1,864,134 chunks. At the measured average chunk of
79,659 bytes that is about 138 GiB per file. Nothing stops `add_reader` from writing a
bigger index, so a node can publish a root that no peer can fetch (section 1). The whole
chunk list is also held in memory while adding and fetching, and nothing can be fetched or
checked until the whole index has arrived.

### Format

A new index node type, `WNCIDX02`, lists child nodes instead of chunks:

```text
WNCIDX02 | size u64 | chunks u64 | depth u8 | n u32 | n × (size u64, chunks u64, hash [32])
```

- A leaf is today's `WNCIDX01` index of a contiguous run of chunks. Leaves hold at most
  `LEAF_CHUNKS` = 16,384 chunks (589,848 bytes).
- An interior node holds at most `FANOUT` = 16,384 children (786,461 bytes). `depth`
  is 1 above leaves; children of a depth-d node are all at depth d − 1.
- Every node fits under `MAX_CHUNK_ACCEPTED` (1 MiB), so nodes travel, are stored and
  are hash-checked exactly like chunks. A server needs no change to serve them.
- Two levels cover 268 million chunks (about 20 TiB at today's chunk size); three levels
  cover 4.4 × 10¹² chunks. `MAX_DEPTH` = 4 is accepted, so there is no practical per-file
  limit.
- The file's root is the BLAKE3 hash of the top node, as today.
- Checks: each node's hash; each child's `size` and `chunks` add up to the parent's
  entry; depths agree; leaf chunk lengths add up to the leaf size (today's check). A bad node
  fails only its subtree.

### Which format a file gets

`IndexFormat::Compat` (the default) writes a `WNCIDX01` index for files of at most
`COMPAT_MAX_CHUNKS` = 1,864,134 chunks, so every file 0.8 can handle keeps the root it has
today and a 0.8 peer can fetch it. Only larger files get a tree. The cutoff is a frozen
constant of its own, `COMPAT_MAX_INDEX` = 67,108,864 bytes (24 + 36 × 1,864,134 ≤ 2²⁶), not
`MAX_INDEX`, so the roots Compat produces never change if the accepted index size changes.
`IndexFormat::Tree` always writes a tree (useful for range reads and streaming on big files
that old peers don't need).

The tree layout is frozen, because it decides roots: chunks fill leaves of `LEAF_CHUNKS` from
the left (only the last leaf may be short), leaves group into nodes of `FANOUT` from the left
(only the last node of each level may be short), and the tree has the smallest depth that
fits, with at least one interior level (an empty Tree file is a depth-1 node with no
children). Test vectors pin the roots for small shapes and for the real constants.

### Wire compatibility

- Same protocol id for chunks and nodes; a 0.8 server serves tree nodes as opaque blobs.
- A 0.8 fetcher given a tree root fetches the top node (under 1 MiB), fails
  `FileIndex::decode` ("not an index") and stops with an error. Nothing is stored wrongly.
- Manifest entries keep `root` and `size`; the magic tells the formats apart, so no
  manifest change is needed.

### Fetching a tree

The top node arrives first, then children breadth-first. The scheduler (section 5) starts
fetching chunks of the first leaf while later leaves are still arriving, so the index is no
longer a serial step in front of the data. A range fetch needs only the nodes on its path
(depth + 1 nodes). Memory is bounded by the leaves in use, not the file size.

### API

```rust
pub const LEAF_CHUNKS: usize = 16_384;
pub const FANOUT: usize = 16_384;
pub const MAX_DEPTH: u8 = 4;
pub const COMPAT_MAX_INDEX: usize = 67_108_864;
pub const COMPAT_MAX_CHUNKS: u64 = 1_864_134;
pub fn compat_is_flat(chunks: u64) -> bool;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IndexFormat { #[default] Compat, Tree }

/// A stored file: its root, size and chunk count, whatever the index format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRef { pub root: Hash, pub size: u64, pub chunks: u64, pub tree: bool }

#[non_exhaustive]
pub struct AddOptions<'a> {
    pub format: IndexFormat,
    pub store_chunks: bool,          // default true; false = index only (files kept in place)
    pub sha256: bool,                // also hash the whole file with SHA-256
    pub observer: Option<&'a mut (dyn FnMut(&[u8]) + Send)>, // sees every byte once
}
pub struct AddReport { pub file: FileRef, pub sha256: Option<[u8; 32]> }
pub fn add_reader_with<R: Read>(store: &dyn ChunkStore, r: R, opts: AddOptions<'_>) -> Result<AddReport>;

/// Reads a file's index (flat or tree) from a store, a leaf at a time.
pub struct IndexReader<'a> { /* store, top node, leaf cache */ }
impl<'a> IndexReader<'a> {
    pub fn open(store: &'a dyn ChunkStore, root: &Hash) -> Result<Self>;
    pub fn file(&self) -> FileRef;
    pub fn chunk(&self, ordinal: u64) -> Result<ChunkRef>;
    pub fn chunks(&self) -> impl Iterator<Item = Result<ChunkRef>> + '_;
    pub fn covering(&self, range: std::ops::Range<u64>) -> Result<Vec<ChunkRef>>;
    /// Index nodes below the top not yet in the store (all, or those a range needs).
    pub fn missing_nodes(&self) -> Result<Vec<Hash>>;
    pub fn missing_nodes_in(&self, range: std::ops::Range<u64>) -> Result<Vec<Hash>>;
    pub fn nodes(&self) -> Result<Vec<Hash>>;
}
```

`FileIndex` stays as the leaf (and small-file) type. `add_reader`, `index`,
`complete`, `write_to` and `read_range` work on roots through `FileRef` and
`IndexReader` (section 16).

## 3. Protocol 2: pipelined, root-scoped requests

Today a fetcher sends a batch of 16 hashes, waits for all 16 answers, then sends the next
batch, on one stream per source. That caps one source at 16 chunks per round trip: about
1.2 MiB per RTT, so roughly 25 MiB/s at 50 ms and 6 MiB/s at 200 ms, however fast the link.
On loopback one source reached about 640 MiB/s with the store left out (section 1), so the
protocol itself is not the limit there; the round trip is on real links.

`/weirdnet/content/2` keeps `/weirdnet/content/1` alongside it (a node serves both; a
fetcher tries 2, then falls back to 1). Frames are length-prefixed CBOR (cbor4ii is already a
dependency):

| Frame | Direction | Meaning |
|---|---|---|
| `Hello { memberships, want_sealed }` | fetcher → server | Once per stream; credentials for the serve policy (section 10) |
| `Want { id, root, first, count }` | fetcher → server | Chunks `first..first+count` of `root` (ordinals); several may be outstanding |
| `WantNode { id, root, hash }` | fetcher → server | One index node of `root` |
| `WantHash { id, hash }` | fetcher → server | By hash alone (what protocol 1 does) |
| `Have { id, root }` / `HaveSubscribe { root }` | fetcher → server | Have-map (section 7) |
| `Cancel { id }` | fetcher → server | Drop what is still queued for `id` |
| `Chunk { id, ordinal, bytes }` | server → fetcher | One chunk; the fetcher checks its hash against the index |
| `Missing { id, ordinal }` / `Denied { id }` | server → fetcher | Not here / not allowed |
| `HaveMap { root, map }` / `HaveDelta { root, ranges }` | server → fetcher | Section 7 |

- The fetcher keeps a byte window outstanding per stream (start 4 MiB, grow toward rate ×
  RTT, cap 32 MiB), so a stream is never idle waiting on a round trip.
- Requests name the root, so the server finds a chunk from the root's index (ordinal →
  offset) without a global hash table, and the serve policy decides once per root (section 10).
- Chunks still arrive hash-checked against the index; a peer that sends a bad chunk is
  dropped for that root.

## 4. A file-backed chunk store

`DirStore` keeps one file per chunk. For 10 GiB that was 134,793 files, written at
23 MiB/s and read back cold at 15 MiB/s, and a 70 GB model would be about 880,000 files
(section 1). The bytes are also stored twice when a user keeps the model as a normal file.

### Layout

```text
STORE/
  files.log            append-only records: root → (path, size, mtime, file id, have-bitmap, state)
  packs/NNNNNN.pack    small blobs: index nodes and chunks of small files
  packs/NNNNNN.idx     sorted (hash, offset, len) for its pack
  partial/<root>.part  files being fetched (unless the app gave a target path)
```

- **Large files stay normal files.** A chunk of a large file is found as (file, offset,
  length) from the file's index: the offset of ordinal i is a prefix sum over the leaf that
  holds it, cached per leaf. No per-chunk table is kept.
- **Packfiles** take index nodes and every chunk of files under `pack_below` (default
  4 MiB), appended to the current pack with a sorted `.idx` written when the pack closes
  at 1 GiB. Removing content marks pack entries dead; a pack is rewritten when over half
  dead.
- **Lookups by hash alone** (protocol 1 requests, other apps' code) go to the pack
  indexes, then to a per-root sorted hash map (`root.hmap`: 8-byte hash prefix and ordinal,
  12 bytes per chunk) built lazily the first time a root is asked by hash.
- **Verify on read, always.** Every chunk read from a user file is BLAKE3-checked before it
  is served or exported. That costs about 0.2 s of CPU per GiB (section 1), small next to
  the disk. A mismatch marks the root `Damaged`, stops serving and providing it, and is
  reported in an event; the app can re-verify or re-fetch.
- **Invalidation.** Each file record keeps size, modification time and a file id (device and
  inode on Unix; volume serial and file index on Windows). A cached handle is checked with one
  `fstat` per open and every 30 s while in use; any change marks the root `Suspect` and the
  next reads re-verify (reads verify either way). A file that is gone marks the root
  `Missing` and stops its provider record.
- **Fetching into place.** A fetch writes each verified chunk at its offset with positional
  writes into the target file and records it in the have-bitmap (flushed every 64 MiB and on
  close), so a killed fetch resumes from the bitmap instead of asking the store chunk by
  chunk. On completion the file is renamed into place (or left where the app asked).
- **File-handle cache.** An LRU of open handles (`max_open_files`, default 256), positional
  reads (`read_at` on Unix, `seek_read` on Windows) so one handle serves concurrent
  requests, and sequential read-ahead: when a stream asks for consecutive ordinals the store
  reads up to 8 MiB ahead into a small per-root buffer.

### Windows

- **Locking.** Open user files with `FILE_SHARE_READ | FILE_SHARE_WRITE |
  FILE_SHARE_DELETE` (`std::os::windows::fs::OpenOptionsExt::share_mode`), so the user can
  still move or delete a seeded model; the store notices through the file id check. Keep one
  long-lived handle per file instead of reopening per chunk.
- **Sparse files and out-of-order writes.** NTFS zero-fills from the valid data length up to
  any write past it, so rarest-first writes near the end of a new 70 GB file can stall for
  minutes. Mark `.part` files sparse (`FSCTL_SET_SPARSE`) before writing, or, where that
  isn't available, keep writes within a moving window near the start
  (`FetchOptions::write_window`). Don't use `SetFileValidData` (it needs a privilege and
  exposes old disk contents).
- **Long paths.** Store-internal names are short and hash-based; user paths go through
  verbatim `\\?\` paths so files past 260 characters work without the registry setting.
- **Antivirus.** Real-time scanners scan on close and on write: one handle per file, no
  per-chunk files, `.part` (not executable) extensions, and a documented recommendation to
  exclude the store directory. One file per chunk is the worst case for scanners.
- **CI.** The store's tests run on the Windows runner already in CI, with sparse-file,
  share-mode and long-path tests.

### API

```rust
pub trait ChunkStore: Send + Sync + 'static {
    fn get(&self, h: &Hash) -> Option<Vec<u8>>;
    fn put(&self, h: &Hash, bytes: &[u8]) -> std::io::Result<()>;
    fn has(&self, h: &Hash) -> bool { self.get(h).is_some() }
    // new, with defaults, so existing stores keep working:
    /// A chunk of a known file, by position (stores without positions fall back to the hash).
    fn get_at(&self, at: &ChunkAt) -> Option<Vec<u8>> { self.get(&at.chunk.hash) }
    /// Keep a chunk of a known file at its position.
    fn put_at(&self, at: &ChunkAt, bytes: &[u8]) -> std::io::Result<()> { self.put(&at.chunk.hash, bytes) }
    /// Which chunks of a root are here (None: ask chunk by chunk).
    fn have_map(&self, root: &Hash) -> Option<HaveMap> { None }
}

pub struct ChunkAt { pub root: Hash, pub chunk: ChunkRef }

pub struct FileStore { /* ... */ }
#[derive(Debug, Clone)]
pub struct FileStoreOptions { pub pack_below: u64, pub max_open_files: usize, pub read_ahead: u32 }
impl FileStore {
    pub fn open(dir: impl Into<PathBuf>, opts: FileStoreOptions) -> std::io::Result<Self>;
    /// Index a file where it is, without copying it.
    pub fn add_file(&self, path: &Path, opts: &AddOptions) -> Result<FileRef>;
    /// Fetches of `root` write into `path`.
    pub fn target(&self, root: &Hash, size: u64, path: &Path) -> std::io::Result<()>;
    pub fn export(&self, root: &Hash, path: &Path) -> Result<()>;
    pub fn remove(&self, root: &Hash) -> std::io::Result<()>;
    pub fn verify(&self, root: &Hash) -> Result<VerifyReport>;
    pub fn state(&self, root: &Hash) -> Option<FileState>;
    /// Called when a root is removed, goes missing or is damaged (to stop providing it).
    pub fn on_change(&self, f: impl Fn(&Hash, FileState) + Send + Sync + 'static);
}
pub enum FileState { Complete, Partial { have: u64, of: u64 }, Suspect, Damaged, Missing, Removed }
```

`MemoryStore` and `DirStore` stay for small content and tests.

## 5. Scheduling

```rust
#[derive(Debug, Clone)]
pub struct FetchOptions {
    /// Streams per source (default 4; protocol 2 pipelines each one).
    pub streams_per_source: u8,
    /// Bytes per second for this transfer (None: the node's caps only).
    pub max_rate: Option<u64>,
    /// Finish by then; chunks are ordered by what the deadline needs.
    pub deadline: Option<std::time::Instant>,
    pub relay: RelayUse,
    /// Keep writes within this many bytes of the first missing chunk (Windows non-sparse files).
    pub write_window: Option<u64>,
}
```

- **Several streams per source**, each with a byte window (section 3). On loopback, adding
  sources raised throughput from 640 MiB/s to about 1.4 GiB/s with the store left out
  (section 1); on real links the window, not the stream count, matters most.
- **Rarest-first.** Availability per chunk comes from have-maps (section 7), kept as a
  counter per run of 64 chunks to bound memory. Pick the rarest runs first, random among
  ties; complete seeds count everywhere.
- **Range and deadline fetches** order chunks by position inside the wanted range
  (sequential ahead of a reader), then rarest-first for the rest.
- **Slow-peer eviction.** An EWMA of each source's rate; a source under a quarter of the
  median for 10 s, or holding the last chunks back, has its outstanding requests reassigned.
  A source that sends a chunk with a bad hash is dropped for that root.
- **End-game.** When what is left fits in what is in flight, the last chunks are asked of a
  second source and `Cancel`ed on the first copy.
- **Deadline and cancel.** `Fetch::cancel` (or dropping the handle) sends `Cancel` for
  everything outstanding; a deadline miss ends with `FetchError::Deadline` and keeps what
  arrived.

## 6. Bandwidth caps

```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bandwidth { pub up: Option<u64>, pub down: Option<u64> }   // bytes per second

impl<Q: Message, R: Message> Node<Q, R> {
    /// Caps for all content transfers of this node (not control traffic).
    pub fn set_content_bandwidth(&self, caps: Bandwidth) -> Result<()>;
}
pub struct ServeOptions { pub max_rate_per_peer: Option<u64>, pub max_streams_per_peer: usize, pub policy: Arc<dyn ServePolicy> }
```

Token buckets wrap content streams: one node-wide bucket per direction, one per transfer
(`FetchOptions::max_rate`), and per-peer fair share on the serving side (requests from
peers are served round-robin, so one fast fetcher can't take every upload slot). There are
no size caps; abuse is held back by flow control, concurrency limits and fair share.

## 7. Have-maps and partial seeds

```rust
/// Which of a file's chunks a store holds, one bit per chunk ordinal.
pub struct HaveMap { /* chunks, bits */ }
impl HaveMap {
    pub fn new(chunks: u64) -> Self;
    pub fn from_bytes(chunks: u64, bits: Vec<u8>) -> Option<Self>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn len(&self) -> u64;
    pub fn has(&self, ordinal: u64) -> bool;
    pub fn set(&mut self, ordinal: u64);
    pub fn count(&self) -> u64;
    pub fn is_complete(&self) -> bool;
}
pub trait ChunkStore {
    // ... get, put, has ...
    fn get_at(&self, at: &ChunkAt) -> Option<Vec<u8>> { /* by hash */ }
    fn put_at(&self, at: &ChunkAt, bytes: &[u8]) -> std::io::Result<()> { /* by hash */ }
    fn have_map(&self, root: &Hash) -> Option<HaveMap> { None }
}
```

- Shipped in 0.8.5: the local have-map. A fetch asks the store's `have_map(root)` before it
  asks for anything and trusts it over `has`; it stores chunks with `put_at` (at every place a
  chunk occurs) and index nodes with `put`. `write_to`, `read_range` and `complete` read
  through them. A store that wraps another must forward `get_at`, `put_at` and `have_map`,
  or it silently becomes a hash-keyed store (documented on the trait).
- A chunk whose received length differs from the index's stated length is refused before
  `put` or `put_at` (its bytes match its hash, so the index lies): the fetch fails with
  `FetchError::Invalid` and nothing is written.
- Later, with protocol 2 (additive): asking a source for its have-map (a complete seed answers
  in one byte, a partial one with ranges or the bitmap), and `HaveSubscribe` deltas as chunks
  complete, so a partial seed can serve while it is still fetching. A partial seed may provide
  the root as soon as it holds the index.

## 8. Providers at scale

- **Shipped first (0.8.4):** a node could announce at most 1,024 keys in the DHT (libp2p's
  `MemoryStore` default, shared with records kept for others), and libp2p republished all
  of them at once every 12 hours. The node now has its own store with separate limits (its
  own keys unlimited by default; 65,536 keys and 4,096 records kept for others) and a paced
  announcer (`ProvideLimits`: 10 announcements per second, 16 in flight, new keys first,
  republish every 12 hours as each comes due), plus `Node::provide_many`,
  `Node::set_provide_limits` and `Node::provide_status`.
- **Per root, never per chunk.** Only file roots (or a manifest id, for a repository of many
  files) are provided. One provider key per manifest plus keys only for roots shared across
  manifests makes a dataset of 10,000 files one key, not 10,000.
- **Evicted content stops.** `FileStore::remove` and a file going `Missing` or
  `Damaged` reach `stop_providing` through `FileStore::on_change`, so nothing is
  refreshed for content that is gone.

## 9. Paths: direct first, bulk relays only

```rust
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayUse { Never, #[default] BulkRelaysOnly, Listed(Vec<PeerId>), Any }
// in FetchOptions: pub relay: RelayUse
```

- `Never`: direct connections only. `Listed`: direct, or through the listed relays only.
  Both are enforced twice: relayed addresses the setting forbids are dropped before dialing,
  and the connection a stream actually opened on is checked (`Stream::path` and
  `Stream::relay`), before the first request and before every batch, since a stream can move
  between paths. That covers sources with no addresses, which use whatever connection the
  node already has. A source refused this way drops out; if no source had an allowed path the
  fetch fails with `FetchError::NoDirectPath`.
- `BulkRelaysOnly` (the default) uses relayed paths only through relays that carry bulk data.
  Until relays state their limits, every relay counts as bulk-capable, so relays the user
  configured are never skipped; today it behaves as `Any`.
- Streams already move from a relayed path to a direct one when hole punching succeeds.

## 10. Access: the serve policy, memberships and sealed resources

0.8's `Allow` is `Fn(&PeerId, &Hash) -> bool`, asked for every chunk with only the chunk's
hash, so an app that guards by resource needs a chunk-to-resource table.

```rust
#[non_exhaustive]
pub struct ServeRequest {
    pub peer: PeerId,
    /// The file the request is for (None: a protocol-1 request by hash alone).
    pub root: Option<Hash>,
    pub what: Requested,          // Index, Node(Hash), Chunks { first, count }, Hash(Hash), HaveMap
    pub route: Route,             // Direct or Relayed
    pub presented: Vec<Presented>,
    pub credential: Vec<u8>,      // opaque, the application's own scheme
    pub resource: Option<String>,
}
#[non_exhaustive]
pub enum Decision { Allow, Deny }

pub trait ServePolicy: Send + Sync + 'static {
    fn decide(&self, req: &ServeRequest) -> Decision;
    fn served(&self, req: &ServeRequest, bytes: u64) {}
}
impl ServePolicy for Allow { /* asked with the root, or the hash on protocol 1 */ }

#[non_exhaustive]
pub struct ServeOptions {
    pub policy: Arc<dyn ServePolicy>,   // default: DenyAll
    pub decision_ttl: Duration,         // default 60 s; 0 = ask on every request
    pub accept_protocol_1: bool,        // default true
    pub max_rate_per_peer: u64,
    pub max_streams_per_peer: usize,
}
pub fn serve<Q: Message, R: Message>(node: &Node<Q, R>, store: Arc<dyn ChunkStore>, opts: impl Into<ServeOptions>) -> Result<Server>;
impl Server {
    pub fn invalidate(&self, peer: &PeerId, root: Option<&Hash>);
    pub fn invalidate_all(&self);
}
```

- Decisions are cached for `decision_ttl` under the peer, the root (or the chunk hash alone on
  protocol 1), the resource, and hashes of the credential and of what was presented, so a
  request that presents a credential is never answered by an earlier decision made without it.
  An `Allow` closure converted into options is asked on every request, as in 0.8.
- `invalidate(peer, Some(root))` forgets the peer's decisions for that root and every
  hash-keyed (protocol-1) decision for the peer, because a protocol-1 request names only a
  chunk, not its file; so a resume after access was revoked is refused. `invalidate(peer,
  None)` forgets all of the peer's decisions.
- **Memberships.** `MembershipPolicy::new(profile, resources, may_read)` takes a callback from
  a root to its `Resource`s (`id`, `issuers`, `revocations`, from the manifests the server
  holds), accepts a presented `Membership` issued by any of the resource's issuers (such as the
  user ids of its delegate set), checks its signature, expiry and the member's card for the
  requesting node and the revocations, then asks `may_read`. Role meaning stays with the app
  (and [weirdnet-access](https://crates.io/crates/weirdnet-access) there).
- **Protocol-1 requests carry no root and no credentials**, so a policy for private content
  denies them; private content is served over protocol 2, where `Hello` carries
  `presented`, `credential` and `resource` once per stream.
- **Sealed resources.** See section 19, item 13: a per-chunk key list, encrypted under the
  resource key, in the sealed manifest entry.

## 11. Multi-signer manifests

```rust
#[non_exhaustive]
pub struct Delegates { pub threshold: u8, pub keys: Vec<Vec<u8>> }   // user public keys
impl Delegates { pub fn new(threshold: u8, keys: Vec<Vec<u8>>) -> Self; pub fn id(&self) -> String; pub fn user_ids(&self) -> Vec<String>; }
#[non_exhaustive]
pub struct ManifestSig { pub key: Vec<u8>, pub sig: Vec<u8> }
impl ManifestSig { pub fn new(key: Vec<u8>, sig: Vec<u8>) -> Self; }

impl Manifest {
    /// One delegate's signature over a draft; every delegate signs the same draft and issued_at.
    pub fn sign_part(user: &Keypair, draft: &ManifestDraft, delegates: &Delegates, issued_at: i64) -> Result<ManifestSig>;
    /// A manifest from a draft and at least threshold distinct delegates' signatures.
    pub fn assemble(draft: ManifestDraft, delegates: &Delegates, sigs: Vec<ManifestSig>, issued_at: i64) -> Result<Manifest>;
    /// Check against the delegate set the application holds in force for this id.
    pub fn verify_with(&self, delegates: &Delegates, now: i64) -> Result<()>;
}
```

- Manifest `v: 2` adds `delegates` (`Delegates::id` of the set that signed it), optional
  `next_delegates` (the set for later versions, for the app to adopt) and `sigs`. A sealed
  entry also makes a manifest v2, even with one signer.
- The `id` stays the one the application chose; there is no genesis record. The application
  holds the delegate set in force for each id and passes it to `verify_with`. A single-signer
  manifest passes `verify_with` when the threshold is 1 and the signer is in the set.
  Membership revocations in a delegated manifest must be issued by delegates.
- v1 manifests (one user key) keep their bytes: the new fields are left out when empty, so 0.8
  and 0.9 verify each other's v1 manifests. A 0.8 peer rejects v2 ("unknown version").

## 12. Async fetch, ranges and progress

```rust
#[non_exhaustive]
pub struct Source { pub peer: PeerId, pub addrs: Vec<Multiaddr> }
impl Source { pub fn new(peer: PeerId) -> Self; pub fn addrs(self, addrs: impl IntoIterator<Item = Multiaddr>) -> Self; }

#[non_exhaustive]
pub struct RootRequest { pub root: Hash, pub range: Option<Range<u64>>, pub resource: Option<String>, pub sink: Option<Box<dyn ChunkSink>> }
#[non_exhaustive]
pub struct FetchRequest { pub roots: Vec<RootRequest>, pub sources: Vec<Source>, pub store: Arc<dyn ChunkStore>, pub hello: Hello, pub options: FetchOptions }
impl FetchRequest { pub fn new(store: Arc<dyn ChunkStore>) -> Self; /* root, source, sources, hello, options */ }
#[non_exhaustive]
pub struct FetchOptions { pub streams_per_source: usize, pub max_rate: u64, pub deadline: Option<Instant>, pub relay: RelayUse, pub write_window: usize }
pub trait ChunkSink: Send + 'static {
    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> std::io::Result<()>;
    fn in_order(&self) -> bool { false }
}
#[non_exhaustive]
pub struct Progress { pub bytes: u64, pub of: u64, pub present: u64, pub chunks: u64, pub chunks_of: u64, pub rate: u64, pub roots_done: usize, pub roots: usize, pub sources: Vec<SourceProgress> }

pub struct Fetch { /* handle */ }
impl Fetch {
    pub fn start<Q: Message, R: Message>(node: &Node<Q, R>, req: FetchRequest) -> Fetch;
    pub fn progress(&self) -> tokio::sync::watch::Receiver<Progress>;
    pub fn add_source(&self, src: Source);
    pub fn add_root(&self, r: impl Into<RootRequest>) -> bool;
    pub fn cancel(&self);
    pub fn is_finished(&self) -> bool;
    pub fn detach(self);
    pub async fn done(self) -> Result<FetchStats, FetchError>;
    pub fn wait(self) -> Result<FetchStats, FetchError>;
}
#[non_exhaustive]
pub enum FetchError { NoSource { root }, Denied { root }, NoDirectPath, Deadline, Cancelled, Store(String), TooLarge { hash, len, max }, Invalid(String), Incomplete { root, missing } }
```

- Roots are fetched one after another. `add_root` appends while the fetch runs and returns
  `false` once it has ended in any way (done, failed or cancelled).
- Dropping a `Fetch` stops it, as dropping the future of `fetch_async` did in 0.8: keep the
  handle for as long as the fetch should run, or call `detach` to let it finish on its own.
- `Progress.present` counts bytes of what was asked for that were already in the store.
- `fetch`, `fetch_async`, `fetch_range` and `fetch_range_async` are wrappers over `Fetch` and
  return `FileRef` and `FetchError`.

## 13. Chunking speed

Adding a file is bound by content-defined chunking, not hashing: in memory the rolling
checksum ran at about 365 MiB/s and BLAKE3 added under 10% on top (section 1). The
chunker pushes every byte into a `Vec` and takes a modulo per byte. Working on the read
buffer in place (slices instead of a byte-by-byte copy, the window index as a power-of-two
mask) should give 2–3× with **identical boundaries**, so no root changes; the existing test
vectors and a new one pinned from 0.8 output guard that. Hashing each chunk on a second
thread overlaps the rest. A different chunker would change every root, so it isn't proposed.

## 14. Relay external addresses

Checked: a relay server hands out reservations only once it has an external address.
libp2p's relay behaviour advertises the hop protocol and fills reservation answers only from
confirmed external addresses, and the client refuses an answer with none. This crate adds a
relay's listen addresses as external only when they are publicly routable, and drops
confirmed ones that aren't. So a relay whose interfaces have only private addresses (a cloud
VM behind 1:1 NAT, a home server behind a forwarded port) has no external address until
AutoNAT confirms one, which needs other public peers to dial back: a first relay never gets
one. With `content_bench relaycheck` on loopback: without `NodeConfig::external` the
client got no reservation in 10 s; with it, the client held a reservation within the same
10 s.

Fix (additive, a patch): when `relay_server` is on and `external` is empty, also take
identify-observed addresses (`NewExternalAddrCandidate`) that two or more distinct peers
report over direct connections, on the listen port; publish a `Status::relay_advertising`
flag and an `Event::RelayNotAdvertising` with the reason, so an operator can see why
clients can't reserve. Explicit `external` keeps working as today.

## 15. Requests mapped to this design

| # | Request | Where | API | Notes |
|---|---|---|---|---|
| 1 | Indexes past `MAX_INDEX` | §2 | `IndexFormat`, `FileRef`, `IndexReader` | A tree per file removes the per-file ceiling. A repository of many files stays one index per file listed in its manifest; one tree spanning files isn't proposed, because per-file roots keep dedupe and per-file fetches |
| 2 | Scheduler: parallel streams, rarest-first, caps | §3, §5, §6 | `FetchOptions`, `Bandwidth`, `ServeOptions` | Pipelining per stream matters more than stream count on real links |
| 3 | Have-map queries | §7 | `have_map`, `HaveMap`, `ChunkStore::have_map` | Plus live deltas for partial seeds |
| 4 | Async range fetch with progress | §12 | `Fetch`, `FetchRequest::sink`, `Progress` | Existing calls become wrappers |
| 5 | Serve hook gets the root | §10 | `ServePolicy`, `ServeRequest` | Decided once per root; protocol 1 has no root |
| 6 | Encrypted transfer for private content | §10 | `ManifestEntry::sealed`, sealed chunks | Encryption per resource at rest instead of a sealed stream, since links are already Noise-encrypted |
| 7 | k-of-n signed manifests | §11 | `Delegates`, `Manifest::assemble`, `verify_with` | Manifest v2 |
| 8 | Index gossip | not here | (separate `weirdnet-index` crate) | Later task |
| 9 | Relays advertised on the DHT | §9 (consumer) | (later) | Later task; feeds `RelayUse::BulkRelaysOnly` |
| 10 | Port mapping | not here | (later) | Later task: UPnP, NAT-PMP, PCP |
| 11 | Per-connection diagnostics | not here | (later) | Later task: path, RTT, last error |
| 12 | Batched DHT announces | §8 | `ProvideLimits`, `provide_many` | Shipped first, in 0.8.4 |
| 13 | File-handle cache | §4 | `FileStore`, `FileStoreOptions::max_open_files` | Built into `FileStore`; the cache type can be made public for other stores |

Further asks from the same app:

| Ask | Where | Notes |
|---|---|---|
| Pub/sub gossip topic | not here | The later `weirdnet-index` task (same as request 8) |
| Force Kademlia server mode without an external address | §18 step 2 | Today a node turns server only as a relay, or once AutoNAT confirms a public address, and AutoNAT ignores private addresses, so a LAN or private DHT stays in client mode and stores nothing. Add `Node::set_dht_mode(DhtMode::{Auto, Server, Client})` (a method, so `NodeConfig` keeps its fields): additive, 0.8.5 |
| Re-export libp2p's `Protocol` and multiaddr helpers | §18 step 2 | `pub use libp2p::multiaddr::Protocol` at the crate root next to `Multiaddr` and `PeerId`; the `addr` helpers (`addr_peer`, `circuit_relay`, `parse_addrs`, `routable`) are already public. Additive, 0.8.5 |
| Handing a user key to a new device | already covered | [weirdnet-device-link](https://crates.io/crates/weirdnet-device-link) 0.4 does this: QR or link offer, a short code both sides compare, then the seed (or, for service nodes, a public-key credential and node certificate) sealed to the session. No new protocol needed |
| Save and load the sync op log | separate item | A `weirdnet-sync` helper (append-only segments, compact binary bytes), not part of this crate |
| Progress hooks in `fetch_async` | §12 | `Fetch::progress` (a watch of `Progress`) and `fetch_async` as a wrapper over `Fetch` |

The relay external-address finding is in section 14.

## 16. API changes and what breaks

Additive (patch releases on 0.8):

- `ProvideLimits`, `ProvideStatus`, `Node::provide_many`, `set_provide_limits`,
  `provide_status` (0.8.4).
- Relay external-address fix and status flag (§14), `Node::set_dht_mode`, the
  `Protocol` re-export, chunker speedup (§13), new `ChunkStore` methods with
  defaults (§4).

Breaking (0.9.0), gathered into one release so later steps are additive again:

- `fetch`, `fetch_async` and `fetch_range` return `FileRef` instead of
  `FileIndex` (a tree file's chunk list doesn't fit in memory as one `Vec`).
- `add_reader` and `add_bytes` return `FileRef`; `index`, `complete`,
  `write_to` and `read_range` take a root (or an `IndexReader`) instead of a
  `FileIndex`.
- `serve` takes `ServeOptions` (an `Allow` closure converts into a policy).
- `Manifest` and `ManifestEntry` gain fields (`delegates`, `sigs`, `sealed`);
  their fields are public, so this breaks struct literals.
- `FetchStats` gains fields (per-source rates and paths).
- Protocol: `/weirdnet/content/2` is new and `/1` stays, so 0.8 and 0.9 peers still
  exchange flat-index files. Tree roots, v2 manifests and sealed files need 0.9 on both ends.

## 17. Dependents

Checked in every WeirdBrains repository that depends on `weirdnet-net`: none calls the
content API (`content::*`, `ChunkStore`, `Manifest`, `provider_key`). They use
nodes, streams, app calls, names, exchange, membership and relays. So 0.9.0 needs only a
version bump in each, with no code changes for content:

- Apps: [Bragi](https://github.com/WeirdBrains/bragi), [Cortex](https://github.com/WeirdBrains/cortex),
  [Morph](https://github.com/WeirdBrains/morph), [Muninn](https://github.com/WeirdBrains/muninn),
  [Ymir](https://github.com/WeirdBrains/ymir).
- Crates: [weirdnet-accounts](https://crates.io/crates/weirdnet-accounts), [weirdnet-agent](https://crates.io/crates/weirdnet-agent),
  [weirdnet-backends](https://crates.io/crates/weirdnet-backends), [weirdnet-collab](https://crates.io/crates/weirdnet-collab),
  [weirdnet-contacts](https://crates.io/crates/weirdnet-contacts), [weirdnet-device-link](https://crates.io/crates/weirdnet-device-link),
  [weirdnet-presence](https://crates.io/crates/weirdnet-presence), [weirdnet-relay](https://crates.io/crates/weirdnet-relay),
  [weirdnet-service](https://crates.io/crates/weirdnet-service), [weirdnet-songnotes](https://crates.io/crates/weirdnet-songnotes),
  [weirdnet-streaming](https://crates.io/crates/weirdnet-streaming), [weirdnet-sync](https://crates.io/crates/weirdnet-sync).
- The [Weirdnet site](https://net.weirdbrains.com) net page and guide describe the content
  API and change with it.

Crates that re-export `weirdnet-net` types in their own API need a minor release of their
own when they move to 0.9.

## 18. Implementation order

Each step ships on its own with tests and docs.

1. **0.8.4: providers at scale** (§8). Additive. Released (tag v0.8.4).
2. **0.8.5: relay external addresses, DHT mode, `Protocol` re-export and chunker speed**
   (§14, §15, §13), plus the `ChunkStore` default methods (§4). Additive; chunk boundaries
   pinned by test vectors.
3. **0.9.0: index tree and the breaking API** (§2, §16): `WNCIDX02`, `IndexReader`,
   `FileRef` returns, `ServePolicy` and `ServeOptions` (with the `Allow` adapter),
   manifest v2 fields with v1 still the default, `Fetch` handle and `FetchRequest` with
   today's fetcher behind them. Dependents bump.
4. **0.9.1: protocol 2** (§3): pipelined root-scoped requests with fallback to 1, have-maps
   and cancel, the serve policy deciding per root. Interop tests between 0.8 and 0.9 nodes.
5. **0.9.2: scheduler and caps** (§5, §6, §12): streams per source, rarest-first, eviction,
   end-game, deadlines, progress, async range sinks, bandwidth caps and fair share.
6. **0.9.3: `FileStore`** (§4): in-place files, packfiles, handle cache, invalidation,
   resume from bitmaps, partial seeds and the Windows behaviour, with Windows CI tests.
7. **0.9.4: paths and access** (§9, §10): `RelayUse`, membership policy, sealed resources.
8. **0.9.5: multi-signer manifests** (§11).

Steps 4–8 are additive on 0.9 because step 3 carries every signature change.

## 19. Downstream API review (2026-12-14): what 0.9.0 ships

Every signature change lands in 0.9.0, so 0.9.x after it is additive. Items as reviewed,
with how they are met:

1. **v1 manifests still verify.** `delegates`, `next_delegates`, `sigs` and `sealed` are
   `serde(default, skip_serializing_if)`, so a v1 manifest serializes to the same bytes as in
   0.8 and its signature still checks. A test signs with the published 0.8.4 crate and verifies
   on 0.9; another signs v1 on 0.9 and verifies on 0.8.4. A manifest with a sealed entry or
   `next_delegates` (or delegates' signatures) is v2, and 0.8 rejects it with "unknown version",
   which is the clean failure wanted.
2. **Room to grow.** `#[non_exhaustive]` with `Default` and constructors on `Manifest`,
   `ManifestEntry`, `ManifestDraft`, `FetchStats`, `FetchOptions`, `FetchRequest`,
   `ServeOptions`, `ServeRequest` and `Progress`; also on `Decision`, `Source` (`Source::new(peer).addrs(..)`),
   `FileRef`, `ChunkRef`, `ChunkAt`, `IndexFormat`, `Delegates` and `ManifestSig` (`ManifestSig::new`). `ServeRequest` and `FetchRequest` have
   constructors but no `Default`: a request needs a peer, and a fetch needs a store (a default
   store would silently fetch into memory).
3. **v2 keeps the app-chosen id.** `Manifest::sign_part(user, &draft, &delegates, issued_at)`,
   `Manifest::assemble(draft, &delegates, sigs, issued_at)`, and `verify_with(&delegates, now)`
   with the set the application holds in force for that id. There is no genesis record; a
   manifest names its set by `Delegates::id()` and may carry `next_delegates` for the app to
   adopt. Revocations in a delegated manifest must come from delegates.
4. **Frozen cutoff and layout** (§2): `COMPAT_MAX_INDEX` and `COMPAT_MAX_CHUNKS`, with vectors.
5. **`Fetch` on today's fetcher.** `Fetch::start`, `progress()` (a watch of `Progress`, with
   `present` for bytes already in the store), `add_source`, `add_root`, `cancel`, `done` and
   `wait`, returning a typed `FetchError`: `NoSource`, `Denied`, `NoDirectPath`, `Deadline`,
   `Cancelled`, `Store`, plus `TooLarge`, `Invalid` and `Incomplete`. A root that no source has
   gives `NoSource` whatever size it is said to be; an index larger than this node accepts
   (a flat index of a huge file published before 0.9) gives `TooLarge`. `Denied` needs
   protocol 2: on protocol 1 a refusal looks like not having it.
6. **Several roots.** `FetchRequest` holds a list of `RootRequest { root, range, resource, sink }`
   fetched one after another, and `Fetch::add_root` appends while it runs (it returns false
   once the fetch has ended in any way). Dropping a `Fetch` stops it, as dropping the future
   did in 0.8; `Fetch::detach` lets it run to its end without the handle.
7. **`IndexReader::open` takes `&dyn ChunkStore`.**
8. **Adding without storing** (§2 API): `store_chunks`, the byte observer and SHA-256.
9. **Credentials.** `Hello` (sent once per protocol 2 stream) and `ServeRequest` carry
   `presented: Vec<Presented>`, an opaque `credential: Vec<u8>` for the application's own
   scheme, and an optional `resource`; a `RootRequest` (a Want) may name its own resource.
10. **Decision cache.** `ServeOptions::decision_ttl` (60 s by default, 0 = ask on every request),
    `Server::invalidate(peer, Some(root) | None)` and `invalidate_all`, and
    `ServePolicy::served(req, bytes)` after each answer. The cache key covers the peer, the root
    (or the hash on protocol 1), the resource and hashes of the credential and of what was
    presented; invalidating a root also forgets the peer's hash-keyed protocol-1 decisions
    (section 10). An `Allow` closure converted into options is asked on every request, as in 0.8.
11. **`ServeOptions`** holds the policy, `accept_protocol_1` (default true), the decision TTL and
    per-peer limits. `ServeRequest::route: Route` (was `path`). The default policy is
    `DenyAll`; `ServeOptions::new(AllowAll)` serves public content.
12. **`RelayUse` in `FetchOptions`**: `Never`, `BulkRelaysOnly` (default), `Listed(Vec<PeerId>)`
    and `Any`. Until relays state their limits, the default keeps every relay the user
    configured (they count as bulk-capable), so it never skips one.
13. **Sealed files (design only, 0.9.x).** A sealed entry (`SealedEntry { scheme, key_epoch,
    chunk_keys }`) carries the per-chunk key list, encrypted under the resource key of that
    epoch. Each chunk is encrypted under a key derived from the resource key and the plaintext
    chunk hash, so equal chunks encrypt equally only within one resource and epoch: a peer
    without the key learns at most that two chunks of that resource are equal, and nothing
    across resources. Ciphertext chunks are ordinary chunks (hashed, indexed, fetched and
    served unchanged), so the root is the root of the ciphertext. Rotating the resource key
    (a new epoch) re-encrypts and so changes every root; that is the price of not linking
    epochs. Sealed entries are v2-only, so 0.8 refuses such manifests rather than misreading them.
14. **`MembershipPolicy::new(profile, resources, may_read)`** takes a root → resources callback
    (`Resource { id, issuers, revocations }`) and accepts memberships issued by any of the
    resource's issuers, such as the user ids of its delegate set (`Delegates::user_ids`).
15. **`HandleCache`** is public: a bounded LRU of open files with positional reads,
    `invalidate` and `clear`, for stores that keep chunks inside users' files.

Not yet in 0.9.0, additive later: protocol 2 (§3, where `Hello`, `Denied` and
`accept_protocol_1 = false` take effect), the scheduler and bandwidth caps (§5, §6), the
remote have-map query (§7) and sealed files (item 13).
