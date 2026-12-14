//! Content (W2): files split into content-defined chunks, addressed by BLAKE3, signed into
//! manifests, served and fetched over streams from one or several peers.
//!
//! - [`add_reader`] chunks a file with an rsync-style rolling checksum ([`chunk`]) into a
//!   [`ChunkStore`] the application provides and returns its [`FileRef`]. Small files get a
//!   flat index (the same roots as every earlier release); files past
//!   [`COMPAT_MAX_CHUNKS`] chunks get a tree of index nodes, so no file is too large
//!   ([`index`]). [`add_reader_with`] can also leave the chunks out (an index-only add), hash
//!   the bytes with SHA-256 and show them to an observer.
//! - [`Manifest`]: paths → roots, sizes and app metadata, signed by a user key (v1) or by k of n
//!   delegates (v2), versioned, with roots it revokes.
//! - [`serve`] answers content requests from the store as a [`ServePolicy`] decides (an [`Allow`]
//!   closure still works). [`Fetch`] gets files' indexes and every chunk the store lacks from
//!   one or more peers, checking each hash as it arrives, with [`Progress`], a deadline and
//!   cancelling; [`fetch`], [`fetch_async`] and [`fetch_range`] wrap it.
//! - Public content can be announced in the DHT: [`provider_key`] with
//!   [`Node::provide`](crate::Node::provide) and [`Node::providers`](crate::Node::providers).
mod add;
pub mod chunk;
mod fetch;
pub(crate) mod index;
mod manifest;
mod serve;
mod store;

pub use add::{AddOptions, AddReport, ByteObserver, add_bytes, add_reader, add_reader_with};
pub use chunk::{MAX_CHUNK, MIN_CHUNK};
pub use fetch::{
    ChunkSink, Fetch, FetchError, FetchOptions, FetchRequest, FetchStats, Progress, RelayUse, RootRequest, Source, SourceProgress, SourceState,
    fetch, fetch_async, fetch_range, fetch_range_async,
};
pub use index::{COMPAT_MAX_CHUNKS, COMPAT_MAX_INDEX, FANOUT, FileIndex, FileRef, IndexFormat, IndexReader, LEAF_CHUNKS, MAX_DEPTH, compat_is_flat};
pub use manifest::{Delegates, MAX_DELEGATES, Manifest, ManifestDraft, ManifestEntry, ManifestSig, SealedEntry};
pub use serve::{
    AllowAll, Decision, DenyAll, Hello, MembershipPolicy, Presented, Requested, Resource, Route, ServeOptions, ServePolicy, ServeRequest, Server,
    serve,
};
pub use store::{ChunkAt, ChunkRef, ChunkStore, DirStore, HandleCache, HaveMap, MemoryStore};

use crate::error::{NetError, Result};
use libp2p::PeerId;
use std::io::Write;
use std::sync::Arc;

/// A BLAKE3 hash.
pub type Hash = [u8; 32];
/// The stream protocol chunks are fetched on.
pub const CONTENT_PROTOCOL: &str = "/weirdnet/content/1";
/// The largest chunk or index node below the top accepted from others (this crate makes chunks
/// of at most [`MAX_CHUNK`] and nodes of at most 786,461 bytes).
pub const MAX_CHUNK_ACCEPTED: usize = 1024 * 1024;
/// The largest top index node accepted from others (a flat index up to [`COMPAT_MAX_INDEX`]).
pub const MAX_INDEX: usize = 64 * 1024 * 1024;
const PROVIDER_PREFIX: &[u8] = b"/weirdnet/content/1/";

pub fn hex(b: &[u8]) -> String {
    ::hex::encode(b)
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    ::hex::decode(s).ok()
}

/// A root from hex.
pub fn parse_hash(s: &str) -> Result<Hash> {
    unhex(s).and_then(|v| v.try_into().ok()).ok_or_else(|| NetError::invalid("hash", "64 hex characters"))
}

/// The DHT key peers announce a root under.
pub fn provider_key(root: &Hash) -> Vec<u8> {
    let mut k = PROVIDER_PREFIX.to_vec();
    k.extend_from_slice(root);
    k
}

/// Whether `key` is a [`provider_key`].
pub fn is_provider_key(key: &[u8]) -> bool {
    key.len() == PROVIDER_PREFIX.len() + 32 && key.starts_with(PROVIDER_PREFIX)
}

/// The index of `root` from the store (its top node must be there).
pub fn index<'a>(store: &'a dyn ChunkStore, root: &Hash) -> Result<IndexReader<'a>> {
    IndexReader::open(store, root)
}

/// Whether the whole file (every index node and chunk) is in the store.
pub fn complete(store: &dyn ChunkStore, root: &Hash) -> Result<bool> {
    let r = IndexReader::open(store, root)?;
    if !r.missing_nodes()?.is_empty() {
        return Ok(false);
    }
    let file = r.file();
    if let Some(m) = store.have_map(root).filter(|m| m.len() == file.chunks) {
        return Ok(m.is_complete());
    }
    for c in r.chunks() {
        if !store.has(&c?.hash) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Write the whole file out.
pub fn write_to<W: Write>(store: &dyn ChunkStore, root: &Hash, mut w: W) -> Result<()> {
    let r = IndexReader::open(store, root)?;
    for chunk in r.chunks() {
        let chunk = chunk?;
        let c = store
            .get_at(&ChunkAt { root: *root, chunk })
            .ok_or_else(|| NetError::invalid("content", format!("chunk {} is missing", hex(&chunk.hash))))?;
        w.write_all(&c).map_err(NetError::net)?;
    }
    Ok(())
}

/// Bytes `offset..offset + len` of the file, from the store.
pub fn read_range(store: &dyn ChunkStore, root: &Hash, offset: u64, len: u64) -> Result<Vec<u8>> {
    let r = IndexReader::open(store, root)?;
    let end = offset.saturating_add(len).min(r.file().size);
    let mut out = Vec::with_capacity(end.saturating_sub(offset) as usize);
    for chunk in r.covering(offset..end)? {
        let c = store
            .get_at(&ChunkAt { root: *root, chunk })
            .ok_or_else(|| NetError::invalid("content", format!("chunk {} is missing", hex(&chunk.hash))))?;
        let from = offset.saturating_sub(chunk.offset) as usize;
        let to = ((end - chunk.offset) as usize).min(c.len());
        out.extend_from_slice(&c[from..to]);
    }
    Ok(out)
}

/// Who decides whether a peer may have a chunk or index (`true`: serve it). Converts into
/// [`ServeOptions`]; asked with the root when the request names one.
pub type Allow = Arc<dyn Fn(&PeerId, &Hash) -> bool + Send + Sync>;
