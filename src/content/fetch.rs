//! Fetching: a [`Fetch`] gets one or more files' indexes (flat or tree) and the chunks the store
//! lacks from one or more sources, checking every hash, with progress, a deadline and
//! cancelling. The scheduler, caps and path rules fill in behind these types in later 0.9
//! releases; today each source has one stream asking for batches of chunks, files are fetched
//! one after another, and [`FetchOptions::streams_per_source`], [`FetchOptions::max_rate`] and
//! [`FetchOptions::write_window`] are accepted but not yet acted on.
use super::index::IndexReader;
use super::serve::{Hello, Route};
use super::{CONTENT_PROTOCOL, ChunkAt, ChunkRef, ChunkStore, FileRef, Hash, HaveMap, MAX_CHUNK_ACCEPTED, MAX_INDEX, hex};
use crate::addr::circuit_relay;
use crate::error::NetError;
use crate::node::{Message, Node, Opener};
use crate::stream::{Limits, Path, Stream};
use futures::{AsyncReadExt as AR, AsyncWriteExt as AW};
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

const BATCH: usize = 16;

/// A peer to fetch from.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Source {
    pub peer: PeerId,
    /// Where to reach it (empty: already connected, or known to the node).
    pub addrs: Vec<Multiaddr>,
}

impl Source {
    /// A source with no addresses (already connected, or known to the node).
    pub fn new(peer: PeerId) -> Self {
        Source { peer, addrs: vec![] }
    }

    /// Where to reach it.
    pub fn addrs(mut self, addrs: impl IntoIterator<Item = Multiaddr>) -> Self {
        self.addrs = addrs.into_iter().collect();
        self
    }
}

impl From<PeerId> for Source {
    fn from(peer: PeerId) -> Self {
        Source { peer, addrs: vec![] }
    }
}

/// Where fetched bytes go as they are verified.
pub trait ChunkSink: Send + 'static {
    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> std::io::Result<()>;
    /// Whether the sink needs bytes in file order (written once the file is complete).
    fn in_order(&self) -> bool {
        false
    }
}

/// Which relayed paths a fetch may use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayUse {
    /// Direct connections only (a fetch with only relayed sources fails with
    /// [`FetchError::NoDirectPath`]).
    Never,
    /// Direct, or through relays that carry bulk data. Until relays state their limits, the
    /// relays the user configured count as bulk-capable, so they are never skipped.
    #[default]
    BulkRelaysOnly,
    /// Direct, or through these relays only.
    Listed(Vec<PeerId>),
    /// Any path.
    Any,
}

/// How a fetch runs.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FetchOptions {
    /// Streams per source (default 4; acted on from a later 0.9 release).
    pub streams_per_source: u8,
    /// Bytes per second for this fetch (`None`: the node's caps only).
    pub max_rate: Option<u64>,
    /// Finish by then, or fail with [`FetchError::Deadline`].
    pub deadline: Option<Instant>,
    pub relay: RelayUse,
    /// Keep writes within this many bytes of the first missing chunk (non-sparse files).
    pub write_window: Option<u64>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions { streams_per_source: 4, max_rate: None, deadline: None, relay: RelayUse::default(), write_window: None }
    }
}

impl FetchOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn deadline(mut self, at: Instant) -> Self {
        self.deadline = Some(at);
        self
    }

    pub fn relay(mut self, r: RelayUse) -> Self {
        self.relay = r;
        self
    }
}

/// One file of a fetch.
#[non_exhaustive]
pub struct RootRequest {
    pub root: Hash,
    /// Only the chunks covering these bytes (`None`: the whole file).
    pub range: Option<Range<u64>>,
    /// The resource (manifest id) the file is fetched for, told to protocol-2 servers.
    pub resource: Option<String>,
    pub sink: Option<Box<dyn ChunkSink>>,
}

impl RootRequest {
    pub fn new(root: Hash) -> Self {
        RootRequest { root, range: None, resource: None, sink: None }
    }

    pub fn range(mut self, r: Range<u64>) -> Self {
        self.range = Some(r);
        self
    }

    pub fn resource(mut self, r: impl Into<String>) -> Self {
        self.resource = Some(r.into());
        self
    }

    pub fn sink(mut self, s: impl ChunkSink) -> Self {
        self.sink = Some(Box::new(s));
        self
    }
}

impl std::fmt::Debug for RootRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootRequest")
            .field("root", &hex(&self.root))
            .field("range", &self.range)
            .field("resource", &self.resource)
            .field("sink", &self.sink.is_some())
            .finish()
    }
}

impl From<Hash> for RootRequest {
    fn from(root: Hash) -> Self {
        RootRequest::new(root)
    }
}

/// What to fetch, from whom, into which store.
#[non_exhaustive]
pub struct FetchRequest {
    pub roots: Vec<RootRequest>,
    pub sources: Vec<Source>,
    pub store: Arc<dyn ChunkStore>,
    /// What to present to servers (protocol 2).
    pub hello: Hello,
    pub options: FetchOptions,
}

impl FetchRequest {
    pub fn new(store: Arc<dyn ChunkStore>) -> Self {
        FetchRequest { roots: vec![], sources: vec![], store, hello: Hello::default(), options: FetchOptions::default() }
    }

    pub fn root(mut self, r: impl Into<RootRequest>) -> Self {
        self.roots.push(r.into());
        self
    }

    pub fn source(mut self, s: impl Into<Source>) -> Self {
        self.sources.push(s.into());
        self
    }

    pub fn sources(mut self, s: impl IntoIterator<Item = Source>) -> Self {
        self.sources.extend(s);
        self
    }

    pub fn hello(mut self, h: Hello) -> Self {
        self.hello = h;
        self
    }

    pub fn options(mut self, o: FetchOptions) -> Self {
        self.options = o;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SourceState {
    #[default]
    Connecting,
    Active,
    /// Out of this fetch (unreachable, or it failed a request).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceProgress {
    pub peer: PeerId,
    pub bytes: u64,
    pub chunks: u64,
    /// Bytes per second since this source's first chunk.
    pub rate: u64,
    pub route: Option<Route>,
    pub state: SourceState,
}

/// How a fetch stands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Progress {
    /// Bytes received in this fetch.
    pub bytes: u64,
    /// Bytes wanted, as far as known (each file's size counts once its index is here).
    pub of: u64,
    /// Bytes of what is wanted that were already in the store when their file started.
    pub present: u64,
    pub chunks: u64,
    pub chunks_of: u64,
    /// Bytes per second since the fetch started.
    pub rate: u64,
    /// Files done, and files asked for so far.
    pub roots_done: usize,
    pub roots: usize,
    pub sources: Vec<SourceProgress>,
}

/// What a fetch moved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FetchStats {
    /// Chunks (and index nodes) received.
    pub chunks: u64,
    pub bytes: u64,
    /// Chunks per peer.
    pub from: HashMap<PeerId, u64>,
    /// The files fetched, in order.
    pub files: Vec<FileRef>,
    /// Bytes already in the store.
    pub present: u64,
}

/// Why a fetch failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FetchError {
    /// No source had the file's index (or none could be reached).
    #[error("no source has {}", hex(.root))]
    NoSource { root: Hash },
    /// Every source refused the file (protocol 2; protocol 1 can't tell this from not having it).
    #[error("every source refused {}", hex(.root))]
    Denied { root: Hash },
    /// [`RelayUse::Never`], and no source has a direct address.
    #[error("no direct path to any source")]
    NoDirectPath,
    #[error("the deadline passed")]
    Deadline,
    #[error("cancelled")]
    Cancelled,
    /// The store (or a sink) failed to keep what arrived.
    #[error("store: {0}")]
    Store(String),
    /// A source offered an index or chunk larger than this node accepts (an index of a file
    /// past [`COMPAT_MAX_CHUNKS`](super::COMPAT_MAX_CHUNKS) chunks published flat by a release
    /// before 0.9, for one).
    #[error("{} is {len} bytes; at most {max} are accepted", hex(.hash))]
    TooLarge { hash: Hash, len: u64, max: u64 },
    /// What arrived doesn't make a valid index.
    #[error("{0}")]
    Invalid(String),
    /// Some chunks could not be fetched from any source.
    #[error("{missing} chunk(s) of {} could not be fetched", hex(.root))]
    Incomplete { root: Hash, missing: u64 },
}

impl From<FetchError> for NetError {
    fn from(e: FetchError) -> Self {
        match e {
            FetchError::Invalid(m) => NetError::invalid("content", m),
            e => NetError::Network(e.to_string()),
        }
    }
}

fn invalid(e: NetError) -> FetchError {
    FetchError::Invalid(e.to_string())
}

/// Shared with the running fetch.
struct Ctl {
    roots: Mutex<(VecDeque<RootRequest>, bool)>,
    sources: Mutex<Vec<Source>>,
    cancelled: AtomicBool,
}

/// A running fetch. Dropping it stops the fetch (as dropping the future of
/// [`fetch_async`] did in 0.8); keep the handle for as long as the fetch should run, or call
/// [`detach`](Self::detach) to let it finish on its own.
pub struct Fetch {
    progress: watch::Receiver<Progress>,
    ctl: Arc<Ctl>,
    task: Option<tokio::task::JoinHandle<Result<FetchStats, FetchError>>>,
}

impl Drop for Fetch {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            self.ctl.roots.lock().unwrap_or_else(|e| e.into_inner()).1 = true;
            t.abort();
        }
    }
}

impl Fetch {
    /// Start fetching on the node's runtime.
    pub fn start<Q: Message, R: Message>(node: &Node<Q, R>, req: FetchRequest) -> Fetch {
        let FetchRequest { roots, sources, store, hello: _, options } = req;
        let (tx, rx) = watch::channel(Progress { roots: roots.len(), ..Default::default() });
        let ctl = Arc::new(Ctl { roots: Mutex::new((roots.into(), false)), sources: Mutex::new(sources), cancelled: AtomicBool::new(false) });
        let open = node.opener(CONTENT_PROTOCOL, Limits::default());
        let task = node.runtime().spawn(drive(open, ctl.clone(), store, options, Arc::new(Meter { tx, started: Instant::now() })));
        Fetch { progress: rx, ctl, task: Some(task) }
    }

    pub fn progress(&self) -> watch::Receiver<Progress> {
        self.progress.clone()
    }

    /// Another source (used from the next file on).
    pub fn add_source(&self, src: Source) {
        self.ctl.sources.lock().unwrap_or_else(|e| e.into_inner()).push(src);
    }

    /// Another file, fetched after those already asked for; `false` once the fetch has ended
    /// in any way (done, failed or cancelled).
    pub fn add_root(&self, r: impl Into<RootRequest>) -> bool {
        let mut q = self.ctl.roots.lock().unwrap_or_else(|e| e.into_inner());
        if q.1 {
            return false;
        }
        q.0.push_back(r.into());
        true
    }

    /// Stop; [`done`](Self::done) returns [`FetchError::Cancelled`]. Chunks already stored stay.
    pub fn cancel(&self) {
        self.ctl.cancelled.store(true, Ordering::SeqCst);
        self.ctl.roots.lock().unwrap_or_else(|e| e.into_inner()).1 = true;
        if let Some(t) = &self.task {
            t.abort();
        }
    }

    /// Whether the fetch has ended.
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(|t| t.is_finished())
    }

    /// Let the fetch run to its end without the handle (its result is dropped; watch
    /// [`progress`](Self::progress) first to follow it).
    pub fn detach(mut self) {
        drop(self.task.take());
    }

    pub async fn done(mut self) -> Result<FetchStats, FetchError> {
        let Some(t) = self.task.take() else { return Err(FetchError::Cancelled) };
        match t.await {
            Ok(r) => r,
            Err(_) => Err(FetchError::Cancelled),
        }
    }

    /// [`done`](Self::done), blocking (not from inside an async task).
    pub fn wait(self) -> Result<FetchStats, FetchError> {
        futures::executor::block_on(self.done())
    }
}

/// Progress reports.
struct Meter {
    tx: watch::Sender<Progress>,
    started: Instant,
}

impl Meter {
    fn update(&self, f: impl FnOnce(&mut Progress)) {
        let secs = self.started.elapsed().as_secs_f64().max(1e-3);
        self.tx.send_modify(|p| {
            f(p);
            p.rate = (p.bytes as f64 / secs) as u64;
        });
    }

    fn source(&self, peer: PeerId, f: impl FnOnce(&mut SourceProgress)) {
        self.update(|p| {
            let i = match p.sources.iter().position(|s| s.peer == peer) {
                Some(i) => i,
                None => {
                    p.sources.push(SourceProgress { peer, bytes: 0, chunks: 0, rate: 0, route: None, state: SourceState::Connecting });
                    p.sources.len() - 1
                }
            };
            f(&mut p.sources[i]);
        });
    }
}

fn is_circuit(a: &Multiaddr) -> bool {
    a.iter().any(|p| p == Protocol::P2pCircuit)
}

/// The sources and addresses `relay` allows.
fn allowed(sources: Vec<Source>, relay: &RelayUse) -> Result<Vec<Source>, FetchError> {
    let keep = |a: &Multiaddr| match relay {
        RelayUse::Never => !is_circuit(a),
        RelayUse::Listed(ok) => !is_circuit(a) || circuit_relay(a).is_some_and(|(r, _)| ok.contains(&r)),
        _ => true,
    };
    let had = !sources.is_empty();
    let out: Vec<Source> = sources
        .into_iter()
        .filter_map(|mut s| {
            let all = s.addrs.len();
            s.addrs.retain(|a| keep(a));
            (all == 0 || !s.addrs.is_empty()).then_some(s)
        })
        .collect();
    if had && out.is_empty() {
        return Err(FetchError::NoDirectPath);
    }
    Ok(out)
}

async fn drive(open: Opener, ctl: Arc<Ctl>, store: Arc<dyn ChunkStore>, opts: FetchOptions, meter: Arc<Meter>) -> Result<FetchStats, FetchError> {
    let all = async {
        let mut stats = FetchStats::default();
        loop {
            let job = {
                let mut q = ctl.roots.lock().unwrap_or_else(|e| e.into_inner());
                match q.0.pop_front() {
                    Some(j) => j,
                    None => {
                        q.1 = true;
                        break;
                    }
                }
            };
            let sources = allowed(ctl.sources.lock().unwrap_or_else(|e| e.into_inner()).clone(), &opts.relay)?;
            let roots_now = ctl.roots.lock().map(|q| q.0.len()).unwrap_or(0);
            meter.update(|p| p.roots = p.roots.max(p.roots_done + 1 + roots_now));
            let f = fetch_root(&open, &sources, &store, job, &mut stats, &meter, &opts.relay).await?;
            stats.files.push(f);
            meter.update(|p| p.roots_done += 1);
        }
        Ok(stats)
    };
    let r = match opts.deadline {
        Some(d) => tokio::time::timeout_at(d.into(), all).await.unwrap_or(Err(FetchError::Deadline)),
        None => all.await,
    };
    ctl.roots.lock().unwrap_or_else(|e| e.into_inner()).1 = true;
    if ctl.cancelled.load(Ordering::SeqCst) { Err(FetchError::Cancelled) } else { r }
}

/// Where each wanted chunk goes in its file (for [`ChunkStore::put_at`] and sinks).
type Places = HashMap<Hash, Vec<ChunkAt>>;
type Sink = Arc<Mutex<Option<Box<dyn ChunkSink>>>>;

#[derive(Default)]
struct Work {
    queue: VecDeque<Hash>,
    tried: HashMap<Hash, HashSet<usize>>,
    failed: Vec<Hash>,
    inflight: usize,
    stats: FetchStats,
    too_large: Option<(Hash, u64, u64)>,
    store_err: Option<String>,
    /// What arrived contradicts the index (a chunk of another length than it states).
    invalid: Option<String>,
    /// Sources reached only over a path [`RelayUse`] doesn't allow, and those reached over
    /// one it does.
    wrong_path: usize,
    right_path: usize,
}

impl Work {
    fn error(&self, root: Hash, wanted: &[Hash], store: &dyn ChunkStore) -> FetchError {
        if let Some(e) = &self.store_err {
            return FetchError::Store(e.clone());
        }
        if let Some(e) = &self.invalid {
            return FetchError::Invalid(e.clone());
        }
        if let Some((hash, len, max)) = self.too_large {
            return FetchError::TooLarge { hash, len, max };
        }
        if self.wrong_path > 0 && self.right_path == 0 {
            return FetchError::NoDirectPath;
        }
        if !store.has(&root) {
            return FetchError::NoSource { root };
        }
        FetchError::Incomplete { root, missing: wanted.iter().filter(|h| !store.has(h)).count() as u64 }
    }
}

/// The context one file's fetch runs in.
struct Run<'a> {
    open: &'a Opener,
    sources: &'a [Source],
    store: &'a Arc<dyn ChunkStore>,
    work: &'a Arc<Mutex<Work>>,
    meter: &'a Arc<Meter>,
    relay: &'a RelayUse,
}

async fn fetch_root(
    open: &Opener,
    sources: &[Source],
    store: &Arc<dyn ChunkStore>,
    mut job: RootRequest,
    total: &mut FetchStats,
    meter: &Arc<Meter>,
    relay: &RelayUse,
) -> Result<FileRef, FetchError> {
    let root = job.root;
    if sources.is_empty() && !store.has(&root) {
        return Err(FetchError::NoSource { root });
    }
    let work = Arc::new(Mutex::new(Work::default()));
    let run = Run { open, sources, store, work: &work, meter, relay };
    let none = Arc::new(Places::new());
    let no_sink: Sink = Arc::new(Mutex::new(None));
    // the top index node first, then the tree's nodes level by level (each under 1 MiB)
    if !store.has(&root) {
        run.go(vec![root], MAX_INDEX, &none, &no_sink).await;
        if !store.has(&root) {
            return Err(work.lock().unwrap_or_else(|e| e.into_inner()).error(root, &[root], &**store));
        }
    }
    loop {
        let span = job.range.clone().unwrap_or(0..u64::MAX);
        let missing = IndexReader::open(&**store, &root).and_then(|r| r.missing_nodes_in(span)).map_err(invalid)?;
        if missing.is_empty() {
            break;
        }
        run.go(missing.clone(), MAX_CHUNK_ACCEPTED, &none, &no_sink).await;
        if missing.iter().any(|h| !store.has(h)) {
            return Err(work.lock().unwrap_or_else(|e| e.into_inner()).error(root, &missing, &**store));
        }
    }
    let (file, refs) = {
        let r = IndexReader::open(&**store, &root).map_err(invalid)?;
        let refs: Vec<ChunkRef> = match &job.range {
            Some(range) => r.covering(range.clone()).map_err(invalid)?,
            None => r.chunks().collect::<crate::error::Result<_>>().map_err(invalid)?,
        };
        (r.file(), refs)
    };
    let have: Option<HaveMap> = store.have_map(&root).filter(|m| m.len() == file.chunks);
    let in_order = job.sink.as_ref().is_some_and(|s| s.in_order());
    let sink: Sink = Arc::new(Mutex::new(job.sink.take()));
    let mut places = Places::new();
    let mut missing: Vec<Hash> = vec![];
    let (mut present, mut wanted_bytes) = (0u64, 0u64);
    for chunk in &refs {
        wanted_bytes += chunk.len as u64;
        let at = ChunkAt { root, chunk: *chunk };
        let here = match &have {
            Some(m) => m.has(chunk.ordinal),
            None => !places.contains_key(&chunk.hash) && store.has(&chunk.hash),
        };
        if here {
            present += chunk.len as u64;
            if !in_order && let Some(s) = sink.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                let b = store.get_at(&at).ok_or_else(|| FetchError::Store(format!("chunk {} vanished", hex(&chunk.hash))))?;
                s.write_at(chunk.offset, &b).map_err(|e| FetchError::Store(e.to_string()))?;
            }
            continue;
        }
        let v = places.entry(chunk.hash).or_default();
        if v.is_empty() {
            missing.push(chunk.hash);
        }
        v.push(at);
    }
    meter.update(|p| {
        p.of += wanted_bytes;
        p.present += present;
        p.chunks_of += refs.len() as u64;
    });
    if !missing.is_empty() {
        run.go(missing.clone(), MAX_CHUNK_ACCEPTED, &Arc::new(places), &sink).await;
    }
    let w = work.lock().unwrap_or_else(|e| e.into_inner());
    if w.store_err.is_some() || w.invalid.is_some() || !w.failed.is_empty() || !w.queue.is_empty() {
        return Err(w.error(root, &missing, &**store));
    }
    if in_order && let Some(s) = sink.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        for chunk in &refs {
            let b =
                store.get_at(&ChunkAt { root, chunk: *chunk }).ok_or_else(|| FetchError::Store(format!("chunk {} vanished", hex(&chunk.hash))))?;
            s.write_at(chunk.offset, &b).map_err(|e| FetchError::Store(e.to_string()))?;
        }
    }
    total.chunks += w.stats.chunks;
    total.bytes += w.stats.bytes;
    total.present += present;
    for (p, n) in &w.stats.from {
        *total.from.entry(*p).or_default() += n;
    }
    Ok(file)
}

impl Run<'_> {
    /// Fetch `hashes` with one worker per source until each is stored or every source lacks it.
    async fn go(&self, hashes: Vec<Hash>, max: usize, places: &Arc<Places>, sink: &Sink) {
        {
            let mut w = self.work.lock().unwrap_or_else(|e| e.into_inner());
            w.queue.extend(hashes);
        }
        let n = self.sources.len();
        let workers = self.sources.iter().enumerate().map(|(i, src)| {
            worker(
                i,
                n,
                self.open.clone(),
                src.clone(),
                self.store.clone(),
                self.work.clone(),
                max,
                places.clone(),
                sink.clone(),
                self.meter.clone(),
                self.relay.clone(),
            )
        });
        futures::future::join_all(workers).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn worker(
    me: usize,
    n: usize,
    open: Opener,
    src: Source,
    store: Arc<dyn ChunkStore>,
    work: Arc<Mutex<Work>>,
    max: usize,
    places: Arc<Places>,
    sink: Sink,
    meter: Arc<Meter>,
    relay: RelayUse,
) {
    let mut stream: Option<Stream> = None;
    let mut first: Option<Instant> = None;
    loop {
        // take a batch this source hasn't been asked for
        let batch: Vec<Hash> = {
            let mut w = work.lock().unwrap_or_else(|e| e.into_inner());
            if w.store_err.is_some() {
                return;
            }
            let mut b = vec![];
            let mut rest = VecDeque::new();
            while let Some(h) = w.queue.pop_front() {
                if b.len() < BATCH && !w.tried.get(&h).is_some_and(|t| t.contains(&me)) {
                    b.push(h);
                } else {
                    rest.push_back(h);
                }
            }
            w.queue = rest;
            w.inflight += b.len();
            if b.is_empty() && w.inflight == 0 {
                return;
            }
            b
        };
        if batch.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        if stream.is_none() {
            meter.source(src.peer, |_| {});
            match open(src.peer, src.addrs.clone()).await {
                Ok(s) if !path_allowed(&s, &relay) => {
                    tracing::debug!("content: {} is reachable only over a path the fetch may not use", src.peer);
                    meter.source(src.peer, |p| p.state = SourceState::Failed);
                    work.lock().unwrap_or_else(|e| e.into_inner()).wrong_path += 1;
                    give_back(&work, me, n, batch, &[]);
                    mark_all(&work, me, n);
                    return;
                }
                Ok(s) => {
                    work.lock().unwrap_or_else(|e| e.into_inner()).right_path += 1;
                    let route = Route::from(s.path());
                    meter.source(src.peer, |p| {
                        p.state = SourceState::Active;
                        p.route = Some(route);
                    });
                    stream = Some(s)
                }
                Err(e) => {
                    tracing::debug!("content: cannot reach {}: {e}", src.peer);
                    meter.source(src.peer, |p| p.state = SourceState::Failed);
                    give_back(&work, me, n, batch, &[]);
                    // this source is out: everything left is someone else's
                    mark_all(&work, me, n);
                    return;
                }
            }
        }
        let s = stream.as_mut().expect("opened");
        if !path_allowed(s, &relay) {
            // the stream moved to a path the fetch may not use
            tracing::debug!("content: {} moved to a path the fetch may not use", src.peer);
            meter.source(src.peer, |p| p.state = SourceState::Failed);
            give_back(&work, me, n, batch, &[]);
            mark_all(&work, me, n);
            return;
        }
        match ask(s, &batch, max).await {
            Ok(got) => {
                let mut ok = vec![];
                for (h, b) in batch.iter().zip(got) {
                    let Some(b) = b else { continue };
                    if *blake3::hash(&b).as_bytes() != *h {
                        continue;
                    }
                    // the bytes are the hash's, so a length the index disagrees with means the
                    // index lies: keep nothing (a placed store would write past the chunk)
                    if let Some(at) = places.get(h).and_then(|v| v.iter().find(|at| at.chunk.len as usize != b.len())) {
                        work.lock().unwrap_or_else(|e| e.into_inner()).invalid =
                            Some(format!("chunk {} is {} bytes; the index says {}", hex(h), b.len(), at.chunk.len));
                        continue;
                    }
                    if let Err(e) = tokio::task::block_in_place(|| keep(&*store, &places, &sink, h, &b)) {
                        work.lock().unwrap_or_else(|e| e.into_inner()).store_err = Some(e.to_string());
                        continue;
                    }
                    {
                        let mut w = work.lock().unwrap_or_else(|e| e.into_inner());
                        w.stats.chunks += 1;
                        w.stats.bytes += b.len() as u64;
                        *w.stats.from.entry(src.peer).or_default() += 1;
                    }
                    let t0 = *first.get_or_insert_with(Instant::now);
                    let len = b.len() as u64;
                    meter.update(|p| {
                        p.bytes += len;
                        p.chunks += 1;
                    });
                    meter.source(src.peer, |p| {
                        p.bytes += len;
                        p.chunks += 1;
                        p.rate = (p.bytes as f64 / t0.elapsed().as_secs_f64().max(1e-3)) as u64;
                    });
                    ok.push(*h);
                }
                give_back(&work, me, n, batch, &ok);
            }
            Err(e) => {
                match e {
                    Ask::Io(e) => tracing::debug!("content: {} failed: {e}", src.peer),
                    Ask::TooLarge { hash, len } => {
                        tracing::debug!("content: {} offered {} bytes for {}", src.peer, len, hex(&hash));
                        work.lock().unwrap_or_else(|e| e.into_inner()).too_large = Some((hash, len, max as u64));
                    }
                }
                meter.source(src.peer, |p| p.state = SourceState::Failed);
                give_back(&work, me, n, batch, &[]);
                mark_all(&work, me, n);
                return;
            }
        }
    }
}

/// Whether the stream's current path is one `relay` allows.
fn path_allowed(s: &Stream, relay: &RelayUse) -> bool {
    match relay {
        RelayUse::Never => s.path() == Path::Direct,
        RelayUse::Listed(ok) => s.path() == Path::Direct || s.relay().is_some_and(|r| ok.contains(&r)),
        _ => true,
    }
}

/// Store a fetched chunk at each of its places in the file (or an index node under its hash),
/// and hand it to the sink.
fn keep(store: &dyn ChunkStore, places: &Places, sink: &Sink, h: &Hash, b: &[u8]) -> std::io::Result<()> {
    match places.get(h) {
        Some(v) if !v.is_empty() => {
            v.iter().try_for_each(|at| store.put_at(at, b))?;
            let mut s = sink.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = s.as_mut().filter(|s| !s.in_order()) {
                v.iter().try_for_each(|at| s.write_at(at.chunk.offset, b))?;
            }
            Ok(())
        }
        _ => store.put(h, b),
    }
}

/// Hashes not in `ok` go back to the queue, or to `failed` once every source lacked them.
fn give_back(work: &Mutex<Work>, me: usize, n: usize, batch: Vec<Hash>, ok: &[Hash]) {
    let mut w = work.lock().unwrap_or_else(|e| e.into_inner());
    w.inflight -= batch.len();
    for h in batch {
        if ok.contains(&h) {
            continue;
        }
        let t = w.tried.entry(h).or_default();
        t.insert(me);
        if t.len() >= n {
            w.failed.push(h);
        } else {
            w.queue.push_back(h);
        }
    }
}

/// A source that dropped out counts as having been asked for everything still queued.
fn mark_all(work: &Mutex<Work>, me: usize, n: usize) {
    let mut w = work.lock().unwrap_or_else(|e| e.into_inner());
    let queued: Vec<Hash> = w.queue.drain(..).collect();
    for h in queued {
        let t = w.tried.entry(h).or_default();
        t.insert(me);
        if t.len() >= n {
            w.failed.push(h);
        } else {
            w.queue.push_back(h);
        }
    }
}

#[derive(Debug)]
enum Ask {
    Io(std::io::Error),
    TooLarge { hash: Hash, len: u64 },
}

impl From<std::io::Error> for Ask {
    fn from(e: std::io::Error) -> Self {
        Ask::Io(e)
    }
}

async fn ask(s: &mut Stream, batch: &[Hash], max: usize) -> Result<Vec<Option<Vec<u8>>>, Ask> {
    let mut req = Vec::with_capacity(batch.len() * 33);
    for h in batch {
        req.push(1);
        req.extend_from_slice(h);
    }
    AW::write_all(&mut *s, &req).await?;
    let mut out = Vec::with_capacity(batch.len());
    for h in batch {
        let mut st = [0u8; 1];
        AR::read_exact(&mut *s, &mut st).await?;
        if st[0] == 0 {
            out.push(None);
            continue;
        }
        let mut l = [0u8; 4];
        AR::read_exact(&mut *s, &mut l).await?;
        let l = u32::from_be_bytes(l) as usize;
        if l > max {
            return Err(Ask::TooLarge { hash: *h, len: l as u64 });
        }
        let mut b = vec![0u8; l];
        AR::read_exact(&mut *s, &mut b).await?;
        out.push(Some(b));
    }
    Ok(out)
}

/// Fetch the file `root` into `store` from `sources`: its index, then the chunks the store
/// lacks, spread over the sources. Blocks; use [`fetch_async`] from async code.
pub fn fetch<Q: Message, R: Message>(
    node: &Node<Q, R>,
    sources: &[Source],
    root: &Hash,
    store: Arc<dyn ChunkStore>,
) -> Result<(FileRef, FetchStats), FetchError> {
    let st = Fetch::start(node, FetchRequest::new(store).sources(sources.to_vec()).root(*root)).wait()?;
    Ok((st.files[0], st))
}

pub async fn fetch_async<Q: Message, R: Message>(
    node: &Node<Q, R>,
    sources: &[Source],
    root: &Hash,
    store: Arc<dyn ChunkStore>,
) -> Result<(FileRef, FetchStats), FetchError> {
    let st = Fetch::start(node, FetchRequest::new(store).sources(sources.to_vec()).root(*root)).done().await?;
    Ok((st.files[0], st))
}

/// Fetch only the chunks covering `offset..offset + len` and return those bytes.
pub fn fetch_range<Q: Message, R: Message>(
    node: &Node<Q, R>,
    sources: &[Source],
    root: &Hash,
    offset: u64,
    len: u64,
    store: Arc<dyn ChunkStore>,
) -> Result<(Vec<u8>, FetchStats), FetchError> {
    let req = FetchRequest::new(store.clone()).sources(sources.to_vec()).root(RootRequest::new(*root).range(offset..offset.saturating_add(len)));
    let st = Fetch::start(node, req).wait()?;
    Ok((super::read_range(&*store, root, offset, len).map_err(invalid)?, st))
}

pub async fn fetch_range_async<Q: Message, R: Message>(
    node: &Node<Q, R>,
    sources: &[Source],
    root: &Hash,
    offset: u64,
    len: u64,
    store: Arc<dyn ChunkStore>,
) -> Result<(Vec<u8>, FetchStats), FetchError> {
    let req = FetchRequest::new(store.clone()).sources(sources.to_vec()).root(RootRequest::new(*root).range(offset..offset.saturating_add(len)));
    let st = Fetch::start(node, req).done().await?;
    Ok((super::read_range(&*store, root, offset, len).map_err(invalid)?, st))
}
