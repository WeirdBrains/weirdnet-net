//! Announcing many keys in the DHT (content roots and the like): how many a node holds and
//! keeps for others, and how fast it (re)announces its own, so a node with thousands of roots
//! announces them a few at a time instead of all at once.
use libp2p::PeerId;
use libp2p::kad::store::{self, MemoryStore, MemoryStoreConfig, RecordStore};
use libp2p::kad::{K_VALUE, ProviderRecord, Record, RecordKey};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// How many DHT keys a node holds and how it announces its own. See
/// [`Node::set_provide_limits`](crate::Node::set_provide_limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvideLimits {
    /// Keys this node provides itself (`usize::MAX`: no limit, the default).
    pub max_local_keys: usize,
    /// Keys other peers' provider records are kept under (each holds at most 20 providers).
    pub max_remote_keys: usize,
    /// Value records (peer records, locators) kept for others.
    pub max_records: usize,
    /// How often each provided key is announced again.
    pub republish: Duration,
    /// Announcements started per second, new keys first, then due republishes.
    pub announce_rate: u32,
    /// Announcements under way at once.
    pub max_in_flight: usize,
}

impl Default for ProvideLimits {
    fn default() -> Self {
        ProvideLimits {
            max_local_keys: usize::MAX,
            max_remote_keys: 65_536,
            max_records: 4096,
            republish: Duration::from_secs(12 * 60 * 60),
            announce_rate: 10,
            max_in_flight: 16,
        }
    }
}

/// Where a node's announcements stand ([`Node::provide_status`](crate::Node::provide_status)).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvideStatus {
    /// Keys this node provides.
    pub keys: usize,
    /// New keys not announced yet.
    pub waiting: usize,
    /// Announcements under way.
    pub in_flight: usize,
    /// Announcements started since the node started (first ones and republishes).
    pub announced: u64,
}

/// The node's DHT store: libp2p's [`MemoryStore`] with separate limits for the keys this node
/// provides and the ones it keeps for others, changeable while the node runs.
pub struct Store {
    inner: MemoryStore,
    local: PeerId,
    /// Keys with any provider record, and those this node provides.
    keys: HashSet<RecordKey>,
    own: HashSet<RecordKey>,
    records: HashSet<RecordKey>,
    pub(crate) limits: ProvideLimits,
}

impl Store {
    pub fn new(local: PeerId, limits: ProvideLimits) -> Self {
        let cfg =
            MemoryStoreConfig { max_records: usize::MAX, max_provided_keys: usize::MAX, max_providers_per_key: K_VALUE.get(), ..Default::default() };
        Store { inner: MemoryStore::with_config(local, cfg), local, keys: HashSet::new(), own: HashSet::new(), records: HashSet::new(), limits }
    }

    /// Keys this node provides.
    pub fn own_keys(&self) -> usize {
        self.own.len()
    }

    /// Keys held only for others.
    pub fn remote_keys(&self) -> usize {
        // every key this node provides has its own record here, so own is a subset of keys
        self.keys.len() - self.own.len()
    }
}

impl RecordStore for Store {
    type RecordsIter<'a> = <MemoryStore as RecordStore>::RecordsIter<'a>;
    type ProvidedIter<'a> = <MemoryStore as RecordStore>::ProvidedIter<'a>;

    fn get(&self, k: &RecordKey) -> Option<Cow<'_, Record>> {
        self.inner.get(k)
    }

    fn put(&mut self, r: Record) -> store::Result<()> {
        if !self.records.contains(&r.key) && self.records.len() >= self.limits.max_records {
            return Err(store::Error::MaxRecords);
        }
        let k = r.key.clone();
        self.inner.put(r)?;
        self.records.insert(k);
        Ok(())
    }

    fn remove(&mut self, k: &RecordKey) {
        self.inner.remove(k);
        self.records.remove(k);
    }

    fn records(&self) -> Self::RecordsIter<'_> {
        self.inner.records()
    }

    fn add_provider(&mut self, record: ProviderRecord) -> store::Result<()> {
        let mine = record.provider == self.local;
        if mine {
            if !self.own.contains(&record.key) && self.own.len() >= self.limits.max_local_keys {
                return Err(store::Error::MaxProvidedKeys);
            }
        } else if !self.keys.contains(&record.key) && self.remote_keys() >= self.limits.max_remote_keys {
            return Err(store::Error::MaxProvidedKeys);
        }
        let k = record.key.clone();
        self.inner.add_provider(record)?;
        if mine {
            self.own.insert(k.clone());
        }
        self.keys.insert(k);
        Ok(())
    }

    fn providers(&self, key: &RecordKey) -> Vec<ProviderRecord> {
        self.inner.providers(key)
    }

    fn provided(&self) -> Self::ProvidedIter<'_> {
        self.inner.provided()
    }

    fn remove_provider(&mut self, k: &RecordKey, p: &PeerId) {
        self.inner.remove_provider(k, p);
        if *p == self.local {
            self.own.remove(k);
        }
        if self.inner.providers(k).is_empty() {
            self.keys.remove(k);
        }
    }
}

/// The node's own keys and when each is announced next.
#[derive(Default)]
pub(crate) struct Announcer {
    keys: HashSet<Vec<u8>>,
    /// New keys, announced before any republish.
    fresh: VecDeque<Vec<u8>>,
    /// Announced keys in the order they come due again.
    due: VecDeque<(Instant, Vec<u8>)>,
    pub(crate) in_flight: HashMap<libp2p::kad::QueryId, Vec<u8>>,
    announced: u64,
}

impl Announcer {
    /// Add a key; false when it was already here.
    pub(crate) fn add(&mut self, key: Vec<u8>) -> bool {
        if !self.keys.insert(key.clone()) {
            return false;
        }
        self.fresh.push_back(key);
        true
    }

    pub(crate) fn remove(&mut self, key: &[u8]) {
        self.keys.remove(key);
    }

    pub(crate) fn contains(&self, key: &[u8]) -> bool {
        self.keys.contains(key)
    }

    /// The keys to announce now: at most `budget`, new ones first, then those due by `now`.
    /// Each comes due again `republish` from now.
    pub(crate) fn next(&mut self, now: Instant, budget: usize, republish: Duration) -> Vec<Vec<u8>> {
        let mut out = vec![];
        while out.len() < budget {
            let k = if let Some(k) = self.fresh.pop_front() {
                k
            } else if self.due.front().is_some_and(|(t, _)| *t <= now) {
                match self.due.pop_front() {
                    Some((_, k)) => k,
                    None => break,
                }
            } else {
                break;
            };
            // dropped keys leave stale entries behind; skip them
            if !self.keys.contains(&k) || out.contains(&k) {
                continue;
            }
            self.due.push_back((now + republish, k.clone()));
            out.push(k);
        }
        self.announced += out.len() as u64;
        out
    }

    /// New keys waiting or announcements under way.
    pub(crate) fn busy(&self) -> bool {
        !self.fresh.is_empty() || !self.in_flight.is_empty()
    }

    pub(crate) fn status(&self) -> ProvideStatus {
        ProvideStatus { keys: self.keys.len(), waiting: self.fresh.len(), in_flight: self.in_flight.len(), announced: self.announced }
    }
}
