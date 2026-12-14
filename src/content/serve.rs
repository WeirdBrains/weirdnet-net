//! Serving content: a [`ServePolicy`] decides who may have what, decisions are cached per
//! peer and file for [`ServeOptions::decision_ttl`], and [`Server::invalidate`] drops them.
//!
//! Protocol 1 (`/weirdnet/content/1`) asks by hash alone, so its requests reach the policy with
//! no root and nothing presented: a policy for private content denies them, and private
//! content is served over protocol 2 (root-scoped requests with a [`Hello`]), which a later
//! 0.9 release adds without changing these types.
use super::{Allow, CONTENT_PROTOCOL, ChunkStore, Hash};
use crate::error::Result;
use crate::member::{MemberRevocation, Membership};
use crate::node::{Message, Node};
use crate::profile::Profile;
use crate::stream::{Limits, Path, Stream};
use futures::{AsyncReadExt as AR, AsyncWriteExt as AW};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use crate::member::Presented;

/// How a request reached this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    Direct,
    /// Through a relay's circuit.
    Relayed,
}

impl From<Path> for Route {
    fn from(p: Path) -> Self {
        match p {
            Path::Direct => Route::Direct,
            Path::Relayed => Route::Relayed,
        }
    }
}

/// What a request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requested {
    /// The file's top index node.
    Index,
    /// One index node below the top.
    Node(Hash),
    /// Chunks `first..first + count` (ordinals).
    Chunks { first: u64, count: u64 },
    /// A chunk or node by hash alone (protocol 1).
    Hash(Hash),
    /// Which chunks this node has.
    HaveMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    Allow,
    Deny,
}

impl From<bool> for Decision {
    fn from(b: bool) -> Self {
        if b { Decision::Allow } else { Decision::Deny }
    }
}

/// What a fetcher says about itself once per stream (protocol 2): memberships with the
/// member's card, an opaque credential for the application's own scheme, and the resource
/// (a manifest id) it fetches for. Each requested root may name its own resource too.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Hello {
    pub presented: Vec<Presented>,
    #[serde(default)]
    pub credential: Vec<u8>,
    #[serde(default)]
    pub resource: Option<String>,
}

impl Hello {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn presented(mut self, p: Presented) -> Self {
        self.presented.push(p);
        self
    }

    pub fn credential(mut self, c: Vec<u8>) -> Self {
        self.credential = c;
        self
    }

    pub fn resource(mut self, r: impl Into<String>) -> Self {
        self.resource = Some(r.into());
        self
    }
}

/// A request as the policy sees it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ServeRequest {
    pub peer: PeerId,
    /// The file the request is for (`None`: a protocol-1 request by hash alone).
    pub root: Option<Hash>,
    pub what: Requested,
    pub route: Route,
    /// What the peer presented ([`Hello::presented`]); empty on protocol 1.
    pub presented: Vec<Presented>,
    /// The application credential from the [`Hello`].
    pub credential: Vec<u8>,
    /// The resource the request is for, from the [`Hello`] or the request.
    pub resource: Option<String>,
}

impl ServeRequest {
    pub fn new(peer: PeerId, what: Requested) -> Self {
        ServeRequest { peer, root: None, what, route: Route::Direct, presented: vec![], credential: vec![], resource: None }
    }

    pub fn with_root(mut self, root: Hash) -> Self {
        self.root = Some(root);
        self
    }

    pub fn with_route(mut self, route: Route) -> Self {
        self.route = route;
        self
    }

    pub fn with_hello(mut self, hello: &Hello) -> Self {
        self.presented = hello.presented.clone();
        self.credential = hello.credential.clone();
        if self.resource.is_none() {
            self.resource = hello.resource.clone();
        }
        self
    }

    pub fn with_resource(mut self, r: impl Into<String>) -> Self {
        self.resource = Some(r.into());
        self
    }

    /// What the decision is cached under: the peer, the root (or the hash alone on
    /// protocol 1), the resource, and hashes of the credential and of what was presented, so a
    /// request that presents more is never answered by a decision made without it.
    fn key(&self) -> Option<DecisionKey> {
        let (target, by_hash) = match (self.root, &self.what) {
            (Some(r), _) => (r, false),
            (None, Requested::Hash(h) | Requested::Node(h)) => (*h, true),
            _ => return None,
        };
        let presented = serde_json::to_vec(&self.presented).unwrap_or_default();
        Some(DecisionKey {
            peer: self.peer,
            target,
            by_hash,
            resource: self.resource.clone(),
            credential: *blake3::hash(&self.credential).as_bytes(),
            presented: *blake3::hash(&presented).as_bytes(),
        })
    }
}

/// Who may have what.
pub trait ServePolicy: Send + Sync + 'static {
    fn decide(&self, req: &ServeRequest) -> Decision;

    /// Called after something was sent for an allowed request (accounting, quotas).
    fn served(&self, req: &ServeRequest, bytes: u64) {
        let _ = (req, bytes);
    }
}

/// Serve everything to everyone (public content).
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl ServePolicy for AllowAll {
    fn decide(&self, _: &ServeRequest) -> Decision {
        Decision::Allow
    }
}

/// Serve nothing (the default until the application sets a policy).
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAll;

impl ServePolicy for DenyAll {
    fn decide(&self, _: &ServeRequest) -> Decision {
        Decision::Deny
    }
}

/// Earlier releases' closures keep working: asked with the root, or with the hash for a
/// protocol-1 request.
impl ServePolicy for Allow {
    fn decide(&self, req: &ServeRequest) -> Decision {
        match req.key() {
            Some(k) => self(&req.peer, &k.target).into(),
            None => Decision::Deny,
        }
    }
}

/// How a node serves content.
#[derive(Clone)]
#[non_exhaustive]
pub struct ServeOptions {
    pub policy: Arc<dyn ServePolicy>,
    /// How long a decision for a peer and file is reused (zero: decide on every request).
    pub decision_ttl: Duration,
    /// Answer protocol 1 (requests by hash alone, what earlier releases send).
    pub accept_protocol_1: bool,
    /// Bytes per second to one peer (`None`: no cap).
    pub max_rate_per_peer: Option<u64>,
    /// Content streams one peer may have open at once (0: the stream layer's default).
    pub max_streams_per_peer: usize,
}

impl Default for ServeOptions {
    fn default() -> Self {
        ServeOptions {
            policy: Arc::new(DenyAll),
            decision_ttl: Duration::from_secs(60),
            accept_protocol_1: true,
            max_rate_per_peer: None,
            max_streams_per_peer: 0,
        }
    }
}

impl ServeOptions {
    pub fn new(policy: impl ServePolicy) -> Self {
        ServeOptions { policy: Arc::new(policy), ..Default::default() }
    }

    pub fn with_decision_ttl(mut self, ttl: Duration) -> Self {
        self.decision_ttl = ttl;
        self
    }

    pub fn with_protocol_1(mut self, accept: bool) -> Self {
        self.accept_protocol_1 = accept;
        self
    }
}

impl std::fmt::Debug for ServeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeOptions")
            .field("decision_ttl", &self.decision_ttl)
            .field("accept_protocol_1", &self.accept_protocol_1)
            .field("max_rate_per_peer", &self.max_rate_per_peer)
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .finish_non_exhaustive()
    }
}

impl ServeOptions {
    /// Options that serve what `allow` permits, with every other setting at its default.
    pub fn allow(allow: impl Fn(&PeerId, &Hash) -> bool + Send + Sync + 'static) -> Self {
        let a: Allow = Arc::new(allow);
        a.into()
    }
}

/// An [`Allow`] is asked on every request, as in 0.8: its decisions are not cached.
impl From<Allow> for ServeOptions {
    fn from(a: Allow) -> Self {
        ServeOptions { policy: Arc::new(a), decision_ttl: Duration::ZERO, ..Default::default() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DecisionKey {
    peer: PeerId,
    /// The root, or (`by_hash`) a chunk or node hash from a protocol-1 request.
    target: Hash,
    by_hash: bool,
    resource: Option<String>,
    credential: Hash,
    presented: Hash,
}

type Decisions = Mutex<HashMap<DecisionKey, (Decision, Instant)>>;

struct Shared {
    store: Arc<dyn ChunkStore>,
    opts: ServeOptions,
    decisions: Decisions,
}

impl Shared {
    fn decide(&self, req: &ServeRequest) -> Decision {
        let ttl = self.opts.decision_ttl;
        let key = req.key();
        if !ttl.is_zero()
            && let Some(k) = &key
            && let Some((d, at)) = self.decisions.lock().unwrap_or_else(|e| e.into_inner()).get(k)
            && at.elapsed() < ttl
        {
            return *d;
        }
        let d = self.opts.policy.decide(req);
        if !ttl.is_zero()
            && let Some(k) = key
        {
            let mut m = self.decisions.lock().unwrap_or_else(|e| e.into_inner());
            if m.len() > 65_536 {
                m.retain(|_, (_, at)| at.elapsed() < ttl);
            }
            m.insert(k, (d, Instant::now()));
        }
        d
    }
}

/// Serving content; dropping it stops.
pub struct Server {
    task: tokio::task::JoinHandle<()>,
    shared: Arc<Shared>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    /// Forget cached decisions for `peer`: for `root`, or all of them (`None`). Protocol-1
    /// requests name only a chunk's hash, not its file, so invalidating a root also forgets
    /// every hash-keyed decision for the peer.
    pub fn invalidate(&self, peer: &PeerId, root: Option<&Hash>) {
        let mut m = self.shared.decisions.lock().unwrap_or_else(|e| e.into_inner());
        match root {
            Some(r) => m.retain(|k, _| k.peer != *peer || (!k.by_hash && k.target != *r)),
            None => m.retain(|k, _| k.peer != *peer),
        }
    }

    /// Forget every cached decision (after the policy's inputs changed).
    pub fn invalidate_all(&self) {
        self.shared.decisions.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// The options it serves with.
    pub fn options(&self) -> &ServeOptions {
        &self.shared.opts
    }
}

/// Answer content requests from `store` as `opts` say (an [`Allow`] closure converts).
pub fn serve<Q: Message, R: Message>(node: &Node<Q, R>, store: Arc<dyn ChunkStore>, opts: impl Into<ServeOptions>) -> Result<Server> {
    let opts = opts.into();
    let shared = Arc::new(Shared { store, opts, decisions: Mutex::new(HashMap::new()) });
    let rt = node.runtime();
    let task = if shared.opts.accept_protocol_1 {
        let mut limits = Limits::default();
        if shared.opts.max_streams_per_peer > 0 {
            limits.max_streams = shared.opts.max_streams_per_peer;
        }
        let mut inc = node.accept_streams(CONTENT_PROTOCOL, limits)?;
        let sh = shared.clone();
        rt.spawn(async move {
            while let Some(s) = inc.next().await {
                let sh = sh.clone();
                tokio::spawn(async move {
                    let _ = answer_v1(s, sh).await;
                });
            }
        })
    } else {
        rt.spawn(async {})
    };
    Ok(Server { task, shared })
}

async fn answer_v1(mut s: Stream, sh: Arc<Shared>) -> std::io::Result<()> {
    let peer = s.peer();
    let route = Route::from(s.path());
    loop {
        let mut tag = [0u8; 1];
        if AR::read(&mut s, &mut tag).await? == 0 || tag[0] == 0 {
            break;
        }
        let mut h = [0u8; 32];
        AR::read_exact(&mut s, &mut h).await?;
        let req = ServeRequest::new(peer, Requested::Hash(h)).with_route(route);
        let found = if sh.decide(&req) == Decision::Allow { tokio::task::block_in_place(|| sh.store.get(&h)) } else { None };
        match found {
            Some(b) => {
                AW::write_all(&mut s, &[1]).await?;
                AW::write_all(&mut s, &(b.len() as u32).to_be_bytes()).await?;
                AW::write_all(&mut s, &b).await?;
                sh.opts.policy.served(&req, b.len() as u64);
            }
            None => AW::write_all(&mut s, &[0]).await?,
        }
    }
    AW::close(&mut s).await
}

/// A resource a file belongs to, as the server knows it from the manifests it holds.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Resource {
    /// The resource (manifest) id.
    pub id: String,
    /// User ids whose memberships count: the manifest's signer, or its delegates.
    pub issuers: Vec<String>,
    /// Their membership revocations (the manifest's `member_revocations`).
    pub revocations: Vec<MemberRevocation>,
}

impl Resource {
    pub fn new(id: impl Into<String>, issuers: Vec<String>) -> Self {
        Resource { id: id.into(), issuers, revocations: vec![] }
    }

    pub fn with_revocations(mut self, r: Vec<MemberRevocation>) -> Self {
        self.revocations = r;
        self
    }
}

type ResourcesOf = Box<dyn Fn(&Hash) -> Vec<Resource> + Send + Sync>;
type MayRead = Box<dyn Fn(&Membership) -> bool + Send + Sync>;

/// Serve a file to members of a resource it belongs to: the peer presented a valid,
/// unexpired membership of that resource, issued by one of its issuers and not revoked by
/// them, with the member's card certifying the peer, and `may_read` (the application's
/// reading of the role) agrees. Requests without a root (protocol 1) are denied.
pub struct MembershipPolicy {
    profile: &'static Profile,
    resources: ResourcesOf,
    may_read: MayRead,
}

impl MembershipPolicy {
    pub fn new(
        profile: &'static Profile,
        resources: impl Fn(&Hash) -> Vec<Resource> + Send + Sync + 'static,
        may_read: impl Fn(&Membership) -> bool + Send + Sync + 'static,
    ) -> Self {
        MembershipPolicy { profile, resources: Box::new(resources), may_read: Box::new(may_read) }
    }

    fn admits(&self, req: &ServeRequest, res: &Resource, p: &Presented, now: i64) -> bool {
        let m = &p.membership;
        m.resource == res.id
            && res.issuers.contains(&m.issuer_id)
            && m.verify(now).is_ok()
            && p.card.id == m.user_id
            && self.profile.check_card(&req.peer.to_string(), &p.card).is_ok()
            && !res.revocations.iter().any(|r| res.issuers.contains(&r.issuer_id) && r.verify().is_ok() && r.voids(m))
            && (self.may_read)(m)
    }
}

impl ServePolicy for MembershipPolicy {
    fn decide(&self, req: &ServeRequest) -> Decision {
        let Some(root) = req.root else { return Decision::Deny };
        let now = crate::now_ms();
        let ok = (self.resources)(&root)
            .iter()
            .filter(|r| req.resource.as_ref().is_none_or(|want| *want == r.id))
            .any(|r| req.presented.iter().any(|p| self.admits(req, r, p, now)));
        ok.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::MemoryStore;

    struct NeedsCredential;
    impl ServePolicy for NeedsCredential {
        fn decide(&self, req: &ServeRequest) -> Decision {
            (req.credential == b"ok" && req.resource.as_deref() != Some("closed")).into()
        }
    }

    #[test]
    fn a_credential_is_never_shadowed_by_an_earlier_deny() {
        let sh = Shared { store: Arc::new(MemoryStore::default()), opts: ServeOptions::new(NeedsCredential), decisions: Mutex::new(HashMap::new()) };
        let peer = PeerId::random();
        let bare = ServeRequest::new(peer, Requested::Hash([1; 32]));
        assert_eq!(sh.decide(&bare), Decision::Deny);
        let with = bare.clone().with_hello(&Hello::new().credential(b"ok".to_vec()));
        assert_eq!(sh.decide(&with), Decision::Allow, "an earlier deny without the credential answered");
        assert_eq!(sh.decide(&bare), Decision::Deny, "an allow with the credential answered");
        let wrong = bare.clone().with_hello(&Hello::new().credential(b"no".to_vec()));
        assert_eq!(sh.decide(&wrong), Decision::Deny);
        assert_eq!(sh.decide(&with.clone().with_resource("closed")), Decision::Deny, "the resource is part of the key");
        let rooted = ServeRequest::new(peer, Requested::Index).with_root([2; 32]).with_hello(&Hello::new().credential(b"ok".to_vec()));
        assert_eq!(sh.decide(&rooted), Decision::Allow);
        assert_eq!(sh.decisions.lock().unwrap().len(), 5);
    }
}
