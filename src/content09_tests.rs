//! 0.9 content: the tree index past the flat cutoff, the frozen layout, typed fetch errors,
//! progress, several roots, sinks, serve policies and their decision cache, membership
//! policies, delegated and sealed manifests, adding without storing, and the handle cache.
use crate::content::index::{Builder, TreeNode};
use crate::content::{
    self, AddOptions, ChunkSink, ChunkStore, Decision, Delegates, Fetch, FetchError, FetchOptions, FetchRequest, FileIndex, HandleCache, Hello,
    IndexFormat, IndexReader, Manifest, ManifestDraft, ManifestEntry, MembershipPolicy, MemoryStore, RelayUse, Requested, Resource, RootRequest,
    SealedEntry, ServeOptions, ServePolicy, ServeRequest, Source,
};
use crate::member::{Membership, Presented};
use crate::node::{Handler, Node, NodeConfig};
use crate::user::{Card, user_id};
use crate::{Keypair, Multiaddr, PeerId, WEIRDNET};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Q;
#[derive(Debug, Clone, Serialize, Deserialize)]
struct R;
struct H;
impl Handler<Q, R> for H {
    fn request(&self, _: &PeerId, _: Q) -> R {
        R
    }
}
type N = Node<Q, R>;

fn start() -> N {
    let cfg = NodeConfig { listen: vec!["/memory/0".parse().unwrap()], memory: true, ..Default::default() };
    Node::start(&WEIRDNET, Keypair::generate_ed25519(), cfg, Arc::new(H)).unwrap()
}

fn src(n: &N) -> Source {
    let a: Multiaddr = n.reachable_addrs().into_iter().find(|a| a.starts_with("/memory/")).unwrap().parse().unwrap();
    Source { peer: n.peer_id(), addrs: vec![a] }
}

fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn mem() -> Arc<dyn ChunkStore> {
    Arc::new(MemoryStore::default())
}

/// Chunk `i` of a synthetic file: 8 bytes, its ordinal.
fn synth(i: u64) -> (Vec<u8>, [u8; 32]) {
    let b = i.to_le_bytes().to_vec();
    let h = *blake3::hash(&b).as_bytes();
    (b, h)
}

fn tree_node(s: &dyn ChunkStore, h: &[u8; 32]) -> TreeNode {
    TreeNode::decode(&s.get(h).unwrap()).unwrap()
}

/// A tree index built with `leaf`/`fanout` over `n` synthetic chunks.
fn small_tree(s: &dyn ChunkStore, n: u64, leaf: usize, fanout: usize) -> content::FileRef {
    let mut b = Builder::with_shape(s, IndexFormat::Tree, leaf, fanout);
    for i in 0..n {
        b.push(8, synth(i).1).unwrap();
    }
    b.finish().unwrap()
}

#[test]
fn the_cutoff_is_frozen() {
    assert_eq!(content::COMPAT_MAX_INDEX, 67_108_864);
    assert_eq!(content::COMPAT_MAX_CHUNKS, 1_864_134);
    assert!(24 + 36 * content::COMPAT_MAX_CHUNKS as usize <= content::COMPAT_MAX_INDEX);
    assert!(24 + 36 * (content::COMPAT_MAX_CHUNKS as usize + 1) > content::COMPAT_MAX_INDEX);
    assert!(content::compat_is_flat(content::COMPAT_MAX_CHUNKS));
    assert!(!content::compat_is_flat(content::COMPAT_MAX_CHUNKS + 1));
    assert_eq!((content::LEAF_CHUNKS, content::FANOUT, content::MAX_DEPTH), (16_384, 16_384, 4));
    assert_eq!(IndexFormat::default(), IndexFormat::Compat);
}

#[test]
fn the_tree_layout_is_frozen() {
    // full leaves from the left, the smallest depth that fits
    for n in 0..=70u64 {
        let s = MemoryStore::default();
        let f = small_tree(&s, n, 4, 3);
        assert!(f.tree);
        assert_eq!(f.chunks, n);
        let leaves = n.div_ceil(4);
        let mut depth = 1u8;
        while 3u64.pow(depth as u32) < leaves {
            depth += 1;
        }
        let top = tree_node(&s, &f.root);
        assert_eq!(top.depth, depth, "{n} chunks");
        assert_eq!(top.chunks, n);
        // walk down the leftmost path: every node but the last of a level is full
        let r = IndexReader::open(&s, &f.root).unwrap();
        let mut count = 0;
        for (i, c) in r.chunks().enumerate() {
            let c = c.unwrap();
            assert_eq!((c.ordinal, c.offset, c.hash), (i as u64, 8 * i as u64, synth(i as u64).1));
            count += 1;
        }
        assert_eq!(count, n);
        let mut level = vec![top];
        while level[0].depth > 1 {
            let mut next = vec![];
            for (k, node) in level.iter().enumerate() {
                if k + 1 < level.len() {
                    assert_eq!(node.children.len(), 3, "{n}: interior nodes fill from the left");
                }
                next.extend(node.children.iter().map(|c| tree_node(&s, &c.hash)));
            }
            level = next;
        }
        let leaf_counts: Vec<usize> =
            level.iter().flat_map(|node| node.children.iter().map(|c| FileIndex::decode(&s.get(&c.hash).unwrap()).unwrap().chunks.len())).collect();
        for (k, c) in leaf_counts.iter().enumerate() {
            if k + 1 < leaf_counts.len() {
                assert_eq!(*c, 4, "{n}: leaves fill from the left");
            }
        }
    }
    // vectors: these roots never change
    let vec = |n, leaf, fanout| content::hex(&small_tree(&MemoryStore::default(), n, leaf, fanout).root);
    let want = [
        (0, 4, 3, "5a161c911b7ba82e393b73f4daa969bbad4b77e060d4a61bdd41adc3fec2b7e8"),
        (1, 4, 3, "703eb8458d2d82d70b8946ad75c6b2ea7a272b66886242bf0fde38900ea59d2b"),
        (4, 4, 3, "3a9566263d24c7a0dcdab9d6a6dd06429a12cffd1fe3d8049ae63238d249d984"),
        (13, 4, 3, "eb08439f30265e6c0189d09c18a374e1f93f3bc395435b9e687bb408c6889959"),
        (37, 4, 3, "eb82cb4fd424762f1084e1d38f2b627dc28b5b42b25688bae1c58d35eda8da82"),
        (3, content::LEAF_CHUNKS, content::FANOUT, "c29bd98b77152a32947e04dbfbc019e222be86b9871a2144687fe9995233e72a"),
    ];
    for (n, leaf, fanout, root) in want {
        assert_eq!(vec(n, leaf, fanout), root, "{n} chunks, leaf {leaf}, fanout {fanout}");
    }
    // and a Compat file under the cutoff is the 0.8 flat index
    let s = MemoryStore::default();
    let f = content::add_bytes(&s, &data(300_000, 1)).unwrap();
    assert!(!f.tree);
    assert_eq!(FileIndex::decode(&s.get(&f.root).unwrap()).unwrap().root(), f.root);
}

#[test]
fn small_and_empty_tree_files_read_back() {
    let s = MemoryStore::default();
    for (len, seed) in [(0usize, 1u64), (5, 2), (700_000, 3)] {
        let d = data(len, seed);
        let rep = content::add_reader_with(&s, &d[..], AddOptions::new().format(IndexFormat::Tree)).unwrap();
        assert!(rep.file.tree);
        assert_eq!(rep.file.size, len as u64);
        let mut out = vec![];
        content::write_to(&s, &rep.file.root, &mut out).unwrap();
        assert_eq!(out, d);
        assert!(content::complete(&s, &rep.file.root).unwrap());
        if len > 10 {
            assert_eq!(content::read_range(&s, &rep.file.root, 3, 7).unwrap(), &d[3..10]);
        }
    }
}

/// Past the old flat cap: 2,000,000 chunks (8 bytes each, so the file and its index stay
/// small in memory and nothing touches disk). Compat switches to a tree, and a range fetch
/// needs only the top node, one leaf and the covering chunks.
#[test]
fn compat_goes_past_the_old_cap_as_a_tree() {
    const N: u64 = 2_000_000;
    let hs = Arc::new(MemoryStore::default());
    let mut b = Builder::new(&*hs, IndexFormat::Compat);
    for i in 0..N {
        b.push(8, synth(i).1).unwrap();
    }
    let f = b.finish().unwrap();
    assert!(f.tree && f.chunks == N && f.size == 8 * N);
    let top = tree_node(&*hs, &f.root);
    assert_eq!(top.depth, 1);
    assert_eq!(top.children.len() as u64, N.div_ceil(content::LEAF_CHUNKS as u64));
    let r = content::index(&*hs, &f.root).unwrap();
    assert_eq!(r.file(), f);
    for i in [0, 16_383, 16_384, 1_864_134, 1_864_135, N - 1] {
        let c = r.chunk(i).unwrap();
        assert_eq!((c.offset, c.len, c.hash), (8 * i, 8, synth(i).1), "chunk {i}");
    }
    assert!(r.chunk(N).is_err());
    let cov = r.covering(8 * 1_900_002 + 3..8 * 1_900_005 + 1).unwrap();
    assert_eq!(cov.iter().map(|c| c.ordinal).collect::<Vec<_>>(), vec![1_900_002, 1_900_003, 1_900_004, 1_900_005]);
    // the host has the index and only a few chunks
    for i in 1_899_990..1_900_020 {
        let (d, h) = synth(i);
        hs.put(&h, &d).unwrap();
    }
    let hs: Arc<dyn ChunkStore> = hs;
    let (host, me) = (start(), start());
    let _srv = content::serve(&host, hs.clone(), ServeOptions::new(content::AllowAll)).unwrap();
    let mine = mem();
    let (got, st) = content::fetch_range(&me, &[src(&host)], &f.root, 8 * 1_900_002 + 3, 20, mine.clone()).unwrap();
    let want: Vec<u8> = (1_900_002..1_900_005).flat_map(|i| synth(i).0).collect();
    assert_eq!(got, &want[3..23]);
    assert_eq!(st.chunks, 1 + 1 + 3, "top node, one leaf, three chunks");
    assert!(st.bytes < 1 << 20, "{} bytes", st.bytes);
}

#[test]
fn fetch_errors_say_what_went_wrong() {
    let (host, me) = (start(), start());
    let hs = mem();
    let _srv = content::serve(&host, hs.clone(), ServeOptions::new(content::AllowAll)).unwrap();
    // a file no source has, however large it is said to be
    let e = content::fetch(&me, &[src(&host)], &[9u8; 32], mem()).unwrap_err();
    assert_eq!(e, FetchError::NoSource { root: [9u8; 32] });
    let e = Fetch::start(&me, FetchRequest::new(mem()).root([9u8; 32])).wait().unwrap_err();
    assert_eq!(e, FetchError::NoSource { root: [9u8; 32] }, "no sources at all");
    // an index larger than this node accepts (a flat index past the cutoff from before 0.9)
    let big = vec![1u8; content::MAX_INDEX + 1];
    let bh = *blake3::hash(&big).as_bytes();
    hs.put(&bh, &big).unwrap();
    match content::fetch(&me, &[src(&host)], &bh, mem()).unwrap_err() {
        FetchError::TooLarge { hash, len, max } => assert_eq!((hash, len, max), (bh, big.len() as u64, content::MAX_INDEX as u64)),
        e => panic!("{e:?}"),
    }
    drop(big);
    // only relayed paths, and relays not allowed
    let relayed: Multiaddr = format!("/memory/1/p2p/{}/p2p-circuit", PeerId::random()).parse().unwrap();
    let only_relayed = Source { peer: host.peer_id(), addrs: vec![relayed] };
    let f = content::add_bytes(&*hs, &data(100_000, 2)).unwrap();
    let e = Fetch::start(&me, FetchRequest::new(mem()).root(f.root).source(only_relayed.clone()).options(FetchOptions::new().relay(RelayUse::Never)))
        .wait();
    assert_eq!(e.unwrap_err(), FetchError::NoDirectPath);
    // the default keeps relayed paths (configured relays are never skipped)
    let e = Fetch::start(
        &me,
        FetchRequest::new(mem()).root(f.root).source(only_relayed).options(FetchOptions::new().deadline(Instant::now() + Duration::from_secs(3))),
    )
    .wait();
    if let Err(e) = e {
        assert_ne!(e, FetchError::NoDirectPath);
    }
    // a deadline, and cancelling
    let big = content::add_bytes(&*hs, &data(16 << 20, 3)).unwrap();
    let e = Fetch::start(
        &me,
        FetchRequest::new(mem()).root(big.root).source(src(&host)).options(FetchOptions::new().deadline(Instant::now() + Duration::from_millis(5))),
    )
    .wait();
    assert_eq!(e.unwrap_err(), FetchError::Deadline);
    let fe = Fetch::start(&me, FetchRequest::new(mem()).root(big.root).source(src(&host)));
    fe.cancel();
    assert_eq!(fe.wait().unwrap_err(), FetchError::Cancelled);
    // errors convert for callers that use NetError
    let n: crate::NetError = FetchError::Deadline.into();
    assert!(n.to_string().contains("deadline"));
}

#[derive(Clone, Default)]
struct VecSink(Arc<Mutex<Vec<u8>>>, bool);
impl ChunkSink for VecSink {
    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        let mut v = self.0.lock().unwrap();
        let end = offset as usize + bytes.len();
        if v.len() < end {
            v.resize(end, 0);
        }
        v[offset as usize..end].copy_from_slice(bytes);
        Ok(())
    }
    fn in_order(&self) -> bool {
        self.1
    }
}

#[test]
fn one_fetch_takes_several_roots_with_sinks_and_reports_what_was_present() {
    let (host, me) = (start(), start());
    let hs = mem();
    let _srv = content::serve(&host, hs.clone(), ServeOptions::new(content::AllowAll)).unwrap();
    let (da, db, dc) = (data(1 << 20, 4), data(2 << 20, 5), data(300_000, 6));
    let (a, b, c) = (content::add_bytes(&*hs, &da).unwrap(), content::add_bytes(&*hs, &db).unwrap(), content::add_bytes(&*hs, &dc).unwrap());
    let mine = mem();
    content::fetch(&me, &[src(&host)], &a.root, mine.clone()).unwrap();

    let (sb, sc) = (VecSink::default(), VecSink(Default::default(), true));
    let f = Fetch::start(&me, FetchRequest::new(mine.clone()).root(a.root).root(RootRequest::new(b.root).sink(sb.clone())).source(src(&host)));
    let added = f.add_root(RootRequest::new(c.root).sink(sc.clone()));
    let progress = f.progress();
    let st = f.wait().unwrap();
    let want = if added { vec![a, b, c] } else { vec![a, b] };
    assert_eq!(st.files, want);
    assert_eq!(st.present, a.size, "a was already here");
    let p = progress.borrow().clone();
    assert_eq!(p.present, a.size);
    assert_eq!(p.roots_done, want.len());
    assert!(p.bytes >= b.size && p.of >= a.size + b.size, "{p:?}");
    assert_eq!(*sb.0.lock().unwrap(), db);
    if added {
        assert_eq!(*sc.0.lock().unwrap(), dc);
    }
    let mut out = vec![];
    content::write_to(&*mine, &b.root, &mut out).unwrap();
    assert_eq!(out, db);
}

/// Counts decisions and bytes served.
#[derive(Default)]
struct Counting {
    decided: AtomicU64,
    served: AtomicU64,
    deny: std::sync::atomic::AtomicBool,
}
impl ServePolicy for Arc<Counting> {
    fn decide(&self, _: &ServeRequest) -> Decision {
        self.decided.fetch_add(1, Ordering::SeqCst);
        (!self.deny.load(Ordering::SeqCst)).into()
    }
    fn served(&self, _: &ServeRequest, bytes: u64) {
        self.served.fetch_add(bytes, Ordering::SeqCst);
    }
}

#[test]
fn serve_decisions_are_cached_invalidated_and_counted() {
    let (host, me) = (start(), start());
    let hs = mem();
    let d = data(1 << 20, 7);
    let f = content::add_bytes(&*hs, &d).unwrap();
    let pol = Arc::new(Counting::default());
    let srv = content::serve(&host, hs.clone(), ServeOptions::new(pol.clone())).unwrap();
    assert!(srv.options().accept_protocol_1);
    assert_eq!(srv.options().decision_ttl, Duration::from_secs(60));
    content::fetch(&me, &[src(&host)], &f.root, mem()).unwrap();
    let first = pol.decided.load(Ordering::SeqCst);
    assert_eq!(first, f.chunks + 1);
    assert!(pol.served.load(Ordering::SeqCst) >= f.size);
    // cached: denying now changes nothing until the cache is dropped
    pol.deny.store(true, Ordering::SeqCst);
    content::fetch(&me, &[src(&host)], &f.root, mem()).unwrap();
    assert_eq!(pol.decided.load(Ordering::SeqCst), first);
    srv.invalidate(&me.peer_id(), None);
    assert!(content::fetch(&me, &[src(&host)], &f.root, mem()).is_err());
    pol.deny.store(false, Ordering::SeqCst);
    srv.invalidate_all();
    content::fetch(&me, &[src(&host)], &f.root, mem()).unwrap();
    drop(srv);

    // a TTL of zero asks every time
    let host = start();
    let pol = Arc::new(Counting::default());
    let _srv = content::serve(&host, hs, ServeOptions::new(pol.clone()).with_decision_ttl(Duration::ZERO)).unwrap();
    content::fetch(&me, &[src(&host)], &f.root, mem()).unwrap();
    content::fetch(&me, &[src(&host)], &f.root, mem()).unwrap();
    assert_eq!(pol.decided.load(Ordering::SeqCst), 2 * (f.chunks + 1));
}

#[test]
fn the_default_serve_options_serve_nothing() {
    let (host, me) = (start(), start());
    let hs = mem();
    let f = content::add_bytes(&*hs, b"private").unwrap();
    let _srv = content::serve(&host, hs, ServeOptions::default()).unwrap();
    assert!(content::fetch(&me, &[src(&host)], &f.root, mem()).is_err());
}

fn card(user: &Keypair, peer: &PeerId) -> Card {
    let id = user_id(&user.public());
    let cert = WEIRDNET.certify(user, &id, &peer.to_string(), "laptop", 1).unwrap();
    Card { id, label: "ben".into(), key: user.public().encode_protobuf(), nodes: vec![cert] }
}

#[test]
fn membership_policies_check_what_was_presented() {
    let (alice, bob, ben, eve) = (Keypair::generate_ed25519(), Keypair::generate_ed25519(), Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let delegates = Delegates::new(1, vec![alice.public().encode_protobuf(), bob.public().encode_protobuf()]);
    let now = crate::now_ms();
    let root = [5u8; 32];
    let peer = PeerId::random();
    let bid = user_id(&ben.public());
    let res = Resource::new("garden", delegates.user_ids());
    let pol = MembershipPolicy::new(&WEIRDNET, move |r| if *r == root { vec![res.clone()] } else { vec![] }, |m| m.role != "banned");
    let ask = |p: Presented, resource: Option<&str>, root: [u8; 32]| {
        let mut hello = Hello::new().presented(p);
        if let Some(r) = resource {
            hello = hello.resource(r);
        }
        pol.decide(&ServeRequest::new(peer, Requested::Index).with_root(root).with_hello(&hello))
    };
    // issued by either delegate
    for issuer in [&alice, &bob] {
        let m = Membership::issue(issuer, "garden", &bid, "member", now, None).unwrap();
        assert_eq!(ask(Presented { membership: m, card: card(&ben, &peer) }, None, root), Decision::Allow);
    }
    let m = Membership::issue(&alice, "garden", &bid, "member", now, None).unwrap();
    assert_eq!(ask(Presented { membership: m.clone(), card: card(&ben, &peer) }, Some("garden"), root), Decision::Allow);
    assert_eq!(ask(Presented { membership: m.clone(), card: card(&ben, &peer) }, Some("orchard"), root), Decision::Deny, "other resource");
    assert_eq!(ask(Presented { membership: m.clone(), card: card(&ben, &peer) }, None, [6u8; 32]), Decision::Deny, "other root");
    assert_eq!(ask(Presented { membership: m.clone(), card: card(&ben, &PeerId::random()) }, None, root), Decision::Deny, "card for another node");
    let stranger = Membership::issue(&eve, "garden", &bid, "member", now, None).unwrap();
    assert_eq!(ask(Presented { membership: stranger, card: card(&ben, &peer) }, None, root), Decision::Deny, "not a delegate");
    let banned = Membership::issue(&alice, "garden", &bid, "banned", now, None).unwrap();
    assert_eq!(ask(Presented { membership: banned, card: card(&ben, &peer) }, None, root), Decision::Deny, "may_read");
    assert_eq!(pol.decide(&ServeRequest::new(peer, Requested::Hash(root))), Decision::Deny, "no root, nothing presented");
}

#[test]
fn v1_manifests_keep_their_bytes_and_v2_is_signed_by_delegates() {
    let (alice, bob, carol) = (Keypair::generate_ed25519(), Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let now = crate::now_ms();
    let root = [3u8; 32];
    let draft = || ManifestDraft::new("site", 1).entry(ManifestEntry::new("index.html", &root, 10).with_meta(b"text/html".to_vec()));
    let v1 = Manifest::sign(&alice, draft(), now).unwrap();
    assert_eq!(v1.v, 1);
    let json = serde_json::to_string(&v1).unwrap();
    for f in ["delegates", "next_delegates", "sigs", "sealed"] {
        assert!(!json.contains(&format!("\"{f}\"")), "{f} in a v1 manifest");
    }
    v1.verify(now).unwrap();
    let solo = Delegates::new(1, vec![alice.public().encode_protobuf()]);
    v1.verify_with(&solo, now).unwrap();
    assert!(v1.verify_with(&Delegates::new(1, vec![bob.public().encode_protobuf()]), now).is_err());

    // 2 of 3, the id the app chose
    let set = Delegates::new(2, [&alice, &bob, &carol].iter().map(|k| k.public().encode_protobuf()).collect());
    let d2 = ManifestDraft::new("site", 2).entry(ManifestEntry::new("index.html", &root, 10));
    let parts: Vec<_> = [&alice, &carol].iter().map(|k| Manifest::sign_part(k, &d2, &set, now).unwrap()).collect();
    let m = Manifest::assemble(d2.clone(), &set, parts.clone(), now).unwrap();
    assert_eq!((m.v, m.id.as_str(), m.delegates.clone()), (2, "site", Some(set.id())));
    m.verify_with(&set, now).unwrap();
    assert!(m.verify(now).is_err(), "needs the set");
    let back: Manifest = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
    back.verify_with(&set, now).unwrap();
    let one = Manifest::assemble(d2.clone(), &set, parts[..1].to_vec(), now);
    assert!(one.is_err() || one.unwrap().verify_with(&set, now).is_err(), "one of two");
    let twice = Manifest::assemble(d2.clone(), &set, vec![parts[0].clone(), parts[0].clone()], now);
    assert!(twice.is_err() || twice.unwrap().verify_with(&set, now).is_err(), "the same delegate twice");
    let other = Delegates::new(2, [&alice, &carol].iter().map(|k| k.public().encode_protobuf()).collect());
    assert!(m.verify_with(&other, now).is_err(), "another set");
    let mut t = m.clone();
    t.entries[0].size = 11;
    assert!(t.verify_with(&set, now).is_err(), "tampered");

    // a sealed entry makes v2 even for one signer
    let sealed = ManifestDraft::new("vault", 1).entry(ManifestEntry::new("a", &root, 10).with_sealed(SealedEntry::new(1, 7, vec![0xaa; 48])));
    let s = Manifest::sign(&alice, sealed, now).unwrap();
    assert_eq!(s.v, 2);
    s.verify(now).unwrap();
    assert_eq!(s.entries[0].sealed.as_ref().unwrap().key_epoch, 7);
    let mut t = s.clone();
    t.v = 1;
    assert!(t.verify(now).is_err(), "sealed entries are v2 only");
}

#[test]
fn adding_can_skip_storing_hash_and_observe() {
    let d = data(900_000, 8);
    let s = MemoryStore::default();
    let mut seen = 0usize;
    let mut obs = |b: &[u8]| seen += b.len();
    let rep = content::add_reader_with(&s, &d[..], AddOptions::new().store_chunks(false).sha256(true).observer(&mut obs)).unwrap();
    assert_eq!(seen, d.len());
    use sha2::Digest;
    assert_eq!(rep.sha256, Some(sha2::Sha256::digest(&d).into()));
    assert_eq!(rep.file, content::add_bytes(&MemoryStore::default(), &d).unwrap());
    assert!(s.has(&rep.file.root), "the index is stored");
    assert!(!content::complete(&s, &rep.file.root).unwrap(), "the chunks are not");
    assert_eq!(content::add_reader_with(&s, &d[..], AddOptions::default()).unwrap().sha256, None);
}

#[test]
fn the_handle_cache_reads_and_forgets() {
    let dir = std::env::temp_dir().join(format!("wn-handles-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = HandleCache::new(2);
    assert_eq!(c.max_open(), 2);
    let paths: Vec<_> = (0..3).map(|i| dir.join(format!("f{i}"))).collect();
    for (i, p) in paths.iter().enumerate() {
        std::fs::write(p, data(1000, i as u64)).unwrap();
    }
    for (i, p) in paths.iter().enumerate() {
        let mut buf = [0u8; 10];
        c.read_at(p, 100, &mut buf).unwrap();
        assert_eq!(&buf[..], &data(1000, i as u64)[100..110]);
    }
    assert!(c.len() <= 2);
    c.invalidate(&paths[2]);
    std::fs::write(&paths[2], b"new contents").unwrap();
    let mut buf = [0u8; 3];
    c.read_at(&paths[2], 4, &mut buf).unwrap();
    assert_eq!(&buf, b"con");
    c.clear();
    assert!(c.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

// --- review fixes before the 0.9 freeze ---

#[test]
fn dropping_a_fetch_stops_it_and_a_detached_one_finishes() {
    let (host, me) = (start(), start());
    let hs = mem();
    let _srv = content::serve(&host, hs.clone(), ServeOptions::new(content::AllowAll)).unwrap();
    let big = content::add_bytes(&*hs, &data(16 << 20, 40)).unwrap();
    let f = Fetch::start(&me, FetchRequest::new(mem()).root(big.root).source(src(&host)));
    let rx = f.progress();
    drop(f);
    let deadline = Instant::now() + Duration::from_secs(5);
    while rx.has_changed().is_ok() {
        assert!(Instant::now() < deadline, "the fetch kept running after its handle was dropped");
        std::thread::sleep(Duration::from_millis(20));
    }
    let small = content::add_bytes(&*hs, &data(500_000, 41)).unwrap();
    let mine = mem();
    let f = Fetch::start(&me, FetchRequest::new(mine.clone()).root(small.root).source(src(&host)));
    let rx = f.progress();
    f.detach();
    let deadline = Instant::now() + Duration::from_secs(20);
    while rx.borrow().roots_done < 1 {
        assert!(Instant::now() < deadline, "a detached fetch did not finish");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(content::complete(&*mine, &small.root).unwrap());
}

fn until_finished(f: &Fetch) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f.is_finished() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn add_root_is_refused_once_a_fetch_has_ended_in_any_way() {
    let (host, me) = (start(), start());
    let hs = mem();
    let _srv = content::serve(&host, hs.clone(), ServeOptions::new(content::AllowAll)).unwrap();
    let small = content::add_bytes(&*hs, &data(100_000, 42)).unwrap();
    // done
    let f = Fetch::start(&me, FetchRequest::new(mem()).root(small.root).source(src(&host)));
    until_finished(&f);
    assert!(!f.add_root(small.root), "after success");
    f.wait().unwrap();
    // failed
    let f = Fetch::start(&me, FetchRequest::new(mem()).root([9u8; 32]));
    until_finished(&f);
    assert!(!f.add_root(small.root), "after NoSource");
    assert_eq!(f.wait().unwrap_err(), FetchError::NoSource { root: [9u8; 32] });
    let f = Fetch::start(&me, FetchRequest::new(mem()).root([8u8; 32]).source(src(&host)));
    until_finished(&f);
    assert!(!f.add_root(small.root), "after another error");
    assert!(f.wait().is_err());
    // cancelled
    let big = content::add_bytes(&*hs, &data(16 << 20, 43)).unwrap();
    let f = Fetch::start(&me, FetchRequest::new(mem()).root(big.root).source(src(&host)));
    f.cancel();
    assert!(!f.add_root(small.root), "after cancel");
    assert_eq!(f.wait().unwrap_err(), FetchError::Cancelled);
}

#[test]
fn invalidating_a_root_denies_a_resume() {
    let (host, me) = (start(), start());
    let hs = mem();
    let f = content::add_bytes(&*hs, &data(1 << 20, 44)).unwrap();
    let pol = Arc::new(Counting::default());
    let srv = content::serve(&host, hs.clone(), ServeOptions::new(pol.clone())).unwrap();
    content::fetch(&me, &[src(&host)], &f.root, mem()).unwrap();
    // the owner revokes access to this file
    pol.deny.store(true, Ordering::SeqCst);
    srv.invalidate(&me.peer_id(), Some(&f.root));
    // a resume (the index is here, the chunks are not) must be refused
    let mine = mem();
    mine.put(&f.root, &hs.get(&f.root).unwrap()).unwrap();
    let e = content::fetch(&me, &[src(&host)], &f.root, mine.clone()).unwrap_err();
    assert!(matches!(e, FetchError::Incomplete { .. }), "{e:?}");
    assert!(!content::complete(&*mine, &f.root).unwrap());
}

#[test]
fn a_chunk_of_another_length_than_the_index_says_is_refused() {
    let (host, me) = (start(), start());
    let hs = mem();
    // a malicious index: one chunk said to be 16 bytes whose hash is of 4 bytes
    let four = b"abcd".to_vec();
    let h4 = *blake3::hash(&four).as_bytes();
    let bad = FileIndex { size: 16, chunks: vec![(16, h4)] };
    let enc = bad.encode();
    let root = *blake3::hash(&enc).as_bytes();
    hs.put(&root, &enc).unwrap();
    hs.put(&h4, &four).unwrap();
    let _srv = content::serve(&host, hs, ServeOptions::new(content::AllowAll)).unwrap();
    let mine = mem();
    let e = content::fetch(&me, &[src(&host)], &root, mine.clone()).unwrap_err();
    assert!(matches!(&e, FetchError::Invalid(m) if m.contains("16")), "{e:?}");
    assert!(!mine.has(&h4), "the chunk was kept");
    let sink = VecSink::default();
    let e = Fetch::start(&me, FetchRequest::new(mem()).root(RootRequest::new(root).sink(sink.clone())).source(src(&host))).wait();
    assert!(matches!(e, Err(FetchError::Invalid(_))));
    assert!(sink.0.lock().unwrap().is_empty(), "the sink got the chunk");
}

#[test]
fn relay_use_is_enforced_on_the_connection_used() {
    use crate::node::RelayLimits;
    let mem_cfg =
        |listen: bool| NodeConfig { listen: if listen { vec!["/memory/0".parse().unwrap()] } else { vec![] }, memory: true, ..Default::default() };
    let relay = Node::<Q, R>::start(
        &WEIRDNET,
        Keypair::generate_ed25519(),
        NodeConfig { relay_server: true, relay_limits: RelayLimits::unlimited(), ..mem_cfg(true) },
        Arc::new(H),
    )
    .unwrap();
    let raddr: Multiaddr = relay.reachable_addrs().into_iter().find(|a| a.starts_with("/memory/")).unwrap().parse().unwrap();
    // b has no listener: only the relay's circuit reaches it
    let b = Node::<Q, R>::start(&WEIRDNET, Keypair::generate_ed25519(), NodeConfig { relays: vec![raddr.clone()], ..mem_cfg(false) }, Arc::new(H))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !b.status().reservations.contains(&relay.peer_id().to_string()) {
        assert!(Instant::now() < deadline, "no reservation on the relay");
        std::thread::sleep(Duration::from_millis(20));
    }
    let hs = mem();
    let f = content::add_bytes(&*hs, &data(200_000, 45)).unwrap();
    let _srv = content::serve(&b, hs, ServeOptions::new(content::AllowAll)).unwrap();
    let a = Node::<Q, R>::start(&WEIRDNET, Keypair::generate_ed25519(), mem_cfg(false), Arc::new(H)).unwrap();
    let circuit: Multiaddr = format!("{raddr}/p2p-circuit/p2p/{}", b.peer_id()).parse().unwrap();
    let go = |s: Source, r: RelayUse| Fetch::start(&a, FetchRequest::new(mem()).root(f.root).source(s).options(FetchOptions::new().relay(r))).wait();
    // a circuit address with relays off never dials
    assert_eq!(go(Source::new(b.peer_id()).addrs([circuit.clone()]), RelayUse::Never).unwrap_err(), FetchError::NoDirectPath);
    // any path: through the relay
    go(Source::new(b.peer_id()).addrs([circuit]), RelayUse::Any).unwrap();
    // the connection is now there and relayed: a source without addresses would use it
    assert_eq!(go(Source::new(b.peer_id()), RelayUse::Never).unwrap_err(), FetchError::NoDirectPath);
    assert_eq!(go(Source::new(b.peer_id()), RelayUse::Listed(vec![PeerId::random()])).unwrap_err(), FetchError::NoDirectPath);
    go(Source::new(b.peer_id()), RelayUse::Listed(vec![relay.peer_id()])).unwrap();
    go(Source::new(b.peer_id()), RelayUse::default()).unwrap();
}
