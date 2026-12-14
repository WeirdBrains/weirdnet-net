//! Interop with 0.8 (the published 0.8.4 crate): Compat roots are the same, files move both
//! ways between 0.8 and 0.9 nodes, 0.8-signed manifests verify on 0.9 (and 0.9 v1 manifests on
//! 0.8), and 0.8 refuses what it can't read (tree roots, v2 manifests) cleanly.
use crate::content::{
    self, AddOptions, ChunkStore, IndexFormat, Manifest, ManifestDraft, ManifestEntry, MemoryStore, SealedEntry, ServeOptions, Source,
};
use crate::node::{Handler, Node, NodeConfig};
use crate::{Keypair, Multiaddr, PeerId, WEIRDNET};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use weirdnet_net_084 as old;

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
impl old::node::Handler<Q, R> for H {
    fn request(&self, _: &PeerId, _: Q) -> R {
        R
    }
}

fn new_node() -> Node<Q, R> {
    let cfg = NodeConfig { listen: vec!["/memory/0".parse().unwrap()], memory: true, ..Default::default() };
    Node::start(&WEIRDNET, Keypair::generate_ed25519(), cfg, Arc::new(H)).unwrap()
}

fn old_node() -> old::node::Node<Q, R> {
    let cfg = old::node::NodeConfig { listen: vec!["/memory/0".parse().unwrap()], memory: true, ..Default::default() };
    old::node::Node::start(&old::WEIRDNET, Keypair::generate_ed25519(), cfg, Arc::new(H)).unwrap()
}

fn memory_addr(addrs: Vec<String>) -> Multiaddr {
    addrs.into_iter().find(|a| a.starts_with("/memory/")).unwrap().parse().unwrap()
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

#[test]
fn compat_roots_are_the_roots_0_8_makes() {
    for (len, seed) in [(0, 1), (1, 2), (16_384, 3), (700_000, 4), (5 << 20, 5)] {
        let d = data(len, seed);
        let new = content::add_bytes(&MemoryStore::default(), &d).unwrap();
        let was = old::content::add_bytes(&old::content::MemoryStore::default(), &d).unwrap();
        assert_eq!(new.root, was.root(), "{len} bytes");
        assert_eq!((new.size, new.chunks), (was.size, was.chunks.len() as u64));
        assert!(!new.tree);
    }
}

#[test]
fn files_move_between_0_8_and_0_9_both_ways() {
    let d = data(3 << 20, 6);
    // 0.8 serves, 0.9 fetches
    let host = old_node();
    let hs: Arc<dyn old::content::ChunkStore> = Arc::new(old::content::MemoryStore::default());
    let idx = old::content::add_bytes(&*hs, &d).unwrap();
    let _srv = old::content::serve(&host, hs, Arc::new(|_, _| true)).unwrap();
    let me = new_node();
    let src = Source { peer: host.peer_id(), addrs: vec![memory_addr(host.reachable_addrs())] };
    let mine: Arc<dyn ChunkStore> = Arc::new(MemoryStore::default());
    let (f, _) = content::fetch(&me, std::slice::from_ref(&src), &idx.root(), mine.clone()).unwrap();
    assert_eq!(f.root, idx.root());
    let mut out = vec![];
    content::write_to(&*mine, &f.root, &mut out).unwrap();
    assert_eq!(out, d);
    let r = content::fetch_range(&me, &[src], &idx.root(), 1_000_000, 10_000, Arc::new(MemoryStore::default())).unwrap().0;
    assert_eq!(r, &d[1_000_000..1_010_000]);

    // 0.9 serves (Compat), 0.8 fetches
    let host = new_node();
    let hs: Arc<dyn ChunkStore> = Arc::new(MemoryStore::default());
    let f = content::add_bytes(&*hs, &d).unwrap();
    let t = content::add_reader_with(&*hs, &data(200_000, 7)[..], AddOptions::new().format(IndexFormat::Tree)).unwrap().file;
    let _srv = content::serve(&host, hs, ServeOptions::new(content::AllowAll)).unwrap();
    let me = old_node();
    let src = old::content::Source { peer: host.peer_id(), addrs: vec![memory_addr(host.reachable_addrs())] };
    let mine: Arc<dyn old::content::ChunkStore> = Arc::new(old::content::MemoryStore::default());
    let (i, _) = old::content::fetch(&me, std::slice::from_ref(&src), &f.root, mine.clone()).unwrap();
    let mut out = vec![];
    old::content::write_to(&*mine, &i, &mut out).unwrap();
    assert_eq!(out, d);

    // a tree root is not something 0.8 can read: it fails, it does not misread
    let e = old::content::fetch(&me, &[src], &t.root, Arc::new(old::content::MemoryStore::default()));
    assert!(e.is_err(), "0.8 read a tree index");
}

#[test]
fn manifests_cross_versions() {
    let user = Keypair::generate_ed25519();
    let now = crate::now_ms();
    let root = content::add_bytes(&MemoryStore::default(), b"<h1>hi</h1>").unwrap().root;
    // signed by 0.8, checked by 0.9
    let draft = old::content::ManifestDraft {
        id: "site".into(),
        version: 4,
        entries: vec![old::content::ManifestEntry { path: "index.html".into(), root: content::hex(&root), size: 11, meta: b"text/html".to_vec() }],
        revoked: vec![content::hex(&[1u8; 32])],
        ..Default::default()
    };
    let m8 = old::content::Manifest::sign(&user, draft, now).unwrap();
    let json8 = serde_json::to_string(&m8).unwrap();
    let m9: Manifest = serde_json::from_str(&json8).unwrap();
    m9.verify(now).unwrap();
    assert_eq!(serde_json::to_string(&m9).unwrap(), json8, "the same bytes after a round trip");
    assert_eq!(m9.entry("index.html").unwrap().size, 11);

    // a v1 manifest signed by 0.9, checked by 0.8
    let v1 = Manifest::sign(&user, ManifestDraft::new("site", 5).entry(ManifestEntry::new("index.html", &root, 11)), now).unwrap();
    let back: old::content::Manifest = serde_json::from_str(&serde_json::to_string(&v1).unwrap()).unwrap();
    back.verify(now).unwrap();

    // a sealed (v2) manifest is cleanly refused by 0.8
    let sealed = ManifestDraft::new("vault", 1).entry(ManifestEntry::new("a", &root, 11).with_sealed(SealedEntry::new(1, 1, vec![7; 48])));
    let v2 = Manifest::sign(&user, sealed, now).unwrap();
    let parsed: Result<old::content::Manifest, _> = serde_json::from_str(&serde_json::to_string(&v2).unwrap());
    assert!(parsed.is_err() || parsed.unwrap().verify(now).is_err(), "0.8 accepted a v2 manifest");
}
