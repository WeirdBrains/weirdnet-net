//! Content benchmarks at model scale (run with `--release`): chunking and hashing speed,
//! index size against [`content::MAX_INDEX`], `DirStore` file counts and overhead, and fetch
//! throughput from one or several local sources over TCP on the loopback interface.
//!
//! ```text
//! content_bench gen PATH BYTES [SEED]        write BYTES of deterministic noise
//! content_bench scan SRC read|cdc|full       SRC: a file or gen:BYTES (generated in memory)
//! content_bench add PATH STORE               chunk PATH into a DirStore
//! content_bench stat STORE                   files, bytes and disk blocks in a DirStore
//! content_bench read STORE ROOT              write the file out of the store, hashing it
//! content_bench hash PATH                    BLAKE3 of a file
//! content_bench serve STORE PORT SEED        serve the store on 127.0.0.1:PORT
//! content_bench mkindex BYTES STORE         store only the index of BYTES of noise
//! content_bench provide COUNT               announce COUNT content roots from one node
//! content_bench relaycheck PORT [external]   does a relay on a loopback address grant reservations
//! content_bench fetch ROOT STORE ADDR...     fetch ROOT into STORE from /ip4/…/p2p/… sources
//!                                            (STORE null: check and drop the chunks)
//! ```
//!
//! Each command prints one JSON line with wall time, CPU time and peak memory (Linux only).
use libp2p::multiaddr::Protocol;
use serde::{Deserialize, Serialize};
use std::io::{BufReader, Read, Write};
use std::sync::Arc;
use std::time::Instant;
use weirdnet_net::content::{self, ChunkStore, DirStore, Source};
use weirdnet_net::{DiscoveryMode, Handler, Keypair, Multiaddr, Node, NodeConfig, PeerId, WEIRDNET};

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

/// Chunks a [`content::MAX_INDEX`]-sized index can list.
const CAP_CHUNKS: u64 = ((content::MAX_INDEX - 24) / 36) as u64;

/// Deterministic noise (xorshift64*), `len` bytes.
struct Noise {
    x: u64,
    left: u64,
}

impl Noise {
    fn new(len: u64, seed: u64) -> Self {
        Noise { x: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1, left: len }
    }
}

impl Read for Noise {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (buf.len() as u64).min(self.left) as usize & !7;
        let n = if n == 0 { (buf.len() as u64).min(self.left) as usize } else { n };
        for c in buf[..n].chunks_mut(8) {
            self.x ^= self.x >> 12;
            self.x ^= self.x << 25;
            self.x ^= self.x >> 27;
            let v = self.x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Peak resident memory (KiB) and CPU seconds (user, system) of this process.
fn usage() -> (u64, f64, f64) {
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
        .unwrap_or(0);
    let (u, s) = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let rest = s.rsplit_once(')')?.1.split_whitespace().collect::<Vec<_>>();
            Some((rest.get(11)?.parse::<f64>().ok()? / 100.0, rest.get(12)?.parse::<f64>().ok()? / 100.0))
        })
        .unwrap_or((0.0, 0.0));
    (hwm, u, s)
}

fn report(cmd: &str, t: Instant, bytes: u64, extra: serde_json::Value) {
    let secs = t.elapsed().as_secs_f64();
    let (hwm, user, sys) = usage();
    let mut v = serde_json::json!({
        "cmd": cmd, "bytes": bytes, "secs": (secs * 1000.0).round() / 1000.0,
        "mib_s": ((bytes as f64 / 1048576.0 / secs) * 10.0).round() / 10.0,
        "cpu_user": user, "cpu_sys": sys, "peak_rss_mib": hwm / 1024,
    });
    if let (Some(m), serde_json::Value::Object(e)) = (v.as_object_mut(), extra) {
        m.extend(e);
    }
    println!("{v}");
}

fn source(s: &str) -> Box<dyn Read> {
    match s.strip_prefix("gen:") {
        Some(n) => Box::new(Noise::new(n.parse().expect("gen:BYTES"), 1)),
        None => Box::new(BufReader::with_capacity(8 << 20, std::fs::File::open(s).expect("open"))),
    }
}

fn node(listen: Vec<Multiaddr>, key: Keypair) -> N {
    let cfg = NodeConfig { listen, mdns: false, discovery: DiscoveryMode::Disabled, ..Default::default() };
    Node::start(&WEIRDNET, key, cfg, Arc::new(H)).expect("node")
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| a.get(i).map(String::as_str).unwrap_or_else(|| panic!("missing argument {i}; see the module docs"));
    let t = Instant::now();
    match arg(0) {
        "gen" => {
            let len: u64 = arg(2).parse().expect("BYTES");
            let seed = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
            let mut f = std::io::BufWriter::with_capacity(8 << 20, std::fs::File::create(arg(1)).expect("create"));
            std::io::copy(&mut Noise::new(len, seed), &mut f).expect("write");
            f.into_inner().expect("flush").sync_all().expect("sync");
            report("gen", t, len, serde_json::json!({}));
        }
        "scan" => {
            let mode = arg(2);
            let mut r = source(arg(1));
            let (mut n, mut total, mut crossed) = (0u64, 0u64, None);
            if mode == "read" {
                let mut buf = vec![0u8; 8 << 20];
                loop {
                    let k = r.read(&mut buf).expect("read");
                    if k == 0 {
                        break;
                    }
                    total += k as u64;
                }
            } else {
                let hash = mode == "full";
                total = content::chunk::chunks(r, |c| {
                    if hash {
                        std::hint::black_box(blake3::hash(c));
                    }
                    n += 1;
                    if n == CAP_CHUNKS + 1 && crossed.is_none() {
                        crossed = Some(total);
                    }
                    total += c.len() as u64;
                    Ok(())
                })
                .expect("chunk");
            }
            let avg = total.checked_div(n).unwrap_or(0);
            report(
                "scan",
                t,
                total,
                serde_json::json!({
                    "mode": mode, "chunks": n, "avg_chunk": avg, "index_bytes": 24 + 36 * n,
                    "over_max_index": 24 + 36 * n > content::MAX_INDEX as u64,
                    "cap_chunks": CAP_CHUNKS, "max_index_exceeded_at_byte": crossed,
                }),
            );
        }
        "add" => {
            let store = DirStore::new(arg(2)).expect("store");
            let f = BufReader::with_capacity(8 << 20, std::fs::File::open(arg(1)).expect("open"));
            let idx = content::add_reader(&store, f).expect("add");
            let ib = store.get(&idx.root).map(|b| b.len()).unwrap_or(0);
            report(
                "add",
                t,
                idx.size,
                serde_json::json!({
                    "chunks": idx.chunks, "root": content::hex(&idx.root), "tree": idx.tree, "index_bytes": ib,
                    "over_max_index": ib > content::MAX_INDEX,
                }),
            );
        }
        "stat" => {
            let (mut files, mut len, mut blocks) = (0u64, 0u64, 0u64);
            for d in std::fs::read_dir(arg(1)).expect("dir").flatten() {
                for f in std::fs::read_dir(d.path()).into_iter().flatten().flatten() {
                    if let Ok(m) = f.metadata() {
                        files += 1;
                        len += m.len();
                        blocks += disk_bytes(&m);
                    }
                }
            }
            report(
                "stat",
                t,
                len,
                serde_json::json!({
                    "files": files, "disk_bytes": blocks,
                    "overhead_pct": ((blocks as f64 / len.max(1) as f64 - 1.0) * 1000.0).round() / 10.0,
                }),
            );
        }
        "read" => {
            let store = DirStore::new(arg(1)).expect("store");
            let root = content::parse_hash(arg(2)).expect("root");
            let size = content::index(&store, &root).expect("index").file().size;
            let mut h = blake3::Hasher::new();
            content::write_to(&store, &root, &mut h).expect("read");
            report("read", t, size, serde_json::json!({ "blake3": h.finalize().to_hex().to_string() }));
        }
        "hash" => {
            let mut h = blake3::Hasher::new();
            let n = std::io::copy(&mut source(arg(1)), &mut h).expect("read");
            report("hash", t, n, serde_json::json!({ "blake3": h.finalize().to_hex().to_string() }));
        }
        "serve" => {
            let seed: u8 = arg(3).parse().expect("SEED");
            let n =
                node(vec![format!("/ip4/127.0.0.1/tcp/{}", arg(2)).parse().expect("port")], Keypair::ed25519_from_bytes([seed; 32]).expect("key"));
            let store: Arc<dyn ChunkStore> = Arc::new(DirStore::new(arg(1)).expect("store"));
            let _s = content::serve(&n, store, content::ServeOptions::new(content::AllowAll)).expect("serve");
            println!("{}", serde_json::json!({ "cmd": "serve", "peer": n.peer_id().to_string() }));
            std::io::stdout().flush().ok();
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        "fetch" => {
            let root = content::parse_hash(arg(1)).expect("root");
            let store: Arc<dyn ChunkStore> = if arg(2) == "null" { Arc::new(Discard(root)) } else { Arc::new(DirStore::new(arg(2)).expect("store")) };
            let sources: Vec<Source> = a[3..]
                .iter()
                .map(|s| {
                    let mut m: Multiaddr = s.parse().expect("address");
                    let Some(Protocol::P2p(peer)) = m.pop() else { panic!("{s}: needs /p2p/ID") };
                    Source::new(peer).addrs([m])
                })
                .collect();
            let n = node(vec!["/ip4/127.0.0.1/tcp/0".parse().expect("listen")], Keypair::generate_ed25519());
            let had = content::index(&*store, &root).ok().map(|i| i.chunks().filter(|c| c.as_ref().is_ok_and(|c| store.has(&c.hash))).count());
            let t = Instant::now();
            let r = content::fetch(&n, &sources, &root, store);
            match r {
                Ok((idx, st)) => {
                    let from: Vec<u64> = sources.iter().map(|s| st.from.get(&s.peer).copied().unwrap_or(0)).collect();
                    report(
                        "fetch",
                        t,
                        st.bytes,
                        serde_json::json!({
                            "ok": true, "chunks_total": idx.chunks, "chunks_fetched": st.chunks,
                            "chunks_already_here": had, "sources": sources.len(), "per_source": from,
                        }),
                    );
                }
                Err(e) => report("fetch", t, 0, serde_json::json!({ "ok": false, "error": e.to_string() })),
            }
        }
        "provide" => {
            // how many content roots one node can announce (the DHT store's provided-key cap)
            let count: usize = arg(1).parse().expect("COUNT");
            let cfg = NodeConfig { listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("listen")], mdns: false, ..Default::default() };
            let n: N = Node::start(&WEIRDNET, Keypair::generate_ed25519(), cfg, Arc::new(H)).expect("node");
            let (mut ok, mut first_err) = (0usize, None);
            for i in 0..count {
                let root = *blake3::hash(&(i as u64).to_le_bytes()).as_bytes();
                match n.provide(&content::provider_key(&root)) {
                    Ok(()) => ok += 1,
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(format!("key {i}: {e}"));
                        }
                    }
                }
            }
            report("provide", t, 0, serde_json::json!({ "asked": count, "accepted": ok, "first_error": first_err }));
        }
        "relaycheck" => {
            // a relay on a non-routable address with and without NodeConfig::external
            let port: u16 = arg(1).parse().expect("PORT");
            let with_external = a.get(2).is_some_and(|s| s == "external");
            let listen: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}").parse().expect("addr");
            let rk = Keypair::ed25519_from_bytes([77; 32]).expect("key");
            let rcfg = NodeConfig {
                listen: vec![listen.clone()],
                mdns: false,
                discovery: DiscoveryMode::Disabled,
                relay_server: true,
                external: if with_external { vec![listen.clone()] } else { vec![] },
                ..Default::default()
            };
            let relay: N = Node::start(&WEIRDNET, rk, rcfg, Arc::new(H)).expect("relay");
            std::thread::sleep(std::time::Duration::from_secs(1));
            let raddr = listen.with(Protocol::P2p(relay.peer_id()));
            let ccfg = NodeConfig { listen: vec![], mdns: false, discovery: DiscoveryMode::Disabled, relays: vec![raddr], ..Default::default() };
            let client: N = Node::start(&WEIRDNET, Keypair::generate_ed25519(), ccfg, Arc::new(H)).expect("client");
            std::thread::sleep(std::time::Duration::from_secs(10));
            report(
                "relaycheck",
                t,
                0,
                serde_json::json!({
                    "relay_external_configured": with_external, "relay_external": relay.status().external,
                    "client_reservations": client.status().reservations, "client_listening": client.status().listening,
                }),
            );
        }
        "mkindex" => {
            // the index of BYTES of generated noise, stored alone (no chunks): enough to serve
            // and fetch an index past MAX_INDEX without writing the file
            let len: u64 = arg(1).parse().expect("BYTES");
            let store = DirStore::new(arg(2)).expect("store");
            let mut chunks = vec![];
            content::chunk::chunks(Noise::new(len, 1), |c| {
                chunks.push((c.len() as u32, *blake3::hash(c).as_bytes()));
                Ok(())
            })
            .expect("chunk");
            let idx = content::FileIndex { size: len, chunks };
            let enc = idx.encode();
            store.put(&idx.root(), &enc).expect("put");
            report(
                "mkindex",
                t,
                len,
                serde_json::json!({
                    "chunks": idx.chunks.len(), "root": idx.root_hex(), "index_bytes": enc.len(),
                    "over_max_index": enc.len() > content::MAX_INDEX,
                }),
            );
        }
        c => panic!("unknown command {c}; see the module docs"),
    }
}

/// Keeps only the index (the fetched chunks are checked, counted and dropped): the network
/// and hashing cost of a fetch without the store's.
struct Discard(content::Hash);

impl ChunkStore for Discard {
    fn get(&self, h: &content::Hash) -> Option<Vec<u8>> {
        (*h == self.0).then(|| INDEX.lock().ok()?.clone()).flatten()
    }
    fn put(&self, h: &content::Hash, bytes: &[u8]) -> std::io::Result<()> {
        if *h == self.0
            && let Ok(mut i) = INDEX.lock()
        {
            *i = Some(bytes.to_vec());
        }
        Ok(())
    }
    fn has(&self, h: &content::Hash) -> bool {
        *h == self.0 && INDEX.lock().is_ok_and(|i| i.is_some())
    }
}

static INDEX: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

#[cfg(unix)]
fn disk_bytes(m: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    m.blocks() * 512
}

#[cfg(not(unix))]
fn disk_bytes(m: &std::fs::Metadata) -> u64 {
    m.len()
}
