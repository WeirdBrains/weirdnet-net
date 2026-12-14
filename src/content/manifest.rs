//! Signed manifests: what a user (or a set of delegates) publishes under an id the application
//! chooses, version by version: paths with their file roots, sizes and the app's own metadata,
//! and roots no longer to be served.
//!
//! - **v1**: signed by one user key ([`Manifest::sign`]). Unchanged from earlier releases:
//!   every new field is left out of the signed bytes when empty, so a v1 manifest signed by an
//!   earlier release verifies here, and one signed here verifies there.
//! - **v2**: anything v1 can't say: sealed entries ([`ManifestEntry::sealed`]), a next delegate
//!   set, or k-of-n signatures by a [`Delegates`] set the application keeps
//!   ([`Manifest::sign_part`], [`Manifest::assemble`], [`Manifest::verify_with`]). There is no
//!   genesis record: the id stays the application's, and the application says which delegate
//!   set is in force. Earlier releases refuse v2 manifests ("unknown version"); none is ever
//!   taken for a v1 one, so a sealed entry is never served to a peer that would treat it as
//!   plain.
use super::{Hash, hex, unhex};
use crate::error::{NetError, Result};
use crate::member::MemberRevocation;
use crate::user::{decode_public, user_id};
use libp2p::identity::Keypair;
use serde::{Deserialize, Serialize};

const DOMAIN: &str = "weirdnet/content/manifest/1";
const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;
/// The most delegate keys a set may have.
pub const MAX_DELEGATES: usize = 64;

/// How a sealed file's chunks are encrypted, and the per-chunk keys a reader needs (v2 only).
///
/// A sealed file's chunks are encrypted before they are chunk-hashed, so the index lists
/// ciphertext hashes and any peer can store, check and serve them. `chunk_keys` is the list of
/// each chunk's plaintext BLAKE3 hash (from which its key is derived with the resource key),
/// encrypted with the resource key of `key_epoch`: a member decrypts the list, then each chunk.
/// Chunk keys are derived per resource, so equal plaintext chunks are visible as equal only
/// within one resource, and a new resource key after a revocation changes every root.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SealedEntry {
    /// The encryption scheme (1: XChaCha20-Poly1305 with HKDF-derived chunk keys).
    pub scheme: u16,
    /// Which resource key (by the application's numbering) the file is sealed with.
    pub key_epoch: u64,
    /// The encrypted per-chunk key list.
    #[serde(default, with = "serde_bytes_vec")]
    pub chunk_keys: Vec<u8>,
}

impl SealedEntry {
    pub fn new(scheme: u16, key_epoch: u64, chunk_keys: Vec<u8>) -> Self {
        SealedEntry { scheme, key_epoch, chunk_keys }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ManifestEntry {
    /// A relative path with `/` separators (no `..`, no empty parts).
    pub path: String,
    /// The file's root (hex).
    pub root: String,
    pub size: u64,
    /// The application's metadata, opaque here.
    #[serde(default, with = "serde_bytes_vec")]
    pub meta: Vec<u8>,
    /// The file is sealed (makes the manifest v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<SealedEntry>,
}

impl ManifestEntry {
    pub fn new(path: impl Into<String>, root: &Hash, size: u64) -> Self {
        ManifestEntry { path: path.into(), root: hex(root), size, meta: vec![], sealed: None }
    }

    pub fn with_meta(mut self, meta: Vec<u8>) -> Self {
        self.meta = meta;
        self
    }

    pub fn with_sealed(mut self, sealed: SealedEntry) -> Self {
        self.sealed = Some(sealed);
        self
    }
}

/// What goes into a [`Manifest`] before it is signed.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ManifestDraft {
    pub id: String,
    pub version: u64,
    pub entries: Vec<ManifestEntry>,
    /// Roots (hex) no longer to be served.
    pub revoked: Vec<String>,
    pub member_revocations: Vec<MemberRevocation>,
    /// The delegate set that signs the next versions (makes the manifest v2).
    pub next_delegates: Option<Delegates>,
}

impl ManifestDraft {
    pub fn new(id: impl Into<String>, version: u64) -> Self {
        ManifestDraft { id: id.into(), version, ..Default::default() }
    }

    pub fn entry(mut self, e: ManifestEntry) -> Self {
        self.entries.push(e);
        self
    }
}

/// A k-of-n set of user keys that signs a manifest id's versions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Delegates {
    /// How many of the keys must sign.
    pub threshold: u8,
    /// User public keys (protobuf encoding).
    pub keys: Vec<Vec<u8>>,
}

impl Delegates {
    pub fn new(threshold: u8, keys: Vec<Vec<u8>>) -> Self {
        Delegates { threshold, keys }
    }

    /// The set's id: the BLAKE3 hash (hex) of its threshold and sorted keys.
    pub fn id(&self) -> String {
        let mut keys = self.keys.clone();
        keys.sort();
        keys.dedup();
        let mut h = blake3::Hasher::new();
        h.update(b"weirdnet/content/delegates/1\n");
        h.update(&[self.threshold]);
        for k in &keys {
            h.update(&(k.len() as u32).to_be_bytes());
            h.update(k);
        }
        hex(h.finalize().as_bytes())
    }

    /// The members' user ids.
    pub fn user_ids(&self) -> Vec<String> {
        self.keys.iter().filter_map(|k| decode_public(k).ok()).map(|k| user_id(&k)).collect()
    }

    fn check(&self) -> Result<()> {
        let mut keys = self.keys.clone();
        keys.sort();
        keys.dedup();
        if keys.len() != self.keys.len() || keys.is_empty() || keys.len() > MAX_DELEGATES {
            return Err(NetError::invalid("delegates", format!("1 to {MAX_DELEGATES} distinct keys")));
        }
        if self.threshold == 0 || self.threshold as usize > keys.len() {
            return Err(NetError::invalid("delegates", "the threshold must be 1 to the number of keys"));
        }
        for k in &self.keys {
            decode_public(k)?;
        }
        Ok(())
    }
}

/// One delegate's signature over a v2 manifest.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ManifestSig {
    /// The delegate's user public key (protobuf encoding).
    pub key: Vec<u8>,
    pub sig: Vec<u8>,
}

impl ManifestSig {
    pub fn new(key: Vec<u8>, sig: Vec<u8>) -> Self {
        ManifestSig { key, sig }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Manifest {
    pub v: u8,
    /// What the manifest is of (a site, a project, a folder), chosen by its owner.
    pub id: String,
    /// Grows with every new manifest of this id.
    pub version: u64,
    /// The signing user (empty in a manifest signed by delegates).
    pub user_id: String,
    pub user_key: Vec<u8>,
    pub entries: Vec<ManifestEntry>,
    /// Roots that must no longer be served or fetched under this id.
    pub revoked: Vec<String>,
    /// The owner's membership revocations for this resource (W3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_revocations: Vec<MemberRevocation>,
    /// v2: the id ([`Delegates::id`]) of the delegate set that signed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegates: Option<String>,
    /// v2: the set that signs the next versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_delegates: Option<Delegates>,
    pub issued_at: i64,
    /// The single user's signature (empty in a manifest signed by delegates).
    pub sig: Vec<u8>,
    /// v2: the delegates' signatures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sigs: Vec<ManifestSig>,
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        super::unhex(&s).ok_or_else(|| serde::de::Error::custom("not hex"))
    }
}

fn check_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 4096
        && !p.starts_with('/')
        && !p.contains('\\')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains('\0'))
}

impl Manifest {
    fn body(&self) -> Vec<u8> {
        let mut m = self.clone();
        m.sig = vec![];
        m.sigs = vec![];
        let mut v = DOMAIN.as_bytes().to_vec();
        v.push(b'\n');
        v.extend(serde_json::to_vec(&m).unwrap_or_default());
        v
    }

    fn needs_v2(entries: &[ManifestEntry], next: &Option<Delegates>) -> bool {
        next.is_some() || entries.iter().any(|e| e.sealed.is_some())
    }

    fn unsigned(draft: ManifestDraft, now: i64) -> Manifest {
        let ManifestDraft { id, version, mut entries, revoked, member_revocations, next_delegates } = draft;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let v = if Self::needs_v2(&entries, &next_delegates) { 2 } else { 1 };
        Manifest { v, id, version, entries, revoked, member_revocations, next_delegates, issued_at: now, ..Default::default() }
    }

    /// Sign a manifest with the user key (v1, or v2 if it has sealed entries or a next
    /// delegate set).
    pub fn sign(user: &Keypair, draft: ManifestDraft, now: i64) -> Result<Manifest> {
        let mut m = Self::unsigned(draft, now);
        m.user_id = user_id(&user.public());
        m.user_key = user.public().encode_protobuf();
        m.check_fields()?;
        m.sig = user.sign(&m.body()).map_err(|e| NetError::Crypto(format!("manifest: {e}")))?;
        Ok(m)
    }

    fn delegated(draft: ManifestDraft, delegates: &Delegates, issued_at: i64) -> Result<Manifest> {
        delegates.check()?;
        let mut m = Self::unsigned(draft, issued_at);
        m.v = 2;
        m.delegates = Some(delegates.id());
        Ok(m)
    }

    /// One delegate's signature over a draft. Every delegate signs the same draft with the same
    /// `issued_at`.
    pub fn sign_part(user: &Keypair, draft: &ManifestDraft, delegates: &Delegates, issued_at: i64) -> Result<ManifestSig> {
        let key = user.public().encode_protobuf();
        if !delegates.keys.contains(&key) {
            return Err(NetError::invalid("manifest", "the key is not one of the delegates"));
        }
        let m = Self::delegated(draft.clone(), delegates, issued_at)?;
        m.check_fields()?;
        let sig = user.sign(&m.body()).map_err(|e| NetError::Crypto(format!("manifest: {e}")))?;
        Ok(ManifestSig { key, sig })
    }

    /// A v2 manifest from a draft and at least the threshold of delegates' signatures.
    pub fn assemble(draft: ManifestDraft, delegates: &Delegates, sigs: Vec<ManifestSig>, issued_at: i64) -> Result<Manifest> {
        let mut m = Self::delegated(draft, delegates, issued_at)?;
        m.sigs = sigs;
        m.check_fields()?;
        m.check_sigs(delegates)?;
        Ok(m)
    }

    fn check_fields(&self) -> Result<()> {
        let bad = |m: String| NetError::invalid("manifest", m);
        let delegated = self.delegates.is_some();
        match self.v {
            1 if delegated || self.next_delegates.is_some() || !self.sigs.is_empty() || self.entries.iter().any(|e| e.sealed.is_some()) => {
                return Err(bad("v2 fields in a v1 manifest".into()));
            }
            1 | 2 => {}
            _ => return Err(bad("unknown version".into())),
        }
        if self.v == 2 && !delegated && !Self::needs_v2(&self.entries, &self.next_delegates) {
            return Err(bad("a v2 manifest with nothing v1 can't say".into()));
        }
        if delegated && (!self.user_id.is_empty() || !self.user_key.is_empty() || !self.sig.is_empty()) {
            return Err(bad("a manifest signed by delegates has no single signer".into()));
        }
        if !delegated && !self.sigs.is_empty() {
            return Err(bad("delegate signatures without a delegate set".into()));
        }
        if let Some(n) = &self.next_delegates {
            n.check()?;
        }
        if self.id.is_empty() || self.id.len() > 256 {
            return Err(bad("id: 1 to 256 bytes".into()));
        }
        let mut last: Option<&str> = None;
        for e in &self.entries {
            if !check_path(&e.path) {
                return Err(bad(format!("bad path `{}`", e.path)));
            }
            if last.is_some_and(|l| l >= e.path.as_str()) {
                return Err(bad(format!("`{}` repeated or out of order", e.path)));
            }
            last = Some(&e.path);
            if unhex(&e.root).is_none_or(|r| r.len() != 32) {
                return Err(bad(format!("`{}`: bad root", e.path)));
            }
        }
        for r in &self.member_revocations {
            if !delegated && r.issuer_id != self.user_id {
                return Err(bad("a member revocation is not the owner's".into()));
            }
            r.verify()?;
        }
        if self.revoked.iter().any(|r| unhex(r).is_none_or(|r| r.len() != 32)) {
            return Err(bad("bad revoked root".into()));
        }
        Ok(())
    }

    fn check_sigs(&self, delegates: &Delegates) -> Result<()> {
        delegates.check()?;
        if self.delegates.as_deref() != Some(delegates.id().as_str()) {
            return Err(NetError::invalid("manifest", "signed under another delegate set"));
        }
        let body = self.body();
        let mut good: Vec<&[u8]> = vec![];
        for s in &self.sigs {
            if delegates.keys.contains(&s.key) && !good.contains(&s.key.as_slice()) && decode_public(&s.key).is_ok_and(|k| k.verify(&body, &s.sig)) {
                good.push(&s.key);
            }
        }
        if good.len() < delegates.threshold as usize {
            return Err(NetError::invalid("manifest", format!("{} of {} delegate signatures needed", good.len(), delegates.threshold)));
        }
        let ids = delegates.user_ids();
        if self.member_revocations.iter().any(|r| !ids.contains(&r.issuer_id)) {
            return Err(NetError::invalid("manifest", "a member revocation is not a delegate's"));
        }
        Ok(())
    }

    /// Check a single-signer manifest (v1, or v2 without delegates): the fields, the signature
    /// and that the key is the user id's. A manifest signed by delegates needs
    /// [`verify_with`](Self::verify_with).
    pub fn verify(&self, now: i64) -> Result<()> {
        self.check_fields()?;
        if self.delegates.is_some() {
            return Err(NetError::invalid("manifest", "signed by delegates: check it against their set"));
        }
        let key = decode_public(&self.user_key)?;
        if user_id(&key) != self.user_id {
            return Err(NetError::invalid("manifest", "the user id does not match the key"));
        }
        if self.issued_at > now + CLOCK_SKEW_MS {
            return Err(NetError::invalid("manifest", "from the future"));
        }
        if !key.verify(&self.body(), &self.sig) {
            return Err(NetError::invalid("manifest", "bad signature"));
        }
        Ok(())
    }

    /// Check a manifest against the delegate set the application holds in force for its id
    /// (a single-signer manifest passes if its signer is one of the set and the threshold is 1).
    pub fn verify_with(&self, delegates: &Delegates, now: i64) -> Result<()> {
        if self.delegates.is_none() {
            self.verify(now)?;
            if delegates.threshold > 1 || !delegates.keys.contains(&self.user_key) {
                return Err(NetError::invalid("manifest", "not signed by enough of the delegates"));
            }
            return Ok(());
        }
        self.check_fields()?;
        if self.issued_at > now + CLOCK_SKEW_MS {
            return Err(NetError::invalid("manifest", "from the future"));
        }
        self.check_sigs(delegates)
    }

    /// Whether this replaces `older`: same id and signer (the same user, or both signed by
    /// delegates), a higher version.
    pub fn supersedes(&self, older: &Manifest) -> bool {
        self.id == older.id && self.user_id == older.user_id && self.version > older.version
    }

    pub fn entry(&self, path: &str) -> Option<&ManifestEntry> {
        self.entries.binary_search_by(|e| e.path.as_str().cmp(path)).ok().map(|i| &self.entries[i])
    }

    /// Whether `root` was revoked here.
    pub fn is_revoked(&self, root: &Hash) -> bool {
        let h = hex(root);
        self.revoked.contains(&h)
    }
}
