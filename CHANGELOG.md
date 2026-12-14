# Changelog

All notable changes to weirdnet-net are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.9.0] - 2026-12-14

### Added

- A tree index (`WNCIDX02`) for files past the flat index's reach: `IndexFormat` (`Compat`, the default, keeps the flat index up to `COMPAT_MAX_CHUNKS` = 1,864,134 chunks, so every root 0.8 can make is unchanged; `Tree`), `FileRef`, `IndexReader` (`open` takes `&dyn ChunkStore`), `LEAF_CHUNKS`, `FANOUT`, `MAX_DEPTH`, `COMPAT_MAX_INDEX` and `compat_is_flat`. The tree layout is frozen and pinned by test vectors.
- `add_reader_with` with `AddOptions` (`format`, `store_chunks`, `sha256`, a byte observer) and `AddReport`.
- `Fetch` (`start`, `progress`, `add_source`, `add_root`, `cancel`, `done`, `wait`), `FetchRequest` with `RootRequest`s (range, resource, `ChunkSink`), `FetchOptions` (deadline, `RelayUse`), `Progress` (with `present`), `SourceProgress` and `FetchError`.
- `ServePolicy` (`decide`, `served`), `AllowAll`, `DenyAll`, `MembershipPolicy` and `Resource`, `ServeOptions` (policy, `decision_ttl`, `accept_protocol_1`, per-peer limits), `ServeRequest`, `Requested`, `Route`, `Decision`, `Hello` (memberships, an opaque credential, a resource), and `Server::invalidate`, `invalidate_all` and `options`.
- v2 manifests signed by k of n delegates: `Delegates`, `ManifestSig`, `Manifest::sign_part`, `assemble` and `verify_with`, `next_delegates`, and `SealedEntry` on `ManifestEntry`. The manifest id stays the one the application chose.
- `HandleCache`: the bounded set of open files a file-backed store reads from, now public.
- Review fixes before the 0.9 freeze: `Decision`, `Source`, `FileRef`, `ChunkRef`, `ChunkAt`, `IndexFormat`, `Delegates` and `ManifestSig` are `#[non_exhaustive]` (with `Source::new(peer).addrs(..)`, `ChunkRef::new`, `ChunkAt::new` and `ManifestSig::new`); dropping a `Fetch` stops it (`Fetch::detach` lets it finish, `Fetch::is_finished` says whether it has); `Stream::relay` names the relay a stream goes through.

### Changed

- Breaking: `add_reader` and `add_bytes` return `FileRef`; `index` returns an `IndexReader`; `complete`, `write_to` and `read_range` take a root; `complete` returns a `Result`.
- Breaking: `fetch`, `fetch_async`, `fetch_range` and `fetch_range_async` return `FileRef` and `FetchError` (it converts into `NetError`).
- Breaking: `serve` takes `impl Into<ServeOptions>`; an `Allow` closure converts (asked on every request, as before), and `ServeOptions::allow` wraps a closure. The default options deny everything.
- Breaking: `Manifest`, `ManifestEntry`, `ManifestDraft`, `FetchStats` and the new option and request types are `#[non_exhaustive]` with constructors; `Manifest` and `ManifestEntry` gain fields that v1 manifests leave out, so v1 manifests keep their bytes and signatures.

### Fixed

- A fetch refuses a chunk whose length differs from the length the index states, before storing it (`FetchError::Invalid`), so a malicious index can't make a placed store write past a chunk.
- `RelayUse::Never` and `Listed` are enforced on the connection a stream actually opened on (and after it moves), including for sources with no addresses.
- `Fetch::add_root` returns `false` once the fetch has ended in any way, not only after success.
- `Server::invalidate(peer, Some(root))` also forgets the peer's protocol-1 (hash-keyed) decisions, so a resume after access was revoked is refused; the decision cache key covers the resource and hashes of the credential and of what was presented, so a credential is never answered by an earlier decision made without it.

## [0.8.5] - 2026-12-14

### Added

- `Node::set_dht_mode` with `DhtMode::{Auto, Server, Client}`, and `Node::dht_server`: a node can serve the DHT without a confirmed public address (a LAN or private DHT).
- `Status::relay_advertising()` and `Event::RelayNotAdvertising`: whether a relay server has an external address to put in reservations, and why not.
- `ChunkStore::get_at`, `put_at` and `have_map` with default implementations, and `ChunkRef`, `ChunkAt`, `HaveMap` and `FileIndex::chunk_refs`. Fetches check `have_map` before asking for chunks and store chunks with `put_at` (indexes with `put`); `write_to` and `read_range` read with `get_at`.
- `Protocol` (libp2p's multiaddr protocol) is re-exported at the crate root.

### Changed

- Chunking is about 2.5 times faster (in place, summing only the bytes that can end a chunk). Chunk boundaries, and so roots, are unchanged; test vectors from 0.8.4 pin them.

### Fixed

- A relay server with no configured external address, listening only on private or loopback addresses, never handed out reservations clients accept. It now takes an address that two or more peers report seeing it at over direct connections, on a port it listens on.

## [0.8.4] - 2026-12-14

### Added

- `Node::provide_many`, `Node::set_provide_limits` and `Node::provide_status`, with `ProvideLimits` and `ProvideStatus`.

### Changed

- A node can provide any number of DHT keys (content roots), not 1024. Keys it keeps for other peers have their own limit (65,536 by default), and value records 4,096.
- Provided keys are announced and republished a few at a time (10 per second, 16 at once by default) instead of all at once, new keys first.

### Fixed

- Any number of provided DHT keys, announced a few at a time

## [0.8.3] - 2026-11-26

### Fixed

- An accepted stream that both sides have ended stops counting against `Limits::max_streams` right away, instead of until its driver finishes lingering.

## [0.8.2] - 2026-11-21

### Changed

- Package metadata and docs follow the WeirdBrains public-content rules (Weird Brains LLC as the copyright holder, m3talsmith as the author, no machine details). No code or API changes.

## [0.8.1] - 2026-11-19

### Added

- Android: `android::init_context` and the `android_context_init!` macro, which exports an app's JNI init method, so every Weirdnet Android app sets up `ndk-context` (needed by hickory-resolver's system DNS) the same way instead of carrying its own copy. The macro expands to nothing on other targets.

## [0.8.0] - 2026-11-18

### Changed

- Breaking (wire): requests and responses (`Node<Q, R>` and the names protocol) are encoded
  by the new `wire` codec. Every byte field (`Vec<u8>`, `[u8; N]`, any non-empty sequence
  of `u8`) is one CBOR byte string (major type 2) instead of an array of integers, with or
  without `serde_bytes`; everything else is laid out as before. A 240 KiB byte field takes
  245,771 bytes on the wire instead of 468,352. Nodes on 0.8 and earlier versions cannot
  decode each other's requests.
- Breaking (wire): `WEIRDNET` uses `/weirdnet/net/2` and `/weirdnet/names/2` (were `/1`),
  so a 0.8 node and an older one fail to negotiate instead of failing to decode.

### Added

- `wire::{to_vec, from_slice, Codec}`. Reading refuses truncated input, trailing bytes,
  lengths past the end, indefinite lengths, tags, and nesting deeper than `MAX_DEPTH`.

### Migration

- Upgrade every node that talks to each other together. Apps with their own `Profile` bump
  its `protocol` and `names` ids (for example `/myapp/net/1` → `/myapp/net/2`) in the same
  release.
- Types that already used `serde_bytes` or a bytes visitor keep working. A `PeerId` (or
  another type that only accepts `visit_bytes`) inside an internally tagged, adjacently
  tagged or untagged enum, or a `flatten`ed struct, cannot be read: carry it as a string
  there.
- Nothing under a signature changes: certificates, records and tokens are signed over JSON.

## [0.7.0] - 2026-11-18

### Changed

- Breaking: `WEIRDNET` has no link scheme (`join_link`, `answer_link` and `link_mark` are
  empty), so the library never makes bare `weirdnet://join/` or `weirdnet://answer/` links.
- Breaking: `Profile::link` returns `Result<String>`. It fails when the profile has no link
  scheme or uses the reserved `weirdnet://`.
- `parse_token` refuses links on `weirdnet://` (`RESERVED_LINK_SCHEME`), in any profile.

### Migration

- Apps that show invitation links set their own scheme in their profile:
  `Profile { join_link: "weirdnet-<app>://join/", answer_link: "weirdnet-<app>://answer/",
  link_mark: "weirdnet-<app>://", ..WEIRDNET }`, and handle the `Result` from `link`.
  Tokens (`wnet-x1-offer:…`) are unchanged and still parse with `WEIRDNET`.

## [0.6.0] - 2026-11-17

### Added

- `DiscoveryMode` on `NodeConfig` (`Enabled` by default). `Disabled` turns off mDNS and
  Kademlia (bootstrap, advertising, and learning peers from identify). Configured relays,
  listen, request-response, app calls, content streams and manual peers still work. DHT
  APIs (`provide`, `find_peer`, `put_entry`, locators, and the rest) return
  "peer discovery is disabled".
- Manual peers: `PeerHint`, `NodeConfig::peers`, `Node::add_peer` / `remove_peer` /
  `peers`, and `encode_peers` / `decode_peers` for the application to persist. Address
  hints are not trust; `NodeCert` and the application's roster authorize a peer.

### Changed

- `Status` reports whether discovery is on (`discovery: bool`).

## [0.5.0] - 2026-11-17

### Added

- App calls: Node::serve_app, Node::resolve_app and Node::app_call, with streamed bodies on `/weirdnet/app/1`.
- AppError, AppRequest, AppResponse, AppBody and AppHandler.
- Peers announce the apps they serve through identify; Node::peer_apps reads them.
- `app_header_max`, `app_body_max` and `app_idle_timeout` node settings.
- An app call example.

### Changed

- add_relay dials every address of a relay at once and reserves on the first that connects.
- A node that serves an app keeps its relay reservations while paused.

## [0.4.0] - 2026-11-16

### Added

- Locator records for private sites: sealed, signed by a locator key, under a daily DHT key.
- EntryCache for peer records pushed to trusted peers.
- Sealed streams: stream frames sealed with the exchange key, in order, with a sealed end.

## [0.3.0] - 2026-11-16

### Added

- Streams with no size cap, backpressure and per-protocol limits, for any number of apps' protocols on one node.
- Streams move from a relay to a direct connection and back without losing data.
- Request and response caps and the request timeout are node settings.
- Node::connect, Node::paths and Node::drop_path.
- An event stream and a status watch: listeners, addresses, connections, reservations and NAT changes.
- Node::pause, Node::resume and Node::network_changed for app lifecycles and network moves.
- Async request, connect and dial.
- CI builds for Android and iOS and tests on macOS and Windows.
- WebSocket over TLS: dial `/tls/ws` and `/wss` addresses, and listen on them with a certificate. A DNS name is the TLS server name, so certificates are checked against it.
- SNI-passthrough ingress: signed grants, DNS-bound names, PROXY v2 headers, HTTP-01 on port 80, per-site revocation.
- Ingress names served on the device itself go to a local listener, so a relay's own WSS shares port 443.
- dnsaddr_record, dnsaddr_txt and dnsaddr_dial for `/dnsaddr` names, and a DNS servers setting.
- Content: content-defined chunks, BLAKE3 roots, signed manifests and chunk stores.
- Fetch files from one or more peers, by delta, by byte range, resuming after interruption.
- Node::provide, Node::stop_providing and Node::providers for content in the DHT.
- Memberships with roles, signed by the resource owner, and their revocations.
- Presenting a membership on a stream, checked against the sending node.
- Requests to join: signed requests, approvals and denials, rate limits and a host queue.
- A multi-host network harness in CI: NAT hole punching, relays, QUIC, mDNS and AutoNAT.

### Fixed

- A request or dial through a relay no longer fails while the node is still connecting to that relay.
- A relay reservation that is lost is asked for again.
- Dropping a stream ends it after what was written instead of resetting it.
- Nodes start where the system has no resolver configuration to read, as on Android.

## [0.2.0] - 2026-11-16

### Added

- Relay limits for nodes that relay, with an unlimited preset.
- Signed peer records and withdrawals for finding a user's devices.
- Names (rendezvous) protocol, client and server.
- DHT records are checked before they are stored.
- Dialing a peer by its key or user id alone.

### Fixed

- Relay reservations are made when a relay is also the bootstrap node.
- Stuck relay reservations are retried.

## [0.1.0] - 2026-11-11

### Added

- First release, extracted from Muninn: the Weirdnet libp2p node with identities, Kademlia,
  relays, hole punching and request-response protocols.

[Unreleased]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.8.5...v0.9.0
[0.8.5]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.8.4...v0.8.5
[0.8.4]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.8.3...v0.8.4
[0.8.3]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/WeirdBrains/weirdnet-net/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/WeirdBrains/weirdnet-net/releases/tag/v0.2.0
