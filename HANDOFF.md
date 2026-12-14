# Handoff

Running notes for [weirdnet-net](https://github.com/WeirdBrains/weirdnet-net), newest first.

## 2026-12-14: design matches the 0.9 review fixes

- What changed: [docs/design/content-at-scale.md](docs/design/content-at-scale.md) sections 7 (have-maps as shipped, chunk length check, wrappers forwarding the placed methods), 9 (`RelayUse` with `Listed`, enforced on the connection used), 10 (`ServeRequest`, `ServeOptions`, the decision cache key and invalidation, `MembershipPolicy`), 11 (delegates without a genesis, v1 bytes kept, 0.8 rejects v2 as an unknown version), 12 (`Fetch`, `FetchRequest`, dropping and detaching, `add_root`) and 19 now match the code. Commit SHA: the commit that adds this entry.
- Checks run: none (a document).
- Not tested: nothing else.
- What's left and next: merge into `main`.

## 2026-12-14: design update from the downstream API review

- What changed: [docs/design/content-at-scale.md](docs/design/content-at-scale.md) gains section 19 (what 0.9.0 ships for each reviewed item, including the sealed-file design) and section 2 now states the frozen Compat cutoff (`COMPAT_MAX_INDEX` 67,108,864 bytes, 1,864,134 chunks) and the frozen tree layout, with the API as built on branch `content-0.9`. Commit SHA: d79c499 and the commit that adds this entry.
- Checks run: none (a document); the API it describes builds and passes its tests on `content-0.9`.
- Not tested: nothing else.
- What's left and next: API feedback, then 0.9.0.

## 2026-12-14: content at scale, design and bench (branch `design/content-at-scale`)

- What changed: [`docs/design/content-at-scale.md`](docs/design/content-at-scale.md), the design for large files in the content module (hierarchical index with no per-file ceiling and old-peer compatibility, pipelined protocol 2, a file-backed store, scheduling, caps, have-maps, providers, paths, the serve policy, async fetch with progress, relay external addresses, API changes for 0.9.0, dependents and order), and [`examples/content_bench.rs`](examples/content_bench.rs), the harness behind its measurements. Not merged to main. Commit SHA: see the commit that adds this entry.
- Checks run: `cargo fmt --check` and `cargo clippy --all-targets -D warnings`; the bench ran at 1 GiB, 10 GiB and 150 GiB (results in section 1 of the doc).
- Not tested: real links (all fetches over loopback) and files past 150 GiB.
- What's left and next: review the design; then 0.8.5 (relay external addresses, `set_dht_mode`, the `Protocol` re-export, chunker speed) and the 0.9.0 steps in section 18.

## 2026-12-14: v0.8.4 released

- What changed: released with `scripts/weirdnet_release.py --patch` from [`5e9a8e5`](https://github.com/WeirdBrains/weirdnet-net/commit/5e9a8e53f66328f9f95388e0e5f6984bee5e711c) (merge of `provide-at-scale`; CI green on Linux, macOS, Windows, Android, iOS and the netns harness, as on the branch commit [`d781967`](https://github.com/WeirdBrains/weirdnet-net/commit/d781967)). Release commit [`e604410`](https://github.com/WeirdBrains/weirdnet-net/commit/e6044103abaa1c7393dfd65e38ce8190150f98a7), tag [v0.8.4](https://github.com/WeirdBrains/weirdnet-net/releases/tag/v0.8.4), on [crates.io](https://crates.io/crates/weirdnet-net/0.8.4) and [docs.rs](https://docs.rs/weirdnet-net/0.8.4).
- Checks run: the release script's checks (`cargo fmt --check`, clippy, `cargo test --locked`, `cargo package`), `cargo publish` verification, and `cargo semver-checks` against 0.8.3 beforehand.
- Not tested: live networks and relayed paths for this change.
- What's left and next: dependents pick it up through their caret requirements; apps pinning `=0.8.3` move when they next release.

## 2026-12-14: any number of provided DHT keys, announced a few at a time (for 0.8.4)

- What changed: a node could announce at most 1024 DHT keys (libp2p's `MemoryStore` default, shared with the keys it kept for others), and libp2p republished every provided key at once every 12 hours. The node now uses its own store (`provide::Store`) with separate limits for its own keys (no limit by default), keys kept for others (65,536) and value records (4,096), and a paced announcer: new keys first, then republishes as they come due, at `ProvideLimits::announce_rate` (10 per second) with at most `max_in_flight` (16) under way. New `Node::provide_many`, `Node::set_provide_limits` and `Node::provide_status`. A provided key is answered for locally right away. Commit SHA: see the commit that adds this entry.
- Checks run: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` (117 passed, 1 ignored), `RUSTDOCFLAGS=-D warnings cargo doc --no-deps`, `cargo semver-checks` against 0.8.3 (no semver update required). New tests: the store takes 5,000 own keys and keeps separate limits that change at run time; the announcer works a budget at a time, new keys first, skipping dropped keys; a node announces 1,500 roots over the in-memory transport and another node finds it for roots 0, 1024 and 1499; the own-key limit is enforced. Before this change the 1,025th `provide` failed with "the store cannot contain any more provider records".
- Not tested: live networks and relayed paths for this change.
- What's left and next: release 0.8.4.

## 2026-11-26: v0.8.3 released

- What changed: released with `scripts/weirdnet_release.py --patch` from [`f12a40a`](https://github.com/WeirdBrains/weirdnet-net/commit/f12a40a06e9bfc2c3ba20f0049c72b31f937988a) (CI green on Linux, macOS, Windows, Android and iOS). Release commit [`641708d`](https://github.com/WeirdBrains/weirdnet-net/commit/641708d42cecb5198a5f1bebe1642de33cf57389), tag [v0.8.3](https://github.com/WeirdBrains/weirdnet-net/releases/tag/v0.8.3) (CI green on both), on [crates.io](https://crates.io/crates/weirdnet-net/0.8.3) and [docs.rs](https://docs.rs/weirdnet-net/0.8.3).
- Checks run: the release script's checks (`cargo fmt --check`, clippy, `cargo test --locked`, `cargo package`) and `cargo publish` verification.
- Not tested: relayed paths and live networks for this change.
- What's left and next: apps pinning `=0.8.2` move to 0.8.3 to get the fix.

## 2026-11-26: ended streams free their `max_streams` slot (for 0.8.3)

- What changed: an accepted stream that both sides have ended (closed or dropped) stops counting against `Limits::max_streams` as soon as its driver sees the end, instead of until the driver finishes its 2 s linger. The resume route stays registered during the linger, so a late resume is still answered. Asked for by the [Ymir](https://github.com/WeirdBrains/ymir) upload work, which opens many short streams on one connection. No API change. Commit SHA: see the commit that adds this entry.
- Checks run: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` (112 unit tests), `RUSTDOCFLAGS=-D warnings cargo doc --no-deps`, `cargo semver-checks` against 0.8.2. The new test `ended_streams_free_their_slot_before_the_driver_lingers_out` (2 slots, 10 sequential streams ended by both sides, then 2 open streams fill the slots and a third is refused) fails on 0.8.2 and passes with the fix.
- Not tested: relayed paths and live networks for this change.
- What's left and next: release 0.8.3.

## 2026-11-21: v0.8.2, public-content patch release

- What changed: v0.8.2 republishes the 0.8 line with the public-content rules applied (Weird Brains LLC as the copyright holder, m3talsmith as the author, no machine details), on top of `41917c2`. No code or API changes.
- Commits: `41917c2` and the `release: v0.8.2` commit tagged [v0.8.2](https://github.com/WeirdBrains/weirdnet-net/releases/tag/v0.8.2).
- Checks: cargo fmt, clippy, test and package; the packaged crate was scanned for private terms before publishing.
- Not tested: nothing beyond the crate's own test suite.
- Left: earlier versions on this line are yanked on [crates.io](https://crates.io/crates/weirdnet-net/versions).
- Next: nothing for this release.

