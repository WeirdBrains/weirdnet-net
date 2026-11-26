# Handoff

Running notes for [weirdnet-net](https://github.com/WeirdBrains/weirdnet-net), newest first.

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

