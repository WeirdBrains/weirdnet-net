# Handoff

Running notes for [weirdnet-net](https://github.com/WeirdBrains/weirdnet-net), newest first.

## 2026-11-29: release with the Rust weirdnet-release (helpers 0.5.0)

- What changed: Releases now go through the Rust `weirdnet-release` from weirdnet-project-helpers 0.5.0. The crate source is vendored in `scripts/weirdnet-release/` with `weirdnet-vendor` and run with `scripts/weirdnet-release/run`. The Python `scripts/weirdnet_release.py` is gone, and `release.toml` pins `helpers = "0.5.0"`. Docs, comments and any CI now name the new command.
- Commits: this change (see `git log`).
- Checks: Before and after, run offline on the branch (no hooks, no crates.io): `validate` was differs (see below) (exit 0) and `--dry-run` was identical (exit 0) against the old Python script. `weirdnet-vendor --check` passes. `cargo metadata` shows the same workspace members, and Cargo.lock is untouched. CI's validate step now runs scripts/weirdnet-release/run in the job that already sets up the Rust toolchain. The one validate difference: it now notes that freebsd and openbsd are not listed in [[platforms]] (added in helpers 0.4.1, after the vendored 0.3.2). It is a note, not a failure.
- Not tested: CI on GitHub (not pushed yet), a real release.
- Left: nothing for the release tool.
- Next: push when Michael approves.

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

