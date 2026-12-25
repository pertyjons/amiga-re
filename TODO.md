# TODO

Actionable improvements and problems discovered while working on `amiga-re`
belong here. Completed work is removed; Git history is the record of what
landed. Larger staged work belongs under `plans/`.

Every entry follows the documentation requirements in `AGENTS.md`: purpose,
reason, location, implementation guidance, and verification.

## Desktop UI

### Prototype a separate `pert-ui` frontend over typed operations
- **Purpose:** Establish whether a desktop workbench can browse source files, inspect bounded analysis results, and review planned exports without coupling domain crates to a UI framework.
- **Why:** `amiga-operations` already provides typed requests, results, progress events, cancellation, source resolution, and digest-checked write plans. `pert-ui` provides a native app, virtualized collections, image display, progress controls, and UI mailboxes, but no native file dialog or filesystem-backed browser.
- **Where:** Add a frontend under `tools/` depending on `amiga-operations` and the public `pert-ui` facade; keep UI and platform dependencies out of the domain crates and the existing CLI.
- **How:** Start with a synthetic-file survey and ADF listing in a split view, showing warnings and source checksums; run operations on a worker, deliver bounded progress and final results to the UI thread, and use the host-supplied file browser listings. Then add one decoded-image preview and a prepare/review/commit export flow that displays and approves the exact write-plan digest. Verify headless with synthetic media and test a native session on each intended platform before claiming support.

## Testing & CI

### Fuzz the parsers and decompressors that take untrusted media
- **Purpose:** Check that arbitrary input yields a result, warning, or typed error, never a panic, hang, or unbounded allocation.
- **Why:** Malformed-input coverage consists of hand-written cases, so it only reaches the corruption somebody thought of. No crate uses property testing or fuzzing, although reading damaged media is a core use of the toolkit.
- **Where:** The public parsing and decoding entry points of `amiga-adf`, `amiga-hunk`, `amiga-lha`, `amiga-compress`, and `amiga-iff`, then control-flow analysis in `amiga-disasm`.
- **How:** Start with bounded property tests that mutate the existing synthetic fixtures, so they run in the ordinary test gate on stable Rust. Consider coverage-guided `cargo-fuzz` targets outside the workspace gate, since they need a nightly toolchain. Bound input and output sizes, never seed from private media, and add every failure found as a minimized synthetic regression test.

### Check third-party notices in CI
- **Purpose:** Catch a dependency update that leaves the license notices stale.
- **Why:** `third_party_notices.py --check` runs only during manual release preparation. An earlier `jsonschema` update left its license evidence at 0.49.1, so the script failed unnoticed.
- **Where:** `.github/workflows/ci.yml` (`quality` job) and `scripts/third_party_notices.py`.
- **How:** Run `cargo fetch --locked` followed by `python3 scripts/third_party_notices.py --check` in CI. Verify that a changed `Cargo.lock` without regenerated notices fails.
