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

## Operations and CLI

### Export a bob's mask as PNG transparency
- **Purpose:** Make the pixels a bob's mask cuts away transparent in the exported PNG.
- **Why:** The documentation of `bob_extract` promises transparent mask-cut pixels, and the decode result carries the mask in `opaque`, but the export ignores it and passes no alpha to the PNG encoder. Every exported bob is therefore a solid rectangle.
- **Where:** `run` in `crates/amiga-operations/src/operations/bitmap_export.rs`, `encode_indexed_png` in `amiga-hw`, and the `bob extract` command.
- **How:** An indexed PNG holds transparency per palette entry, so reserve one spare index as fully transparent and map the cut pixels to it. Decide what happens when all 256 indices are in use, for example a typed refusal. Leave bitmaps and glyph sheets unchanged, and record the transparent index in the manifest. Test with synthetic data that a `color:INDEX` mask yields a `tRNS` chunk and that an unmasked bob does not.

### Print the `config check` listing once
- **Purpose:** Print each pinned media file once when verification succeeds.
- **Why:** The command prints its collected rows, adds the summary line to the same document, and prints the whole document again. Every row appears twice on success, which misleads readers and scripts that count lines.
- **Where:** `config_check` in `tools/amiga-re-cli/src/commands/inspect.rs`.
- **How:** Print the document once per exit path: before the failure is raised, or after the summary row is added. Add a CLI test with one pinned file that checks the exact standard output, and one that checks that a mismatch is still listed before the error.

### Report a refused bitmap write like every other export
- **Purpose:** Give `graphics.bitmap.export` the same status and result as the other single-file exports when the write is refused.
- **Why:** When the destination policy or the file system refuses the write, this operation answers `conflict` without a result. The others answer `error` and include the plan. A client cannot tell this case from a stale approval by its status, and does not see which file was in the way.
- **Where:** The end of `run` in `crates/amiga-operations/src/operations/bitmap_export.rs`; the shared behaviour is `ReviewedExport::write` in `operations/export.rs`.
- **How:** Remove the special case so the status and plan from `ReviewedExport::write` are returned. This changes the protocol's observable behaviour and the exit code, so update affected tests and documentation. Verify that a stale approval still answers `conflict`, and that a second `create_only` export answers `error` with its plan.

### Use the specific source codes in `analysis.state.compare`
- **Purpose:** Let a client distinguish a missing or oversized snapshot from an unreadable one.
- **Why:** The comparison reports every source failure as `SourceUnreadable`, while other operations report `SourceMissing` and `SourceTooLarge` through the shared conversion.
- **Where:** `compare_snapshots` in `crates/amiga-operations/src/operations/state.rs`; the conversion is `From<SourceError> for Diagnostic` in `source.rs`.
- **How:** Use the shared conversion for the resolve step, keep the message text, and leave the separate checks of the snapshot's content alone. Test a missing snapshot and one above `maximum_input_bytes`.

### Report where a project object lies in its parent
- **Purpose:** Let a client read an object's bytes from `project.describe` alone.
- **Why:** Each object is reported with its parent, size, digest, and a `derivation` word such as `range`, but not with its selector. A frontend that wants a byte view of the object must therefore parse the project documents itself.
- **Where:** `ProjectObject` in `crates/amiga-operations/src/response/project.rs`, the handler in `operations/project.rs`, and the response schema for `project.describe`.
- **How:** Carry the project format's `Selector`, which `SourceLocator` already accepts for a member. Update the schema and `docs/operations.md`. Test that every object of the contract fixture whose parent is a file can be read with `source.read` from the reported parent location and selector, and that the bytes match the object's digest.

## Testing & CI

### Remove temporary directories created by tests
- **Purpose:** Leave the system's temporary directory unchanged after `cargo test --workspace`.
- **Why:** One run leaves 30 directories behind, named after the process ID, so every run adds new ones. The affected prefixes are `amiga-compare-*`, `amiga-operations-state-*`, `amiga-sandbox-project-*`, `amiga-timeline-export-*`, `amiga-re-extract-all-damaged*`, and `amiga-re-schema-violation-*`.
- **Where:** The `workspace` and `scratch` helpers in `crates/amiga-operations/tests/{sandbox_compare,state,sandbox_recipe,sandbox_timeline_export}.rs`, `output_root` as used by the `all-damaged` test in `crates/amiga-operations/tests/adf_extract.rs`, and `started_project("schema-violation")` in `tools/amiga-re-cli/tests/cli.rs`.
- **How:** Return a guard that owns the path and removes the directory in `Drop`, so a failing test also cleans up. Prefer one shared shape over a cleanup line in each test. Verify by listing the temporary directory before and after a full test run.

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
