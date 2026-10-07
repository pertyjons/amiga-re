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

## Control Flow & Disassembly

### Avoid full-image copies when decoding near the end of an image
- **Purpose:** Keep the cost of decoding one instruction proportional to its encoding size, including near EOF.
- **Why:** `control_flow::decode` clones the entire input into a padded buffer whenever fewer than ten bytes remain. Traversals with shared owners and data-table target validation can repeat this allocation for the same final instructions, making a tiny decoding operation expensive on large images.
- **Where:** `crates/amiga-disasm/src/control_flow.rs` (`decode`) and `crates/amiga-disasm/src/control_flow/jump_tables.rs` (target validation).
- **How:** Supply a bounded padded memory view or a small tail buffer that preserves the original PC used by the decoder. Keep the final encoded-range check so truncated instructions are still refused, retain MOVEC handling, and add synthetic tests for complete and truncated instructions at EOF, PC-relative operands, and repeated tail targets. Verify with an allocation measurement or benchmark that tail decoding no longer allocates in proportion to the whole image size.
