<!-- SPDX-FileCopyrightText: 2026 MD Naved Raja Khan -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GUI Step 4 — Synced Hex View, Xrefs, Facts/Evidence & Live Edits (`feat/gui-hex-xrefs-facts`)

## Summary

Step 4 completes the core 4-zone Fulgurite Workbench matching the planned IDE layout:

1. **Fast Outgoing Xrefs (`fg-analysis` & `fg-service`)**:
   - Added `Xrefs::from_range(start, end)` in `crates/fg-analysis/src/xrefs.rs` using the existing `by_from` binary-search index (`O(log N + K)`).
   - Exposed `Session::xrefs_from(va)` and `Session::xrefs_from_function(entry)` plus `pub use fg_analysis::xrefs::XrefKind` in `crates/fg-service/src/xrefs.rs` and `crates/fg-service/src/lib.rs`, preserving `#![forbid(unsafe_code)]`, Layer boundaries, and MSRV 1.88.
2. **Synced Virtualized Hex View (`gui/src/hex_model.rs`, `gui/qml/HexPane.qml`)**:
   - 64-row (1 KiB) sliding window (`VA | FILE OFF | 16 Bytes | ASCII`) backed by `Session::hex_slice`, keeping RAM `O(1)` regardless of binary size.
   - Highlights the exact byte range of the selected disassembly instruction or MIR op in both hex and ASCII with WCAG-safe theme colors (`accent`/`accent_fg`), distinguishing mapped bytes, `.bss` zero-fill, and unmapped addresses.
   - Clicking any hex or ASCII cell syncs the cursor back to Disassembly, IR, Xrefs, and Facts; includes Prev/Next page buttons, `Follow` toggle, and VA / file-offset (`off:0x...`) jump input.
3. **Incoming & Outgoing Xrefs (`gui/src/xrefs_model.rs`, `gui/qml/XrefsPane.qml`)**:
   - `Xrefs` (`IN`) and `Calls Out` (`OUT`) tabs with a `Fn | Cursor` scope toggle, color-coded kind badges (`CALL`, `BRANCH`, `TAIL`, `READ`, `WRITE`, `ADDR`, `DATA PTR`), certainty markers (`●` / `?`), `via` provenance tooltips, and double-click navigation into Back/Forward history.
4. **Facts & Evidence Inspector + Stack Frame Visualizer (`gui/src/facts_model.rs`, `gui/qml/FactsInspector.qml`, `gui/qml/StackFrameView.qml`)**:
   - **Winning Fact** card showing slot, confidence badge, producer pass, status, evidence list, and collapsible view of all competing fact slots.
   - **Instruction Provenance** card showing section + R/W/X permissions, file offset + byte length, basic block bounds, tracked SP delta, linked MIR ops, and decoded register/memory reads and writes.
   - **Stack Frame Layout** (both compact in the right inspector and expanded in the bottom `Stack Frame` tab) showing frame size, CFA cross-check badge, promoted count, and clickable stack slots jumping to `first_va`.
   - Lightweight read-only **Console** tab logging binary load timings, cache hits, edits, and project saves.
5. **Live Edits, Undo/Redo & Persistence (`gui/qml/EditDialogs.qml`, `TopBar.qml`, `worker.rs`, `controller.rs`)**:
   - `Rename` (`N`), inline `Comment` (`;`, rendered directly in Disassembly), and sticky `Reject Function` wired to `Session` Undo (`Ctrl+Z`), Redo (`Ctrl+Shift+Z`), and Save (`Ctrl+S` / top-bar `• N edits · Save` pill writing SQLite analysis cache + sorted JSONL user layer).
   - Right-click context menus in Functions and Disassembly panes plus new `Ctrl+K` Command Palette actions.

## Verification

- **Zero C++ files:** Verified no `.cpp`/`.cc`/`.h`/`.hpp` files exist under `gui/` (100% pure Rust + QML via `cxx-qt 0.10.0`).
- **GUI tests & lint:**
  - `cargo fmt --manifest-path gui/Cargo.toml --all -- --check` — pass
  - `cargo clippy --manifest-path gui/Cargo.toml --all-targets --offline --locked -- -D warnings` — pass (0 warnings)
  - `cargo test --manifest-path gui/Cargo.toml --offline --locked` — 9/9 passed (including hex range highlighting, inline comment rendering, and live rename/comment/undo/redo/save round-trip)
  - `/usr/lib/qt6/bin/qmllint gui/qml/*.qml` — exit 0 across all 14 QML files
  - `QT_QPA_PLATFORM=offscreen fulg-gui --smoke-test` and `--smoke-test /bin/true` — both exit 0 with zero QML errors
- **Root workspace checks:**
  - `cargo fmt --all -- --check` — pass
  - `cargo clippy --workspace --all-targets --locked -- -D warnings` — pass
  - `cargo test -p fg-analysis -p fg-service --locked` — pass
  - `cargo run --package xtask -- layers` — pass
  - `cargo +1.88 check --workspace --all-targets --locked` — pass
