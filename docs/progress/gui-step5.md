<!-- SPDX-FileCopyrightText: 2026 MD Naved Raja Khan -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GUI Step 5 — GPU-Rendered Interactive CFG Graph (`feat/gui-cfg-graph`)

## Summary

Step 5 delivers Fulgurite's native, GPU-rendered interactive Control Flow Graph view in pure Rust + QML (zero hand-written C++ files), synchronized with the Functions sidebar, Linear Disassembly / IR Workbench, and Facts & Evidence inspector:

1. **Sugiyama Horizontal Centering & Service Graph Cancellation (`crates/fg-analysis/src/graph_layout.rs`, `crates/fg-service/src/graph.rs`, `crates/fg-service/src/lib.rs`)**:
   - Replaced the one-way rightward push in `refine_row_x` with O(k) 1D contiguous-cluster least-squares centering and unconditional left-margin normalization so wide fan-out CFGs remain centered and compact.
   - Added `flow: Option<Flow>` to `GraphBlockLine` for exact control-flow syntax highlighting and double-click target navigation.
   - Added cooperative `AtomicBool` cancellation checks inside both block-decoding loops so cancelling a huge function aborts immediately even during instruction decoding.
   - Added `Session::function_graph_with_block_sizes(...)` (preserving `Session::function_graph(...)` unchanged) so `MIR` graph mode measures each block card from its actual MIR lines and skips redundant assembly decoding.
2. **Dedicated Cancellable `GraphWorker` (`gui/src/worker.rs`, `gui/src/hub.rs`, `gui/src/controller.rs`)**:
   - Shared `Arc<Session>` and a monotonic `session_rev` counter between `AnalysisWorker` and a dedicated `GraphWorker` thread so heavy Full Sugiyama layouts never block Disassembly, IR, Hex, Xrefs, or UI cancellation.
   - Lazy-loads CFG layouts only when the `CFG Graph` tab is active (zero overhead while browsing in Linear Disassembly), and refreshes live on syntax changes, MIR fold/origins changes, and Rename/Comment/Undo/Redo edits.
   - Caches lifted MIR per `(entry, fold)` and falls back cleanly to Assembly with a status note if MIR lifting is unavailable for a function.
3. **Pure-Rust Graph Models & Batched GPU Bezier Paths (`gui/src/graph_model.rs`, `gui/src/highlight.rs`)**:
   - Implemented `GraphNodeListModel` and `GraphStubListModel` via `cxx-qt 0.10.0`.
   - Batches all cubic Bezier edges and exact arrival-tangent arrowheads into 5 style-grouped `PathSvg` strings (`True`, `False`, `Unconditional`, `LoopBack`, `Indirect` + indirect-jump stub connectors) plus a selected-block incident-edge overlay, letting `QtQuick.Shapes` (`Shape.CurveRenderer`) render hundreds or thousands of edges in O(1) GPU scene nodes with instant live theme recoloring.
   - Added Qt `Text.StyledText` graph line formatters (`<font color>`, `<b>`, `<i>`) and `group_ir_rows_by_block` for deterministic fixed-height line rendering.
4. **Interactive QML Graph Canvas, Block Cards & Minimap (`gui/qml/CfgGraphView.qml`, `BasicBlockCard.qml`, `GraphMinimap.qml`, `TopBar.qml`, `Main.qml`)**:
   - Enabled the `CFG Graph` tab in `TopBar` and wired `Space` (guarded against text inputs and dialogs) plus `Ctrl+K` Command Palette actions to toggle between `Workbench` and `CFG Graph`.
   - Smooth pointer-centered wheel zoom, drag panning, dotted canvas grid, `Asm | MIR` segmented toggle, `Reset Layout`, and edge color legend.
   - `BasicBlockCard`: themed header (`bbN`, `ENTRY`/`NORET`/`ERR`/`IND` badges, VA), single-item `Text.StyledText` body with fixed 18px line hit-testing synced to Workbench & `FactsInspector`, double-click jump on direct branches/calls, and clickable `+N preds` / `+N succs` boundary pills in Neighborhood mode.
   - Indirect jump / switch-table stub badges with dashed amber connectors.
   - Floating interactive `GraphMinimap` (`Canvas` block map + live viewport rectangle + click/drag panning + `-` / `100%` / `+` / `Fit` controls).
   - 3-mode large-function (`> 1,000` blocks) banner: **Neighborhood** (default 2-hop view with `1`/`2`/`3`-hop picker), **Fast Layout**, and cancellable **Render Full Graph Anyway** with a live **Cancel** button.

## Verification

- **Zero C++ files:** Verified no `.cpp`/`.cc`/`.cxx`/`.h`/`.hpp` files exist under `gui/` (100% pure Rust + QML via `cxx-qt 0.10.0`).
- **GUI tests & lint:**
  - `cargo fmt --manifest-path gui/Cargo.toml -- --check` — pass
  - `cargo clippy --manifest-path gui/Cargo.toml --offline --locked --all-targets -- -D warnings` — pass (0 warnings)
  - `cargo test --manifest-path gui/Cargo.toml --offline --locked` — 14/14 passed (including batched Bezier SVG paths across all 5 edge kinds + stubs, degenerate tangent safety, minimap JSON encoding, StyledText formatting, MIR block grouping, and `Asm`/`MIR`/cancellation graph snapshot tests on `/bin/true`)
  - `/usr/lib/qt6/bin/qmllint -I /usr/lib/qt6/qml gui/qml/*.qml` — exit 0 across all 17 QML files
  - `QT_QPA_PLATFORM=offscreen fulg-gui --smoke-test /bin/true` and `--smoke-test /usr/bin/aarch64-linux-gnu-addr2line` — both exit 0 with zero QML errors (verifying `BasicBlockCard` delegate instantiation)
- **Root workspace checks:**
  - `cargo fmt --all -- --check` — pass
  - `cargo clippy --workspace --all-targets -- -D warnings` — pass (0 warnings)
  - `cargo test -p fg-analysis --locked graph_layout` — 4/4 passed (including `wide_fanout_stays_centered_without_rightward_drift`)
  - `cargo test -p fg-service --locked` — pass (including `custom_block_sizes_and_skip_asm_decode` and `pre_cancelled_graph_aborts_immediately`)
  - `cargo run --package xtask --locked -- layers` — pass (`11 crates, every internal dependency points downward`)
  - `cargo +1.88 check --workspace --all-targets` — pass
