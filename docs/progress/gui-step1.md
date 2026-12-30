# GUI Step 1: Service, Graph Layout, Strings & Persistence Foundation

## Summary

Built the pure-Rust (`#![forbid(unsafe_code)]`, zero new external crates) service and persistence foundation required by Fulgurite's upcoming native Rust+QML desktop GUI (`fulg-gui`), while keeping all existing `fg-service` and `fulg` CLI APIs backwards-compatible.

## Changes

- **Content Hashing (`crates/fg-core/src/hash.rs`):**
  - Added pure-Rust FIPS 180-4 `Sha256` digest verified against NIST test vectors for content-addressed project directories, SQLite cache keys, and stable user-layer anchors.
- **Deterministic CFG Graph Layout (`crates/fg-analysis/src/graph_layout.rs`):**
  - Implemented Sugiyama layered layout for `cfg::Function` with iterative DFS back-edge detection, longest-path DAG layering, 4-sweep barycenter crossing reduction, non-overlapping coordinate refinement, smooth cubic Bezier forward/loop-back routing, and indirect jump-table stubs.
  - Added 3 large-function modes (`> 1,000` blocks): **Neighborhood** (`Auto` default, bidirectional BFS with `hidden_preds`/`hidden_succs`), **Fast** (skips crossing sweeps), and cooperatively cancellable **Full** layout (`AtomicBool`).
- **Single-Pass CFG Projection (`crates/fg-analysis/src/cfg.rs`):**
  - Added `cfg::project` for instant 1-pass CFG rebuilding after loading cached `FactStore`s or applying live `Status::Rejected` edits, and guarded `cfg::recover` against spinning when rejected facts are already present.
- **String Scanner (`crates/fg-analysis/src/strings.rs`):**
  - Added bounds-checked ASCII and UTF-16LE/BE string extraction over mapped file-backed segments, enriched in `fg-service::strings` with incoming xref counts.
- **Sorted JSONL User Layer (`crates/fg-store/src/user_layer.rs`):**
  - Added atomic, VA-sorted plain-text JSONL persistence (`names.jsonl`, `comments.jsonl`, `rejections.jsonl`) with stable `(sha256, va, byte_hash)` anchors and XDG default project paths (`~/.local/share/fulgurite/projects/<sha256>`).
- **MVCC `Session` & GUI Service APIs (`crates/fg-service`):**
  - Upgraded `Session` to lock-free `Arc<(FactStore, Cfg)>` snapshots behind `RwLock<SessionState>` (`Send + Sync`) with cached `Xrefs`, live user-name overlay across disasm/xrefs/IR, virtualized `disasm_window` and `disassemble_function`, loader-truth `hex_slice` (`.bss` zero-tail aware), `overview()`, `function_graph()`, `facts_at()`, live `rename`/`set_comment`/`reject_function` + `undo`/`redo`, and `save_project`/`load_project` combining SQLite cache + JSONL user edits.
- **Integration Tests (`crates/fg-service/tests/gui_foundation.rs`):**
  - Added end-to-end tests covering `Send + Sync`, `overview`, `hex_slice`, `disasm_window`, `strings`, 3-mode `function_graph` + cancellation, `facts_at`, live `rename`/`set_comment`/`reject_function`, `undo`/`redo`, and full SQLite + JSONL `save_project`/`load_project` reload.
