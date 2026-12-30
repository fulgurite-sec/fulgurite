<!-- SPDX-FileCopyrightText: 2026 MD Naved Raja Khan -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GUI Step 3 — Native Rust + QML Shell, Theme Store, Diagnostics Prompt & Main Workbench

## Summary

Built Fulgurite's standalone native desktop GUI package (`gui/`, binary `fulg-gui`) on top of `fg-service` and `fg-theme` using **100% pure Rust + QML** (`cxx-qt 0.10.0`, Qt Quick `6.12`, **zero hand-written C++ files**).

The `gui/` package is an independent Cargo workspace (`[workspace]` inside `gui/Cargo.toml`) so headless `cargo test --workspace`, `fg-cli`, and MSRV 1.88 builds never require Qt6 installed, and all core crates remain `#![forbid(unsafe_code)]`.

## Architecture & Modules

| File | Role |
|---|---|
| `gui/Cargo.toml`, `gui/build.rs` | Standalone `fulg-gui` package (`cxx-qt 0.10`, `cxx-qt-lib 0.10` with `qt_gui`/`qt_qml`/`qt_quickcontrols`, `cxx-qt-build 0.10`, `ureq 3.6` with `native-tls` + `gzip`), registering `com.fulgurite.gui` QML module and 3 Rust bridges. |
| `gui/src/http.rs` | Shared synchronous HTTPS transport (`ureq` + OS `native-tls`), enforcing HTTPS-only, strict timeouts (10s connect / 20s global), allowlist re-validation on every redirect hop (`<= 3`), and streaming `max_bytes` body caps. Zero calls on startup. |
| `gui/src/diagnostics.rs` | Atomic XDG config persistence (`$XDG_CONFIG_HOME/fulgurite/gui.json`) and strict zero-PII `DiagnosticReport` (fixed format/arch enums + quantized size/latency buckets + aggregate confidence & provenance histograms; zero hostnames, usernames, machine IDs, locale/timezone, paths, hashes, symbols, strings, VAs, or bytes). |
| `gui/src/highlight.rs` | Theme-reactive Qt RichText renderer for Disassembly (`fg_ir::TokenKind` + `Flow` semantic colors) and LIR/MIR, plus exact provenance parser (`origin_vas`) extracting every originating VA so cursor sync remains exact even when `Origins` text is hidden or `Fold` mode is active. |
| `gui/src/hub.rs` | Thread-safe `OnceLock<AppHub>` synchronizing `AppController`, `ThemeBridge`, and all 6 `QAbstractListModel`s without raw pointers. |
| `gui/src/worker.rs` | Dedicated `fulg-analysis` background worker with generation-counter cancellation and bounded 32-entry LRU IR cache, plus dedicated `fulg-net` worker for explicit Open VSX and opt-in diagnostics actions. |
| `gui/src/theme_bridge.rs` | `ThemeBridge` QObject exposing all 37 `ThemePalette` semantic colors (`to_qt_hex()`), instant switching across 24 built-in + user themes, local `.vsix`/`.json` import, user theme removal, and explicit Open VSX search/install. |
| `gui/src/models.rs` | Six virtualized `QAbstractListModel` subclasses in pure Rust: `FunctionListModel`, `DisasmListModel`, `IrListModel`, `ThemeListModel`, `StoreSearchModel`, `CommandListModel`. |
| `gui/src/controller.rs` | `AppController` QObject (`cxx_qt::Threading` + `Initialize`) managing binary loading, Back/Forward history (256 entries), Go-To queries, synchronized Disasm/IR cursor, `Intel`/`AT&T` syntax, `LIR`/`MIR`/`SSA`/`Flat`/`Fold`/`Origins` toggles, and the startup diagnostics prompt. |
| `gui/qml/*.qml` | 10 pure declarative QML views (`Theme.qml`, `Main.qml`, `TopBar.qml`, `ActivityRail.qml`, `FunctionsPane.qml`, `DisasmPane.qml`, `IrPane.qml`, `CommandPalette.qml`, `ThemeStoreDialog.qml`, `DiagnosticsPrompt.qml`) styled with `Inter` + `JetBrains Mono`. |

## Verification

- **Zero hand-written C++ files:** Verified zero `.cpp`/`.cc`/`.h`/`.hpp` files under `gui/`.
- **GUI unit tests (`cargo test --manifest-path gui/Cargo.toml --locked`):** 7/7 passed in 0.00 s (config atomic roundtrip, zero-PII diagnostic payload audit, HTML escaping, multi-VA origin parsing, theme-reactive Disasm/IR rendering, HTTPS endpoint validation, Command Palette matching).
- **GUI lint & formatting:** `cargo clippy --manifest-path gui/Cargo.toml --all-targets --locked -- -D warnings` clean (0 warnings); `cargo fmt --manifest-path gui/Cargo.toml --all -- --check` clean; `qmllint` verified all Rust-to-QML properties/signals/invokables resolve cleanly via `#[auto_cxx_name]`.
- **Headless offscreen smoke tests (`QT_QPA_PLATFORM=offscreen`):**
  - `fulg-gui --smoke-test` (empty state): exited 0 with zero QML errors.
  - `fulg-gui --smoke-test /bin/true` (full binary open, ELF/checksec load, CFG recovery, initial Disasm + MIR lift): exited 0 with zero QML errors.
- **Root workspace regression checks:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo xtask layers` (11 crates), `cargo +1.88 check --workspace --all-targets --locked`, and `cargo test --workspace --locked` all passed with zero changes to core crates.

## Next Step

GUI Step 4 (`feat/gui-hex-xrefs-facts`): synced virtualized Hex View, Xrefs (`IN`/`OUT`), Facts & Evidence right inspector + Stack Frame visualizer, and live Rename/Comment/Sticky Reject + Undo/Redo + SQLite/JSONL save/reload.
