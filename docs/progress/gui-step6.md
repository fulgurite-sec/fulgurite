# GUI Step 6 — Binary Overview, Strings/Symbols, Keybind Presets, Settings & Linux Qt6 CI

Step 6 completes **Fulgurite GUI v1 (`fulg-gui`)**, keeping the shell 100% pure Rust + QML (`cxx-qt 0.10`, Qt Quick 6) with zero hand-written C++ files and zero changes to core crates (`#![forbid(unsafe_code)]` preserved everywhere outside the `gui/` FFI shell).

## What Landed

### 1. Binary Overview & Checksec Tab
- **[`gui/src/overview_model.rs`](../../gui/src/overview_model.rs)** and **[`gui/qml/OverviewTab.qml`](../../gui/qml/OverviewTab.qml)** expose `fg-service::overview::OverviewReport` immediately after `Session::open` (without waiting for CFG recovery) and update function/block counts once analysis finishes.
- **Summary & Checksec**: Binary identity (format, arch/bitness/endian, kind, clickable entry VA, file size, SHA-256 with clipboard copy, build ID, stripped status, imported shared libraries), full `MitigationReport` (`PIE`, `NX`, `RELRO`, `Canary`, `FORTIFY`, `CFI`, `SepCode`, `LibPath`, PE `SafeSEH`) with verdict badges, `why_it_matters`, verbatim evidence lines, and 1-click file-offset jumps into Hex View.
- **Segments vs Sections & Headers**: Toggle between loader-truth mapped segments and advisory section headers with red **RWX** highlights whenever `write && execute`, plus format header fields (`ELF` / `DOS` / `COFF` / `Optional`) with clickable file-byte provenance spans.
- **Loader Anomalies**: Severity-sorted anomalies (`ERROR` / `WARN` / `INFO`) displaying machine code, explanation, real OS loader behavior, and clickable byte-span inspection.

### 2. Searchable Symbols & Strings
- **[`gui/src/strings_model.rs`](../../gui/src/strings_model.rs)** implements index-filtered virtualized `StringsListModel` and `SymbolsListModel` (`Vec<usize>` index filtering over `AppHub` storage so filtering large binaries never clones string payloads).
- **[`gui/qml/SymbolsPane.qml`](../../gui/qml/SymbolsPane.qml)** and **[`gui/qml/StringsPane.qml`](../../gui/qml/StringsPane.qml)** are available both as sub-tabs inside **Overview** (`Summary & Checksec` | `Segments & Headers` | `Symbols` | `Strings`) and as tabs in the **Workbench** bottom panel (`Hex View | Stack Frame | Strings | Symbols | Console`).
- Strings scan asynchronously after initial function load with configurable minimum length (`4` / `6` / `8`), encoding filter (`All` / `ASCII` / `UTF-16LE` / `UTF-16BE`), optional executable-segment scanning (`+Exec`), incoming xref count badges with 1-click jump to the first code reference, and double-click jump to Hex View.

### 3. Keybinding Presets & Settings Dialog
- **[`gui/src/keybinds.rs`](../../gui/src/keybinds.rs)** defines four curated presets persisted in `GuiConfig`: **Fulgurite** (default), **IDA-like** (`Esc` back, `Ctrl+Return` forward, `Ctrl+Shift+P` palette), **Binja-like** (`Ctrl+P` palette), and **Ghidra-like** (`L` rename, `Ctrl+Shift+F` xrefs).
- A single Rust `KeybindMap` drives QML `Shortcut` bindings, Command Palette hints, TopBar shortcut badges, and the Settings cheat-sheet. Single-key shortcuts (including `Escape` in IDA mode) are gated on `singleKeyShortcutsEnabled` so dialogs and text fields are never interrupted.
- **[`gui/qml/SettingsDialog.qml`](../../gui/qml/SettingsDialog.qml)** (`Ctrl+,`) provides Keybinding Presets, Default Disassembly Syntax / IR Tier / String Min Length, Theme Store launch, and full Diagnostics & Privacy controls (opt-in toggle, startup prompt toggle, HTTPS-only collector endpoint validation, and exact JSON payload preview).
- `GuiConfig` deserialization remains backward-compatible with older `gui.json` files.

### 4. Tests & Dedicated Linux Qt6 CI
- Added a dedicated `gui (Linux Qt6)` job to **[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)** (without renaming or altering any existing required ruleset check) using Qt 6.8.3 LTS to run `cargo fmt --check`, `qmllint`, `cargo clippy --locked -D warnings`, `cargo test --locked`, and headless offscreen `--smoke-test`.
- Extended `--smoke-test` to assert Overview population (mitigations, segments, headers), keybind preset switching (without mutating persisted user config), and CFG `BasicBlockCard` delegate rendering.

## Verification

- `cargo fmt --all -- --check` and `cargo fmt --manifest-path gui/Cargo.toml -- --check`: passed.
- `/usr/lib/qt6/bin/qmllint -I /usr/lib/qt6/qml gui/qml/*.qml`: exit 0 across all 22 QML files.
- `cargo clippy --manifest-path gui/Cargo.toml --offline --locked --all-targets -- -D warnings`: 0 warnings.
- `cargo test --manifest-path gui/Cargo.toml --offline --locked`: 23/23 passed (including overview snapshot/real ELF, string/symbol filtering & sorting, keybind presets, and legacy `GuiConfig` roundtrip tests).
- `QT_QPA_PLATFORM=offscreen fulg-gui --smoke-test /bin/true` and `--smoke-test /usr/bin/aarch64-linux-gnu-addr2line`: both exited 0 with zero QML or `DelegateModel` warnings.
- `cargo +1.88 check --workspace --all-targets --locked` and `cargo xtask layers`: passed.
