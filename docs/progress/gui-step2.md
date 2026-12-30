<!-- SPDX-FileCopyrightText: 2026 MD Naved Raja Khan -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GUI v1 — Step 2: Theme Engine & VS Code Theme Store Protocol (`fg-theme`)

## Summary

Added `crates/fg-theme` (Layer 0, `#![forbid(unsafe_code)]`, zero external crates beyond workspace `serde` + `serde_json`) to power Fulgurite's live GUI theming and VS Code theme compatibility.

## Implemented Modules

- **`crates/fg-theme/src/lib.rs`**:
  - `Color` (`#RGB`, `#RGBA`, `#RRGGBB`, `#RRGGBBAA` parsing, exact sRGB alpha compositing, CSS `#RRGGBBAA` vs Qt/QML `#AARRGGBB` formatting).
  - 37-token semantic `ThemePalette` covering surfaces/chrome, disassembly & LIR/MIR syntax, CFG branch edges, basic block cards, and confidence badges.
- **`crates/fg-theme/src/contrast.rs`**:
  - Exact WCAG 2.1 luminance (`0.04045` sRGB linearization threshold) and contrast ratio.
  - Hue-preserving HSL lightness repair (`ensure_contrast`) and full-palette guard (`enforce_palette_contrast`) so imported themes never produce unreadable panes.
- **`crates/fg-theme/src/builtin.rs`**:
  - 24 curated built-in themes (18 dark, 6 light), led by **Fulgurite Obsidian** (default) and **Fulgurite Light**, plus Catppuccin (Mocha/Macchiato/Frappé/Latte), Tokyo Night/Storm, Gruvbox Dark/Light, Dracula, Nord, One Dark Pro, Rosé Pine/Moon, Kanagawa Wave, Everforest Dark, GitHub Dark/Light, Solarized Dark/Light, Monokai Pro, Ayu Mirage, and Vesper.
- **`crates/fg-theme/src/zip.rs`**:
  - Pure-Rust, bounds-checked ZIP + RFC 1951 Inflate (`Stored`, fixed Huffman, dynamic Huffman) + IEEE 802.3 CRC-32 reader.
  - Supports streaming bit-3 data-descriptor ZIPs (`vsce` output), rejects ZIP64/encrypted entries/path traversal, and enforces hard caps (`32 MiB` archive, `1024` entries, `4 MiB` per entry, `16 MiB` total extracted).
- **`crates/fg-theme/src/vscode.rs`**:
  - JSONC preprocessor (UTF-8 BOM, `//` and `/* ... */` comments, trailing commas, string-safe).
  - Recursive `"include"` inheritance with cycle detection and depth cap (`MAX_INCLUDE_DEPTH = 8`).
  - Deterministic TextMate-scope specificity mapper + `semanticTokenColors` fallback + `.vsix` multi-theme archive importer.
- **`crates/fg-theme/src/openvsx.rs`**:
  - Zero-network Open VSX `/api/-/search` URL builder, JSON response parser, strict HTTPS + host allowlist validator (blocks `http://`, `file://`, userinfo `@`, IP literals, non-443 ports, and non-allowlisted hosts), and `HttpTransport` trait ready for Step 3's GUI HTTPS client.
- **`crates/fg-theme/src/store.rs`**:
  - Atomic XDG persistence (`$XDG_DATA_HOME/fulgurite/themes/<id>.json`), strict filename-safe slug validation, and `ThemeRegistry` combining built-ins with user-installed themes.
- **Workspace registration**:
  - Registered `fg-theme` at Layer 0 in `xtask/src/main.rs`, `Cargo.toml`, and `Cargo.lock` (0 new external crates).

## Verification

- `cargo fmt --all --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- `cargo xtask layers` (`11 crates, every internal dependency points downward`)
- `cargo +1.88 check --workspace --all-targets --locked`
- `FG_REQUIRE_M32_ORACLE=1 cargo test --workspace --locked`
