# Changelog

## Unreleased

## 0.3.4 (2026-12-31)

Windows `.msi` system installer and Windows desktop polish release (supersedes unpublished
`v0.3.2` and `v0.3.3` tags):

- **Windows `.msi` installer (`tools/release/fulgurite.wxs`, `.github/workflows/release.yml`):**
  replaced the portable Windows `.zip` with a self-contained WiX v5 `.msi` installer
  (`fulgurite-0.3.4-x86_64.msi`) that installs `fulgurite.exe` and its bundled Qt 6.8
  runtime into `C:\Program Files\Fulgurite`, creates Start Menu and Desktop shortcuts with
  the Fulgurite logo, adds the install directory to system `PATH`, supports in-place
  `MajorUpgrade`, and is verified end-to-end in CI (`msiexec /i` → synchronous
  `Start-Process -Wait` `--smoke-test` → `msiexec /x`).
- **Windows GUI subsystem (`gui/src/main.rs`):** switched `fulgurite.exe` to PE Subsystem
  `WINDOWS` (`windows_subsystem = "windows"`) so double-clicking from Start Menu or Explorer
  no longer spawns a background console window, while attaching to the parent console on
  CLI flags (`--version`, `--help`, `--smoke-test`) so terminal and piped output keep
  working.
- **CLI ergonomics & CI smoke-test exit codes (`gui/src/main.rs`, `gui/src/hub.rs`, `gui/src/controller.rs`):**
  added `-h` / `--help` usage output before Qt initialization, and made `--smoke-test` log
  binary load errors to stderr and exit non-zero (`1`) on missing or invalid inputs.
- **Windows window title & config/data paths (`gui/qml/Main.qml`, `gui/src/diagnostics.rs`, `crates/fg-store/src/user_layer.rs`, `crates/fg-theme/src/store.rs`):**
  removed the duplicate `Fulgurite - <name> - Fulgurite` title prefix on Windows, preferred
  `%APPDATA%` / `%LOCALAPPDATA%` ahead of `HOME` on Windows (when Git Bash/MSYS2 sets
  `HOME`), and stopped serializing the legacy global `diagnostics_opt_in` flag now that
  opt-in is stored per project in `diagnostics_opted_in_projects`.

## 0.3.1 (2026-12-31)

Desktop GUI performance, interaction, and layout polish patch release:

- **Fast system monospace font discovery (`gui/`):** added native `fc-list :mono family`
  enumeration on Linux and lazy, candidate-filtered fallback probing on macOS/Windows,
  eliminating the ~330 MB font-cache RSS spike and UI stall when opening Settings.
- **CFG Graph wheel zoom & keyboard zoom shortcuts:** removed the restrictive
  multi-modifier mask on `CfgGraphView`'s `WheelHandler` so mouse-wheel zoom,
  `Ctrl+Wheel` zoom, and two-finger trackpad pan work reliably, and consolidated
  `StandardKey.ZoomIn` / `ZoomOut` onto `sequences:` (eliminating Qt startup warnings).
- **Zoomed IR & Disassembly clipping:** clipped `RichText` IR and Disassembly rows so
  long IR lines never overlap right-aligned `@0x...` origin tags at high Workbench zoom.
- **TopBar, StatusBar & window cleanups:** kept the `Settings` button visible at
  `1520×920` width, elided long project save paths in the bottom status bar so `Zoom:`,
  `Graph:`, and `Cursor:` stay visible, fixed duplicate Linux window titles, removed a
  redundant QML font binding, and eliminated `CommandPalette` `DelegateModel::cancel`
  warnings.

### DOI (2026-12-31)

- 0.3.0 is archived on Zenodo. `CITATION.cff` and the README record the 0.3.0 DOI
  (10.5281/zenodo.25819177) alongside the concept DOI (10.5281/zenodo.25066194), the
  0.2.0 DOI (10.5281/zenodo.25697991), and the 0.1.0 DOI (10.5281/zenodo.25066195).

## 0.3.0 (2026-12-30)

Intermediate-representation and native desktop GUI release: completes **Milestone M2
(IR stack)** and **Milestone M3 (Native Desktop GUI v1 — `fulgurite`)**. Adds a
bit-exact, real-CPU-verified LIR/MIR/SSA stack for x86-64, x86-32, and AArch64, a
24-theme + VS Code-compatible theme engine (`fg-theme`), and a standalone native Rust +
QML desktop workbench (`fulgurite`) for Linux, macOS, and Windows.

**Distribution & CLI policy starting in v0.3.0:** public releases ship the native
desktop GUI (`fulgurite`, with bundled Qt 6.8 runtime) only. The CLI and headless
automation track moves completely to a subscription-licensed private edition
(`fulgurite-cli`). M1 function-recovery code is unchanged from `v0.2.0` (99.46% recall /
99.79% precision across 4,154 stripped binaries in
[`docs/benchmark/v0.2.0`](https://github.com/fulgurite-sec/fulgurite/blob/v0.2.0/docs/benchmark/v0.2.0/README.md)).

### Native Desktop GUI (`fulgurite`, M3) (2026-12-30)

- **Pure Rust + QML workbench (`gui/`):** standalone native desktop binary (`fulgurite`,
  `cxx-qt 0.10`, Qt Quick 6, zero hand-written C++ files) keeping all core crates
  `#![forbid(unsafe_code)]` and independent of Qt6 for headless workspace builds.
- **Synchronized 4-zone Workbench:** searchable/sortable Functions sidebar with
  confidence badges, virtualized Linear Disassembly (`Intel`/`AT&T`), IR Inspector
  (`LIR`/`MIR`, `SSA`, `Flat`/`Fold`, `Origins`), virtualized synced Hex View (exact
  instruction/MIR byte highlighting, VA and `off:0x...` navigation), incoming/outgoing
  Xrefs (`Fn`/`Cursor` scope), right-hand Facts & Evidence Inspector, and visual Stack
  Frame layout with clickable slot jumps.
- **GPU-rendered interactive CFG Graph:** deterministic Sugiyama layered layout
  (`fg-analysis::graph_layout`) with 1D contiguous-cluster horizontal centering,
  batched `QtQuick.Shapes` (`Shape.CurveRenderer`) cubic Bezier edges (True / False /
  Loop-Unconditional / Indirect jump-table stubs), `Asm | MIR` block toggle, floating
  interactive minimap, and 3-mode large-function handling (`> 1,000` blocks: default
  Neighborhood view, Fast Layout, and cancellable Full layout via `AtomicBool`).
- **Binary Overview, Strings & Symbols:** immediate post-open Overview tab showing
  binary identity, clickable entry VA, SHA-256 copy, full `MitigationReport` with
  verbatim evidence and 1-click file-offset jumps to Hex View, loader-truth segments vs
  advisory sections (red RWX highlights), header fields with byte spans, severity-sorted
  anomalies, plus virtualized searchable Strings (ASCII/UTF-16LE/UTF-16BE with xref
  counts) and Symbols tables.
- **Live edits, persistence, keybinds & diagnostics:** live Rename (`N`), inline
  Comment (`;`), and sticky Function Rejection with Undo/Redo (`Ctrl+Z`/`Ctrl+Shift+Z`)
  and project save/reload (`Ctrl+S` writing `fg-store` SQLite cache + VA-sorted JSONL
  user layer); four keybind presets (*Fulgurite*, *IDA-like*, *Binja-like*,
  *Ghidra-like*), Command Palette (`Ctrl+K`), Go-To (`G`), Settings dialog (`Ctrl+,`),
  and an opt-in startup zero-PII confidence-calibration diagnostics prompt (enums and
  numeric histograms only, payload preview, local preview only by default).
- **Theme engine (`fg-theme`):** 24 curated built-in dark and light palettes (37
  semantic RE tokens), pure-Rust bounds-checked VS Code `.vsix` (ZIP + RFC 1951
  Inflate + CRC-32) and JSONC importer with WCAG 2.1 contrast repair, and explicit-action
  Open VSX Theme Store search/install.
- **Day-1 usability & workflow polish:** Welcome screen with persistent Recent Binaries
  and remembered `FileDialog` directory, window-wide drag-and-drop for ELF/PE binaries
  and `.vsix`/`.json` themes, clear dismissible error banner with file-type hints
  (shell wrapper scripts, Mach-O, ZIP, static archives), `Ctrl+C` and right-click
  clipboard copy across Disassembly/IR/Hex, in-pane Find (`Ctrl+F`) in Disassembly and
  IR, and synchronized `↑`/`↓` keyboard instruction stepping.
- **Cross-platform release packaging & CI:** added dedicated `gui (Linux Qt6)` CI job
  (`cargo fmt`, `qmllint`, `clippy -D warnings`, unit tests, offscreen `--smoke-test`)
  and updated `.github/workflows/release.yml` to build, bundle Qt 6.8.3, verify in a
  clean environment, and sign desktop `fulgurite` archives for Linux x86-64/AArch64,
  macOS Apple silicon/Intel, and Windows x86-64.

### Milestone M2: IR Stack (2026-12-29 – 2026-12-30)

- **LIR/MIR core (`fg-ir`):** Struct-of-Arrays arena (`Inst <= 32` B with interned
  `PassIdx`), dense O(1) register `slot_table`s, multi-space memory (`Ram`, `Fs`, `Gs`),
  first-class carry/overflow/parity/IEEE-754 scalar FP primitives (`Op::FRound`,
  `FpNaNPolicy`), pooled `Op::Switch` and `CallData`, `ExplainLog`, structural and
  Cooper-Harvey-Kennedy dominance `verify_ssa`, flat/folded formatter with layer-clean
  `SymbolResolver`, and a host-independent concrete evaluator with per-bit `undef`
  tracking and sparse 4 KiB paged memory.
- **Real-CPU-verified lifters (`fg-arch-x86`, `fg-arch-arm64`):** bit-exact x86-64,
  x86-32, and AArch64 LIR lifters verified via standalone C `ptrace`/trampoline
  differential oracles on real hardware: **8,348 x86-64 checks** and **16 x86-32
  checks** (0 mismatches) on Intel x86-64, **5,728 AArch64 checks** (0 mismatches in
  1.36 s) on AWS Graviton4 silicon (`c8g.large`, Neoverse-V2), and **5,936 checks** (0
  mismatches) under local QEMU, plus a native `ubuntu-24.04-arm` CI lifter oracle job.
- **SSA, stack/ABI & MIR optimization (`fg-analysis`):** single-arena function lifting,
  fully iterative Braun et al. (CC 2013) SSA with Tarjan SCC cycle cleanup, whole-SSA
  affine stack-pointer tracking cross-checked against `.eh_frame` (`DW_CFA_*`) and PE
  `.pdata`/`.xdata` (x64 + ARM64), calling-convention detection and ABI call lowering
  (`fg-store` schema v2 with `CallingConv`/`StackFrame`/`StackSlot` facts), Braun stack
  promotion, x86 + AArch64 NaN-exact flag/bit-slice folding, Wegman-Zadeck SCCP with
  relocation-safe `.rodata` folding, and DCE — verified across **9,288 concrete
  LIR-vs-MIR differential executions** (43 functions × 216 inputs, 0 mismatches, cutting
  `-O0` IR size by 84–86% and `-O2` by 62–78%).
- **Service API, fuzzing & verification (`fg-service`, `fuzz`):** `Session::ir` /
  streaming `Session::ir_each`, `lift` and `ir_pipeline` libFuzzer targets (67,796
  `lift` runs and 644 `ir_pipeline` runs, 0 crashes, 100% `verify_function`/`verify_ssa`),
  and multi-arch stress lifting of **31,114 functions / 3,236,600 instructions** across
  33 binaries (99.51% exact, 53,575 stack slots promoted, 0 panics in 75.56 s).

### DOI (2026-12-28)

- 0.2.0 is archived on Zenodo. `CITATION.cff` and the README record the 0.2.0 DOI
  (10.5281/zenodo.25697991) alongside the concept DOI (10.5281/zenodo.25066194) and the
  0.1.0 DOI (10.5281/zenodo.25066195).

## 0.2.0 (2026-12-28)

Function-recovery accuracy release: adds Go `pclntab` parsing (ELF and PE, Go 1.2–1.27+),
PE `.pdata` unwind ranges and intra-function dispatch-table handling, AArch64 relaxed-FDE,
PLT-stub and cross-block `adrp` fixes, epilogue-verified tail calls, and a calibrated
post-CFG gap sweep for binaries without unwind tables. Across all 4,154 stripped binaries
(1,219,006 true functions), Fulgurite reaches **99.46% recall** (+1.29 pp over v0.1.0)
and **99.79% precision** (+0.70 pp) with 0 errors and zero regressions across all 36
configurations, while holding the M1 gate (`gcc-O2`, `clang-O2`) at **99.96% recall /
99.99% precision**; every result is in
[`docs/benchmark/v0.2.0`](https://github.com/fulgurite-sec/fulgurite/blob/v0.2.0/docs/benchmark/v0.2.0/README.md).

### Benchmark v0.2.0 (2026-12-27)

- `docs/benchmark/v0.2.0/` records the full 5-tool run on 4,154 stripped binaries (36
  configurations, 1,219,006 true functions, 1800 s per-binary budget) against Binary
  Ninja Free 6.0.10905-Stable, Ghidra 12.2, angr 10.0.8, and rizin 0.9.1.
- Key Fulgurite gains over v0.1.0: `go-arm64` 90.91% → 100.00% recall / 80.98% → 100.00%
  precision; `go-amd64` 89.40% → 100.00% / 82.94% → 99.99%; `go-386` 91.29% → 100.00% /
  85.87% → 99.99%; `aarch64-clang-O2` 97.06% → 100.00% / 95.80% → 100.00%;
  `gcc-O2-nounwind` 72.14% → 98.60% / 99.05% → 99.88%; `clang-O2-nounwind` 65.96% →
  79.89% / 98.47% → 99.49%; `mingw64-O2` 99.70% → 99.91% / 94.19% → 98.98%; `mingw32-O2`
  90.85% → 97.07% / 76.47% → 81.75%.

### Epilogue-verified tail calls and non-unwind gap sweep (2026-12-26)

- `fg-analysis::cfg`: promotes unconditional `jmp`/`b` tail calls in callers without
  unwind ranges when immediately preceded by a frame-teardown epilogue (`leave`,
  callee-saved `pop`, or matching `add rsp/esp, imm` on x86/x86-64; `ldp x29, x30,
  [sp], #imm`, `ldr x30, [sp], #imm`, `ldp`/`ldr x30` + `add sp`, or
  `autiasp`/`autibsp` on AArch64), allowing up to three trailing non-stack
  argument-setup instructions. Guards against x86-32 cdecl `push; call; add esp, imm;
  jmp` cleanups, shared/epilogue-start targets, and internally reachable merge blocks,
  and threads `mode` through `tail_call_facts`, `is_thunk`, and `only_padding`.
- `fg-analysis::cfg`: adds a post-CFG gap sweep (`PASS_SWEEP = "cfg.sweep"`) that runs
  last in `recover()` only inside executable sections lacking `.pdata` and
  `.gopclntab` coverage and where `.eh_frame` covers under half of known code bytes
  (and not every non-entry recovered function), keeping unwind-equipped builds
  untouched (`gcc-O2`, `clang-O2`, `rust-*`, `mingw64-*`, Go) while still sweeping
  `-nounwind` builds that retain CRT FDEs.
- `fg-analysis::cfg`: scans uncovered gaps after alignment padding (including `int3`,
  zero-byte inter-object padding, and 32-bit GCC identity `lea esi, [esi+0x0]` /
  `lea esi, cs:[esi+eiz*1+0x0]`) for compiler entry prologues, `endbr`/`bti c`/`paciasp`
  landing pads, and PE32 IAT import thunks. Tracks forward `Flow::Branch` origins to
  backtrack shrink-wrapped prologues to their early-exit entry, speculatively runs
  `build()` to reject `bad_decode` or overlapping candidates, and applies the `.cold`
  single-jumper no-return fragment filter. Accepted facts are tagged
  `Status::Inferred`, `EvidenceKind::Pattern`, `cfg.sweep`, calibrated at `0.99`
  (`Bucket::Strong`, capped below `Certain`) from 491/491 (100.00%) measured precision
  on the 35-binary 5-config slice (`zlib`, `bzip2`, `lua`, `sqlite`).

### AArch64 CFG, unwind-entry and effect fixes (2026-12-26)

- `fg-analysis::cfg`: stops skipping leading `nop` instructions on non-signal FDEs of
  aligned fixed-width architectures (AArch64) and skips any non-signal FDE whose
  `pc_begin` is already an accepted function entry. Fixes `ld.lld` in-place
  `adrp+add`/`adrp+ldr`/TLS relaxations (`nop; adr`) at `func + 0` that previously
  shifted uncalled functions by 4 bytes (`+1` miss and `+1` extra) and created
  duplicate `+4` entries inside already-called functions.
- `fg-analysis::cfg`: broadens PLT section exclusion to `.plt*` and `.iplt*` (matching
  `xtask measure`), extends `stub_never_returns` to 6 instructions with AArch64
  address-pair tracking (covering 4–6 instruction PLT, BTI, and PAC stubs so
  `bl abort@plt` / `bl exit@plt` terminate blocks on the first pass), and checks
  `arch.mem_addr` alongside `insn.mem` when invalidating spilled stack slots on
  non-frame stores.
- `fg-analysis::cfg`, `fg-analysis::xrefs`: propagates dominating `Known` register
  values (`block_known_inputs`) across basic blocks on address-pair architectures so
  cross-block hoisted `adrp` + `add`/`sub` and `adrp` + `ldr` + `br`/`blr` pairs
  recover code pointers, GOT slots, and xrefs; restricts `cfg::build` binary
  `addr_refs` to `Add`/`Sub` of a known base constant and an immediate.
- `fg-arch-arm64`: adds exact `Effect` descriptions for logical-immediate `and`/`ands`,
  `ubfm`/`sbfm` bitfield masks/shifts/extensions (`ubfx`, `uxtb`, `uxth`, `lsl`,
  `ubfiz`, `sxtb`, `sxth`, `sxtw`, `sbfiz`), frame-relative `str`/`stur` spills
  (`[sp/x29 + disp]`), and PAC register branches (`braa`/`brab`/`blraa`/`blrab`).

### Go pclntab function and symbol recovery (2026-12-26)

- `fg-loader`: parses Go 1.2–1.27+ runtime PC/line tables (`pclntab`, magics
  `0xfffffffb`, `0xfffffffa`, `0xfffffff0`, `0xfffffff1`) for both ELF and PE binaries
  (via `.gopclntab` / `.data.rel.ro.gopclntab`, `runtime.pclntab`, or aligned magic
  scan on stripped PE and sectionless ELF images), resolving `runtime.text` through
  `runtime.moduledata` (required for Go 1.26+ where `pcHeader.textStart` is zero) as
  well as `pcHeader.textStart` and `.text`. Emits `SeedKind::GoPclntab` and
  `SymbolTable::GoPclntab` (keeping `LoadedBinary::is_stripped()` true when `.symtab`
  or COFF symbols are absent) with five tested `go.pclntab.*` anomaly codes.
- `fg-analysis`: seeds Go `pclntab` functions and ranges as `Status::Declared` (`0.98`),
  includes `SeedKind::GoPclntab` in `unwind_ranges()` so interior jump-table and data
  words are not promoted as functions, skips direct `cfg.calls` targets strictly inside
  a Go `pclntab` function (Duff's-device offsets in `runtime.duffzero` / `duffcopy`),
  excludes mapped ELF file/program/section headers and metadata segments from
  `cfg.pointers`, filters fixed-address comparison/flag/masking immediates, and rejects
  x86 zero-byte padding (`00 00`) in `DataWords` scanning.
- `fg-cli`: adds `--table gopclntab` to `fulg symbols`, renders `pclntab` in symbol
  listings, and shows Go `pclntab` symbol counts in `fulg info`.

### PE unwind ranges, dispatch tables and 32-bit switch tracking (2026-12-26)

- `fg-analysis::cfg`: `unwind_ranges` now includes PE `.pdata` (`ExceptionTable` and
  `ExceptionFragment`) alongside ELF `.eh_frame`, preventing `cfg.pointers` from promoting
  internal labels (such as computed-goto dispatch tables) inside PE64 functions, enabling
  PE range-exit tail-call detection, and recording PE exception fragments.
- `fg-analysis::cfg`: splits `cfg.pointers` into code-computed addresses (`lea`,
  `adrp+add`, fixed-address immediates) before load-time `RELATIVE` relocations, so
  `_start` → `main` and the reachable call graph settle before relocated pointer tables
  are scanned.
- `fg-analysis::cfg`: detects unresolved intra-function pointer dispatch tables
  (computed-goto VM tables and unresolved relocated switch tables) referenced by indexed
  indirect jumps (`jmp [base + idx * word]`), verifying handlers against the owning
  function so dispatch labels are kept inside the function and calls from handlers are
  recovered while `no-return` stays conservative (`unresolved = true`).
- `fg-ir`, `fg-arch-x86`, `fg-analysis::track`: adds `Effect::Store` for stack-frame
  spills (`[rsp/rbp + disp]`) and tracks frame-slot spills/reloads in `Tracker` so
  32-bit register-spilled switch bounds survive reload (cleared on calls or non-tracked
  memory writes).
- `fg-analysis`: `examples/recall` and `tests/cfg.rs` now strip PE COFF symbols
  (`SymbolTable::Coff`) alongside ELF `.symtab` and exclude `.iplt*` sections.

### Preprint citation (2026-12-23)

- The README's citing section cites the preprint that evaluates 0.1.0 (Zenodo,
  10.5281/zenodo.25551859), with a BibTeX entry; it replaces a paragraph that had lost
  its Markdown formatting and cited the earlier draft.
- `CITATION.cff` lists the preprint under `references`; "Cite this repository" still
  cites the software.

### DOI (2026-12-11)

- 0.1.0 is archived on Zenodo. `CITATION.cff` and the README give the concept DOI
  (10.5281/zenodo.25066194, all versions) and the 0.1.0 DOI (10.5281/zenodo.25066195);
  the README has a DOI badge.

## 0.1.0 (2026-12-10)

The first release: `fulg`, a command-line tool that loads ELF and PE files, disassembles
x86, x86-64 and AArch64 code, and recovers functions and cross-references, each with a
confidence and the evidence for it. Function recovery is measured against Binary Ninja,
Ghidra, angr and rizin on 4,154 stripped binaries; every result, losses included, is in
[`docs/benchmark/v0.1.0`](https://github.com/fulgurite-sec/fulgurite/blob/v0.1.0/docs/benchmark/v0.1.0/README.md). Not in this release:
decompilation, type recovery, the Python API and the graphical interface.

### Release v0.1.0 (2026-12-10)

- `.zenodo.json` describes the release for its Zenodo archive and DOI: title, author
  with ORCID, licence, keywords, and links to the benchmark and the project site.
- `CITATION.cff`: version 0.1.0 and its date; the title and abstract say what this
  release is (a disassembler; no decompiler yet, and confidences not yet calibrated).
- README: how to download and verify a release, and the status (M0 and M1 done).

### Release workflow (2026-12-10)

- `.github/workflows/release.yml` runs on `v*.*.*` tags. It checks that the tag matches
  the workspace version and that CHANGELOG.md has the version's section, then builds
  `fulg` for x86-64 and AArch64 Linux (static, musl), Apple silicon and Intel macOS, and
  x86-64 Windows, each on its own runner, and runs `fulg --version` on every one.
- Each archive holds `fulg`, LICENSE, NOTICE and README.md. The release gets
  `SHA256SUMS`, a keyless cosign signature bundle (`.sigstore.json`) for every archive
  and for `SHA256SUMS`, and a GitHub build-provenance attestation for every archive.
  The notes are the CHANGELOG section plus how to verify a download. A tag with a
  suffix (`v0.1.0-rc.1`) makes a pre-release.
- Every action is pinned to a commit, and cosign (v3.1.6) to its SHA-256.
- Not signed for the operating systems: the macOS binaries aren't notarized and the
  Windows binary has no Authenticode signature, so Gatekeeper and SmartScreen warn on
  first run.

### Benchmark: function recovery against four other tools (2026-12-10)

- `docs/benchmark/v0.1.0/` records the full run: Fulgurite, Binary Ninja Free 6.0, Ghidra
  12.2, angr 10.0.8 and rizin 0.9.1 on 4,154 stripped binaries in 36 configurations,
  under the same rules (1800 s per binary, default settings, failures count). It holds
  the scorer's report, every binary's counts, the corpus manifest, timings, failures and
  how to run it again; the tools' function lists were not kept.
- On gcc and clang `-O2` Fulgurite finds 99.96% of functions at 99.99% precision, the
  highest recall of the five; over all binaries, 98.17% at 99.09%, the highest precision.
  It is behind other tools without unwind tables (66–72% recall), on Go (89–91%), on
  32-bit Windows (76% precision) and on overall recall (angr, 98.52%).
- M1 step 8 is done: its exit criterion, recall ≥ 95% on stripped `-O2`, is met.
- `cargo xtask measure`: a binary that cannot be read now gives one result per tool, as
  every other binary does, instead of three.

### Measurement: fixes from the first run on Ubuntu (2026-12-10)

- `tools/measure/setup-ubuntu.sh` installs `m4` and `bison`: groff's configure needs
  them, and every groff build failed without them.
- `tools/measure/corpus.sh` builds coreutils in `clang-O2-static` and `gcc-O2-nopie`
  again, and `stdbuf` in every config. The config's `-static`, `-no-pie` and `-fno-pie`
  also reached the one shared library coreutils builds, `src/libstdbuf.so`, and broke
  it (`-fno-pie` cancels its `-fPIC`); that library and its one object now get the
  config's flags without those three, through make target-specific variables.
  coreutils' configure decided whether to build `stdbuf` by linking a test program
  with the same flags, so `gcc-O2-static` and `clang-O2-nopie` had silently left
  `stdbuf` and `libstdbuf.so` out; it is now told to build them
  (`utils_cv_stdbuf_supported=yes`). Every other file is built as before (checked: the
  other 107 coreutils binaries of those two configs are byte-identical). In the
  `-static` configs `libstdbuf.so` is still a shared library.
- `tools/measure/setup-ubuntu.sh` sets needrestart to list services rather than restart
  them, so an `apt-get install` during a run cannot restart the run.

### angr and rizin exports; the same rules for every tool (2026-12-10)

- `tools/measure/angr-export.sh` (angr 10.0.8, `CFGFast` with default options, no
  libraries or debug information loaded) and `tools/measure/rizin-export.sh` (rizin
  0.9.1, `aaa`) write `<binary>.angr.txt` and `<binary>.rizin.txt`; `cargo xtask
  measure` scores both. angr's own alignment-padding "functions" are left out.
- One set of rules for every tool, in `tools/measure/export-lib.sh` and the scorer: 1800
  seconds per binary, wall clock from start to list (Ghidra's limit covered analysis
  only before; Fulgurite now gets the same budget in `cargo xtask measure`); a tool's
  own failure is a miss; a tool that finds nothing gets an empty list rather than none;
  empty home directory and no debuginfod for every tool, and rizin's `/usr/lib/debug`
  lookup pointed at an empty directory.
- `tools/measure/ghidra-list.py` is now `rebase-list.py`, shared by Ghidra, angr and
  rizin.
- `tools/measure/setup-ubuntu.sh` makes an angr venv from hash-pinned requirements
  (setuptools and wheel pinned too, for the two dependencies published only as source)
  and installs rizin's official static build, SHA-256 checked.
- Step 8 notes: the shared rules, angr and rizin, and the m8a.2xlarge plan.

### Ghidra export (2026-12-10)

- `tools/measure/ghidra-export.sh`: writes Ghidra's function list for every ELF and PE
  file given, by running `analyzeHeadless` with Ghidra's default analysis in a
  throwaway project. `tools/measure/ghidra/ExportFunctions.java` writes the functions
  (imports left out) and `tools/measure/ghidra-list.py` subtracts Ghidra's load offset.
  `cargo xtask measure` reads the resulting `<binary>.ghidra.txt` files.
- Ghidra runs with an empty home and no debuginfod sources: otherwise its DWARF
  analysis fetches a stripped binary's debug file by build ID and lists every function
  from it. A binary where Ghidra still loads an external debug file gets no list.
- A tool's own failure on a binary (analysis timed out, the tool crashed) now counts as
  a miss: both exporters write a list holding only `# failed: REASON`, and
  `cargo xtask measure` counts that binary with nothing found and lists the reason under
  the tool's errors. Before, a binary without a list was left out of the tool's totals,
  which made a tool that failed look better.
- `tools/measure/setup-ubuntu.sh` installs Java 25 and the official Ghidra 12.2
  release, checked against its SHA-256.

### CI: no merge-conflict markers (2026-12-10)

- The `hygiene` check (`tools/ci/hygiene.sh`) fails a pull request when any file at
  its head has a merge-conflict marker line (`<<<<<<< `, `||||||| `, `=======`,
  `>>>>>>> `). The whole tree is checked, not only the lines the pull request adds.
  PR #11 merged `CHANGELOG.md` with markers in it; #12 removed them.

### Bot: keep pull requests up to date (2026-12-10)

- `main`'s rules require a branch to be up to date before it merges, so each merge
  left every other open pull request waiting for "Update branch". After every push to
  `main` the bot now updates each open pull request with auto-merge on that `main` has
  moved past (`tools/ci/update-behind.sh`), and a pull request whose checks finish
  after `main` moved is updated instead of failing to merge. The update is a merge of
  `main` into the branch, made as the project's GitHub App so CI runs again; the squash
  merge keeps `main` linear. When the update conflicts, or a fork does not allow edits
  by maintainers, the bot says so on the pull request once.

### Bot: merge as soon as the checks pass (2026-12-10)

- A new bot job runs when the `ci` or `hygiene` workflow finishes on a pull request.
  If auto-merge is on and every check `main` requires has passed on that commit,
  `tools/ci/merge-on-green.sh` merges it at once, pinned to that commit. GitHub's own
  auto-merge stays on too; it can lag or not fire (PR #13 sat green until `/merge`).
  The job reads with the workflow token, merges as the project's GitHub App, and runs
  the script from `main`, never from the pull request.

### CI: no build for documentation-only changes (2026-12-10)

- `tools/ci/changes.sh`, run by a new `what changed` job in `ci.yml`: the build and
  test jobs are skipped when every changed file is documentation (Markdown,
  `docs/assets/`, `CITATION.cff`, `LICENSE`, `NOTICE`, issue templates) and none of
  them is included by the Rust sources. Anything else, or a change that cannot be
  worked out, runs them; if the `what changed` job fails, they run too. A job
  skipped this way counts as passed for the required checks.
- Both Rust jobs cache the build (`Swatinem/rust-cache`, pinned to a commit), saved
  only from `main`.

### Binary Ninja Free export (2026-12-10)

- `tools/measure/bn-export.sh`: writes Binary Ninja Free's function list for every ELF
  and PE file given, by running its GUI on invisible X screens (Xvfb, xdotool), waiting
  for analysis to finish, and exporting the linear view. `tools/measure/bn-linear.py`
  reads the function headers out of the export and subtracts Binary Ninja's load offset.
  `cargo xtask measure` already reads the resulting `<binary>.bn.txt` files.
- `tools/measure/setup-ubuntu.sh` installs Xvfb, xdotool and Qt's X libraries. Binary
  Ninja Free itself is downloaded by hand.

### Release gate per release (2026-12-10)

- Design §1.5 and §21.7: until v1, a release is gated only on the metrics for what it
  claims, on the configs it declares. Every tool's result is still published for every
  declared config, and configs where Fulgurite is not the best are listed as known gaps.
- v0.1.0 claims loading, disassembly, function recovery and cross-references; its gated
  metric is function-boundary precision and recall on the x86-64 ELF corpus.

### Logo (2026-12-10)

- `docs/assets/`: the Fulgurite logo (three broken rings), the logo mark alone, the
  wordmark for dark and light backgrounds, the bot's avatar and the repository's
  social preview, as SVG with PNG exports. The README shows the wordmark at the top.
  The wordmark's letters are JetBrains Mono Bold (SIL Open Font License 1.1), turned
  into outlines.

### Pull request bot (2026-12-09)

- `.github/workflows/bot.yml`: a pull request opened by a repository admin gets squash
  auto-merge, so GitHub merges it once the required checks pass (drafts wait until
  they are marked ready). `/merge` as the first line of a comment, from an admin or
  maintainer, does the same for any pull request. It acts as the project's GitHub App,
  so the merge runs CI on `main`; it checks out and runs no code from pull requests.

### Removed: IDA from the measurement (2026-12-09)

- IDA is no longer part of the function-recovery measurement or the release benchmark.
  Hex-Rays' EULA (§2.1(5)) does not allow a competitor to use IDA, or anyone to use it
  for benchmarking or for publishing data on its performance. No IDA result was
  published.
- Removed `tools/measure/ida-export.sh` and `fulg_export.idc`, IDA from
  `cargo xtask measure`, and the Xvfb, xdotool and Qt packages from
  `tools/measure/setup-ubuntu.sh`.
- Design §1.5 and §21.7: the benchmark is against Binary Ninja, Ghidra, angr and rizin.

### Licence: Apache-2.0 (2026-11-25)

- Fulgurite is now licensed under the Apache License, Version 2.0 (`LICENSE`), with a
  `NOTICE` file. It was proprietary before.
- `fg-arch-arm64` is `Apache-2.0 AND BSD-3-Clause`: its generated tables keep the
  BSD-3-Clause notice of Arm's Machine Readable Specification.
- Every source file carries SPDX headers (`SPDX-FileCopyrightText`,
  `SPDX-License-Identifier`); `tools/arm64/gen.py` writes them into the tables it
  generates.
- `CITATION.cff` with the author's ORCID, for GitHub's "Cite this repository".

### Fixes (2026-11-25)

- ELF section flags: `R` (`SHF_GNU_RETAIN`) was shown for every file. readelf
  names it only when `EI_OSABI` is GNU or FreeBSD; for System V files (Ubuntu's own
  binaries) the bit is an OS-specific `o`. `sh_flags_letters` now follows readelf's
  rules exactly, taken from binutils' `get_elf_section_flags`: the file's OS/ABI,
  `D` for `SHF_GNU_MBIND`, `y` (ARM) and `v` (PowerPC), one `o` or `p` for a whole
  OS or processor range, `x` for other bits, and readelf's order. It no longer
  returns `None`.
- `fulg sections` ends a row with the raw flags value when its letters include
  `o`, `p` or `x`, which do not say which bit was set (it printed only the raw
  value before, in place of the letters). The legend lists every letter, and `O`
  is now described as readelf does ("extra OS processing required"), not as
  "OS-specific".
- The readelf oracle compares flag letters exactly, order included, and a new
  oracle test checks a retained and an MBIND section under the System V, GNU,
  FreeBSD and Solaris OS/ABIs. Found by CI: Ubuntu 24.04's `/bin/cat` has a
  retained section.

### M1 step 8: measurement tools (2026-10-29)

- `tools/measure/corpus.sh`: builds the function-recovery corpus from 12 pinned
  open-source programs (GNU coreutils, grep, sed, diffutils, findutils, gawk, groff,
  jq, SQLite, Lua as C and as C++, zlib, bzip2), Fulgurite's own `fulg` (Rust) and Go
  distribution tools, in 36 configs: gcc and clang at every `-O` level, static, LTO,
  no unwind tables, non-PIE, function sections, CET on and off, 32-bit, AArch64,
  MinGW 32- and 64-bit PE. Every binary is kept stripped, unstripped, and with its
  true function list read from the symbol table by binutils.
- `cargo xtask measure CORPUS`: recall and precision of Fulgurite, IDA and Binary
  Ninja against the true lists, per config, for the M1 gate (`gcc-O2`, `clang-O2`), and
  Fulgurite against each other tool on the binaries both have.
- `tools/measure/ida-export.sh` and `fulg_export.idc`: IDA Free's function lists,
  unattended (Xvfb and xdotool drive the GUI; IDA Free has no batch mode).
- `tools/measure/setup-ubuntu.sh`: everything above on a fresh Ubuntu 24.04 server.

### Fuzzing the analysis (2026-10-21)

- New fuzz targets `functions` (seeds, `.eh_frame`, CFG, no-return, jump tables) and
  `xrefs` (cross-references); `tools/fuzz/seeds.sh` rebuilds the seed corpora from
  system ELF files and the analysis test programs (gcc, clang, 32-bit PIC, AArch64).
- Fix (found by fuzzing): a branch to bytes that do not decode makes a block with no
  instructions; the check for blocks running over an FDE-only function built an
  invalid range from it and panicked.

### M1 step 7: cross-references (2026-10-14)

- `fg-analysis::xrefs`: every reference the recovered code and the file's data make
  (calls, jumps, branches, tail calls, jump-table entries, reads, writes, addresses
  taken, pointers), with how each was found and whether it is a guess. Register-built
  addresses (`adrp` pairs, the 32-bit GOT pointer), accesses through relocated pointers
  (GOT entries), and absolute arrays indexed by a register are followed.
- `fulg xrefs FILE [NAME | 0xADDR] [--json]` and `Session::xrefs`.
- `Arch::mem_addr`: the address and access of any memory operand, stores included
  (x86, AArch64). `Effect::Call` for indirect calls.
- `call next; pop r` (clang's 32-bit PIC) sets `r` instead of clobbering every
  register.
- Fix: link-time relocations a file keeps (`--emit-relocs`) were taken for load-time
  ones, so a jump table they had filled was not read. `Relocation::applied_at_load`
  tells them apart.
- Checked against the linker: in 10 builds (x86-64, AArch64, 32-bit PIC), every
  relocated instruction has a reference, every computable target is right, and every
  data reference out of `.text` comes from a relocated instruction.

### Loader limits (2026-10-14)

- PE: a limit on imports in all (`Limits::max_imports`, 65,536): import descriptors
  sharing one long lookup table no longer multiply the work (`pe.import.total_limit`).
- ELF: a limit on relocations in all (`Limits::max_total_relocations`): many tables
  over the same bytes no longer multiply it either (`elf.reloc.total_limit`).
- ELF: relocation places are found through an index of the `PT_LOAD` headers built
  once, not by scanning every header for each relocation.

### M1 step 6: jump tables and register values (2026-10-11)

- AArch64: `Effect` from the encoding's fields. Jump tables (`ldrb`/`ldrh` + `adr` +
  `add ..., sxtb #2`), `adrp` + `add` address pairs, and PLT stubs' `br x17` through
  the import's slot. Tested on clang-built, `rust-lld`-linked programs.
- A call to the function right after the caller is an ordinary call when the callee
  is known from more than that call (a symbol, an FDE, other callers).
- Data words a relocation writes (GOT entries) are not pointers in a fixed-address file.
- Tables in `.data.rel.ro` are read through their `RELATIVE` addends; tables in
  writable memory as the file starts them, at confidence 0.4. Wrapped lower bounds
  (`cmp edx, -8; jb; lea eax, [rdx+8]`) bound the index. A call to a PC thunk sets its
  register (32-bit PIC).
- A new table is read again with its cases in place, and accepted tables are read again
  each round; a table that no longer reads the same is rejected or retracted. Call
  targets and tables are found in the same round (static glibc: 26 → 18 rounds).


- `fg-ir` gains `Effect` (`Arch::effect`): what an instruction does to registers and
  flags, enough to follow a value through a jump-table sequence, and
  `Arch::callee_saved`. Implemented for x86 and AArch64.
- Jump tables are read when the path into the jump bounds the index (`cmp; ja`, `and`),
  by evaluating the jump's target symbolically for every index allowed. Each target is
  an `Edge` fact (`cfg.tables`). gcc and clang, PIC and absolute tables, bounds carried
  across calls in callee-saved registers, a table base loaded before a loop.
- Calls and jumps through a slot holding one of the file's own functions (`RELATIVE`
  GOT entries, a library's GOT entries for its own exports) are calls and tail calls to
  that function; `IRELATIVE` slots are tail calls out. Rust's test program: no-return
  functions 31 → 119, unresolved jumps 561 → 260.
- Files loaded at a fixed address: immediates and, last, aligned data words that hold
  code addresses are pointers (a non-PIE C program without unwind tables: 9 → 25 of 25
  functions).
- The C test matrix adds a `switch` and non-PIE builds (18 builds); every indirect jump
  in them is resolved but crt's.

### M1 step 5: no-return analysis (2026-10-11)

- Functions that never return are found by a fixed point over the call graph, starting
  from the imports that never return by definition. They become `NoReturn` facts
  (`cfg.noreturn`) with how each path ends as evidence, and calls to them end their
  block. Anything not understood (an unresolved jump, undecodable bytes) may return.
- A split-off `.cold` part whose FDE starts in an entry state (in a function without a
  frame at the jump) is a fragment, not a function: it never returns, and one other
  function jumps to it. Static glibc program: precision 99.44% → 100%.
- Retpoline thunks: the call over the capture loop is the thunk's own code, not a call
  to a function. A call into the calling function's own code (a stack switch) means it
  may return.
- `fulg functions` marks functions that never return; the JSON gains `no_return`.

### M1 step 4: CFG recovery and `fulg functions` (2026-10-11)

- `fulg functions FILE [--json]`: every function with its confidence, the pass that
  found it, its name or strongest evidence, and unresolved jumps flagged
  (`fulgurite.functions.v1`).
- Jumps through import slots (PLT stubs, PE import thunks) are resolved tail calls to
  the import. Signal-trampoline FDEs (`SeedKind::UnwindSignal`) start one instruction
  unit before the code. Addresses taken strictly inside an FDE's range are labels, not
  functions.
- Calls to imports that never return (`abort`, `exit`, `__stack_chk_fail`...) end
  their block, so decoding no longer runs on into the next function.
- Static glibc program: 99.91% of function starts (99.44% precision), static PIE 100%.
- CI builds the C test programs with clang 23 from apt.llvm.org (was Ubuntu's clang 18).

### M1 step 2: the analysis cache (2026-10-11)

- New crate `fg-store`: facts persisted per binary in SQLite (bundled, WAL, one
  transaction per save). A damaged cache is refused: every fact is rebuilt and its id
  checked, and the store must be closed and acyclic.

### M1 step 3: seeds (2026-10-11)

- ELF `.eh_frame` and `.eh_frame_hdr`: every FDE becomes a code seed with its end
  address (`SeedKind::UnwindTable`), found through `PT_GNU_EH_FRAME` like the run time
  does, so files without section headers work. FDEs that start mid-frame (`.cold`
  parts) are `SeedKind::UnwindFragment`. The header's lookup table is checked
  against the FDEs. Identical to `readelf` on 265,111 FDEs in 442 files.
- New crate `fg-analysis` with the seed pass: entry point, symbols, exports, unwind and
  exception tables, init/fini arrays, TLS callbacks and CFG targets become `Declared`
  facts with the declaring bytes as evidence. FDEs say "code", not "function"; aliases
  give one deterministic name.
- The listing does not restart decoding at FDE starts: an FDE can begin in padding or,
  for glibc's `__restore_rt`, one byte before its function.

### M1 step 1: the fact store (2026-10-11)

- New crate `fg-facts`: `Fact` (claim, status, confidence, provenance, evidence), the M1
  claim kinds, `Confidence` with its buckets and combining rules, stable 128-bit fact ids,
  and `FactStore` with the design's resolution rules (rejections, status order, near ties
  reported as conflicts, observed-vs-user warnings) and invalidation through the
  dependency graph (`invalidate`, `retract`, `why`, `dependents`). A fact cannot be built
  without evidence.

### M0 step 6: the AArch64 decoder (2026-10-11)

- New crate `fg-arch-arm64`: A64 decoding and formatting from tables generated by
  `tools/arm64/gen.py` out of Arm's Machine Readable Specification (JSON, BSD-3) and the
  A64 ISA XML (2026-09; not stored in the repository). Covers 4,393 encodings with every
  architecture feature, including SVE/SVE2, SME/SME2 and MOPS, plus 314 aliases with
  Arm's preferred disassembly.
- The checks for UNDEFINED encodings are translated from Arm's decode pseudocode, and
  CONSTRAINED UNPREDICTABLE encodings are reported (`is_unpredictable`) but still decoded.
- `fulg disasm` lists ARM64 ELF and PE files, with `name@plt` for ARM64 PLT stubs; Arm
  mapping symbols are no longer used as names.
- The `disasm` fuzz target also decodes A64.
- Tests: an `llvm-mc` oracle (163,179 words per run, including the whole system
  instruction and system register space, 0 unexplained differences), decoder semantics,
  and ARM64 listings checked against `llvm-objdump`.
- Every 32-bit word compared with LLVM 23 and GNU binutils 2.47: no unexplained
  differences. The comparison found, and this release fixes: `msr pm, #imm`; DC, TLBI
  and PLBI operations the XML's `SysOp()` leaves out (now taken from `Registers.json`);
  system aliases that dropped a register other than XZR; operations that read their
  register now show XZR (`tlbi vae1, xzr`). New: `system_register()`,
  `system_register_names()`.

### Fixes (2026-10-10)

- ELF: a dynamic segment, or a relocation table, mapped to file offsets within a word
  of 2^64 overflowed an offset addition (found by fuzzing; in release builds the read
  wrapped to the start of the file). Offsets taken from the file are now checked
  wherever they are extended.

### M0 step 5: the x86 decoder and `fulg disasm` (2026-10-10)

- New crate `fg-ir`: the architecture-neutral `Insn` (bytes, mode, control flow with
  targets, the explicit memory operand with its resolved address, first immediate,
  padding flag), typed display tokens, and the `Arch` trait (`decode`, `format`).
- New crate `fg-arch-x86`: x86 and x86-64 in 16/32/64-bit modes through `iced-x86`,
  Intel syntax that reads like `objdump -M intel`, AT&T available.
- Disassembly listing in the service layer: every code section, a section, a function, a
  count from an address or a range; restarts at every symbol and seed; overlapping labels
  flagged; invalid and cut-off bytes reported; `name@plt` stubs, `<sym+off>` targets and
  import slots (`[puts@GLIBC_2.2.5]`) named; streamed one line at a time.
- CLI: `fulg disasm` with `--json` (`fulgurite.disasm.v1`), `--att`, `-s`, `-n`, `--end`,
  `entry`. All commands end quietly when their output pipe closes.
- New fuzz target `disasm`.
- Tests: 146, adding an objdump oracle (4,996,181 instructions compared in the full run,
  622,601 in the default one, no unexplained difference), instruction-family fixtures
  for ELF and PE in both modes, decoder semantics, exhaustive two-byte and random-byte
  sweeps, listing semantics and CLI tests.

### M0 step 4: the PE loader (2026-10-10)

- PE32 and PE32+ for every machine type (x86, x86-64, ARM64 incl. ARM64EC/ARM64X, ARMv7,
  RISC-V recognised). DOS, Rich, COFF and optional headers; data directories; sections
  mapped with the Windows loader's rules (raw pointer rounding, raw size capped by virtual
  size, low-alignment images), and every table read through that map.
- Imports (name, hint, ordinal), delay imports, bound imports, exports (ordinal-only,
  forwarders), base relocations, TLS callbacks, load configuration (every field by name,
  CFG / long-jump / EH-continuation / SafeSEH tables), exception table with x64 unwind
  codes and ARM64 packed / `.xdata` unwind data, debug directory (PDB, CET marking, `/GS`
  counts), resources, certificates, CLR header, COFF symbols, checksum, overlay.
- Neutral model: PE symbols in their own tables (`Imports`, `DelayImports`, `Exports`,
  `Coff`) with `library`, `ordinal` and `forwarder`; IAT slots as relocations, so
  `slot_at(va)` works for PE; `build_id` = PDB GUID + age.
- New format-neutral `LoadedBinary::seeds` (code start addresses with their kind): entry,
  PE TLS callbacks, exception-table functions and fragments, CFG targets, SafeSEH
  handlers; ELF `DT_INIT` / `DT_FINI` and preinit/init/fini arrays.
- PE mitigation verdicts (ASLR, DEP, IAT protection, `/GS`, FORTIFY, CFG + CET shadow
  stack, W^X layout, DLL search path) and a new optional SafeSEH check.
- CLI: PE support in `info`, `sections`, `symbols`, `relocs`, `notes`; new `fulg imports`,
  `fulg exports`, `fulg seeds`, `fulg resources` with `--json`.
- 96 PE anomaly codes, each triggered by a test. Tests: 125, adding an llvm-readobj and
  objdump oracle on 62 PE files (built per run with MinGW, plus Go test data and system
  UEFI/MinGW/MSVC files), 23 semantics tests, a 104-case hostile suite, PE mutation seeds
  and an ELF init/fini seed oracle.

### M0 step 3: relocations, notes, libraries and the remaining checks (2026-10-10)

- Relocations: `REL`, `RELA` and packed `RELR`, found through the dynamic segment as the
  dynamic linker does (section headers only name them), plus link-time tables from section
  headers. `DT_RELASZ`-includes-`DT_JMPREL` handled like glibc. Type names for x86-64, i386,
  AArch64, ARM, RISC-V; neutral `Relocation` / `RelocKind` with resolved symbol names and the
  stored value at each location; `LoadedBinary::slot_at(va)`.
- Library names and search paths: `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH`;
  `LoadedBinary::libraries`.
- Notes from `PT_NOTE` and `SHT_NOTE`: build ID (`LoadedBinary::build_id`), ABI tag, GNU
  properties with readelf-identical descriptions, gold version, package metadata, Go build ID.
- New checks: CFI (x86 IBT/SHSTK, AArch64 BTI/PAC, RISC-V Zicfilp/Zicfiss), separate code,
  library paths. RELRO evidence counts GOT slots inside the read-only range. Text
  relocations reported.
- CLI: `fulg relocs [--slots]`, `fulg notes`, both with `--json` (`fulgurite.relocs.v1`,
  `fulgurite.notes.v1`); `fulg info` shows libraries, paths, build ID and the new checks.
  `fulgurite.info.v1` gains fields (additive).
- 23 new anomaly codes (80 total). Tests: 86, adding relocation, note and dynamic-string
  oracles against readelf and five more checksec checks on 35 binaries, 16 synthetic tests,
  and a libc mutation seed.

### M0 step 2: sections, symbols and versions (2026-10-10)

- Section headers: ELF32/64, both escapes (`e_shnum == 0`, `e_shstrndx == SHN_XINDEX`),
  names via `.shstrtab`, cross-checked against the segments the OS maps.
- Shared bounds-checked string-table reader.
- `.symtab` and `.dynsym`: value, size, type, binding, visibility, section index
  (including `SHN_XINDEX` via `SHT_SYMTAB_SHNDX`); section symbols named after their section.
- GNU symbol versioning (`.gnu.version`, `.gnu.version_r`, `.gnu.version_d`), including
  copy-relocated data that uses a needed version.
- The dynamic symbol table is found through the dynamic segment (`DT_SYMTAB`, `DT_STRTAB`,
  hash tables, relocations), so symbols survive removal of section headers. The count is
  bounded by the SysV hash, the GNU hash and relocation indexes (lower bounds) and the
  table layout (upper bound).
- Format-neutral `Section`, `Symbol`, `SymbolVersion`; `LoadedBinary::imports`, `exports`,
  `file_offset_of(va)`.
- Canary verdict (`__stack_chk_fail` / `__stack_chk_guard`) and FORTIFY verdict over all 88
  fortifiable glibc 2.44 functions, reporting partially fortified functions.
- `MitigationReport::all()` now returns a `Vec` so future checks don't break callers.
- CLI: `fulg sections`, `fulg symbols [--imports|--exports] [--table dynamic|static]`,
  both with `--json`; `fulg info` gains section and symbol summaries.
- 28 new anomaly codes (57 total). Tests: 63, adding section/symbol oracles against
  `readelf -S` / `readelf -s` on 21 binaries, a no-section-headers recovery test, and
  canary/FORTIFY oracles against checksec.

### M0 step 1: ELF header and program headers (2026-10-10)

- Cargo workspace with the layered crate structure from the design (section 22.8),
  enforced by `cargo xtask layers`.
- `fg-core`: `Va` / `FileOffset` newtypes, `Span` / `Field<T>` byte-level provenance,
  bounds-checked `ByteView` (both byte orders), `Anomaly`, `Evidence`, `ArchId`, `Perms`.
- `fg-loader`: ELF32 and ELF64, little- and big-endian. Header, program headers
  (including the `PN_XNUM` extended count), `PT_INTERP`, dynamic section via
  `PT_DYNAMIC`. Format-neutral model (`LoadedBinary`, `Segment`, `BinaryKind`).
  PIE / NX / RELRO verdicts with evidence; canary reported as not yet checked.
  29 anomaly codes for malformed or suspicious input.
- `fg-service`: `Session`, the single API every front end uses.
- `fg-cli`: `fulg info <file>` (text with `@offset` provenance) and `--json`
  (schema `fulgurite.info.v1`).
- Tests: unit, hostile-input, semantics, `readelf` and `checksec` oracles on system
  binaries and nine compiled variants, 3,000-case mutation test, CLI end-to-end.
- `fuzz/` libFuzzer target; CI (fmt, clippy, docs, tests, layering, MSRV 1.88).
