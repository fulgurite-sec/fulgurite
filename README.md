<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" width="360" alt="Fulgurite">
  </picture>
</p>

# Fulgurite

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25066194.svg)](https://doi.org/10.5281/zenodo.25066194)

[![Preprint DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25551859.svg)](https://doi.org/10.5281/zenodo.25551859)

**A disassembler and decompiler whose guesses are visible, explainable and reversible.**

*fulgurite* (n.): natural glass formed when lightning strikes sand, recording the exact path of the strike. *Lightning, frozen in glass.*

Every reverse-engineering tool shows confident-looking output built from guesses. Fulgurite
attaches a calibrated **confidence** and its **evidence** to every claim it makes, can answer
*"why does it say this?"* for any line of pseudocode, and lets you reject any inference so it
stays rejected. A **Question Mode** helps beginners know where to look.

## Status

**v0.3.3** (31 December 2026): milestones M0 ("Inspect"), M1 ("Functions"), M2 ("IR"),
and M3 ("Native GUI") are done. Fulgurite loads ELF and PE files, disassembles and lifts
x86, x86-64 and AArch64 code into a real-CPU-verified LIR/MIR/SSA intermediate
representation with stack-frame and ABI analysis, recovers functions and cross-references
with confidence and evidence, and ships **`fulgurite`** — a native Rust + QML desktop
workbench with synchronized Disassembly/IR/Hex/Xrefs/Facts views, GPU-rendered CFG
graphs, Binary Overview & Checksec, 24 built-in + VS Code themes, and live editable
projects. Across all 4,154 stripped binaries in the 36-configuration corpus, function
recovery reaches 99.46% recall at 99.79% precision (99.96% recall / 99.99% precision on
the gcc and clang `-O2` M1 gate; full results in
[benchmark](docs/benchmark/v0.2.0/README.md)). Decompilation and type recovery (M4),
dynamic integration (M5), Beginner/Learn mode (M6), and advanced analyses (M7) come in
later milestones.

- M0: [step 1](docs/progress/m0-step1.md) ELF headers, [2](docs/progress/m0-step2.md)
  sections and symbols, [3](docs/progress/m0-step3.md) relocations and checks,
  [4](docs/progress/m0-step4.md) the PE loader, [5](docs/progress/m0-step5.md) the x86
  decoder, [6](docs/progress/m0-step6.md) the AArch64 decoder
- M1: [step 1](docs/progress/m1-step1.md) the fact store, [2](docs/progress/m1-step2.md)
  the SQLite cache, [3](docs/progress/m1-step3.md) seeds, [4](docs/progress/m1-step4.md)
  CFG recovery, [5](docs/progress/m1-step5.md) no-return analysis,
  [6](docs/progress/m1-step6.md) jump tables and register values,
  [7](docs/progress/m1-step7.md) cross-references, [8](docs/progress/m1-step8.md) the
  measurement
- M2: [step 1](docs/progress/m2-step1.md) LIR/MIR core, [2](docs/progress/m2-step2.md)
  x86 lifter & real-CPU oracle, [3](docs/progress/m2-step3.md) AArch64 lifter & Graviton4
  oracle, [4](docs/progress/m2-step4.md) Braun SSA, [5](docs/progress/m2-step5.md) stack
  tracking & ABI lowering, [6](docs/progress/m2-step6.md) MIR stack promotion & SCCP,
  [7](docs/progress/m2-step7.md) `Session::ir`, `ir_pipeline` fuzzer & M2 verification
- M3 (Native GUI): [step 1](docs/progress/gui-step1.md) service, graph layout & JSONL
  user layer, [2](docs/progress/gui-step2.md) `fg-theme` (24 themes + VS Code `.vsix`),
  [3](docs/progress/gui-step3.md) Rust + QML workbench shell,
  [4](docs/progress/gui-step4.md) hex, xrefs, facts & live edits,
  [5](docs/progress/gui-step5.md) GPU CFG graph, [6](docs/progress/gui-step6.md) binary
  overview, strings/symbols, keybind presets & Linux Qt6 CI

See [`CHANGELOG.md`](CHANGELOG.md).

- Architecture design: [`docs/design.md`](docs/design.md)
- v1 scope: x86-64 + ARM64, ELF + PE
- Stack: Rust core, Rust + QML (Qt Quick 6 / `cxx-qt`) native GUI, Python API (PyO3, planned)

## Install

Download the desktop package or archive for your system from the
[releases page](https://github.com/fulgurite-sec/fulgurite/releases):

| System | Package / Archive |
|---|---|
| Debian / Ubuntu x86-64 | `fulgurite_0.3.3_amd64.deb` |
| Debian / Ubuntu AArch64 | `fulgurite_0.3.3_arm64.deb` |
| Fedora / RHEL / openSUSE x86-64 (`dnf`) | `fulgurite-0.3.3-1.x86_64.rpm` |
| Fedora / RHEL / openSUSE AArch64 (`dnf`) | `fulgurite-0.3.3-1.aarch64.rpm` |
| Linux x86-64 (portable) | `fulgurite-0.3.3-x86_64-unknown-linux-gnu.tar.gz` |
| Linux AArch64 (portable) | `fulgurite-0.3.3-aarch64-unknown-linux-gnu.tar.gz` |
| macOS, Apple silicon | `fulgurite-0.3.3-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `fulgurite-0.3.3-x86_64-apple-darwin.tar.gz` |
| Windows x86-64 (installer) | `fulgurite-0.3.3-x86_64.msi` |

On Debian/Ubuntu or Fedora/RHEL, install directly with your package manager (installs
`/opt/fulgurite`, `/usr/bin/fulgurite`, app icon, and desktop entry):

```sh
sudo apt install ./fulgurite_0.3.3_amd64.deb   # Debian / Ubuntu
sudo dnf install ./fulgurite-0.3.3-1.x86_64.rpm # Fedora / RHEL
```

On Windows, run `fulgurite-0.3.3-x86_64.msi` to install Fulgurite to
`C:\Program Files\Fulgurite`, add Start Menu and Desktop shortcuts, and add `fulgurite`
to your system `PATH`.

Each package or archive holds **`fulgurite`** (`Fulgurite.app` on macOS, `fulgurite.exe`
on Windows) with a bundled Qt 6.8 runtime, `LICENSE`, `NOTICE`, and this `README`.

**CLI & headless automation:** starting with `v0.3.0`, the CLI and headless automation
track (`fulgurite-cli`) moves completely to a subscription-licensed edition. Public
releases ship the desktop GUI (`fulgurite`).

**Verify it.** Every archive has a SHA-256 in `SHA256SUMS`, a cosign signature bundle
(`.sigstore.json`) made by the release workflow, and a GitHub build-provenance
attestation:

```sh
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle FILE.sigstore.json \
  --certificate-identity "https://github.com/fulgurite-sec/fulgurite/.github/workflows/release.yml@refs/tags/v0.3.3" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com FILE
gh attestation verify FILE --repo fulgurite-sec/fulgurite
```

**Not signed for the operating system.** The macOS binaries are not notarized and the
Windows binaries have no Authenticode signature, so Gatekeeper and SmartScreen warn the
first time. On macOS, after verifying the archive, clear the quarantine flag with
`xattr -dr com.apple.quarantine Fulgurite.app`. On Windows, choose "More info",
then "Run anyway".

## Build and run

Core crates require Rust 1.88 or newer. Building `fulgurite` additionally requires Qt 6.8
or newer (Qt Quick, QuickControls2, Shapes, Dialogs, Layouts).

```sh
# Desktop GUI (requires Qt 6.8+ and qmake on PATH or via QMAKE)
cargo build --manifest-path gui/Cargo.toml --release
./gui/target/release/fulgurite /bin/ls

# Core workspace
cargo build --release
```

## Development

```sh
cargo test --workspace                                  # unit, hostile-input, oracle, mutation and CLI tests
cargo clippy --workspace --all-targets -- -D warnings   # lint
cargo xtask layers                                      # enforce crate layering
cargo clippy --manifest-path gui/Cargo.toml --all-targets -- -D warnings  # GUI lint
cargo test --manifest-path gui/Cargo.toml                                 # GUI model & bridge unit tests
QT_QPA_PLATFORM=offscreen cargo run --manifest-path gui/Cargo.toml -- --smoke-test /bin/true
cargo +nightly fuzz run load                            # fuzz the loaders (needs cargo-fuzz)
cargo +nightly fuzz run disasm                          # fuzz the decoders and listing
cargo +nightly fuzz run functions                       # fuzz function recovery (seeds, CFG, no-return, tables)
cargo +nightly fuzz run xrefs                           # fuzz cross-references
cargo +nightly fuzz run lift                            # fuzz x86/ARM64 LIR lifting
cargo +nightly fuzz run ir_pipeline                     # fuzz full LIR/SSA/MIR/SCCP pipeline invariants
tools/fuzz/seeds.sh                                     # rebuild the seed corpora in fuzz/corpus/
tools/measure/corpus.sh corpus                          # build the measurement corpus with its true function lists
cargo run --release -p xtask -- measure corpus          # score function recovery against them (and Binary Ninja's)
```

The oracle tests compare against `readelf` and, when installed, `checksec`; they
also compile test binaries with `gcc`. The PE oracle compares against `llvm-readobj`
and `objdump -p`, building test images with any installed MinGW toolchain (llvm-mingw
or GNU MinGW). The disassembly oracle compares every instruction with `objdump -d`
(`FULG_DISASM_CORPUS` and `FULG_DISASM_MAX_LINES` widen it, `FULG_OBJDUMP` picks
another binutils). The AArch64 oracle compares the decoder with `llvm-mc` 23 or newer
(`FULG_LLVM_MC`, `FULG_A64_ORACLE_WORDS`, `FULG_A64_ORACLE_PER_ENCODING`,
`FULG_A64_ORACLE_SEED`) and ARM64 listings with `llvm-objdump`, building ARM64 ELF
and PE files with clang and the `rust-lld` that Rust toolchains ship. Missing tools
are skipped with a note.

The AArch64 decoder tables (`crates/fg-arch-arm64/src/tables.rs`) are generated from
Arm's A-profile Machine Readable Specification (JSON) and the A64 ISA XML, which are
not stored here; see [step 6](docs/progress/m0-step6.md#regenerating-the-tables):

```sh
python3 -I tools/arm64/gen.py --mrs AARCHMRS_DIR --xml ISA_A64_xml_DIR
```

## Layout

```
crates/fg-core      foundation types: addresses, spans, bounds-checked bytes, SHA-256, anomalies
crates/fg-theme     24 built-in themes, pure-Rust VS Code .vsix/JSONC importer, WCAG 2.1 guard
crates/fg-loader    ELF and PE loaders, format-neutral model, mitigation verdicts
crates/fg-ir        LIR/MIR/SSA IR core, verifier, formatter, concrete evaluator, Arch trait
crates/fg-arch-x86  x86 / x86-64 decoding, formatting, and real-CPU-verified LIR lifter
crates/fg-arch-arm64 AArch64 decoding, formatting, and real-CPU-verified LIR lifter
crates/fg-facts     facts: claims, confidence, evidence, the dependency graph
crates/fg-store     the analysis cache (SQLite) and sorted plain-text JSONL user layer
crates/fg-analysis  analysis passes: seeds, CFG, xrefs, SSA, stack/ABI, MIR/SCCP, graph layout, strings
crates/fg-service   the one API every front end uses (disasm, IR, hex, overview, graph, live edits)
gui                 standalone Rust + QML desktop workbench (`fulgurite`, cxx-qt / Qt Quick 6)
xtask               repository tasks (layering check, function-recovery scoring)
tools/arm64         generator of the AArch64 decoder tables
tools/fuzz          seed corpora for the fuzz targets
tools/lift-oracle   C ptrace / trampoline real-CPU differential lifter oracles
tools/measure       the measurement corpus and server setup
tools/release       desktop Qt6 bundling scripts
fuzz                libFuzzer targets
docs                design document, benchmarks, and progress notes
```

## Licence

Copyright 2026 MD Naved Raja Khan. Licensed under the [Apache License, Version 2.0](LICENSE).

The AArch64 decoder tables (`crates/fg-arch-arm64/src/tables.rs`) are generated from
Arm's A-profile Machine Readable Specification and keep its BSD-3-Clause notice, so
the `fg-arch-arm64` crate is `Apache-2.0 AND BSD-3-Clause`. See [`NOTICE`](NOTICE).
Every source file names its licence in an SPDX header.

## Citing

If you use or refer to Fulgurite, please cite it as described in
[`CITATION.cff`](CITATION.cff) (GitHub's "Cite this repository" button reads it).
Every release is archived on Zenodo: [10.5281/zenodo.25066194](https://doi.org/10.5281/zenodo.25066194)
names all versions and always resolves to the latest;
[10.5281/zenodo.25819177](https://doi.org/10.5281/zenodo.25819177) is 0.3.0,
[10.5281/zenodo.25697991](https://doi.org/10.5281/zenodo.25697991) is 0.2.0, and
[10.5281/zenodo.25066195](https://doi.org/10.5281/zenodo.25066195) is 0.1.0.

### Paper

If you refer to how Fulgurite recovers functions or to its benchmark, please cite the
preprint, which evaluates 0.1.0 on 4,154 stripped binaries:

> Khan, M. N. R. (2026). *Fulgurite: Evidence-Backed, Reversible Function-Boundary
> Recovery and Incremental Fact Management* (v2). Zenodo.
> https://doi.org/10.5281/zenodo.25551859

```bibtex
@misc{khan2026fulgurite,
  author    = {Khan, MD Naved Raja},
  title     = {Fulgurite: Evidence-Backed, Reversible Function-Boundary Recovery
               and Incremental Fact Management},
  year      = {2026},
  month     = dec,
  publisher = {Zenodo},
  version   = {v2},
  note      = {Preprint},
  doi       = {10.5281/zenodo.25551859},
  url       = {https://doi.org/10.5281/zenodo.25551859}
}
```
