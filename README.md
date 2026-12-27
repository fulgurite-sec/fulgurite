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

**v0.2.0** (28 December 2026): milestones M0 ("Inspect") and M1 ("Functions") are done.
`fulg` loads ELF and PE files, disassembles x86, x86-64 and AArch64 code, and recovers
functions and cross-references with a confidence and evidence for each. Across all 4,154
stripped binaries in the 36-configuration corpus, it finds 99.46% of functions at 99.79%
precision (99.96% recall and 99.99% precision on the gcc and clang `-O2` M1 gate); every
result, including where it is still behind other tools (`clang-O2-nounwind`,
`mingw32-O2`), is in the [benchmark](docs/benchmark/v0.2.0/README.md). Decompilation,
types, the Python API and the GUI come in later milestones.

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

See [`CHANGELOG.md`](CHANGELOG.md).

- Architecture design: [`docs/design.md`](docs/design.md)
- v1 scope: x86-64 + ARM64, ELF + PE
- Stack: Rust core, Python API (PyO3), Tauri + React GUI

## Install

Download the archive for your system from the
[releases page](https://github.com/fulgurite-sec/fulgurite/releases):

| System | Archive |
|---|---|
| Linux x86-64 (static) | `fulgurite-0.2.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux AArch64 (static) | `fulgurite-0.2.0-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `fulgurite-0.2.0-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `fulgurite-0.2.0-x86_64-apple-darwin.tar.gz` |
| Windows x86-64 | `fulgurite-0.2.0-x86_64-pc-windows-msvc.zip` |

Each holds `fulg` (`fulg.exe` on Windows), LICENSE, NOTICE and this README.

**Verify it.** Every archive has a SHA-256 in `SHA256SUMS`, a cosign signature bundle
(`.sigstore.json`) made by the release workflow, and a GitHub build-provenance
attestation:

```sh
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle FILE.sigstore.json \
  --certificate-identity "https://github.com/fulgurite-sec/fulgurite/.github/workflows/release.yml@refs/tags/v0.2.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com FILE
gh attestation verify FILE --repo fulgurite-sec/fulgurite
```

**Not signed for the operating system.** The macOS binaries are not notarized and the
Windows binary has no Authenticode signature, so Gatekeeper and SmartScreen warn the
first time. On macOS, after verifying the archive, clear the quarantine flag with
`xattr -d com.apple.quarantine fulg`. On Windows, choose "More info", then "Run anyway".

## Build and run

Requires Rust 1.88 or newer.

```sh
cargo build --release
./target/release/fulg info /bin/ls
./target/release/fulg info --json /bin/ls
./target/release/fulg sections /bin/ls
./target/release/fulg symbols --imports /bin/ls
./target/release/fulg relocs --slots /bin/ls
./target/release/fulg notes /bin/ls
./target/release/fulg seeds /bin/ls
./target/release/fulg info program.exe        # PE: Windows executables, DLLs, UEFI images
./target/release/fulg imports program.exe
./target/release/fulg exports library.dll
./target/release/fulg resources program.exe
./target/release/fulg disasm /bin/ls              # every code section, like objdump -d
./target/release/fulg disasm /bin/ls main         # one function (or `entry`, or 0xADDR -n 20)
./target/release/fulg disasm --att --json program.exe
./target/release/fulg functions /bin/ls         # recovered functions, confidence, evidence
./target/release/fulg xrefs /bin/ls main        # who calls, reads, writes or points to it
```

## Development

```sh
cargo test --workspace                                  # unit, hostile-input, oracle, mutation and CLI tests
cargo clippy --workspace --all-targets -- -D warnings   # lint
cargo xtask layers                                      # enforce crate layering
cargo +nightly fuzz run load                            # fuzz the loaders (needs cargo-fuzz)
cargo +nightly fuzz run disasm                          # fuzz the decoders and listing
cargo +nightly fuzz run functions                       # fuzz function recovery (seeds, CFG, no-return, tables)
cargo +nightly fuzz run xrefs                           # fuzz cross-references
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
crates/fg-core      foundation types: addresses, spans, bounds-checked bytes, anomalies
crates/fg-loader    ELF and PE loaders, format-neutral model, mitigation verdicts
crates/fg-ir        architecture-neutral instruction model and the Arch trait
crates/fg-arch-x86  x86 / x86-64 decoding and formatting (iced-x86)
crates/fg-arch-arm64 AArch64 decoding and formatting, tables generated from Arm's specification
crates/fg-facts     facts: claims, confidence, evidence, the dependency graph
crates/fg-store     the analysis cache (SQLite)
crates/fg-analysis  analysis passes: seeds, CFG and function recovery
crates/fg-service   the one API every front end uses (incl. disassembly listings)
crates/fg-cli       the `fulg` command
xtask               repository tasks (layering check, function-recovery scoring)
tools/arm64         generator of the AArch64 decoder tables
tools/fuzz          seed corpora for the fuzz targets
tools/measure       the measurement corpus and server setup
fuzz                libFuzzer targets
docs                design document and progress notes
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
[10.5281/zenodo.25697991](https://doi.org/10.5281/zenodo.25697991) is 0.2.0 and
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
