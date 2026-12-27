# Function recovery benchmark for v0.2.0

Measured on 2026-12-27. Fulgurite and four other tools, Binary Ninja, Ghidra, angr and
rizin, were each given the same 4,154 stripped binaries. Each tool's list of function
entry addresses was scored against the binaries' symbol tables.

Every number in this folder comes from one run, with nothing removed afterwards. The
method is described in [M1 step 8](../../progress/m1-step8.md). This page records what
was run, with which versions, under which rules, and where each number comes from.

## Results

Recall is the share of true functions a tool found. Precision is the share of the
addresses a tool reported that are true function entries. Both count entry addresses
only, totalled over every function of every binary, not averaged per binary.

All 4,154 binaries, 1,219,006 true functions:

| tool | recall | precision |
|---|--:|--:|
| Fulgurite | **99.46%** | **99.79%** |
| Binary Ninja | 97.70% | 91.90% |
| Ghidra | 63.47% | 98.09% |
| angr | 98.52% | 72.30% |
| rizin | 57.17% | 97.18% |

gcc `-O2` and clang `-O2` (the `gcc-O2` and `clang-O2` configurations, 308 binaries,
56,583 true functions). This is the M1 gate:

| tool | recall | precision |
|---|--:|--:|
| Fulgurite | **99.96%** | 99.99% |
| Binary Ninja | 97.38% | 94.29% |
| Ghidra | 49.81% | 96.97% |
| angr | 99.35% | 88.54% |
| rizin | 48.36% | **100.00%** |

Changes in Fulgurite from [v0.1.0](../v0.1.0/README.md) (zero regressions across all 36
configurations):

| configuration | recall (v0.1.0 → v0.2.0) | precision (v0.1.0 → v0.2.0) |
|---|--:|--:|
| **all 4,154 binaries** | 98.17% → **99.46%** (+1.29 pp) | 99.09% → **99.79%** (+0.70 pp) |
| `go-arm64` | 90.91% → **100.00%** (+9.09 pp) | 80.98% → **100.00%** (+19.02 pp) |
| `go-amd64` | 89.40% → **100.00%** (+10.60 pp) | 82.94% → **99.99%** (+17.05 pp) |
| `go-386` | 91.29% → **100.00%** (+8.71 pp) | 85.87% → **99.99%** (+14.12 pp) |
| `aarch64-clang-O2` | 97.06% → **100.00%** (+2.94 pp) | 95.80% → **100.00%** (+4.20 pp) |
| `aarch64-clang-O0` | 99.63% → **100.00%** (+0.37 pp) | 98.90% → **100.00%** (+1.10 pp) |
| `gcc-O2-nounwind` | 72.14% → **98.60%** (+26.45 pp) | 99.05% → **99.88%** (+0.82 pp) |
| `clang-O2-nounwind` | 65.96% → **79.89%** (+13.93 pp) | 98.47% → **99.49%** (+1.02 pp) |
| `mingw64-O2` | 99.70% → **99.91%** (+0.21 pp) | 94.19% → **98.98%** (+4.79 pp) |
| `mingw64-O0` | 99.84% → **99.94%** (+0.10 pp) | 96.15% → **99.59%** (+3.43 pp) |
| `mingw32-O2` | 90.85% → **97.07%** (+6.21 pp) | 76.47% → **81.75%** (+5.28 pp) |

Where Fulgurite is still behind other tools:

| configuration | Fulgurite recall | Fulgurite precision | ahead of Fulgurite |
|---|--:|--:|---|
| `clang-O2-nounwind` | 79.89% | 99.49% | recall: Binary Ninja 95.36%, angr 97.76%; precision: Ghidra 99.95%, rizin 100.00% |
| `gcc-O2-nounwind` | 98.60% | 99.88% | recall: Binary Ninja 99.34%, angr 99.09%; precision: rizin 100.00% |
| `mingw32-O2` | 97.07% | 81.75% | recall: Binary Ninja 99.43%; precision: Binary Ninja 90.82%, Ghidra 99.63%, rizin 99.76% |
| `mingw64-O0`, `mingw64-O2` | 99.94%, 99.91% | 99.59%, 98.98% | recall: Binary Ninja 100.00%; precision: Ghidra 99.78%/99.23%, rizin 99.72%/99.76% |

[`results.md`](results.md) has every configuration and every pairwise comparison.
[`results.csv`](results.csv) has every binary.

## What was run

| | version | settings |
|---|---|---|
| Fulgurite | commit `1f064c9`, release build, rustc 1.101.0 | defaults; run by `cargo xtask measure`, one thread per binary |
| Binary Ninja Free | 6.0.10905-Stable | defaults; GUI driven on a virtual screen by `tools/measure/bn-export.sh` |
| Ghidra | 12.2 PUBLIC (`ghidra_12.2_PUBLIC_20261016.zip`), OpenJDK 25 | `analyzeHeadless` default analysis, 3 GB Java heap; `tools/measure/ghidra-export.sh` |
| angr | 10.0.8 (with hashes in `tools/measure/angr/requirements.txt`) | `CFGFast` default options; `tools/measure/angr-export.sh` |
| rizin | 0.9.1, static build | `aaa`; `tools/measure/rizin-export.sh` |

Every script was taken from the repository at commit `1f064c9`.

**Machines:** three identical servers, Ubuntu 24.04 on `m8a.2xlarge` (8 physical cores,
no SMT, 32 GiB), one per tool group:
- Binary Ninja, then Fulgurite and the scoring;
- Ghidra;
- angr, then rizin.

Each ran 8 binaries at a time (`JOBS=8`).

**Corpus:** built once by `tools/measure/corpus.sh` and copied to each server as one
archive. Every server checked all 8,309 files against `SHA256SUMS` before starting.
[`corpus-manifest.txt`](corpus-manifest.txt) records the compiler versions and the
source tarballs with their SHA-256. In all: 36 configurations, 4,154 binaries, from 12
open-source programs plus `fulg` (Rust, rebuilt at commit `1f064c9` with rustc 1.101.0,
accounting for the 1,508-function difference from v0.1.0's 1,217,498 true functions) and
4 Go tools.

## Rules

The same rules applied to every tool, Fulgurite included:

- **1800 seconds per binary,** wall clock, from starting the tool to its list being
  written.
- **A tool's own failure counts.** A crash or timeout counts as a binary where the tool
  found nothing. A partial list is never used.
- **Default settings.** Nothing was switched on or off in any tool.
- **Nothing from outside the binary.** Each tool got an empty home directory, no settings
  files, no caches and no debuginfod (`tools/measure/export-lib.sh`). The Ghidra exporter
  rejects a binary if Ghidra's log shows it loaded an external debug file.
- **One retry for failures on our side.** After the first pass, each exporter ran once
  more over the corpus. It only redoes binaries with no list; a list recording the
  tool's own failure stays as it is.

## Scoring

- **True functions** come from the unstripped build's symbol table, read by GNU binutils
  (`corpus.sh`). A function is every defined function symbol in an executable section:
  ELF `FUNC` or `IFUNC`, or PE COFF type `0x20`. Aliases at one address count once, and
  `*.cold` parts are left out.
- **The same exclusions apply to every tool's list.** Addresses outside executable
  segments (imports some tools list) and inside `.plt*` and `.iplt*` sections are dropped.
  The true list has none of these, because no symbol names them.
- **Addresses are rebased.** Each tool's load offset is worked out from section addresses
  and subtracted (`tools/measure/rebase-list.py`). Each list's comment lines record that
  offset.
- **The scorer** is `cargo xtask measure CORPUS --jobs 8` (`xtask/src/measure.rs`). It
  runs Fulgurite itself and reads the other lists. It took 120 seconds, including
  Fulgurite.

## Failures

| tool | failures in the results | first pass | notes |
|---|--:|--:|---|
| Fulgurite | 0 | — | |
| Binary Ninja | 0 | 56 | The first pass lost 56 binaries to start-up: the GUI's welcome notice never appeared, so the exporter gave up ([list](failures/binary-ninja-first-pass.txt)). The retry produced all 56 lists. |
| Ghidra | 0 | 0 | |
| angr | 2 | 2 | `gcc-O0-m32/findutils-find` and `gcc-O0-m32/findutils-locate`: `AngrExitError: Cannot execute following jumpkind Ijk_MapFail`, in both passes ([list](failures/angr.txt)). Counted as nothing found. |
| rizin | 0 | 0 | |

No tool hit the 1800-second limit.

## Time

The wall-clock seconds each server spent, from [`times/`](times/):

| step | seconds |
|---|--:|
| Binary Ninja, first pass / retry | 18,324 / 295 |
| Ghidra, first pass / retry | 11,312 / 8 |
| angr, first pass / retry | 2,454 / 9 |
| rizin, first pass / retry | 1,128 / 8 |
| Fulgurite build / Fulgurite and scoring | 8 / 120 |

Fulgurite's own analysis time, added up over all binaries (one thread each, the `ms`
column of the CSV): 930.2 seconds. These times are not a speed comparison:

- the other tools' times are wall clock with 8 binaries at once, and include starting
  each tool;
- Binary Ninja Free waits for its GUI and for 10 idle seconds after analysis;
- Ghidra's own threads competed with each other (load 18–22 on 8 cores);
- there was one run per tool.

## Files

| file | what it is |
|---|---|
| `results.md` | the scorer's report: every configuration, Fulgurite against each tool on the binaries that tool has, the 25 binaries where Fulgurite missed most, angr's errors |
| `results.csv` | one row per binary and tool (columns below) |
| `corpus-manifest.txt` | compilers and source tarballs the corpus was built from |
| `times/binary-ninja-fulgurite-scoring.txt`, `times/ghidra.txt`, `times/angr-rizin.txt` | each server's step timings and list counts |
| `failures/binary-ninja-first-pass.txt` | the 56 Binary Ninja start-up failures that the retry redid |
| `failures/angr-first-pass.txt`, `failures/angr.txt` | angr's 2 failures |
| `SHA256SUMS` | SHA-256 of every file above |

`results.csv` columns:

| column | meaning |
|---|---|
| `config` | build configuration, e.g. `gcc-O2` |
| `binary` | program and binary, e.g. `coreutils-ls` |
| `tool` | `fulgurite`, `binja`, `ghidra`, `angr` or `rizin` |
| `true` | true functions in this binary, after the exclusions |
| `found` | entries the tool reported, after the exclusions |
| `hit` | entries that are true functions; recall = hit / true, precision = hit / found |
| `ms` | Fulgurite's analysis time in milliseconds; empty for the other tools |
| `error` | why the tool has no list (its own failure), or empty |

Totalling `hit`, `true` and `found` per tool gives the tables above exactly.

The tools' function lists themselves were not kept. They can be produced again as below.

## Running it again

On Ubuntu 24.04, from a checkout at commit `1f064c9`:

```sh
git clone https://github.com/fulgurite-sec/fulgurite && cd fulgurite && git checkout 1f064c9
tools/measure/setup-ubuntu.sh && . ~/.cargo/env           # compilers, Ghidra 12.2, angr 10.0.8, rizin 0.9.1
tools/measure/corpus.sh ~/corpus                          # 4,154 binaries and their true lists
export JOBS=8 TIMEOUT=1800
tools/measure/bn-export.sh ~/corpus/bin                   # Binary Ninja Free, see below
MAXMEM=3G tools/measure/ghidra-export.sh ~/corpus/bin
tools/measure/angr-export.sh ~/corpus/bin
tools/measure/rizin-export.sh ~/corpus/bin
# run each exporter a second time: it redoes only binaries left without a list
cargo run --release -q -p xtask -- measure ~/corpus --jobs 8   # writes ~/corpus/results.md and results.csv
```

- **Binary Ninja Free** is not installed by the script, because its licence doesn't
  allow redistributing it. Download version 6.0.10905-Stable for Linux from Vector 35
  and unpack it to `/opt/binaryninja-free`.
- **The corpus** will only be byte-identical with the same compiler versions as
  `corpus-manifest.txt` (Ubuntu 24.04's packages on 2026-12-27, rustc 1.101.0,
  Go 1.22.2). Newer compilers produce different binaries, so expect slightly different
  numbers.
- **Run time** on one 8-core server: about 9 hours of exports, most of it Binary Ninja.
  Splitting the tools across servers, as here, cuts that to the longest single tool.
