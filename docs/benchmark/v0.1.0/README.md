# Function recovery benchmark for v0.1.0

Measured on 2026-12-10. Fulgurite and four other tools, Binary Ninja, Ghidra, angr and
rizin, were each given the same 4,154 stripped binaries. Each tool's list of function
entry addresses was scored against the binaries' symbol tables.

Every number in this folder comes from one run, with nothing removed afterwards. The
method is described in [M1 step 8](../../progress/m1-step8.md). This page records what
was run, with which versions, under which rules, and where each number comes from.

## Results

Recall is the share of true functions a tool found. Precision is the share of the
addresses a tool reported that are true function entries. Both count entry addresses
only, totalled over every function of every binary, not averaged per binary.

All 4,154 binaries, 1,217,498 true functions:

| tool | recall | precision |
|---|--:|--:|
| Fulgurite | 98.17% | **99.09%** |
| Binary Ninja | 97.69% | 91.94% |
| Ghidra | 63.42% | 98.09% |
| angr | **98.52%** | 72.33% |
| rizin | 57.20% | 97.30% |

gcc `-O2` and clang `-O2` (the `gcc-O2` and `clang-O2` configurations, 308 binaries,
56,583 true functions). This is the M1 gate, and what v0.1.0 claims:

| tool | recall | precision |
|---|--:|--:|
| Fulgurite | **99.96%** | 99.99% |
| Binary Ninja | 97.38% | 94.30% |
| Ghidra | 49.81% | 96.97% |
| angr | 99.35% | 88.54% |
| rizin | 48.36% | **100.00%** |

Where Fulgurite is behind other tools:

| configuration | Fulgurite recall | Fulgurite precision | ahead of Fulgurite |
|---|--:|--:|---|
| `clang-O2-nounwind` | 65.96% | 98.47% | recall: Binary Ninja 95.35%, angr 97.76% |
| `gcc-O2-nounwind` | 72.14% | 99.05% | recall: Binary Ninja 99.34%, angr 99.09% |
| `go-386`, `go-amd64`, `go-arm64` | 89.40–91.29% | 80.98–85.87% | recall: Binary Ninja, angr, rizin; Ghidra on amd64 and arm64 |
| `mingw32-O2` | 90.85% | 76.47% | recall: Binary Ninja; precision: all four |
| `aarch64-clang-O2` | 97.06% | 95.80% | recall: angr; precision: Binary Ninja, Ghidra |
| all binaries, recall | 98.17% | | angr, 98.52% |

[`results.md`](results.md) has every configuration and every pairwise comparison.
[`results.csv`](results.csv) has every binary.

## What was run

| | version | settings |
|---|---|---|
| Fulgurite | commit `48b4e82`, release build, rustc 1.100.1 | defaults; run by `cargo xtask measure`, one thread per binary |
| Binary Ninja Free | 6.0.10905-Stable | defaults; GUI driven on a virtual screen by `tools/measure/bn-export.sh` |
| Ghidra | 12.2 PUBLIC (`ghidra_12.2_PUBLIC_20261016.zip`), OpenJDK 25.0.5.1 | `analyzeHeadless` default analysis, 3 GB Java heap; `tools/measure/ghidra-export.sh` |
| angr | 10.0.8 (with hashes in `tools/measure/angr/requirements.txt`) | `CFGFast` default options; `tools/measure/angr-export.sh` |
| rizin | 0.9.1, static build | `aaa`; `tools/measure/rizin-export.sh` |

Every script was taken from the repository at commit `48b4e82`.

**Machines:** three identical servers, Ubuntu 24.04 on `m8a.2xlarge` (8 physical cores,
no SMT, 32 GiB), one per tool group:
- Binary Ninja;
- Ghidra, then Fulgurite and the scoring;
- angr, then rizin.

Each ran 8 binaries at a time (`JOBS=8`).

**Corpus:** built once by `tools/measure/corpus.sh` and copied to each server as one
archive with SHA-256 `7a12ad2596b2ba78fa983d180dcd261b7d5dc0e5bc5f36eacaddbab4d4890dd8`.
Every server checked all 13,216 files against their sums before starting.
[`corpus-manifest.txt`](corpus-manifest.txt) records the compiler versions and the
source tarballs with their SHA-256. In all: 36 configurations, 4,154 binaries, from 12
open-source programs plus `fulg` (Rust) and 4 Go tools.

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
  runs Fulgurite itself and reads the other lists. It took 55 seconds, including
  Fulgurite.

## Failures

| tool | failures in the results | first pass | notes |
|---|--:|--:|---|
| Fulgurite | 0 | — | |
| Binary Ninja | 0 | 66 | The first pass lost 66 binaries to start-up: the GUI's welcome notice never appeared, so the exporter gave up ([list](failures/binary-ninja-first-pass.txt)). The retry produced all 66 lists. |
| Ghidra | 0 | 0 | |
| angr | 2 | 2 | `gcc-O0-m32/findutils-find` and `gcc-O0-m32/findutils-locate`: `AngrExitError: Cannot execute following jumpkind Ijk_MapFail`, in both passes ([list](failures/angr.txt)). Counted as nothing found. |
| rizin | 0 | 0 | |

No tool hit the 1800-second limit.

## Time

The wall-clock seconds each server spent, from [`times/`](times/):

| step | seconds |
|---|--:|
| Binary Ninja, first pass / retry | 18,175 / 495 |
| Ghidra, first pass / retry | 11,252 / 8 |
| angr, first pass / retry | 2,412 / 9 |
| rizin, first pass / retry | 1,234 / 9 |
| Fulgurite build / Fulgurite and scoring | 12 / 55 |

Fulgurite's own analysis time, added up over all binaries (one thread each, the `ms`
column of the CSV): 392.5 seconds. These times are not a speed comparison:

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
| `times/binary-ninja.txt`, `times/ghidra-fulgurite-scoring.txt`, `times/angr-rizin.txt` | each server's step timings and list counts |
| `failures/binary-ninja-first-pass.txt` | the 66 Binary Ninja start-up failures that the retry redid |
| `failures/angr.txt` | angr's 2 failures |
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

The tools' function lists themselves (about 130 MB) were not kept. They can be produced
again as below.

## Running it again

On Ubuntu 24.04, from a checkout at commit `48b4e82`:

```sh
git clone https://github.com/fulgurite-sec/fulgurite && cd fulgurite && git checkout 48b4e82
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
  `corpus-manifest.txt` (Ubuntu 24.04's packages on 2026-12-10, rustc 1.100.1,
  Go 1.22.2). Newer compilers produce different binaries, so expect slightly different
  numbers.
- **Run time** on one 8-core server: about 9 hours of exports, most of it Binary Ninja.
  Splitting the tools across servers, as here, cuts that to the longest single tool.
