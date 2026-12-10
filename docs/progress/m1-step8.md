# M1 step 8: measuring function recovery

Status: **in progress** (2026-10-29). The tools are ready; the full run on the
measurement server is next. Builds on [step 7](m1-step7.md).

The M1 exit criterion (design §23) is function-boundary recall ≥ 95% on a stripped
`-O2` gcc/clang corpus against symbol ground truth. This step builds that corpus and
much more around it, and scores Fulgurite and Binary Ninja Free on it, so each tool's
numbers are measured the same way against the same truth (design §1.5). Ghidra, angr
and rizin are to be added.

## The corpus

`tools/measure/corpus.sh OUT` downloads 12 pinned open-source programs (SHA-256
checked) and builds them in 36 configs:

| Programs | Language | Built in |
|---|---|---|
| GNU coreutils 9.5, grep 3.11, sed 4.9, diffutils 3.10, findutils 4.10.0, gawk 5.3.1, jq 1.7.1 | C (autotools) | every Linux config |
| groff 1.23.0 | C++ (autotools) | every Linux config but AArch64 (its build runs what it built) |
| SQLite 3.46.1, Lua 5.4.7, zlib 1.3.1, bzip2 1.0.8 | C | every config, Windows too |
| Lua 5.4.7 compiled as C++ | C++ (errors are exceptions) | every config, Windows too |
| `fulg` (this repository) | Rust | `rust-O0`, `rust-O3`, `rust-O3-lto` |
| `gofmt`, `addr2line`, `nm`, `objdump` from the Go distribution | Go | `go-amd64`, `go-386`, `go-arm64` |

| Configs | What they exercise |
|---|---|
| `gcc-O0` … `gcc-Os`, `clang-O0` … `clang-Os`, `clang-Oz` | every optimisation level; `gcc-O2` and `clang-O2` are the M1 gate |
| `gcc-O2-static`, `clang-O2-static` | static glibc: IFUNCs, hand-written assembly |
| `gcc-O2-lto`, `clang-O2-lto` | whole-program inlining, cloning, reordering |
| `gcc-O2-nounwind`, `clang-O2-nounwind` | no `.eh_frame`: no FDE seeds |
| `gcc-O2-nopie`, `clang-O2-nopie` | fixed-address executables |
| `gcc-O2-sections` | `-ffunction-sections` with `--gc-sections` |
| `gcc-O2-nocet`, `clang-O2-cet` | no `endbr64` at function entries, and `endbr64` with clang |
| `gcc-O2-m32`, `clang-O2-m32`, `gcc-O0-m32` | 32-bit x86, PIC through the GOT pointer |
| `aarch64-clang-O0`, `aarch64-clang-O2` | AArch64 (clang only: Ubuntu's gcc cross compilers conflict with `gcc-multilib`) |
| `mingw64-O0`, `mingw64-O2`, `mingw32-O2` | PE, 64- and 32-bit |

Every binary is kept three ways:

```
OUT/bin/<config>/<program>-<binary>         stripped: what every tool analyses
OUT/debug/<config>/<program>-<binary>       the same build with its symbols
OUT/truth/<config>/<program>-<binary>.txt   the true functions, "0xVA name"
```

### Ground truth

The true list comes from the unstripped build's symbol table, read by GNU binutils
(`readelf -sW`, and `objdump -t` with `nm` for PE), not by Fulgurite's own loader:

- ELF: every defined `FUNC` or `IFUNC` symbol in a section with the `X` flag;
- PE: every COFF symbol of type 0x20 (function) defined in a code section;
- aliases at one address count once;
- `*.cold` symbols are left out: gcc's hot/cold splitting makes them, and they are
  parts of another function (Fulgurite reports them as fragments);
- Go's `runtime.etext`, a function symbol marking the end of the code, is left out.

Stripping (`llvm-strip --strip-all`) must not move anything: each stripped copy's
loaded segments (ELF) or section addresses (PE) are compared with the unstripped
build's, and a binary that differs, or has no function symbols, is dropped and logged.

What symbol truth does not see: code no symbol names. PLT stubs are the main case, and
the scorer leaves PLT sections out of every tool's list. Compiler or linker stubs with
no symbol count against every tool's precision alike.

## Scoring

`cargo run --release -p xtask -- measure OUT` (also `cargo xtask measure`, in a debug
build):

- runs Fulgurite (`Session::functions`) on every stripped binary, in parallel, and writes
  its list next to the binary (`.fulg.txt`);
- reads Binary Ninja's and Ghidra's lists from `<binary>.bn.txt` and
  `<binary>.ghidra.txt` where they exist (one function per line, entry address first).
  A list holding only `# failed: REASON` is one the tool failed to produce (timed out,
  crashed): the binary counts, with nothing found, and the reason is listed under the
  tool's errors. A binary with no list is left out of that tool's totals;
- leaves out of every list entries outside executable segments (import entries some
  tools list) and in PLT sections;
- counts a function when its entry address is a true entry.

It writes `OUT/results.md` and `OUT/results.csv` (one row per binary and tool):

- recall and precision per config, for the M1 gate (`gcc-O2` and `clang-O2`) and
  overall;
- Fulgurite against each other tool, on the binaries that tool has a list for. "Of
  binja's" there is the share of the true functions Binary Ninja found that Fulgurite
  found too;
- the 25 binaries where Fulgurite misses most, with the first names missed.

## IDA

IDA is not measured. Hex-Rays' EULA (§2.1(5)) does not allow a competitor to use IDA,
or anyone to use it for benchmarking or for publishing data on its performance. The
IDA Free export written for this step (`ida-export.sh`, `fulg_export.idc`) was removed
after a check on two test binaries; no IDA result was published.

## Binary Ninja Free

Binary Ninja Free has no API, no scripting and no headless mode. `tools/measure/bn-export.sh`
runs its GUI with nobody at the keyboard, several at once, each on its own invisible X
screen (Xvfb), and xdotool does what a person would:

1. Start on the "Welcome to Binary Ninja Free" notice. Each run has its own settings
   directory, with only the first-run theme picker marked as seen; Binary Ninja's
   default analysis settings are used, with crash reporting off.
2. Wait until analysis is finished: the process has used no CPU for `IDLE` (10) seconds.
3. Command palette (Ctrl+P): "Disassembly", then "Export - Linear View" to a file.
4. `tools/measure/bn-linear.py` reads the function headers out of that file (the only
   lines with four spaces after the address) and writes `<binary>.bn.txt`, entry
   address first.

Binary Ninja loads a position-independent ELF at 0x400000. The exporter takes the
offset from the section addresses in the export and in the file (`llvm-objdump -h`),
requires every section to agree, subtracts it, and notes it in the list's first lines.
Imported functions have no header in the export, so they are not listed; the scorer
leaves them out anyway.

If analysis does not finish in `TIMEOUT` (1800) seconds, or Binary Ninja exits after
opening the binary, the exporter writes a list holding only `# failed: ...`: the binary
counts as one where Binary Ninja found nothing. Failures of the automation itself (a
window that does not come up, an export that cannot be read) write no list.

Checked on Arch with Binary Ninja Free 6.0.10905: `/usr/bin/true` (PIE, 94 functions,
the same set as Binary Ninja's Symbols list without imports), `git` (5 MB PIE, 5397
functions, 375 s), a static gcc build and a MinGW PE file (addresses match their symbol
tables). Expect 1 to 6 minutes per binary.

```sh
tools/measure/bn-export.sh ~/corpus/bin     # JOBS=8 TIMEOUT=1800 IDLE=10
```

## Ghidra

`tools/measure/ghidra-export.sh` runs Ghidra's `analyzeHeadless` on each binary, several
at once:

1. Import into a throwaway project and run Ghidra's default auto-analysis, nothing
   turned on or off (the Aggressive Instruction Finder stays off, as Ghidra ships it),
   with at most `TIMEOUT` (1800) seconds of analysis.
2. `tools/measure/ghidra/ExportFunctions.java` (a post-script) writes Ghidra's version,
   the loaded memory blocks and every function's entry. Imported functions (external,
   or in the artificial EXTERNAL block Ghidra's ELF loader adds) are left out; PLT
   thunks are kept and the scorer drops them, as for every tool.
3. `tools/measure/ghidra-list.py` subtracts Ghidra's load offset (0x100000 for a
   position-independent ELF), worked out and checked the same way as for Binary Ninja,
   and writes `<binary>.ghidra.txt`.

Each Ghidra runs with an empty home directory and without `DEBUGINFOD_URLS` or
`DEBUGINFOD_CLIENT_CACHE`. Ghidra's DWARF analysis otherwise looks up a stripped
binary's debug file by its build ID and loads every function from it: on Arch, with
`/usr/bin/true` in the local debuginfod cache, Ghidra "found" 95 functions this way and
39 on its own. If Ghidra still reports loading an external debug file, the binary gets
no list.

If analysis does not finish in time, the post-script writes nothing and the exporter
writes a list holding only `# failed: ...`, so the binary counts as one where Ghidra
found nothing, never as a partial list.

Checked on Arch with Ghidra 12.2 (Arch's build; the server uses the official release):
`/usr/bin/true` (PIE, 39 functions in 16 s; Ghidra misses `main` because `true` calls
`__libc_start_main` through the GOT, not a PLT stub), `git` (5 MB PIE, 3698 functions
in 1429 s, against Binary Ninja's 5397 in 375 s), and, to check the addresses, two
unstripped files: a static gcc build (1068 of Ghidra's 1089 entries at symbol addresses,
37 s) and a MinGW PE file (all 94 at symbol addresses). Ghidra's analysis uses about
one core per binary; at 24 minutes for `git`, the largest corpus binaries may reach the
1800-second limit.

`setup-ubuntu.sh` installs Java 25 and the official Ghidra 12.2 release, checked against
its SHA-256.

```sh
tools/measure/ghidra-export.sh ~/corpus/bin   # JOBS=8 TIMEOUT=1800 MAXMEM=8G
```

## Running it

On an Ubuntu 24.04 server (`c7i.8xlarge`, 32 vCPU and 64 GB, 100 GB disk was the plan):

```sh
git clone https://github.com/fulgurite-sec/fulgurite && cd fulgurite
tools/measure/setup-ubuntu.sh && . ~/.cargo/env
tools/measure/corpus.sh ~/corpus                         # builds and true lists
tools/measure/bn-export.sh ~/corpus/bin                  # Binary Ninja Free lists
tools/measure/ghidra-export.sh ~/corpus/bin              # Ghidra lists
cargo run --release -p xtask -- measure ~/corpus         # ~/corpus/results.md
```

## Sample run

A sample was built and scored in a development container (4 cores): 1668 binaries in
18 configs, not all programs in each. Fulgurite only:

| config | binaries | true functions | recall | precision |
|---|--:|--:|--:|--:|
| M1 gate (gcc-O2, clang-O2) | 164 | 33755 | 99.94% | 99.98% |
| gcc-O0, gcc-O1, clang-O0 | 448 | 108209 | 100.00% | 100.00% |
| gcc-O3 | 154 | 27942 | 100.00% | 99.94% |
| gcc-Os | 154 | 33082 | 99.93% | 100.00% |
| gcc-O2-lto | 148 | 11069 | 100.00% | 99.95% |
| clang-O2-lto | 148 | 9820 | 100.00% | 99.99% |
| gcc-O2-static | 146 | 198011 | 99.92% | 99.92% |
| gcc-O2-m32 | 10 | 5463 | 100.00% | 99.82% |
| aarch64-clang-O2 | 125 | 20829 | 96.69% | 95.36% |
| **clang-O2-nounwind** | 148 | 25128 | **63.16%** | 98.35% |
| mingw64-O2 | 9 | 6614 | 99.70% | 94.19% |
| mingw32-O2 | 9 | 6679 | 90.85% | 76.47% |
| go-386 | 4 | 12282 | 90.91% | 85.00% |
| rust-O3 | 1 | 3825 | 100.00% | 100.00% |

What it shows before the full run:

- With `.eh_frame`, Fulgurite finds nearly every function: the FDEs name them.
- **Without unwind tables it misses a third of them.** Functions reached only through
  pointers or tail calls have no other seed (`sed`: 161 of 196 missed). This is the
  first thing to fix; the gcc `-fno-asynchronous-unwind-tables` builds will show the
  same.
- 32-bit PE, Go and AArch64 are weaker too; why is not looked into yet.

These numbers are not the measurement; the full corpus run, with the other tools'
lists, replaces them.
