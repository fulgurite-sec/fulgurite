# M1 step 8: measuring function recovery

Status: **done** (2026-12-10). The full run is recorded in
[docs/benchmark/v0.1.0](../benchmark/v0.1.0/README.md): on the stripped gcc and clang
`-O2` binaries Fulgurite finds 99.96% of functions at 99.99% precision, so the M1 exit
criterion below (≥ 95%) is met. Builds on [step 7](m1-step7.md).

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
- reads the other tools' lists from `<binary>.bn.txt`, `.ghidra.txt`, `.angr.txt` and
  `.rizin.txt` where they exist (one function per line, entry address first).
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

## The same rules for every tool

Every exporter (`tools/measure/*-export.sh`; the shared part is `export-lib.sh`) and
the scorer follow the same rules, so no tool is measured more kindly than another:

- **Time.** Each tool gets `TIMEOUT` seconds per binary (1800, 30 minutes), wall clock
  from starting it to its list being written. Results are function recovery within
  that budget. Fulgurite gets the same budget in `cargo xtask measure`: a run that takes
  longer counts as a miss (it is judged when it ends, not stopped early).
- **The tool's own failure is a miss.** If a tool does not finish in time, crashes, or
  is killed (most likely for memory), its list holds only `# failed: REASON`: the
  binary counts as one where the tool found nothing, and the reason is listed under the
  tool's errors. A partial list is never used.
- **Finding nothing is a result.** A tool that finishes with no functions gets an empty
  list, counted the same way.
- **A failure on this side writes no list** (the export cannot be read, the load offset
  cannot be worked out, a debug file was loaded), so the binary is left out of that
  tool's totals and listed in `<tool>-export-failed.txt`.
- **Default analysis, nothing tuned**, with the tool's own exclusions only where the tool
  itself marks an entry as not a function (angr's alignment padding).
- **No help from outside the binary.** Each tool runs with an empty home directory of
  its own (none of the user's settings or caches) and without `DEBUGINFOD_URLS` or
  `DEBUGINFOD_CLIENT_CACHE`; local debug-file directories are switched off where a tool
  has one. Ghidra showed why: with `/usr/bin/true`'s debug file in the local debuginfod
  cache, it "found" 95 functions by build ID and 39 on its own.
- **Addresses.** Each list is in the file's own addresses; the load offset is worked out
  from the section addresses and checked against `llvm-objdump -h`
  (`rebase-list.py`, `bn-linear.py`).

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
   turned on or off (the Aggressive Instruction Finder stays off, as Ghidra ships it).
2. `tools/measure/ghidra/ExportFunctions.java` (a post-script) writes Ghidra's version,
   the loaded memory blocks and every function's entry. Imported functions (external,
   or in the artificial EXTERNAL block Ghidra's ELF loader adds) are left out; PLT
   thunks are kept and the scorer drops them, as for every tool.
3. `tools/measure/rebase-list.py` subtracts Ghidra's load offset (0x100000 for a
   position-independent ELF), worked out and checked the same way as for Binary Ninja,
   and writes `<binary>.ghidra.txt`.

Ghidra's DWARF analysis looks up a stripped binary's debug file by its build ID
(debuginfod, its cache, `/usr/lib/debug`-style directories) and loads every function
from it, so on top of the rules above: if Ghidra's log still shows an external debug
file being loaded, the binary gets no list. If analysis hits the time limit, the
post-script writes nothing (`analysisTimeoutOccurred`).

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
tools/measure/ghidra-export.sh ~/corpus/bin   # JOBS=8 TIMEOUT=1800 MAXMEM=3G
```

## angr

`tools/measure/angr-export.sh` runs `tools/measure/angr/export.py` on each binary with
the measurement venv's Python: `angr.Project(binary, auto_load_libs=False,
load_debug_info=False)` and `CFGFast()` with its default options. It writes every
function in the binary except:

- the ones angr makes up for imports and syscalls (SimProcedures, not in the binary);
- the ones angr itself marks as alignment padding (`Function.is_alignment`): CFGFast
  makes a "function" of each run of padding between functions and says so. On
  `/usr/bin/true` that is 165 of its 261 entries; the other 96 match Binary Ninja's list
  but for three.

angr 10.0.8 and every dependency are pinned with hashes in `angr/requirements.txt`
(made for Python 3.12 on x86-64 Linux, Ubuntu 24.04's). Two dependencies, `arpy` and
`mulpyplexer`, are published only as source, so setuptools and wheel are pinned with
hashes too (`angr/build-requirements.txt`) and used without build isolation: nothing is
fetched unchecked. `setup-ubuntu.sh` makes the venv at `/opt/angr-venv`. An exception in
angr counts as its own failure (`angr raised ...`).

Checked on Arch (angr 10.0.8, Python 3.12): `/usr/bin/true` (96 functions, 2 s), `git`
(5357, 150 s; 5303 shared with Binary Ninja), a static gcc build (1306, 27 s) and a
MinGW PE file (95, 2 s); a truncated ELF gives `angr raised ELFParseError`. angr uses
about one core per binary; its memory on big static binaries is not measured yet.

```sh
tools/measure/angr-export.sh ~/corpus/bin     # JOBS=8 TIMEOUT=1800 ANGR_PYTHON=/opt/angr-venv/bin/python
```

## rizin

`tools/measure/rizin-export.sh` runs `rizin -N -q -c aaa -c iSj -c aflj` on each binary:
`aaa` is the analysis rizin's documentation recommends (plain rizin analyses nothing
until asked; `aaaa` is marked experimental). `-N` reads no rizinrc file. rizin's
debug-file directory (by default `/usr/lib/debug`, searched by build ID) is pointed at an
empty directory and its debuginfod lookup stays off, as by default. Every function
rizin lists is written; `tools/measure/rizin/convert.py` turns its JSON into the export
format. rizin loads files at their own addresses (offset 0, still checked).

`setup-ubuntu.sh` installs rizin 0.9.1's official static build, checked against its
SHA-256.

Checked on Arch with rizin 0.9.1: `/usr/bin/true` (36 functions, all also in Binary
Ninja's list, under 1 s), `git` (3514, 14 s), a static gcc build (1162, 3 s) and a MinGW
PE file (77, under 1 s); a truncated ELF gives an empty list.

```sh
tools/measure/rizin-export.sh ~/corpus/bin    # JOBS=8 TIMEOUT=1800
```

## Running it

On Ubuntu 24.04 `m8a.2xlarge` servers (8 physical cores, no SMT, 32 GiB; `JOBS=8`
fits, with Ghidra at `MAXMEM=3G`), one per AWS region when the run is split by tool.
The corpus is built once and copied with its SHA-256 sums, never rebuilt per machine.
`setup-ubuntu.sh` sets Ubuntu's needrestart to list services instead of restarting
them: otherwise any later `apt-get install` restarts a run started as a service
(`systemd-run`) and loses the exports in progress.
A sizing run comes first: the exporters on one config's directory (for example
`~/corpus/bin/gcc-O2`), to estimate the hours of the whole run.


```sh
git clone https://github.com/fulgurite-sec/fulgurite && cd fulgurite
tools/measure/setup-ubuntu.sh && . ~/.cargo/env
tools/measure/corpus.sh ~/corpus                         # builds and true lists
tools/measure/bn-export.sh ~/corpus/bin                  # Binary Ninja Free lists
tools/measure/ghidra-export.sh ~/corpus/bin              # Ghidra lists
tools/measure/angr-export.sh ~/corpus/bin                # angr lists
tools/measure/rizin-export.sh ~/corpus/bin               # rizin lists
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
