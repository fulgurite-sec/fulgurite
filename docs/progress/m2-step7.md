# M2 Step 7: `fg-service::ir`, `fulg ir` CLI, `ir_pipeline` Fuzzer & M2 Exit Verification

## Summary

Completes Milestone **M2 (IR Stack)** by exposing the full LIR/MIR pipeline through
`fg-service` (`Session::ir` / `Session::ir_each`) and the `fulg ir` CLI subcommand
(streamed text and `fulgurite.ir.v1` JSON), adding an invariant-checking
`ir_pipeline` libFuzzer target, fixing two real bugs uncovered by end-to-end JSON
testing and fuzzing, and passing the full M2 exit verification matrix across
x86-64, x86-32, PE64, PE32, Go, and real AWS Graviton4 ARM64 silicon.

M1's `Arch::effect`, `cfg`, `seeds`, and `track` code are unchanged from `v0.2.0`
(`git diff v0.2.0` is empty on all five files), `Cargo.lock` has zero new external
dependencies, and all workspace crates remain `#![forbid(unsafe_code)]`.

## Architecture & Changes

- **`fg-ir` (`crates/fg-ir/src/{format.rs, op.rs, storage.rs, lib.rs}`):**
  - Added layer-clean `SymbolResolver<'a>` (`&dyn Fn(Va, bool) -> Option<String>`),
    `format_function_with`, `format_body_with`, and `format_inst_with` so direct
    calls (`CallTarget::Direct`), external tail jumps (`JumpTarget::Va`), and
    constant RAM load/store addresses render inline `<symbol>` names without
    introducing any Layer-1 loader dependency.
  - Switched `Storage`, `VaSpan`, `JumpTarget`, and `CallTarget` serde attributes
    from internal tagging (`tag = "kind"`) to adjacent tagging
    (`tag = "kind", content = "value"`) so `IrFunction` / `IrArena` serialize
    cleanly to `serde_json` without runtime newtype-integer errors.
- **`fg-service` (`crates/fg-service/src/{lib.rs, disasm.rs, functions.rs, xrefs.rs, ir.rs}`):**
  - Replaced `pub use fg_ir as ir;` with `pub mod ir;` (re-exporting `fg_ir::*` at
    the top of `ir.rs`) and re-exported `fg_facts as facts`.
  - Cached `(FactStore, cfg::Cfg)` lazily on `Session` via `std::sync::OnceLock`
    so repeated `.functions()`, `.xrefs()`, and `.ir()` calls on one session do not
    re-run whole-binary CFG recovery.
  - Extended `Namer` with `plt_slots()`, `exact_or_sized_data_name()`, and
    `find_all()` for PLT summary forwarding, data-load symbolization, and
    duplicate-symbol ambiguity detection.
  - Implemented `Session::ir` and streaming `Session::ir_each` (`O(1)` per-function
    peak IR memory):
    - Honest target resolution (`IrTarget::{All, Entry, Address, Name}`) covering
      exact entries, `.cold` fragments and interior instruction VAs (reporting
      `resolved_from`), `FactStore` names, symbols/PLT labels, synthetic `sub_<hex>`,
      data-symbol `NotAFunction`, and explicit `AmbiguousName` errors listing every
      candidate VA for duplicate local `static` symbols.
    - Tier/SSA defaults: `mir` defaults to SSA (`true`), `lir` defaults to raw
      non-SSA (`false`), both overridable via `--ssa` / `--no-ssa`; `--tier lir --stack`
      runs side stack analysis so frame details still display without altering raw LIR.
    - Inter-procedural callee summary enrichment: seeds `.gopclntab` conventions,
      forwards GOT/IAT summaries onto ELF PLT stub VAs, and runs capped 1-hop
      direct-callee pre-summarization (`<= 64` unique callees, `<= 256` blocks,
      `<= 4,096` instructions per callee, cached in `ctx.summaries`).
- **`fg-cli` (`crates/fg-cli/src/{main.rs, render_ir.rs}`, `crates/fg-cli/tests/ir.rs`):**
  - Added `fulg ir <FILE> [<WHAT> | --all] [--tier mir|lir] [--ssa | --no-ssa] [--fold] [--origins] [--explain] [--stack] [--json]`.
  - Streamed 64 KiB buffered output for both text and `fulgurite.ir.v1` JSON with
    clean broken-pipe exit and explicit JSON encode failure exit codes.
  - Surface function/ABI confidence (rounded down to 2 decimals so `0.999` never
    prints as `1.00`), frame/CFA status, stack diagnostics, slot promotion status,
    symbolized IR body, and deterministic `ExplainLog` rewrite chains.
- **`fg-analysis` (`crates/fg-analysis/src/mir.rs`, `crates/fg-analysis/tests/mir_equiv.rs`):**
  - Fixed a real bug caught by `fuzz/fuzz_targets/ir_pipeline.rs`: `mir.dce`
    previously dropped pure `Op::Intrinsic` barriers (`!reads_mem && !writes_mem && !may_trap`),
    orphaning their preceding SSA `Op::Write`s and violating `verify_ssa`. `run_dce`
    now preserves all `Op::Intrinsic` barriers, locked in by
    `synthetic_pure_intrinsic_barrier_preserved_by_dce`.
- **Fuzzing (`fuzz/fuzz_targets/ir_pipeline.rs`, `fuzz/Cargo.toml`, `tools/fuzz/seeds.sh`):**
  - Added `ir_pipeline` fuzz target exercising all four `(Tier, ssa)` modes (plus
    toggled `explain`, `fold_expressions`, `show_origins`, `include_stack`) and
    asserting `verify_function` / `verify_ssa` on every emitted IR function.

## M2 Exit Verification

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (10 crates) |
| `cargo +1.88 check --workspace --all-targets --locked` | Pass (MSRV 1.88) |
| `git diff --stat Cargo.lock` | Empty (0 new dependencies) |
| `FG_REQUIRE_M32_ORACLE=1 FG_REQUIRE_ARM64_ORACLE=1 cargo test --workspace --locked` | **297/297 passed** across 52 suites (0 failed, 0 ignored) + 5 new audit/regression tests (`10/10` `mir_equiv.rs`, `2/2` `fg-service` lib, `6/6` `fg-cli/tests/ir.rs`) |
| Native x86-64 / x86-32 `ptrace` differential oracle | Pass (0 mismatches; `FG_REQUIRE_M32_ORACLE=1`) |
| Local QEMU ARM64 differential oracle | **5,936 checks, 0 mismatches** (`FG_REQUIRE_ARM64_ORACLE=1`) |
| Real ARM64 silicon (AWS Graviton4 `c8g.large`, Neoverse-V2, `ap-south-1`) | **5,728 checks, 0 mismatches** in 1.36 s (`mode=ptrace`, `features=0x800000000000003d`); `fg-arch-arm64` 24/24 & `fg-ir` 21/21 passed; all temporary AWS resources terminated and audited empty |
| 60 s `lift` libFuzzer run | **67,796 runs in 61 s** (`cov: 14147`, `ft: 60476`, `rss: 270Mb`, 0 crashes) |
| 60 s `ir_pipeline` libFuzzer run | **644 runs in 61 s** (`cov: 35629`, `ft: 148988`, `rss: 728Mb`, 0 crashes, 100% `verify_function`/`verify_ssa`) |
| M1 `xtask measure` slice (`bzip2`, `lua`, `sqlite` × 6 configs, 30 binaries) | M1 gate (`gcc-O2`, `clang-O2`): **100.00% recall / 99.97% precision**; `git diff v0.2.0` on M1 CFG/seeds/track/effect files = 0 lines |
| Multi-arch `fulg ir --all --json` stress check (33 binaries: x86-64, x86-32, PE64, PE32, Go, AArch64, `fulg` itself) | **31,114 functions, 644,925 MIR blocks, 3,236,600 instructions lifted, 15,820 intrinsics (99.51% exact), 53,575 stack slots promoted** in 75.56 s, 0 panics |

## Post-Build Audit Fixes

- **Exact function & call naming:** `IrFunctionReport::name` now falls back only to exact-address labels (`Namer::exact_label`), never inventing `previous_fn+0x...` for unnamed stripped functions; `sym_resolver` checks `FactStore` `Slot::Name` first, then exact labels/slots, and never attaches `sym+off` to another unnamed recovered function entry.
- **Post-SCCP stack block alignment:** `run_sccp_with_block_map` returns the `old_block -> new_block` RPO remap whenever `mir.sccp` prunes unreachable blocks, and `ir_pipeline.rs` remaps `StackAnalysis::{block_entry_sp, block_exit_sp, diagnostics}` so `IrStackReport::block_sp` and diagnostics stay 1:1 aligned with `ir.blocks`.
- **Control-character sanitization:** `fg-service::ir` rejects any symbol/label string containing `char::is_control`, matching `seeds.rs` and `fg-facts` against terminal-escape or newline spoofing.
- **Fast, order-independent callee pre-summarization:** `presummarize_direct_callees` skips full SSA/stack/CFI on non-leaf callees (using `detect_convention` directly, with LIR scan only on 32-bit x86 `ret imm16`) and skips `.eh_frame` CFI on leaf callee summaries.
- **Realigned (`AlignedSp`) slot matching:** `build_stack_report` matches promoted slots using shared `fg_analysis::mir::fmt_slot_name(aligned_base, offset)`, accurately reporting promoted `stack_a<N>_...` slots without offset collisions.
- **Consistent symbol filtering:** Extracted `is_display_symbol` in `fg-service/src/disasm.rs` so `Namer::find_all` and `find_symbol` exclude section/file/TLS/import/ARM-mapping markers consistently with `Names::build`.
