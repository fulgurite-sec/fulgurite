<!-- SPDX-FileCopyrightText: 2026 MD Naved Raja Khan -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# M2 Step 6: Dead-Flag Folding, MIR Stack Promotion, SCCP & DCE

## Summary

Step 6 (`feat/m2-mir-sccp`) adds Fulgurite's Medium-Level IR (MIR) lowering and
optimization pipeline on top of M2 Steps 1–5 with zero new external dependencies
and `#![forbid(unsafe_code)]`:

- **`fg-ir` shared primitives**:
  - Added `PassId::{MIR_STACK_PROMOTE, MIR_FLAG_FOLD, MIR_SCCP, MIR_DCE}` in
    `crates/fg-ir/src/pass.rs`.
  - Factored pure operation evaluation out of `eval_inst` into
    `fg_ir::eval_pure_op` so `mir.sccp` reuses the exact same 128-bit integer
    and IEEE-754 scalar floating-point semantics verified by the real-CPU
    differential oracles.
  - Added `format_inst` (`crates/fg-ir/src/format.rs`), public `IrArena::va_slice`,
    `PagedMemory::write_undef_bytes`, and automatic `EvalState::stack_slots`
    sizing in `eval_function` for non-SSA MIR execution.
- **`fg-analysis::mir` (`crates/fg-analysis/src/mir.rs`)**:
  - `promote_stack_slots` (`mir.stack_promote`): reuses `stack::compute_stack_vals`
    to promote non-escaping, non-overlapping `Local`, `SavedReg`, and
    non-tail-calling `ShadowSpace` / `IncomingArg` slots directly into SSA values
    and `Op::Phi`s (recording `StackSlotInfo` metadata), drops unused x86
    return-address pop loads at balanced `ret`, and guards against outgoing call
    stack arguments, Go stack-return slots, dynamic `alloca`, and CFA mismatches.
  - `fold_flags_and_slices` (`mir.flag_fold`): folds x86 (`Sub`/`CarrySub`/`OverflowSub`,
    `Test`, `Ucomisd`) and AArch64 (`AddWithCarry(a, ~b, 1)`, `ANDS`, `FCMP`)
    flag idioms into structured `Eq`/`Ne`/`ULt`/`ULe`/`SLt`/`SLe`/`FCmp`
    predicates with NaN-exact IEEE-754 polarity, merges source instruction VAs in
    `Origin`, unwraps sub-register and XMM/V-register bit-slice round-trips
    (`Trunc`/`Extract` over `ZExt`/`SExt`/`Concat`), and collapses affine
    constant offsets.
  - `run_dce` (`mir.dce`): backward liveness dead-code elimination preserving
    terminators, `Op::Store`, `Op::Call`, non-promoted `Op::Load`, side-effecting
    `Op::Intrinsic`, and live `Op::Write`s, followed by `IrFunction::compact`.
  - `lower_non_ssa_mir`: non-SSA MIR lowering (`--tier mir --no-ssa`) using
    `Storage::StackSlot` with block-entry `sp`/`fp` propagation and complete-match
    slot promotion.
- **`fg-analysis::sccp` (`crates/fg-analysis/src/sccp.rs`)**:
  - Wegman & Zadeck two-worklist Sparse Conditional Constant Propagation over a
    flat 2-`Vec` CSR def-use graph, folding integer and IEEE-754 scalar FP
    constants via `fg_ir::eval_pure_op`, optional non-relocated read-only segment
    loads (`RodataImage`), constant `Op::Branch` and `Op::Switch` terminators,
    and unreachable block / dead-edge / trivial-`Phi` pruning while maintaining
    strict `verify_ssa` invariants.
- **`fg-analysis::ir_pipeline` (`crates/fg-analysis/src/ir_pipeline.rs`)**:
  - Reusable `IrBinaryContext` (`ExecImage`, `EhFrameCfi`, `RodataImage`,
    `CalleeSummary` map) and `run_ir_pipeline` / `run_ir_pipeline_with_context`
    supporting all four `(Tier::{Lir, Mir}, ssa: bool)` modes with bounded
    2-round `(flag_fold -> sccp)` fixpoint iteration and zero-overhead on-demand
    `ExplainLog`.

## Measured Verification (`crates/fg-analysis/tests/mir_equiv.rs`)

9/9 test suites passed in 22.65 s (0 failed, 0 ignored), including 5 synthetic
pass/guard suites and 43 compiled functions × 216 deterministic corner + PRNG
inputs (**9,288 concrete LIR vs MIR differential executions**, 0 mismatches,
100% `verify_ssa` + non-SSA MIR `verify_function`, and bit-identical IR with
`ExplainLog` enabled vs disabled):

| Target | Functions | Inputs/fn | Raw LIR insts | MIR SSA insts | Reduction | Slots promoted | Folds | DCE removed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `x86_64-O0` | 8 | 216 | 2,530 | 393 | 84.5% | 40 | 237 | 579 |
| `x86_64-O2` | 8 | 216 | 1,145 | 320 | 72.1% | 1 | 55 | 61 |
| `x86_32-O2` | 3 | 216 | 576 | 125 | 78.3% | 10 | 22 | 59 |
| `aarch64-O2` | 8 | 216 | 600 | 228 | 62.0% | 1 | 62 | 80 |
| `pe64-O0` | 8 | 216 | 2,796 | 375 | 86.6% | 40 | 251 | 625 |
| `pe64-O2` | 8 | 216 | 1,183 | 310 | 73.8% | 1 | 59 | 68 |
