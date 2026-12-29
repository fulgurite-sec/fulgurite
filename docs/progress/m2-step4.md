# M2 step 4: Function lifting and Braun et al. SSA construction

Status: **done** (2026-12-29): single-arena function lifting over `cfg::Function`,
`Op::Switch`, `TrapKind::NoReturn`, `IrFunction::compact`, full Braun et al. (CC 2013)
SSA construction with Section 3.2 Tarjan SCC cycle cleanup, strict
Cooper-Harvey-Kennedy dominance verification (`verify_ssa`), and the deferred M2 step 3
ARM64 `emit_intrinsic` metadata fixes.

## Goal

Lower recovered functions (`cfg::Function`) directly into compact, strictly verified
pruned SSA form without polluting the IR with temporary ABI hacks or modifying M1's
`Arch::effect` / `v0.2.0` function-recovery pipeline.

## What was added or updated

| Area | Details |
|---|---|
| `fg-ir` (`op.rs`, `arena.rs`, `lir.rs`, `format.rs`, `eval.rs`, `pass.rs`, `arch.rs`, `lib.rs`) | Added pooled `Op::Switch` (`SwitchId`, `SwitchCase`, `SwitchCaseRange`, `SwitchData`), `TrapKind::NoReturn`, `Op::for_each_target_block`, `Op::remap_uses`, `IrArena::with_capacity` and `IrFunction::compact` (pre-sized dense renumbering dropping dead arena entries), O(log N) binary-search `Op::Switch` evaluation in `eval.rs`, `LirBuilder::{switch, current_block_is_terminated, into_parts}`, `LirFunction::new_ssa`, `PassId::{SSA_CONSTRUCT, ARENA_COMPACT}`, and default-implemented `Arch::lift_block`. |
| `fg-ir` (`verify.rs`, `tests/ir_core.rs`) | Allowed `Op::Phi` on both `Tier::Lir` and `Tier::Mir` when `is_ssa == true` (still forbidden when `!is_ssa`). Enforced strictly ascending `Op::Switch` case VAs. Added `verify_ssa` enforcing single-definition, `bb0` zero predecessors, reachable CFG symmetry (bailing out before dominator computation on malformed CFGs), guarded Cooper-Harvey-Kennedy iterative dominance over RPO, zero `Temp` accesses, and strict boundary-only `Read`/`Write` placement using a reused single `write_flags: Vec<u8>` buffer. Added `verify_ssa_malformed_cfgs_do_not_panic_or_hang`. |
| `fg-arch-x86`, `fg-arch-arm64` | Overrode `Arch::lift_block` with single-decoder batch loops (`lift_block_into`) skipping per-instruction `Insn` creation and stopping only on decode error, `max_insns`, or block termination (calls do not terminate blocks). |
| `fg-arch-arm64` (`lift.rs`, `tests/lift_cpu_oracle.rs`) | Fixed the 3 deferred step 3 fallback-intrinsic metadata items: `FMOV_{32H,64H,H32,H64}_float2int` GPR-to-FP / FP-to-GPR `defs`/`uses`, `RPRFM_R_ldst_regoff` prefetch no-op, and `_ldstexclp` `rt2` (plus `comswap`/`comswappr` substring matching catching `CASP*`, `CASPT*`, and `RCWCASP*`, and `LD64B`/`ST64B`/`ST64BV`/`ST64BV0` 8-register lists, raising stack buffers to 12 entries). |
| `fg-analysis` (`lift.rs`) | Single-arena `lift_function`, `lift_function_in_image` (using a lightweight reusable `ExecImage` instead of per-function `cfg::Image::new`), and `lift_function_with_reader` flattening instruction micro-blocks (`div`, `into`, `rep movs`) in place, rewriting resolved indirect jump tables to `Op::Switch` (guarded by `<= u16::MAX` cases), splitting conditional tail-call external `Branch` arms into 1-instruction trampolines so exit writes run, emitting fallback `Branch(Undef, taken, fall)` for non-terminating blocks with `CondTaken`+`CondNotTaken`, simplifying `Branch(c, t, t) -> Jump(t)`, emitting `TrapKind::Illegal` for `bad_decode` and `TrapKind::NoReturn` for `no_return_call`, ordering reachable blocks in deterministic RPO (prepending an empty pre-header `bb0` when entry has an incoming edge), and optionally running local dead-flag pruning. |
| `fg-analysis` (`ssa.rs`) | Fully iterative Braun et al. (CC 2013) SSA construction (`drive_read` explicit stack with `write_back` flag on `FinishPhi` and worklist `try_remove_trivial_phi`) over compact `0..K` active storages with O(1) dense `reg_to_var`/`flag_to_var` lookup tables, sparse `BTreeMap` `phi_users`/`phi_block`, zero-alloc hot loops, `u16::MAX` predecessor guard, iterative Tarjan SCC redundant-phi cycle cleanup (Section 3.2 Algorithm 5) for irreducible CFGs, bounded-memory sparse fallback (`DefTable`) beyond 4M cells, dead pure/read/param sweeping, and post-SSA `IrFunction::compact`. Calls and exits are parameterized via `CallEffect` and `ExitLiveOut` (Step 4 uses `Conservative` and `ModifiedRegs`; Step 5 plugs in exact ABI conventions). |
| `fg-analysis` (`tests/ssa.rs`) | Synthetic tests (self-looping entry pre-header, irreducible two-entry loop SCC cleanup, conservative `Call` barrier, `Intrinsic` defs/uses, `rep movsb` + `div` micro-blocks, `bad_decode`, resolved `jmp rax` -> `Op::Switch` rewrite + eval, and `CallEffect::Abi`/`ExitLiveOut::Abi` policy hooks on `sysv-amd64`), `high_priority_audit_regressions` (20,000-block deep linear chain, conditional tail-call exit writes, `ExecImage` reuse, fallback conditional branch), plus compiled C binary verification and LIR vs SSA-LIR concrete `eval_function` equivalence across `x86_64-O0`, `x86_64-O2`, `aarch64-O2`, `pe64-O2`, and `pe32-O2`. |

## Key decisions

1. **Single-arena batch lifting (`Arch::lift_block`).** Lifting an entire block
   straight into one `IrArena` removes per-instruction `LiftedInsn` arena allocations
   and `ValId` remapping.
2. **Boundary-only SSA storage discipline.** Keeping `CallEffect` and `ExitLiveOut`
   explicit (with `verify_ssa` enforcing zero `Temp`s and contiguous barrier-only
   `Read`/`Write` clusters) allows bit-for-bit `eval_function` equivalence testing in
   step 4 without introducing throwaway ABI ops before step 5.
3. **Self-contained switch IR.** Representing resolved jump tables as pooled
   `Op::Switch` nodes keeps `Inst <= 32` B, preserves CFG symmetry in `verify_ssa`,
   and lets `fg_ir::eval_function` execute compiled switches directly.

## Verification

Measured on `feat/m2-ssa-lift` (branched from `21d5b1f`):

- `cargo fmt --all -- --check`: Pass
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: Pass (0 warnings)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`: Pass (0 warnings)
- `cargo run --locked -p xtask -- layers`: Pass (`layers ok: 10 crates, every internal dependency points downward`)
- `cargo +1.88 check --workspace --all-targets --locked`: Pass (MSRV 1.88)
- `git diff --stat Cargo.lock`: empty (0 new dependencies)
- `cargo test --workspace --locked`: **266/266 passed** across 49 test suites (0 failed, 0 ignored; 5m59s), including:
  - `fg-ir` `tests/ir_core.rs`: **16/16 passed** (including `Op::Switch`, `TrapKind::NoReturn`, `IrFunction::compact`, `verify_ssa`, and `verify_ssa_malformed_cfgs_do_not_panic_or_hang`).
  - `fg-arch-arm64` `tests/lift_cpu_oracle.rs`: **3/3 passed** (0.62 s; **5,936 checks, 0 mismatches**, `mode=trampoline`, `features=0x3f`; `fallback_intrinsic_metadata_deferred_fixes` including `CASPT_CP64_comswappr_unpriv` and `RCWCASP_C64_rcwcomswappr`).
  - `fg-analysis` `tests/ssa.rs`: **5/5 passed** (0.50 s; including `high_priority_audit_regressions`) with **100% `verify_ssa`**, identical IR with/without `ExplainLog`, `Op::Switch` rewrite + eval, `CallEffect::Abi`/`ExitLiveOut::Abi` policy hooks, and bit-for-bit concrete LIR vs SSA-LIR equivalence on all call-free functions (`arith_loop`, `switch_table`, `irred_loop`, `fp_math`, `bitfield_mix`) across `x86_64-O0`, `x86_64-O2`, and `aarch64-O2`:
    - `x86_64-O0`: 17 verified, 37 phis, 7 SCC-removed
    - `x86_64-O2`: 18 verified, 41 phis, 6 SCC-removed
    - `aarch64-O2`: 21 verified, 23 phis, 0 SCC-removed
    - `pe64-O2`: 85 verified, 789 phis, 6 SCC-removed
    - `pe32-O2`: 83 verified, 527 phis, 5 SCC-removed
- Hygiene scan across all 21 modified/added files: 0 blocked/attribution hits.
