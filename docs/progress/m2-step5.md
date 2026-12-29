# M2 step 5: Stack-pointer tracking, CFA cross-check, and ABI call lowering

Status: **done** (2026-12-29): whole-SSA affine stack-pointer tracking, lazy ELF
`.eh_frame` DWARF CFI and PE `.pdata`/ARM64 `.xdata` CFA cross-checking, calling
convention detection and ABI call lowering into pooled `CallData`, additive
`fg-facts` claims (`CallingConv`, `StackFrame`, `StackSlot`) with `fg-store`
schema v2, and the three low-priority defensive fixes folded in from step 4.

## Goal

Recover per-function stack frames, stack slots, and calling conventions accurately
across x86-64, x86-32, and AArch64 (ELF and PE, including Go binaries), cross-check
recovered stack offsets against compiler unwind tables (`.eh_frame` and `.pdata`),
and lower call barriers in SSA-LIR into explicit argument/return bindings without
breaking `verify_ssa` or concrete `eval_function` equivalence.

## What was added or updated

| Area | Details |
|---|---|
| `fg-facts`, `fg-store` (`fact.rs`, `lib.rs`, `tests/cache.rs`) | Added `CfaStatus` (`Verified`, `Mismatch`, `Unavailable`), `StackSlotKind` (`Local`, `SavedReg`, `ReturnAddr`, `IncomingArg`, `OutgoingArg`, `ShadowSpace`), and additive `Claim`/`Slot` variants `CallingConv` (tag 8), `StackFrame` (tag 9), and `StackSlot` (tag 10; field named `role` to avoid serde `#[serde(tag = "kind")]` collision), keeping tags `1..=7` untouched. Bumped `fg-store::SCHEMA_VERSION` from `1` to `2` with round-trip and v1-to-v2 upgrade tests. |
| `fg-ir` (`storage.rs`, `pass.rs`, `op.rs`, `lir.rs`, `arena.rs`, `verify.rs`, `eval.rs`, `format.rs`, `tests/ir_core.rs`) | Added `RegisterFile::call_pushes_ret_addr`, `CallingConvention::callee_saved_low`, and `PassId::{STACK_TRACK, ABI_LOWER}`. Extended pooled `CallData` with `arg_storages: StorageRange`, `ret_storages: StorageRange`, and `sp_val: Option<ValId>`, updating `for_each_use`, `remap_uses`, `LirBuilder::call_*`, `verify_inst`, `eval_inst`, and `format_op`. Added `IrFunction::compact_with_map` (fixing malformed-pool index shifting and keeping `rets`/`ret_storages` filtered in lockstep). |
| `fg-arch-x86`, `fg-arch-arm64` (`lift.rs`, `tests/lift_cpu_oracle.rs`) | Set `call_pushes_ret_addr` (`true` on x86, `false` on AArch64). Added `go-abi-internal` and `go-abi0` on x86-64 and AArch64, and `thiscall` and `go-abi0` on x86-32. Moved AArch64 `v8..v15` (`Reg(40)..=Reg(47)`) to `callee_saved_low` (64 bits preserved per AAPCS64, upper 64 bits clobbered). Updated calling-convention count assertions in both oracle suites. |
| `fg-loader` (`elf/ehframe.rs`, `pe/exception.rs`, `pe/section.rs`) | Added lazy zero-overhead `EhFrameCfi` (O(log F) `.eh_frame_hdr` binary search with linear fallback and bounded `DW_CFA_*` interpreter supporting `remember_state`/`restore_state`, `_sf`, `GNU_args_size`, `Expression`, `saved_regs`, and `AARCH64_negate_ra_state`). Added `pe::Image::bytes`, `Arm64EpilogueScope`, `Arm64UnwindCode`, and full Microsoft ARM64 `.xdata` unwind opcode decoding alongside `Arm64Packed` and `X64Unwind`. |
| `fg-analysis` (`ssa.rs`, `tests/ssa.rs`) | Added `StackProbeKind`, `CallSiteEffect`, `CallSiteResolver`, `CallEffect::PerSite`, `SsaRegTrace`, and `construct_ssa_with_trace`. Modeled x86 `call` return-address pop (`+ptr_bytes + callee_cleanup`, `SubEax` stack probes, and `Read(sp)` on unknown callee cleanup) and `callee_saved_low` partial-width clobbers (`Trunc` + `Undef` + `Concat`). Converted `process_phi_set`/`process_scc` to an iterative worklist and filtered `Storage::Temp` in `Op::Intrinsic` `defs` (step 4 audit fixes). |
| `fg-analysis` (`stack.rs`) | Whole-SSA affine `StackVal` (`Top`, `Const`, `SpPlus`, `AlignedSp`, `Bottom`, `Conflict`) analysis over a flat `Vec`, tracking 32-bit sign-extended arithmetic and stack-pointer spills, classifying discovered stack slots (`ReturnAddr`, `SavedReg`, `ShadowSpace`, `IncomingArg`, `OutgoingArg`, `Local`), detecting overlapping and escaped slots, cross-checking against `.eh_frame` (block-entry and exact CFI row-transition VAs) and PE `.pdata` (`X64Unwind`, `Arm64Packed`, `Arm64Xdata`), emitting `ir.stack.imbalance` / `ir.stack.cfa_mismatch` diagnostics, and writing `StackFrame`/`StackSlot` facts. |
| `fg-analysis` (`abi.rs`) | Added `detect_convention` (FactStore override -> Go `.gopclntab` -> PE32 decorated symbols -> pre-SSA LIR `ret imm16` at exact `ret_va` + live-in `ecx`/`edx` -> format/arch default), `parse_pe32_decorated_name`, `build_import_summaries`, `summarize_function`, `lower_calls` / `lower_calls_with_trace` (moving pre-call argument `Op::Write` clusters into `CallData` and stripping them), `emit_calling_conv_fact`, and `analyze_function_stack_abi`. |
| `fg-analysis` (`tests/stack_abi.rs`) | Added 12 end-to-end tests: synthetic x86-64 multi-call balance + `eval_function` equivalence before/after `lower_calls`, AArch64 `v8` partial-save, x86-32 mixed conventions + unknown cleanup + `ebp` restore, deliberate imbalance + AVX `and rsp, -32`, overlapping/escaped slots, deliberate `.eh_frame` CFA mismatch lowering confidence, audit regressions (`SubEax` inactive `eax`, tail-call arg preservation, passthrough return, 3-interval overlap, interior escape, spill overwrite invalidation, un-restored `AlignedSp`), plus compiled ELF `x86_64-O0`/`O2` (with `fg-store` v2 cache round-trip), ELF `x86_32-O2`, freestanding AArch64 ELF `-O2 -funwind-tables` with `--eh-frame-hdr` (including frameless leaf balance/CFA), PE `x64-O2`, PE `x86-32-O2` (with and without symbols, including `@fastcall_fn@12` `ret 4` balance), and Go ELF `amd64`/`arm64`. |

## Key decisions

1. **Whole-SSA affine `StackVal` tracking + `SsaRegTrace`.** Running the affine
   lattice over SSA values instead of raw instruction effects naturally follows
   frame-pointer copies, spills, and phis, while `SsaRegTrace` records exact `sp`/`fp`
   value transitions per instruction VA for mid-block CFA checks.
2. **Exact `ret_va` `Origin` matching for x86-32 `ret imm16`.** Matching only `sp`
   adjustments whose `Origin` equals the return instruction VA avoids misclassifying
   `pop ebp; ret` (`+4`, `+4`) on `cdecl` functions as `ret 4` (`stdcall`).
3. **Synchronous vs asynchronous `.eh_frame` CFA checking.** Mid-block checks trigger
   at exact CFI row-transition VAs (`row.va == next_va`) in addition to block entries,
   verifying every explicit `DW_CFA_*` row without false positives when compilers
   coalesce synchronous `-funwind-tables` prologues into a single row.
4. **Stripping pre-call `Op::Write` clusters into `CallData`.** Moving call arguments
   and returns directly into `CallData::{args, arg_storages, rets, ret_storages, sp_val}`
   and teaching `eval_inst`, `verify_inst`, `format_op`, and `compact_with_map` to
   handle them directly keeps SSA-LIR clean while preserving concrete execution
   equivalence.
5. **AAPCS64 `v8..v15` low-64 callee-save (`callee_saved_low`).** Preserving only the
   low 64 bits (`d8..d15`) and marking the upper 64 bits `Op::Undef` matches AAPCS64
   without silently assuming full 128-bit preservation.

## Verification

Measured on `feat/m2-stack-abi` (branched from `71b9cb8`):

- `cargo fmt --all -- --check`: Pass
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: Pass (0 warnings)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`: Pass (0 warnings)
- `cargo run --locked -p xtask -- layers`: Pass (`layers ok: 10 crates, every internal dependency points downward`)
- `cargo +1.88 check --workspace --all-targets --locked`: Pass (MSRV 1.88)
- `git diff --stat Cargo.lock`: empty (0 new dependencies)
- `cargo test --workspace --locked`: **282/282 passed** across 50 test suites (0 failed, 0 ignored; 6m51s), including:
  - `fg-facts`: **16/16 passed**
  - `fg-store` `tests/cache.rs`: **3/3 passed** (schema v2 round-trip + v1-to-v2 upgrade)
  - `fg-ir` `tests/ir_core.rs`: **17/17 passed** (including `call_arg_ret_storages_eval_format_verify_and_compact`)
  - `fg-arch-arm64` `tests/lift_cpu_oracle.rs`: **3/3 passed** (5 calling conventions verified)
  - `fg-arch-x86` `tests/lift_cpu_oracle.rs`: **5/5 passed** (5 x86-32 and 4 x86-64 calling conventions verified)
  - `fg-analysis` `tests/ssa.rs`: **6/6 passed** (including `Temp` in `Intrinsic` `defs` and nested irreducible SCC worklist regressions)
  - `fg-analysis` `tests/stack_abi.rs`: **12/12 passed** (14.71 s across synthetic, audit regression, and compiled ELF/PE/Go binaries)
