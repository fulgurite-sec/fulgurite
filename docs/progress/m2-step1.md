# M2 step 1: LIR/MIR core, verifier, formatter, and concrete evaluator

Status: **done** (2026-12-29): the layer-1 IR core, structural verifier, deterministic
formatter, and host-independent concrete evaluator. Builds on `v0.2.0` (`main`).

## Goal

Establish Fulgurite's bit-precise intermediate representation stack in `fg-ir` with zero
new external dependencies, `#![forbid(unsafe_code)]`, and no change to M1's `Arch::effect`
or function-recovery pipeline.

## What was added

| Module | Details |
|---|---|
| `storage.rs` | `Width` (`0` void, `1..=128` value bits), `FlagId` / `FlagMask` (64-bit mask), `TempId`, `StackSlotId`, `Storage`, `AddrSpace` (`Ram`, `Fs`, `Gs`), `RegClass`, `RegInfo` (pairing sparse `Reg` IDs with dense `0..N` slots), `NO_SLOT`, `FlagInfo`, `RegisterFile` (with optional O(1) `slot_table`), `StackCleanup`, `CallingConvention` |
| `op.rs` | Compact `u32` IDs (`ValId`, `BlockId`, `LocalLabel`, `ConstId`, `CallId`, `BranchId`, `IntrinsicId`), `ArgRange`, `StorageRange`, `VaSpan`, IEEE-754 descriptors (`FpNaNPolicy`, `FpRound`, `FpMinMax`, `FpCvtMode`, `FpCmpKind`), `TrapKind`, `JumpTarget`, `CallData`, `BranchData`, `IntrinsicData`, and the shared `Op` enum (integer arith, carry/overflow/parity primitives, shifts/rotates/bitops, width/slice, integer compare, select, IEEE-754 scalar FP, memory, storage writes, `Phi`, `Call`, `Intrinsic`, terminators) |
| `pass.rs` | `Tier` (`Lir`, `Mir`), `PassId`, `PassIdx`, `ExplainEntry`, `ExplainLog` (zero allocation when disabled), `PassResult`, and context-generic `IrPass<Ctx>` keeping `fg-ir` independent of `fg-facts` (layer 1) |
| `arena.rs` | Struct-of-Arrays `IrArena` storing `insts: Vec<Inst>` and `origins: Vec<Origin>` in lockstep parallel arrays, with pooled args, 128-bit constants, VAs, pass IDs, calls, branches, intrinsics, and storages; `IrBlock`, `StackSlotInfo`, `IrFunction` |
| `lir.rs` | `MicroBlock`, `LiftedInsn`, `LirBuilder` (full typed emit helpers, `LocalLabel` micro-blocks), `LirFunction` wrapper, and O(N) backward block-local dead-flag pruner (`prune_local_dead_flags`) respecting cross-block uses |
| `mir.rs` | `MirFunction` wrapper enforcing `Tier::Mir` and managing `StackSlotInfo` declarations |
| `verify.rs` | `VerifyError`, `verify_lifted_insn`, `verify_function` checking SoA invariants, ID/pool bounds, operand and output widths, terminators, and tier/`Phi` rules |
| `format.rs` | Deterministic text formatter (`format_lifted_insn`, `format_function`) with canonical flat mode, optional single-use temp folding (`FormatOptions::human()`), and optional provenance comments |
| `eval.rs` | Pure-Rust concrete evaluator with `EvalVal` (per-bit `undef` tracking), sparse 4 KiB `PagedMemory` (multi-space, cross-page unaligned loads/stores, byte-level `undef`, page cap), `EvalState` (dense register/flag arrays + step fuel), total division, atomic SSA `Phi` evaluation, and host-ISA-independent IEEE-754 scalar FP semantics |
| `arch.rs` | Default-implemented `Arch::registers`, `Arch::calling_conventions`, and `Arch::lift` leaving existing M0/M1 implementors unchanged |

## Key decisions

1. **Struct-of-Arrays provenance (`insts` vs `origins`).** Separating `origins` from
   `insts` keeps hot analysis passes off provenance data and keeps `Inst` and `Origin`
   compact (`<= 32` bytes each, asserted by unit tests). `PassId` is interned to a 2-byte
   `PassIdx` inside `Origin` so `VaSpan` + `Option<ValId>` + `PassIdx` fits within
   32 bytes on 64-bit targets without heap allocations.
2. **Layer-clean `IrPass<Ctx>`.** Because `fg-ir` and `fg-facts` are both layer 1,
   `IrPass` is parameterized by context so `fg-analysis` (layer 3) binds `FactView`
   without violating `xtask layers`.
3. **Dense register slots on `RegisterFile`.** Exposing `0..N` slot indices alongside
   sparse architectural `Reg` IDs lets the evaluator, SSA builder, and stack tracker use
   flat arrays instead of maps.
4. **Explicit flag primitives + local pruning.** Instructions lift to exact 1-node flag
   primitives (`CarryAdd`, `OverflowAdd`, `CarryAdc`, `OverflowAdc`, `CarrySub`,
   `OverflowSub`, `CarrySbb`, `OverflowSbb`, `Parity`) so single-instruction CPU tests
   verify every flag bit. Multi-instruction blocks can run the O(N) backward
   `prune_local_dead_flags` sweep before SSA construction.
5. **Host-independent IEEE-754 scalar FP.** Explicit `FpNaNPolicy` (`X86` vs `Arm64`),
   `FpMinMax`, `FpRound`, and `FpCvtMode` ensure `fg_ir::eval` produces hardware-exact
   NaNs, signed-zero ordering, and saturation/indefinite conversions on any host CPU.
   Float-to-integer range checks compare against exact powers of two (`2^31`, `2^32`,
   `2^63`, `2^64`) after rounding.
6. **Total division + explicit traps.** `UDiv`/`SDiv`/`URem`/`SRem` are total
   (`div 0 = 0`, `INT_MIN / -1 = INT_MIN`); traps are emitted explicitly as `Op::Trap`.

## Verification

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (`layers ok: 10 crates, every internal dependency points downward`) |
| `cargo test --workspace --locked` | All other workspace suites passed; `fg-ir` rerun after fixing one assertion passed 3/3 unit + 13/13 integration tests in `fg-ir/tests/ir_core.rs` (including 128-bit `SDiv`/`SRem`, reused `EvalState`, cross-block-safe `IrFunction::prune_local_dead_flags` + non-pure `Load`/`Phi`, depth-safe & read-safe `FormatOptions::human()`, O(1) `slot_table`, and stricter flag/pass/entry-`Phi` verifier checks) |
| `cargo +1.88 check --workspace --locked` | Pass (MSRV 1.88) |

## Next

**M2 step 2 (`feat/m2-lift-x86`)**: x86-64 and x86-32 base integer, flag, control-flow,
string, and SSE/SSE2 scalar FP lifter plus standalone C `ptrace` real-CPU differential
oracle (`tools/lift-oracle/runner_x86_64.c`).
