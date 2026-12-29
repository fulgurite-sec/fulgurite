# M2 step 2: x86-64 / x86-32 LIR lifter and real-CPU differential oracle

Status: **done** (2026-12-29): bit-exact x86-64 and x86-32 instruction lifters in
`fg-arch-x86`, O(1) register metadata lookup, persistent single-child `ptrace`
real-CPU differential harnesses, and a libFuzzer target. Builds on `main` (`1416c1d`,
M2 step 1).

## Goal

Lift x86-64 and x86-32 base integer, flag, shift/rotate, bit-manipulation (including
BMI1, BMI2, ADX), atomic, control-flow, string, 128-bit XMM move/bitwise, SSE/SSE2/VEX
scalar floating-point, and FMA3 scalar instructions into verified LIR with zero new
external dependencies, `#![forbid(unsafe_code)]` in all Rust crates, and no changes to
M1's `Arch::effect`.

## What was added and changed

| File | Details |
|---|---|
| `crates/fg-ir/src/storage.rs` | O(1) `RegisterFile::info_of` using `slot_table` when populated (linear fallback when empty) |
| `crates/fg-ir/tests/ir_core.rs` | Assertions covering `info_of` and `reg_name` through `slot_table` |
| `crates/fg-arch-x86/src/lift.rs` | Flag IDs (`CF`, `PF`, `AF`, `ZF`, `SF`, `DF`, `OF`), compile-time `[u16; 256]` `slot_table`s for `X86_64_REG_FILE` (32 full-width regs) and `X86_32_REG_FILE` (16 regs reusing M1 `Reg` IDs with 32-bit widths and `eax..edi` names), calling conventions (`sysv-amd64`, `win64`, `cdecl`, `stdcall`, `fastcall`), zero-`INFO` hot-path lifter, `lift_bytes_into` single-decoder block helper, and `InstructionInfoFactory`-backed `Op::Intrinsic` fallback |
| `crates/fg-arch-x86/src/lib.rs` | Exports flags/register files/calling conventions, wires `Arch::registers`, `Arch::calling_conventions`, `Arch::lift`, and `X86::lift_bytes_into` (`Arch::effect` untouched) |
| `tools/lift-oracle/runner_x86_64.c` | Persistent single-child `ptrace` oracle (CPUID handshake, `PTRACE_SINGLESTEP`, `user_regs_struct` + `user_fpregs_struct` with `mxcsr = 0x1f80`, `rep` loop stepping, signal capture for `SIGFPE`/`SIGILL`/`SIGTRAP`) |
| `tools/lift-oracle/runner_x86_32.c` | Same wire protocol compiled with `gcc -m32`, using 32-bit `user_regs_struct` and `PTRACE_GETFPXREGS`/`PTRACE_SETFPXREGS` |
| `crates/fg-arch-x86/tests/lift_cpu_oracle.rs` | Zero-`unsafe` Rust differential test suite (8,348 real-CPU x86-64 checks, 16 real-CPU x86-32 checks, fallback guards, strict single-`Op::Intrinsic` fallback check, `X86_16` returns `false`, `lift_bytes_into`, and 4,000 random-byte verifier/eval checks) |
| `fuzz/fuzz_targets/lift.rs`, `fuzz/Cargo.toml` | `lift` libFuzzer target decoding, lifting, verifying, and evaluating arbitrary bytes in `X86_64` and `X86_32` |

## Key decisions and real-CPU findings

1. **Zero-`InstructionInfoFactory` lifting hot path.** Lifted instructions dispatch
   directly on `iced_x86::Mnemonic` with no heap allocations; `InstructionInfoFactory`
   runs only on the `Op::Intrinsic` fallback path.
2. **Compact IR emission.** `SF` emits a single `Extract`, `AF` emits `a ^ b ^ res`
   bit 4, 32-bit GPR writes in 64-bit mode emit one `ZExt`, and `rcl`/`rcr` operate on
   exact `(w + 1)`-bit `Concat(CF, val)` rotates.
3. **Strict fallback guards.** `YMM`/`ZMM`/`XMM16..31`, EVEX mask/rounding/SAE
   decorators, non-128-bit memory operands on `movaps`/`xorps`/etc., far or non-pointer-width
   indirect `jmp`/`call`, 16-bit `leave`/`enter`, and 16-bit or `fs:`/`gs:` string
   operands fall back cleanly to `Op::Intrinsic` with exact defs/uses/memory flags.
4. **Bugs caught by the real-CPU oracle:**
   - `pushfq`/`pushfd`: `pack_flags` used `!0x0DD7` instead of `!0x0CD7`, marking the
     trap flag (`TF`, bit `0x0100`, set by `PTRACE_SINGLESTEP`) as defined `0` instead
     of `Undef`.
   - Intel FMA3 NaN priority: hardware routes internal ports as
     `132 -> (op0, op2, op1)`, `213 -> (op1, op0, op2)`, and `231 -> (op1, op2, op0)`
     (quieted, without flipping the NaN sign bit on `vfnmadd`/`vfnmsub`). Fixed in
     `lift_fma3` after probing silicon directly.
5. **Bugs caught by libFuzzer and post-build audit:**
   - `66 ff d4` (`call sp` in 32-bit mode) emitted a 16-bit indirect call target where
     the verifier requires pointer width (`i32`). Fixed by requiring
     `op_width(instr, 0) == Some(pw)` in `lift_jmp` and `lift_call`, verified by
     replaying the saved crash input and running clean fuzz passes.
   - Partial-IR leaks on fallback (`pop fs`, `mov cr0, rax`, `mov ds, ax`,
     `movd mm0, [rax]`): added pure upfront validation (`valid_ea`,
     `can_access_gpr_op`, `can_access_xmm_op`) so every fallback emits strictly one
     `Op::Intrinsic` node.
   - AVX `vcmpss`/`vcmpsd` predicates `8..=31`: replaced the folded 8-entry table
     with the full 16-entry `imm & 0x0F` table (verified across all 32 predicates on
     real hardware).
   - 32-bit `cmpxchg`/`cmpxchg8b` in 64-bit mode: preserved untouched register upper
     32 bits instead of unconditionally zero-extending both registers.
   - 32-bit `bsf`/`bsr` with `src == 0` in 64-bit mode: marked all 64 bits `Undef`
     since hardware leaves `dst[63:32]` unchanged.
   - `0x67`-prefixed `loop`/`loope`/`loopne` (`Code`-based counter width),
     `NearBranch16` rejection, `0x67`-prefixed 32-bit string ops in 64-bit mode
     (`Op::Intrinsic` fallback), and `FLAG_MASK` typo `0x0DD5 -> 0x0CD5` in both C
     oracle runners.
6. **CI portability for 32-bit oracle:** `x86_64_real_cpu_differential_oracle` always
   hard-fails on Linux x86-64. `x86_32_real_cpu_differential_oracle` skips cleanly only
   if `gcc -m32` fails to compile (absent multilib) and `FG_REQUIRE_M32_ORACLE` is unset;
   once compiled, any spawn or mismatch failure hard-fails.

## Verification

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (`layers ok: 10 crates, every internal dependency points downward`) |
| `cargo test -p fg-arch-x86 --test lift_cpu_oracle --locked -- --nocapture` | 5/5 pass: 8,348 real-CPU x86-64 checks (`features=0xff`: BMI1, BMI2, ADX, AVX, FMA, POPCNT, LZCNT, MOVBE) + 16 real-CPU x86-32 checks in 0.97 s, 0 mismatches |
| `cargo test -p fg-arch-x86 -p fg-ir --locked` | Pass (all unit, integration, and doc tests; preceding full `cargo test --workspace --locked` also passed) |
| `cargo +1.88 check --workspace --all-targets --locked` | Pass (MSRV 1.88) |
| `ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run lift` | 60 s initial clean pass: 140,942 runs (`cov: 10395`, `ft: 43553`), 0 crashes; 20 s post-audit pass: 51,896 runs in 21 s (`cov: 11071`, `ft: 47723`, `rss: 276Mb`), 0 crashes |

## Next

**M2 step 3 (`feat/m2-lift-arm64`)**: AArch64 base integer, `NZCV`, bitfield, branch,
PAC, and IEEE-754 scalar FP lifter plus `tools/lift-oracle/runner_aarch64.c` verified
locally with `aarch64-linux-gnu-gcc` + `qemu-aarch64` and on real ARM64 hardware.
