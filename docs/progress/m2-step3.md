# M2 Step 3: AArch64 LIR lifter and differential oracle

## Summary

Adds a zero-allocation, bitfield-dispatched AArch64 (`A64`) LIR lifter in
`crates/fg-arch-arm64/src/lift.rs`, first-class `Op::FRound` scalar floating-point
rounding in `fg-ir`, a dual-mode C differential oracle (`tools/lift-oracle/runner_aarch64.c`),
AArch64 fuzz coverage in `fuzz/fuzz_targets/lift.rs`, and CI coverage for both
native ARM64 (`ubuntu-24.04-arm`) and x86-32 (`gcc-multilib`).

M1's `Arch::effect`, `Arch::decode`, `Arch::format`, `Arch::mem_addr`, and
`v0.2.0` function-recovery accuracy are untouched. Workspace `Cargo.lock` has no
new external dependencies, and all Rust crates remain `#![forbid(unsafe_code)]`.

## Architecture & Scope

- **`fg-ir`:**
  - Added `Op::FRound(ValId, FpRound, FpNaNPolicy)` with `LirBuilder::fround`,
    verifier checks, deterministic formatter output (`fround.<mode>.<policy>`),
    and pure-Rust IEEE-754 evaluation preserving signed zeros and NaN payloads
    (quieting sNaNs). `Inst` stays `<= 32` bytes.
- **`fg-arch-arm64`:**
  - `ARM64_REG_FILE`: 64 full-width registers (`x0..=x30`, `sp` at `Reg(31)`
    preserving M1 numbering, `v0..=v31` at `W128`), `NZCV` flags
    (`FLAG_N`, `FLAG_Z`, `FLAG_C`, `FLAG_V`), and compile-time `[u16; 64]`
    `slot_table` for O(1) lookups.
  - `ARM64_CONVS`: `aapcs64`, `darwin-arm64` (128-byte red zone), and
    `win64-arm64`.
  - `Arm64::lift_bytes_into`: lifts contiguous A64 code without token formatting
    on the fast path while still validating reserved operand fields on fallback
    encodings via `decode_word`.
  - Exact bitfield dispatch covering:
    - Data processing immediate: `adr`/`adrp`, `add`/`adds`/`sub`/`subs` (SP/ZR,
      `lsl #12`), `and`/`orr`/`eor`/`ands` imm, `movz`/`movn`/`movk`,
      `sbfm`/`bfm`/`ubfm` (general Arm `wmask`/`tmask` formula), `extr`, CSSC
      `smax`/`umax`/`smin`/`umin` imm.
    - Data processing register: shifted/extended/carry ALU (`AddWithCarry` exact
      `C = NOT borrow`), shifted logic, `csel`/`csinc`/`csinv`/`csneg`,
      `ccmp`/`ccmn` (all 16 condition codes), `dp_1src` (`rbit`, `rev`, `rev16`,
      `rev32`, `clz`, `cls`, CSSC `ctz`/`cnt`/`abs`), `dp_2src` (`udiv`/`sdiv`,
      count-masked `lslv`/`lsrv`/`asrv`/`rorv`, CSSC min/max), `dp_3src`
      (`madd`/`msub`/`smaddl`/`smsubl`/`umaddl`/`umsubl`/`smulh`/`umulh`).
    - Branches, hints, exceptions, FlagM, PAC: `b`/`bl`/`b.cond`/`bc.cond`/`cbz`/
      `cbnz`/`tbz`/`tbnz`/`br`/`blr` (reads `Rn` before writing `x30`)/`ret`;
      `nop`/`bti`/hint no-ops; `brk`/`hlt`/`udf` traps; `cfinv`/`setf8`/`setf16`/
      `rmif`; PAC hints & `dp_1src` PAC as exact def/use intrinsics;
      `retaa`/`retab`/`braa*`/`blraa*` as auth intrinsic + exact terminator.
    - Loads/stores & atomics: literal loads, single `ldst_pos`/`ldst_unscaled`/
      `ldst_immpre`/`ldst_immpost`/`ldst_regoff`/`ldst_unpriv` (integer + scalar
      FP `B`/`H`/`S`/`D`/`Q`), pairs (`ldp`/`stp`/`ldpsw`/`ldnp`/`stnp`),
      ordered `ldar*`/`stlr*`/`ldlar*`/`stllr*`/`ldapr*`/`ldapur*`/`stlur*`,
      `ldraa`/`ldrab`, ARMv8.1 LSE atomics (`ldadd*`/`ldclr*`/`ldeor*`/`ldset*`/
      `ldsmax*`/`ldsmin*`/`ldumax*`/`ldumin*`/`swp*`), `cas*` (result written to
      `Rs`), and `casp*`.
    - Scalar IEEE-754 FP (`S`/`D`): `fmov` (reg, imm8, GPR, `v.d[1]` preserving
      low 64 bits), `fabs`, `fneg`, `fsqrt`, `fcvt` (`S<->D`), `frint*`,
      `fadd`/`fsub`/`fmul`/`fdiv`/`fnmul`/`fmin`/`fmax`/`fminnm`/`fmaxnm`,
      `fmadd`/`fmsub`/`fnmadd`/`fnmsub`, `fcmp`/`fccmp` (reg & `#0.0`), `fcsel`,
      `scvtf`/`ucvtf`, saturating `fcvt{n,p,m,z,a}{s,u}`, and fixed-point
      `float2fix` (`#fbits = 1..=32` / `1..=64`).
  - Fallbacks (`CONSTRAINED UNPREDICTABLE`, SVE/SME/AdvSIMD/crypto/`f16`/system/
    exclusives) emit strictly one `Op::Intrinsic` with exact defs/uses/memory
    flags and zero partial-IR leaks.
- **Oracle & CI:**
  - `tools/lift-oracle/runner_aarch64.c`: native `ptrace` (`NT_PRSTATUS` +
    `NT_PRFPREG` + `PTRACE_SINGLESTEP`) on real ARM64 Linux, with automatic
    `sigaction` alternate-stack trampoline fallback when `ptrace` returns `ENOSYS`
    under `qemu-aarch64` (refused when `FG_ARM64_REQUIRE_PTRACE=1`).
  - `.github/workflows/ci.yml`: added `gcc-multilib` + `FG_REQUIRE_M32_ORACLE=1`
    in the existing `check` job, and added a new non-renaming `arm64-lifter` job
    on `ubuntu-24.04-arm`.

## Verification

- `cargo fmt --all -- --check`: pass.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: pass (0 warnings).
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`: pass (0 warnings).
- `cargo run --locked -p xtask -- layers`: `layers ok: 10 crates, every internal dependency points downward`.
- **Real ARM64 silicon (AWS Graviton4 `c8g.large`, Neoverse-V2, `ap-south-1`, Ubuntu 24.04):**
  `FG_ARM64_REQUIRE_PTRACE=1 FG_REQUIRE_ARM64_ORACLE=1 cargo test -p fg-arch-arm64 --test lift_cpu_oracle --locked -- --nocapture`:
  **5,728 checks passed, 0 mismatches** in 1.37 s (`mode=ptrace`,
  `features=0x800000000000003d`: LSE, FlagM, PAuth, LRCPC, LRCPC2; CSSC absent
  on Neoverse-V2 and cleanly skipped). Also passed `fg-arch-arm64` lib/decode/effects
  (20/20) and `fg-ir` (17/17). Instance and all temporary AWS resources terminated
  immediately with zero leftovers.
- **Local QEMU user-mode (`qemu-aarch64 -cpu max,sve=off,sme=off`):**
  `FG_REQUIRE_ARM64_ORACLE=1 cargo test -p fg-arch-arm64 --test lift_cpu_oracle --locked -- --nocapture`:
  **5,936 checks passed, 0 mismatches** in 0.65 s (`mode=trampoline, features=0x3f`:
  LSE, CSSC, FlagM, PAuth, LRCPC, LRCPC2).
- `cargo test --workspace --locked`: pass (preceding full workspace run green; `fg-arch-arm64` + `fg-ir` re-run after audit fixes).
- `cargo +1.88 check --workspace --all-targets --locked`: pass (MSRV 1.88).
- `ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run lift -- -max_total_time=60`:
  **60,045 runs in 61 s**, `cov: 13807`, `ft: 57775`, `rss: 267Mb`, 0 crashes.
- `git diff --stat Cargo.lock`: empty (no new workspace dependencies).

## Post-Build Audit Fixes

- `lift_ldstpair`: whitelisted `STP`/`LDP`/`LDPSW`/`STNP`/`LDNP` so MTE `STGP` and LSUI `STTP`/`LDTP`/`STTNP`/`LDTNP` fall back cleanly to `Op::Intrinsic`.
- `lift_ldapstl_writeback`: fixed width check from `(w >> 31) != 0` to `(w >> 30) == 3` so 32-bit `STLR`/`LDAPR` writeback uses `W32` and `±4`.
- `lift_branch_reg`: `RET Xn` with `rn != 30` now emits `Jump(Indirect(read_zr(rn)))` instead of bare `Ret`.
- `lift_hints`: `PACIASP`/`PACIBSP`/`AUTIASP`/`AUTIBSP` now pass `sp` in intrinsic `args` alongside `x30`.
- `runner_aarch64.c` & `lift_cpu_oracle.rs`: added `FEAT_LRCPC`/`FEAT_LRCPC2` HWCAP detection and test gating; reset `iov_len` before `PTRACE_SETREGSET`.
