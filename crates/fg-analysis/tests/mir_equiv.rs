// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Synthetic and compiled multi-architecture tests for M2 Step 6:
//! `mir.stack_promote`, `mir.flag_fold`, `mir.sccp` (with `.rodata` constant
//! folding), `mir.dce`, non-SSA MIR lowering, `ExplainLog` determinism, and
//! concrete LIR vs MIR equivalence over 200+ inputs per compiled C function.

use fg_analysis::{
    cfg,
    ir_pipeline::{
        IrBinaryContext, IrPipelineOptions, run_ir_pipeline, run_ir_pipeline_with_context,
    },
    lift::{ExecImage, LiftOptions, lift_function_in_image},
    mir::{fold_flags_and_slices, promote_stack_slots, run_dce},
    sccp::{RodataImage, SccpOptions, run_sccp},
    seeds,
    stack::{StackAnalysis, StackSlotInfo, StackVal},
};
use fg_arch_arm64::ARM64;
use fg_arch_x86::{X86_32, X86_64};
use fg_core::{Endian, Va};
use fg_facts::{CfaStatus, FactStore, StackSlotKind};
use fg_ir::{
    AddrSpace, Arch, BlockId, BranchData, CallData, CallTarget, EvalState, EvalStop, EvalVal,
    ExplainLog, FpCmpKind, FpNaNPolicy, IntrinsicData, IrFunction, JumpTarget, Mode, Op, Origin,
    PassId, Reg, Storage, SwitchCase, SwitchData, Tier, TrapKind, VaSpan, Width, eval_function,
    verify_function, verify_ssa,
};
use fg_loader::{LoadOptions, SymbolKind};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

const C_FIXTURE: &str = r#"
#include <stdint.h>
#include <stdlib.h>

__attribute__((noinline))
uint64_t arith_loop(uint64_t n, uint64_t a) {
    uint64_t acc = a;
    uint64_t lim = n & 31u;
    for (uint64_t i = 0; i < lim; i++) {
        acc = (acc * 33u) ^ (i + 7u);
        if ((i & 3u) == 0u) {
            acc += (i << 2);
        }
    }
    return acc;
}

__attribute__((noinline))
uint64_t signed_unsigned_bounds(int64_t a, int64_t b) {
    uint64_t r = 0;
    if (a < b) r |= 1u;
    if (a <= b) r |= 2u;
    if (a > b) r |= 4u;
    if (a >= b) r |= 8u;
    if (a == b) r |= 16u;
    if (a != b) r |= 32u;
    if ((uint64_t)a < (uint64_t)b) r |= 64u;
    if ((uint64_t)a <= (uint64_t)b) r |= 128u;
    if ((uint64_t)a > (uint64_t)b) r |= 256u;
    if ((uint64_t)a >= (uint64_t)b) r |= 512u;
    if (a < 0) r |= 1024u;
    if (a >= 0) r |= 2048u;
    return r;
}

__attribute__((noinline))
uint64_t switch_table(uint64_t x) {
    switch (x & 7u) {
        case 0: return 0x101u;
        case 1: return 0x203u;
        case 2: return 0x407u;
        case 3: return 0x80fu;
        case 4: return 0x101fu;
        case 5: return 0x203fu;
        case 6: return 0x407fu;
        default: return 0x80ffu;
    }
}

__attribute__((noinline))
uint64_t irred_loop(uint64_t a, uint64_t b, uint64_t flag) {
    uint64_t x = a;
    uint64_t steps = b & 15u;
    if (flag & 1u) {
        goto L2;
    }
L1:
    x = x + 3u;
    if (steps == 0u) {
        return x;
    }
    steps--;
L2:
    x = x ^ 0x55u;
    if (steps == 0u) {
        return x;
    }
    steps--;
    if (x & 1u) {
        goto L1;
    }
    return x + steps;
}

__attribute__((noinline))
double fp_math_double(double x, double y) {
    double s = x + y;
    double p = s * 1.5;
    if (p > 10.0) {
        return p - x;
    }
    if (p <= -5.0) {
        return p + 3.25;
    }
    if (x == y) {
        return p * 0.5;
    }
    return p + y;
}

__attribute__((noinline))
float fp_math_float(float x, float y) {
    float s = x + y;
    float p = s * 1.25f;
    if (p >= 4.0f) {
        return p - y;
    }
    if (p < -2.0f) {
        return p + 0.75f;
    }
    return p + x;
}

__attribute__((noinline))
uint64_t escaped_and_local(uint64_t a, uint64_t b, uint64_t *out) {
    uint64_t escaped = a ^ 0x1234u;
    volatile uint64_t *p = &escaped;
    uint64_t local1 = a + b;
    uint64_t local2 = local1 * 3u;
    *p = *p + local1;
    uint64_t res = *p + local2;
    *out = res ^ 0x55aa55aau;
    return res;
}

__attribute__((noinline))
uint64_t const_branch_and_fold(uint64_t x) {
    uint64_t k = 12u + 30u;
    uint64_t y = x;
    if (k == 42u) {
        y = (y ^ k) + (k * 2u);
    } else {
        y = y + 99999u;
    }
    return y;
}

__attribute__((noinline))
uint64_t caller_with_noret(int x) {
    if (x < 0) {
        abort();
    }
    return arith_loop((uint64_t)x, 19u);
}

int main(void) {
    uint64_t out = 0;
    return (int)(arith_loop(4, 1)
        + signed_unsigned_bounds(-5, 7)
        + switch_table(3)
        + irred_loop(1, 3, 0)
        + (uint64_t)fp_math_double(2.0, 5.0)
        + (uint64_t)fp_math_float(1.0f, 2.0f)
        + escaped_and_local(11, 22, &out)
        + const_branch_and_fold(9)
        + caller_with_noret(2)
        + out);
}
"#;

const AARCH64_C_FIXTURE: &str = r#"
typedef unsigned long uint64_t;
typedef long int64_t;
typedef unsigned int uint32_t;

__attribute__((noinline, noreturn))
void abort(void) {
    __builtin_trap();
}

__attribute__((noinline))
uint64_t arith_loop(uint64_t n, uint64_t a) {
    uint64_t acc = a;
    uint64_t lim = n & 31u;
    for (uint64_t i = 0; i < lim; i++) {
        acc = (acc * 33u) ^ (i + 7u);
        if ((i & 3u) == 0u) {
            acc += (i << 2);
        }
    }
    return acc;
}

__attribute__((noinline))
uint64_t signed_unsigned_bounds(int64_t a, int64_t b) {
    uint64_t r = 0;
    if (a < b) r |= 1u;
    if (a <= b) r |= 2u;
    if (a > b) r |= 4u;
    if (a >= b) r |= 8u;
    if (a == b) r |= 16u;
    if (a != b) r |= 32u;
    if ((uint64_t)a < (uint64_t)b) r |= 64u;
    if ((uint64_t)a <= (uint64_t)b) r |= 128u;
    if ((uint64_t)a > (uint64_t)b) r |= 256u;
    if ((uint64_t)a >= (uint64_t)b) r |= 512u;
    if (a < 0) r |= 1024u;
    if (a >= 0) r |= 2048u;
    return r;
}

__attribute__((noinline))
uint64_t switch_table(uint64_t x) {
    switch (x & 7u) {
        case 0: return 0x101u;
        case 1: return 0x203u;
        case 2: return 0x407u;
        case 3: return 0x80fu;
        case 4: return 0x101fu;
        case 5: return 0x203fu;
        case 6: return 0x407fu;
        default: return 0x80ffu;
    }
}

__attribute__((noinline))
uint64_t irred_loop(uint64_t a, uint64_t b, uint64_t flag) {
    uint64_t x = a;
    uint64_t steps = b & 15u;
    if (flag & 1u) {
        goto L2;
    }
L1:
    x = x + 3u;
    if (steps == 0u) {
        return x;
    }
    steps--;
L2:
    x = x ^ 0x55u;
    if (steps == 0u) {
        return x;
    }
    steps--;
    if (x & 1u) {
        goto L1;
    }
    return x + steps;
}

__attribute__((noinline))
double fp_math_double(double x, double y) {
    double s = x + y;
    double p = s * 1.5;
    if (p > 10.0) {
        return p - x;
    }
    if (p <= -5.0) {
        return p + 3.25;
    }
    if (x == y) {
        return p * 0.5;
    }
    return p + y;
}

__attribute__((noinline))
float fp_math_float(float x, float y) {
    float s = x + y;
    float p = s * 1.25f;
    if (p >= 4.0f) {
        return p - y;
    }
    if (p < -2.0f) {
        return p + 0.75f;
    }
    return p + x;
}

__attribute__((noinline))
uint64_t escaped_and_local(uint64_t a, uint64_t b, uint64_t *out) {
    uint64_t escaped = a ^ 0x1234u;
    volatile uint64_t *p = &escaped;
    uint64_t local1 = a + b;
    uint64_t local2 = local1 * 3u;
    *p = *p + local1;
    uint64_t res = *p + local2;
    *out = res ^ 0x55aa55aau;
    return res;
}

__attribute__((noinline))
uint64_t const_branch_and_fold(uint64_t x) {
    uint64_t k = 12u + 30u;
    uint64_t y = x;
    if (k == 42u) {
        y = (y ^ k) + (k * 2u);
    } else {
        y = y + 99999u;
    }
    return y;
}

__attribute__((noinline))
uint64_t caller_with_noret(int x) {
    if (x < 0) {
        abort();
    }
    return arith_loop((uint64_t)x, 19u);
}

int main(void) {
    uint64_t out = 0;
    return (int)(arith_loop(4, 1)
        + signed_unsigned_bounds(-5, 7)
        + switch_table(3)
        + irred_loop(1, 3, 0)
        + (uint64_t)fp_math_double(2.0, 5.0)
        + (uint64_t)fp_math_float(1.0f, 2.0f)
        + escaped_and_local(11, 22, &out)
        + const_branch_and_fold(9)
        + caller_with_noret(2)
        + out);
}

int _start(void) {
    return main();
}
"#;

const C32_FIXTURE: &str = r#"
#include <stdint.h>

__attribute__((noinline))
uint32_t arith_loop32(uint32_t n, uint32_t a) {
    uint32_t acc = a;
    uint32_t lim = n & 31u;
    for (uint32_t i = 0; i < lim; i++) {
        acc = (acc * 33u) ^ (i + 7u);
        if ((i & 3u) == 0u) {
            acc += (i << 2);
        }
    }
    return acc;
}

__attribute__((noinline))
uint32_t signed_unsigned_bounds32(int32_t a, int32_t b) {
    uint32_t r = 0;
    if (a < b) r |= 1u;
    if (a <= b) r |= 2u;
    if (a > b) r |= 4u;
    if (a >= b) r |= 8u;
    if (a == b) r |= 16u;
    if (a != b) r |= 32u;
    if ((uint32_t)a < (uint32_t)b) r |= 64u;
    if ((uint32_t)a <= (uint32_t)b) r |= 128u;
    if ((uint32_t)a > (uint32_t)b) r |= 256u;
    if ((uint32_t)a >= (uint32_t)b) r |= 512u;
    return r;
}

__attribute__((noinline))
uint32_t escaped_and_local32(uint32_t a, uint32_t b, uint32_t *out) {
    uint32_t escaped = a ^ 0x1234u;
    volatile uint32_t *p = &escaped;
    uint32_t local1 = a + b;
    *p = *p + local1;
    uint32_t res = *p + (local1 * 3u);
    *out = res ^ 0x55aau;
    return res;
}

int main(void) {
    uint32_t out = 0;
    return (int)(arith_loop32(5, 3) + signed_unsigned_bounds32(-5, 7) + escaped_and_local32(7, 9, &out) + out);
}
"#;

fn find_reg(arch: &dyn Arch, name: &str) -> Reg {
    arch.registers()
        .regs
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("register {name} not found"))
        .reg
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fg-mir-equiv-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn compile_fixture(compiler: &str, src: &str, args: &[&str], tag: &str) -> Option<Vec<u8>> {
    let dir = temp_dir(tag);
    let c_path = dir.join("fixture.c");
    let out_path = dir.join("fixture.bin");
    std::fs::write(&c_path, src).expect("write fixture.c");
    let status = Command::new(compiler)
        .arg(&c_path)
        .args(args)
        .arg("-o")
        .arg(&out_path)
        .status()
        .ok()?;
    if !status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }
    let bytes = std::fs::read(&out_path).ok();
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

fn compile_aarch64_freestanding(src: &str, tag: &str) -> Option<Vec<u8>> {
    let dir = temp_dir(tag);
    let c_path = dir.join("fixture.c");
    let obj_path = dir.join("fixture.o");
    let out_path = dir.join("fixture.elf");
    std::fs::write(&c_path, src).expect("write aarch64 fixture.c");
    let st = Command::new("clang")
        .args([
            "--target=aarch64-linux-gnu",
            "-O2",
            "-ffreestanding",
            "-fno-stack-protector",
            "-funwind-tables",
            "-c",
        ])
        .arg(&c_path)
        .arg("-o")
        .arg(&obj_path)
        .status()
        .ok()?;
    if !st.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }
    let linkers = ["ld.lld", "lld", "aarch64-linux-gnu-ld"];
    let mut linked = false;
    for ld in linkers {
        if let Ok(s) = Command::new(ld)
            .args(["-e", "_start", "--eh-frame-hdr"])
            .arg(&obj_path)
            .arg("-o")
            .arg(&out_path)
            .status()
            && s.success()
        {
            linked = true;
            break;
        }
    }
    let bytes = if linked {
        std::fs::read(&out_path).ok()
    } else {
        None
    };
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

// ============================================================================
// Synthetic tests
// ============================================================================

#[test]
fn synthetic_flag_fold_x86_and_arm64_including_nan() {
    // 1. x86 ucomisd `ja` (!(uno|lt | uno|eq)) and `jae` (!(uno|lt)) + signed cmp `jl`
    let rf = X86_64.registers();
    let rdi = find_reg(&X86_64, "rdi");
    let rsi = find_reg(&X86_64, "rsi");
    let xmm0 = find_reg(&X86_64, "xmm0");
    let xmm1 = find_reg(&X86_64, "xmm1");
    let rax = find_reg(&X86_64, "rax");

    let mut ir = IrFunction::new(Va(0x1000), Tier::Mir, true, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let orig = |va: u64| Origin {
        insns: VaSpan::One(Va(va)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
    let p_a = ir.arena.push(
        Op::Param {
            index: 0,
            storage: Some(Storage::Reg(rdi)),
        },
        Width::W64,
        orig(0x1000),
    );
    let p_b = ir.arena.push(
        Op::Param {
            index: 1,
            storage: Some(Storage::Reg(rsi)),
        },
        Width::W64,
        orig(0x1000),
    );
    let p_x0 = ir.arena.push(
        Op::Param {
            index: 2,
            storage: Some(Storage::Reg(xmm0)),
        },
        Width::W128,
        orig(0x1000),
    );
    let p_x1 = ir.arena.push(
        Op::Param {
            index: 3,
            storage: Some(Storage::Reg(xmm1)),
        },
        Width::W128,
        orig(0x1000),
    );
    let fx = ir.arena.push(Op::Trunc(p_x0), Width::W64, orig(0x1004));
    let fy = ir.arena.push(Op::Trunc(p_x1), Width::W64, orig(0x1004));
    let diff = ir.arena.push(Op::Sub(p_a, p_b), Width::W64, orig(0x1008));
    let sf = ir
        .arena
        .push(Op::Extract { src: diff, lo: 63 }, Width::W1, orig(0x1008));
    let of = ir
        .arena
        .push(Op::OverflowSub(p_a, p_b), Width::W1, orig(0x1008));
    let slt = ir.arena.push(Op::Xor(sf, of), Width::W1, orig(0x100c));
    let cf = ir
        .arena
        .push(Op::CarrySub(p_a, p_b), Width::W1, orig(0x1008));
    let zero64 = ir.arena.push(Op::Const(0), Width::W64, orig(0x1008));
    let zf = ir.arena.push(Op::Eq(diff, zero64), Width::W1, orig(0x1008));
    let ule = ir.arena.push(Op::Or(cf, zf), Width::W1, orig(0x1010));

    // x86 ucomisd flags: uno, lt, eq -> cf = uno|lt, zf = uno|eq
    let uno = ir.arena.push(
        Op::FCmp(fx, fy, FpCmpKind::Unordered),
        Width::W1,
        orig(0x1014),
    );
    let flt = ir
        .arena
        .push(Op::FCmp(fx, fy, FpCmpKind::Lt), Width::W1, orig(0x1014));
    let feq = ir
        .arena
        .push(Op::FCmp(fx, fy, FpCmpKind::Eq), Width::W1, orig(0x1014));
    let f_cf = ir.arena.push(Op::Or(uno, flt), Width::W1, orig(0x1014));
    let f_zf = ir.arena.push(Op::Or(uno, feq), Width::W1, orig(0x1014));
    let f_jae = ir.arena.push(Op::Not(f_cf), Width::W1, orig(0x1018));
    let f_cfzf = ir.arena.push(Op::Or(f_cf, f_zf), Width::W1, orig(0x101c));
    let f_ja = ir.arena.push(Op::Not(f_cfzf), Width::W1, orig(0x101c));
    // jb (f_cf = uno | lt) MUST stay true on NaN!
    let f_jb = f_cf;

    // Pack all 5 boolean predicates into rax bits 0..4
    let b0 = ir.arena.push(Op::ZExt(slt), Width::W64, orig(0x1020));
    let b1 = ir.arena.push(Op::ZExt(ule), Width::W64, orig(0x1020));
    let c1 = ir.arena.push(Op::Const(1), Width::W64, orig(0x1020));
    let b1s = ir.arena.push(Op::Shl(b1, c1), Width::W64, orig(0x1020));
    let b2 = ir.arena.push(Op::ZExt(f_jae), Width::W64, orig(0x1020));
    let c2 = ir.arena.push(Op::Const(2), Width::W64, orig(0x1020));
    let b2s = ir.arena.push(Op::Shl(b2, c2), Width::W64, orig(0x1020));
    let b3 = ir.arena.push(Op::ZExt(f_ja), Width::W64, orig(0x1020));
    let c3 = ir.arena.push(Op::Const(3), Width::W64, orig(0x1020));
    let b3s = ir.arena.push(Op::Shl(b3, c3), Width::W64, orig(0x1020));
    let b4 = ir.arena.push(Op::ZExt(f_jb), Width::W64, orig(0x1020));
    let c4 = ir.arena.push(Op::Const(4), Width::W64, orig(0x1020));
    let b4s = ir.arena.push(Op::Shl(b4, c4), Width::W64, orig(0x1020));
    let o1 = ir.arena.push(Op::Or(b0, b1s), Width::W64, orig(0x1024));
    let o2 = ir.arena.push(Op::Or(o1, b2s), Width::W64, orig(0x1024));
    let o3 = ir.arena.push(Op::Or(o2, b3s), Width::W64, orig(0x1024));
    let o4 = ir.arena.push(Op::Or(o3, b4s), Width::W64, orig(0x1024));
    let wr = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: o4,
        },
        Width::VOID,
        orig(0x1028),
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, orig(0x102c));
    ir.blocks[bb0.0 as usize].insts = vec![
        p_a, p_b, p_x0, p_x1, fx, fy, diff, sf, of, slt, cf, zero64, zf, ule, uno, flt, feq, f_cf,
        f_zf, f_jae, f_cfzf, f_ja, b0, b1, c1, b1s, b2, c2, b2s, b3, c3, b3s, b4, c4, b4s, o1, o2,
        o3, o4, wr, ret,
    ];
    verify_ssa(&ir).expect("before fold verifies");

    let before = ir.clone();
    let mut log = ExplainLog::enabled();
    let fs = fold_flags_and_slices(&mut ir, rf, &mut log);
    assert!(fs.flags_folded >= 5, "expected >=5 flag folds, got {fs:?}");
    let ds = run_dce(&mut ir, rf, &mut log);
    assert!(ds.insts_removed > 0, "dead flag ops should be swept");
    verify_ssa(&ir).expect("after fold + dce verifies");

    // Verify bit-exact equivalence across signed/unsigned overflow + IEEE-754 NaN/signed-zero corners!
    let int_corners: &[u64] = &[0, 1, u64::MAX, i64::MIN as u64, i64::MAX as u64, 42];
    let fp_corners: &[u64] = &[
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        1.0f64.to_bits(),
        (-1.0f64).to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7FF8_0000_0000_0001, // qNaN
        0x7FF0_0000_0000_0001, // sNaN
    ];
    for &a in int_corners {
        for &b in int_corners {
            for &fx_b in fp_corners {
                for &fy_b in fp_corners {
                    let mut s1 = EvalState::new(rf);
                    let mut s2 = EvalState::new(rf);
                    for s in [&mut s1, &mut s2] {
                        s.set_reg(rf, rdi, EvalVal::defined(Width::W64, u128::from(a)))
                            .unwrap();
                        s.set_reg(rf, rsi, EvalVal::defined(Width::W64, u128::from(b)))
                            .unwrap();
                        s.set_reg(rf, xmm0, EvalVal::defined(Width::W128, u128::from(fx_b)))
                            .unwrap();
                        s.set_reg(rf, xmm1, EvalVal::defined(Width::W128, u128::from(fy_b)))
                            .unwrap();
                    }
                    assert_eq!(eval_function(&before, rf, &mut s1).unwrap(), EvalStop::Ret);
                    assert_eq!(eval_function(&ir, rf, &mut s2).unwrap(), EvalStop::Ret);
                    assert_eq!(
                        s1.get_reg(rf, rax),
                        s2.get_reg(rf, rax),
                        "mismatch on a={a:#x} b={b:#x} fx={fx_b:#x} fy={fy_b:#x}"
                    );
                }
            }
        }
    }

    // 2. AArch64 AddWithCarry SUBS + FCMP (GE, GT, LS)
    let arm_rf = ARM64.registers();
    let x0 = find_reg(&ARM64, "x0");
    let x1 = find_reg(&ARM64, "x1");
    let v0 = find_reg(&ARM64, "v0");
    let v1 = find_reg(&ARM64, "v1");

    let mut arm_ir = IrFunction::new(Va(0x2000), Tier::Mir, true, Width::W64, Endian::Little);
    let apass = arm_ir.arena.intern_pass(PassId::LIFT);
    let aorig = Origin {
        insns: VaSpan::One(Va(0x2000)),
        pass: apass,
        rewrite_of: None,
    };
    let abb0 = arm_ir.push_block(Some(Va(0x2000)), vec![]);
    let a0 = arm_ir.arena.push(
        Op::Param {
            index: 0,
            storage: Some(Storage::Reg(x0)),
        },
        Width::W64,
        aorig,
    );
    let a1 = arm_ir.arena.push(
        Op::Param {
            index: 1,
            storage: Some(Storage::Reg(x1)),
        },
        Width::W64,
        aorig,
    );
    let av0 = arm_ir.arena.push(
        Op::Param {
            index: 2,
            storage: Some(Storage::Reg(v0)),
        },
        Width::W128,
        aorig,
    );
    let av1 = arm_ir.arena.push(
        Op::Param {
            index: 3,
            storage: Some(Storage::Reg(v1)),
        },
        Width::W128,
        aorig,
    );
    let d0 = arm_ir
        .arena
        .push(Op::Extract { src: av0, lo: 0 }, Width::W64, aorig);
    let d1 = arm_ir
        .arena
        .push(Op::Extract { src: av1, lo: 0 }, Width::W64, aorig);
    // ARM64 SUBS: AddWithCarry(a0, ~a1, 1)
    let not_a1 = arm_ir.arena.push(Op::Not(a1), Width::W64, aorig);
    let cin1 = arm_ir.arena.push(Op::Const(1), Width::W1, aorig);
    let sum0 = arm_ir.arena.push(Op::Add(a0, not_a1), Width::W64, aorig);
    let cin64 = arm_ir.arena.push(Op::ZExt(cin1), Width::W64, aorig);
    let res = arm_ir.arena.push(Op::Add(sum0, cin64), Width::W64, aorig);
    let n_flag = arm_ir
        .arena
        .push(Op::Extract { src: res, lo: 63 }, Width::W1, aorig);
    let v_flag = arm_ir
        .arena
        .push(Op::OverflowAdc(a0, not_a1, cin1), Width::W1, aorig);
    let c_flag = arm_ir
        .arena
        .push(Op::CarryAdc(a0, not_a1, cin1), Width::W1, aorig);
    let z64 = arm_ir.arena.push(Op::Const(0), Width::W64, aorig);
    let z_flag = arm_ir.arena.push(Op::Eq(res, z64), Width::W1, aorig);
    let nz = arm_ir.arena.push(Op::Not(z_flag), Width::W1, aorig);
    let ge = arm_ir.arena.push(Op::Eq(n_flag, v_flag), Width::W1, aorig);
    let gt = arm_ir.arena.push(Op::And(nz, ge), Width::W1, aorig);
    let hi = arm_ir.arena.push(Op::And(c_flag, nz), Width::W1, aorig);

    // ARM64 FCMP: N=lt, Z=eq, C=!lt, V=uno -> GT = !Z & (N == V)
    let flt = arm_ir
        .arena
        .push(Op::FCmp(d0, d1, FpCmpKind::Lt), Width::W1, aorig);
    let feq = arm_ir
        .arena
        .push(Op::FCmp(d0, d1, FpCmpKind::Eq), Width::W1, aorig);
    let funo = arm_ir
        .arena
        .push(Op::FCmp(d0, d1, FpCmpKind::Unordered), Width::W1, aorig);
    let fnz = arm_ir.arena.push(Op::Not(feq), Width::W1, aorig);
    let fge = arm_ir.arena.push(Op::Eq(flt, funo), Width::W1, aorig);
    let fgt = arm_ir.arena.push(Op::And(fnz, fge), Width::W1, aorig);

    let g1 = arm_ir.arena.push(Op::ZExt(gt), Width::W64, aorig);
    let g2 = arm_ir.arena.push(Op::ZExt(hi), Width::W64, aorig);
    let s1 = arm_ir.arena.push(Op::Const(1), Width::W64, aorig);
    let g2s = arm_ir.arena.push(Op::Shl(g2, s1), Width::W64, aorig);
    let g3 = arm_ir.arena.push(Op::ZExt(fgt), Width::W64, aorig);
    let s2 = arm_ir.arena.push(Op::Const(2), Width::W64, aorig);
    let g3s = arm_ir.arena.push(Op::Shl(g3, s2), Width::W64, aorig);
    let p1 = arm_ir.arena.push(Op::Or(g1, g2s), Width::W64, aorig);
    let p2 = arm_ir.arena.push(Op::Or(p1, g3s), Width::W64, aorig);
    let awr = arm_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(x0),
            val: p2,
        },
        Width::VOID,
        aorig,
    );
    let aret = arm_ir.arena.push(Op::Ret, Width::VOID, aorig);
    arm_ir.blocks[abb0.0 as usize].insts = vec![
        a0, a1, av0, av1, d0, d1, not_a1, cin1, sum0, cin64, res, n_flag, v_flag, c_flag, z64,
        z_flag, nz, ge, gt, hi, flt, feq, funo, fnz, fge, fgt, g1, g2, s1, g2s, g3, s2, g3s, p1,
        p2, awr, aret,
    ];
    verify_ssa(&arm_ir).expect("arm64 before fold verifies");
    let arm_before = arm_ir.clone();
    let mut alog = ExplainLog::enabled();
    let afs = fold_flags_and_slices(&mut arm_ir, arm_rf, &mut alog);
    assert!(afs.flags_folded >= 6, "expected ARM64 folds, got {afs:?}");
    run_dce(&mut arm_ir, arm_rf, &mut alog);
    verify_ssa(&arm_ir).expect("arm64 after fold+dce verifies");

    for &a in int_corners {
        for &b in int_corners {
            for &fx_b in fp_corners {
                for &fy_b in fp_corners {
                    let mut st1 = EvalState::new(arm_rf);
                    let mut st2 = EvalState::new(arm_rf);
                    for s in [&mut st1, &mut st2] {
                        s.set_reg(arm_rf, x0, EvalVal::defined(Width::W64, u128::from(a)))
                            .unwrap();
                        s.set_reg(arm_rf, x1, EvalVal::defined(Width::W64, u128::from(b)))
                            .unwrap();
                        s.set_reg(arm_rf, v0, EvalVal::defined(Width::W128, u128::from(fx_b)))
                            .unwrap();
                        s.set_reg(arm_rf, v1, EvalVal::defined(Width::W128, u128::from(fy_b)))
                            .unwrap();
                    }
                    assert_eq!(
                        eval_function(&arm_before, arm_rf, &mut st1).unwrap(),
                        EvalStop::Ret
                    );
                    assert_eq!(
                        eval_function(&arm_ir, arm_rf, &mut st2).unwrap(),
                        EvalStop::Ret
                    );
                    assert_eq!(st1.get_reg(arm_rf, x0), st2.get_reg(arm_rf, x0));
                }
            }
        }
    }
}

#[test]
fn synthetic_sse_slice_unwrap_and_rodata_sccp_reloc_guard() {
    let rf = X86_64.registers();
    let xmm0 = find_reg(&X86_64, "xmm0");
    let rax = find_reg(&X86_64, "rax");

    // Build a synthetic read-only segment with two f32 values:
    // 0x4000: 1.5f (clean, no reloc -> MUST fold)
    // 0x4008: 2.5f (overlapped by relocation at 0x4008 -> MUST NOT fold)
    let mut ro_bytes = Vec::new();
    ro_bytes.extend_from_slice(&1.5f32.to_le_bytes());
    ro_bytes.extend_from_slice(&[0u8; 4]);
    ro_bytes.extend_from_slice(&2.5f32.to_le_bytes());
    ro_bytes.extend_from_slice(&[0u8; 4]);

    let rodata = RodataImage::from_parts(vec![(0x4000, &ro_bytes)], vec![0x4008]);
    assert_eq!(
        rodata.read_const(0x4000, Width::W32, Endian::Little),
        Some(u128::from(1.5f32.to_bits()))
    );
    assert_eq!(
        rodata.read_const(0x4008, Width::W32, Endian::Little),
        None,
        "relocated rodata address must not fold"
    );

    // Build IR: xmm0_merged = Concat(Extract(param_xmm0, 32, i96), Const(2.5f))
    // low = Trunc.i32(xmm0_merged); ro = Load(0x4000); sum = FAdd(low, ro);
    // reloc_ld = Load(0x4008);
    let mut ir = IrFunction::new(Va(0x1000), Tier::Mir, true, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x1000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
    let px = ir.arena.push(
        Op::Param {
            index: 0,
            storage: Some(Storage::Reg(xmm0)),
        },
        Width::W128,
        orig,
    );
    let hi96 = ir.arena.push(
        Op::Extract { src: px, lo: 32 },
        Width::new(96).unwrap(),
        orig,
    );
    let c25 = ir
        .arena
        .push(Op::Const(u64::from(2.5f32.to_bits())), Width::W32, orig);
    let merged = ir.arena.push(Op::Concat(hi96, c25), Width::W128, orig);
    let low = ir.arena.push(Op::Trunc(merged), Width::W32, orig);
    let addr_ro = ir.arena.push(Op::Const(0x4000), Width::W64, orig);
    let ld_ro = ir.arena.push(
        Op::Load {
            addr: addr_ro,
            space: AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::W32,
        orig,
    );
    let fsum = ir
        .arena
        .push(Op::FAdd(low, ld_ro, FpNaNPolicy::X86), Width::W32, orig);
    let fsum64 = ir.arena.push(Op::ZExt(fsum), Width::W64, orig);
    let addr_rel = ir.arena.push(Op::Const(0x4008), Width::W64, orig);
    let ld_rel = ir.arena.push(
        Op::Load {
            addr: addr_rel,
            space: AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::W32,
        orig,
    );
    let wr = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: fsum64,
        },
        Width::VOID,
        orig,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, orig);
    ir.blocks[bb0.0 as usize].insts = vec![
        px, hi96, c25, merged, low, addr_ro, ld_ro, fsum, fsum64, addr_rel, ld_rel, wr, ret,
    ];
    verify_ssa(&ir).unwrap();

    let mut log = ExplainLog::enabled();
    let fs = fold_flags_and_slices(&mut ir, rf, &mut log);
    assert!(fs.slices_folded >= 1, "expected Concat->Trunc unwrap");
    let ss = run_sccp(
        &mut ir,
        rf,
        Some(&rodata),
        &SccpOptions::default(),
        &mut log,
    );
    assert_eq!(ss.rodata_loads_folded, 1, "only non-relocated load folds");
    assert!(ss.consts_folded >= 2, "expected FAdd + ZExt to fold");
    run_dce(&mut ir, rf, &mut log);
    verify_ssa(&ir).unwrap();

    // Check that rax is written with constant 4.0f (2.5f + 1.5f)
    let mut st = EvalState::new(rf);
    st.mem
        .write_bytes(AddrSpace::Ram, 0x4000, &ro_bytes)
        .unwrap();
    assert_eq!(eval_function(&ir, rf, &mut st).unwrap(), EvalStop::Ret);
    assert_eq!(
        st.get_reg(rf, rax).unwrap().as_u64(),
        Some(u64::from(4.0f32.to_bits()))
    );
}

#[test]
fn synthetic_sccp_branch_switch_pruning_and_multi_phi() {
    let rf = X86_64.registers();
    let rdi = find_reg(&X86_64, "rdi");
    let rax = find_reg(&X86_64, "rax");

    // bb0: constant branch (true) -> bb1 (bb2 unreachable)
    // bb1: constant switch (0x2000) -> bb3 (bb4 unreachable)
    // bb3 (preds: bb1, bb2, bb4): two Phis!
    //   phi_const = phi(10, 99, 88) -> folds to Const(10) and MUST move after remaining phis!
    //   phi_param = phi(rdi, 1, 2)  -> simplifies to rdi after dead-edge pruning!
    let mut ir = IrFunction::new(Va(0x1000), Tier::Mir, true, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x1000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
    let bb1 = ir.push_block(Some(Va(0x1010)), vec![bb0]);
    let bb2 = ir.push_block(Some(Va(0x1020)), vec![bb0]);
    let bb3 = ir.push_block(Some(Va(0x2000)), vec![bb1, bb2, BlockId(4)]);
    let bb4 = ir.push_block(Some(Va(0x2010)), vec![bb1]);

    let p_rdi = ir.arena.push(
        Op::Param {
            index: 0,
            storage: Some(Storage::Reg(rdi)),
        },
        Width::W64,
        orig,
    );
    let c_true = ir.arena.push(Op::Const(1), Width::W1, orig);
    let c10 = ir.arena.push(Op::Const(10), Width::W64, orig);
    let c99 = ir.arena.push(Op::Const(99), Width::W64, orig);
    let c88 = ir.arena.push(Op::Const(88), Width::W64, orig);
    let c1 = ir.arena.push(Op::Const(1), Width::W64, orig);
    let c2 = ir.arena.push(Op::Const(2), Width::W64, orig);
    let br_id = ir.arena.push_branch(BranchData {
        cond: c_true,
        taken: JumpTarget::Block(bb1),
        fallthrough: JumpTarget::Block(bb2),
    });
    let br = ir.arena.push(Op::Branch(br_id), Width::VOID, orig);
    ir.blocks[bb0.0 as usize].insts = vec![p_rdi, c_true, c10, c99, c88, c1, c2, br];

    let sw_tgt = ir.arena.push(Op::Const(0x2000), Width::W64, orig);
    let cases = ir.arena.push_switch_cases(&[
        SwitchCase {
            va: Va(0x2000),
            block: bb3,
        },
        SwitchCase {
            va: Va(0x2010),
            block: bb4,
        },
    ]);
    let sw_id = ir.arena.push_switch(SwitchData {
        target: sw_tgt,
        cases,
    });
    let sw = ir.arena.push(Op::Switch(sw_id), Width::VOID, orig);
    ir.blocks[bb1.0 as usize].insts = vec![sw_tgt, sw];

    let j2 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, orig);
    ir.blocks[bb2.0 as usize].insts = vec![j2];

    let j4 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, orig);
    ir.blocks[bb4.0 as usize].insts = vec![j4];

    let phi1_args = ir.arena.push_args(&[c10, c99, c88]);
    let phi1 = ir.arena.push(Op::Phi(phi1_args), Width::W64, orig);
    let phi2_args = ir.arena.push_args(&[p_rdi, c1, c2]);
    let phi2 = ir.arena.push(Op::Phi(phi2_args), Width::W64, orig);
    let sum = ir.arena.push(Op::Add(phi1, phi2), Width::W64, orig);
    let wr = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: sum,
        },
        Width::VOID,
        orig,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, orig);
    ir.blocks[bb3.0 as usize].insts = vec![phi1, phi2, sum, wr, ret];
    verify_ssa(&ir).expect("pre-sccp verifies");

    let before = ir.clone();
    let mut log = ExplainLog::enabled();
    let ss = run_sccp(&mut ir, rf, None, &SccpOptions::default(), &mut log);
    assert_eq!(ss.branches_folded, 1);
    assert_eq!(ss.switches_folded, 1);
    assert_eq!(ss.blocks_pruned, 2);
    assert_eq!(ir.blocks.len(), 3);
    verify_ssa(&ir).expect("post-sccp verifies strictly");
    run_dce(&mut ir, rf, &mut log);
    verify_ssa(&ir).expect("post-dce verifies strictly");

    for x in [0u64, 5, 42, u64::MAX] {
        let mut s1 = EvalState::new(rf);
        let mut s2 = EvalState::new(rf);
        s1.set_reg(rf, rdi, EvalVal::defined(Width::W64, u128::from(x)))
            .unwrap();
        s2.set_reg(rf, rdi, EvalVal::defined(Width::W64, u128::from(x)))
            .unwrap();
        assert_eq!(eval_function(&before, rf, &mut s1).unwrap(), EvalStop::Ret);
        assert_eq!(eval_function(&ir, rf, &mut s2).unwrap(), EvalStop::Ret);
        assert_eq!(s1.get_reg(rf, rax), s2.get_reg(rf, rax));
    }
}

#[test]
fn synthetic_stack_promote_guards_and_dce_preservation() {
    let rf = X86_64.registers();
    let rsp = rf.sp.unwrap();
    let rdi = find_reg(&X86_64, "rdi");
    let rax = find_reg(&X86_64, "rax");

    // Helper: build an SSA IR with a Store([rsp - 16], rdi), a Call, and a Load([rsp - 16])
    // or without a post-call Load (outgoing stack arg!)
    let build_call_ir =
        |load_after_call: bool, conv_name: &'static str| -> (IrFunction, StackAnalysis) {
            let mut ir = IrFunction::new(Va(0x1000), Tier::Mir, true, Width::W64, Endian::Little);
            let pass = ir.arena.intern_pass(PassId::LIFT);
            let orig = Origin {
                insns: VaSpan::One(Va(0x1000)),
                pass,
                rewrite_of: None,
            };
            let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
            let p_sp = ir.arena.push(
                Op::Param {
                    index: 0,
                    storage: Some(Storage::Reg(rsp)),
                },
                Width::W64,
                orig,
            );
            let p_rdi = ir.arena.push(
                Op::Param {
                    index: 1,
                    storage: Some(Storage::Reg(rdi)),
                },
                Width::W64,
                orig,
            );
            let c_m16 = ir.arena.push(Op::Const((-16i64) as u64), Width::W64, orig);
            let addr = ir.arena.push(Op::Add(p_sp, c_m16), Width::W64, orig);
            let st = ir.arena.push(
                Op::Store {
                    addr,
                    val: p_rdi,
                    space: AddrSpace::Ram,
                    endian: Endian::Little,
                },
                Width::VOID,
                orig,
            );
            let c_m24 = ir.arena.push(Op::Const((-24i64) as u64), Width::W64, orig);
            let call_sp = ir.arena.push(Op::Add(p_sp, c_m24), Width::W64, orig);
            let cid = ir.arena.push_call(CallData {
                target: CallTarget::Direct(Va(0x3000)),
                args: fg_ir::ArgRange::EMPTY,
                arg_storages: fg_ir::StorageRange::EMPTY,
                rets: fg_ir::ArgRange::EMPTY,
                ret_storages: fg_ir::StorageRange::EMPTY,
                sp_val: Some(call_sp),
                conv: Some(conv_name),
            });
            let call = ir.arena.push(Op::Call(cid), Width::VOID, orig);
            // Dead return read to verify DCE trims unused CallData::rets
            let dead_ret = ir.arena.push(Op::Read(Storage::Reg(rax)), Width::W64, orig);
            let rets_r = ir.arena.push_args(&[dead_ret]);
            let ret_stors = ir.arena.push_storages(&[Storage::Reg(rax)]);
            ir.arena.call_mut(cid).unwrap().rets = rets_r;
            ir.arena.call_mut(cid).unwrap().ret_storages = ret_stors;

            // Side-effecting intrinsic that DCE MUST preserve
            let intr_id = ir.arena.push_intrinsic(IntrinsicData {
                name: "cpuid".into(),
                args: fg_ir::ArgRange::EMPTY,
                defs: fg_ir::StorageRange::EMPTY,
                uses: fg_ir::StorageRange::EMPTY,
                reads_mem: false,
                writes_mem: false,
                may_trap: true,
            });
            let intr = ir.arena.push(Op::Intrinsic(intr_id), Width::VOID, orig);

            let mut insts = vec![
                p_sp, p_rdi, c_m16, addr, st, c_m24, call_sp, call, dead_ret, intr,
            ];
            let out_val = if load_after_call {
                let ld = ir.arena.push(
                    Op::Load {
                        addr,
                        space: AddrSpace::Ram,
                        endian: Endian::Little,
                    },
                    Width::W64,
                    orig,
                );
                insts.push(ld);
                ld
            } else {
                // Earlier load BEFORE call, so read_count == 1, yet store before call is NOT live after call!
                let ld_before = ir.arena.push(
                    Op::Load {
                        addr,
                        space: AddrSpace::Ram,
                        endian: Endian::Little,
                    },
                    Width::W64,
                    orig,
                );
                let st2 = ir.arena.push(
                    Op::Store {
                        addr,
                        val: ld_before,
                        space: AddrSpace::Ram,
                        endian: Endian::Little,
                    },
                    Width::VOID,
                    orig,
                );
                // Insert before call_sp
                let call_pos = insts.iter().position(|&v| v == c_m24).unwrap();
                insts.insert(call_pos, ld_before);
                insts.insert(call_pos + 1, st2);
                p_rdi
            };
            let wr = ir.arena.push(
                Op::Write {
                    dst: Storage::Reg(rax),
                    val: out_val,
                },
                Width::VOID,
                orig,
            );
            let ret = ir.arena.push(Op::Ret, Width::VOID, orig);
            insts.push(wr);
            insts.push(ret);
            ir.blocks[bb0.0 as usize].insts = insts;
            verify_ssa(&ir).unwrap();

            let stack = StackAnalysis {
                entry: Va(0x1000),
                frame_size: 24,
                min_sp_delta: -24,
                uses_fp: false,
                has_dynamic_alloc: false,
                has_realignment: false,
                balanced: true,
                cfa_status: CfaStatus::Verified,
                cfa_points_checked: 1,
                cfa_skipped_dynamic: 0,
                block_entry_sp: vec![StackVal::SpPlus(0)],
                block_exit_sp: vec![StackVal::SpPlus(0)],
                slots: vec![StackSlotInfo {
                    offset: -16,
                    size: 8,
                    kind: StackSlotKind::Local,
                    saved_reg: None,
                    escaped: false,
                    overlapping: false,
                    aligned_base: None,
                    read_count: 1,
                    write_count: if load_after_call { 1 } else { 2 },
                    first_va: Some(Va(0x1000)),
                }],
                diagnostics: vec![],
                unwind_span: None,
            };
            (ir, stack)
        };

    // Case 1: Genuine spilled local live across SysV call -> PROMOTED!
    let (mut ir_live, stack_live) = build_call_ir(true, "sysv-amd64");
    let mut log = ExplainLog::enabled();
    let ps1 = promote_stack_slots(&mut ir_live, rf, &stack_live, &mut log);
    assert_eq!(
        ps1.slots_promoted, 1,
        "live spilled local across SysV call promotes"
    );
    verify_ssa(&ir_live).unwrap();

    // Verify DCE preserves Call + side-effecting Intrinsic, and trims dead CallData::rets!
    run_dce(&mut ir_live, rf, &mut log);
    verify_ssa(&ir_live).unwrap();
    let mut found_call = false;
    let mut found_intr = false;
    for &vid in &ir_live.blocks[0].insts {
        match ir_live.arena.inst(vid).unwrap().op {
            Op::Call(cid) => {
                found_call = true;
                assert!(
                    ir_live.arena.call(cid).unwrap().rets.is_empty(),
                    "dead post-call return read should be trimmed from CallData::rets"
                );
            }
            Op::Intrinsic(_) => found_intr = true,
            _ => {}
        }
    }
    assert!(found_call && found_intr);

    // Case 2: Store reaching Call without live-out Load (outgoing stack arg!) -> NOT PROMOTED!
    let (mut ir_out, stack_out) = build_call_ir(false, "sysv-amd64");
    let ps2 = promote_stack_slots(&mut ir_out, rf, &stack_out, &mut ExplainLog::disabled());
    assert_eq!(ps2.slots_promoted, 0, "outgoing stack arg must NOT promote");

    // Case 3: Go ABI0 call with load after call at offset >= call_sp -> NOT PROMOTED!
    let (mut ir_go, stack_go) = build_call_ir(true, "go-abi0");
    let ps3 = promote_stack_slots(&mut ir_go, rf, &stack_go, &mut ExplainLog::disabled());
    assert_eq!(
        ps3.slots_promoted, 0,
        "Go stack-return slot must NOT promote"
    );

    // Case 4: CFA mismatch blocks promotion!
    let (mut ir_cfa, mut stack_cfa) = build_call_ir(true, "sysv-amd64");
    stack_cfa.cfa_status = CfaStatus::Mismatch;
    let ps4 = promote_stack_slots(&mut ir_cfa, rf, &stack_cfa, &mut ExplainLog::disabled());
    assert_eq!(ps4.slots_promoted, 0, "CFA mismatch must block promotion");

    // Case 5: Dynamic alloca blocks promotion!
    let (mut ir_dyn, mut stack_dyn) = build_call_ir(true, "sysv-amd64");
    stack_dyn.has_dynamic_alloc = true;
    let ps5 = promote_stack_slots(&mut ir_dyn, rf, &stack_dyn, &mut ExplainLog::disabled());
    assert_eq!(ps5.slots_promoted, 0, "dynamic alloca must block promotion");

    // Case 6: Trap terminator preserved by DCE
    let mut ir_trap = IrFunction::new(Va(0x1000), Tier::Mir, true, Width::W64, Endian::Little);
    let pass = ir_trap.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x1000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir_trap.push_block(Some(Va(0x1000)), vec![]);
    let dead_c = ir_trap.arena.push(Op::Const(123), Width::W64, orig);
    let trap = ir_trap
        .arena
        .push(Op::Trap(TrapKind::Illegal), Width::VOID, orig);
    ir_trap.blocks[bb0.0 as usize].insts = vec![dead_c, trap];
    let ds = run_dce(&mut ir_trap, rf, &mut ExplainLog::disabled());
    assert_eq!(ds.insts_removed, 1);
    assert_eq!(ir_trap.blocks[0].insts.len(), 1);
    assert!(matches!(
        ir_trap.arena.inst(ir_trap.blocks[0].insts[0]).unwrap().op,
        Op::Trap(TrapKind::Illegal)
    ));
}

// ============================================================================
// Compiled multi-architecture differential equivalence tests (200+ inputs/fn)
// ============================================================================

#[derive(Clone, Copy)]
enum TargetAbi {
    SysvX64,
    Win64,
    X86_32Cdecl,
    Aapcs64,
}

#[derive(Clone, Copy)]
enum FuncSig {
    Int2,
    Int3,
    Int2OutPtr,
    FpDouble2,
    FpFloat2,
}

#[allow(clippy::too_many_arguments)]
fn check_compiled_target(
    label: &str,
    bytes: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    target_abi: TargetAbi,
    funcs: &[(&str, FuncSig)],
    structural_only: &[&str],
    expect_slots_promoted: bool,
    test_non_ssa_mir: bool,
) {
    let bin = fg_loader::load(bytes, &LoadOptions::default())
        .unwrap_or_else(|e| panic!("{label}: load failed: {e}"));
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).unwrap();
    let recovered = cfg::recover(&bin, bytes, arch, mode, &mut store).unwrap();

    let mut sym_map: BTreeMap<&str, Va> = BTreeMap::new();
    for sym in &bin.symbols {
        if sym.kind == SymbolKind::Function && sym.va.0 != 0 && !sym.name.is_empty() {
            let trimmed = sym.name.trim_start_matches('_');
            sym_map.entry(sym.name.as_str()).or_insert(sym.va);
            sym_map.entry(trimmed).or_insert(sym.va);
        }
    }

    let rf = arch.registers();
    let sp = rf.sp.expect("arch has sp");
    let ctx = IrBinaryContext::new(&bin, bytes, arch);
    let exec_img = ExecImage::new(&bin, bytes);

    // Pre-populate a base PagedMemory once per binary so each of the 216 inputs
    // per function clones a ready-made memory map instead of copying segments
    // byte-by-byte inside the inner loop.
    let mut base_mem = fg_ir::PagedMemory::new();
    base_mem.unmapped_zero = true;
    for s in &bin.segments {
        if s.file_size > 0
            && let Some(start) = usize::try_from(s.file_offset.0).ok()
            && let Some(len) = usize::try_from(s.file_size.min(s.mem_size)).ok()
            && let Some(end) = start.checked_add(len)
            && let Some(slice) = bytes.get(start..end)
        {
            let _ = base_mem.write_bytes(AddrSpace::Ram, s.va.0, slice);
        }
    }

    let stack_base: u64 = match target_abi {
        TargetAbi::X86_32Cdecl => 0x0FFF_0000,
        _ => 0x0000_7FFF_0000_0000,
    };
    let out_buf_va: u64 = match target_abi {
        TargetAbi::X86_32Cdecl => 0x2000_0000,
        _ => 0x0000_2000_0000_0000,
    };
    let stack_lo = stack_base - 0x10000;
    let stack_hi = stack_base + 0x100;
    let ret_addr: u64 = 0xDEAD_BEEF;

    let opts_quiet = IrPipelineOptions {
        tier: Tier::Mir,
        ssa: true,
        fold_rodata_loads: true,
        promote_stack_slots: true,
        max_opt_rounds: 2,
        explain: false,
    };
    let opts_explain = IrPipelineOptions {
        explain: true,
        ..opts_quiet
    };

    let mut total_slots = 0usize;
    let mut total_folds = 0usize;
    let mut total_dce = 0usize;
    let mut total_raw_insts = 0usize;
    let mut total_mir_insts = 0usize;

    // 1. Structural + determinism verification on call-containing functions.
    for &fname in structural_only {
        let &va = sym_map
            .get(fname)
            .unwrap_or_else(|| panic!("{label}: symbol {fname} not found"));
        let func = recovered
            .functions
            .get(&va)
            .unwrap_or_else(|| panic!("{label}: function {fname}@{va} not recovered"));
        let res_q = run_ir_pipeline_with_context(
            &ctx,
            &bin,
            bytes,
            arch,
            mode,
            va,
            func,
            &opts_quiet,
            None,
            &[],
        );
        let res_e = run_ir_pipeline_with_context(
            &ctx,
            &bin,
            bytes,
            arch,
            mode,
            va,
            func,
            &opts_explain,
            None,
            &[],
        );
        assert_eq!(
            res_q.ir, res_e.ir,
            "{label} {fname}: ExplainLog determinism"
        );
        assert!(res_q.explain.entries().is_empty());
        verify_ssa(&res_q.ir).unwrap_or_else(|e| panic!("{label} {fname}: verify_ssa: {e:?}"));
    }

    // 2. Concrete differential equivalence on 216 inputs per function!
    let int_corners: &[(u64, u64, u64)] = &[
        (0, 0, 0),
        (1, 0, 1),
        (0, 1, 0),
        (u64::MAX, 0, 1),
        (0, u64::MAX, 0),
        (u64::MAX, u64::MAX, 1),
        (i64::MIN as u64, i64::MAX as u64, 0),
        (i64::MAX as u64, i64::MIN as u64, 1),
        (i64::MIN as u64, i64::MIN as u64, 0),
        (i32::MIN as u32 as u64, i32::MAX as u32 as u64, 1),
        (7, 3, 0),
        (15, 19, 1),
        (31, 42, 0),
        (100, 100, 1),
        (0xFFFF_FFFF, 1, 0),
        (0x8000_0000, 0x7FFF_FFFF, 1),
    ];
    let f64_corners: &[u64] = &[
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        1.0f64.to_bits(),
        (-1.0f64).to_bits(),
        10.0f64.to_bits(),
        (-5.0f64).to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7FF8_0000_0000_0001, // qNaN
        0x7FF0_0000_0000_0001, // sNaN
        1u64,                  // subnormal
    ];
    let f32_corners: &[u32] = &[
        0.0f32.to_bits(),
        (-0.0f32).to_bits(),
        1.0f32.to_bits(),
        (-1.0f32).to_bits(),
        4.0f32.to_bits(),
        (-2.0f32).to_bits(),
        f32::INFINITY.to_bits(),
        f32::NEG_INFINITY.to_bits(),
        0x7FC0_0001, // qNaN
        0x7F80_0001, // sNaN
        1u32,        // subnormal
    ];

    for &(fname, sig) in funcs {
        let &va = sym_map
            .get(fname)
            .unwrap_or_else(|| panic!("{label}: symbol {fname} not found"));
        let func = recovered
            .functions
            .get(&va)
            .unwrap_or_else(|| panic!("{label}: function {fname}@{va} not recovered"));

        let (raw_lir, _) =
            lift_function_in_image(&exec_img, arch, mode, va, func, &LiftOptions::raw());
        let res_q = run_ir_pipeline_with_context(
            &ctx,
            &bin,
            bytes,
            arch,
            mode,
            va,
            func,
            &opts_quiet,
            None,
            &[],
        );
        let res_e = run_ir_pipeline_with_context(
            &ctx,
            &bin,
            bytes,
            arch,
            mode,
            va,
            func,
            &opts_explain,
            None,
            &[],
        );

        // Bit-identical determinism with/without ExplainLog.
        assert_eq!(
            res_q.ir, res_e.ir,
            "{label} {fname}: MIR differs between ExplainLog disabled vs enabled"
        );
        assert!(res_q.explain.entries().is_empty());
        assert!(
            !res_e.explain.entries().is_empty(),
            "{label} {fname}: expected non-empty ExplainLog"
        );
        assert_eq!(res_q.ir.tier, Tier::Mir);
        assert!(res_q.ir.is_ssa);
        verify_ssa(&res_q.ir).unwrap_or_else(|e| panic!("{label} {fname}: verify_ssa: {e:?}"));

        total_slots += res_q.mir_stats.slots_promoted;
        total_folds += res_q.mir_stats.flags_folded
            + res_q.mir_stats.slices_folded
            + res_q.mir_stats.arith_folded;
        total_dce += res_q.mir_stats.dce_removed;
        total_raw_insts += raw_lir
            .as_ir()
            .blocks
            .iter()
            .map(|b| b.insts.len())
            .sum::<usize>();
        total_mir_insts += res_q.ir.blocks.iter().map(|b| b.insts.len()).sum::<usize>();

        let conv = res_q.stack_abi.as_ref().expect("stack_abi").conv.conv;

        // Build 216 inputs: 16 corners + 200 SplitMix64 PRNG tuples.
        let mut seed: u64 = 0xCAFE_BABE_1234_5678 ^ va.0;
        let mut cases: Vec<(u64, u64, u64)> = Vec::with_capacity(216);
        match sig {
            FuncSig::FpDouble2 => {
                for i in 0..16 {
                    cases.push((
                        f64_corners[i % f64_corners.len()],
                        f64_corners[(i * 3 + 1) % f64_corners.len()],
                        0,
                    ));
                }
                for _ in 0..200 {
                    let a = ((splitmix64(&mut seed) as i64 % 1000) as f64) * 0.125;
                    let b = ((splitmix64(&mut seed) as i64 % 1000) as f64) * 0.125;
                    cases.push((a.to_bits(), b.to_bits(), 0));
                }
            }
            FuncSig::FpFloat2 => {
                for i in 0..16 {
                    cases.push((
                        u64::from(f32_corners[i % f32_corners.len()]),
                        u64::from(f32_corners[(i * 3 + 1) % f32_corners.len()]),
                        0,
                    ));
                }
                for _ in 0..200 {
                    let a = ((splitmix64(&mut seed) as i64 % 1000) as f32) * 0.125;
                    let b = ((splitmix64(&mut seed) as i64 % 1000) as f32) * 0.125;
                    cases.push((u64::from(a.to_bits()), u64::from(b.to_bits()), 0));
                }
            }
            _ => {
                cases.extend_from_slice(int_corners);
                for _ in 0..200 {
                    cases.push((
                        splitmix64(&mut seed),
                        splitmix64(&mut seed),
                        splitmix64(&mut seed),
                    ));
                }
            }
        }

        let make_state = |a: u64, b: u64, c: u64| -> EvalState {
            let mut st = EvalState::new(rf);
            st.mem = base_mem.clone();
            st.step_limit = 500_000;
            // Zero output buffer
            let _ = st.mem.write_bytes(AddrSpace::Ram, out_buf_va, &[0u8; 16]);
            st.set_reg(
                rf,
                sp,
                EvalVal::defined(rf.ptr_width, u128::from(stack_base)),
            )
            .unwrap();

            let arg2 = match sig {
                FuncSig::Int2OutPtr => out_buf_va,
                _ => c,
            };

            match target_abi {
                TargetAbi::SysvX64 => {
                    st.set_reg(
                        rf,
                        find_reg(arch, "rdi"),
                        EvalVal::defined(Width::W64, u128::from(a)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "rsi"),
                        EvalVal::defined(Width::W64, u128::from(b)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "rdx"),
                        EvalVal::defined(Width::W64, u128::from(arg2)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "xmm0"),
                        EvalVal::defined(Width::W128, u128::from(a)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "xmm1"),
                        EvalVal::defined(Width::W128, u128::from(b)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "rbp"),
                        EvalVal::defined(Width::W64, u128::from(stack_base + 0x80)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "rbx"),
                        EvalVal::defined(Width::W64, 0x1111_2222_3333_4444),
                    )
                    .unwrap();
                    st.mem
                        .store(
                            AddrSpace::Ram,
                            stack_base,
                            EvalVal::defined(Width::W64, u128::from(ret_addr)),
                            Endian::Little,
                        )
                        .unwrap();
                }
                TargetAbi::Win64 => {
                    st.set_reg(
                        rf,
                        find_reg(arch, "rcx"),
                        EvalVal::defined(Width::W64, u128::from(a)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "rdx"),
                        EvalVal::defined(Width::W64, u128::from(b)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "r8"),
                        EvalVal::defined(Width::W64, u128::from(arg2)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "xmm0"),
                        EvalVal::defined(Width::W128, u128::from(a)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "xmm1"),
                        EvalVal::defined(Width::W128, u128::from(b)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "rbp"),
                        EvalVal::defined(Width::W64, u128::from(stack_base + 0x80)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "rbx"),
                        EvalVal::defined(Width::W64, 0x1111_2222_3333_4444),
                    )
                    .unwrap();
                    st.mem
                        .store(
                            AddrSpace::Ram,
                            stack_base,
                            EvalVal::defined(Width::W64, u128::from(ret_addr)),
                            Endian::Little,
                        )
                        .unwrap();
                }
                TargetAbi::X86_32Cdecl => {
                    st.set_reg(
                        rf,
                        find_reg(arch, "ebp"),
                        EvalVal::defined(Width::W32, u128::from((stack_base + 0x80) as u32)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "ebx"),
                        EvalVal::defined(Width::W32, 0x1122_3344),
                    )
                    .unwrap();
                    st.mem
                        .store(
                            AddrSpace::Ram,
                            stack_base,
                            EvalVal::defined(Width::W32, u128::from(ret_addr as u32)),
                            Endian::Little,
                        )
                        .unwrap();
                    st.mem
                        .store(
                            AddrSpace::Ram,
                            stack_base + 4,
                            EvalVal::defined(Width::W32, u128::from(a as u32)),
                            Endian::Little,
                        )
                        .unwrap();
                    st.mem
                        .store(
                            AddrSpace::Ram,
                            stack_base + 8,
                            EvalVal::defined(Width::W32, u128::from(b as u32)),
                            Endian::Little,
                        )
                        .unwrap();
                    st.mem
                        .store(
                            AddrSpace::Ram,
                            stack_base + 12,
                            EvalVal::defined(Width::W32, u128::from(arg2 as u32)),
                            Endian::Little,
                        )
                        .unwrap();
                }
                TargetAbi::Aapcs64 => {
                    st.set_reg(
                        rf,
                        find_reg(arch, "x0"),
                        EvalVal::defined(Width::W64, u128::from(a)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "x1"),
                        EvalVal::defined(Width::W64, u128::from(b)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "x2"),
                        EvalVal::defined(Width::W64, u128::from(arg2)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "v0"),
                        EvalVal::defined(Width::W128, u128::from(a)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "v1"),
                        EvalVal::defined(Width::W128, u128::from(b)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "x29"),
                        EvalVal::defined(Width::W64, u128::from(stack_base + 0x80)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "x30"),
                        EvalVal::defined(Width::W64, u128::from(ret_addr)),
                    )
                    .unwrap();
                    st.set_reg(
                        rf,
                        find_reg(arch, "x19"),
                        EvalVal::defined(Width::W64, 0x1111_2222_3333_4444),
                    )
                    .unwrap();
                }
            }
            st
        };

        for (idx, &(a, b, c)) in cases.iter().enumerate() {
            let mut s_raw = make_state(a, b, c);
            let mut s_mir = make_state(a, b, c);
            let stop_raw = eval_function(raw_lir.as_ir(), rf, &mut s_raw).unwrap_or_else(|e| {
                panic!("{label} {fname} raw eval failed on case #{idx} ({a:#x},{b:#x},{c:#x}): {e}")
            });
            let stop_mir = eval_function(&res_q.ir, rf, &mut s_mir).unwrap_or_else(|e| {
                panic!("{label} {fname} mir eval failed on case #{idx} ({a:#x},{b:#x},{c:#x}): {e}")
            });
            assert_eq!(stop_raw, EvalStop::Ret, "{label} {fname} raw stop #{idx}");
            assert_eq!(stop_mir, EvalStop::Ret, "{label} {fname} mir stop #{idx}");

            // Check return register(s).
            match sig {
                FuncSig::FpDouble2 | FuncSig::FpFloat2 => {
                    let fp_ret = conv.fp_ret[0];
                    let v_raw = s_raw.get_reg(rf, fp_ret).unwrap();
                    let v_mir = s_mir.get_reg(rf, fp_ret).unwrap();
                    let mask = if matches!(sig, FuncSig::FpDouble2) {
                        Width::W64.mask_u128()
                    } else {
                        Width::W32.mask_u128()
                    };
                    assert_eq!(
                        v_raw.bits & mask,
                        v_mir.bits & mask,
                        "{label} {fname} fp ret mismatch #{idx} ({a:#x},{b:#x}): raw={v_raw:?} mir={v_mir:?}"
                    );
                }
                _ => {
                    let int_ret = conv.int_ret[0];
                    let v_raw = s_raw.get_reg(rf, int_ret).unwrap();
                    let v_mir = s_mir.get_reg(rf, int_ret).unwrap();
                    assert!(
                        v_raw.matches_defined_bits(v_mir.bits) && (v_mir.undef & !v_raw.undef) == 0,
                        "{label} {fname} int ret mismatch #{idx} ({a:#x},{b:#x},{c:#x}): raw={v_raw:?} mir={v_mir:?}"
                    );
                }
            }

            // Check final sp and all callee-saved registers.
            assert_eq!(
                s_raw.get_reg(rf, sp),
                s_mir.get_reg(rf, sp),
                "{label} {fname} sp mismatch #{idx}"
            );
            for &cs in conv.callee_saved {
                let v_raw = s_raw.get_reg(rf, cs).unwrap();
                let v_mir = s_mir.get_reg(rf, cs).unwrap();
                assert!(
                    v_raw.matches_defined_bits(v_mir.bits) && (v_mir.undef & !v_raw.undef) == 0,
                    "{label} {fname} callee-saved reg {:?} mismatch #{idx}: raw={v_raw:?} mir={v_mir:?}",
                    rf.reg_name(cs)
                );
            }
            for &(cs, keep_bits) in conv.callee_saved_low {
                let v_raw = s_raw.get_reg(rf, cs).unwrap();
                let v_mir = s_mir.get_reg(rf, cs).unwrap();
                let low_mask = Width::new(keep_bits).unwrap().mask_u128();
                assert_eq!(
                    v_raw.bits & low_mask,
                    v_mir.bits & low_mask,
                    "{label} {fname} callee-saved-low reg {:?} mismatch #{idx}",
                    rf.reg_name(cs)
                );
            }

            // Check non-stack memory writes match bit-for-bit.
            let non_stack = |st: &EvalState| -> Vec<(AddrSpace, u64, u8, u8)> {
                st.mem
                    .dump_bytes()
                    .into_iter()
                    .filter(|&(space, addr, _, _)| {
                        !(space == AddrSpace::Ram && addr >= stack_lo && addr < stack_hi)
                    })
                    .collect()
            };
            assert_eq!(
                non_stack(&s_raw),
                non_stack(&s_mir),
                "{label} {fname} non-stack memory mismatch #{idx}"
            );
        }

        // Optionally test non-SSA MIR (`--tier mir --no-ssa`) equivalence too!
        if test_non_ssa_mir && !matches!(sig, FuncSig::FpDouble2 | FuncSig::FpFloat2) {
            let non_ssa_opts = IrPipelineOptions {
                tier: Tier::Mir,
                ssa: false,
                ..opts_explain
            };
            let res_ns = run_ir_pipeline_with_context(
                &ctx,
                &bin,
                bytes,
                arch,
                mode,
                va,
                func,
                &non_ssa_opts,
                None,
                &[],
            );
            assert_eq!(res_ns.ir.tier, Tier::Mir);
            assert!(!res_ns.ir.is_ssa);
            verify_function(&res_ns.ir)
                .unwrap_or_else(|e| panic!("{label} {fname}: non-SSA MIR verify_function: {e:?}"));
            for &(a, b, c) in cases.iter().take(24) {
                let mut s_raw = make_state(a, b, c);
                let mut s_ns = make_state(a, b, c);
                assert_eq!(
                    eval_function(raw_lir.as_ir(), rf, &mut s_raw).unwrap(),
                    EvalStop::Ret
                );
                assert_eq!(
                    eval_function(&res_ns.ir, rf, &mut s_ns).unwrap(),
                    EvalStop::Ret
                );
                assert_eq!(
                    s_raw.get_reg(rf, conv.int_ret[0]),
                    s_ns.get_reg(rf, conv.int_ret[0]),
                    "{label} {fname}: non-SSA MIR return mismatch"
                );
                assert_eq!(
                    s_raw.get_reg(rf, sp),
                    s_ns.get_reg(rf, sp),
                    "{label} {fname}: non-SSA MIR sp mismatch"
                );
            }
        }
    }

    assert!(
        total_folds > 0 && total_dce > 0,
        "{label}: expected non-trivial folding ({total_folds}) and DCE ({total_dce})"
    );
    assert!(
        total_mir_insts < total_raw_insts,
        "{label}: expected MIR ({total_mir_insts}) < raw LIR ({total_raw_insts})"
    );
    if expect_slots_promoted {
        assert!(
            total_slots > 0,
            "{label}: expected promoted stack slots on -O0 build"
        );
    }
    println!(
        "mir_equiv[{label}]: funcs={} inputs/fn=216 raw_insts={total_raw_insts} mir_insts={total_mir_insts} slots={total_slots} folds={total_folds} dce={total_dce}",
        funcs.len()
    );
}

#[test]
fn compiled_x86_64_o0_and_o2_mir_equiv() {
    let funcs: &[(&str, FuncSig)] = &[
        ("arith_loop", FuncSig::Int2),
        ("signed_unsigned_bounds", FuncSig::Int2),
        ("switch_table", FuncSig::Int2),
        ("irred_loop", FuncSig::Int3),
        ("fp_math_double", FuncSig::FpDouble2),
        ("fp_math_float", FuncSig::FpFloat2),
        ("escaped_and_local", FuncSig::Int2OutPtr),
        ("const_branch_and_fold", FuncSig::Int2),
    ];
    let bytes_o0 = compile_fixture("gcc", C_FIXTURE, &["-O0", "-fno-stack-protector"], "x64-o0")
        .expect("gcc -O0 available");
    check_compiled_target(
        "x86_64-O0",
        &bytes_o0,
        &X86_64,
        Mode::X86_64,
        TargetAbi::SysvX64,
        funcs,
        &["caller_with_noret"],
        true,
        true,
    );

    let bytes_o2 = compile_fixture("gcc", C_FIXTURE, &["-O2", "-fno-stack-protector"], "x64-o2")
        .expect("gcc -O2 available");
    check_compiled_target(
        "x86_64-O2",
        &bytes_o2,
        &X86_64,
        Mode::X86_64,
        TargetAbi::SysvX64,
        funcs,
        &["caller_with_noret"],
        false,
        false,
    );
}

#[test]
fn compiled_x86_32_o2_mir_equiv() {
    let Some(bytes) = compile_fixture(
        "gcc",
        C32_FIXTURE,
        &["-m32", "-O2", "-fno-stack-protector"],
        "x86-32-o2",
    ) else {
        eprintln!("skipping x86_32-O2 test: gcc -m32 not available");
        return;
    };
    let funcs: &[(&str, FuncSig)] = &[
        ("arith_loop32", FuncSig::Int2),
        ("signed_unsigned_bounds32", FuncSig::Int2),
        ("escaped_and_local32", FuncSig::Int2OutPtr),
    ];
    check_compiled_target(
        "x86_32-O2",
        &bytes,
        &X86_32,
        Mode::X86_32,
        TargetAbi::X86_32Cdecl,
        funcs,
        &[],
        false,
        false,
    );
}

#[test]
fn compiled_aarch64_o2_mir_equiv() {
    let Some(bytes) = compile_aarch64_freestanding(AARCH64_C_FIXTURE, "aarch64-o2") else {
        eprintln!("skipping aarch64-O2 test: clang/lld aarch64 cross-toolchain not available");
        return;
    };
    let funcs: &[(&str, FuncSig)] = &[
        ("arith_loop", FuncSig::Int2),
        ("signed_unsigned_bounds", FuncSig::Int2),
        ("switch_table", FuncSig::Int2),
        ("irred_loop", FuncSig::Int3),
        ("fp_math_double", FuncSig::FpDouble2),
        ("fp_math_float", FuncSig::FpFloat2),
        ("escaped_and_local", FuncSig::Int2OutPtr),
        ("const_branch_and_fold", FuncSig::Int2),
    ];
    check_compiled_target(
        "aarch64-O2",
        &bytes,
        &ARM64,
        Mode::Native,
        TargetAbi::Aapcs64,
        funcs,
        &["caller_with_noret"],
        false,
        false,
    );
}

#[test]
fn compiled_pe64_o0_and_o2_mir_equiv() {
    let funcs: &[(&str, FuncSig)] = &[
        ("arith_loop", FuncSig::Int2),
        ("signed_unsigned_bounds", FuncSig::Int2),
        ("switch_table", FuncSig::Int2),
        ("irred_loop", FuncSig::Int3),
        ("fp_math_double", FuncSig::FpDouble2),
        ("fp_math_float", FuncSig::FpFloat2),
        ("escaped_and_local", FuncSig::Int2OutPtr),
        ("const_branch_and_fold", FuncSig::Int2),
    ];
    let Some(bytes_o0) = compile_fixture(
        "x86_64-w64-mingw32-gcc",
        C_FIXTURE,
        &["-O0", "-fno-stack-protector"],
        "pe64-o0",
    ) else {
        eprintln!("skipping pe64 tests: x86_64-w64-mingw32-gcc not available");
        return;
    };
    check_compiled_target(
        "pe64-O0",
        &bytes_o0,
        &X86_64,
        Mode::X86_64,
        TargetAbi::Win64,
        funcs,
        &["caller_with_noret"],
        true,
        false,
    );

    let bytes_o2 = compile_fixture(
        "x86_64-w64-mingw32-gcc",
        C_FIXTURE,
        &["-O2", "-fno-stack-protector"],
        "pe64-o2",
    )
    .expect("mingw64 -O2");
    check_compiled_target(
        "pe64-O2",
        &bytes_o2,
        &X86_64,
        Mode::X86_64,
        TargetAbi::Win64,
        funcs,
        &["caller_with_noret"],
        false,
        false,
    );
}

#[test]
fn run_ir_pipeline_one_shot_smoke() {
    let bytes = compile_fixture("gcc", C_FIXTURE, &["-O0", "-fno-stack-protector"], "smoke")
        .expect("gcc available");
    let bin = fg_loader::load(&bytes, &LoadOptions::default()).unwrap();
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).unwrap();
    let recovered = cfg::recover(&bin, &bytes, &X86_64, Mode::X86_64, &mut store).unwrap();
    let va = bin
        .symbols
        .iter()
        .find(|s| s.kind == SymbolKind::Function && s.name == "const_branch_and_fold")
        .unwrap()
        .va;
    let func = &recovered.functions[&va];
    let res = run_ir_pipeline(
        &bin,
        &bytes,
        &X86_64,
        Mode::X86_64,
        va,
        func,
        &IrPipelineOptions::default(),
        Some(&mut store),
        &[],
    );
    let mir = res.into_mir().expect("Tier::Mir result");
    mir.verify().expect("MirFunction verifies");
}

#[test]
fn synthetic_pure_intrinsic_barrier_preserved_by_dce() {
    let rf = X86_64.registers();
    let rdi = find_reg(&X86_64, "rdi");
    let rax = find_reg(&X86_64, "rax");

    let mut ir = IrFunction::new(Va(0x1000), Tier::Mir, true, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x1000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
    let p_rdi = ir.arena.push(
        Op::Param {
            index: 0,
            storage: Some(Storage::Reg(rdi)),
        },
        Width::W64,
        orig,
    );
    let wr_in = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rdi),
            val: p_rdi,
        },
        Width::VOID,
        orig,
    );
    let uses = ir.arena.push_storages(&[Storage::Reg(rdi)]);
    let defs = ir.arena.push_storages(&[Storage::Reg(rdi)]);
    let intr_id = ir.arena.push_intrinsic(IntrinsicData {
        name: "simd_pure".into(),
        args: fg_ir::ArgRange::EMPTY,
        defs,
        uses,
        reads_mem: false,
        writes_mem: false,
        may_trap: false,
    });
    let intr = ir.arena.push(Op::Intrinsic(intr_id), Width::VOID, orig);
    let rd_out = ir.arena.push(Op::Read(Storage::Reg(rdi)), Width::W64, orig);
    let wr_ret = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: rd_out,
        },
        Width::VOID,
        orig,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, orig);
    ir.blocks[bb0.0 as usize].insts = vec![p_rdi, wr_in, intr, rd_out, wr_ret, ret];
    verify_ssa(&ir).expect("pre-dce verifies");

    let mut log = ExplainLog::enabled();
    let ds = run_dce(&mut ir, rf, &mut log);
    assert_eq!(ds.insts_removed, 0);
    verify_ssa(&ir).expect("post-dce must keep pure intrinsic barrier and its writes valid");
}
