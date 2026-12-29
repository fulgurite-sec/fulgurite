// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the M2 LIR/MIR core, verifier, formatter, and evaluator.

use fg_core::{Endian, Va};
use fg_ir::{
    AddrSpace, EvalError, EvalState, EvalStop, EvalVal, ExplainEntry, ExplainLog, FlagId, FlagInfo,
    FormatOptions, FpCmpKind, FpCvtMode, FpMinMax, FpNaNPolicy, FpRound, Inst, IrFunction,
    JumpTarget, LirBuilder, LirFunction, MirFunction, NO_SLOT, Op, Origin, PagedMemory, PassId,
    PassIdx, Reg, RegClass, RegInfo, RegisterFile, Storage, Tier, TrapKind, VaSpan, Width,
    eval_function, eval_lifted_insn, format_function, format_lifted_insn, verify_function,
};

const RAX: Reg = Reg(0);
const RBX: Reg = Reg(1);
const RCX: Reg = Reg(2);
const RDI: Reg = Reg(3);
const CF: FlagId = FlagId(0);
const ZF: FlagId = FlagId(1);
const SF: FlagId = FlagId(2);
const OF: FlagId = FlagId(3);

static TEST_REGS: &[RegInfo] = &[
    RegInfo {
        reg: RAX,
        slot: 0,
        name: "rax",
        bits: 64,
        class: RegClass::Gpr,
    },
    RegInfo {
        reg: RBX,
        slot: 1,
        name: "rbx",
        bits: 64,
        class: RegClass::Gpr,
    },
    RegInfo {
        reg: RCX,
        slot: 2,
        name: "rcx",
        bits: 64,
        class: RegClass::Gpr,
    },
    RegInfo {
        reg: RDI,
        slot: 3,
        name: "rdi",
        bits: 64,
        class: RegClass::Gpr,
    },
];

static TEST_FLAGS: &[FlagInfo] = &[
    FlagInfo { id: CF, name: "CF" },
    FlagInfo { id: ZF, name: "ZF" },
    FlagInfo { id: SF, name: "SF" },
    FlagInfo { id: OF, name: "OF" },
];

static TEST_RF: RegisterFile = RegisterFile {
    regs: TEST_REGS,
    slot_table: &[],
    flags: TEST_FLAGS,
    sp: None,
    fp: None,
    ptr_width: Width::W64,
    endian: Endian::Little,
    call_pushes_ret_addr: false,
};

fn eval_single_builder(b: LirBuilder) -> (EvalState, EvalStop) {
    let lifted = b.finish();
    lifted.verify().expect("lifted IR must verify");
    let mut state = EvalState::new(&TEST_RF);
    let stop = eval_lifted_insn(&lifted, &TEST_RF, &mut state).expect("eval succeeded");
    (state, stop)
}

#[test]
fn layout_sizes_and_width_edges() {
    assert!(
        std::mem::size_of::<Inst>() <= 32,
        "Inst grew to {} bytes",
        std::mem::size_of::<Inst>()
    );
    assert!(
        std::mem::size_of::<Origin>() <= 32,
        "Origin grew to {} bytes",
        std::mem::size_of::<Origin>()
    );

    assert_eq!(Width::new(0), None);
    assert_eq!(Width::new(1), Some(Width::W1));
    assert_eq!(Width::new(128), Some(Width::W128));
    assert_eq!(Width::new(129), None);
    assert_eq!(Width::VOID.mask_u128(), 0);
    assert_eq!(Width::VOID.sign_bit_u128(), 0);
    assert_eq!(Width::W1.mask_u128(), 1);
    assert_eq!(Width::W1.sign_bit_u128(), 1);
    assert_eq!(Width::W8.mask_u128(), 0xFF);
    assert_eq!(Width::W64.mask_u128(), u64::MAX as u128);
    assert_eq!(Width::W128.mask_u128(), u128::MAX);
    assert_eq!(Width::W128.sign_bit_u128(), 1u128 << 127);
    assert_eq!(Width::W1.bytes(), None);
    assert_eq!(Width::W8.bytes(), Some(1));
    assert_eq!(Width::W128.bytes(), Some(16));
}

#[test]
fn integer_arith_carry_overflow_mulh_and_total_div() {
    let mut b = LirBuilder::new(Va(0x1000), Width::W64, Endian::Little);
    let max64 = b.const_u64(Width::W64, u64::MAX);
    let one64 = b.const_u64(Width::W64, 1);
    let zero64 = b.const_u64(Width::W64, 0);
    let min_i64 = b.const_u64(Width::W64, i64::MIN as u64);
    let max_i64 = b.const_u64(Width::W64, i64::MAX as u64);
    let neg_one = max64;

    let c_add = b.carry_add(max64, one64);
    let o_add = b.overflow_add(max_i64, one64);
    let c_adc = b.carry_adc(max64, zero64, c_add);
    let o_adc = b.overflow_adc(max_i64, zero64, c_add);
    let c_sub = b.carry_sub(zero64, one64);
    let o_sub = b.overflow_sub(min_i64, one64);
    let c_sbb = b.carry_sbb(zero64, zero64, c_sub);
    let o_sbb = b.overflow_sbb(min_i64, zero64, c_sub);

    let c_03 = b.const_u64(Width::W64, 0x03);
    let c_07 = b.const_u64(Width::W64, 0x07);
    let p_even = b.parity(c_03);
    let p_odd = b.parity(c_07);

    let umulh64 = b.umulh(max64, max64);
    let smulh64 = b.smulh(min_i64, neg_one);

    // 128-bit mulh
    let a128 = b.const_u128(Width::W128, u128::MAX);
    let two128 = b.const_u128(Width::W128, 2);
    let umulh128 = b.umulh(a128, two128);
    let smin128 = b.const_u128(Width::W128, i128::MIN as u128);
    let sneg128 = b.const_u128(Width::W128, -1i128 as u128);
    let smulh128 = b.smulh(smin128, sneg128);

    // Total division & remainder
    let udiv0 = b.udiv(max64, zero64);
    let urem0 = b.urem(max64, zero64);
    let sdiv0 = b.sdiv(min_i64, zero64);
    let srem0 = b.srem(min_i64, zero64);
    let sdiv_ov = b.sdiv(min_i64, neg_one);
    let srem_ov = b.srem(min_i64, neg_one);

    let (state, stop) = eval_single_builder(b);
    assert_eq!(stop, EvalStop::Fallthrough);
    assert_eq!(state.vals[c_add.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[o_add.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[c_adc.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[o_adc.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[c_sub.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[o_sub.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[c_sbb.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[o_sbb.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[p_even.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[p_odd.0 as usize], EvalVal::from_bool(false));
    assert_eq!(state.vals[umulh64.0 as usize].as_u64(), Some(u64::MAX - 1));
    assert_eq!(state.vals[smulh64.0 as usize].as_u64(), Some(0));
    assert_eq!(state.vals[umulh128.0 as usize].bits, 1);
    assert_eq!(state.vals[smulh128.0 as usize].bits, 0);
    assert_eq!(state.vals[udiv0.0 as usize].as_u64(), Some(0));
    assert_eq!(state.vals[urem0.0 as usize].as_u64(), Some(0));
    assert_eq!(state.vals[sdiv0.0 as usize].as_u64(), Some(0));
    assert_eq!(state.vals[srem0.0 as usize].as_u64(), Some(0));
    assert_eq!(
        state.vals[sdiv_ov.0 as usize].as_u64(),
        Some(i64::MIN as u64)
    );
    assert_eq!(state.vals[srem_ov.0 as usize].as_u64(), Some(0));
}

#[test]
fn shifts_rotates_bitops_and_slicing() {
    let mut b = LirBuilder::new(Va(0x1100), Width::W64, Endian::Little);
    let val = b.const_u64(Width::W32, 0x8123_4567);
    let s4 = b.const_u64(Width::W32, 4);
    let s40 = b.const_u64(Width::W32, 40);

    let shl_ov = b.shl(val, s40);
    let lshr_ov = b.lshr(val, s40);
    let ashr_ov = b.ashr(val, s40);
    let rol4 = b.rol(val, s4);
    let ror4 = b.ror(val, s4);
    let pop = b.popcount(val);
    let z32 = b.const_u64(Width::W32, 0);
    let clz0 = b.clz(z32);
    let ctz0 = b.ctz(z32);
    let bit20 = b.const_u64(Width::W32, 0x0010_0000);
    let clz_v = b.clz(bit20);
    let ctz_v = b.ctz(bit20);
    let b8 = b.const_u64(Width::W8, 0b1011_0000);
    let brev = b.bit_reverse(b8);
    let bswap = b.byte_swap(val);
    let ext = b.extract(val, 8, Width::W16);
    let hi16 = b.const_u64(Width::W16, 0xABCD);
    let lo16 = b.const_u64(Width::W16, 0x1234);
    let cat = b.concat(hi16, lo16);
    let s8_neg = b.const_u64(Width::W8, 0x80);
    let sext = b.sext(s8_neg, Width::W32);
    let zext = b.zext(s8_neg, Width::W32);
    let tr = b.trunc(val, Width::W8);

    let (state, _) = eval_single_builder(b);
    assert_eq!(state.vals[shl_ov.0 as usize].as_u64(), Some(0));
    assert_eq!(state.vals[lshr_ov.0 as usize].as_u64(), Some(0));
    assert_eq!(
        state.vals[ashr_ov.0 as usize].as_u64(),
        Some(u32::MAX as u64)
    );
    assert_eq!(
        state.vals[rol4.0 as usize].as_u64(),
        Some(0x8123_4567u32.rotate_left(4) as u64)
    );
    assert_eq!(
        state.vals[ror4.0 as usize].as_u64(),
        Some(0x8123_4567u32.rotate_right(4) as u64)
    );
    assert_eq!(
        state.vals[pop.0 as usize].as_u64(),
        Some(0x8123_4567u32.count_ones() as u64)
    );
    assert_eq!(state.vals[clz0.0 as usize].as_u64(), Some(32));
    assert_eq!(state.vals[ctz0.0 as usize].as_u64(), Some(32));
    assert_eq!(state.vals[clz_v.0 as usize].as_u64(), Some(11));
    assert_eq!(state.vals[ctz_v.0 as usize].as_u64(), Some(20));
    assert_eq!(state.vals[brev.0 as usize].as_u64(), Some(0b0000_1101));
    assert_eq!(state.vals[bswap.0 as usize].as_u64(), Some(0x6745_2381));
    assert_eq!(state.vals[ext.0 as usize].as_u64(), Some(0x2345));
    assert_eq!(state.vals[cat.0 as usize].as_u64(), Some(0xABCD_1234));
    assert_eq!(state.vals[sext.0 as usize].as_u64(), Some(0xFFFF_FF80));
    assert_eq!(state.vals[zext.0 as usize].as_u64(), Some(0x80));
    assert_eq!(state.vals[tr.0 as usize].as_u64(), Some(0x67));
}

#[test]
fn undefined_bit_propagation_is_precise() {
    let mut b = LirBuilder::new(Va(0x1200), Width::W64, Endian::Little);
    let u8v = b.undef(Width::W8);
    let zero = b.const_u64(Width::W8, 0);
    let ones = b.const_u64(Width::W8, 0xFF);

    let and_zero = b.and(u8v, zero);
    let or_ones = b.or(u8v, ones);

    // Partial undef in bit 4: bits 0..4 stay exact after add.
    let partial = b.read_reg(RAX, Width::W16);
    let k = b.const_u64(Width::W16, 0x0003);
    let added = b.add(partial, k);
    let low_nibble = b.extract(added, 0, Width::W4_CUSTOM);

    // SExt of undefined sign bit taints upper bits, preserves lower defined bits.
    let s8 = b.trunc(partial, Width::W8);
    let s16 = b.sext(s8, Width::W16);

    // Select on defined condition ignores undef in untaken arm.
    let c_true = b.const_bool(true);
    let chosen = b.select(c_true, ones, u8v);

    // AShr of negative value with undef sign bit fills upper bits with undef.
    let sh2 = b.const_u64(Width::W8, 2);
    let ashr_u = b.ashr(s8, sh2);

    let lifted = b.finish();
    lifted.verify().expect("valid");
    let mut state = EvalState::new(&TEST_RF);
    state
        .set_reg(
            &TEST_RF,
            RAX,
            EvalVal::with_undef(Width::W16, 0x0002, 0x0090),
        )
        .unwrap();
    eval_lifted_insn(&lifted, &TEST_RF, &mut state).unwrap();

    assert_eq!(
        state.vals[and_zero.0 as usize],
        EvalVal::defined(Width::W8, 0)
    );
    assert_eq!(
        state.vals[or_ones.0 as usize],
        EvalVal::defined(Width::W8, 0xFF)
    );
    assert_eq!(state.vals[added.0 as usize].bits & 0xF, 0x5);
    assert_eq!(state.vals[added.0 as usize].undef, 0xFFF0);
    assert_eq!(
        state.vals[low_nibble.0 as usize],
        EvalVal::defined(Width::W4_CUSTOM, 0x5)
    );
    assert_eq!(state.vals[s16.0 as usize].undef, 0xFF90);
    assert_eq!(
        state.vals[chosen.0 as usize],
        EvalVal::defined(Width::W8, 0xFF)
    );
    assert_eq!(state.vals[ashr_u.0 as usize].undef, 0b1110_0100);
    assert!(EvalVal::with_undef(Width::W8, 0x0A, 0xF0).matches_defined_bits(0xCA));
    assert!(!EvalVal::with_undef(Width::W8, 0x0A, 0xF0).matches_defined_bits(0xCB));
}

trait WidthExt {
    const W4_CUSTOM: Width = Width(4);
}
impl WidthExt for Width {}

#[test]
fn ieee754_nan_policy_minmax_fma_and_conversions() {
    let mut b = LirBuilder::new(Va(0x1300), Width::W64, Endian::Little);
    let zero_f32 = b.const_u64(Width::W32, 0.0_f32.to_bits() as u64);
    let neg_zero_f32 = b.const_u64(Width::W32, (-0.0_f32).to_bits() as u64);
    let one_f32 = b.const_u64(Width::W32, 1.0_f32.to_bits() as u64);
    let snan_f32 = b.const_u64(Width::W32, 0x7F80_0001);
    let qnan_f32 = b.const_u64(Width::W32, 0x7FC0_0042);

    // Canonical NaN from 0.0 / 0.0 differs by architecture.
    let nan_x86 = b.fdiv(zero_f32, zero_f32, FpNaNPolicy::X86);
    let nan_arm = b.fdiv(zero_f32, zero_f32, FpNaNPolicy::Arm64);

    // sNaN precedence: x86 picks first NaN (qnan), arm64 picks sNaN (quieted).
    let prec_x86 = b.fadd(qnan_f32, snan_f32, FpNaNPolicy::X86);
    let prec_arm = b.fadd(qnan_f32, snan_f32, FpNaNPolicy::Arm64);

    // fmin / fmax semantics on signed zero and NaN.
    let x86_min_nan = b.fmin(qnan_f32, one_f32, FpMinMax::X86, FpNaNPolicy::X86);
    let x86_min_z = b.fmin(neg_zero_f32, zero_f32, FpMinMax::X86, FpNaNPolicy::X86);
    let ieee_min_z = b.fmin(
        zero_f32,
        neg_zero_f32,
        FpMinMax::IeeePropagateNaN,
        FpNaNPolicy::Arm64,
    );
    let num_min_nan = b.fmin(qnan_f32, one_f32, FpMinMax::IeeeNum, FpNaNPolicy::Arm64);
    let num_max_snan = b.fmax(snan_f32, one_f32, FpMinMax::IeeeNum, FpNaNPolicy::Arm64);

    // fneg/fabs preserve NaN payload.
    let fneg_nan = b.fneg(qnan_f32);
    let fabs_nan = b.fabs(fneg_nan);

    // Fused multiply-add differs from unfused multiply + add.
    // (1 + 2^-52) * (1 + 2^-52) - (1 + 2^-51) == 2^-104 (exact with FMA, 0.0 unfused).
    let a = b.const_u64(Width::W64, (1.0_f64 + f64::EPSILON).to_bits());
    let c = b.const_u64(Width::W64, (-(1.0_f64 + 2.0 * f64::EPSILON)).to_bits());
    let fma_res = b.fmadd(a, a, c, FpNaNPolicy::Arm64);

    // Comparisons.
    let fcmp_uno = b.fcmp(qnan_f32, one_f32, FpCmpKind::Unordered);
    let fcmp_ne = b.fcmp(qnan_f32, one_f32, FpCmpKind::Ne);
    let fcmp_eq = b.fcmp(qnan_f32, qnan_f32, FpCmpKind::Eq);

    // Float-to-int edge cases across modes and rounding directions.
    let p_2_31 = b.const_u64(Width::W64, 2_147_483_648.0_f64.to_bits());
    let p_2_31_half = b.const_u64(Width::W64, 2_147_483_647.5_f64.to_bits());
    let p_2_63 = b.const_u64(Width::W64, 9_223_372_036_854_775_808.0_f64.to_bits());
    let n_2_63 = b.const_u64(Width::W64, (-9_223_372_036_854_775_808.0_f64).to_bits());
    let p_2_64 = b.const_u64(Width::W64, 18_446_744_073_709_551_616.0_f64.to_bits());
    let v_1_5 = b.const_u64(Width::W64, 1.5_f64.to_bits());
    let v_2_5 = b.const_u64(Width::W64, 2.5_f64.to_bits());
    let v_n1_2 = b.const_u64(Width::W64, (-1.2_f64).to_bits());
    let nan64 = b.const_u64(Width::W64, f64::NAN.to_bits());

    let cvt_x86_nan = b.fcvt_float_to_int(
        nan64,
        true,
        Width::W64,
        FpRound::TowardZero,
        FpCvtMode::X86Indefinite,
    );
    let cvt_arm_nan = b.fcvt_float_to_int(
        nan64,
        true,
        Width::W64,
        FpRound::TowardZero,
        FpCvtMode::Arm64Saturating,
    );
    let cvt_x86_2_63 = b.fcvt_float_to_int(
        p_2_63,
        true,
        Width::W64,
        FpRound::TowardZero,
        FpCvtMode::X86Indefinite,
    );
    let cvt_arm_2_63 = b.fcvt_float_to_int(
        p_2_63,
        true,
        Width::W64,
        FpRound::TowardZero,
        FpCvtMode::Arm64Saturating,
    );
    let cvt_arm_n2_63 = b.fcvt_float_to_int(
        n_2_63,
        true,
        Width::W64,
        FpRound::TowardZero,
        FpCvtMode::Arm64Saturating,
    );
    let cvt_arm_u64_ov = b.fcvt_float_to_int(
        p_2_64,
        false,
        Width::W64,
        FpRound::TowardZero,
        FpCvtMode::Arm64Saturating,
    );
    let cvt_x86_i32_ov = b.fcvt_float_to_int(
        p_2_31,
        true,
        Width::W32,
        FpRound::TowardZero,
        FpCvtMode::X86Indefinite,
    );
    let cvt_arm_i32_half_ov = b.fcvt_float_to_int(
        p_2_31_half,
        true,
        Width::W32,
        FpRound::NearestEven,
        FpCvtMode::Arm64Saturating,
    );
    let rne_1_5 = b.fcvt_float_to_int(
        v_1_5,
        true,
        Width::W32,
        FpRound::NearestEven,
        FpCvtMode::Arm64Saturating,
    );
    let rne_2_5 = b.fcvt_float_to_int(
        v_2_5,
        true,
        Width::W32,
        FpRound::NearestEven,
        FpCvtMode::Arm64Saturating,
    );
    let rna_1_5 = b.fcvt_float_to_int(
        v_1_5,
        true,
        Width::W32,
        FpRound::NearestAway,
        FpCvtMode::Arm64Saturating,
    );
    let rna_2_5 = b.fcvt_float_to_int(
        v_2_5,
        true,
        Width::W32,
        FpRound::NearestAway,
        FpCvtMode::Arm64Saturating,
    );
    let flr = b.fcvt_float_to_int(
        v_n1_2,
        true,
        Width::W32,
        FpRound::Floor,
        FpCvtMode::Arm64Saturating,
    );
    let ceil = b.fcvt_float_to_int(
        v_n1_2,
        true,
        Width::W32,
        FpRound::Ceil,
        FpCvtMode::Arm64Saturating,
    );
    let rtz = b.fcvt_float_to_int(
        v_n1_2,
        true,
        Width::W32,
        FpRound::TowardZero,
        FpCvtMode::Arm64Saturating,
    );

    let (state, _) = eval_single_builder(b);
    assert_eq!(state.vals[nan_x86.0 as usize].as_u64(), Some(0xFFC0_0000));
    assert_eq!(state.vals[nan_arm.0 as usize].as_u64(), Some(0x7FC0_0000));
    assert_eq!(state.vals[prec_x86.0 as usize].as_u64(), Some(0x7FC0_0042));
    assert_eq!(state.vals[prec_arm.0 as usize].as_u64(), Some(0x7FC0_0001));
    assert_eq!(
        state.vals[x86_min_nan.0 as usize].as_u64(),
        Some(1.0_f32.to_bits() as u64)
    );
    assert_eq!(
        state.vals[x86_min_z.0 as usize].as_u64(),
        Some(0.0_f32.to_bits() as u64)
    );
    assert_eq!(
        state.vals[ieee_min_z.0 as usize].as_u64(),
        Some((-0.0_f32).to_bits() as u64)
    );
    assert_eq!(
        state.vals[num_min_nan.0 as usize].as_u64(),
        Some(1.0_f32.to_bits() as u64)
    );
    assert_eq!(
        state.vals[num_max_snan.0 as usize].as_u64(),
        Some(0x7FC0_0001)
    );
    assert_eq!(state.vals[fneg_nan.0 as usize].as_u64(), Some(0xFFC0_0042));
    assert_eq!(state.vals[fabs_nan.0 as usize].as_u64(), Some(0x7FC0_0042));
    assert_eq!(
        state.vals[fma_res.0 as usize].as_f64(),
        Some(f64::EPSILON * f64::EPSILON)
    );
    assert_eq!(state.vals[fcmp_uno.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[fcmp_ne.0 as usize], EvalVal::from_bool(true));
    assert_eq!(state.vals[fcmp_eq.0 as usize], EvalVal::from_bool(false));

    assert_eq!(
        state.vals[cvt_x86_nan.0 as usize].as_u64(),
        Some(i64::MIN as u64)
    );
    assert_eq!(state.vals[cvt_arm_nan.0 as usize].as_u64(), Some(0));
    assert_eq!(
        state.vals[cvt_x86_2_63.0 as usize].as_u64(),
        Some(i64::MIN as u64)
    );
    assert_eq!(
        state.vals[cvt_arm_2_63.0 as usize].as_u64(),
        Some(i64::MAX as u64)
    );
    assert_eq!(
        state.vals[cvt_arm_n2_63.0 as usize].as_u64(),
        Some(i64::MIN as u64)
    );
    assert_eq!(
        state.vals[cvt_arm_u64_ov.0 as usize].as_u64(),
        Some(u64::MAX)
    );
    assert_eq!(
        state.vals[cvt_x86_i32_ov.0 as usize].as_u64(),
        Some(i32::MIN as u32 as u64)
    );
    assert_eq!(
        state.vals[cvt_arm_i32_half_ov.0 as usize].as_u64(),
        Some(i32::MAX as u32 as u64)
    );
    assert_eq!(state.vals[rne_1_5.0 as usize].as_u64(), Some(2));
    assert_eq!(state.vals[rne_2_5.0 as usize].as_u64(), Some(2));
    assert_eq!(state.vals[rna_1_5.0 as usize].as_u64(), Some(2));
    assert_eq!(state.vals[rna_2_5.0 as usize].as_u64(), Some(3));
    assert_eq!(
        state.vals[flr.0 as usize].as_u64(),
        Some((-2i32) as u32 as u64)
    );
    assert_eq!(
        state.vals[ceil.0 as usize].as_u64(),
        Some((-1i32) as u32 as u64)
    );
    assert_eq!(
        state.vals[rtz.0 as usize].as_u64(),
        Some((-1i32) as u32 as u64)
    );
}

#[test]
fn paged_memory_cross_page_multi_space_and_limits() {
    let mut mem = PagedMemory::new();
    let rodata = 0x0040_0000u64;
    let stack = 0x7FFF_FFFF_FFF8u64; // straddles page boundary at 0x8000_0000_0000
    let val = EvalVal::with_undef(
        Width::W128,
        0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00,
        0x0000_0000_0000_0000_FF00_0000_0000_0000,
    );
    mem.store(AddrSpace::Ram, stack, val, Endian::Little)
        .unwrap();
    mem.store(
        AddrSpace::Ram,
        rodata,
        EvalVal::defined(Width::W32, 0xDEAD_BEEF),
        Endian::Big,
    )
    .unwrap();
    mem.store(
        AddrSpace::Fs,
        0x28,
        EvalVal::defined(Width::W64, 0xCAFE_BABE_1234_5678),
        Endian::Little,
    )
    .unwrap();

    assert_eq!(mem.page_count(), 4);
    assert_eq!(
        mem.load(AddrSpace::Ram, stack, Width::W128, Endian::Little)
            .unwrap(),
        val
    );
    assert_eq!(
        mem.load(AddrSpace::Ram, rodata, Width::W32, Endian::Big)
            .unwrap(),
        EvalVal::defined(Width::W32, 0xDEAD_BEEF)
    );
    assert_eq!(
        mem.load(AddrSpace::Fs, 0x28, Width::W64, Endian::Little)
            .unwrap(),
        EvalVal::defined(Width::W64, 0xCAFE_BABE_1234_5678)
    );
    assert!(matches!(
        mem.load(AddrSpace::Gs, 0x28, Width::W64, Endian::Little),
        Err(EvalError::UnmappedRead {
            addr: 0x28,
            space: AddrSpace::Gs
        })
    ));

    mem.max_pages = 4;
    assert_eq!(
        mem.store(
            AddrSpace::Gs,
            0x60,
            EvalVal::defined(Width::W64, 1),
            Endian::Little
        ),
        Err(EvalError::MemoryLimitExceeded)
    );
}

#[test]
fn microblock_rep_stosb_and_step_limit() {
    let mut b = LirBuilder::new(Va(0x2000), Width::W64, Endian::Little);
    let hdr = b.new_label();
    let body = b.new_label();
    let done = b.new_label();
    b.jump(JumpTarget::Local(hdr));

    b.bind_label(hdr);
    let rcx = b.read_reg(RCX, Width::W64);
    let z = b.const_u64(Width::W64, 0);
    let nz = b.ne(rcx, z);
    b.branch(nz, JumpTarget::Local(body), JumpTarget::Local(done));

    b.bind_label(body);
    let rdi = b.read_reg(RDI, Width::W64);
    let rax = b.read_reg(RAX, Width::W64);
    let byte = b.trunc(rax, Width::W8);
    b.store(rdi, byte, AddrSpace::Ram);
    let one = b.const_u64(Width::W64, 1);
    let next_rdi = b.add(rdi, one);
    let next_rcx = b.sub(rcx, one);
    b.write_reg(RDI, next_rdi);
    b.write_reg(RCX, next_rcx);
    b.jump(JumpTarget::Local(hdr));

    b.bind_label(done);
    let lifted = b.finish();
    lifted.verify().expect("valid rep stosb");

    let mut state = EvalState::new(&TEST_RF);
    state
        .set_reg(&TEST_RF, RAX, EvalVal::defined(Width::W64, 0xAB))
        .unwrap();
    state
        .set_reg(&TEST_RF, RDI, EvalVal::defined(Width::W64, 0x3000))
        .unwrap();
    state
        .set_reg(&TEST_RF, RCX, EvalVal::defined(Width::W64, 5))
        .unwrap();

    let stop = eval_lifted_insn(&lifted, &TEST_RF, &mut state).unwrap();
    assert_eq!(stop, EvalStop::Fallthrough);
    assert_eq!(state.get_reg(&TEST_RF, RCX).unwrap().as_u64(), Some(0));
    assert_eq!(state.get_reg(&TEST_RF, RDI).unwrap().as_u64(), Some(0x3005));
    let (data, undef) = state.mem.read_bytes(AddrSpace::Ram, 0x3000, 5).unwrap();
    assert_eq!(data, vec![0xAB; 5]);
    assert_eq!(undef, vec![0; 5]);

    // Step limit protects against runaway loops.
    let mut limited = EvalState::new(&TEST_RF);
    limited
        .set_reg(&TEST_RF, RCX, EvalVal::defined(Width::W64, 100))
        .unwrap();
    limited
        .set_reg(&TEST_RF, RDI, EvalVal::defined(Width::W64, 0x3000))
        .unwrap();
    limited.step_limit = 20;
    assert_eq!(
        eval_lifted_insn(&lifted, &TEST_RF, &mut limited),
        Err(EvalError::StepLimitExceeded)
    );
}

#[test]
fn ssa_mir_diamond_and_verifier_rejections() {
    let mut mir = MirFunction::new(Va(0x4000), Width::W64, Endian::Little, true);
    mir.add_stack_slot(-8, Width::W64, "stack_-0x8");
    let ir = mir.as_ir_mut();
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x4000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x4000)), vec![]);
    let bb1 = ir.push_block(Some(Va(0x4010)), vec![bb0]);
    let bb2 = ir.push_block(Some(Va(0x4020)), vec![bb0]);
    let bb3 = ir.push_block(Some(Va(0x4030)), vec![bb1, bb2]);

    let r = ir.arena.push(Op::Read(Storage::Reg(RAX)), Width::W64, orig);
    let ten = ir.arena.push(Op::Const(10), Width::W64, orig);
    let cond = ir.arena.push(Op::ULt(r, ten), Width::W1, orig);
    let br_id = ir.arena.push_branch(fg_ir::BranchData {
        cond,
        taken: JumpTarget::Block(bb1),
        fallthrough: JumpTarget::Block(bb2),
    });
    let br = ir.arena.push(Op::Branch(br_id), Width::VOID, orig);
    ir.blocks[bb0.0 as usize].insts.extend([r, ten, cond, br]);

    let v1 = ir.arena.push(Op::Const(100), Width::W64, orig);
    let j1 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, orig);
    ir.blocks[bb1.0 as usize].insts.extend([v1, j1]);

    let v2 = ir.arena.push(Op::Const(200), Width::W64, orig);
    let j2 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, orig);
    ir.blocks[bb2.0 as usize].insts.extend([v2, j2]);

    let phi_args = ir.arena.push_args(&[v1, v2]);
    let phi = ir.arena.push(Op::Phi(phi_args), Width::W64, orig);
    let wr = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(RBX),
            val: phi,
        },
        Width::VOID,
        orig,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, orig);
    ir.blocks[bb3.0 as usize].insts.extend([phi, wr, ret]);

    mir.verify().expect("valid SSA MIR");

    let mut s1 = EvalState::new(&TEST_RF);
    s1.set_reg(&TEST_RF, RAX, EvalVal::defined(Width::W64, 5))
        .unwrap();
    assert_eq!(
        eval_function(mir.as_ir(), &TEST_RF, &mut s1).unwrap(),
        EvalStop::Ret
    );
    assert_eq!(s1.get_reg(&TEST_RF, RBX).unwrap().as_u64(), Some(100));

    let mut s2 = EvalState::new(&TEST_RF);
    s2.set_reg(&TEST_RF, RAX, EvalVal::defined(Width::W64, 42))
        .unwrap();
    assert_eq!(
        eval_function(mir.as_ir(), &TEST_RF, &mut s2).unwrap(),
        EvalStop::Ret
    );
    assert_eq!(s2.get_reg(&TEST_RF, RBX).unwrap().as_u64(), Some(200));

    let txt = format_function(mir.as_ir(), &TEST_RF, &FormatOptions::default());
    assert!(txt.contains("phi.i64"));
    assert!(txt.contains("stack_-0x8"));
    let txt_human = format_function(mir.as_ir(), &TEST_RF, &FormatOptions::human());
    assert!(!txt_human.is_empty());

    // Negative verifier tests: Phi forbidden in LIR, StackSlot forbidden in LIR,
    // wrong Phi arity, terminator in middle of block.
    let mut bad_lir = LirFunction::new(Va(0x5000), Width::W64, Endian::Little);
    let lir_ir = bad_lir.as_ir_mut();
    let p = lir_ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0x5000)),
        pass: p,
        rewrite_of: None,
    };
    let bb = lir_ir.push_block(Some(Va(0x5000)), vec![]);
    let phi_bad = lir_ir
        .arena
        .push(Op::Phi(fg_ir::ArgRange::EMPTY), Width::W64, o);
    let bad_ret = lir_ir.arena.push(Op::Ret, Width::VOID, o);
    let after_ret = lir_ir.arena.push(
        Op::Read(Storage::StackSlot(fg_ir::StackSlotId(0))),
        Width::W64,
        o,
    );
    lir_ir.blocks[bb.0 as usize]
        .insts
        .extend([phi_bad, bad_ret, after_ret]);
    let errs = verify_function(bad_lir.as_ir()).unwrap_err();
    assert!(errs.iter().any(|e| e.message.contains("phi")));
    assert!(errs.iter().any(|e| e.message.contains("terminator")));
    assert!(errs.iter().any(|e| e.message.contains("StackSlot")));

    // Bad Extract / Concat / non-1-bit Select.
    let mut bad_b = LirBuilder::new(Va(0x6000), Width::W64, Endian::Little);
    let x = bad_b.const_u64(Width::W8, 1);
    bad_b.extract(x, 6, Width::W4_CUSTOM);
    let bad_lifted = bad_b.finish();
    assert!(bad_lifted.verify().is_err());

    // ExplainLog disabled performs zero recording; enabled captures deterministically.
    let mut disabled = ExplainLog::disabled();
    disabled.record(|| panic!("must never run when disabled"));
    assert!(disabled.entries().is_empty());

    let mut enabled = ExplainLog::enabled();
    enabled.record(|| ExplainEntry {
        pass: PassId("test.fold"),
        block: Some(bb0),
        insns: vec![Va(0x4000)],
        before: "add.i64 v0, 0".into(),
        after: "v0".into(),
        reason: "additive identity".into(),
    });
    assert_eq!(enabled.entries().len(), 1);

    // Ensure IrFunction can hold Trap and still verify cleanly.
    let mut t_ir = IrFunction::new(Va(0x7000), Tier::Lir, false, Width::W64, Endian::Little);
    let tb = t_ir.push_block(Some(Va(0x7000)), vec![]);
    let tp = t_ir.arena.intern_pass(PassId::LIFT);
    let tv = t_ir.arena.push(
        Op::Trap(TrapKind::DivError),
        Width::VOID,
        Origin {
            insns: VaSpan::One(Va(0x7000)),
            pass: tp,
            rewrite_of: None,
        },
    );
    t_ir.blocks[tb.0 as usize].insts.push(tv);
    verify_function(&t_ir).expect("trap block verifies");
}

#[test]
fn local_dead_flag_pruner_keeps_live_and_drops_dead() {
    let mut b = LirBuilder::new(Va(0x8000), Width::W64, Endian::Little);
    let a = b.read_reg(RAX, Width::W64);
    let c = b.read_reg(RBX, Width::W64);
    // First add writes CF/SF/ZF; CF is read before overwrite, SF and ZF are dead.
    let _s1 = b.add(a, c);
    let cf1 = b.carry_add(a, c);
    let sf1 = b.slt(a, c);
    let zf1 = b.eq(a, c);
    b.write_flag(CF, cf1);
    b.write_flag(SF, sf1);
    b.write_flag(ZF, zf1);

    let live_cf = b.read_flag(CF);
    let d = b.zext(live_cf, Width::W64);
    b.write_reg(RCX, d);

    // Second write overwrites SF and ZF; CF survives because it was read above.
    let sf2 = b.const_bool(false);
    let zf2 = b.const_bool(true);
    b.write_flag(SF, sf2);
    b.write_flag(ZF, zf2);

    let mut lifted = b.finish();
    let before_text = format_lifted_insn(
        &lifted,
        &TEST_RF,
        &FormatOptions {
            show_origins: true,
            ..FormatOptions::default()
        },
    );
    assert!(before_text.contains("[lift @0x8000]"));

    let removed = lifted.prune_local_dead_flags();
    assert!(
        removed >= 4,
        "expected dead flag writes + producers removed, got {removed}"
    );
    lifted.verify().expect("still valid after pruning");

    let mut state = EvalState::new(&TEST_RF);
    state
        .set_reg(
            &TEST_RF,
            RAX,
            EvalVal::defined(Width::W64, u128::from(u64::MAX)),
        )
        .unwrap();
    state
        .set_reg(&TEST_RF, RBX, EvalVal::defined(Width::W64, 1))
        .unwrap();
    eval_lifted_insn(&lifted, &TEST_RF, &mut state).unwrap();
    assert_eq!(state.get_reg(&TEST_RF, RCX).unwrap().as_u64(), Some(1));
    assert_eq!(state.get_flag(CF).unwrap(), EvalVal::from_bool(true));
    assert_eq!(state.get_flag(SF).unwrap(), EvalVal::from_bool(false));
    assert_eq!(state.get_flag(ZF).unwrap(), EvalVal::from_bool(true));

    // Verify deterministic formatting across repeated calls.
    let f1 = format_lifted_insn(&lifted, &TEST_RF, &FormatOptions::default());
    let f2 = format_lifted_insn(&lifted, &TEST_RF, &FormatOptions::default());
    assert_eq!(f1, f2);
}

#[test]
fn sdiv_srem_128_bit_and_reused_eval_state() {
    let mut b = LirBuilder::new(Va(0x9000), Width::W64, Endian::Little);
    let min128 = b.const_u128(Width::W128, i128::MIN as u128);
    let neg1 = b.const_u128(Width::W128, -1i128 as u128);
    let two = b.const_u128(Width::W128, 2);
    let zero = b.const_u128(Width::W128, 0);

    let q_ov = b.sdiv(min128, neg1);
    let r_ov = b.srem(min128, neg1);
    let q_half = b.sdiv(min128, two);
    let q_zero = b.sdiv(min128, zero);
    let r_zero = b.srem(min128, zero);
    let urem_zero = b.urem(min128, zero);

    let (state, stop) = eval_single_builder(b);
    assert_eq!(stop, EvalStop::Fallthrough);
    assert_eq!(state.vals[q_ov.0 as usize].bits, i128::MIN as u128);
    assert_eq!(state.vals[r_ov.0 as usize].bits, 0);
    assert_eq!(state.vals[q_half.0 as usize].bits, (i128::MIN / 2) as u128);
    assert_eq!(state.vals[q_zero.0 as usize].bits, 0);
    assert_eq!(state.vals[r_zero.0 as usize].bits, 0);
    assert_eq!(state.vals[urem_zero.0 as usize].bits, 0);

    // Calling eval_function twice on the same EvalState must clear stale vals.
    let mut f1 = IrFunction::new(Va(0x9100), Tier::Mir, true, Width::W64, Endian::Little);
    let p1 = f1.arena.intern_pass(PassId::LIFT);
    let o1 = Origin {
        insns: VaSpan::One(Va(0x9100)),
        pass: p1,
        rewrite_of: None,
    };
    let bb = f1.push_block(Some(Va(0x9100)), vec![]);
    let c0 = f1.arena.push(Op::Const(1), Width::W64, o1);
    let c1 = f1.arena.push(Op::Const(2), Width::W64, o1);
    let c2 = f1.arena.push(Op::Const(3), Width::W64, o1);
    let ret = f1.arena.push(Op::Ret, Width::VOID, o1);
    f1.blocks[bb.0 as usize].insts.extend([c0, c1, c2, ret]);

    let mut f2 = IrFunction::new(Va(0x9200), Tier::Mir, true, Width::W64, Endian::Little);
    let p2 = f2.arena.intern_pass(PassId::LIFT);
    let o2 = Origin {
        insns: VaSpan::One(Va(0x9200)),
        pass: p2,
        rewrite_of: None,
    };
    let bb2 = f2.push_block(Some(Va(0x9200)), vec![]);
    let k0 = f2.arena.push(Op::Const(99), Width::W64, o2);
    let ret2 = f2.arena.push(Op::Ret, Width::VOID, o2);
    f2.blocks[bb2.0 as usize].insts.extend([k0, ret2]);

    let mut reused = EvalState::new(&TEST_RF);
    assert_eq!(
        eval_function(&f1, &TEST_RF, &mut reused).unwrap(),
        EvalStop::Ret
    );
    assert_eq!(reused.vals.len(), 3);
    assert_eq!(
        eval_function(&f2, &TEST_RF, &mut reused).unwrap(),
        EvalStop::Ret
    );
    assert_eq!(reused.vals.len(), 1);
    assert_eq!(reused.vals[0].as_u64(), Some(99));
}

#[test]
fn ir_function_prune_preserves_cross_block_uses_and_loads() {
    let mut ir = IrFunction::new(Va(0xA000), Tier::Mir, false, Width::W64, Endian::Little);
    let p = ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0xA000)),
        pass: p,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0xA000)), vec![]);
    let bb1 = ir.push_block(Some(Va(0xA010)), vec![bb0]);

    let addr = ir.arena.push(Op::Const(0x5000), Width::W64, o);
    let live_load = ir.arena.push(
        Op::Load {
            addr,
            space: AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::W64,
        o,
    );
    // Dead flag pair in bb0 (CF overwritten before any read).
    let dead_cf_val = ir.arena.push(Op::Const(1), Width::W1, o);
    let dead_cf_wr = ir.arena.push(
        Op::Write {
            dst: Storage::Flag(CF),
            val: dead_cf_val,
        },
        Width::VOID,
        o,
    );
    let live_cf_val = ir.arena.push(Op::Const(0), Width::W1, o);
    let live_cf_wr = ir.arena.push(
        Op::Write {
            dst: Storage::Flag(CF),
            val: live_cf_val,
        },
        Width::VOID,
        o,
    );
    // Value defined in bb0 and used in bb1 must survive pruning.
    let cross_val = ir.arena.push(Op::Const(0xCAFE), Width::W64, o);
    let j = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb1)), Width::VOID, o);
    ir.blocks[bb0.0 as usize].insts.extend([
        addr,
        live_load,
        dead_cf_val,
        dead_cf_wr,
        live_cf_val,
        live_cf_wr,
        cross_val,
        j,
    ]);

    let wr = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(RAX),
            val: cross_val,
        },
        Width::VOID,
        o,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, o);
    ir.blocks[bb1.0 as usize].insts.extend([wr, ret]);

    assert!(
        !Op::Load {
            addr,
            space: AddrSpace::Ram,
            endian: Endian::Little,
        }
        .is_pure(&ir.arena)
    );
    assert!(!Op::Phi(fg_ir::ArgRange::EMPTY).is_pure(&ir.arena));

    let removed = ir.prune_local_dead_flags();
    assert_eq!(
        removed, 2,
        "only dead_cf_val and dead_cf_wr should be removed"
    );
    assert!(ir.blocks[bb0.0 as usize].insts.contains(&live_load));
    assert!(ir.blocks[bb0.0 as usize].insts.contains(&cross_val));
    assert!(!ir.blocks[bb0.0 as usize].insts.contains(&dead_cf_wr));
    verify_function(&ir).expect("still valid after pruning");

    // Verify evaluation still faults on the unmapped Load (not dropped!).
    let mut state = EvalState::new(&TEST_RF);
    assert!(matches!(
        eval_function(&ir, &TEST_RF, &mut state),
        Err(EvalError::UnmappedRead {
            addr: 0x5000,
            space: AddrSpace::Ram
        })
    ));
}

#[test]
fn human_formatter_never_reorders_reads_or_leaves_dangling_refs() {
    // Case 1: Read(RAX) followed by Write(RAX) followed by Add(read_val, 1).
    let mut b = LirBuilder::new(Va(0xB000), Width::W64, Endian::Little);
    let old_rax = b.read_reg(RAX, Width::W64);
    let five = b.const_u64(Width::W64, 5);
    b.write_reg(RAX, five);
    let one = b.const_u64(Width::W64, 1);
    let sum = b.add(old_rax, one);
    b.write_reg(RBX, sum);
    let lifted = b.finish();

    let human = format_lifted_insn(&lifted, &TEST_RF, &FormatOptions::human());
    assert!(
        human.contains(&format!("v{} = rax.i64", old_rax.0)),
        "Read(RAX) must stay anchored before Write(RAX):\n{human}"
    );

    // Case 2: Deep chain of 10 additions — every printed `vN` reference must
    // have a printed `vN =` definition in the output.
    let mut deep = LirBuilder::new(Va(0xB100), Width::W64, Endian::Little);
    let mut acc = deep.read_reg(RAX, Width::W64);
    for i in 1..=10u64 {
        let k = deep.const_u64(Width::W64, i);
        acc = deep.add(acc, k);
    }
    deep.write_reg(RBX, acc);
    let deep_lifted = deep.finish();
    let deep_txt = format_lifted_insn(&deep_lifted, &TEST_RF, &FormatOptions::human());

    let mut defs = std::collections::BTreeSet::new();
    let mut refs = std::collections::BTreeSet::new();
    for line in deep_txt.lines() {
        let t = line.trim();
        let rhs = if let Some((lhs, rest)) = t.split_once(" = ") {
            if let Some(num) = lhs.strip_prefix('v')
                && num.chars().all(|c| c.is_ascii_digit())
            {
                defs.insert(lhs.to_string());
            }
            rest
        } else {
            t
        };
        let bytes = rhs.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'v'
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                && i + 1 < bytes.len()
                && bytes[i + 1].is_ascii_digit()
            {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                refs.insert(rhs[start..i].to_string());
            } else {
                i += 1;
            }
        }
    }
    for r in &refs {
        assert!(
            defs.contains(r),
            "dangling reference {r} in human output:\n{deep_txt}"
        );
    }
}

#[test]
fn slot_table_o1_lookup_and_verifier_flag_pass_entry_phi() {
    static SPARSE_REGS: &[RegInfo] = &[
        RegInfo {
            reg: Reg(5),
            slot: 0,
            name: "r5",
            bits: 64,
            class: RegClass::Gpr,
        },
        RegInfo {
            reg: Reg(2),
            slot: 1,
            name: "r2",
            bits: 64,
            class: RegClass::Gpr,
        },
    ];
    static TABLE: &[u16] = &[NO_SLOT, NO_SLOT, 1, NO_SLOT, NO_SLOT, 0];
    static SPARSE_RF: RegisterFile = RegisterFile {
        regs: SPARSE_REGS,
        slot_table: TABLE,
        flags: TEST_FLAGS,
        sp: None,
        fp: None,
        ptr_width: Width::W64,
        endian: Endian::Little,
        call_pushes_ret_addr: false,
    };
    assert_eq!(SPARSE_RF.slot_of(Reg(5)), Some(0));
    assert_eq!(SPARSE_RF.slot_of(Reg(2)), Some(1));
    assert_eq!(SPARSE_RF.slot_of(Reg(0)), None);
    assert_eq!(SPARSE_RF.slot_of(Reg(99)), None);
    assert_eq!(SPARSE_RF.info_of(Reg(5)).map(|r| r.name), Some("r5"));
    assert_eq!(SPARSE_RF.info_of(Reg(2)).map(|r| r.name), Some("r2"));
    assert_eq!(SPARSE_RF.info_of(Reg(0)), None);
    assert_eq!(SPARSE_RF.info_of(Reg(99)), None);
    assert_eq!(SPARSE_RF.reg_name(Reg(5)), Some("r5"));
    assert_eq!(SPARSE_RF.reg_name(Reg(2)), Some("r2"));
    assert_eq!(SPARSE_RF.reg_name(Reg(0)), None);

    // Verifier rejects empty Phi in entry block, non-i1 flag read/write, and bad PassIdx.
    let mut mir = MirFunction::new(Va(0xC000), Width::W64, Endian::Little, true);
    let ir = mir.as_ir_mut();
    let _p = ir.arena.intern_pass(PassId::LIFT);
    let bad_orig = Origin {
        insns: VaSpan::One(Va(0xC000)),
        pass: PassIdx(99),
        rewrite_of: None,
    };
    let bb = ir.push_block(Some(Va(0xC000)), vec![]);
    let phi = ir
        .arena
        .push(Op::Phi(fg_ir::ArgRange::EMPTY), Width::W64, bad_orig);
    let bad_fr = ir
        .arena
        .push(Op::Read(Storage::Flag(CF)), Width::W8, bad_orig);
    let bad_fw = ir.arena.push(
        Op::Write {
            dst: Storage::Flag(ZF),
            val: bad_fr,
        },
        Width::VOID,
        bad_orig,
    );
    ir.blocks[bb.0 as usize].insts.extend([phi, bad_fr, bad_fw]);

    let errs = verify_function(mir.as_ir()).unwrap_err();
    assert!(errs.iter().any(|e| e.message.contains("no predecessors")));
    assert!(errs.iter().any(|e| e.message.contains("pass index")));
    assert!(
        errs.iter()
            .any(|e| e.message.contains("flag read must have width i1"))
    );
    assert!(
        errs.iter()
            .any(|e| e.message.contains("flag write value must have width i1"))
    );
}

#[test]
fn fround_all_modes_edges_verifier_and_format() {
    let mut b = LirBuilder::new(Va(0xD000), Width::W64, Endian::Little);
    let modes = [
        (FpRound::NearestEven, "rne"),
        (FpRound::TowardZero, "rtz"),
        (FpRound::Floor, "rtn"),
        (FpRound::Ceil, "rtp"),
        (FpRound::NearestAway, "rna"),
    ];
    let inputs_f32: [u32; 14] = [
        0.0_f32.to_bits(),
        (-0.0_f32).to_bits(),
        0.2_f32.to_bits(),
        (-0.2_f32).to_bits(),
        0.5_f32.to_bits(),
        (-0.5_f32).to_bits(),
        1.5_f32.to_bits(),
        (-1.5_f32).to_bits(),
        2.5_f32.to_bits(),
        (-2.5_f32).to_bits(),
        f32::INFINITY.to_bits(),
        f32::NEG_INFINITY.to_bits(),
        0x7FC0_0042, // qNaN with payload
        0x7F80_0001, // sNaN with payload
    ];
    let inputs_f64: [u64; 14] = [
        0.0_f64.to_bits(),
        (-0.0_f64).to_bits(),
        0.2_f64.to_bits(),
        (-0.2_f64).to_bits(),
        0.5_f64.to_bits(),
        (-0.5_f64).to_bits(),
        1.5_f64.to_bits(),
        (-1.5_f64).to_bits(),
        2.5_f64.to_bits(),
        (-2.5_f64).to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7FF8_0000_0000_0042, // qNaN
        0x7FF0_0000_0000_0001, // sNaN
    ];

    let mut out_f32 = Vec::new();
    let mut out_f64 = Vec::new();
    for (mode, _) in modes {
        for &bits in &inputs_f32 {
            let v = b.const_u64(Width::W32, u64::from(bits));
            out_f32.push((mode, bits, b.fround(v, mode, FpNaNPolicy::Arm64)));
        }
        for &bits in &inputs_f64 {
            let v = b.const_u64(Width::W64, bits);
            out_f64.push((mode, bits, b.fround(v, mode, FpNaNPolicy::Arm64)));
        }
    }
    let lifted = b.finish();
    lifted.verify().expect("fround IR verifies");
    let text = format_lifted_insn(&lifted, &TEST_RF, &FormatOptions::default());
    for (_, name) in modes {
        assert!(text.contains(&format!("fround.{name}.arm64.i32")));
        assert!(text.contains(&format!("fround.{name}.arm64.i64")));
    }

    let mut state = EvalState::new(&TEST_RF);
    eval_lifted_insn(&lifted, &TEST_RF, &mut state).expect("fround eval succeeds");

    for (mode, bits, id) in out_f32 {
        let f = f32::from_bits(bits);
        let expected = if bits == 0x7FC0_0042 || bits == 0x7F80_0001 {
            bits | 0x0040_0000
        } else {
            match mode {
                FpRound::NearestEven => f.round_ties_even(),
                FpRound::TowardZero => f.trunc(),
                FpRound::Floor => f.floor(),
                FpRound::Ceil => f.ceil(),
                FpRound::NearestAway => f.round(),
            }
            .to_bits()
        };
        assert_eq!(
            state.vals[id.0 as usize].as_u64(),
            Some(u64::from(expected)),
            "f32 {mode:?} input 0x{bits:08x}"
        );
    }
    for (mode, bits, id) in out_f64 {
        let f = f64::from_bits(bits);
        let expected = if bits == 0x7FF8_0000_0000_0042 || bits == 0x7FF0_0000_0000_0001 {
            bits | 0x0008_0000_0000_0000
        } else {
            match mode {
                FpRound::NearestEven => f.round_ties_even(),
                FpRound::TowardZero => f.trunc(),
                FpRound::Floor => f.floor(),
                FpRound::Ceil => f.ceil(),
                FpRound::NearestAway => f.round(),
            }
            .to_bits()
        };
        assert_eq!(
            state.vals[id.0 as usize].as_u64(),
            Some(expected),
            "f64 {mode:?} input 0x{bits:016x}"
        );
    }
}

#[test]
fn switch_compact_noreturn_and_verify_ssa() {
    use fg_ir::{SwitchCase, verify_ssa};

    let mut lir = LirFunction::new_ssa(Va(0xD000), Width::W64, Endian::Little);
    let ir = lir.as_ir_mut();
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0xD000)),
        pass,
        rewrite_of: None,
    };

    let bb0 = ir.push_block(Some(Va(0xD000)), vec![]);
    let bb1 = ir.push_block(Some(Va(0xD010)), vec![bb0]);
    let bb2 = ir.push_block(Some(Va(0xD020)), vec![bb0]);
    let bb3 = ir.push_block(Some(Va(0xD030)), vec![bb1, bb2]);

    let p0 = ir.arena.push(
        Op::Param {
            index: 0,
            storage: Some(Storage::Reg(RAX)),
        },
        Width::W64,
        orig,
    );
    // Dead node in arena that compaction must drop.
    let _dead = ir.arena.push(Op::Const(999), Width::W64, orig);
    let cases = ir.arena.push_switch_cases(&[
        SwitchCase {
            va: Va(0xD010),
            block: bb1,
        },
        SwitchCase {
            va: Va(0xD020),
            block: bb2,
        },
    ]);
    let sw_id = ir
        .arena
        .push_switch(fg_ir::SwitchData { target: p0, cases });
    let sw = ir.arena.push(Op::Switch(sw_id), Width::VOID, orig);
    ir.blocks[bb0.0 as usize].insts.extend([p0, sw]);

    let c1 = ir.arena.push(Op::Const(11), Width::W64, orig);
    let j1 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, orig);
    ir.blocks[bb1.0 as usize].insts.extend([c1, j1]);

    let c2 = ir.arena.push(Op::Const(22), Width::W64, orig);
    let j2 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, orig);
    ir.blocks[bb2.0 as usize].insts.extend([c2, j2]);

    let phi_args = ir.arena.push_args(&[c1, c2]);
    let phi = ir.arena.push(Op::Phi(phi_args), Width::W64, orig);
    let wr = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(RBX),
            val: phi,
        },
        Width::VOID,
        orig,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, orig);
    ir.blocks[bb3.0 as usize].insts.extend([phi, wr, ret]);

    assert_eq!(ir.compact(), 1);
    verify_ssa(ir).expect("compacted SSA LIR with Switch must verify");

    let txt = format_function(ir, &TEST_RF, &FormatOptions::default());
    assert!(txt.contains("switch v0 [0xd010 -> bb1, 0xd020 -> bb2]"));

    let mut s = EvalState::new(&TEST_RF);
    s.set_reg(&TEST_RF, RAX, EvalVal::defined(Width::W64, 0xD020))
        .unwrap();
    assert_eq!(eval_function(ir, &TEST_RF, &mut s).unwrap(), EvalStop::Ret);
    assert_eq!(s.get_reg(&TEST_RF, RBX).unwrap().as_u64(), Some(22));

    let mut s_miss = EvalState::new(&TEST_RF);
    s_miss
        .set_reg(&TEST_RF, RAX, EvalVal::defined(Width::W64, 0xDEAD))
        .unwrap();
    assert_eq!(
        eval_function(ir, &TEST_RF, &mut s_miss).unwrap(),
        EvalStop::IndirectJump(0xDEAD)
    );

    // TrapKind::NoReturn formatting & evaluation.
    let mut nr = LirFunction::new_ssa(Va(0xE000), Width::W64, Endian::Little);
    let nr_ir = nr.as_ir_mut();
    let np = nr_ir.arena.intern_pass(PassId::LIFT);
    let no = Origin {
        insns: VaSpan::One(Va(0xE000)),
        pass: np,
        rewrite_of: None,
    };
    let nbb = nr_ir.push_block(Some(Va(0xE000)), vec![]);
    let trap = nr_ir
        .arena
        .push(Op::Trap(TrapKind::NoReturn), Width::VOID, no);
    nr_ir.blocks[nbb.0 as usize].insts.push(trap);
    verify_ssa(nr_ir).expect("noreturn trap SSA verifies");
    assert!(format_function(nr_ir, &TEST_RF, &FormatOptions::default()).contains("trap no_return"));
    let mut ns = EvalState::new(&TEST_RF);
    assert_eq!(
        eval_function(nr_ir, &TEST_RF, &mut ns).unwrap(),
        EvalStop::Trap(TrapKind::NoReturn)
    );

    // Negative verify_ssa checks: non-SSA rejected, bad pred symmetry, mid-block write, non-dominating use.
    let non_ssa = LirFunction::new(Va(0xF000), Width::W64, Endian::Little);
    assert!(verify_ssa(non_ssa.as_ir()).is_err());

    let mut bad_pred = ir.clone();
    bad_pred.blocks[bb3.0 as usize].preds.pop();
    assert!(verify_ssa(&bad_pred).is_err());

    let mut bad_write = LirFunction::new_ssa(Va(0xF100), Width::W64, Endian::Little);
    let bw = bad_write.as_ir_mut();
    let bp = bw.arena.intern_pass(PassId::LIFT);
    let bo = Origin {
        insns: VaSpan::One(Va(0xF100)),
        pass: bp,
        rewrite_of: None,
    };
    let b0 = bw.push_block(Some(Va(0xF100)), vec![]);
    let bc = bw.arena.push(Op::Const(1), Width::W64, bo);
    let bwr = bw.arena.push(
        Op::Write {
            dst: Storage::Reg(RAX),
            val: bc,
        },
        Width::VOID,
        bo,
    );
    let badd = bw.arena.push(Op::Add(bc, bc), Width::W64, bo);
    let bret = bw.arena.push(Op::Ret, Width::VOID, bo);
    bw.blocks[b0.0 as usize].insts.extend([bc, bwr, badd, bret]);
    assert!(
        verify_ssa(bw)
            .unwrap_err()
            .iter()
            .any(|e| e.message.contains("immediately before"))
    );

    let mut bad_dom = LirFunction::new_ssa(Va(0xF200), Width::W64, Endian::Little);
    let bd = bad_dom.as_ir_mut();
    let dp = bd.arena.intern_pass(PassId::LIFT);
    let dorig = Origin {
        insns: VaSpan::One(Va(0xF200)),
        pass: dp,
        rewrite_of: None,
    };
    let db0 = bd.push_block(Some(Va(0xF200)), vec![]);
    let db1 = bd.push_block(Some(Va(0xF210)), vec![db0]);
    let db2 = bd.push_block(Some(Va(0xF220)), vec![db0]);
    let db3 = bd.push_block(Some(Va(0xF230)), vec![db1, db2]);
    let dcond = bd.arena.push(Op::Const(1), Width::W1, dorig);
    let dbr = bd.arena.push_branch(fg_ir::BranchData {
        cond: dcond,
        taken: JumpTarget::Block(db1),
        fallthrough: JumpTarget::Block(db2),
    });
    let dbr_i = bd.arena.push(Op::Branch(dbr), Width::VOID, dorig);
    bd.blocks[db0.0 as usize].insts.extend([dcond, dbr_i]);
    let dval = bd.arena.push(Op::Const(7), Width::W64, dorig);
    let dj1 = bd
        .arena
        .push(Op::Jump(JumpTarget::Block(db3)), Width::VOID, dorig);
    bd.blocks[db1.0 as usize].insts.extend([dval, dj1]);
    let dj2 = bd
        .arena
        .push(Op::Jump(JumpTarget::Block(db3)), Width::VOID, dorig);
    bd.blocks[db2.0 as usize].insts.push(dj2);
    let dwr = bd.arena.push(
        Op::Write {
            dst: Storage::Reg(RAX),
            val: dval,
        },
        Width::VOID,
        dorig,
    );
    let dret = bd.arena.push(Op::Ret, Width::VOID, dorig);
    bd.blocks[db3.0 as usize].insts.extend([dwr, dret]);
    assert!(
        verify_ssa(bd)
            .unwrap_err()
            .iter()
            .any(|e| e.message.contains("dominate"))
    );
}

#[test]
fn verify_ssa_malformed_cfgs_do_not_panic_or_hang() {
    use fg_ir::verify_ssa;

    let make_base = || {
        let mut lir = LirFunction::new_ssa(Va(0x10000), Width::W64, Endian::Little);
        let ir = lir.as_ir_mut();
        let p = ir.arena.intern_pass(PassId::LIFT);
        let o = Origin {
            insns: VaSpan::One(Va(0x10000)),
            pass: p,
            rewrite_of: None,
        };
        (lir, o)
    };

    // 1. bb0 with a back-edge predecessor must be rejected cleanly.
    let (mut lir, o) = make_base();
    let ir = lir.as_ir_mut();
    let bb0 = ir.push_block(Some(Va(0x10000)), vec![]);
    let j_self = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb0)), Width::VOID, o);
    ir.blocks[bb0.0 as usize].preds.push(bb0);
    ir.blocks[bb0.0 as usize].insts.push(j_self);
    let errs = verify_ssa(ir).unwrap_err();
    assert!(
        errs.iter().any(|e| e
            .message
            .contains("entry block bb0 must have no predecessors")),
        "expected entry-pred error, got {errs:?}"
    );

    // 2. Unreachable block with a self-loop predecessor must not panic/hang.
    let (mut lir, o) = make_base();
    let ir = lir.as_ir_mut();
    let bb0 = ir.push_block(Some(Va(0x10000)), vec![]);
    let bb1 = ir.push_block(Some(Va(0x10010)), vec![]);
    let ret0 = ir.arena.push(Op::Ret, Width::VOID, o);
    let j_self = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb1)), Width::VOID, o);
    ir.blocks[bb0.0 as usize].insts.push(ret0);
    ir.blocks[bb1.0 as usize].preds.push(bb1);
    ir.blocks[bb1.0 as usize].insts.push(j_self);
    let errs = verify_ssa(ir).unwrap_err();
    assert!(errs.iter().any(|e| e.message.contains("unreachable")));

    // 3. Reachable block listing an unreachable block as predecessor must not panic/hang.
    let (mut lir, o) = make_base();
    let ir = lir.as_ir_mut();
    let bb0 = ir.push_block(Some(Va(0x10000)), vec![]);
    let bb1 = ir.push_block(Some(Va(0x10010)), vec![bb0]);
    let bb2 = ir.push_block(Some(Va(0x10020)), vec![]);
    let j01 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb1)), Width::VOID, o);
    let ret1 = ir.arena.push(Op::Ret, Width::VOID, o);
    let j21 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb1)), Width::VOID, o);
    ir.blocks[bb0.0 as usize].insts.push(j01);
    ir.blocks[bb1.0 as usize].preds.push(bb2);
    ir.blocks[bb1.0 as usize].insts.push(ret1);
    ir.blocks[bb2.0 as usize].insts.push(j21);
    let errs = verify_ssa(ir).unwrap_err();
    assert!(errs.iter().any(|e| e.message.contains("unreachable")));

    // 4. Unsorted Op::Switch cases must be rejected by verify_function.
    let (mut sw_lir, o) = make_base();
    let sw_ir = sw_lir.as_ir_mut();
    let bb0 = sw_ir.push_block(Some(Va(0x10000)), vec![]);
    let bb1 = sw_ir.push_block(Some(Va(0x10010)), vec![bb0]);
    let bb2 = sw_ir.push_block(Some(Va(0x10020)), vec![bb0]);
    let tgt = sw_ir.arena.push(Op::Const(0x10010), Width::W64, o);
    let bad_cases = sw_ir.arena.push_switch_cases(&[
        fg_ir::SwitchCase {
            va: Va(0x10020),
            block: bb2,
        },
        fg_ir::SwitchCase {
            va: Va(0x10010),
            block: bb1,
        },
    ]);
    let sw_id = sw_ir.arena.push_switch(fg_ir::SwitchData {
        target: tgt,
        cases: bad_cases,
    });
    let sw = sw_ir.arena.push(Op::Switch(sw_id), Width::VOID, o);
    let r1 = sw_ir.arena.push(Op::Ret, Width::VOID, o);
    let r2 = sw_ir.arena.push(Op::Ret, Width::VOID, o);
    sw_ir.blocks[bb0.0 as usize].insts.extend([tgt, sw]);
    sw_ir.blocks[bb1.0 as usize].insts.push(r1);
    sw_ir.blocks[bb2.0 as usize].insts.push(r2);
    let errs = verify_function(sw_ir).unwrap_err();
    assert!(
        errs.iter().any(|e| e.message.contains("strictly sorted")),
        "expected sorted-switch error, got {errs:?}"
    );
}

#[test]
fn call_arg_ret_storages_eval_format_verify_and_compact() {
    use fg_ir::{CallData, CallTarget, StorageRange};
    const RSP: Reg = Reg(4);
    static CALL_REGS: &[RegInfo] = &[
        RegInfo {
            reg: RAX,
            slot: 0,
            name: "rax",
            bits: 64,
            class: RegClass::Gpr,
        },
        RegInfo {
            reg: RBX,
            slot: 1,
            name: "rbx",
            bits: 64,
            class: RegClass::Gpr,
        },
        RegInfo {
            reg: RCX,
            slot: 2,
            name: "rcx",
            bits: 64,
            class: RegClass::Gpr,
        },
        RegInfo {
            reg: RDI,
            slot: 3,
            name: "rdi",
            bits: 64,
            class: RegClass::Gpr,
        },
        RegInfo {
            reg: RSP,
            slot: 4,
            name: "rsp",
            bits: 64,
            class: RegClass::Sp,
        },
    ];
    static CALL_RF: RegisterFile = RegisterFile {
        regs: CALL_REGS,
        slot_table: &[],
        flags: TEST_FLAGS,
        sp: Some(RSP),
        fp: None,
        ptr_width: Width::W64,
        endian: Endian::Little,
        call_pushes_ret_addr: true,
    };

    let mut ir = IrFunction::new(Va(0x2000), Tier::Lir, true, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0x2000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x2000)), vec![]);
    let dead = ir.arena.push(Op::Const(0xdead), Width::W64, o);
    let c1 = ir.arena.push(Op::Const(42), Width::W64, o);
    let sp0 = ir.arena.push(
        Op::Param {
            index: 0,
            storage: Some(Storage::Reg(RSP)),
        },
        Width::W64,
        o,
    );
    let neg8 = ir.arena.push(Op::Const((-8i64) as u64), Width::W64, o);
    let sp1 = ir.arena.push(Op::Add(sp0, neg8), Width::W64, o);
    let args = ir.arena.push_args(&[c1]);
    let arg_stors = ir.arena.push_storages(&[Storage::Reg(RDI)]);
    // Live return value in rax + dead return value in rbx (dropped by compact).
    let r_rax = ir.arena.push(Op::Read(Storage::Reg(RAX)), Width::W64, o);
    let r_rbx = ir.arena.push(Op::Read(Storage::Reg(RBX)), Width::W64, o);
    let rets = ir.arena.push_args(&[r_rax, r_rbx]);
    let ret_stors = ir
        .arena
        .push_storages(&[Storage::Reg(RAX), Storage::Reg(RBX)]);
    let cid = ir.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x3000)),
        args,
        arg_storages: arg_stors,
        rets,
        ret_storages: ret_stors,
        sp_val: Some(sp1),
        conv: Some("sysv-amd64"),
    });
    let call = ir.arena.push(Op::Call(cid), Width::VOID, o);
    let w_rax = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(RAX),
            val: r_rax,
        },
        Width::VOID,
        o,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, o);
    ir.blocks[bb0.0 as usize]
        .insts
        .extend([c1, sp0, neg8, sp1, call, r_rax, w_rax, ret]);

    // Verify before compaction (r_rbx is dead so compact drops it in lockstep).
    // Before compact, r_rbx is still in arena so verify_function passes.
    verify_function(&ir).expect("call with arg/ret storages verifies");
    let text = format_function(&ir, &CALL_RF, &FormatOptions::default());
    assert!(
        text.contains("call<sysv-amd64> 0x3000(rdi=v"),
        "unexpected formatted call: {text}"
    );
    assert!(
        text.contains(" -> (rax=v"),
        "missing ret annotation: {text}"
    );

    // Eval applies arg_storages and sp_val before stopping at CallDirect.
    let mut state = EvalState::new(&CALL_RF);
    state
        .set_reg(&CALL_RF, RSP, EvalVal::defined(Width::W64, 0x7000))
        .unwrap();
    let stop = eval_function(&ir, &CALL_RF, &mut state).unwrap();
    assert_eq!(stop, EvalStop::CallDirect(Va(0x3000)));
    assert_eq!(
        state.get_reg(&CALL_RF, RDI),
        Some(EvalVal::defined(Width::W64, 42))
    );
    assert_eq!(
        state.get_reg(&CALL_RF, RSP),
        Some(EvalVal::defined(Width::W64, 0x6ff8))
    );

    // Compact removes `dead` and `r_rbx` and keeps `rets`/`ret_storages` paired.
    let (removed, map) = ir.compact_with_map();
    assert_eq!(removed, 2);
    assert_eq!(map[dead.0 as usize], fg_ir::ValId(u32::MAX));
    assert_eq!(map[r_rbx.0 as usize], fg_ir::ValId(u32::MAX));
    let call_after = ir.blocks[0]
        .insts
        .iter()
        .find_map(|&v| match ir.arena.inst(v)?.op {
            Op::Call(id) => ir.arena.call(id),
            _ => None,
        })
        .unwrap();
    assert_eq!(call_after.rets.len, 1);
    assert_eq!(call_after.ret_storages.len, 1);
    assert_eq!(
        ir.arena.storages(call_after.ret_storages),
        &[Storage::Reg(RAX)]
    );
    assert!(call_after.sp_val.is_some());
    fg_ir::verify_ssa(&ir).expect("compacted SSA verifies");

    // Verifier rejects mismatched arg_storages length and non-ptr sp_val.
    let mut bad = ir.clone();
    let bad_c = bad.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x4000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: StorageRange { start: 0, len: 1 },
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: StorageRange::EMPTY,
        sp_val: Some(fg_ir::ValId(0)),
        conv: None,
    });
    let bad_w = bad.arena.push(
        Op::Const(1),
        Width::W32,
        Origin {
            insns: VaSpan::None,
            pass: PassIdx(0),
            rewrite_of: None,
        },
    );
    bad.arena.call_mut(bad_c).unwrap().sp_val = Some(bad_w);
    let bad_call_id = bad.arena.push(
        Op::Call(bad_c),
        Width::VOID,
        Origin {
            insns: VaSpan::None,
            pass: PassIdx(0),
            rewrite_of: None,
        },
    );
    bad.blocks[0].insts.insert(0, bad_call_id);
    bad.blocks[0].insts.insert(0, bad_w);
    let errs = verify_function(&bad).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.message.contains("arg_storages length"))
    );
    assert!(errs.iter().any(|e| e.message.contains("sp_val has width")));

    // Malformed missing pool entry in compact_with_map must not shift ValIds.
    let mut malf = IrFunction::new(Va(0x5000), Tier::Lir, false, Width::W64, Endian::Little);
    let p = malf.arena.intern_pass(PassId::LIFT);
    let mo = Origin {
        insns: VaSpan::One(Va(0x5000)),
        pass: p,
        rewrite_of: None,
    };
    let mb0 = malf.push_block(Some(Va(0x5000)), vec![]);
    let bad_intr = malf
        .arena
        .push(Op::Intrinsic(fg_ir::IntrinsicId(99)), Width::W64, mo);
    let keep_c = malf.arena.push(Op::Const(7), Width::W64, mo);
    let keep_add = malf.arena.push(Op::Add(keep_c, keep_c), Width::W64, mo);
    let mret = malf.arena.push(Op::Ret, Width::VOID, mo);
    malf.blocks[mb0.0 as usize]
        .insts
        .extend([bad_intr, keep_c, keep_add, mret]);
    let (_rem, mmap) = malf.compact_with_map();
    assert_eq!(malf.arena.len(), 4);
    assert_eq!(
        malf.arena.inst(mmap[keep_c.0 as usize]).unwrap().op,
        Op::Const(7)
    );
    assert_eq!(
        malf.arena.inst(mmap[keep_add.0 as usize]).unwrap().op,
        Op::Add(mmap[keep_c.0 as usize], mmap[keep_c.0 as usize])
    );
}
