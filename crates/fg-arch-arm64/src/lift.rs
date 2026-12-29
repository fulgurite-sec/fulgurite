// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Bit-precise AArch64 (A64) LIR lifter.
//!
//! Dispatches directly from the decode-tree encoding index and instruction
//! word bitfields without allocating strings or token vectors on the fast path.
//! Encodings marked `CONSTRAINED UNPREDICTABLE` by Arm's specification, as well
//! as vector/SVE/SME/crypto/f16/system instructions, emit strictly one
//! `Op::Intrinsic` carrying exact register and memory defs/uses.

use crate::helpers::{decode_bit_masks, fp_imm, sext};
use crate::tables::{ENCODINGS, undefined};
use crate::{Arm64, decode_word, find};
use fg_core::{Endian, Va};
use fg_ir::{
    AddrSpace, CallingConvention, DecodeError, FlagId, FlagInfo, FpCmpKind, FpCvtMode, FpMinMax,
    FpNaNPolicy, FpRound, Insn, JumpTarget, LirBuilder, NO_SLOT, Reg, RegClass, RegInfo,
    RegisterFile, StackCleanup, Storage, TrapKind, ValId, Width,
};

/// Negative condition flag (`PSTATE.N`).
pub const FLAG_N: FlagId = FlagId(0);
/// Zero condition flag (`PSTATE.Z`).
pub const FLAG_Z: FlagId = FlagId(1);
/// Carry / not-borrow condition flag (`PSTATE.C`).
pub const FLAG_C: FlagId = FlagId(2);
/// Signed overflow condition flag (`PSTATE.V`).
pub const FLAG_V: FlagId = FlagId(3);

/// Stack pointer register (`Reg(31)`, matching M1's `effect::SP`).
const SP_REG: Reg = Reg(31);
/// Frame pointer register (`x29`).
const FP_REG: Reg = Reg(29);
/// Link register (`x30`).
const LR_REG: Reg = Reg(30);

const fn gpr_info(idx: u16, name: &'static str, class: RegClass) -> RegInfo {
    RegInfo {
        reg: Reg(idx),
        slot: idx,
        name,
        bits: 64,
        class,
    }
}

const fn fp_info(idx: u16, name: &'static str) -> RegInfo {
    RegInfo {
        reg: Reg(32 + idx),
        slot: 32 + idx,
        name,
        bits: 128,
        class: RegClass::Fp,
    }
}

const ARM64_REGS: &[RegInfo] = &[
    gpr_info(0, "x0", RegClass::Gpr),
    gpr_info(1, "x1", RegClass::Gpr),
    gpr_info(2, "x2", RegClass::Gpr),
    gpr_info(3, "x3", RegClass::Gpr),
    gpr_info(4, "x4", RegClass::Gpr),
    gpr_info(5, "x5", RegClass::Gpr),
    gpr_info(6, "x6", RegClass::Gpr),
    gpr_info(7, "x7", RegClass::Gpr),
    gpr_info(8, "x8", RegClass::Gpr),
    gpr_info(9, "x9", RegClass::Gpr),
    gpr_info(10, "x10", RegClass::Gpr),
    gpr_info(11, "x11", RegClass::Gpr),
    gpr_info(12, "x12", RegClass::Gpr),
    gpr_info(13, "x13", RegClass::Gpr),
    gpr_info(14, "x14", RegClass::Gpr),
    gpr_info(15, "x15", RegClass::Gpr),
    gpr_info(16, "x16", RegClass::Gpr),
    gpr_info(17, "x17", RegClass::Gpr),
    gpr_info(18, "x18", RegClass::Gpr),
    gpr_info(19, "x19", RegClass::Gpr),
    gpr_info(20, "x20", RegClass::Gpr),
    gpr_info(21, "x21", RegClass::Gpr),
    gpr_info(22, "x22", RegClass::Gpr),
    gpr_info(23, "x23", RegClass::Gpr),
    gpr_info(24, "x24", RegClass::Gpr),
    gpr_info(25, "x25", RegClass::Gpr),
    gpr_info(26, "x26", RegClass::Gpr),
    gpr_info(27, "x27", RegClass::Gpr),
    gpr_info(28, "x28", RegClass::Gpr),
    gpr_info(29, "x29", RegClass::FramePtr),
    gpr_info(30, "x30", RegClass::Gpr),
    gpr_info(31, "sp", RegClass::Sp),
    fp_info(0, "v0"),
    fp_info(1, "v1"),
    fp_info(2, "v2"),
    fp_info(3, "v3"),
    fp_info(4, "v4"),
    fp_info(5, "v5"),
    fp_info(6, "v6"),
    fp_info(7, "v7"),
    fp_info(8, "v8"),
    fp_info(9, "v9"),
    fp_info(10, "v10"),
    fp_info(11, "v11"),
    fp_info(12, "v12"),
    fp_info(13, "v13"),
    fp_info(14, "v14"),
    fp_info(15, "v15"),
    fp_info(16, "v16"),
    fp_info(17, "v17"),
    fp_info(18, "v18"),
    fp_info(19, "v19"),
    fp_info(20, "v20"),
    fp_info(21, "v21"),
    fp_info(22, "v22"),
    fp_info(23, "v23"),
    fp_info(24, "v24"),
    fp_info(25, "v25"),
    fp_info(26, "v26"),
    fp_info(27, "v27"),
    fp_info(28, "v28"),
    fp_info(29, "v29"),
    fp_info(30, "v30"),
    fp_info(31, "v31"),
];

const fn build_slot_table() -> [u16; 64] {
    let mut table = [NO_SLOT; 64];
    let mut i = 0;
    while i < 64 {
        table[i] = i as u16;
        i += 1;
    }
    table
}

const ARM64_SLOT_TABLE: [u16; 64] = build_slot_table();

const ARM64_FLAGS: &[FlagInfo] = &[
    FlagInfo {
        id: FLAG_N,
        name: "N",
    },
    FlagInfo {
        id: FLAG_Z,
        name: "Z",
    },
    FlagInfo {
        id: FLAG_C,
        name: "C",
    },
    FlagInfo {
        id: FLAG_V,
        name: "V",
    },
];

/// Full-width register and flag inventory for AArch64 (`x0..x30`, `sp`, `v0..v31`, `NZCV`).
pub static ARM64_REG_FILE: RegisterFile = RegisterFile {
    regs: ARM64_REGS,
    slot_table: &ARM64_SLOT_TABLE,
    flags: ARM64_FLAGS,
    sp: Some(SP_REG),
    fp: Some(FP_REG),
    ptr_width: Width::W64,
    endian: Endian::Little,
    call_pushes_ret_addr: false,
};

const INT_ARGS: &[Reg] = &[
    Reg(0),
    Reg(1),
    Reg(2),
    Reg(3),
    Reg(4),
    Reg(5),
    Reg(6),
    Reg(7),
];
const FP_ARGS: &[Reg] = &[
    Reg(32),
    Reg(33),
    Reg(34),
    Reg(35),
    Reg(36),
    Reg(37),
    Reg(38),
    Reg(39),
];
const INT_RET: &[Reg] = &[Reg(0), Reg(1)];
const FP_RET: &[Reg] = &[Reg(32), Reg(33), Reg(34), Reg(35)];
const CALLEE_SAVED: &[Reg] = &[
    Reg(19),
    Reg(20),
    Reg(21),
    Reg(22),
    Reg(23),
    Reg(24),
    Reg(25),
    Reg(26),
    Reg(27),
    Reg(28),
    Reg(29),
    SP_REG,
];
// AAPCS64 preserves only the low 64 bits (d8..d15) of v8..v15 across calls;
// upper 64 bits are caller-clobbered (revisit when 128-bit SIMD lands).
const CALLEE_SAVED_LOW: &[(Reg, u16)] = &[
    (Reg(40), 64),
    (Reg(41), 64),
    (Reg(42), 64),
    (Reg(43), 64),
    (Reg(44), 64),
    (Reg(45), 64),
    (Reg(46), 64),
    (Reg(47), 64),
];
const GO_ARM64_INT_ARGS: &[Reg] = &[
    Reg(0),
    Reg(1),
    Reg(2),
    Reg(3),
    Reg(4),
    Reg(5),
    Reg(6),
    Reg(7),
    Reg(8),
    Reg(9),
    Reg(10),
    Reg(11),
    Reg(12),
    Reg(13),
    Reg(14),
    Reg(15),
];
const GO_ARM64_FP_ARGS: &[Reg] = &[
    Reg(32),
    Reg(33),
    Reg(34),
    Reg(35),
    Reg(36),
    Reg(37),
    Reg(38),
    Reg(39),
    Reg(40),
    Reg(41),
    Reg(42),
    Reg(43),
    Reg(44),
    Reg(45),
    Reg(46),
    Reg(47),
];
const GO_ARM64_CALLEE: &[Reg] = &[Reg(28), Reg(29), SP_REG];

/// Supported AArch64 calling conventions (`aapcs64`, `darwin-arm64`,
/// `win64-arm64`, `go-abi-internal`, `go-abi0`).
pub static ARM64_CONVS: &[CallingConvention] = &[
    CallingConvention {
        name: "aapcs64",
        int_args: INT_ARGS,
        fp_args: FP_ARGS,
        int_ret: INT_RET,
        fp_ret: FP_RET,
        callee_saved: CALLEE_SAVED,
        callee_saved_low: CALLEE_SAVED_LOW,
        stack_align: 16,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
    CallingConvention {
        name: "darwin-arm64",
        int_args: INT_ARGS,
        fp_args: FP_ARGS,
        int_ret: INT_RET,
        fp_ret: FP_RET,
        callee_saved: CALLEE_SAVED,
        callee_saved_low: CALLEE_SAVED_LOW,
        stack_align: 16,
        shadow_space: 0,
        red_zone: 128,
        cleanup: StackCleanup::Caller,
    },
    CallingConvention {
        name: "win64-arm64",
        int_args: INT_ARGS,
        fp_args: FP_ARGS,
        int_ret: INT_RET,
        fp_ret: FP_RET,
        callee_saved: CALLEE_SAVED,
        callee_saved_low: CALLEE_SAVED_LOW,
        stack_align: 16,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
    CallingConvention {
        name: "go-abi-internal",
        int_args: GO_ARM64_INT_ARGS,
        fp_args: GO_ARM64_FP_ARGS,
        int_ret: GO_ARM64_INT_ARGS,
        fp_ret: GO_ARM64_FP_ARGS,
        callee_saved: GO_ARM64_CALLEE,
        callee_saved_low: &[],
        stack_align: 16,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
    CallingConvention {
        name: "go-abi0",
        int_args: &[],
        fp_args: &[],
        int_ret: &[],
        fp_ret: &[],
        callee_saved: GO_ARM64_CALLEE,
        callee_saved_low: &[],
        stack_align: 16,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
];

/// Lifts a single decoded AArch64 instruction into `b`.
pub(crate) fn lift_insn(insn: &Insn, b: &mut LirBuilder) -> bool {
    let Ok(w) = Arm64::word(insn.bytes.as_slice()) else {
        return false;
    };
    b.set_va(insn.va);
    lift_word(w, insn.va, b, false)
}

/// Lifts a contiguous stream of AArch64 instructions directly from `bytes`
/// into `b`, returning the number of bytes consumed.
///
/// The fast path skips token rendering completely; encodings that fall back to
/// `Op::Intrinsic` are validated against `decode_word` so reserved operand
/// fields still produce `DecodeError::Invalid { len: 4 }`.
pub(crate) fn lift_bytes_into(
    bytes: &[u8],
    start_va: Va,
    b: &mut LirBuilder,
) -> Result<usize, DecodeError> {
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let va = Va(start_va.0.wrapping_add(off as u64));
        let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        b.set_va(va);
        if !lift_word(w, va, b, true) {
            return Err(DecodeError::Invalid { len: 4 });
        }
        off += 4;
    }
    if off < bytes.len() {
        return Err(DecodeError::Truncated);
    }
    Ok(off)
}

/// Lifts up to `max_insns` contiguous AArch64 instructions directly from `bytes`
/// into `b`, returning `(insns_lifted, bytes_consumed)`.
///
/// Stops on invalid/truncated bytes, `max_insns`, or as soon as the current
/// micro-block is terminated.
pub(crate) fn lift_block_into(
    bytes: &[u8],
    start_va: Va,
    max_insns: u32,
    b: &mut LirBuilder,
) -> (u32, usize) {
    let mut off = 0usize;
    let mut count = 0u32;
    while count < max_insns && off + 4 <= bytes.len() {
        let va = Va(start_va.0.wrapping_add(off as u64));
        let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        b.set_va(va);
        if !lift_word(w, va, b, true) {
            break;
        }
        off += 4;
        count += 1;
        if b.current_block_is_terminated() {
            break;
        }
    }
    (count, off)
}

fn lift_word(w: u32, va: Va, b: &mut LirBuilder, validate_fallback: bool) -> bool {
    let Some(enc) = find(w) else {
        return false;
    };
    let e = &ENCODINGS[enc];
    if e.name.is_empty() || undefined(e.undef, w) {
        return false;
    }
    // Constrained unpredictable encodings never invent silicon-specific behavior.
    if undefined(e.unpred, w) {
        if validate_fallback && decode_word(w, va.0).is_none() {
            return false;
        }
        emit_intrinsic(e.name, w, b);
        return true;
    }
    if lift_exact(e.name, w, va, b) {
        return true;
    }
    if validate_fallback && decode_word(w, va.0).is_none() {
        return false;
    }
    emit_intrinsic(e.name, w, b);
    true
}

// --- Register, flag, width helpers ---

#[inline]
const fn gpr(n: u32) -> Reg {
    Reg((n & 31) as u16)
}

#[inline]
const fn vreg(n: u32) -> Reg {
    Reg(32 + (n & 31) as u16)
}

#[inline]
const fn int_width(sf: bool) -> Width {
    if sf { Width::W64 } else { Width::W32 }
}

fn read_x(b: &mut LirBuilder, n: u32) -> ValId {
    b.read_reg(gpr(n), Width::W64)
}

fn read_sp(b: &mut LirBuilder, n: u32, w: Width) -> ValId {
    let full = read_x(b, n);
    if w == Width::W64 {
        full
    } else {
        b.extract(full, 0, w)
    }
}

fn read_zr(b: &mut LirBuilder, n: u32, w: Width) -> ValId {
    if (n & 31) == 31 {
        b.const_u64(w, 0)
    } else {
        read_sp(b, n, w)
    }
}

fn write_sp(b: &mut LirBuilder, n: u32, val: ValId) {
    let w = b.width_of(val);
    let full = if w == Width::W64 {
        val
    } else {
        b.zext(val, Width::W64)
    };
    b.write_reg(gpr(n), full);
}

fn write_zr(b: &mut LirBuilder, n: u32, val: ValId) {
    if (n & 31) != 31 {
        write_sp(b, n, val);
    }
}

fn read_fp(b: &mut LirBuilder, n: u32, w: Width) -> ValId {
    let full = b.read_reg(vreg(n), Width::W128);
    if w == Width::W128 {
        full
    } else {
        b.extract(full, 0, w)
    }
}

fn write_fp(b: &mut LirBuilder, n: u32, val: ValId) {
    let w = b.width_of(val);
    let full = if w == Width::W128 {
        val
    } else {
        b.zext(val, Width::W128)
    };
    b.write_reg(vreg(n), full);
}

fn width_from_bits(bits: u32) -> Width {
    match bits {
        8 => Width::W8,
        16 => Width::W16,
        32 => Width::W32,
        64 => Width::W64,
        128 => Width::W128,
        _ => Width::W64,
    }
}

/// Evaluates an AArch64 4-bit condition code (`cond[3:0]`).
fn eval_cond(b: &mut LirBuilder, cond: u32) -> ValId {
    match cond & 0xF {
        0 => b.read_flag(FLAG_Z), // EQ
        1 => {
            let z = b.read_flag(FLAG_Z);
            b.not(z)
        } // NE
        2 => b.read_flag(FLAG_C), // CS / HS
        3 => {
            let c = b.read_flag(FLAG_C);
            b.not(c)
        } // CC / LO
        4 => b.read_flag(FLAG_N), // MI
        5 => {
            let n = b.read_flag(FLAG_N);
            b.not(n)
        } // PL
        6 => b.read_flag(FLAG_V), // VS
        7 => {
            let v = b.read_flag(FLAG_V);
            b.not(v)
        } // VC
        8 => {
            let c = b.read_flag(FLAG_C);
            let z = b.read_flag(FLAG_Z);
            let nz = b.not(z);
            b.and(c, nz)
        } // HI
        9 => {
            let c = b.read_flag(FLAG_C);
            let z = b.read_flag(FLAG_Z);
            let nc = b.not(c);
            b.or(nc, z)
        } // LS
        10 => {
            let n = b.read_flag(FLAG_N);
            let v = b.read_flag(FLAG_V);
            b.eq(n, v)
        } // GE
        11 => {
            let n = b.read_flag(FLAG_N);
            let v = b.read_flag(FLAG_V);
            b.ne(n, v)
        } // LT
        12 => {
            let z = b.read_flag(FLAG_Z);
            let nz = b.not(z);
            let n = b.read_flag(FLAG_N);
            let v = b.read_flag(FLAG_V);
            let ge = b.eq(n, v);
            b.and(nz, ge)
        } // GT
        13 => {
            let z = b.read_flag(FLAG_Z);
            let n = b.read_flag(FLAG_N);
            let v = b.read_flag(FLAG_V);
            let lt = b.ne(n, v);
            b.or(z, lt)
        } // LE
        _ => b.const_bool(true),  // AL (14) / NV (15)
    }
}

/// Computes `AddWithCarry(a, b, cin)`, returning `(result, n, z, c, v)`.
fn add_with_carry(
    b: &mut LirBuilder,
    a: ValId,
    rhs: ValId,
    cin: ValId,
    w: Width,
) -> (ValId, ValId, ValId, ValId, ValId) {
    let sum0 = b.add(a, rhs);
    let cin_w = b.zext(cin, w);
    let res = b.add(sum0, cin_w);
    let c = b.carry_adc(a, rhs, cin);
    let v = b.overflow_adc(a, rhs, cin);
    let n = b.extract(res, w.bits() - 1, Width::W1);
    let zero = b.const_u64(w, 0);
    let z = b.eq(res, zero);
    (res, n, z, c, v)
}

fn write_nzcv(b: &mut LirBuilder, n: ValId, z: ValId, c: ValId, v: ValId) {
    b.write_flag(FLAG_N, n);
    b.write_flag(FLAG_Z, z);
    b.write_flag(FLAG_C, c);
    b.write_flag(FLAG_V, v);
}

fn apply_shift(b: &mut LirBuilder, val: ValId, shift_type: u32, amt: u32, w: Width) -> ValId {
    if amt == 0 {
        return val;
    }
    let s = b.const_u64(w, u64::from(amt));
    match shift_type {
        0 => b.shl(val, s),
        1 => b.lshr(val, s),
        2 => b.ashr(val, s),
        _ => b.ror(val, s),
    }
}

fn apply_extend(b: &mut LirBuilder, val: ValId, option: u32, amt: u32, dst_w: Width) -> ValId {
    let (src_bits, signed) = match option & 7 {
        0 => (8, false),  // UXTB
        1 => (16, false), // UXTH
        2 => (32, false), // UXTW
        3 => (64, false), // UXTX
        4 => (8, true),   // SXTB
        5 => (16, true),  // SXTH
        6 => (32, true),  // SXTW
        _ => (64, true),  // SXTX
    };
    let ext = if src_bits >= dst_w.bits() {
        val
    } else {
        let narrow = b.extract(val, 0, Width(src_bits));
        if signed {
            b.sext(narrow, dst_w)
        } else {
            b.zext(narrow, dst_w)
        }
    };
    if amt == 0 {
        ext
    } else {
        let s = b.const_u64(dst_w, u64::from(amt));
        b.shl(ext, s)
    }
}

// --- Zero-alloc encoding name matching ---

fn mnemonic(name: &str) -> &str {
    match name.find('_') {
        Some(i) => &name[..i],
        None => name,
    }
}

fn suffix_after(name: &str, marker: &str) -> bool {
    name.ends_with(marker)
}

fn has_tag(name: &str, tag: &str) -> bool {
    name.contains(tag)
}

// --- Main exact dispatch ---

fn lift_exact(name: &str, w: u32, va: Va, b: &mut LirBuilder) -> bool {
    // SVE/SME encodings use lowercase names; skip them immediately.
    let Some(&first) = name.as_bytes().first() else {
        return false;
    };
    if first.is_ascii_lowercase() {
        return false;
    }

    let op = mnemonic(name);

    if suffix_after(name, "_pcreladdr") {
        return lift_pcreladdr(op, w, va, b);
    }
    if suffix_after(name, "_addsub_imm") {
        return lift_addsub_imm(op, w, b);
    }
    if suffix_after(name, "_addsub_shift") {
        return lift_addsub_shift(op, w, b);
    }
    if suffix_after(name, "_addsub_ext") {
        return lift_addsub_ext(op, w, b);
    }
    if suffix_after(name, "_addsub_carry") {
        return lift_addsub_carry(op, w, b);
    }
    if suffix_after(name, "_log_imm") {
        return lift_log_imm(op, w, b);
    }
    if suffix_after(name, "_log_shift") {
        return lift_log_shift(op, w, b);
    }
    if suffix_after(name, "_movewide") {
        return lift_movewide(op, w, b);
    }
    if suffix_after(name, "_bitfield") {
        return lift_bitfield(op, w, b);
    }
    if suffix_after(name, "_extract") {
        return lift_extract(w, b);
    }
    if suffix_after(name, "_minmax_imm") {
        return lift_minmax_imm(op, w, b);
    }
    if suffix_after(name, "_condsel") {
        return lift_condsel(op, w, b);
    }
    if suffix_after(name, "_condcmp_imm") || suffix_after(name, "_condcmp_reg") {
        return lift_condcmp(op, suffix_after(name, "_condcmp_imm"), w, b);
    }
    if suffix_after(name, "_branch_imm") {
        return lift_branch_imm(op, w, va, b);
    }
    if suffix_after(name, "_condbranch") {
        return lift_condbranch(w, va, b);
    }
    if suffix_after(name, "_compbranch") {
        return lift_compbranch(op, w, va, b);
    }
    if suffix_after(name, "_testbranch") {
        return lift_testbranch(op, w, va, b);
    }
    if suffix_after(name, "_branch_reg") {
        return lift_branch_reg(op, name, w, va, b);
    }
    if suffix_after(name, "_hints") {
        return lift_hints(op, name, w, b);
    }
    if suffix_after(name, "_exception") {
        return lift_exception(op, b);
    }
    if suffix_after(name, "_perm_undef") {
        b.trap(TrapKind::Illegal);
        return true;
    }
    if suffix_after(name, "_pstate") {
        return lift_pstate(op, b);
    }
    if suffix_after(name, "_setf") {
        return lift_setf(op, w, b);
    }
    if suffix_after(name, "_rmif") {
        return lift_rmif(w, b);
    }
    if suffix_after(name, "_dp_1src") {
        return lift_dp_1src(op, w, b);
    }
    if suffix_after(name, "_dp_2src") {
        return lift_dp_2src(op, w, b);
    }
    if suffix_after(name, "_dp_3src") {
        return lift_dp_3src(op, w, b);
    }
    if suffix_after(name, "_loadlit") {
        return lift_loadlit(op, name, w, va, b);
    }
    if suffix_after(name, "_ldst_pac") {
        return lift_ldst_pac(op, w, b);
    }
    if suffix_after(name, "_ldst_pos") {
        return lift_ldst_single(op, name, w, AddrMode::Pos, b);
    }
    if suffix_after(name, "_ldst_unscaled") || suffix_after(name, "_ldst_unpriv") {
        return lift_ldst_single(op, name, w, AddrMode::Unscaled, b);
    }
    if suffix_after(name, "_ldst_immpre") {
        return lift_ldst_single(op, name, w, AddrMode::Pre, b);
    }
    if suffix_after(name, "_ldst_immpost") {
        return lift_ldst_single(op, name, w, AddrMode::Post, b);
    }
    if suffix_after(name, "_ldst_regoff") {
        return lift_ldst_single(op, name, w, AddrMode::RegOff, b);
    }
    if suffix_after(name, "_ldstpair_off") || suffix_after(name, "_ldstnapair_offs") {
        return lift_ldstpair(op, name, w, PairMode::Off, b);
    }
    if suffix_after(name, "_ldstpair_pre") {
        return lift_ldstpair(op, name, w, PairMode::Pre, b);
    }
    if suffix_after(name, "_ldstpair_post") {
        return lift_ldstpair(op, name, w, PairMode::Post, b);
    }
    if suffix_after(name, "_ldapstl_unscaled") {
        return lift_ldst_single(op, name, w, AddrMode::Unscaled, b);
    }
    if suffix_after(name, "_ldapstl_writeback") {
        return lift_ldapstl_writeback(op, w, b);
    }
    if suffix_after(name, "_ldstord") {
        return lift_ldstord(op, w, b);
    }
    if suffix_after(name, "_memop") {
        return lift_memop(op, name, w, b);
    }
    if suffix_after(name, "_comswap") {
        return lift_cas(w, b);
    }
    if suffix_after(name, "_comswappr") {
        return lift_casp(w, b);
    }
    if suffix_after(name, "_floatdp1") {
        return lift_floatdp1(op, name, w, b);
    }
    if suffix_after(name, "_floatdp2") {
        return lift_floatdp2(op, name, w, b);
    }
    if suffix_after(name, "_floatdp3") {
        return lift_floatdp3(op, name, w, b);
    }
    if suffix_after(name, "_floatimm") {
        return lift_floatimm(name, w, b);
    }
    if suffix_after(name, "_floatcmp") {
        return lift_floatcmp(op, name, w, b);
    }
    if suffix_after(name, "_floatccmp") {
        return lift_floatccmp(name, w, b);
    }
    if suffix_after(name, "_floatsel") {
        return lift_floatcsel(name, w, b);
    }
    if suffix_after(name, "_float2int") {
        return lift_float2int(op, name, w, b);
    }
    if suffix_after(name, "_float2fix") {
        return lift_float2fix(op, name, w, b);
    }
    false
}

// --- Data processing immediate ---

fn lift_pcreladdr(op: &str, w: u32, va: Va, b: &mut LirBuilder) -> bool {
    let rd = w & 31;
    let immlo = i64::from((w >> 29) & 3);
    let immhi = i64::from((w >> 5) & 0x7_FFFF);
    let raw = sext((immhi << 2) | immlo, 21);
    let target = if op == "ADRP" {
        (va.0 & !0xFFF).wrapping_add((raw << 12) as u64)
    } else {
        va.0.wrapping_add(raw as u64)
    };
    let v = b.const_u64(Width::W64, target);
    write_zr(b, rd, v);
    true
}

fn lift_addsub_imm(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let sh = (w >> 22) & 1;
    let imm = u64::from((w >> 10) & 0xFFF) << (12 * sh);
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let sub = op.starts_with("SUB");
    let sets = op.ends_with('S');
    let a = read_sp(b, rn, width);
    let rhs = b.const_u64(width, imm);
    if sets {
        let (rhs_eff, cin) = if sub {
            (b.not(rhs), b.const_bool(true))
        } else {
            (rhs, b.const_bool(false))
        };
        let (res, n, z, c, v) = add_with_carry(b, a, rhs_eff, cin, width);
        write_nzcv(b, n, z, c, v);
        write_zr(b, rd, res);
    } else {
        let res = if sub { b.sub(a, rhs) } else { b.add(a, rhs) };
        write_sp(b, rd, res);
    }
    true
}

fn lift_addsub_shift(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let shift_type = (w >> 22) & 3;
    let amt = (w >> 10) & 0x3F;
    if shift_type == 3 || (!sf && amt >= 32) {
        return false;
    }
    let rm = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let sub = op.starts_with("SUB");
    let sets = op.ends_with('S');
    let a = read_zr(b, rn, width);
    let m = read_zr(b, rm, width);
    let rhs = apply_shift(b, m, shift_type, amt, width);
    if sets {
        let (rhs_eff, cin) = if sub {
            (b.not(rhs), b.const_bool(true))
        } else {
            (rhs, b.const_bool(false))
        };
        let (res, n, z, c, v) = add_with_carry(b, a, rhs_eff, cin, width);
        write_nzcv(b, n, z, c, v);
        write_zr(b, rd, res);
    } else {
        let res = if sub { b.sub(a, rhs) } else { b.add(a, rhs) };
        write_zr(b, rd, res);
    }
    true
}

fn lift_addsub_ext(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let option = (w >> 13) & 7;
    let amt = (w >> 10) & 7;
    if amt > 4 {
        return false;
    }
    let rm = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let sub = op.starts_with("SUB");
    let sets = op.ends_with('S');
    let a = read_sp(b, rn, width);
    let m = read_zr(b, rm, width);
    let rhs = apply_extend(b, m, option, amt, width);
    if sets {
        let (rhs_eff, cin) = if sub {
            (b.not(rhs), b.const_bool(true))
        } else {
            (rhs, b.const_bool(false))
        };
        let (res, n, z, c, v) = add_with_carry(b, a, rhs_eff, cin, width);
        write_nzcv(b, n, z, c, v);
        write_zr(b, rd, res);
    } else {
        let res = if sub { b.sub(a, rhs) } else { b.add(a, rhs) };
        write_sp(b, rd, res);
    }
    true
}

fn lift_addsub_carry(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let rm = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let sub = op.starts_with("SBC");
    let sets = op.ends_with('S');
    let a = read_zr(b, rn, width);
    let m = read_zr(b, rm, width);
    let rhs = if sub { b.not(m) } else { m };
    let cin = b.read_flag(FLAG_C);
    let (res, n, z, c, v) = add_with_carry(b, a, rhs, cin, width);
    if sets {
        write_nzcv(b, n, z, c, v);
    }
    write_zr(b, rd, res);
    true
}

fn lift_log_imm(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let n = (w >> 22) & 1;
    let immr = (w >> 16) & 0x3F;
    let imms = (w >> 10) & 0x3F;
    let Some(mask) = decode_bit_masks(n, imms, immr, u32::from(width.bits())) else {
        return false;
    };
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let a = read_zr(b, rn, width);
    let imm = b.const_u64(width, mask);
    let res = match op {
        "AND" | "ANDS" => b.and(a, imm),
        "ORR" => b.or(a, imm),
        "EOR" => b.xor(a, imm),
        _ => return false,
    };
    if op == "ANDS" {
        let sign = b.extract(res, width.bits() - 1, Width::W1);
        let zero_c = b.const_u64(width, 0);
        let z = b.eq(res, zero_c);
        let f = b.const_bool(false);
        write_nzcv(b, sign, z, f, f);
        write_zr(b, rd, res);
    } else {
        write_sp(b, rd, res);
    }
    true
}

fn lift_log_shift(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let shift_type = (w >> 22) & 3;
    let amt = (w >> 10) & 0x3F;
    if !sf && amt >= 32 {
        return false;
    }
    let rm = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let a = read_zr(b, rn, width);
    let m = read_zr(b, rm, width);
    let shifted = apply_shift(b, m, shift_type, amt, width);
    let (rhs, sets) = match op {
        "AND" => (shifted, false),
        "BIC" => (b.not(shifted), false),
        "ORR" => (shifted, false),
        "ORN" => (b.not(shifted), false),
        "EOR" => (shifted, false),
        "EON" => (b.not(shifted), false),
        "ANDS" => (shifted, true),
        "BICS" => (b.not(shifted), true),
        _ => return false,
    };
    let res = match op {
        "AND" | "BIC" | "ANDS" | "BICS" => b.and(a, rhs),
        "ORR" | "ORN" => b.or(a, rhs),
        "EOR" | "EON" => b.xor(a, rhs),
        _ => return false,
    };
    if sets {
        let sign = b.extract(res, width.bits() - 1, Width::W1);
        let zero_c = b.const_u64(width, 0);
        let z = b.eq(res, zero_c);
        let f = b.const_bool(false);
        write_nzcv(b, sign, z, f, f);
    }
    write_zr(b, rd, res);
    true
}

fn lift_movewide(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let hw = (w >> 21) & 3;
    if !sf && hw > 1 {
        return false;
    }
    let imm16 = u64::from((w >> 5) & 0xFFFF);
    let pos = hw * 16;
    let rd = w & 31;
    let res = match op {
        "MOVZ" => b.const_u64(width, imm16 << pos),
        "MOVN" => {
            let v = !(imm16 << pos) & (width.mask_u128() as u64);
            b.const_u64(width, v)
        }
        "MOVK" => {
            let cur = read_zr(b, rd, width);
            let clear = !(0xFFFFu64 << pos);
            let clear_v = b.const_u64(width, clear);
            let kept = b.and(cur, clear_v);
            let ins_v = b.const_u64(width, imm16 << pos);
            b.or(kept, ins_v)
        }
        _ => return false,
    };
    write_zr(b, rd, res);
    true
}

fn lift_bitfield(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let n = (w >> 22) & 1;
    let immr = (w >> 16) & 0x3F;
    let imms = (w >> 10) & 0x3F;
    let bits = if sf { 64u32 } else { 32u32 };
    if (sf && n != 1) || (!sf && (n != 0 || immr >= 32 || imms >= 32)) {
        return false;
    }
    let width = int_width(sf);
    let mask = width.mask_u128() as u64;
    let diff = imms.wrapping_sub(immr) & (bits - 1);
    let tmask = if diff == bits - 1 {
        mask
    } else {
        (1u64 << (diff + 1)) - 1
    };
    let welem = if imms == bits - 1 {
        mask
    } else {
        (1u64 << (imms + 1)) - 1
    };
    let wmask = if immr == 0 {
        welem
    } else {
        ((welem >> immr) | (welem << (bits - immr))) & mask
    };

    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let src = read_zr(b, rn, width);
    let rot_amt = b.const_u64(width, u64::from(immr));
    let ror_src = if immr == 0 { src } else { b.ror(src, rot_amt) };
    let wmask_v = b.const_u64(width, wmask);
    let tmask_v = b.const_u64(width, tmask);
    let res = match op {
        "UBFM" => {
            let masked = b.and(ror_src, wmask_v);
            b.and(masked, tmask_v)
        }
        "BFM" => {
            let dst = read_zr(b, rd, width);
            let not_w = b.const_u64(width, !wmask & mask);
            let not_t = b.const_u64(width, !tmask & mask);
            let d_nw = b.and(dst, not_w);
            let s_w = b.and(ror_src, wmask_v);
            let bot = b.or(d_nw, s_w);
            let d_nt = b.and(dst, not_t);
            let b_t = b.and(bot, tmask_v);
            b.or(d_nt, b_t)
        }
        "SBFM" => {
            let not_t = b.const_u64(width, !tmask & mask);
            let sign_bit = b.extract(src, imms as u16, Width::W1);
            let zeros = b.const_u64(width, 0);
            let ones = b.const_u64(width, mask);
            let top = b.select(sign_bit, ones, zeros);
            // In SBFM, `bot` merges into 0 (not `top`), so `sbfiz` zero-fills low bits.
            let bot = b.and(ror_src, wmask_v);
            let t_nt = b.and(top, not_t);
            let b_t = b.and(bot, tmask_v);
            b.or(t_nt, b_t)
        }
        _ => return false,
    };
    write_zr(b, rd, res);
    true
}

fn lift_extract(w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let n = (w >> 22) & 1;
    let lsb = (w >> 10) & 0x3F;
    let bits = if sf { 64u32 } else { 32u32 };
    if (sf && n != 1) || (!sf && (n != 0 || lsb >= 32)) {
        return false;
    }
    let width = int_width(sf);
    let rm = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let m = read_zr(b, rm, width);
    let res = if lsb == 0 {
        m
    } else {
        let hi_src = read_zr(b, rn, width);
        let r_amt = b.const_u64(width, u64::from(lsb));
        let l_amt = b.const_u64(width, u64::from(bits - lsb));
        let lo = b.lshr(m, r_amt);
        let hi = b.shl(hi_src, l_amt);
        b.or(hi, lo)
    };
    write_zr(b, rd, res);
    true
}

fn lift_minmax_imm(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let imm8 = i64::from((w >> 10) & 0xFF);
    let imm_val = match op {
        "SMAX" | "SMIN" => sext(imm8, 8) as u64,
        "UMAX" | "UMIN" => imm8 as u64,
        _ => return false,
    };
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let a = read_zr(b, rn, width);
    let rhs = b.const_u64(width, imm_val);
    let take_a = match op {
        "SMAX" => b.sle(rhs, a),
        "SMIN" => b.sle(a, rhs),
        "UMAX" => b.ule(rhs, a),
        "UMIN" => b.ule(a, rhs),
        _ => return false,
    };
    let res = b.select(take_a, a, rhs);
    write_zr(b, rd, res);
    true
}

// --- Conditional select / compare ---

fn lift_condsel(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let rm = (w >> 16) & 31;
    let cond = (w >> 12) & 0xF;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let c = eval_cond(b, cond);
    let a = read_zr(b, rn, width);
    let m = read_zr(b, rm, width);
    let alt = match op {
        "CSEL" => m,
        "CSINC" => {
            let one = b.const_u64(width, 1);
            b.add(m, one)
        }
        "CSINV" => b.not(m),
        "CSNEG" => b.neg(m),
        _ => return false,
    };
    let res = b.select(c, a, alt);
    write_zr(b, rd, res);
    true
}

fn lift_condcmp(op: &str, is_imm: bool, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let cond = (w >> 12) & 0xF;
    let rn = (w >> 5) & 31;
    let nzcv = w & 0xF;
    let c_holds = eval_cond(b, cond);
    let a = read_zr(b, rn, width);
    let rhs = if is_imm {
        b.const_u64(width, u64::from((w >> 16) & 0x1F))
    } else {
        read_zr(b, (w >> 16) & 31, width)
    };
    let (rhs_eff, cin) = if op == "CCMP" {
        (b.not(rhs), b.const_bool(true))
    } else {
        (rhs, b.const_bool(false))
    };
    let (_, n, z, c, v) = add_with_carry(b, a, rhs_eff, cin, width);
    let fn_imm = b.const_bool((nzcv >> 3) & 1 != 0);
    let fz_imm = b.const_bool((nzcv >> 2) & 1 != 0);
    let fc_imm = b.const_bool((nzcv >> 1) & 1 != 0);
    let fv_imm = b.const_bool(nzcv & 1 != 0);
    let nf = b.select(c_holds, n, fn_imm);
    let zf = b.select(c_holds, z, fz_imm);
    let cf = b.select(c_holds, c, fc_imm);
    let vf = b.select(c_holds, v, fv_imm);
    write_nzcv(b, nf, zf, cf, vf);
    true
}

// --- Branches, hints, exceptions, PSTATE, PAC ---

fn lift_branch_imm(op: &str, w: u32, va: Va, b: &mut LirBuilder) -> bool {
    let off = sext(i64::from(w & 0x03FF_FFFF), 26) << 2;
    let target = Va(va.0.wrapping_add(off as u64));
    if op == "BL" {
        let lr = b.const_u64(Width::W64, va.0.wrapping_add(4));
        b.write_reg(LR_REG, lr);
        b.call_direct(target);
    } else {
        b.jump(JumpTarget::Va(target));
    }
    true
}

fn lift_condbranch(w: u32, va: Va, b: &mut LirBuilder) -> bool {
    let off = sext(i64::from((w >> 5) & 0x7_FFFF), 19) << 2;
    let target = Va(va.0.wrapping_add(off as u64));
    let fall = Va(va.0.wrapping_add(4));
    let c = eval_cond(b, w & 0xF);
    b.branch(c, JumpTarget::Va(target), JumpTarget::Va(fall));
    true
}

fn lift_compbranch(op: &str, w: u32, va: Va, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let off = sext(i64::from((w >> 5) & 0x7_FFFF), 19) << 2;
    let target = Va(va.0.wrapping_add(off as u64));
    let fall = Va(va.0.wrapping_add(4));
    let rt = w & 31;
    let val = read_zr(b, rt, width);
    let zero = b.const_u64(width, 0);
    let cond = if op == "CBNZ" {
        b.ne(val, zero)
    } else {
        b.eq(val, zero)
    };
    b.branch(cond, JumpTarget::Va(target), JumpTarget::Va(fall));
    true
}

fn lift_testbranch(op: &str, w: u32, va: Va, b: &mut LirBuilder) -> bool {
    let bit = ((w >> 31) << 5) | ((w >> 19) & 0x1F);
    let off = sext(i64::from((w >> 5) & 0x3FFF), 14) << 2;
    let target = Va(va.0.wrapping_add(off as u64));
    let fall = Va(va.0.wrapping_add(4));
    let rt = w & 31;
    let val = read_zr(b, rt, Width::W64);
    let bit_v = b.extract(val, bit as u16, Width::W1);
    let cond = if op == "TBNZ" { bit_v } else { b.not(bit_v) };
    b.branch(cond, JumpTarget::Va(target), JumpTarget::Va(fall));
    true
}

fn lift_branch_reg(op: &str, name: &str, w: u32, va: Va, b: &mut LirBuilder) -> bool {
    let rn = (w >> 5) & 31;
    let rm = w & 31;
    match op {
        "BR" => {
            let tgt = read_zr(b, rn, Width::W64);
            b.jump(JumpTarget::Indirect(tgt));
            true
        }
        "BLR" => {
            // Read Rn before clobbering X30 so `blr x30` captures the original target.
            let tgt = read_zr(b, rn, Width::W64);
            let lr = b.const_u64(Width::W64, va.0.wrapping_add(4));
            b.write_reg(LR_REG, lr);
            b.call_indirect(tgt);
            true
        }
        "RET" => {
            if rn == 30 {
                b.ret();
            } else {
                let tgt = read_zr(b, rn, Width::W64);
                b.jump(JumpTarget::Indirect(tgt));
            }
            true
        }
        "RETAA" | "RETAB" => {
            let lr_v = b.read_reg(LR_REG, Width::W64);
            let sp_v = b.read_reg(SP_REG, Width::W64);
            let intr_name = if op == "RETAA" { "autia" } else { "autib" };
            let defs = [Storage::Reg(LR_REG)];
            let uses = [Storage::Reg(LR_REG), Storage::Reg(SP_REG)];
            let auth = b.intrinsic(
                intr_name,
                &[lr_v, sp_v],
                &defs,
                &uses,
                false,
                false,
                true,
                Width::W64,
            );
            b.write_reg(LR_REG, auth);
            b.ret();
            true
        }
        "BRAA" | "BRAB" | "BRAAZ" | "BRABZ" => {
            let ptr_v = read_zr(b, rn, Width::W64);
            let mod_v = if op.ends_with('Z') {
                b.const_u64(Width::W64, 0)
            } else {
                read_sp(b, rm, Width::W64)
            };
            let intr_name = if name.starts_with("BRAA") {
                "autia"
            } else {
                "autib"
            };
            let mut uses = [Storage::Reg(gpr(0)); 2];
            let mut ulen = 0usize;
            if rn != 31 {
                uses[ulen] = Storage::Reg(gpr(rn));
                ulen += 1;
            }
            if !op.ends_with('Z') {
                uses[ulen] = Storage::Reg(gpr(rm));
                ulen += 1;
            }
            let auth = b.intrinsic(
                intr_name,
                &[ptr_v, mod_v],
                &[],
                &uses[..ulen],
                false,
                false,
                true,
                Width::W64,
            );
            b.jump(JumpTarget::Indirect(auth));
            true
        }
        "BLRAA" | "BLRAB" | "BLRAAZ" | "BLRABZ" => {
            let ptr_v = read_zr(b, rn, Width::W64);
            let mod_v = if op.ends_with('Z') {
                b.const_u64(Width::W64, 0)
            } else {
                read_sp(b, rm, Width::W64)
            };
            let intr_name = if name.starts_with("BLRAA") {
                "autia"
            } else {
                "autib"
            };
            let mut uses = [Storage::Reg(gpr(0)); 2];
            let mut ulen = 0usize;
            if rn != 31 {
                uses[ulen] = Storage::Reg(gpr(rn));
                ulen += 1;
            }
            if !op.ends_with('Z') {
                uses[ulen] = Storage::Reg(gpr(rm));
                ulen += 1;
            }
            let auth = b.intrinsic(
                intr_name,
                &[ptr_v, mod_v],
                &[],
                &uses[..ulen],
                false,
                false,
                true,
                Width::W64,
            );
            let lr = b.const_u64(Width::W64, va.0.wrapping_add(4));
            b.write_reg(LR_REG, lr);
            b.call_indirect(auth);
            true
        }
        _ => false,
    }
}

fn lift_hints(op: &str, name: &str, _w: u32, b: &mut LirBuilder) -> bool {
    match op {
        "NOP" | "YIELD" | "WFE" | "WFI" | "SEV" | "SEVL" | "DGH" | "CSDB" | "ESB" | "PSB"
        | "TSB" | "BTI" | "CLRBHB" | "GCSB" => true,
        "PACIASP" | "PACIBSP" | "AUTIASP" | "AUTIBSP" | "PACIAZ" | "PACIBZ" | "AUTIAZ"
        | "AUTIBZ" | "XPACLRI" => {
            let lr_v = b.read_reg(LR_REG, Width::W64);
            let defs = [Storage::Reg(LR_REG)];
            let uses_sp = op.ends_with("SP");
            let uses_arr = [Storage::Reg(LR_REG), Storage::Reg(SP_REG)];
            let mut args_buf = [lr_v, lr_v];
            let (args, uses) = if uses_sp {
                args_buf[1] = b.read_reg(SP_REG, Width::W64);
                (&args_buf[..2], &uses_arr[..2])
            } else {
                (&args_buf[..1], &uses_arr[..1])
            };
            let out = b.intrinsic(
                name,
                args,
                &defs,
                uses,
                false,
                false,
                op.starts_with("AUT"),
                Width::W64,
            );
            b.write_reg(LR_REG, out);
            true
        }
        "PACIA1716" | "PACIB1716" | "AUTIA1716" | "AUTIB1716" => {
            let x17 = b.read_reg(Reg(17), Width::W64);
            let x16 = b.read_reg(Reg(16), Width::W64);
            let defs = [Storage::Reg(Reg(17))];
            let uses = [Storage::Reg(Reg(17)), Storage::Reg(Reg(16))];
            let out = b.intrinsic(
                name,
                &[x17, x16],
                &defs,
                &uses,
                false,
                false,
                op.starts_with("AUT"),
                Width::W64,
            );
            b.write_reg(Reg(17), out);
            true
        }
        _ => false,
    }
}

fn lift_exception(op: &str, b: &mut LirBuilder) -> bool {
    match op {
        "BRK" | "HLT" => {
            b.trap(TrapKind::Breakpoint);
            true
        }
        _ => false,
    }
}

fn lift_pstate(op: &str, b: &mut LirBuilder) -> bool {
    match op {
        "CFINV" => {
            let c = b.read_flag(FLAG_C);
            let nc = b.not(c);
            b.write_flag(FLAG_C, nc);
            true
        }
        _ => false,
    }
}

fn lift_setf(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let rn = (w >> 5) & 31;
    let src = read_zr(b, rn, Width::W32);
    let bit_w = if op == "SETF16" {
        Width::W16
    } else {
        Width::W8
    };
    let val = b.extract(src, 0, bit_w);
    let n = b.extract(val, bit_w.bits() - 1, Width::W1);
    let zero = b.const_u64(bit_w, 0);
    let z = b.eq(val, zero);
    let top = b.extract(src, bit_w.bits() - 1, Width::W1);
    let next = b.extract(src, bit_w.bits(), Width::W1);
    let v = b.xor(top, next);
    b.write_flag(FLAG_N, n);
    b.write_flag(FLAG_Z, z);
    b.write_flag(FLAG_V, v);
    true
}

fn lift_rmif(w: u32, b: &mut LirBuilder) -> bool {
    let lsb = (w >> 15) & 0x3F;
    let rn = (w >> 5) & 31;
    let mask = w & 0xF;
    let x = read_zr(b, rn, Width::W64);
    let amt = b.const_u64(Width::W64, u64::from(lsb));
    let rot = b.ror(x, amt);
    if (mask & 8) != 0 {
        let n = b.extract(rot, 3, Width::W1);
        b.write_flag(FLAG_N, n);
    }
    if (mask & 4) != 0 {
        let z = b.extract(rot, 2, Width::W1);
        b.write_flag(FLAG_Z, z);
    }
    if (mask & 2) != 0 {
        let c = b.extract(rot, 1, Width::W1);
        b.write_flag(FLAG_C, c);
    }
    if (mask & 1) != 0 {
        let v = b.extract(rot, 0, Width::W1);
        b.write_flag(FLAG_V, v);
    }
    true
}

// --- Data processing register ---

fn lift_dp_1src(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    match op {
        "RBIT" => {
            let x = read_zr(b, rn, width);
            let res = b.bit_reverse(x);
            write_zr(b, rd, res);
            true
        }
        "REV" => {
            let x = read_zr(b, rn, width);
            let res = b.byte_swap(x);
            write_zr(b, rd, res);
            true
        }
        "REV16" => {
            let x = read_zr(b, rn, width);
            let h0 = b.extract(x, 0, Width::W16);
            let s0 = b.byte_swap(h0);
            let h1 = b.extract(x, 16, Width::W16);
            let s1 = b.byte_swap(h1);
            let lo = b.concat(s1, s0);
            let res = if sf {
                let h2 = b.extract(x, 32, Width::W16);
                let s2 = b.byte_swap(h2);
                let h3 = b.extract(x, 48, Width::W16);
                let s3 = b.byte_swap(h3);
                let hi = b.concat(s3, s2);
                b.concat(hi, lo)
            } else {
                lo
            };
            write_zr(b, rd, res);
            true
        }
        "REV32" if sf => {
            let x = read_zr(b, rn, Width::W64);
            let lo = b.extract(x, 0, Width::W32);
            let hi = b.extract(x, 32, Width::W32);
            let sl = b.byte_swap(lo);
            let sh = b.byte_swap(hi);
            let res = b.concat(sh, sl);
            write_zr(b, rd, res);
            true
        }
        "CLZ" => {
            let x = read_zr(b, rn, width);
            let res = b.clz(x);
            write_zr(b, rd, res);
            true
        }
        "CLS" => {
            let x = read_zr(b, rn, width);
            let one = b.const_u64(width, 1);
            let shifted = b.ashr(x, one);
            let xored = b.xor(x, shifted);
            let lead = b.clz(xored);
            let res = b.sub(lead, one);
            write_zr(b, rd, res);
            true
        }
        "CTZ" => {
            let x = read_zr(b, rn, width);
            let res = b.ctz(x);
            write_zr(b, rd, res);
            true
        }
        "CNT" => {
            let x = read_zr(b, rn, width);
            let res = b.popcount(x);
            write_zr(b, rd, res);
            true
        }
        "ABS" => {
            let x = read_zr(b, rn, width);
            let zero = b.const_u64(width, 0);
            let is_neg = b.slt(x, zero);
            let negated = b.neg(x);
            let res = b.select(is_neg, negated, x);
            write_zr(b, rd, res);
            true
        }
        "PACIA" | "PACIB" | "PACDA" | "PACDB" | "AUTIA" | "AUTIB" | "AUTDA" | "AUTDB" => {
            let x = read_zr(b, rd, Width::W64);
            let m = read_sp(b, rn, Width::W64);
            let mut defs = [Storage::Reg(gpr(0)); 1];
            let mut dlen = 0usize;
            let mut uses = [Storage::Reg(gpr(0)); 2];
            let mut ulen = 0usize;
            if rd != 31 {
                defs[dlen] = Storage::Reg(gpr(rd));
                dlen += 1;
                uses[ulen] = Storage::Reg(gpr(rd));
                ulen += 1;
            }
            uses[ulen] = Storage::Reg(gpr(rn));
            ulen += 1;
            let out = b.intrinsic(
                op,
                &[x, m],
                &defs[..dlen],
                &uses[..ulen],
                false,
                false,
                op.starts_with("AUT"),
                Width::W64,
            );
            write_zr(b, rd, out);
            true
        }
        "PACIZA" | "PACIZB" | "PACDZA" | "PACDZB" | "AUTIZA" | "AUTIZB" | "AUTDZA" | "AUTDZB"
        | "XPACI" | "XPACD" => {
            let x = read_zr(b, rd, Width::W64);
            let mut defs = [Storage::Reg(gpr(0)); 1];
            let mut dlen = 0usize;
            let mut uses = [Storage::Reg(gpr(0)); 1];
            let mut ulen = 0usize;
            if rd != 31 {
                defs[dlen] = Storage::Reg(gpr(rd));
                dlen += 1;
                uses[ulen] = Storage::Reg(gpr(rd));
                ulen += 1;
            }
            let out = b.intrinsic(
                op,
                &[x],
                &defs[..dlen],
                &uses[..ulen],
                false,
                false,
                op.starts_with("AUT"),
                Width::W64,
            );
            write_zr(b, rd, out);
            true
        }
        _ => false,
    }
}

fn lift_dp_2src(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    if !matches!(
        op,
        "UDIV" | "SDIV" | "LSLV" | "LSRV" | "ASRV" | "RORV" | "SMAX" | "SMIN" | "UMAX" | "UMIN"
    ) {
        return false;
    }
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let mask = u64::from(width.bits() - 1);
    let rm = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let a = read_zr(b, rn, width);
    let m = read_zr(b, rm, width);
    let res = match op {
        "UDIV" => b.udiv(a, m),
        "SDIV" => b.sdiv(a, m),
        "LSLV" => {
            let mask_v = b.const_u64(width, mask);
            let amt = b.and(m, mask_v);
            b.shl(a, amt)
        }
        "LSRV" => {
            let mask_v = b.const_u64(width, mask);
            let amt = b.and(m, mask_v);
            b.lshr(a, amt)
        }
        "ASRV" => {
            let mask_v = b.const_u64(width, mask);
            let amt = b.and(m, mask_v);
            b.ashr(a, amt)
        }
        "RORV" => {
            let mask_v = b.const_u64(width, mask);
            let amt = b.and(m, mask_v);
            b.ror(a, amt)
        }
        "SMAX" => {
            let c = b.sle(m, a);
            b.select(c, a, m)
        }
        "SMIN" => {
            let c = b.sle(a, m);
            b.select(c, a, m)
        }
        "UMAX" => {
            let c = b.ule(m, a);
            b.select(c, a, m)
        }
        "UMIN" => {
            let c = b.ule(a, m);
            b.select(c, a, m)
        }
        _ => return false,
    };
    write_zr(b, rd, res);
    true
}

fn lift_dp_3src(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let width = int_width(sf);
    let rm = (w >> 16) & 31;
    let ra = (w >> 10) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let res = match op {
        "MADD" => {
            let n = read_zr(b, rn, width);
            let m = read_zr(b, rm, width);
            let a = read_zr(b, ra, width);
            let p = b.mul(n, m);
            b.add(a, p)
        }
        "MSUB" => {
            let n = read_zr(b, rn, width);
            let m = read_zr(b, rm, width);
            let a = read_zr(b, ra, width);
            let p = b.mul(n, m);
            b.sub(a, p)
        }
        "SMADDL" => {
            let n = read_zr(b, rn, Width::W32);
            let m = read_zr(b, rm, Width::W32);
            let a = read_zr(b, ra, Width::W64);
            let ne = b.sext(n, Width::W64);
            let me = b.sext(m, Width::W64);
            let p = b.mul(ne, me);
            b.add(a, p)
        }
        "SMSUBL" => {
            let n = read_zr(b, rn, Width::W32);
            let m = read_zr(b, rm, Width::W32);
            let a = read_zr(b, ra, Width::W64);
            let ne = b.sext(n, Width::W64);
            let me = b.sext(m, Width::W64);
            let p = b.mul(ne, me);
            b.sub(a, p)
        }
        "UMADDL" => {
            let n = read_zr(b, rn, Width::W32);
            let m = read_zr(b, rm, Width::W32);
            let a = read_zr(b, ra, Width::W64);
            let ne = b.zext(n, Width::W64);
            let me = b.zext(m, Width::W64);
            let p = b.mul(ne, me);
            b.add(a, p)
        }
        "UMSUBL" => {
            let n = read_zr(b, rn, Width::W32);
            let m = read_zr(b, rm, Width::W32);
            let a = read_zr(b, ra, Width::W64);
            let ne = b.zext(n, Width::W64);
            let me = b.zext(m, Width::W64);
            let p = b.mul(ne, me);
            b.sub(a, p)
        }
        "SMULH" => {
            let n = read_zr(b, rn, Width::W64);
            let m = read_zr(b, rm, Width::W64);
            b.smulh(n, m)
        }
        "UMULH" => {
            let n = read_zr(b, rn, Width::W64);
            let m = read_zr(b, rm, Width::W64);
            b.umulh(n, m)
        }
        _ => return false,
    };
    write_zr(b, rd, res);
    true
}

// --- Loads, stores, pairs, ordered, PAC loads, LSE atomics ---

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddrMode {
    Pos,
    Unscaled,
    Pre,
    Post,
    RegOff,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PairMode {
    Off,
    Pre,
    Post,
}

/// Returns `(is_fp, mem_width, signed_ext, dst_width)` for a single load/store encoding.
fn single_ldst_kind(op: &str, name: &str, w: u32) -> Option<(bool, Width, bool, Width)> {
    let vector = (w >> 26) & 1 != 0;
    if vector {
        let size = w >> 30;
        let opc = (w >> 22) & 3;
        let bits = if size == 0 && (opc & 2) != 0 {
            128
        } else {
            8u32 << size
        };
        let mw = width_from_bits(bits);
        return Some((true, mw, false, mw));
    }
    let dst_w = if has_tag(name, "_64") {
        Width::W64
    } else if has_tag(name, "_32") {
        Width::W32
    } else {
        return None;
    };
    let (mw, signed) = match op {
        "LDRB" | "LDURB" | "LDTRB" | "LDAPURB" | "LDARB" | "LDLARB" | "LDAPRB" | "STRB"
        | "STURB" | "STTRB" | "STLURB" | "STLRB" | "STLLRB" => (Width::W8, false),
        "LDRSB" | "LDURSB" | "LDTRSB" | "LDAPURSB" => (Width::W8, true),
        "LDRH" | "LDURH" | "LDTRH" | "LDAPURH" | "LDARH" | "LDLARH" | "LDAPRH" | "STRH"
        | "STURH" | "STTRH" | "STLURH" | "STLRH" | "STLLRH" => (Width::W16, false),
        "LDRSH" | "LDURSH" | "LDTRSH" | "LDAPURSH" => (Width::W16, true),
        "LDRSW" | "LDURSW" | "LDTRSW" | "LDAPURSW" => (Width::W32, true),
        "LDR" | "LDUR" | "LDTR" | "LDAPUR" | "LDAR" | "LDLAR" | "LDAPR" | "STR" | "STUR"
        | "STTR" | "STLUR" | "STLR" | "STLLR" => (dst_w, false),
        _ => return None,
    };
    Some((false, mw, signed, dst_w))
}

fn lift_loadlit(op: &str, name: &str, w: u32, va: Va, b: &mut LirBuilder) -> bool {
    if op == "PRFM" {
        return true;
    }
    let off = sext(i64::from((w >> 5) & 0x7_FFFF), 19) << 2;
    let addr_val = va.0.wrapping_add(off as u64);
    let rt = w & 31;
    let (is_fp, mw, signed, dst_w) = match (op, name) {
        ("LDRSW", _) => (false, Width::W32, true, Width::W64),
        ("LDR", n) if has_tag(n, "_32_") => (false, Width::W32, false, Width::W32),
        ("LDR", n) if has_tag(n, "_64_") => (false, Width::W64, false, Width::W64),
        ("LDR", n) if has_tag(n, "_S_") => (true, Width::W32, false, Width::W32),
        ("LDR", n) if has_tag(n, "_D_") => (true, Width::W64, false, Width::W64),
        ("LDR", n) if has_tag(n, "_Q_") => (true, Width::W128, false, Width::W128),
        _ => return false,
    };
    let addr = b.const_u64(Width::W64, addr_val);
    let loaded = b.load(addr, mw, AddrSpace::Ram);
    if is_fp {
        write_fp(b, rt, loaded);
    } else {
        let out = if mw.bits() < dst_w.bits() {
            if signed {
                b.sext(loaded, dst_w)
            } else {
                b.zext(loaded, dst_w)
            }
        } else {
            loaded
        };
        write_zr(b, rt, out);
    }
    true
}

fn lift_ldst_single(op: &str, name: &str, w: u32, mode: AddrMode, b: &mut LirBuilder) -> bool {
    if op.starts_with("PRF") || op == "RPRFM" {
        return true;
    }
    let is_store = op.starts_with("ST");
    let Some((is_fp, mw, signed, dst_w)) = single_ldst_kind(op, name, w) else {
        return false;
    };
    let rn = (w >> 5) & 31;
    let rt = w & 31;
    let scale = (mw.bytes().unwrap_or(1)).trailing_zeros();

    // Validate regoff option before emitting any IR.
    if mode == AddrMode::RegOff {
        let option = (w >> 13) & 7;
        if (option & 2) == 0 {
            return false;
        }
    }

    let base = read_sp(b, rn, Width::W64);
    let (addr, wb_addr) = match mode {
        AddrMode::Pos => {
            let disp = u64::from((w >> 10) & 0xFFF) << scale;
            let a = if disp == 0 {
                base
            } else {
                let d = b.const_u64(Width::W64, disp);
                b.add(base, d)
            };
            (a, None)
        }
        AddrMode::Unscaled => {
            let disp = sext(i64::from((w >> 12) & 0x1FF), 9);
            let a = if disp == 0 {
                base
            } else {
                let d = b.const_u64(Width::W64, disp as u64);
                b.add(base, d)
            };
            (a, None)
        }
        AddrMode::Pre => {
            let disp = sext(i64::from((w >> 12) & 0x1FF), 9);
            let d = b.const_u64(Width::W64, disp as u64);
            let a = b.add(base, d);
            (a, Some(a))
        }
        AddrMode::Post => {
            let disp = sext(i64::from((w >> 12) & 0x1FF), 9);
            let d = b.const_u64(Width::W64, disp as u64);
            let next = b.add(base, d);
            (base, Some(next))
        }
        AddrMode::RegOff => {
            let rm = (w >> 16) & 31;
            let option = (w >> 13) & 7;
            let shift = if (w >> 12) & 1 != 0 { scale } else { 0 };
            let idx = read_zr(b, rm, Width::W64);
            let off = apply_extend(b, idx, option, shift, Width::W64);
            let a = b.add(base, off);
            (a, None)
        }
    };

    if is_store {
        let val = if is_fp {
            read_fp(b, rt, mw)
        } else {
            read_zr(b, rt, mw)
        };
        b.store(addr, val, AddrSpace::Ram);
        if let Some(new_sp) = wb_addr {
            write_sp(b, rn, new_sp);
        }
    } else {
        let loaded = b.load(addr, mw, AddrSpace::Ram);
        if is_fp {
            write_fp(b, rt, loaded);
        } else {
            let out = if mw.bits() < dst_w.bits() {
                if signed {
                    b.sext(loaded, dst_w)
                } else {
                    b.zext(loaded, dst_w)
                }
            } else {
                loaded
            };
            write_zr(b, rt, out);
        }
        if let Some(new_sp) = wb_addr {
            write_sp(b, rn, new_sp);
        }
    }
    true
}

fn lift_ldstpair(op: &str, name: &str, w: u32, mode: PairMode, b: &mut LirBuilder) -> bool {
    if !matches!(op, "STP" | "LDP" | "LDPSW" | "STNP" | "LDNP") {
        return false;
    }
    let vector = (w >> 26) & 1 != 0;
    let opc = w >> 30;
    let (is_fp, mw, signed, dst_w, scale) = if vector {
        let (bits, sc) = match opc {
            0 => (32, 2),
            1 => (64, 3),
            2 => (128, 4),
            _ => return false,
        };
        let mw = width_from_bits(bits);
        (true, mw, false, mw, sc)
    } else if op == "LDPSW" {
        (false, Width::W32, true, Width::W64, 2)
    } else if has_tag(name, "_64_") {
        (false, Width::W64, false, Width::W64, 3)
    } else if has_tag(name, "_32_") {
        (false, Width::W32, false, Width::W32, 2)
    } else {
        return false;
    };
    let is_store = op.starts_with("ST");
    let rt = w & 31;
    let rn = (w >> 5) & 31;
    let rt2 = (w >> 10) & 31;
    let imm7 = sext(i64::from((w >> 15) & 0x7F), 7) << scale;
    let elem_bytes = u64::from(mw.bytes().unwrap_or(4));

    let base = read_sp(b, rn, Width::W64);
    let (addr0, wb_addr) = match mode {
        PairMode::Off => {
            let a = if imm7 == 0 {
                base
            } else {
                let d = b.const_u64(Width::W64, imm7 as u64);
                b.add(base, d)
            };
            (a, None)
        }
        PairMode::Pre => {
            let d = b.const_u64(Width::W64, imm7 as u64);
            let a = b.add(base, d);
            (a, Some(a))
        }
        PairMode::Post => {
            let d = b.const_u64(Width::W64, imm7 as u64);
            let next = b.add(base, d);
            (base, Some(next))
        }
    };
    let stride = b.const_u64(Width::W64, elem_bytes);
    let addr1 = b.add(addr0, stride);

    if is_store {
        let v0 = if is_fp {
            read_fp(b, rt, mw)
        } else {
            read_zr(b, rt, mw)
        };
        let v1 = if is_fp {
            read_fp(b, rt2, mw)
        } else {
            read_zr(b, rt2, mw)
        };
        b.store(addr0, v0, AddrSpace::Ram);
        b.store(addr1, v1, AddrSpace::Ram);
    } else {
        let l0 = b.load(addr0, mw, AddrSpace::Ram);
        let l1 = b.load(addr1, mw, AddrSpace::Ram);
        if is_fp {
            write_fp(b, rt, l0);
            write_fp(b, rt2, l1);
        } else {
            let (o0, o1) = if mw.bits() < dst_w.bits() && signed {
                (b.sext(l0, dst_w), b.sext(l1, dst_w))
            } else {
                (l0, l1)
            };
            write_zr(b, rt, o0);
            write_zr(b, rt2, o1);
        }
    }
    if let Some(new_sp) = wb_addr {
        write_sp(b, rn, new_sp);
    }
    true
}

fn lift_ldst_pac(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let s = (w >> 22) & 1;
    let wb = (w >> 11) & 1 != 0;
    let imm9 = i64::from((w >> 12) & 0x1FF);
    let imm10 = (i64::from(s) << 9) | imm9;
    let off = sext(imm10, 10) << 3;
    let rn = (w >> 5) & 31;
    let rt = w & 31;
    let ptr_v = read_sp(b, rn, Width::W64);
    let intr_name = if op == "LDRAA" { "autda" } else { "autdb" };
    let uses = [Storage::Reg(gpr(rn))];
    let auth = b.intrinsic(
        intr_name,
        &[ptr_v],
        &[],
        &uses,
        false,
        false,
        true,
        Width::W64,
    );
    let d = b.const_u64(Width::W64, off as u64);
    let addr = b.add(auth, d);
    let loaded = b.load(addr, Width::W64, AddrSpace::Ram);
    write_zr(b, rt, loaded);
    if wb {
        write_sp(b, rn, addr);
    }
    true
}

fn lift_ldapstl_writeback(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    if op != "STLR" && op != "LDAPR" {
        return false;
    }
    // In ldapstl_writeback, bits[31:30] are `10` for 32-bit and `11` for 64-bit.
    let sf = (w >> 30) == 3;
    let mw = int_width(sf);
    let bytes = if sf { 8i64 } else { 4i64 };
    let rn = (w >> 5) & 31;
    let rt = w & 31;
    let base = read_sp(b, rn, Width::W64);
    if op == "STLR" {
        let d = b.const_u64(Width::W64, (-bytes) as u64);
        let addr = b.add(base, d);
        let v = read_zr(b, rt, mw);
        b.store(addr, v, AddrSpace::Ram);
        write_sp(b, rn, addr);
        true
    } else if op == "LDAPR" {
        let loaded = b.load(base, mw, AddrSpace::Ram);
        write_zr(b, rt, loaded);
        let d = b.const_u64(Width::W64, bytes as u64);
        let next = b.add(base, d);
        write_sp(b, rn, next);
        true
    } else {
        false
    }
}

fn lift_ldstord(op: &str, w: u32, b: &mut LirBuilder) -> bool {
    let (is_store, mw) = match op {
        "LDARB" | "LDLARB" => (false, Width::W8),
        "LDARH" | "LDLARH" => (false, Width::W16),
        "LDAR" | "LDLAR" => (
            false,
            if (w >> 30) == 3 {
                Width::W64
            } else {
                Width::W32
            },
        ),
        "STLRB" | "STLLRB" => (true, Width::W8),
        "STLRH" | "STLLRH" => (true, Width::W16),
        "STLR" | "STLLR" => (
            true,
            if (w >> 30) == 3 {
                Width::W64
            } else {
                Width::W32
            },
        ),
        _ => return false,
    };
    let rn = (w >> 5) & 31;
    let rt = w & 31;
    let addr = read_sp(b, rn, Width::W64);
    if is_store {
        let v = read_zr(b, rt, mw);
        b.store(addr, v, AddrSpace::Ram);
    } else {
        let loaded = b.load(addr, mw, AddrSpace::Ram);
        write_zr(b, rt, loaded);
    }
    true
}

fn lift_memop(op: &str, name: &str, w: u32, b: &mut LirBuilder) -> bool {
    // Exclude 128-bit paired atomics and RCW memory ops.
    if has_tag(name, "_128") || op.starts_with("RCW") {
        return false;
    }
    let size = w >> 30;
    let mw = width_from_bits(8u32 << size);
    let rn = (w >> 5) & 31;
    let rt = w & 31;
    if matches!(op, "LDAPR" | "LDAPRB" | "LDAPRH") {
        let addr = read_sp(b, rn, Width::W64);
        let loaded = b.load(addr, mw, AddrSpace::Ram);
        write_zr(b, rt, loaded);
        return true;
    }
    // Strip optional trailing size (`B`/`H`), then acquire/release (`A`/`L`/`AL`).
    let without_sz = op.trim_end_matches(['B', 'H']);
    let base_op = without_sz.trim_end_matches(['A', 'L']);
    if !matches!(
        base_op,
        "LDADD" | "LDCLR" | "LDEOR" | "LDSET" | "LDSMAX" | "LDSMIN" | "LDUMAX" | "LDUMIN" | "SWP"
    ) {
        return false;
    }
    let rs = (w >> 16) & 31;
    let addr = read_sp(b, rn, Width::W64);
    let src = read_zr(b, rs, mw);
    let old = b.load(addr, mw, AddrSpace::Ram);
    let new_val = if base_op.starts_with("LDADD") {
        b.add(old, src)
    } else if base_op.starts_with("LDCLR") {
        let ns = b.not(src);
        b.and(old, ns)
    } else if base_op.starts_with("LDEOR") {
        b.xor(old, src)
    } else if base_op.starts_with("LDSET") {
        b.or(old, src)
    } else if base_op.starts_with("LDSMAX") {
        let c = b.sle(src, old);
        b.select(c, old, src)
    } else if base_op.starts_with("LDSMIN") {
        let c = b.sle(old, src);
        b.select(c, old, src)
    } else if base_op.starts_with("LDUMAX") {
        let c = b.ule(src, old);
        b.select(c, old, src)
    } else if base_op.starts_with("LDUMIN") {
        let c = b.ule(old, src);
        b.select(c, old, src)
    } else {
        // SWP*
        src
    };
    b.store(addr, new_val, AddrSpace::Ram);
    write_zr(b, rt, old);
    true
}

fn lift_cas(w: u32, b: &mut LirBuilder) -> bool {
    let size = w >> 30;
    let mw = width_from_bits(8u32 << size);
    let rs = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rt = w & 31;
    let addr = read_sp(b, rn, Width::W64);
    let cmp_val = read_zr(b, rs, mw);
    let new_val = read_zr(b, rt, mw);
    let old = b.load(addr, mw, AddrSpace::Ram);
    let matched = b.eq(old, cmp_val);
    let store_val = b.select(matched, new_val, old);
    b.store(addr, store_val, AddrSpace::Ram);
    // CAS writes the previously loaded memory value back into Rs (not Rt).
    write_zr(b, rs, old);
    true
}

fn lift_casp(w: u32, b: &mut LirBuilder) -> bool {
    let is_64 = (w >> 30) & 1 != 0;
    let ew = int_width(is_64);
    let tot_w = if is_64 { Width::W128 } else { Width::W64 };
    let rs = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rt = w & 31;
    if (rs & 1) != 0 || (rt & 1) != 0 {
        return false;
    }
    let addr = read_sp(b, rn, Width::W64);
    let cmp_lo = read_zr(b, rs, ew);
    let cmp_hi = read_zr(b, rs + 1, ew);
    let cmp_pair = b.concat(cmp_hi, cmp_lo);
    let new_lo = read_zr(b, rt, ew);
    let new_hi = read_zr(b, rt + 1, ew);
    let new_pair = b.concat(new_hi, new_lo);
    let old = b.load(addr, tot_w, AddrSpace::Ram);
    let matched = b.eq(old, cmp_pair);
    let store_val = b.select(matched, new_pair, old);
    b.store(addr, store_val, AddrSpace::Ram);
    let old_lo = b.extract(old, 0, ew);
    let old_hi = b.extract(old, ew.bits(), ew);
    write_zr(b, rs, old_lo);
    write_zr(b, rs + 1, old_hi);
    true
}

// --- Scalar IEEE-754 floating-point (S = W32, D = W64) ---

fn fp_width_from_type(w: u32) -> Option<Width> {
    match (w >> 22) & 3 {
        0 => Some(Width::W32),
        1 => Some(Width::W64),
        _ => None, // H (f16) and reserved stay intrinsic
    }
}

fn lift_floatdp1(op: &str, name: &str, w: u32, b: &mut LirBuilder) -> bool {
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    if op == "FCVT" {
        let dst_w = match name {
            "FCVT_DS_floatdp1" => Width::W64,
            "FCVT_SD_floatdp1" => Width::W32,
            _ => return false,
        };
        let src = read_fp(b, rn, fw);
        let res = b.fcvt_float(src, dst_w, FpNaNPolicy::Arm64);
        write_fp(b, rd, res);
        return true;
    }
    if !matches!(
        op,
        "FMOV"
            | "FABS"
            | "FNEG"
            | "FSQRT"
            | "FRINTN"
            | "FRINTI"
            | "FRINTX"
            | "FRINTP"
            | "FRINTM"
            | "FRINTZ"
            | "FRINTA"
    ) {
        return false;
    }
    let src = read_fp(b, rn, fw);
    let res = match op {
        "FMOV" => src,
        "FABS" => b.fabs(src),
        "FNEG" => b.fneg(src),
        "FSQRT" => b.fsqrt(src, FpNaNPolicy::Arm64),
        "FRINTN" | "FRINTI" => b.fround(src, FpRound::NearestEven, FpNaNPolicy::Arm64),
        "FRINTX" => b.fround(src, FpRound::NearestEven, FpNaNPolicy::Arm64),
        "FRINTP" => b.fround(src, FpRound::Ceil, FpNaNPolicy::Arm64),
        "FRINTM" => b.fround(src, FpRound::Floor, FpNaNPolicy::Arm64),
        "FRINTZ" => b.fround(src, FpRound::TowardZero, FpNaNPolicy::Arm64),
        "FRINTA" => b.fround(src, FpRound::NearestAway, FpNaNPolicy::Arm64),
        _ => return false,
    };
    write_fp(b, rd, res);
    true
}

fn lift_floatdp2(op: &str, _name: &str, w: u32, b: &mut LirBuilder) -> bool {
    if !matches!(
        op,
        "FMUL" | "FDIV" | "FADD" | "FSUB" | "FMAX" | "FMIN" | "FMAXNM" | "FMINNM" | "FNMUL"
    ) {
        return false;
    }
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let rm = (w >> 16) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let a = read_fp(b, rn, fw);
    let m = read_fp(b, rm, fw);
    let res = match op {
        "FMUL" => b.fmul(a, m, FpNaNPolicy::Arm64),
        "FDIV" => b.fdiv(a, m, FpNaNPolicy::Arm64),
        "FADD" => b.fadd(a, m, FpNaNPolicy::Arm64),
        "FSUB" => b.fsub(a, m, FpNaNPolicy::Arm64),
        "FMAX" => b.fmax(a, m, FpMinMax::IeeePropagateNaN, FpNaNPolicy::Arm64),
        "FMIN" => b.fmin(a, m, FpMinMax::IeeePropagateNaN, FpNaNPolicy::Arm64),
        "FMAXNM" => b.fmax(a, m, FpMinMax::IeeeNum, FpNaNPolicy::Arm64),
        "FMINNM" => b.fmin(a, m, FpMinMax::IeeeNum, FpNaNPolicy::Arm64),
        "FNMUL" => {
            let p = b.fmul(a, m, FpNaNPolicy::Arm64);
            b.fneg(p)
        }
        _ => return false,
    };
    write_fp(b, rd, res);
    true
}

fn lift_floatdp3(op: &str, _name: &str, w: u32, b: &mut LirBuilder) -> bool {
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let rm = (w >> 16) & 31;
    let ra = (w >> 10) & 31;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let n = read_fp(b, rn, fw);
    let m = read_fp(b, rm, fw);
    let a = read_fp(b, ra, fw);
    let res = match op {
        "FMADD" => b.fmadd(n, m, a, FpNaNPolicy::Arm64),
        "FMSUB" => {
            let nn = b.fneg(n);
            b.fmadd(nn, m, a, FpNaNPolicy::Arm64)
        }
        "FNMADD" => {
            let nn = b.fneg(n);
            let na = b.fneg(a);
            b.fmadd(nn, m, na, FpNaNPolicy::Arm64)
        }
        "FNMSUB" => {
            let na = b.fneg(a);
            b.fmadd(n, m, na, FpNaNPolicy::Arm64)
        }
        _ => return false,
    };
    write_fp(b, rd, res);
    true
}

fn lift_floatimm(_name: &str, w: u32, b: &mut LirBuilder) -> bool {
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let imm8 = (w >> 13) & 0xFF;
    let rd = w & 31;
    let f = fp_imm(imm8);
    let bits = if fw == Width::W32 {
        u64::from((f as f32).to_bits())
    } else {
        f.to_bits()
    };
    let v = b.const_u64(fw, bits);
    write_fp(b, rd, v);
    true
}

fn emit_fp_compare(b: &mut LirBuilder, a: ValId, rhs: ValId) -> (ValId, ValId, ValId, ValId) {
    let lt = b.fcmp(a, rhs, FpCmpKind::Lt);
    let eq = b.fcmp(a, rhs, FpCmpKind::Eq);
    let uno = b.fcmp(a, rhs, FpCmpKind::Unordered);
    let c = b.not(lt);
    (lt, eq, c, uno)
}

fn lift_floatcmp(op: &str, name: &str, w: u32, b: &mut LirBuilder) -> bool {
    if op != "FCMP" && op != "FCMPE" {
        return false;
    }
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let rn = (w >> 5) & 31;
    let a = read_fp(b, rn, fw);
    let rhs = if has_tag(name, "Z_floatcmp") {
        b.const_u64(fw, 0)
    } else {
        read_fp(b, (w >> 16) & 31, fw)
    };
    let (n, z, c, v) = emit_fp_compare(b, a, rhs);
    write_nzcv(b, n, z, c, v);
    true
}

fn lift_floatccmp(_name: &str, w: u32, b: &mut LirBuilder) -> bool {
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let rm = (w >> 16) & 31;
    let cond = (w >> 12) & 0xF;
    let rn = (w >> 5) & 31;
    let nzcv = w & 0xF;
    let c_holds = eval_cond(b, cond);
    let a = read_fp(b, rn, fw);
    let m = read_fp(b, rm, fw);
    let (n, z, c, v) = emit_fp_compare(b, a, m);
    let fn_imm = b.const_bool((nzcv >> 3) & 1 != 0);
    let fz_imm = b.const_bool((nzcv >> 2) & 1 != 0);
    let fc_imm = b.const_bool((nzcv >> 1) & 1 != 0);
    let fv_imm = b.const_bool(nzcv & 1 != 0);
    let nf = b.select(c_holds, n, fn_imm);
    let zf = b.select(c_holds, z, fz_imm);
    let cf = b.select(c_holds, c, fc_imm);
    let vf = b.select(c_holds, v, fv_imm);
    write_nzcv(b, nf, zf, cf, vf);
    true
}

fn lift_floatcsel(_name: &str, w: u32, b: &mut LirBuilder) -> bool {
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let rm = (w >> 16) & 31;
    let cond = (w >> 12) & 0xF;
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let c = eval_cond(b, cond);
    let a = read_fp(b, rn, fw);
    let m = read_fp(b, rm, fw);
    let res = b.select(c, a, m);
    write_fp(b, rd, res);
    true
}

fn lift_float2int(op: &str, name: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let int_w = int_width(sf);
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    match name {
        "FMOV_32S_float2int" | "FMOV_64D_float2int" => {
            let v = read_fp(b, rn, int_w);
            write_zr(b, rd, v);
            return true;
        }
        "FMOV_S32_float2int" | "FMOV_D64_float2int" => {
            let v = read_zr(b, rn, int_w);
            write_fp(b, rd, v);
            return true;
        }
        "FMOV_64VX_float2int" => {
            let full = b.read_reg(vreg(rn), Width::W128);
            let hi = b.extract(full, 64, Width::W64);
            write_zr(b, rd, hi);
            return true;
        }
        "FMOV_V64I_float2int" => {
            let cur = b.read_reg(vreg(rd), Width::W128);
            let lo = b.extract(cur, 0, Width::W64);
            let hi = read_zr(b, rn, Width::W64);
            let merged = b.concat(hi, lo);
            b.write_reg(vreg(rd), merged);
            return true;
        }
        _ => {}
    }
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    match op {
        "SCVTF" | "UCVTF" => {
            let src = read_zr(b, rn, int_w);
            let res = b.fcvt_int_to_float(src, op == "SCVTF", fw);
            write_fp(b, rd, res);
            true
        }
        "FCVTNS" | "FCVTNU" | "FCVTPS" | "FCVTPU" | "FCVTMS" | "FCVTMU" | "FCVTZS" | "FCVTZU"
        | "FCVTAS" | "FCVTAU" => {
            let signed = op.ends_with('S');
            let round = match op.as_bytes().get(4).copied() {
                Some(b'N') => FpRound::NearestEven,
                Some(b'P') => FpRound::Ceil,
                Some(b'M') => FpRound::Floor,
                Some(b'Z') => FpRound::TowardZero,
                Some(b'A') => FpRound::NearestAway,
                _ => return false,
            };
            let src = read_fp(b, rn, fw);
            let res = b.fcvt_float_to_int(src, signed, int_w, round, FpCvtMode::Arm64Saturating);
            write_zr(b, rd, res);
            true
        }
        _ => false,
    }
}

fn lift_float2fix(op: &str, _name: &str, w: u32, b: &mut LirBuilder) -> bool {
    let sf = (w >> 31) != 0;
    let int_w = int_width(sf);
    let Some(fw) = fp_width_from_type(w) else {
        return false;
    };
    let scale = (w >> 10) & 0x3F;
    let fbits = 64u32.saturating_sub(scale);
    let max_fbits = u32::from(int_w.bits());
    if fbits == 0 || fbits > max_fbits {
        return false;
    }
    let rn = (w >> 5) & 31;
    let rd = w & 31;
    let signed = op == "SCVTF" || op == "FCVTZS";
    match op {
        "SCVTF" | "UCVTF" => {
            // Exact power-of-two factor: zero extra rounding.
            let factor_bits = if fw == Width::W32 {
                let exp = (127i32 - fbits as i32) as u32;
                u64::from(exp << 23)
            } else {
                let exp = (1023i32 - fbits as i32) as u64;
                exp << 52
            };
            let src = read_zr(b, rn, int_w);
            let flt = b.fcvt_int_to_float(src, signed, fw);
            let factor = b.const_u64(fw, factor_bits);
            let res = b.fmul(flt, factor, FpNaNPolicy::Arm64);
            write_fp(b, rd, res);
            true
        }
        "FCVTZS" | "FCVTZU" => {
            // Exact power-of-two factor: 2^(+fbits) is exact in f32 (fbits <= 64 < 127) and f64.
            let factor_bits = if fw == Width::W32 {
                let exp = (127i32 + fbits as i32) as u32;
                u64::from(exp << 23)
            } else {
                let exp = (1023i32 + fbits as i32) as u64;
                exp << 52
            };
            let src = read_fp(b, rn, fw);
            let factor = b.const_u64(fw, factor_bits);
            let scaled = b.fmul(src, factor, FpNaNPolicy::Arm64);
            let res = b.fcvt_float_to_int(
                scaled,
                signed,
                int_w,
                FpRound::TowardZero,
                FpCvtMode::Arm64Saturating,
            );
            write_zr(b, rd, res);
            true
        }
        _ => false,
    }
}

// --- Sound fallback intrinsic ---

fn emit_intrinsic(name: &str, w: u32, b: &mut LirBuilder) {
    let op = mnemonic(name);
    let rd = w & 31;
    let rn = (w >> 5) & 31;
    let rm = (w >> 16) & 31;
    let rt2 = (w >> 10) & 31;

    let mut defs_buf = [Storage::Reg(Reg(0)); 12];
    let mut dlen = 0usize;
    let mut uses_buf = [Storage::Reg(Reg(0)); 12];
    let mut ulen = 0usize;

    let mut push_def = |s: Storage| {
        if dlen < defs_buf.len() {
            defs_buf[dlen] = s;
            dlen += 1;
        }
    };
    let mut push_use = |s: Storage| {
        if ulen < uses_buf.len() {
            uses_buf[ulen] = s;
            ulen += 1;
        }
    };

    let mut reads_mem = false;
    let mut writes_mem = false;
    let mut may_trap = false;

    if suffix_after(name, "_barriers") {
        reads_mem = true;
        writes_mem = true;
    } else if suffix_after(name, "_exception") {
        may_trap = true;
        reads_mem = true;
        writes_mem = true;
    } else if has_tag(name, "_ldst") || has_tag(name, "_memop") || has_tag(name, "comswap") {
        let is_store = op.starts_with("ST");
        let is_atomic = has_tag(name, "_memop") || has_tag(name, "comswap");
        reads_mem = !is_store || is_atomic;
        writes_mem = is_store || is_atomic;
        push_use(Storage::Reg(gpr(rn)));
        if op == "LD64B" || op.starts_with("ST64B") {
            for k in 0..8u32 {
                let r = rd + k;
                if r < 31 {
                    if op == "LD64B" {
                        push_def(Storage::Reg(gpr(r)));
                    } else {
                        push_use(Storage::Reg(gpr(r)));
                    }
                }
            }
            if (op == "ST64BV" || op == "ST64BV0") && rm != 31 {
                push_def(Storage::Reg(gpr(rm)));
            }
        } else if has_tag(name, "comswappr") {
            for r in [rm, (rm + 1) & 31] {
                if r != 31 {
                    push_use(Storage::Reg(gpr(r)));
                    push_def(Storage::Reg(gpr(r)));
                }
            }
            for r in [rd, (rd + 1) & 31] {
                if r != 31 {
                    push_use(Storage::Reg(gpr(r)));
                }
            }
        } else {
            if (w >> 26) & 1 != 0 {
                if is_store {
                    push_use(Storage::Reg(vreg(rd)));
                } else {
                    push_def(Storage::Reg(vreg(rd)));
                }
                if has_tag(name, "pair") {
                    if is_store {
                        push_use(Storage::Reg(vreg(rt2)));
                    } else {
                        push_def(Storage::Reg(vreg(rt2)));
                    }
                }
            } else {
                if is_store && rd != 31 {
                    push_use(Storage::Reg(gpr(rd)));
                } else if !is_store && rd != 31 {
                    push_def(Storage::Reg(gpr(rd)));
                }
                if (has_tag(name, "pair") || has_tag(name, "_ldstexclp")) && rt2 != 31 {
                    if is_store {
                        push_use(Storage::Reg(gpr(rt2)));
                    } else {
                        push_def(Storage::Reg(gpr(rt2)));
                    }
                }
            }
            if is_atomic && rm != 31 {
                push_use(Storage::Reg(gpr(rm)));
                if has_tag(name, "comswap") {
                    push_def(Storage::Reg(gpr(rm)));
                }
            }
            if has_tag(name, "excl") && is_store && rm != 31 {
                push_def(Storage::Reg(gpr(rm)));
            }
            if has_tag(name, "pre") || has_tag(name, "post") {
                push_def(Storage::Reg(gpr(rn)));
            }
        }
    } else if name.as_bytes().first().is_some_and(u8::is_ascii_lowercase) {
        // SVE / SME: conservative vector/predicate effect.
        reads_mem = op.starts_with("ld") || op.starts_with("st");
        writes_mem = op.starts_with("st");
        may_trap = reads_mem || writes_mem;
    } else if has_tag(name, "_asimd") || has_tag(name, "_asisd") || has_tag(name, "_crypto") {
        push_def(Storage::Reg(vreg(rd)));
        push_use(Storage::Reg(vreg(rn)));
        push_use(Storage::Reg(vreg(rm)));
    } else if has_tag(name, "_float") || has_tag(name, "_sisd") {
        if has_tag(name, "cmp") {
            push_use(Storage::Reg(vreg(rn)));
            push_use(Storage::Reg(vreg(rm)));
            push_def(Storage::Flag(FLAG_N));
            push_def(Storage::Flag(FLAG_Z));
            push_def(Storage::Flag(FLAG_C));
            push_def(Storage::Flag(FLAG_V));
        } else if (has_tag(name, "_float2") || has_tag(name, "_sisd"))
            && (op == "SCVTF" || op == "UCVTF")
        {
            push_def(Storage::Reg(vreg(rd)));
            if rn != 31 {
                push_use(Storage::Reg(gpr(rn)));
            }
        } else if (has_tag(name, "_float2") || has_tag(name, "_sisd"))
            && (op.starts_with("FCVT") || op == "FJCVTZS")
        {
            if rd != 31 {
                push_def(Storage::Reg(gpr(rd)));
            }
            push_use(Storage::Reg(vreg(rn)));
            if op == "FJCVTZS" {
                push_def(Storage::Flag(FLAG_N));
                push_def(Storage::Flag(FLAG_Z));
                push_def(Storage::Flag(FLAG_C));
                push_def(Storage::Flag(FLAG_V));
            }
        } else if op == "FMOV" && has_tag(name, "_float2int") {
            if name.starts_with("FMOV_H") {
                push_def(Storage::Reg(vreg(rd)));
                if rn != 31 {
                    push_use(Storage::Reg(gpr(rn)));
                }
            } else {
                if rd != 31 {
                    push_def(Storage::Reg(gpr(rd)));
                }
                push_use(Storage::Reg(vreg(rn)));
            }
        } else {
            push_def(Storage::Reg(vreg(rd)));
            push_use(Storage::Reg(vreg(rn)));
        }
    } else if op == "MRS" || op == "SYSL" {
        if rd != 31 {
            push_def(Storage::Reg(gpr(rd)));
        }
        may_trap = true;
    } else if op == "MSR" || op == "SYS" || op == "SYSP" {
        if rd != 31 {
            push_use(Storage::Reg(gpr(rd)));
        }
        may_trap = true;
        reads_mem = true;
        writes_mem = true;
    } else if has_tag(name, "ldst") {
        reads_mem = true;
        writes_mem = true;
    } else {
        may_trap = true;
    }

    b.intrinsic(
        name,
        &[],
        &defs_buf[..dlen],
        &uses_buf[..ulen],
        reads_mem,
        writes_mem,
        may_trap,
        Width::VOID,
    );
}
