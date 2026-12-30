// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact x86-64 and x86-32 LIR lifter, register files, and calling conventions.

use fg_core::{ArchId, Endian, Va};
use fg_ir::{
    AddrSpace, CallingConvention, FlagId, FlagInfo, FpCmpKind, FpCvtMode, FpMinMax, FpNaNPolicy,
    FpRound, JumpTarget, LirBuilder, NO_SLOT, Reg, RegClass, RegInfo, RegisterFile, StackCleanup,
    Storage, TrapKind, ValId, Width,
};
use iced_x86::{
    Code, ConditionCode, Decoder, DecoderError, FlowControl, Instruction, InstructionInfoOptions,
    Mnemonic, OpAccess, OpKind, Register, RoundingControl,
};

// --- Flag IDs ---

/// Carry flag (`RFLAGS.CF`, bit 0).
pub const CF: FlagId = FlagId(0);
/// Parity flag (`RFLAGS.PF`, bit 2).
pub const PF: FlagId = FlagId(1);
/// Auxiliary carry flag (`RFLAGS.AF`, bit 4).
pub const AF: FlagId = FlagId(2);
/// Zero flag (`RFLAGS.ZF`, bit 6).
pub const ZF: FlagId = FlagId(3);
/// Sign flag (`RFLAGS.SF`, bit 7).
pub const SF: FlagId = FlagId(4);
/// Direction flag (`RFLAGS.DF`, bit 10).
pub const DF: FlagId = FlagId(5);
/// Overflow flag (`RFLAGS.OF`, bit 11).
pub const OF: FlagId = FlagId(6);

/// Architectural status/control flags modelled by the x86 lifter.
pub static X86_FLAGS: &[FlagInfo] = &[
    FlagInfo { id: CF, name: "CF" },
    FlagInfo { id: PF, name: "PF" },
    FlagInfo { id: AF, name: "AF" },
    FlagInfo { id: ZF, name: "ZF" },
    FlagInfo { id: SF, name: "SF" },
    FlagInfo { id: DF, name: "DF" },
    FlagInfo { id: OF, name: "OF" },
];

// --- Full-width register files with compile-time O(1) slot tables ---

const fn gpr_info(reg: Register, slot: u16, name: &'static str, bits: u16) -> RegInfo {
    let class = match reg {
        Register::RSP => RegClass::Sp,
        Register::RBP => RegClass::FramePtr,
        _ => RegClass::Gpr,
    };
    RegInfo {
        reg: Reg(reg as u16),
        slot,
        name,
        bits,
        class,
    }
}

const fn xmm_info(reg: Register, slot: u16, name: &'static str) -> RegInfo {
    RegInfo {
        reg: Reg(reg as u16),
        slot,
        name,
        bits: 128,
        class: RegClass::Fp,
    }
}

const fn build_slot_table(regs: &[RegInfo]) -> [u16; 256] {
    let mut table = [NO_SLOT; 256];
    let mut i = 0;
    while i < regs.len() {
        let info = regs[i];
        assert!(info.slot as usize == i, "slot index must match slice index");
        assert!((info.reg.0 as usize) < 256, "register ID exceeds table");
        table[info.reg.0 as usize] = info.slot;
        i += 1;
    }
    table
}

static X86_64_REGS: &[RegInfo] = &[
    gpr_info(Register::RAX, 0, "rax", 64),
    gpr_info(Register::RCX, 1, "rcx", 64),
    gpr_info(Register::RDX, 2, "rdx", 64),
    gpr_info(Register::RBX, 3, "rbx", 64),
    gpr_info(Register::RSP, 4, "rsp", 64),
    gpr_info(Register::RBP, 5, "rbp", 64),
    gpr_info(Register::RSI, 6, "rsi", 64),
    gpr_info(Register::RDI, 7, "rdi", 64),
    gpr_info(Register::R8, 8, "r8", 64),
    gpr_info(Register::R9, 9, "r9", 64),
    gpr_info(Register::R10, 10, "r10", 64),
    gpr_info(Register::R11, 11, "r11", 64),
    gpr_info(Register::R12, 12, "r12", 64),
    gpr_info(Register::R13, 13, "r13", 64),
    gpr_info(Register::R14, 14, "r14", 64),
    gpr_info(Register::R15, 15, "r15", 64),
    xmm_info(Register::XMM0, 16, "xmm0"),
    xmm_info(Register::XMM1, 17, "xmm1"),
    xmm_info(Register::XMM2, 18, "xmm2"),
    xmm_info(Register::XMM3, 19, "xmm3"),
    xmm_info(Register::XMM4, 20, "xmm4"),
    xmm_info(Register::XMM5, 21, "xmm5"),
    xmm_info(Register::XMM6, 22, "xmm6"),
    xmm_info(Register::XMM7, 23, "xmm7"),
    xmm_info(Register::XMM8, 24, "xmm8"),
    xmm_info(Register::XMM9, 25, "xmm9"),
    xmm_info(Register::XMM10, 26, "xmm10"),
    xmm_info(Register::XMM11, 27, "xmm11"),
    xmm_info(Register::XMM12, 28, "xmm12"),
    xmm_info(Register::XMM13, 29, "xmm13"),
    xmm_info(Register::XMM14, 30, "xmm14"),
    xmm_info(Register::XMM15, 31, "xmm15"),
];

static X86_64_SLOT_TABLE: [u16; 256] = build_slot_table(X86_64_REGS);

/// Full-width register and flag inventory for x86-64.
pub static X86_64_REG_FILE: RegisterFile = RegisterFile {
    regs: X86_64_REGS,
    slot_table: &X86_64_SLOT_TABLE,
    flags: X86_FLAGS,
    sp: Some(Reg(Register::RSP as u16)),
    fp: Some(Reg(Register::RBP as u16)),
    ptr_width: Width::W64,
    endian: Endian::Little,
    call_pushes_ret_addr: true,
};

static X86_32_REGS: &[RegInfo] = &[
    gpr_info(Register::RAX, 0, "eax", 32),
    gpr_info(Register::RCX, 1, "ecx", 32),
    gpr_info(Register::RDX, 2, "edx", 32),
    gpr_info(Register::RBX, 3, "ebx", 32),
    gpr_info(Register::RSP, 4, "esp", 32),
    gpr_info(Register::RBP, 5, "ebp", 32),
    gpr_info(Register::RSI, 6, "esi", 32),
    gpr_info(Register::RDI, 7, "edi", 32),
    xmm_info(Register::XMM0, 8, "xmm0"),
    xmm_info(Register::XMM1, 9, "xmm1"),
    xmm_info(Register::XMM2, 10, "xmm2"),
    xmm_info(Register::XMM3, 11, "xmm3"),
    xmm_info(Register::XMM4, 12, "xmm4"),
    xmm_info(Register::XMM5, 13, "xmm5"),
    xmm_info(Register::XMM6, 14, "xmm6"),
    xmm_info(Register::XMM7, 15, "xmm7"),
];

static X86_32_SLOT_TABLE: [u16; 256] = build_slot_table(X86_32_REGS);

/// Full-width register and flag inventory for x86-32.
///
/// Reuses the same `Reg` IDs as M1 (`Register::RAX`..`Register::RDI`) with
/// 32-bit widths and `eax..edi` display names.
pub static X86_32_REG_FILE: RegisterFile = RegisterFile {
    regs: X86_32_REGS,
    slot_table: &X86_32_SLOT_TABLE,
    flags: X86_FLAGS,
    sp: Some(Reg(Register::RSP as u16)),
    fp: Some(Reg(Register::RBP as u16)),
    ptr_width: Width::W32,
    endian: Endian::Little,
    call_pushes_ret_addr: true,
};

// --- Calling conventions ---

static SYSV_INT_ARGS: &[Reg] = &[
    Reg(Register::RDI as u16),
    Reg(Register::RSI as u16),
    Reg(Register::RDX as u16),
    Reg(Register::RCX as u16),
    Reg(Register::R8 as u16),
    Reg(Register::R9 as u16),
];
static SYSV_FP_ARGS: &[Reg] = &[
    Reg(Register::XMM0 as u16),
    Reg(Register::XMM1 as u16),
    Reg(Register::XMM2 as u16),
    Reg(Register::XMM3 as u16),
    Reg(Register::XMM4 as u16),
    Reg(Register::XMM5 as u16),
    Reg(Register::XMM6 as u16),
    Reg(Register::XMM7 as u16),
];
static SYSV_INT_RET: &[Reg] = &[Reg(Register::RAX as u16), Reg(Register::RDX as u16)];
static SYSV_FP_RET: &[Reg] = &[Reg(Register::XMM0 as u16), Reg(Register::XMM1 as u16)];
static SYSV_CALLEE: &[Reg] = &[
    Reg(Register::RBX as u16),
    Reg(Register::RBP as u16),
    Reg(Register::RSP as u16),
    Reg(Register::R12 as u16),
    Reg(Register::R13 as u16),
    Reg(Register::R14 as u16),
    Reg(Register::R15 as u16),
];

static WIN64_INT_ARGS: &[Reg] = &[
    Reg(Register::RCX as u16),
    Reg(Register::RDX as u16),
    Reg(Register::R8 as u16),
    Reg(Register::R9 as u16),
];
static WIN64_FP_ARGS: &[Reg] = &[
    Reg(Register::XMM0 as u16),
    Reg(Register::XMM1 as u16),
    Reg(Register::XMM2 as u16),
    Reg(Register::XMM3 as u16),
];
static WIN64_INT_RET: &[Reg] = &[Reg(Register::RAX as u16)];
static WIN64_FP_RET: &[Reg] = &[Reg(Register::XMM0 as u16)];
static WIN64_CALLEE: &[Reg] = &[
    Reg(Register::RBX as u16),
    Reg(Register::RBP as u16),
    Reg(Register::RSP as u16),
    Reg(Register::RSI as u16),
    Reg(Register::RDI as u16),
    Reg(Register::R12 as u16),
    Reg(Register::R13 as u16),
    Reg(Register::R14 as u16),
    Reg(Register::R15 as u16),
    Reg(Register::XMM6 as u16),
    Reg(Register::XMM7 as u16),
    Reg(Register::XMM8 as u16),
    Reg(Register::XMM9 as u16),
    Reg(Register::XMM10 as u16),
    Reg(Register::XMM11 as u16),
    Reg(Register::XMM12 as u16),
    Reg(Register::XMM13 as u16),
    Reg(Register::XMM14 as u16),
    Reg(Register::XMM15 as u16),
];

static GO_X64_INT_ARGS: &[Reg] = &[
    Reg(Register::RAX as u16),
    Reg(Register::RBX as u16),
    Reg(Register::RCX as u16),
    Reg(Register::RDI as u16),
    Reg(Register::RSI as u16),
    Reg(Register::R8 as u16),
    Reg(Register::R9 as u16),
    Reg(Register::R10 as u16),
    Reg(Register::R11 as u16),
];
static GO_X64_FP_ARGS: &[Reg] = &[
    Reg(Register::XMM0 as u16),
    Reg(Register::XMM1 as u16),
    Reg(Register::XMM2 as u16),
    Reg(Register::XMM3 as u16),
    Reg(Register::XMM4 as u16),
    Reg(Register::XMM5 as u16),
    Reg(Register::XMM6 as u16),
    Reg(Register::XMM7 as u16),
    Reg(Register::XMM8 as u16),
    Reg(Register::XMM9 as u16),
    Reg(Register::XMM10 as u16),
    Reg(Register::XMM11 as u16),
    Reg(Register::XMM12 as u16),
    Reg(Register::XMM13 as u16),
    Reg(Register::XMM14 as u16),
];
static GO_X64_CALLEE: &[Reg] = &[
    Reg(Register::RBP as u16),
    Reg(Register::RSP as u16),
    Reg(Register::R14 as u16),
];
static GO_X64_ABI0_CALLEE: &[Reg] = &[Reg(Register::RBP as u16), Reg(Register::RSP as u16)];

/// Calling conventions for x86-64.
pub static X86_64_CONVS: &[CallingConvention] = &[
    CallingConvention {
        name: "sysv-amd64",
        int_args: SYSV_INT_ARGS,
        fp_args: SYSV_FP_ARGS,
        int_ret: SYSV_INT_RET,
        fp_ret: SYSV_FP_RET,
        callee_saved: SYSV_CALLEE,
        callee_saved_low: &[],
        stack_align: 16,
        shadow_space: 0,
        red_zone: 128,
        cleanup: StackCleanup::Caller,
    },
    CallingConvention {
        name: "win64",
        int_args: WIN64_INT_ARGS,
        fp_args: WIN64_FP_ARGS,
        int_ret: WIN64_INT_RET,
        fp_ret: WIN64_FP_RET,
        callee_saved: WIN64_CALLEE,
        callee_saved_low: &[],
        stack_align: 16,
        shadow_space: 32,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
    CallingConvention {
        name: "go-abi-internal",
        int_args: GO_X64_INT_ARGS,
        fp_args: GO_X64_FP_ARGS,
        int_ret: GO_X64_INT_ARGS,
        fp_ret: GO_X64_FP_ARGS,
        callee_saved: GO_X64_CALLEE,
        callee_saved_low: &[],
        stack_align: 8,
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
        callee_saved: GO_X64_ABI0_CALLEE,
        callee_saved_low: &[],
        stack_align: 8,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
];

static X86_32_INT_RET: &[Reg] = &[Reg(Register::RAX as u16), Reg(Register::RDX as u16)];
static X86_32_FASTCALL_ARGS: &[Reg] = &[Reg(Register::RCX as u16), Reg(Register::RDX as u16)];
static X86_32_THISCALL_ARGS: &[Reg] = &[Reg(Register::RCX as u16)];
static X86_32_CALLEE: &[Reg] = &[
    Reg(Register::RBX as u16),
    Reg(Register::RBP as u16),
    Reg(Register::RSP as u16),
    Reg(Register::RSI as u16),
    Reg(Register::RDI as u16),
];
static GO_X86_32_CALLEE: &[Reg] = &[Reg(Register::RBP as u16), Reg(Register::RSP as u16)];

/// Calling conventions for x86-32.
pub static X86_32_CONVS: &[CallingConvention] = &[
    CallingConvention {
        name: "cdecl",
        int_args: &[],
        fp_args: &[],
        int_ret: X86_32_INT_RET,
        fp_ret: &[],
        callee_saved: X86_32_CALLEE,
        callee_saved_low: &[],
        stack_align: 4,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
    CallingConvention {
        name: "stdcall",
        int_args: &[],
        fp_args: &[],
        int_ret: X86_32_INT_RET,
        fp_ret: &[],
        callee_saved: X86_32_CALLEE,
        callee_saved_low: &[],
        stack_align: 4,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Callee,
    },
    CallingConvention {
        name: "fastcall",
        int_args: X86_32_FASTCALL_ARGS,
        fp_args: &[],
        int_ret: X86_32_INT_RET,
        fp_ret: &[],
        callee_saved: X86_32_CALLEE,
        callee_saved_low: &[],
        stack_align: 4,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Callee,
    },
    CallingConvention {
        name: "thiscall",
        int_args: X86_32_THISCALL_ARGS,
        fp_args: &[],
        int_ret: X86_32_INT_RET,
        fp_ret: &[],
        callee_saved: X86_32_CALLEE,
        callee_saved_low: &[],
        stack_align: 4,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Callee,
    },
    CallingConvention {
        name: "go-abi0",
        int_args: &[],
        fp_args: &[],
        int_ret: &[],
        fp_ret: &[],
        callee_saved: GO_X86_32_CALLEE,
        callee_saved_low: &[],
        stack_align: 4,
        shadow_space: 0,
        red_zone: 0,
        cleanup: StackCleanup::Caller,
    },
];

// --- Helper register IDs ---

const RAX: Reg = Reg(Register::RAX as u16);
const RCX: Reg = Reg(Register::RCX as u16);
const RDX: Reg = Reg(Register::RDX as u16);
const RSP: Reg = Reg(Register::RSP as u16);
const RBP: Reg = Reg(Register::RBP as u16);
const RSI: Reg = Reg(Register::RSI as u16);
const RDI: Reg = Reg(Register::RDI as u16);

#[inline]
fn full_gpr(r: Register, bitness: u32) -> Option<Reg> {
    if !r.is_gpr() {
        return None;
    }
    let full = r.full_register();
    let id = full as u16;
    if bitness == 32 && id >= Register::R8 as u16 && id <= Register::R15 as u16 {
        return None;
    }
    Some(Reg(id))
}

#[inline]
fn xmm_exact_reg(r: Register, bitness: u32) -> Option<Reg> {
    if r < Register::XMM0 || r > Register::XMM15 {
        return None;
    }
    let idx = (r as u16) - (Register::XMM0 as u16);
    if bitness == 32 && idx >= 8 {
        return None;
    }
    Some(Reg((Register::XMM0 as u16) + idx))
}

#[inline]
fn has_evex_decorators(instr: &Instruction) -> bool {
    instr.op_mask() != Register::None
        || instr.rounding_control() != RoundingControl::None
        || instr.suppress_all_exceptions()
}

#[inline]
fn xmm_base_reg(r: Register, bitness: u32) -> Option<Reg> {
    let idx = if r >= Register::XMM0 && r <= Register::XMM15 {
        (r as u16) - (Register::XMM0 as u16)
    } else if r >= Register::YMM0 && r <= Register::YMM15 {
        (r as u16) - (Register::YMM0 as u16)
    } else if r >= Register::ZMM0 && r <= Register::ZMM15 {
        (r as u16) - (Register::ZMM0 as u16)
    } else {
        return None;
    };
    if bitness == 32 && idx >= 8 {
        return None;
    }
    Some(Reg((Register::XMM0 as u16) + idx))
}

#[inline]
fn reg_width(r: Register) -> Option<Width> {
    match r.size() {
        1 => Some(Width::W8),
        2 => Some(Width::W16),
        4 => Some(Width::W32),
        8 => Some(Width::W64),
        16 => Some(Width::W128),
        _ => None,
    }
}

#[inline]
fn is_high_byte(r: Register) -> bool {
    matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

#[inline]
fn full_width(bitness: u32) -> Width {
    if bitness == 64 {
        Width::W64
    } else {
        Width::W32
    }
}

/// Lifts a contiguous block of x86/x86-64 bytes using a single `iced_x86::Decoder`.
/// Returns the number of instructions lifted before hitting an invalid/truncated byte
/// or the end of `bytes`.
pub(crate) fn lift_bytes_into(
    arch_id: ArchId,
    bytes: &[u8],
    start_va: Va,
    bitness: u32,
    b: &mut LirBuilder,
) -> usize {
    if bitness != 32 && bitness != 64 {
        return 0;
    }
    if crate::crosses_4gib(bytes) {
        return lift_bytes_into_aligned(arch_id, bytes, start_va, bitness, b);
    }
    let mut decoder = Decoder::with_ip(bitness, bytes, start_va.0, crate::DECODER_OPTIONS);
    let mut instr = Instruction::default();
    let mut count = 0usize;
    while decoder.can_decode() {
        decoder.decode_out(&mut instr);
        if decoder.last_error() != DecoderError::None {
            break;
        }
        b.set_va(Va(instr.ip()));
        lift_instr(arch_id, &instr, bitness, b);
        count += 1;
        if instr.flow_control() != FlowControl::Next {
            break;
        }
    }
    count
}

fn lift_bytes_into_aligned(
    arch_id: ArchId,
    bytes: &[u8],
    start_va: Va,
    bitness: u32,
    b: &mut LirBuilder,
) -> usize {
    let mut scratch = crate::AlignedInsn([0u8; crate::MAX_INSN_LEN]);
    let mut instr = Instruction::default();
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset < bytes.len() {
        let chunk_len = (bytes.len() - offset).min(crate::MAX_INSN_LEN);
        scratch.0[..chunk_len].copy_from_slice(&bytes[offset..offset + chunk_len]);
        let ip = start_va.0.wrapping_add(offset as u64);
        let mut decoder =
            Decoder::with_ip(bitness, &scratch.0[..chunk_len], ip, crate::DECODER_OPTIONS);
        decoder.decode_out(&mut instr);
        if decoder.last_error() != DecoderError::None {
            break;
        }
        b.set_va(Va(instr.ip()));
        lift_instr(arch_id, &instr, bitness, b);
        offset += instr.len();
        count += 1;
        if instr.flow_control() != FlowControl::Next {
            break;
        }
    }
    count
}

/// Lifts up to `max_insns` contiguous x86/x86-64 instructions using a single
/// `iced_x86::Decoder`, returning `(insns_lifted, bytes_consumed)`.
///
/// Stops on decode error, `max_insns`, or as soon as the current micro-block
/// is terminated (calls do NOT terminate a block).
pub(crate) fn lift_block_into(
    arch_id: ArchId,
    bytes: &[u8],
    start_va: Va,
    bitness: u32,
    max_insns: u32,
    b: &mut LirBuilder,
) -> (u32, usize) {
    if (bitness != 32 && bitness != 64) || max_insns == 0 {
        return (0, 0);
    }
    if crate::crosses_4gib(bytes) {
        return lift_block_into_aligned(arch_id, bytes, start_va, bitness, max_insns, b);
    }
    let mut decoder = Decoder::with_ip(bitness, bytes, start_va.0, crate::DECODER_OPTIONS);
    let mut instr = Instruction::default();
    let mut count = 0u32;
    let mut consumed = 0usize;
    while count < max_insns && decoder.can_decode() {
        decoder.decode_out(&mut instr);
        if decoder.last_error() != DecoderError::None {
            break;
        }
        b.set_va(Va(instr.ip()));
        if !lift_instr(arch_id, &instr, bitness, b) {
            break;
        }
        consumed = instr.next_ip().wrapping_sub(start_va.0) as usize;
        count += 1;
        if b.current_block_is_terminated() {
            break;
        }
    }
    (count, consumed)
}

fn lift_block_into_aligned(
    arch_id: ArchId,
    bytes: &[u8],
    start_va: Va,
    bitness: u32,
    max_insns: u32,
    b: &mut LirBuilder,
) -> (u32, usize) {
    let mut scratch = crate::AlignedInsn([0u8; crate::MAX_INSN_LEN]);
    let mut instr = Instruction::default();
    let mut count = 0u32;
    let mut offset = 0usize;
    while count < max_insns && offset < bytes.len() {
        let chunk_len = (bytes.len() - offset).min(crate::MAX_INSN_LEN);
        scratch.0[..chunk_len].copy_from_slice(&bytes[offset..offset + chunk_len]);
        let ip = start_va.0.wrapping_add(offset as u64);
        let mut decoder =
            Decoder::with_ip(bitness, &scratch.0[..chunk_len], ip, crate::DECODER_OPTIONS);
        decoder.decode_out(&mut instr);
        if decoder.last_error() != DecoderError::None {
            break;
        }
        b.set_va(Va(instr.ip()));
        if !lift_instr(arch_id, &instr, bitness, b) {
            break;
        }
        offset += instr.len();
        count += 1;
        if b.current_block_is_terminated() {
            break;
        }
    }
    (count, offset)
}

/// Lifts a single decoded `iced_x86::Instruction` into `b`.
/// Returns `false` only for unsupported modes (e.g. 16-bit).
pub(crate) fn lift_instr(
    _arch_id: ArchId,
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
) -> bool {
    if bitness != 32 && bitness != 64 {
        return false;
    }
    let m = instr.mnemonic();
    let lifted = match m {
        // --- No-ops & hints ---
        Mnemonic::Nop
        | Mnemonic::Endbr64
        | Mnemonic::Endbr32
        | Mnemonic::Fnop
        | Mnemonic::Pause
        | Mnemonic::Prefetch
        | Mnemonic::Prefetcht0
        | Mnemonic::Prefetcht1
        | Mnemonic::Prefetcht2
        | Mnemonic::Prefetchnta
        | Mnemonic::Prefetchw
        | Mnemonic::Prefetchwt1 => true,

        // --- Data movement ---
        Mnemonic::Mov => lift_mov(instr, bitness, b),
        Mnemonic::Movzx => lift_mov_ext(instr, bitness, b, false),
        Mnemonic::Movsx | Mnemonic::Movsxd => lift_mov_ext(instr, bitness, b, true),
        Mnemonic::Lea => lift_lea(instr, bitness, b),
        Mnemonic::Xchg => lift_xchg(instr, bitness, b),
        Mnemonic::Bswap => lift_bswap(instr, bitness, b),
        Mnemonic::Movbe => lift_movbe(instr, bitness, b),
        Mnemonic::Cmova
        | Mnemonic::Cmovae
        | Mnemonic::Cmovb
        | Mnemonic::Cmovbe
        | Mnemonic::Cmove
        | Mnemonic::Cmovg
        | Mnemonic::Cmovge
        | Mnemonic::Cmovl
        | Mnemonic::Cmovle
        | Mnemonic::Cmovne
        | Mnemonic::Cmovno
        | Mnemonic::Cmovnp
        | Mnemonic::Cmovns
        | Mnemonic::Cmovo
        | Mnemonic::Cmovp
        | Mnemonic::Cmovs => lift_cmov(instr, bitness, b),
        Mnemonic::Seta
        | Mnemonic::Setae
        | Mnemonic::Setb
        | Mnemonic::Setbe
        | Mnemonic::Sete
        | Mnemonic::Setg
        | Mnemonic::Setge
        | Mnemonic::Setl
        | Mnemonic::Setle
        | Mnemonic::Setne
        | Mnemonic::Setno
        | Mnemonic::Setnp
        | Mnemonic::Setns
        | Mnemonic::Seto
        | Mnemonic::Setp
        | Mnemonic::Sets => lift_setcc(instr, bitness, b),
        Mnemonic::Cbw => lift_sign_conv(b, bitness, Register::AL, Register::AX),
        Mnemonic::Cwde => lift_sign_conv(b, bitness, Register::AX, Register::EAX),
        Mnemonic::Cdqe => lift_sign_conv(b, bitness, Register::EAX, Register::RAX),
        Mnemonic::Cwd => lift_sign_split(b, bitness, Register::AX, Register::DX),
        Mnemonic::Cdq => lift_sign_split(b, bitness, Register::EAX, Register::EDX),
        Mnemonic::Cqo => lift_sign_split(b, bitness, Register::RAX, Register::RDX),

        // --- Stack & flags ---
        Mnemonic::Push => lift_push(instr, bitness, b),
        Mnemonic::Pop => lift_pop(instr, bitness, b),
        Mnemonic::Pusha if bitness == 32 => lift_pusha(b, Width::W16),
        Mnemonic::Pushad if bitness == 32 => lift_pusha(b, Width::W32),
        Mnemonic::Popa if bitness == 32 => lift_popa(b, Width::W16),
        Mnemonic::Popad if bitness == 32 => lift_popa(b, Width::W32),
        Mnemonic::Leave => lift_leave(instr, bitness, b),
        Mnemonic::Enter => lift_enter(instr, bitness, b),
        Mnemonic::Pushf => lift_pushf(b, bitness, Width::W16),
        Mnemonic::Pushfd => lift_pushf(b, bitness, Width::W32),
        Mnemonic::Pushfq => lift_pushf(b, bitness, Width::W64),
        Mnemonic::Popf => lift_popf(b, bitness, Width::W16),
        Mnemonic::Popfd => lift_popf(b, bitness, Width::W32),
        Mnemonic::Popfq => lift_popf(b, bitness, Width::W64),
        Mnemonic::Lahf => lift_lahf(b, bitness),
        Mnemonic::Sahf => lift_sahf(b, bitness),
        Mnemonic::Clc => {
            let z = b.const_bool(false);
            b.write_flag(CF, z);
            true
        }
        Mnemonic::Stc => {
            let o = b.const_bool(true);
            b.write_flag(CF, o);
            true
        }
        Mnemonic::Cmc => {
            let c = b.read_flag(CF);
            let n = b.not(c);
            b.write_flag(CF, n);
            true
        }
        Mnemonic::Cld => {
            let z = b.const_bool(false);
            b.write_flag(DF, z);
            true
        }
        Mnemonic::Std => {
            let o = b.const_bool(true);
            b.write_flag(DF, o);
            true
        }
        Mnemonic::Salc if bitness == 32 => {
            let cf = b.read_flag(CF);
            let ff = b.const_u64(Width::W8, 0xFF);
            let z = b.const_u64(Width::W8, 0);
            let v = b.select(cf, ff, z);
            write_gpr(b, Register::AL, v, bitness)
        }

        // --- Integer ALU & atomics ---
        Mnemonic::Add => lift_add_sub(instr, bitness, b, AluKind::Add, true),
        Mnemonic::Adc => lift_add_sub(instr, bitness, b, AluKind::Adc, true),
        Mnemonic::Sub => lift_add_sub(instr, bitness, b, AluKind::Sub, true),
        Mnemonic::Sbb => lift_add_sub(instr, bitness, b, AluKind::Sbb, true),
        Mnemonic::Cmp => lift_add_sub(instr, bitness, b, AluKind::Sub, false),
        Mnemonic::Inc => lift_inc_dec(instr, bitness, b, false),
        Mnemonic::Dec => lift_inc_dec(instr, bitness, b, true),
        Mnemonic::Neg => lift_neg(instr, bitness, b),
        Mnemonic::And => lift_logic(instr, bitness, b, LogicKind::And, true),
        Mnemonic::Or => lift_logic(instr, bitness, b, LogicKind::Or, true),
        Mnemonic::Xor => lift_logic(instr, bitness, b, LogicKind::Xor, true),
        Mnemonic::Test => lift_logic(instr, bitness, b, LogicKind::And, false),
        Mnemonic::Not => lift_not(instr, bitness, b),
        Mnemonic::Mul => lift_mul(instr, bitness, b),
        Mnemonic::Imul => lift_imul(instr, bitness, b),
        Mnemonic::Div => lift_div(instr, bitness, b, false),
        Mnemonic::Idiv => lift_div(instr, bitness, b, true),
        Mnemonic::Xadd => lift_xadd(instr, bitness, b),
        Mnemonic::Cmpxchg => lift_cmpxchg(instr, bitness, b),
        Mnemonic::Cmpxchg8b => lift_cmpxchg_wide(instr, bitness, b, Width::W32, Width::W64),
        Mnemonic::Cmpxchg16b => lift_cmpxchg_wide(instr, bitness, b, Width::W64, Width::W128),

        // --- Shifts, rotates & double shifts ---
        Mnemonic::Shl | Mnemonic::Sal => lift_shift(instr, bitness, b, ShiftKind::Shl),
        Mnemonic::Shr => lift_shift(instr, bitness, b, ShiftKind::Shr),
        Mnemonic::Sar => lift_shift(instr, bitness, b, ShiftKind::Sar),
        Mnemonic::Rol => lift_rotate(instr, bitness, b, false),
        Mnemonic::Ror => lift_rotate(instr, bitness, b, true),
        Mnemonic::Rcl => lift_rotate_carry(instr, bitness, b, false),
        Mnemonic::Rcr => lift_rotate_carry(instr, bitness, b, true),
        Mnemonic::Shld => lift_double_shift(instr, bitness, b, false),
        Mnemonic::Shrd => lift_double_shift(instr, bitness, b, true),

        // --- Bit ops, BMI1, BMI2, ADX ---
        Mnemonic::Bt => lift_bt(instr, bitness, b, BtKind::Test),
        Mnemonic::Bts => lift_bt(instr, bitness, b, BtKind::Set),
        Mnemonic::Btr => lift_bt(instr, bitness, b, BtKind::Reset),
        Mnemonic::Btc => lift_bt(instr, bitness, b, BtKind::Complement),
        Mnemonic::Bsf => lift_bit_scan(instr, bitness, b, false),
        Mnemonic::Bsr => lift_bit_scan(instr, bitness, b, true),
        Mnemonic::Tzcnt => lift_cnt_zero(instr, bitness, b, false),
        Mnemonic::Lzcnt => lift_cnt_zero(instr, bitness, b, true),
        Mnemonic::Popcnt => lift_popcnt(instr, bitness, b),
        Mnemonic::Andn => lift_andn(instr, bitness, b),
        Mnemonic::Bextr => lift_bextr(instr, bitness, b),
        Mnemonic::Blsi => lift_bmi_unary(instr, bitness, b, BmiUnary::Blsi),
        Mnemonic::Blsmsk => lift_bmi_unary(instr, bitness, b, BmiUnary::Blsmsk),
        Mnemonic::Blsr => lift_bmi_unary(instr, bitness, b, BmiUnary::Blsr),
        Mnemonic::Bzhi => lift_bzhi(instr, bitness, b),
        Mnemonic::Mulx => lift_mulx(instr, bitness, b),
        Mnemonic::Rorx => lift_rorx(instr, bitness, b),
        Mnemonic::Shlx => lift_shiftx(instr, bitness, b, ShiftKind::Shl),
        Mnemonic::Shrx => lift_shiftx(instr, bitness, b, ShiftKind::Shr),
        Mnemonic::Sarx => lift_shiftx(instr, bitness, b, ShiftKind::Sar),
        Mnemonic::Adcx => lift_adx(instr, bitness, b, CF),
        Mnemonic::Adox => lift_adx(instr, bitness, b, OF),

        // --- Control flow & traps ---
        Mnemonic::Jmp => lift_jmp(instr, bitness, b),
        Mnemonic::Ja
        | Mnemonic::Jae
        | Mnemonic::Jb
        | Mnemonic::Jbe
        | Mnemonic::Je
        | Mnemonic::Jg
        | Mnemonic::Jge
        | Mnemonic::Jl
        | Mnemonic::Jle
        | Mnemonic::Jne
        | Mnemonic::Jno
        | Mnemonic::Jnp
        | Mnemonic::Jns
        | Mnemonic::Jo
        | Mnemonic::Jp
        | Mnemonic::Js => lift_jcc(instr, b),
        Mnemonic::Jcxz => lift_jrcxz(instr, bitness, b, Width::W16),
        Mnemonic::Jecxz => lift_jrcxz(instr, bitness, b, Width::W32),
        Mnemonic::Jrcxz => lift_jrcxz(instr, bitness, b, Width::W64),
        Mnemonic::Loop => lift_loop(instr, bitness, b, LoopKind::Plain),
        Mnemonic::Loope => lift_loop(instr, bitness, b, LoopKind::Equal),
        Mnemonic::Loopne => lift_loop(instr, bitness, b, LoopKind::NotEqual),
        Mnemonic::Call => lift_call(instr, bitness, b),
        Mnemonic::Ret => lift_ret(instr, bitness, b),
        Mnemonic::Ud2 => {
            b.trap(TrapKind::Illegal);
            true
        }
        Mnemonic::Int3 => {
            b.trap(TrapKind::Breakpoint);
            true
        }
        Mnemonic::Into if bitness == 32 => {
            let of = b.read_flag(OF);
            let trap_lbl = b.new_label();
            let ok_lbl = b.new_label();
            b.branch(of, JumpTarget::Local(trap_lbl), JumpTarget::Local(ok_lbl));
            b.bind_label(trap_lbl);
            b.trap(TrapKind::Overflow);
            b.bind_label(ok_lbl);
            true
        }

        // --- String instructions ---
        Mnemonic::Movsb => lift_string(instr, bitness, b, StringKind::Movs, Width::W8),
        Mnemonic::Movsw => lift_string(instr, bitness, b, StringKind::Movs, Width::W16),
        Mnemonic::Movsd if is_string_movsd(instr) => {
            lift_string(instr, bitness, b, StringKind::Movs, Width::W32)
        }
        Mnemonic::Movsq => lift_string(instr, bitness, b, StringKind::Movs, Width::W64),
        Mnemonic::Stosb => lift_string(instr, bitness, b, StringKind::Stos, Width::W8),
        Mnemonic::Stosw => lift_string(instr, bitness, b, StringKind::Stos, Width::W16),
        Mnemonic::Stosd => lift_string(instr, bitness, b, StringKind::Stos, Width::W32),
        Mnemonic::Stosq => lift_string(instr, bitness, b, StringKind::Stos, Width::W64),
        Mnemonic::Lodsb => lift_string(instr, bitness, b, StringKind::Lods, Width::W8),
        Mnemonic::Lodsw => lift_string(instr, bitness, b, StringKind::Lods, Width::W16),
        Mnemonic::Lodsd => lift_string(instr, bitness, b, StringKind::Lods, Width::W32),
        Mnemonic::Lodsq => lift_string(instr, bitness, b, StringKind::Lods, Width::W64),
        Mnemonic::Cmpsb => lift_string(instr, bitness, b, StringKind::Cmps, Width::W8),
        Mnemonic::Cmpsw => lift_string(instr, bitness, b, StringKind::Cmps, Width::W16),
        Mnemonic::Cmpsd if is_string_cmpsd(instr) => {
            lift_string(instr, bitness, b, StringKind::Cmps, Width::W32)
        }
        Mnemonic::Cmpsq => lift_string(instr, bitness, b, StringKind::Cmps, Width::W64),
        Mnemonic::Scasb => lift_string(instr, bitness, b, StringKind::Scas, Width::W8),
        Mnemonic::Scasw => lift_string(instr, bitness, b, StringKind::Scas, Width::W16),
        Mnemonic::Scasd => lift_string(instr, bitness, b, StringKind::Scas, Width::W32),
        Mnemonic::Scasq => lift_string(instr, bitness, b, StringKind::Scas, Width::W64),

        // --- SSE/SSE2 + VEX scalar FP & 128-bit XMM moves/bitwise ---
        Mnemonic::Movss | Mnemonic::Vmovss => lift_mov_scalar_fp(instr, bitness, b, Width::W32),
        Mnemonic::Movsd | Mnemonic::Vmovsd => lift_mov_scalar_fp(instr, bitness, b, Width::W64),
        Mnemonic::Movd | Mnemonic::Vmovd => lift_movdq(instr, bitness, b, Width::W32),
        Mnemonic::Movq | Mnemonic::Vmovq => lift_movdq(instr, bitness, b, Width::W64),
        Mnemonic::Movaps
        | Mnemonic::Movapd
        | Mnemonic::Movups
        | Mnemonic::Movupd
        | Mnemonic::Movdqa
        | Mnemonic::Movdqu
        | Mnemonic::Vmovaps
        | Mnemonic::Vmovapd
        | Mnemonic::Vmovups
        | Mnemonic::Vmovupd
        | Mnemonic::Vmovdqa
        | Mnemonic::Vmovdqu => lift_xmm_mov128(instr, bitness, b),
        Mnemonic::Xorps
        | Mnemonic::Xorpd
        | Mnemonic::Pxor
        | Mnemonic::Vxorps
        | Mnemonic::Vxorpd
        | Mnemonic::Vpxor => lift_xmm_logic128(instr, bitness, b, XmmLogic::Xor),
        Mnemonic::Andps
        | Mnemonic::Andpd
        | Mnemonic::Pand
        | Mnemonic::Vandps
        | Mnemonic::Vandpd
        | Mnemonic::Vpand => lift_xmm_logic128(instr, bitness, b, XmmLogic::And),
        Mnemonic::Andnps
        | Mnemonic::Andnpd
        | Mnemonic::Pandn
        | Mnemonic::Vandnps
        | Mnemonic::Vandnpd
        | Mnemonic::Vpandn => lift_xmm_logic128(instr, bitness, b, XmmLogic::AndNot),
        Mnemonic::Orps
        | Mnemonic::Orpd
        | Mnemonic::Por
        | Mnemonic::Vorps
        | Mnemonic::Vorpd
        | Mnemonic::Vpor => lift_xmm_logic128(instr, bitness, b, XmmLogic::Or),

        Mnemonic::Addss | Mnemonic::Vaddss => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W32, FpOp::Add)
        }
        Mnemonic::Addsd | Mnemonic::Vaddsd => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W64, FpOp::Add)
        }
        Mnemonic::Subss | Mnemonic::Vsubss => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W32, FpOp::Sub)
        }
        Mnemonic::Subsd | Mnemonic::Vsubsd => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W64, FpOp::Sub)
        }
        Mnemonic::Mulss | Mnemonic::Vmulss => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W32, FpOp::Mul)
        }
        Mnemonic::Mulsd | Mnemonic::Vmulsd => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W64, FpOp::Mul)
        }
        Mnemonic::Divss | Mnemonic::Vdivss => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W32, FpOp::Div)
        }
        Mnemonic::Divsd | Mnemonic::Vdivsd => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W64, FpOp::Div)
        }
        Mnemonic::Minss | Mnemonic::Vminss => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W32, FpOp::Min)
        }
        Mnemonic::Minsd | Mnemonic::Vminsd => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W64, FpOp::Min)
        }
        Mnemonic::Maxss | Mnemonic::Vmaxss => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W32, FpOp::Max)
        }
        Mnemonic::Maxsd | Mnemonic::Vmaxsd => {
            lift_scalar_fp_bin(instr, bitness, b, Width::W64, FpOp::Max)
        }
        Mnemonic::Sqrtss | Mnemonic::Vsqrtss => lift_scalar_fp_sqrt(instr, bitness, b, Width::W32),
        Mnemonic::Sqrtsd | Mnemonic::Vsqrtsd => lift_scalar_fp_sqrt(instr, bitness, b, Width::W64),
        Mnemonic::Ucomiss | Mnemonic::Vucomiss | Mnemonic::Comiss | Mnemonic::Vcomiss => {
            lift_ucomi(instr, bitness, b, Width::W32)
        }
        Mnemonic::Ucomisd | Mnemonic::Vucomisd | Mnemonic::Comisd | Mnemonic::Vcomisd => {
            lift_ucomi(instr, bitness, b, Width::W64)
        }
        Mnemonic::Cmpss | Mnemonic::Vcmpss => lift_cmpss(instr, bitness, b, Width::W32),
        Mnemonic::Cmpsd | Mnemonic::Vcmpsd => lift_cmpss(instr, bitness, b, Width::W64),
        Mnemonic::Cvtss2sd | Mnemonic::Vcvtss2sd => {
            lift_cvt_fp_fp(instr, bitness, b, Width::W32, Width::W64)
        }
        Mnemonic::Cvtsd2ss | Mnemonic::Vcvtsd2ss => {
            lift_cvt_fp_fp(instr, bitness, b, Width::W64, Width::W32)
        }
        Mnemonic::Cvtsi2ss | Mnemonic::Vcvtsi2ss => lift_cvt_si_fp(instr, bitness, b, Width::W32),
        Mnemonic::Cvtsi2sd | Mnemonic::Vcvtsi2sd => lift_cvt_si_fp(instr, bitness, b, Width::W64),
        Mnemonic::Cvtss2si | Mnemonic::Vcvtss2si => {
            lift_cvt_fp_si(instr, bitness, b, Width::W32, FpRound::NearestEven)
        }
        Mnemonic::Cvtsd2si | Mnemonic::Vcvtsd2si => {
            lift_cvt_fp_si(instr, bitness, b, Width::W64, FpRound::NearestEven)
        }
        Mnemonic::Cvttss2si | Mnemonic::Vcvttss2si => {
            lift_cvt_fp_si(instr, bitness, b, Width::W32, FpRound::TowardZero)
        }
        Mnemonic::Cvttsd2si | Mnemonic::Vcvttsd2si => {
            lift_cvt_fp_si(instr, bitness, b, Width::W64, FpRound::TowardZero)
        }

        // --- FMA3 scalar ---
        Mnemonic::Vfmadd132ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O132, false, false)
        }
        Mnemonic::Vfmadd213ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O213, false, false)
        }
        Mnemonic::Vfmadd231ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O231, false, false)
        }
        Mnemonic::Vfmadd132sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O132, false, false)
        }
        Mnemonic::Vfmadd213sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O213, false, false)
        }
        Mnemonic::Vfmadd231sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O231, false, false)
        }
        Mnemonic::Vfmsub132ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O132, false, true)
        }
        Mnemonic::Vfmsub213ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O213, false, true)
        }
        Mnemonic::Vfmsub231ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O231, false, true)
        }
        Mnemonic::Vfmsub132sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O132, false, true)
        }
        Mnemonic::Vfmsub213sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O213, false, true)
        }
        Mnemonic::Vfmsub231sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O231, false, true)
        }
        Mnemonic::Vfnmadd132ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O132, true, false)
        }
        Mnemonic::Vfnmadd213ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O213, true, false)
        }
        Mnemonic::Vfnmadd231ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O231, true, false)
        }
        Mnemonic::Vfnmadd132sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O132, true, false)
        }
        Mnemonic::Vfnmadd213sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O213, true, false)
        }
        Mnemonic::Vfnmadd231sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O231, true, false)
        }
        Mnemonic::Vfnmsub132ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O132, true, true)
        }
        Mnemonic::Vfnmsub213ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O213, true, true)
        }
        Mnemonic::Vfnmsub231ss => {
            lift_fma3(instr, bitness, b, Width::W32, FmaOrder::O231, true, true)
        }
        Mnemonic::Vfnmsub132sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O132, true, true)
        }
        Mnemonic::Vfnmsub213sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O213, true, true)
        }
        Mnemonic::Vfnmsub231sd => {
            lift_fma3(instr, bitness, b, Width::W64, FmaOrder::O231, true, true)
        }

        _ => false,
    };

    if !lifted {
        emit_intrinsic(instr, bitness, b);
    }
    true
}

#[inline]
fn is_string_movsd(instr: &Instruction) -> bool {
    matches!(
        instr.op_kind(0),
        OpKind::MemoryESEDI | OpKind::MemoryESDI | OpKind::MemoryESRDI
    )
}

#[inline]
fn is_string_cmpsd(instr: &Instruction) -> bool {
    matches!(
        instr.op_kind(0),
        OpKind::MemorySegESI | OpKind::MemorySegSI | OpKind::MemorySegRSI
    )
}

// --- Register & memory helpers ---

fn read_gpr(b: &mut LirBuilder, r: Register, bitness: u32) -> Option<ValId> {
    let full = full_gpr(r, bitness)?;
    let fw = full_width(bitness);
    let rw = reg_width(r)?;
    let v = b.read_reg(full, fw);
    if is_high_byte(r) {
        Some(b.extract(v, 8, Width::W8))
    } else if rw == fw {
        Some(v)
    } else {
        Some(b.trunc(v, rw))
    }
}

fn write_gpr(b: &mut LirBuilder, r: Register, val: ValId, bitness: u32) -> bool {
    let Some(full) = full_gpr(r, bitness) else {
        return false;
    };
    let fw = full_width(bitness);
    let Some(rw) = reg_width(r) else {
        return false;
    };
    if rw == fw {
        b.write_reg(full, val);
    } else if rw == Width::W32 && fw == Width::W64 {
        let z = b.zext(val, Width::W64);
        b.write_reg(full, z);
    } else if is_high_byte(r) {
        let old = b.read_reg(full, fw);
        let lo = b.trunc(old, Width::W8);
        let hi_w = Width(fw.bits() - 16);
        let hi = b.extract(old, 16, hi_w);
        let mid = b.concat(val, lo);
        let merged = b.concat(hi, mid);
        b.write_reg(full, merged);
    } else {
        let old = b.read_reg(full, fw);
        let hi_w = Width(fw.bits() - rw.bits());
        let hi = b.extract(old, rw.bits(), hi_w);
        let merged = b.concat(hi, val);
        b.write_reg(full, merged);
    }
    true
}

fn read_xmm_low(b: &mut LirBuilder, r: Register, w: Width, bitness: u32) -> Option<ValId> {
    let reg = xmm_exact_reg(r, bitness)?;
    let v = b.read_reg(reg, Width::W128);
    if w == Width::W128 {
        Some(v)
    } else {
        Some(b.trunc(v, w))
    }
}

fn write_xmm_preserve(b: &mut LirBuilder, r: Register, low: ValId, bitness: u32) -> bool {
    let Some(reg) = xmm_exact_reg(r, bitness) else {
        return false;
    };
    let lw = b.width_of(low);
    if lw == Width::W128 {
        b.write_reg(reg, low);
    } else {
        let old = b.read_reg(reg, Width::W128);
        let hi = b.extract(old, lw.bits(), Width(128 - lw.bits()));
        let merged = b.concat(hi, low);
        b.write_reg(reg, merged);
    }
    true
}

fn write_xmm_zero(b: &mut LirBuilder, r: Register, low: ValId, bitness: u32) -> bool {
    let Some(reg) = xmm_exact_reg(r, bitness) else {
        return false;
    };
    let lw = b.width_of(low);
    if lw == Width::W128 {
        b.write_reg(reg, low);
    } else {
        let z = b.zext(low, Width::W128);
        b.write_reg(reg, z);
    }
    true
}

fn write_xmm_merge_src(
    b: &mut LirBuilder,
    dst: Register,
    src_upper: Register,
    low: ValId,
    bitness: u32,
) -> bool {
    let (Some(dreg), Some(sreg)) = (
        xmm_exact_reg(dst, bitness),
        xmm_exact_reg(src_upper, bitness),
    ) else {
        return false;
    };
    let lw = b.width_of(low);
    if lw == Width::W128 {
        b.write_reg(dreg, low);
    } else {
        let upper_src = b.read_reg(sreg, Width::W128);
        let hi = b.extract(upper_src, lw.bits(), Width(128 - lw.bits()));
        let merged = b.concat(hi, low);
        b.write_reg(dreg, merged);
    }
    true
}

fn mem_addr_space(instr: &Instruction) -> Option<AddrSpace> {
    match instr.memory_segment() {
        Register::FS => Some(AddrSpace::Fs),
        Register::GS => Some(AddrSpace::Gs),
        Register::DS | Register::SS | Register::ES | Register::CS | Register::None => {
            Some(AddrSpace::Ram)
        }
        _ => None,
    }
}

/// Pure validation helper: true iff `compute_ea` will succeed without emitting any IR.
fn valid_ea(instr: &Instruction, bitness: u32) -> bool {
    if mem_addr_space(instr).is_none() {
        return false;
    }
    if instr.is_ip_rel_memory_operand() {
        return true;
    }
    let base = instr.memory_base();
    let index = instr.memory_index();
    if base == Register::None && index == Register::None {
        return true;
    }
    let addr_bits = if base != Register::None {
        base.size() * 8
    } else {
        index.size() * 8
    };
    if addr_bits != 32 && addr_bits != 64 {
        return false;
    }
    if addr_bits == 64 && bitness == 32 {
        return false;
    }
    if base != Register::None && full_gpr(base, bitness).is_none() {
        return false;
    }
    if index != Register::None && full_gpr(index, bitness).is_none() {
        return false;
    }
    if base != Register::None && index != Register::None && base.size() != index.size() {
        return false;
    }
    true
}

/// Pure validation helper: true iff operand `op` can be read/written as a GPR, memory, or immediate.
fn can_access_gpr_op(instr: &Instruction, op: u32, bitness: u32) -> bool {
    match instr.op_kind(op) {
        OpKind::Register => {
            let r = instr.op_register(op);
            full_gpr(r, bitness).is_some() && reg_width(r).is_some()
        }
        OpKind::Memory => valid_ea(instr, bitness) && mem_width(instr).is_some(),
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => true,
        _ => false,
    }
}

/// Pure validation helper: true iff operand `op` can be read/written as an exact XMM reg or memory.
fn can_access_xmm_op(instr: &Instruction, op: u32, bitness: u32) -> bool {
    match instr.op_kind(op) {
        OpKind::Register => xmm_exact_reg(instr.op_register(op), bitness).is_some(),
        OpKind::Memory => valid_ea(instr, bitness),
        _ => false,
    }
}

fn compute_ea(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> Option<(ValId, AddrSpace)> {
    let space = mem_addr_space(instr)?;
    let pw = full_width(bitness);
    if instr.is_ip_rel_memory_operand() {
        return Some((b.const_u64(pw, instr.ip_rel_memory_address()), space));
    }
    let base = instr.memory_base();
    let index = instr.memory_index();
    let addr_bits = match (base, index) {
        (Register::None, Register::None) => {
            // Absolute displacement; in 64-bit modeiced stores disp32/disp64 already extended.
            let raw = instr.memory_displacement64();
            let v = if bitness == 32 {
                u64::from(raw as u32)
            } else {
                raw
            };
            return Some((b.const_u64(pw, v), space));
        }
        (r, _) if r != Register::None => r.size() * 8,
        (_, r) => r.size() * 8,
    };
    if addr_bits != 32 && addr_bits != 64 {
        return None;
    }
    if addr_bits == 64 && bitness == 32 {
        return None;
    }
    let aw = if addr_bits == 64 {
        Width::W64
    } else {
        Width::W32
    };

    let mut acc: Option<ValId> = None;
    if base != Register::None {
        let bv = read_gpr(b, base, bitness)?;
        acc = Some(bv);
    }
    if index != Register::None {
        let iv = read_gpr(b, index, bitness)?;
        let scale = instr.memory_index_scale();
        let scaled = if scale > 1 {
            let sh = b.const_u64(aw, u64::from(scale.trailing_zeros()));
            b.shl(iv, sh)
        } else {
            iv
        };
        acc = Some(match acc {
            Some(prev) => b.add(prev, scaled),
            None => scaled,
        });
    }
    let disp_raw = instr.memory_displacement64();
    let disp = if aw == Width::W32 {
        u64::from(disp_raw as u32)
    } else {
        disp_raw
    };
    let ea = match acc {
        Some(prev) if disp == 0 => prev,
        Some(prev) => {
            let d = b.const_u64(aw, disp);
            b.add(prev, d)
        }
        None => b.const_u64(aw, disp),
    };
    let ea_pw = if aw == pw { ea } else { b.zext(ea, pw) };
    Some((ea_pw, space))
}

fn mem_width(instr: &Instruction) -> Option<Width> {
    match instr.memory_size().size() {
        1 => Some(Width::W8),
        2 => Some(Width::W16),
        4 => Some(Width::W32),
        8 => Some(Width::W64),
        16 => Some(Width::W128),
        _ => None,
    }
}

fn op_width(instr: &Instruction, op: u32) -> Option<Width> {
    match instr.op_kind(op) {
        OpKind::Register => reg_width(instr.op_register(op)),
        OpKind::Memory => mem_width(instr),
        OpKind::Immediate8 | OpKind::Immediate8_2nd => Some(Width::W8),
        OpKind::Immediate16 | OpKind::Immediate8to16 => Some(Width::W16),
        OpKind::Immediate32 | OpKind::Immediate8to32 => Some(Width::W32),
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => Some(Width::W64),
        _ => None,
    }
}

fn read_op(
    instr: &Instruction,
    op: u32,
    width: Width,
    bitness: u32,
    b: &mut LirBuilder,
) -> Option<ValId> {
    match instr.op_kind(op) {
        OpKind::Register => read_gpr(b, instr.op_register(op), bitness),
        OpKind::Memory => {
            let (ea, space) = compute_ea(instr, bitness, b)?;
            Some(b.load(ea, width, space))
        }
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(b.const_u64(width, instr.immediate(op))),
        _ => None,
    }
}

fn read_xmm_or_mem(
    instr: &Instruction,
    op: u32,
    width: Width,
    bitness: u32,
    b: &mut LirBuilder,
) -> Option<ValId> {
    match instr.op_kind(op) {
        OpKind::Register => read_xmm_low(b, instr.op_register(op), width, bitness),
        OpKind::Memory => {
            let (ea, space) = compute_ea(instr, bitness, b)?;
            Some(b.load(ea, width, space))
        }
        _ => None,
    }
}

fn write_op(instr: &Instruction, op: u32, val: ValId, bitness: u32, b: &mut LirBuilder) -> bool {
    match instr.op_kind(op) {
        OpKind::Register => write_gpr(b, instr.op_register(op), val, bitness),
        OpKind::Memory => {
            let Some((ea, space)) = compute_ea(instr, bitness, b) else {
                return false;
            };
            b.store(ea, val, space);
            true
        }
        _ => false,
    }
}

// --- Flag helpers ---

fn write_szp(b: &mut LirBuilder, res: ValId, w: Width) {
    let zero = b.const_u64(w, 0);
    let zf = b.eq(res, zero);
    let sf = b.extract(res, w.bits() - 1, Width::W1);
    let pf = b.parity(res);
    b.write_flag(ZF, zf);
    b.write_flag(SF, sf);
    b.write_flag(PF, pf);
}

fn write_af_arith(b: &mut LirBuilder, a: ValId, bv: ValId, res: ValId) {
    let x = b.xor(a, bv);
    let y = b.xor(x, res);
    let af = b.extract(y, 4, Width::W1);
    b.write_flag(AF, af);
}

fn undef_flags(b: &mut LirBuilder, flags: &[FlagId]) {
    for &f in flags {
        let u = b.undef(Width::W1);
        b.write_flag(f, u);
    }
}

const ALL_STATUS_FLAGS: &[FlagId] = &[CF, PF, AF, ZF, SF, OF];

fn eval_cc(b: &mut LirBuilder, cc: ConditionCode) -> Option<ValId> {
    Some(match cc {
        ConditionCode::o => b.read_flag(OF),
        ConditionCode::no => {
            let f = b.read_flag(OF);
            b.not(f)
        }
        ConditionCode::b => b.read_flag(CF),
        ConditionCode::ae => {
            let f = b.read_flag(CF);
            b.not(f)
        }
        ConditionCode::e => b.read_flag(ZF),
        ConditionCode::ne => {
            let f = b.read_flag(ZF);
            b.not(f)
        }
        ConditionCode::be => {
            let c = b.read_flag(CF);
            let z = b.read_flag(ZF);
            b.or(c, z)
        }
        ConditionCode::a => {
            let c = b.read_flag(CF);
            let z = b.read_flag(ZF);
            let cz = b.or(c, z);
            b.not(cz)
        }
        ConditionCode::s => b.read_flag(SF),
        ConditionCode::ns => {
            let f = b.read_flag(SF);
            b.not(f)
        }
        ConditionCode::p => b.read_flag(PF),
        ConditionCode::np => {
            let f = b.read_flag(PF);
            b.not(f)
        }
        ConditionCode::l => {
            let s = b.read_flag(SF);
            let o = b.read_flag(OF);
            b.xor(s, o)
        }
        ConditionCode::ge => {
            let s = b.read_flag(SF);
            let o = b.read_flag(OF);
            let x = b.xor(s, o);
            b.not(x)
        }
        ConditionCode::le => {
            let s = b.read_flag(SF);
            let o = b.read_flag(OF);
            let x = b.xor(s, o);
            let z = b.read_flag(ZF);
            b.or(x, z)
        }
        ConditionCode::g => {
            let s = b.read_flag(SF);
            let o = b.read_flag(OF);
            let x = b.xor(s, o);
            let z = b.read_flag(ZF);
            let xz = b.or(x, z);
            b.not(xz)
        }
        _ => return None,
    })
}

fn push_val(b: &mut LirBuilder, val: ValId, bitness: u32) {
    let pw = full_width(bitness);
    let bytes = u64::from(b.width_of(val).bytes().unwrap_or(8));
    let sp = b.read_reg(RSP, pw);
    let delta = b.const_u64(pw, bytes);
    let new_sp = b.sub(sp, delta);
    b.store(new_sp, val, AddrSpace::Ram);
    b.write_reg(RSP, new_sp);
}

fn pop_val(b: &mut LirBuilder, width: Width, bitness: u32) -> ValId {
    let pw = full_width(bitness);
    let bytes = u64::from(width.bytes().unwrap_or(8));
    let sp = b.read_reg(RSP, pw);
    let val = b.load(sp, width, AddrSpace::Ram);
    let delta = b.const_u64(pw, bytes);
    let new_sp = b.add(sp, delta);
    b.write_reg(RSP, new_sp);
    val
}

// --- Data movement ---

fn lift_mov(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    write_op(instr, 0, src, bitness, b)
}

fn lift_mov_ext(instr: &Instruction, bitness: u32, b: &mut LirBuilder, signed: bool) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let (Some(dw), Some(sw)) = (op_width(instr, 0), op_width(instr, 1)) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, sw, bitness, b) else {
        return false;
    };
    let val = if dw == sw {
        src
    } else if signed {
        b.sext(src, dw)
    } else {
        b.zext(src, dw)
    };
    write_op(instr, 0, val, bitness, b)
}

fn lift_lea(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !valid_ea(instr, bitness) {
        return false;
    }
    let (Some(dw), Some((ea, _))) = (op_width(instr, 0), compute_ea(instr, bitness, b)) else {
        return false;
    };
    let pw = full_width(bitness);
    let val = if dw == pw {
        ea
    } else if dw < pw {
        b.trunc(ea, dw)
    } else {
        b.zext(ea, dw)
    };
    write_op(instr, 0, val, bitness, b)
}

fn lift_xchg(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    if instr.op_kind(0) == OpKind::Register && instr.op_kind(1) == OpKind::Register {
        let r0 = instr.op_register(0);
        let r1 = instr.op_register(1);
        let (Some(v0), Some(v1)) = (read_gpr(b, r0, bitness), read_gpr(b, r1, bitness)) else {
            return false;
        };
        return write_gpr(b, r0, v1, bitness) && write_gpr(b, r1, v0, bitness);
    }
    let (mem_op, reg_op) = if instr.op_kind(0) == OpKind::Memory {
        (0, 1)
    } else {
        (1, 0)
    };
    let Some((ea, space)) = compute_ea(instr, bitness, b) else {
        return false;
    };
    let reg = instr.op_register(reg_op);
    let Some(rv) = read_gpr(b, reg, bitness) else {
        return false;
    };
    let mv = b.load(ea, w, space);
    let _ = mem_op;
    b.store(ea, rv, space);
    write_gpr(b, reg, mv, bitness)
}

fn lift_bswap(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if instr.op_kind(0) != OpKind::Register || !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let r = instr.op_register(0);
    let Some(w) = reg_width(r) else {
        return false;
    };
    if w != Width::W32 && w != Width::W64 {
        return false;
    }
    let Some(v) = read_gpr(b, r, bitness) else {
        return false;
    };
    let sw = b.byte_swap(v);
    write_gpr(b, r, sw, bitness)
}

fn lift_movbe(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(v) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let sw = b.byte_swap(v);
    write_op(instr, 0, sw, bitness, b)
}

fn lift_cmov(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if instr.op_kind(0) != OpKind::Register
        || !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
    {
        return false;
    }
    let dst = instr.op_register(0);
    let Some(w) = reg_width(dst) else {
        return false;
    };
    let Some(cond) = eval_cc(b, instr.condition_code()) else {
        return false;
    };
    // Memory operand is always read on x86 cmov (architectural fault behavior).
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let Some(old) = read_gpr(b, dst, bitness) else {
        return false;
    };
    // In 64-bit mode, 32-bit cmov ALWAYS zero-extends upper 32 bits even if cond == 0.
    let res = b.select(cond, src, old);
    write_gpr(b, dst, res, bitness)
}

fn lift_setcc(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let Some(cond) = eval_cc(b, instr.condition_code()) else {
        return false;
    };
    let v = b.zext(cond, Width::W8);
    write_op(instr, 0, v, bitness, b)
}

fn lift_sign_conv(b: &mut LirBuilder, bitness: u32, src: Register, dst: Register) -> bool {
    let (Some(v), Some(dw)) = (read_gpr(b, src, bitness), reg_width(dst)) else {
        return false;
    };
    let ext = b.sext(v, dw);
    write_gpr(b, dst, ext, bitness)
}

fn lift_sign_split(b: &mut LirBuilder, bitness: u32, src: Register, dst: Register) -> bool {
    let (Some(v), Some(w)) = (read_gpr(b, src, bitness), reg_width(src)) else {
        return false;
    };
    let sign = b.extract(v, w.bits() - 1, Width::W1);
    let ones = b.const_u64(w, u64::MAX);
    let zero = b.const_u64(w, 0);
    let res = b.select(sign, ones, zero);
    write_gpr(b, dst, res, bitness)
}

// --- Stack & flags ---

fn lift_push(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let push_w = match instr.op_kind(0) {
        OpKind::Immediate8to16 | OpKind::Immediate16 => Width::W16,
        OpKind::Immediate8to32 | OpKind::Immediate32 => Width::W32,
        OpKind::Immediate8to64 => Width::W64,
        _ => match op_width(instr, 0) {
            Some(w) if w == Width::W16 || w == Width::W32 || w == Width::W64 => w,
            _ => return false,
        },
    };
    let Some(v) = read_op(instr, 0, push_w, bitness, b) else {
        return false;
    };
    push_val(b, v, bitness);
    true
}

fn lift_pop(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    if w != Width::W16 && w != Width::W32 && w != Width::W64 {
        return false;
    }
    let val = pop_val(b, w, bitness);
    write_op(instr, 0, val, bitness, b)
}

fn lift_pusha(b: &mut LirBuilder, w: Width) -> bool {
    let regs = if w == Width::W32 {
        [
            Register::EAX,
            Register::ECX,
            Register::EDX,
            Register::EBX,
            Register::ESP,
            Register::EBP,
            Register::ESI,
            Register::EDI,
        ]
    } else {
        [
            Register::AX,
            Register::CX,
            Register::DX,
            Register::BX,
            Register::SP,
            Register::BP,
            Register::SI,
            Register::DI,
        ]
    };
    let orig_sp = read_gpr(b, regs[4], 32).unwrap();
    for (i, r) in regs.into_iter().enumerate() {
        let v = if i == 4 {
            orig_sp
        } else {
            read_gpr(b, r, 32).unwrap()
        };
        push_val(b, v, 32);
    }
    true
}

fn lift_popa(b: &mut LirBuilder, w: Width) -> bool {
    let regs = if w == Width::W32 {
        [
            Register::EDI,
            Register::ESI,
            Register::EBP,
            Register::ESP,
            Register::EBX,
            Register::EDX,
            Register::ECX,
            Register::EAX,
        ]
    } else {
        [
            Register::DI,
            Register::SI,
            Register::BP,
            Register::SP,
            Register::BX,
            Register::DX,
            Register::CX,
            Register::AX,
        ]
    };
    for (i, r) in regs.into_iter().enumerate() {
        let v = pop_val(b, w, 32);
        if i != 3 {
            write_gpr(b, r, v, 32);
        }
    }
    true
}

fn lift_leave(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if instr.code() == Code::Leavew {
        return false;
    }
    let pw = full_width(bitness);
    let bp = b.read_reg(RBP, pw);
    b.write_reg(RSP, bp);
    let popped = pop_val(b, pw, bitness);
    b.write_reg(RBP, popped);
    true
}

fn lift_enter(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if instr.code() == Code::Enterw_imm16_imm8 || instr.immediate(1) != 0 {
        return false;
    }
    let pw = full_width(bitness);
    let bp = b.read_reg(RBP, pw);
    push_val(b, bp, bitness);
    let frame = b.read_reg(RSP, pw);
    b.write_reg(RBP, frame);
    let alloc = b.const_u64(pw, u64::from(instr.immediate16()));
    let new_sp = b.sub(frame, alloc);
    b.write_reg(RSP, new_sp);
    true
}

fn pack_flags(b: &mut LirBuilder, w: Width) -> ValId {
    // Non-modelled bits are marked Undef so real-CPU checks only compare defined flags.
    let known = b.const_u64(w, 0x0002);
    let unk_mask = b.undef(w);
    let keep_unk = b.const_u64(w, !0x0CD7u64);
    let base = b.and(unk_mask, keep_unk);
    let mut acc = b.or(base, known);
    for (flag, bit) in [
        (CF, 0u64),
        (PF, 2),
        (AF, 4),
        (ZF, 6),
        (SF, 7),
        (DF, 10),
        (OF, 11),
    ] {
        let fv = b.read_flag(flag);
        let ext = b.zext(fv, w);
        let sh = b.const_u64(w, bit);
        let shifted = b.shl(ext, sh);
        acc = b.or(acc, shifted);
    }
    acc
}

fn unpack_flags(b: &mut LirBuilder, val: ValId) {
    for (flag, bit) in [
        (CF, 0u16),
        (PF, 2),
        (AF, 4),
        (ZF, 6),
        (SF, 7),
        (DF, 10),
        (OF, 11),
    ] {
        let fv = b.extract(val, bit, Width::W1);
        b.write_flag(flag, fv);
    }
}

fn lift_pushf(b: &mut LirBuilder, bitness: u32, w: Width) -> bool {
    let f = pack_flags(b, w);
    push_val(b, f, bitness);
    true
}

fn lift_popf(b: &mut LirBuilder, bitness: u32, w: Width) -> bool {
    let f = pop_val(b, w, bitness);
    unpack_flags(b, f);
    true
}

fn lift_lahf(b: &mut LirBuilder, bitness: u32) -> bool {
    let mut acc = b.const_u64(Width::W8, 0x02);
    for (flag, bit) in [(CF, 0u64), (PF, 2), (AF, 4), (ZF, 6), (SF, 7)] {
        let fv = b.read_flag(flag);
        let ext = b.zext(fv, Width::W8);
        let sh = b.const_u64(Width::W8, bit);
        let shifted = b.shl(ext, sh);
        acc = b.or(acc, shifted);
    }
    write_gpr(b, Register::AH, acc, bitness)
}

fn lift_sahf(b: &mut LirBuilder, bitness: u32) -> bool {
    let ah = read_gpr(b, Register::AH, bitness).unwrap();
    for (flag, bit) in [(CF, 0u16), (PF, 2), (AF, 4), (ZF, 6), (SF, 7)] {
        let fv = b.extract(ah, bit, Width::W1);
        b.write_flag(flag, fv);
    }
    true
}

// --- Integer ALU ---

#[derive(Clone, Copy)]
enum AluKind {
    Add,
    Adc,
    Sub,
    Sbb,
}

fn lift_add_sub(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    kind: AluKind,
    write_dst: bool,
) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (a, bv, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        let a = b.load(ea, w, space);
        let Some(bv) = read_op(instr, 1, w, bitness, b) else {
            return false;
        };
        (a, bv, Some((ea, space)))
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        let Some(bv) = read_op(instr, 1, w, bitness, b) else {
            return false;
        };
        (a, bv, None)
    };

    let (res, cf, of) = match kind {
        AluKind::Add => (b.add(a, bv), b.carry_add(a, bv), b.overflow_add(a, bv)),
        AluKind::Adc => {
            let cin = b.read_flag(CF);
            let cin_w = b.zext(cin, w);
            let t = b.add(a, bv);
            let r = b.add(t, cin_w);
            (r, b.carry_adc(a, bv, cin), b.overflow_adc(a, bv, cin))
        }
        AluKind::Sub => (b.sub(a, bv), b.carry_sub(a, bv), b.overflow_sub(a, bv)),
        AluKind::Sbb => {
            let cin = b.read_flag(CF);
            let cin_w = b.zext(cin, w);
            let t = b.sub(a, bv);
            let r = b.sub(t, cin_w);
            (r, b.carry_sbb(a, bv, cin), b.overflow_sbb(a, bv, cin))
        }
    };

    if write_dst {
        match mem_ea {
            Some((ea, space)) => {
                b.store(ea, res, space);
            }
            None => {
                if !write_op(instr, 0, res, bitness, b) {
                    return false;
                }
            }
        }
    }
    b.write_flag(CF, cf);
    b.write_flag(OF, of);
    write_af_arith(b, a, bv, res);
    write_szp(b, res, w);
    true
}

fn lift_inc_dec(instr: &Instruction, bitness: u32, b: &mut LirBuilder, is_dec: bool) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (a, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (a, None)
    };
    let one = b.const_u64(w, 1);
    let (res, of) = if is_dec {
        (b.sub(a, one), b.overflow_sub(a, one))
    } else {
        (b.add(a, one), b.overflow_add(a, one))
    };
    match mem_ea {
        Some((ea, space)) => {
            b.store(ea, res, space);
        }
        None => {
            if !write_op(instr, 0, res, bitness, b) {
                return false;
            }
        }
    }
    // INC/DEC intentionally preserve CF.
    b.write_flag(OF, of);
    write_af_arith(b, a, one, res);
    write_szp(b, res, w);
    true
}

fn lift_neg(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (a, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (a, None)
    };
    let zero = b.const_u64(w, 0);
    let res = b.sub(zero, a);
    let cf = b.ne(a, zero);
    let of = b.overflow_sub(zero, a);
    match mem_ea {
        Some((ea, space)) => {
            b.store(ea, res, space);
        }
        None => {
            if !write_op(instr, 0, res, bitness, b) {
                return false;
            }
        }
    }
    b.write_flag(CF, cf);
    b.write_flag(OF, of);
    write_af_arith(b, zero, a, res);
    write_szp(b, res, w);
    true
}

#[derive(Clone, Copy)]
enum LogicKind {
    And,
    Or,
    Xor,
}

fn lift_logic(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    kind: LogicKind,
    write_dst: bool,
) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (a, bv, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        let a = b.load(ea, w, space);
        let Some(bv) = read_op(instr, 1, w, bitness, b) else {
            return false;
        };
        (a, bv, Some((ea, space)))
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        let Some(bv) = read_op(instr, 1, w, bitness, b) else {
            return false;
        };
        (a, bv, None)
    };
    let res = match kind {
        LogicKind::And => b.and(a, bv),
        LogicKind::Or => b.or(a, bv),
        LogicKind::Xor => b.xor(a, bv),
    };
    if write_dst {
        match mem_ea {
            Some((ea, space)) => {
                b.store(ea, res, space);
            }
            None => {
                if !write_op(instr, 0, res, bitness, b) {
                    return false;
                }
            }
        }
    }
    let z = b.const_bool(false);
    b.write_flag(CF, z);
    b.write_flag(OF, z);
    undef_flags(b, &[AF]);
    write_szp(b, res, w);
    true
}

fn lift_not(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        let a = b.load(ea, w, space);
        let res = b.not(a);
        b.store(ea, res, space);
        true
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        let res = b.not(a);
        write_op(instr, 0, res, bitness, b)
    }
}

fn lift_mul(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 0, w, bitness, b) else {
        return false;
    };
    let acc_reg = match w {
        Width::W8 => Register::AL,
        Width::W16 => Register::AX,
        Width::W32 => Register::EAX,
        Width::W64 => Register::RAX,
        _ => return false,
    };
    let acc = read_gpr(b, acc_reg, bitness).unwrap();
    let lo = b.mul(acc, src);
    let hi = b.umulh(acc, src);
    let zero = b.const_u64(w, 0);
    let ov = b.ne(hi, zero);
    match w {
        Width::W8 => {
            let full = b.concat(hi, lo);
            write_gpr(b, Register::AX, full, bitness);
        }
        Width::W16 => {
            write_gpr(b, Register::AX, lo, bitness);
            write_gpr(b, Register::DX, hi, bitness);
        }
        Width::W32 => {
            write_gpr(b, Register::EAX, lo, bitness);
            write_gpr(b, Register::EDX, hi, bitness);
        }
        Width::W64 => {
            write_gpr(b, Register::RAX, lo, bitness);
            write_gpr(b, Register::RDX, hi, bitness);
        }
        _ => return false,
    }
    b.write_flag(CF, ov);
    b.write_flag(OF, ov);
    undef_flags(b, &[SF, ZF, AF, PF]);
    true
}

fn lift_imul(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    for i in 0..instr.op_count() {
        if !can_access_gpr_op(instr, i, bitness) {
            return false;
        }
    }
    match instr.op_count() {
        1 => {
            let Some(w) = op_width(instr, 0) else {
                return false;
            };
            let Some(src) = read_op(instr, 0, w, bitness, b) else {
                return false;
            };
            let acc_reg = match w {
                Width::W8 => Register::AL,
                Width::W16 => Register::AX,
                Width::W32 => Register::EAX,
                Width::W64 => Register::RAX,
                _ => return false,
            };
            let acc = read_gpr(b, acc_reg, bitness).unwrap();
            let lo = b.mul(acc, src);
            let hi = b.smulh(acc, src);
            let sign = b.extract(lo, w.bits() - 1, Width::W1);
            let ones = b.const_u64(w, u64::MAX);
            let zero = b.const_u64(w, 0);
            let exp_hi = b.select(sign, ones, zero);
            let ov = b.ne(hi, exp_hi);
            match w {
                Width::W8 => {
                    let full = b.concat(hi, lo);
                    write_gpr(b, Register::AX, full, bitness);
                }
                Width::W16 => {
                    write_gpr(b, Register::AX, lo, bitness);
                    write_gpr(b, Register::DX, hi, bitness);
                }
                Width::W32 => {
                    write_gpr(b, Register::EAX, lo, bitness);
                    write_gpr(b, Register::EDX, hi, bitness);
                }
                Width::W64 => {
                    write_gpr(b, Register::RAX, lo, bitness);
                    write_gpr(b, Register::RDX, hi, bitness);
                }
                _ => return false,
            }
            b.write_flag(CF, ov);
            b.write_flag(OF, ov);
            undef_flags(b, &[SF, ZF, AF, PF]);
            true
        }
        2 | 3 => {
            let Some(w) = op_width(instr, 0) else {
                return false;
            };
            let (a, bv) = if instr.op_count() == 2 {
                let (Some(a), Some(bv)) = (
                    read_op(instr, 0, w, bitness, b),
                    read_op(instr, 1, w, bitness, b),
                ) else {
                    return false;
                };
                (a, bv)
            } else {
                let (Some(a), Some(bv)) = (
                    read_op(instr, 1, w, bitness, b),
                    read_op(instr, 2, w, bitness, b),
                ) else {
                    return false;
                };
                (a, bv)
            };
            let lo = b.mul(a, bv);
            let hi = b.smulh(a, bv);
            let sign = b.extract(lo, w.bits() - 1, Width::W1);
            let ones = b.const_u64(w, u64::MAX);
            let zero = b.const_u64(w, 0);
            let exp_hi = b.select(sign, ones, zero);
            let ov = b.ne(hi, exp_hi);
            b.write_flag(CF, ov);
            b.write_flag(OF, ov);
            undef_flags(b, &[SF, ZF, AF, PF]);
            write_op(instr, 0, lo, bitness, b)
        }
        _ => false,
    }
}

fn lift_div(instr: &Instruction, bitness: u32, b: &mut LirBuilder, signed: bool) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(divisor) = read_op(instr, 0, w, bitness, b) else {
        return false;
    };
    let w2 = Width(w.bits() * 2);
    let (dividend, div_hi_opt) = match w {
        Width::W8 => (read_gpr(b, Register::AX, bitness).unwrap(), None),
        Width::W16 => {
            let hi = read_gpr(b, Register::DX, bitness).unwrap();
            let lo = read_gpr(b, Register::AX, bitness).unwrap();
            (b.concat(hi, lo), Some(hi))
        }
        Width::W32 => {
            let hi = read_gpr(b, Register::EDX, bitness).unwrap();
            let lo = read_gpr(b, Register::EAX, bitness).unwrap();
            (b.concat(hi, lo), Some(hi))
        }
        Width::W64 => {
            let hi = read_gpr(b, Register::RDX, bitness).unwrap();
            let lo = read_gpr(b, Register::RAX, bitness).unwrap();
            (b.concat(hi, lo), Some(hi))
        }
        _ => return false,
    };

    let zero_w = b.const_u64(w, 0);
    let is_zero = b.eq(divisor, zero_w);
    let (fault, q_trunc, r_trunc) = if signed {
        let div_ext = b.sext(divisor, w2);
        let q = b.sdiv(dividend, div_ext);
        let r = b.srem(dividend, div_ext);
        let qt = b.trunc(q, w);
        let rt = b.trunc(r, w);
        let q_back = b.sext(qt, w2);
        let ov = b.ne(q_back, q);
        (b.or(is_zero, ov), qt, rt)
    } else {
        let div_hi = div_hi_opt.unwrap_or_else(|| b.extract(dividend, 8, Width::W8));
        // Unsigned dividend_hi >= divisor iff quotient overflows w bits (also true when divisor == 0).
        let ov = b.ule(divisor, div_hi);
        let div_ext = b.zext(divisor, w2);
        let q = b.udiv(dividend, div_ext);
        let r = b.urem(dividend, div_ext);
        (b.or(is_zero, ov), b.trunc(q, w), b.trunc(r, w))
    };

    let trap_lbl = b.new_label();
    let ok_lbl = b.new_label();
    b.branch(
        fault,
        JumpTarget::Local(trap_lbl),
        JumpTarget::Local(ok_lbl),
    );
    b.bind_label(trap_lbl);
    b.trap(TrapKind::DivError);
    b.bind_label(ok_lbl);
    match w {
        Width::W8 => {
            let ax = b.concat(r_trunc, q_trunc);
            write_gpr(b, Register::AX, ax, bitness);
        }
        Width::W16 => {
            write_gpr(b, Register::AX, q_trunc, bitness);
            write_gpr(b, Register::DX, r_trunc, bitness);
        }
        Width::W32 => {
            write_gpr(b, Register::EAX, q_trunc, bitness);
            write_gpr(b, Register::EDX, r_trunc, bitness);
        }
        Width::W64 => {
            write_gpr(b, Register::RAX, q_trunc, bitness);
            write_gpr(b, Register::RDX, r_trunc, bitness);
        }
        _ => return false,
    }
    undef_flags(b, ALL_STATUS_FLAGS);
    true
}

fn lift_xadd(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let (dst, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(d) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (d, None)
    };
    let sum = b.add(dst, src);
    let cf = b.carry_add(dst, src);
    let of = b.overflow_add(dst, src);
    if !write_op(instr, 1, dst, bitness, b) {
        return false;
    }
    match mem_ea {
        Some((ea, space)) => {
            b.store(ea, sum, space);
        }
        None => {
            if !write_op(instr, 0, sum, bitness, b) {
                return false;
            }
        }
    }
    b.write_flag(CF, cf);
    b.write_flag(OF, of);
    write_af_arith(b, dst, src, sum);
    write_szp(b, sum, w);
    true
}

fn lift_cmpxchg(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let acc_reg = match w {
        Width::W8 => Register::AL,
        Width::W16 => Register::AX,
        Width::W32 => Register::EAX,
        Width::W64 => Register::RAX,
        _ => return false,
    };
    let acc = read_gpr(b, acc_reg, bitness).unwrap();
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let (dst, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(d) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (d, None)
    };
    // Compare acc - dst for flags.
    let diff = b.sub(acc, dst);
    let cf = b.carry_sub(acc, dst);
    let of = b.overflow_sub(acc, dst);
    let eq = b.eq(acc, dst);
    if w == Width::W32 && bitness == 64 {
        // On x86-64, 32-bit cmpxchg zero-extends only the register actually written:
        // dst on equal, rax on unequal.
        let old_rax64 = b.read_reg(RAX, Width::W64);
        match mem_ea {
            Some((ea, space)) => {
                let new_dst = b.select(eq, src, dst);
                b.store(ea, new_dst, space);
                let dst64 = b.zext(dst, Width::W64);
                let new_rax64 = b.select(eq, old_rax64, dst64);
                b.write_reg(RAX, new_rax64);
            }
            None => {
                let full_dst = full_gpr(instr.op_register(0), 64).unwrap();
                let old_dst64 = b.read_reg(full_dst, Width::W64);
                let src64 = b.zext(src, Width::W64);
                let new_dst64 = b.select(eq, src64, old_dst64);
                b.write_reg(full_dst, new_dst64);
                if full_dst != RAX {
                    let dst64 = b.zext(dst, Width::W64);
                    let new_rax64 = b.select(eq, old_rax64, dst64);
                    b.write_reg(RAX, new_rax64);
                }
            }
        }
    } else {
        let new_dst = b.select(eq, src, dst);
        let new_acc = b.select(eq, acc, dst);
        match mem_ea {
            Some((ea, space)) => {
                b.store(ea, new_dst, space);
            }
            None => {
                if !write_op(instr, 0, new_dst, bitness, b) {
                    return false;
                }
            }
        }
        write_gpr(b, acc_reg, new_acc, bitness);
    }
    b.write_flag(CF, cf);
    b.write_flag(OF, of);
    write_af_arith(b, acc, dst, diff);
    write_szp(b, diff, w);
    true
}

fn lift_cmpxchg_wide(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    hw: Width,
    fw: Width,
) -> bool {
    if instr.op_kind(0) != OpKind::Memory || !valid_ea(instr, bitness) {
        return false;
    }
    let Some((ea, space)) = compute_ea(instr, bitness, b) else {
        return false;
    };
    let (r_a, r_d, r_b, r_c) = if hw == Width::W64 {
        (Register::RAX, Register::RDX, Register::RBX, Register::RCX)
    } else {
        (Register::EAX, Register::EDX, Register::EBX, Register::ECX)
    };
    let lo_a = read_gpr(b, r_a, bitness).unwrap();
    let hi_d = read_gpr(b, r_d, bitness).unwrap();
    let lo_b = read_gpr(b, r_b, bitness).unwrap();
    let hi_c = read_gpr(b, r_c, bitness).unwrap();
    let acc = b.concat(hi_d, lo_a);
    let src = b.concat(hi_c, lo_b);
    let dst = b.load(ea, fw, space);
    let eq = b.eq(acc, dst);
    let dst_lo = b.trunc(dst, hw);
    let dst_hi = b.extract(dst, hw.bits(), hw);
    let new_dst = b.select(eq, src, dst);
    b.store(ea, new_dst, space);
    if hw == Width::W32 && bitness == 64 {
        // Only zero-extend RAX/RDX when the comparison fails and loads them.
        let old_rax64 = b.read_reg(RAX, Width::W64);
        let old_rdx64 = b.read_reg(RDX, Width::W64);
        let dst_lo64 = b.zext(dst_lo, Width::W64);
        let dst_hi64 = b.zext(dst_hi, Width::W64);
        let new_rax64 = b.select(eq, old_rax64, dst_lo64);
        let new_rdx64 = b.select(eq, old_rdx64, dst_hi64);
        b.write_reg(RAX, new_rax64);
        b.write_reg(RDX, new_rdx64);
    } else {
        let new_lo = b.select(eq, lo_a, dst_lo);
        let new_hi = b.select(eq, hi_d, dst_hi);
        write_gpr(b, r_a, new_lo, bitness);
        write_gpr(b, r_d, new_hi, bitness);
    }
    b.write_flag(ZF, eq);
    true
}

// --- Shifts, rotates & double shifts ---

#[derive(Clone, Copy)]
enum ShiftKind {
    Shl,
    Shr,
    Sar,
}

fn read_shift_count(
    instr: &Instruction,
    w: Width,
    bitness: u32,
    b: &mut LirBuilder,
) -> Option<ValId> {
    let raw = match instr.op_kind(1) {
        OpKind::Register => read_gpr(b, instr.op_register(1), bitness)?,
        _ => b.const_u64(Width::W8, instr.immediate(1)),
    };
    let cnt_w = if w == Width::W8 { raw } else { b.zext(raw, w) };
    let mask = if w == Width::W64 { 0x3F } else { 0x1F };
    let mask_v = b.const_u64(w, mask);
    Some(b.and(cnt_w, mask_v))
}

fn lift_shift(instr: &Instruction, bitness: u32, b: &mut LirBuilder, kind: ShiftKind) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (a, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (a, None)
    };
    let Some(cnt) = read_shift_count(instr, w, bitness, b) else {
        return false;
    };
    let wb = u64::from(w.bits());
    let zero = b.const_u64(w, 0);
    let one = b.const_u64(w, 1);
    let w_const = b.const_u64(w, wb);
    let is_zero = b.eq(cnt, zero);
    let is_one = b.eq(cnt, one);
    let in_range = b.ule(cnt, w_const);

    let res = match kind {
        ShiftKind::Shl => b.shl(a, cnt),
        ShiftKind::Shr => b.lshr(a, cnt),
        ShiftKind::Sar => b.ashr(a, cnt),
    };
    match mem_ea {
        Some((ea, space)) => {
            b.store(ea, res, space);
        }
        None => {
            if !write_op(instr, 0, res, bitness, b) {
                return false;
            }
        }
    }

    let old_cf = b.read_flag(CF);
    let old_of = b.read_flag(OF);
    let old_af = b.read_flag(AF);
    let old_sf = b.read_flag(SF);
    let old_zf = b.read_flag(ZF);
    let old_pf = b.read_flag(PF);

    let cf_raw = match kind {
        ShiftKind::Shl => {
            let sh = b.sub(w_const, cnt);
            let s = b.lshr(a, sh);
            b.trunc(s, Width::W1)
        }
        ShiftKind::Shr | ShiftKind::Sar => {
            let sh = b.sub(cnt, one);
            let s = b.lshr(a, sh);
            b.trunc(s, Width::W1)
        }
    };
    let undef1 = b.undef(Width::W1);
    let cf_nonzero = b.select(in_range, cf_raw, undef1);
    let new_cf = b.select(is_zero, old_cf, cf_nonzero);

    let of_one = match kind {
        ShiftKind::Shl => {
            let msb = b.extract(res, w.bits() - 1, Width::W1);
            b.xor(msb, cf_raw)
        }
        ShiftKind::Shr => b.extract(a, w.bits() - 1, Width::W1),
        ShiftKind::Sar => b.const_bool(false),
    };
    let of_nonzero = b.select(is_one, of_one, undef1);
    let new_of = b.select(is_zero, old_of, of_nonzero);

    let res_sf = b.extract(res, w.bits() - 1, Width::W1);
    let res_zf = b.eq(res, zero);
    let res_pf = b.parity(res);
    let new_af = b.select(is_zero, old_af, undef1);
    let new_sf = b.select(is_zero, old_sf, res_sf);
    let new_zf = b.select(is_zero, old_zf, res_zf);
    let new_pf = b.select(is_zero, old_pf, res_pf);

    b.write_flag(CF, new_cf);
    b.write_flag(OF, new_of);
    b.write_flag(AF, new_af);
    b.write_flag(SF, new_sf);
    b.write_flag(ZF, new_zf);
    b.write_flag(PF, new_pf);
    true
}

fn lift_rotate(instr: &Instruction, bitness: u32, b: &mut LirBuilder, is_right: bool) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (a, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (a, None)
    };
    let Some(cnt) = read_shift_count(instr, w, bitness, b) else {
        return false;
    };
    let zero = b.const_u64(w, 0);
    let one = b.const_u64(w, 1);
    let is_zero = b.eq(cnt, zero);
    let is_one = b.eq(cnt, one);
    let res = if is_right {
        b.ror(a, cnt)
    } else {
        b.rol(a, cnt)
    };
    match mem_ea {
        Some((ea, space)) => {
            b.store(ea, res, space);
        }
        None => {
            if !write_op(instr, 0, res, bitness, b) {
                return false;
            }
        }
    }
    let old_cf = b.read_flag(CF);
    let old_of = b.read_flag(OF);
    let cf_calc = if is_right {
        b.extract(res, w.bits() - 1, Width::W1)
    } else {
        b.trunc(res, Width::W1)
    };
    let of_one = if is_right {
        let b1 = b.extract(res, w.bits() - 1, Width::W1);
        let b2 = b.extract(res, w.bits() - 2, Width::W1);
        b.xor(b1, b2)
    } else {
        let msb = b.extract(res, w.bits() - 1, Width::W1);
        b.xor(msb, cf_calc)
    };
    let undef1 = b.undef(Width::W1);
    let new_cf = b.select(is_zero, old_cf, cf_calc);
    let of_nz = b.select(is_one, of_one, undef1);
    let new_of = b.select(is_zero, old_of, of_nz);
    b.write_flag(CF, new_cf);
    b.write_flag(OF, new_of);
    true
}

fn lift_rotate_carry(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    is_right: bool,
) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (a, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(a) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (a, None)
    };
    let Some(cnt) = read_shift_count(instr, w, bitness, b) else {
        return false;
    };
    let w_plus1 = Width(w.bits() + 1);
    let zero = b.const_u64(w, 0);
    let one = b.const_u64(w, 1);
    let is_zero = b.eq(cnt, zero);
    let is_one = b.eq(cnt, one);
    let old_cf = b.read_flag(CF);
    let old_of = b.read_flag(OF);
    let wide = b.concat(old_cf, a);
    let cnt_ext = b.zext(cnt, w_plus1);
    let rot_w = b.const_u64(w_plus1, u64::from(w_plus1.bits()));
    let eff = b.urem(cnt_ext, rot_w);
    let rotated = if is_right {
        b.ror(wide, eff)
    } else {
        b.rol(wide, eff)
    };
    let res = b.trunc(rotated, w);
    let new_cf_calc = b.extract(rotated, w.bits(), Width::W1);
    match mem_ea {
        Some((ea, space)) => {
            b.store(ea, res, space);
        }
        None => {
            if !write_op(instr, 0, res, bitness, b) {
                return false;
            }
        }
    }
    let of_one = if is_right {
        let b1 = b.extract(res, w.bits() - 1, Width::W1);
        let b2 = b.extract(res, w.bits() - 2, Width::W1);
        b.xor(b1, b2)
    } else {
        let msb = b.extract(res, w.bits() - 1, Width::W1);
        b.xor(msb, new_cf_calc)
    };
    let undef1 = b.undef(Width::W1);
    let new_cf = b.select(is_zero, old_cf, new_cf_calc);
    let of_nz = b.select(is_one, of_one, undef1);
    let new_of = b.select(is_zero, old_of, of_nz);
    b.write_flag(CF, new_cf);
    b.write_flag(OF, new_of);
    true
}

fn lift_double_shift(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    is_right: bool,
) -> bool {
    if !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
        || !can_access_gpr_op(instr, 2, bitness)
    {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    if w == Width::W8 {
        return false;
    }
    let (dst, mem_ea) = if instr.op_kind(0) == OpKind::Memory {
        let Some((ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        (b.load(ea, w, space), Some((ea, space)))
    } else {
        let Some(d) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        (d, None)
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let raw_cnt = match instr.op_kind(2) {
        OpKind::Register => {
            let Some(c) = read_gpr(b, instr.op_register(2), bitness) else {
                return false;
            };
            b.zext(c, w)
        }
        _ => b.const_u64(w, instr.immediate(2)),
    };
    let mask = if w == Width::W64 { 0x3F } else { 0x1F };
    let mask_v = b.const_u64(w, mask);
    let cnt = b.and(raw_cnt, mask_v);

    let zero = b.const_u64(w, 0);
    let one = b.const_u64(w, 1);
    let w_const = b.const_u64(w, u64::from(w.bits()));
    let is_zero = b.eq(cnt, zero);
    let is_one = b.eq(cnt, one);
    let in_range = b.ule(cnt, w_const);

    let w2 = Width(w.bits() * 2);
    let cnt2 = b.zext(cnt, w2);
    let (res_in, cf_in) = if is_right {
        let wide = b.concat(src, dst);
        let shifted = b.lshr(wide, cnt2);
        let res = b.trunc(shifted, w);
        let sh = b.sub(cnt, one);
        let s = b.lshr(dst, sh);
        (res, b.trunc(s, Width::W1))
    } else {
        let wide = b.concat(dst, src);
        let shifted = b.shl(wide, cnt2);
        let res = b.extract(shifted, w.bits(), w);
        let sh = b.sub(w_const, cnt);
        let s = b.lshr(dst, sh);
        (res, b.trunc(s, Width::W1))
    };

    let undef_w = b.undef(w);
    let res_nz = b.select(in_range, res_in, undef_w);
    let res = b.select(is_zero, dst, res_nz);
    match mem_ea {
        Some((ea, space)) => {
            b.store(ea, res, space);
        }
        None => {
            if !write_op(instr, 0, res, bitness, b) {
                return false;
            }
        }
    }

    let old_cf = b.read_flag(CF);
    let old_of = b.read_flag(OF);
    let old_af = b.read_flag(AF);
    let old_sf = b.read_flag(SF);
    let old_zf = b.read_flag(ZF);
    let old_pf = b.read_flag(PF);
    let undef1 = b.undef(Width::W1);

    let cf_nz = b.select(in_range, cf_in, undef1);
    let new_cf = b.select(is_zero, old_cf, cf_nz);
    let dst_msb = b.extract(dst, w.bits() - 1, Width::W1);
    let res_msb = b.extract(res_in, w.bits() - 1, Width::W1);
    let of_one = b.xor(dst_msb, res_msb);
    let of_nz = b.select(is_one, of_one, undef1);
    let new_of = b.select(is_zero, old_of, of_nz);
    let res_zf = b.eq(res_in, zero);
    let res_pf = b.parity(res_in);
    let sf_nz = b.select(in_range, res_msb, undef1);
    let zf_nz = b.select(in_range, res_zf, undef1);
    let pf_nz = b.select(in_range, res_pf, undef1);

    let af_sel = b.select(is_zero, old_af, undef1);
    let sf_sel = b.select(is_zero, old_sf, sf_nz);
    let zf_sel = b.select(is_zero, old_zf, zf_nz);
    let pf_sel = b.select(is_zero, old_pf, pf_nz);
    b.write_flag(CF, new_cf);
    b.write_flag(OF, new_of);
    b.write_flag(AF, af_sel);
    b.write_flag(SF, sf_sel);
    b.write_flag(ZF, zf_sel);
    b.write_flag(PF, pf_sel);
    true
}

// --- Bit ops, BMI1, BMI2, ADX ---

#[derive(Clone, Copy)]
enum BtKind {
    Test,
    Set,
    Reset,
    Complement,
}

fn lift_bt(instr: &Instruction, bitness: u32, b: &mut LirBuilder, kind: BtKind) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let bit_mask = u64::from(w.bits() - 1);
    if instr.op_kind(0) == OpKind::Memory {
        let Some((base_ea, space)) = compute_ea(instr, bitness, b) else {
            return false;
        };
        let pw = full_width(bitness);
        let (ea, bit_idx) = if instr.op_kind(1) == OpKind::Register {
            let Some(idx_raw) = read_gpr(b, instr.op_register(1), bitness) else {
                return false;
            };
            let idx_pw = if b.width_of(idx_raw) == pw {
                idx_raw
            } else {
                b.sext(idx_raw, pw)
            };
            let three = b.const_u64(pw, 3);
            let byte_off = b.ashr(idx_pw, three);
            let ea = b.add(base_ea, byte_off);
            let idx8 = b.trunc(idx_pw, Width::W8);
            let seven = b.const_u64(Width::W8, 7);
            let bit = b.and(idx8, seven);
            (ea, bit)
        } else {
            let imm = instr.immediate(1) & bit_mask;
            let byte_off = b.const_u64(pw, imm >> 3);
            let ea = b.add(base_ea, byte_off);
            (ea, b.const_u64(Width::W8, imm & 7))
        };
        let byte = b.load(ea, Width::W8, space);
        let shifted = b.lshr(byte, bit_idx);
        let cf = b.trunc(shifted, Width::W1);
        let one = b.const_u64(Width::W8, 1);
        let mask = b.shl(one, bit_idx);
        match kind {
            BtKind::Test => {}
            BtKind::Set => {
                let nb = b.or(byte, mask);
                b.store(ea, nb, space);
            }
            BtKind::Reset => {
                let nm = b.not(mask);
                let nb = b.and(byte, nm);
                b.store(ea, nb, space);
            }
            BtKind::Complement => {
                let nb = b.xor(byte, mask);
                b.store(ea, nb, space);
            }
        }
        b.write_flag(CF, cf);
        undef_flags(b, &[OF, SF, AF, PF]);
        true
    } else {
        let Some(dst) = read_op(instr, 0, w, bitness, b) else {
            return false;
        };
        let Some(idx_raw) = read_op(instr, 1, w, bitness, b) else {
            return false;
        };
        let mask_idx = b.const_u64(w, bit_mask);
        let idx = b.and(idx_raw, mask_idx);
        let shifted = b.lshr(dst, idx);
        let cf = b.trunc(shifted, Width::W1);
        let one = b.const_u64(w, 1);
        let bit = b.shl(one, idx);
        match kind {
            BtKind::Test => {}
            BtKind::Set => {
                let nd = b.or(dst, bit);
                write_op(instr, 0, nd, bitness, b);
            }
            BtKind::Reset => {
                let nb = b.not(bit);
                let nd = b.and(dst, nb);
                write_op(instr, 0, nd, bitness, b);
            }
            BtKind::Complement => {
                let nd = b.xor(dst, bit);
                write_op(instr, 0, nd, bitness, b);
            }
        }
        b.write_flag(CF, cf);
        undef_flags(b, &[OF, SF, AF, PF]);
        true
    }
}

fn lift_bit_scan(instr: &Instruction, bitness: u32, b: &mut LirBuilder, reverse: bool) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let zero = b.const_u64(w, 0);
    let is_zero = b.eq(src, zero);
    let idx = if reverse {
        let lead = b.clz(src);
        let wm1 = b.const_u64(w, u64::from(w.bits() - 1));
        b.sub(wm1, lead)
    } else {
        b.ctz(src)
    };
    b.write_flag(ZF, is_zero);
    undef_flags(b, &[CF, OF, SF, AF, PF]);
    if w == Width::W32 && bitness == 64 && instr.op_kind(0) == OpKind::Register {
        // On x86-64, 32-bit bsf/bsr with src == 0 leaves dst[63:32] unchanged
        // (mark all 64 bits Undef rather than ZExt-ing a 32-bit Undef).
        let full = full_gpr(instr.op_register(0), 64).unwrap();
        let idx64 = b.zext(idx, Width::W64);
        let undef64 = b.undef(Width::W64);
        let res64 = b.select(is_zero, undef64, idx64);
        b.write_reg(full, res64);
        return true;
    }
    let undef_w = b.undef(w);
    let res = b.select(is_zero, undef_w, idx);
    write_op(instr, 0, res, bitness, b)
}

fn lift_cnt_zero(instr: &Instruction, bitness: u32, b: &mut LirBuilder, leading: bool) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let res = if leading { b.clz(src) } else { b.ctz(src) };
    let zero = b.const_u64(w, 0);
    let cf = b.eq(src, zero);
    let zf = b.eq(res, zero);
    b.write_flag(CF, cf);
    b.write_flag(ZF, zf);
    undef_flags(b, &[OF, SF, AF, PF]);
    write_op(instr, 0, res, bitness, b)
}

fn lift_popcnt(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let res = b.popcount(src);
    let zero = b.const_u64(w, 0);
    let zf = b.eq(src, zero);
    let f0 = b.const_bool(false);
    b.write_flag(ZF, zf);
    b.write_flag(CF, f0);
    b.write_flag(OF, f0);
    b.write_flag(SF, f0);
    b.write_flag(AF, f0);
    b.write_flag(PF, f0);
    write_op(instr, 0, res, bitness, b)
}

fn lift_andn(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
        || !can_access_gpr_op(instr, 2, bitness)
    {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (Some(a), Some(bv)) = (
        read_op(instr, 1, w, bitness, b),
        read_op(instr, 2, w, bitness, b),
    ) else {
        return false;
    };
    let na = b.not(a);
    let res = b.and(na, bv);
    let zero = b.const_u64(w, 0);
    let f0 = b.const_bool(false);
    let sf = b.extract(res, w.bits() - 1, Width::W1);
    let zf = b.eq(res, zero);
    b.write_flag(SF, sf);
    b.write_flag(ZF, zf);
    b.write_flag(CF, f0);
    b.write_flag(OF, f0);
    undef_flags(b, &[AF, PF]);
    write_op(instr, 0, res, bitness, b)
}

fn lift_bextr(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
        || !can_access_gpr_op(instr, 2, bitness)
    {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (Some(src), Some(ctrl)) = (
        read_op(instr, 1, w, bitness, b),
        read_op(instr, 2, w, bitness, b),
    ) else {
        return false;
    };
    let ff = b.const_u64(w, 0xFF);
    let start = b.and(ctrl, ff);
    let eight = b.const_u64(w, 8);
    let len_sh = b.lshr(ctrl, eight);
    let len = b.and(len_sh, ff);
    let wb = b.const_u64(w, u64::from(w.bits()));
    let shifted = b.lshr(src, start);
    let len_ge_w = b.ule(wb, len);
    let one = b.const_u64(w, 1);
    let sh1 = b.shl(one, len);
    let mask_lt = b.sub(sh1, one);
    let all_ones = b.const_u64(w, u64::MAX);
    let mask = b.select(len_ge_w, all_ones, mask_lt);
    let res = b.and(shifted, mask);
    let zero = b.const_u64(w, 0);
    let f0 = b.const_bool(false);
    let zf = b.eq(res, zero);
    b.write_flag(ZF, zf);
    b.write_flag(CF, f0);
    b.write_flag(OF, f0);
    undef_flags(b, &[AF, SF, PF]);
    write_op(instr, 0, res, bitness, b)
}

#[derive(Clone, Copy)]
enum BmiUnary {
    Blsi,
    Blsmsk,
    Blsr,
}

fn lift_bmi_unary(instr: &Instruction, bitness: u32, b: &mut LirBuilder, kind: BmiUnary) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let zero = b.const_u64(w, 0);
    let one = b.const_u64(w, 1);
    let (res, cf) = match kind {
        BmiUnary::Blsi => {
            let neg = b.neg(src);
            (b.and(neg, src), b.ne(src, zero))
        }
        BmiUnary::Blsmsk => {
            let sm1 = b.sub(src, one);
            (b.xor(sm1, src), b.eq(src, zero))
        }
        BmiUnary::Blsr => {
            let sm1 = b.sub(src, one);
            (b.and(sm1, src), b.eq(src, zero))
        }
    };
    let f0 = b.const_bool(false);
    let zf = b.eq(res, zero);
    let sf = b.extract(res, w.bits() - 1, Width::W1);
    b.write_flag(ZF, zf);
    b.write_flag(SF, sf);
    b.write_flag(CF, cf);
    b.write_flag(OF, f0);
    undef_flags(b, &[AF, PF]);
    write_op(instr, 0, res, bitness, b)
}

fn lift_bzhi(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
        || !can_access_gpr_op(instr, 2, bitness)
    {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (Some(src), Some(idx_raw)) = (
        read_op(instr, 1, w, bitness, b),
        read_op(instr, 2, w, bitness, b),
    ) else {
        return false;
    };
    let ff = b.const_u64(w, 0xFF);
    let idx = b.and(idx_raw, ff);
    let wb = b.const_u64(w, u64::from(w.bits()));
    let sat = b.ule(wb, idx);
    let one = b.const_u64(w, 1);
    let sh1 = b.shl(one, idx);
    let mask_lt = b.sub(sh1, one);
    let all_ones = b.const_u64(w, u64::MAX);
    let mask = b.select(sat, all_ones, mask_lt);
    let res = b.and(src, mask);
    let zero = b.const_u64(w, 0);
    let f0 = b.const_bool(false);
    let zf = b.eq(res, zero);
    let sf = b.extract(res, w.bits() - 1, Width::W1);
    b.write_flag(CF, sat);
    b.write_flag(ZF, zf);
    b.write_flag(SF, sf);
    b.write_flag(OF, f0);
    undef_flags(b, &[AF, PF]);
    write_op(instr, 0, res, bitness, b)
}

fn lift_mulx(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
        || !can_access_gpr_op(instr, 2, bitness)
    {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 2, w, bitness, b) else {
        return false;
    };
    let edx_reg = if w == Width::W64 {
        Register::RDX
    } else {
        Register::EDX
    };
    let a = read_gpr(b, edx_reg, bitness).unwrap();
    let lo = b.mul(a, src);
    let hi = b.umulh(a, src);
    if !write_op(instr, 1, lo, bitness, b) {
        return false;
    }
    write_op(instr, 0, hi, bitness, b)
}

fn lift_rorx(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
        || !can_access_gpr_op(instr, 2, bitness)
    {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let Some(src) = read_op(instr, 1, w, bitness, b) else {
        return false;
    };
    let mask = if w == Width::W64 { 0x3F } else { 0x1F };
    let amt = b.const_u64(w, instr.immediate(2) & mask);
    let res = b.ror(src, amt);
    write_op(instr, 0, res, bitness, b)
}

fn lift_shiftx(instr: &Instruction, bitness: u32, b: &mut LirBuilder, kind: ShiftKind) -> bool {
    if !can_access_gpr_op(instr, 0, bitness)
        || !can_access_gpr_op(instr, 1, bitness)
        || !can_access_gpr_op(instr, 2, bitness)
    {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (Some(src), Some(cnt_raw)) = (
        read_op(instr, 1, w, bitness, b),
        read_op(instr, 2, w, bitness, b),
    ) else {
        return false;
    };
    let mask = if w == Width::W64 { 0x3F } else { 0x1F };
    let mask_v = b.const_u64(w, mask);
    let cnt = b.and(cnt_raw, mask_v);
    let res = match kind {
        ShiftKind::Shl => b.shl(src, cnt),
        ShiftKind::Shr => b.lshr(src, cnt),
        ShiftKind::Sar => b.ashr(src, cnt),
    };
    write_op(instr, 0, res, bitness, b)
}

fn lift_adx(instr: &Instruction, bitness: u32, b: &mut LirBuilder, flag: FlagId) -> bool {
    if !can_access_gpr_op(instr, 0, bitness) || !can_access_gpr_op(instr, 1, bitness) {
        return false;
    }
    let Some(w) = op_width(instr, 0) else {
        return false;
    };
    let (Some(a), Some(bv)) = (
        read_op(instr, 0, w, bitness, b),
        read_op(instr, 1, w, bitness, b),
    ) else {
        return false;
    };
    let cin = b.read_flag(flag);
    let cin_w = b.zext(cin, w);
    let t = b.add(a, bv);
    let res = b.add(t, cin_w);
    let cout = b.carry_adc(a, bv, cin);
    b.write_flag(flag, cout);
    write_op(instr, 0, res, bitness, b)
}

// --- Control flow ---

fn lift_jmp(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    match instr.op_kind(0) {
        OpKind::NearBranch32 | OpKind::NearBranch64 => {
            b.jump(JumpTarget::Va(Va(instr.near_branch_target())));
            true
        }
        OpKind::Register | OpKind::Memory => {
            let pw = full_width(bitness);
            if !can_access_gpr_op(instr, 0, bitness) || op_width(instr, 0) != Some(pw) {
                return false;
            }
            let Some(t) = read_op(instr, 0, pw, bitness, b) else {
                return false;
            };
            b.jump(JumpTarget::Indirect(t));
            true
        }
        _ => false,
    }
}

fn lift_jcc(instr: &Instruction, b: &mut LirBuilder) -> bool {
    if instr.op_kind(0) == OpKind::NearBranch16 {
        return false;
    }
    let Some(cond) = eval_cc(b, instr.condition_code()) else {
        return false;
    };
    let taken = JumpTarget::Va(Va(instr.near_branch_target()));
    let fall = JumpTarget::Va(Va(instr.next_ip()));
    b.branch(cond, taken, fall);
    true
}

fn lift_jrcxz(instr: &Instruction, bitness: u32, b: &mut LirBuilder, cw: Width) -> bool {
    if instr.op_kind(0) == OpKind::NearBranch16 {
        return false;
    }
    let r = match cw {
        Width::W16 => Register::CX,
        Width::W32 => Register::ECX,
        Width::W64 => Register::RCX,
        _ => return false,
    };
    let Some(v) = read_gpr(b, r, bitness) else {
        return false;
    };
    let zero = b.const_u64(cw, 0);
    let cond = b.eq(v, zero);
    b.branch(
        cond,
        JumpTarget::Va(Va(instr.near_branch_target())),
        JumpTarget::Va(Va(instr.next_ip())),
    );
    true
}

#[derive(Clone, Copy)]
enum LoopKind {
    Plain,
    Equal,
    NotEqual,
}

fn lift_loop(instr: &Instruction, bitness: u32, b: &mut LirBuilder, kind: LoopKind) -> bool {
    if instr.op_kind(0) == OpKind::NearBranch16 {
        return false;
    }
    let (cr, cw) = match instr.code() {
        Code::Loop_rel8_64_RCX | Code::Loope_rel8_64_RCX | Code::Loopne_rel8_64_RCX => {
            (Register::RCX, Width::W64)
        }
        Code::Loop_rel8_64_ECX
        | Code::Loope_rel8_64_ECX
        | Code::Loopne_rel8_64_ECX
        | Code::Loop_rel8_32_ECX
        | Code::Loope_rel8_32_ECX
        | Code::Loopne_rel8_32_ECX => (Register::ECX, Width::W32),
        Code::Loop_rel8_32_CX | Code::Loope_rel8_32_CX | Code::Loopne_rel8_32_CX => {
            (Register::CX, Width::W16)
        }
        _ => return false,
    };
    let Some(c) = read_gpr(b, cr, bitness) else {
        return false;
    };
    let one = b.const_u64(cw, 1);
    let nc = b.sub(c, one);
    write_gpr(b, cr, nc, bitness);
    let zero = b.const_u64(cw, 0);
    let nz = b.ne(nc, zero);
    let cond = match kind {
        LoopKind::Plain => nz,
        LoopKind::Equal => {
            let zf = b.read_flag(ZF);
            b.and(nz, zf)
        }
        LoopKind::NotEqual => {
            let zf = b.read_flag(ZF);
            let nzf = b.not(zf);
            b.and(nz, nzf)
        }
    };
    b.branch(
        cond,
        JumpTarget::Va(Va(instr.near_branch_target())),
        JumpTarget::Va(Va(instr.next_ip())),
    );
    true
}

fn lift_call(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    let pw = full_width(bitness);
    match instr.op_kind(0) {
        OpKind::NearBranch32 | OpKind::NearBranch64 => {
            let ret_addr = b.const_u64(pw, instr.next_ip());
            push_val(b, ret_addr, bitness);
            b.call_direct(Va(instr.near_branch_target()));
            true
        }
        OpKind::Register | OpKind::Memory => {
            if !can_access_gpr_op(instr, 0, bitness) || op_width(instr, 0) != Some(pw) {
                return false;
            }
            let Some(t) = read_op(instr, 0, pw, bitness, b) else {
                return false;
            };
            let ret_addr = b.const_u64(pw, instr.next_ip());
            push_val(b, ret_addr, bitness);
            b.call_indirect(t);
            true
        }
        _ => false,
    }
}

fn lift_ret(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    let pw = full_width(bitness);
    let _ret_ip = pop_val(b, pw, bitness);
    if instr.op_count() > 0 {
        let imm = b.const_u64(pw, u64::from(instr.immediate16()));
        let sp = b.read_reg(RSP, pw);
        let nsp = b.add(sp, imm);
        b.write_reg(RSP, nsp);
    }
    b.ret();
    true
}

// --- String instructions ---

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringKind {
    Movs,
    Stos,
    Lods,
    Cmps,
    Scas,
}

fn lift_string(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    kind: StringKind,
    w: Width,
) -> bool {
    if (0..instr.op_count())
        .any(|i| matches!(instr.op_kind(i), OpKind::MemoryESDI | OpKind::MemorySegSI))
    {
        return false;
    }
    if bitness == 64
        && (0..instr.op_count())
            .any(|i| matches!(instr.op_kind(i), OpKind::MemoryESEDI | OpKind::MemorySegESI))
    {
        return false;
    }
    if matches!(instr.memory_segment(), Register::FS | Register::GS) {
        return false;
    }
    let pw = full_width(bitness);
    let has_rep = instr.has_rep_prefix();
    let has_repne = instr.has_repne_prefix();
    let step_bytes = u64::from(w.bytes().unwrap_or(1));
    let acc_reg = match w {
        Width::W8 => Register::AL,
        Width::W16 => Register::AX,
        Width::W32 => Register::EAX,
        Width::W64 => Register::RAX,
        _ => return false,
    };

    let emit_body = |b: &mut LirBuilder| {
        let df = b.read_flag(DF);
        let pos = b.const_u64(pw, step_bytes);
        let neg = b.const_u64(pw, step_bytes.wrapping_neg());
        let step = b.select(df, neg, pos);
        match kind {
            StringKind::Movs => {
                let si = b.read_reg(RSI, pw);
                let di = b.read_reg(RDI, pw);
                let v = b.load(si, w, AddrSpace::Ram);
                b.store(di, v, AddrSpace::Ram);
                let nsi = b.add(si, step);
                let ndi = b.add(di, step);
                b.write_reg(RSI, nsi);
                b.write_reg(RDI, ndi);
            }
            StringKind::Stos => {
                let di = b.read_reg(RDI, pw);
                let acc = read_gpr(b, acc_reg, bitness).unwrap();
                b.store(di, acc, AddrSpace::Ram);
                let ndi = b.add(di, step);
                b.write_reg(RDI, ndi);
            }
            StringKind::Lods => {
                let si = b.read_reg(RSI, pw);
                let v = b.load(si, w, AddrSpace::Ram);
                write_gpr(b, acc_reg, v, bitness);
                let nsi = b.add(si, step);
                b.write_reg(RSI, nsi);
            }
            StringKind::Cmps => {
                let si = b.read_reg(RSI, pw);
                let di = b.read_reg(RDI, pw);
                let a = b.load(si, w, AddrSpace::Ram);
                let bv = b.load(di, w, AddrSpace::Ram);
                let res = b.sub(a, bv);
                let cf = b.carry_sub(a, bv);
                let of = b.overflow_sub(a, bv);
                b.write_flag(CF, cf);
                b.write_flag(OF, of);
                write_af_arith(b, a, bv, res);
                write_szp(b, res, w);
                let nsi = b.add(si, step);
                let ndi = b.add(di, step);
                b.write_reg(RSI, nsi);
                b.write_reg(RDI, ndi);
            }
            StringKind::Scas => {
                let di = b.read_reg(RDI, pw);
                let a = read_gpr(b, acc_reg, bitness).unwrap();
                let bv = b.load(di, w, AddrSpace::Ram);
                let res = b.sub(a, bv);
                let cf = b.carry_sub(a, bv);
                let of = b.overflow_sub(a, bv);
                b.write_flag(CF, cf);
                b.write_flag(OF, of);
                write_af_arith(b, a, bv, res);
                write_szp(b, res, w);
                let ndi = b.add(di, step);
                b.write_reg(RDI, ndi);
            }
        }
    };

    if !has_rep && !has_repne {
        emit_body(b);
        return true;
    }

    let head = b.new_label();
    let body = b.new_label();
    let done = b.new_label();
    let zero = b.const_u64(pw, 0);
    let one = b.const_u64(pw, 1);

    b.jump(JumpTarget::Local(head));
    b.bind_label(head);
    let cx = b.read_reg(RCX, pw);
    let cx_nz = b.ne(cx, zero);
    b.branch(cx_nz, JumpTarget::Local(body), JumpTarget::Local(done));
    b.bind_label(body);
    emit_body(b);
    let cx2 = b.read_reg(RCX, pw);
    let ncx = b.sub(cx2, one);
    b.write_reg(RCX, ncx);
    if matches!(kind, StringKind::Cmps | StringKind::Scas) {
        let zf = b.read_flag(ZF);
        let cont_flag = if has_repne { b.not(zf) } else { zf };
        let again_nz = b.ne(ncx, zero);
        let cont = b.and(again_nz, cont_flag);
        b.branch(cont, JumpTarget::Local(body), JumpTarget::Local(done));
    } else {
        let again_nz = b.ne(ncx, zero);
        b.branch(again_nz, JumpTarget::Local(body), JumpTarget::Local(done));
    }
    b.bind_label(done);
    true
}

// --- SSE/SSE2 + VEX scalar FP + 128-bit XMM ---

fn is_vex(instr: &Instruction) -> bool {
    instr.op_count() == 3
}

fn lift_mov_scalar_fp(instr: &Instruction, bitness: u32, b: &mut LirBuilder, w: Width) -> bool {
    if has_evex_decorators(instr) {
        return false;
    }
    if is_vex(instr) {
        if !can_access_xmm_op(instr, 0, bitness)
            || !can_access_xmm_op(instr, 1, bitness)
            || !can_access_xmm_op(instr, 2, bitness)
            || instr.op_kind(0) != OpKind::Register
            || instr.op_kind(1) != OpKind::Register
            || instr.op_kind(2) != OpKind::Register
        {
            return false;
        }
        let dst = instr.op_register(0);
        let src1 = instr.op_register(1);
        let Some(src2) = read_xmm_low(b, instr.op_register(2), w, bitness) else {
            return false;
        };
        return write_xmm_merge_src(b, dst, src1, src2, bitness);
    }
    if !can_access_xmm_op(instr, 0, bitness) || !can_access_xmm_op(instr, 1, bitness) {
        return false;
    }
    match (instr.op_kind(0), instr.op_kind(1)) {
        (OpKind::Register, OpKind::Register) => {
            let Some(src) = read_xmm_low(b, instr.op_register(1), w, bitness) else {
                return false;
            };
            write_xmm_preserve(b, instr.op_register(0), src, bitness)
        }
        (OpKind::Register, OpKind::Memory) => {
            let Some((ea, space)) = compute_ea(instr, bitness, b) else {
                return false;
            };
            let v = b.load(ea, w, space);
            write_xmm_zero(b, instr.op_register(0), v, bitness)
        }
        (OpKind::Memory, OpKind::Register) => {
            let Some((ea, space)) = compute_ea(instr, bitness, b) else {
                return false;
            };
            let Some(v) = read_xmm_low(b, instr.op_register(1), w, bitness) else {
                return false;
            };
            b.store(ea, v, space);
            true
        }
        _ => false,
    }
}

fn lift_movdq(instr: &Instruction, bitness: u32, b: &mut LirBuilder, w: Width) -> bool {
    if has_evex_decorators(instr) {
        return false;
    }
    // Validate BOTH operands before emitting any IR (prevents partial loads on MMX/invalid operands).
    let valid_op = |op: u32| match instr.op_kind(op) {
        OpKind::Register => {
            let r = instr.op_register(op);
            xmm_exact_reg(r, bitness).is_some()
                || (full_gpr(r, bitness).is_some() && reg_width(r).is_some())
        }
        OpKind::Memory => valid_ea(instr, bitness),
        _ => false,
    };
    if !valid_op(0) || !valid_op(1) {
        return false;
    }
    match (instr.op_kind(0), instr.op_kind(1)) {
        (OpKind::Register, OpKind::Register) => {
            let r0 = instr.op_register(0);
            let r1 = instr.op_register(1);
            let d_xmm = r0.is_xmm();
            let s_xmm = r1.is_xmm();
            match (d_xmm, s_xmm) {
                (true, true) => {
                    let Some(v) = read_xmm_low(b, r1, w, bitness) else {
                        return false;
                    };
                    write_xmm_zero(b, r0, v, bitness)
                }
                (true, false) => {
                    let Some(v) = read_gpr(b, r1, bitness) else {
                        return false;
                    };
                    let vw = if b.width_of(v) == w { v } else { b.trunc(v, w) };
                    write_xmm_zero(b, r0, vw, bitness)
                }
                (false, true) => {
                    let Some(v) = read_xmm_low(b, r1, w, bitness) else {
                        return false;
                    };
                    write_gpr(b, r0, v, bitness)
                }
                _ => false,
            }
        }
        (OpKind::Register, OpKind::Memory) => {
            let r0 = instr.op_register(0);
            let Some((ea, space)) = compute_ea(instr, bitness, b) else {
                return false;
            };
            let v = b.load(ea, w, space);
            if r0.is_xmm() {
                write_xmm_zero(b, r0, v, bitness)
            } else {
                write_gpr(b, r0, v, bitness)
            }
        }
        (OpKind::Memory, OpKind::Register) => {
            let r1 = instr.op_register(1);
            let Some((ea, space)) = compute_ea(instr, bitness, b) else {
                return false;
            };
            let v = if r1.is_xmm() {
                read_xmm_low(b, r1, w, bitness)
            } else {
                read_gpr(b, r1, bitness)
            };
            let Some(v) = v else { return false };
            b.store(ea, v, space);
            true
        }
        _ => false,
    }
}

fn lift_xmm_mov128(instr: &Instruction, bitness: u32, b: &mut LirBuilder) -> bool {
    if has_evex_decorators(instr)
        || !can_access_xmm_op(instr, 0, bitness)
        || !can_access_xmm_op(instr, 1, bitness)
    {
        return false;
    }
    match (instr.op_kind(0), instr.op_kind(1)) {
        (OpKind::Register, OpKind::Register) => {
            let (Some(d), Some(s)) = (
                xmm_exact_reg(instr.op_register(0), bitness),
                xmm_exact_reg(instr.op_register(1), bitness),
            ) else {
                return false;
            };
            let v = b.read_reg(s, Width::W128);
            b.write_reg(d, v);
            true
        }
        (OpKind::Register, OpKind::Memory) => {
            if mem_width(instr) != Some(Width::W128) {
                return false;
            }
            let Some(d) = xmm_exact_reg(instr.op_register(0), bitness) else {
                return false;
            };
            let Some((ea, space)) = compute_ea(instr, bitness, b) else {
                return false;
            };
            let v = b.load(ea, Width::W128, space);
            b.write_reg(d, v);
            true
        }
        (OpKind::Memory, OpKind::Register) => {
            if mem_width(instr) != Some(Width::W128) {
                return false;
            }
            let Some(s) = xmm_exact_reg(instr.op_register(1), bitness) else {
                return false;
            };
            let Some((ea, space)) = compute_ea(instr, bitness, b) else {
                return false;
            };
            let v = b.read_reg(s, Width::W128);
            b.store(ea, v, space);
            true
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum XmmLogic {
    Xor,
    And,
    AndNot,
    Or,
}

fn lift_xmm_logic128(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    kind: XmmLogic,
) -> bool {
    if has_evex_decorators(instr) {
        return false;
    }
    // Reject 256/512-bit VEX/EVEX forms so they stay explicit intrinsics.
    if !instr.op_register(0).is_xmm() {
        return false;
    }
    let Some(dst) = xmm_exact_reg(instr.op_register(0), bitness) else {
        return false;
    };
    let mem_op = if is_vex(instr) { 2 } else { 1 };
    if instr.op_kind(mem_op) == OpKind::Memory && mem_width(instr) != Some(Width::W128) {
        return false;
    }
    if is_vex(instr) {
        if !can_access_xmm_op(instr, 1, bitness) || !can_access_xmm_op(instr, 2, bitness) {
            return false;
        }
    } else if !can_access_xmm_op(instr, 0, bitness) || !can_access_xmm_op(instr, 1, bitness) {
        return false;
    }
    let (a, bv) = if is_vex(instr) {
        let (Some(a), Some(bv)) = (
            read_xmm_or_mem(instr, 1, Width::W128, bitness, b),
            read_xmm_or_mem(instr, 2, Width::W128, bitness, b),
        ) else {
            return false;
        };
        (a, bv)
    } else {
        let (Some(a), Some(bv)) = (
            read_xmm_or_mem(instr, 0, Width::W128, bitness, b),
            read_xmm_or_mem(instr, 1, Width::W128, bitness, b),
        ) else {
            return false;
        };
        (a, bv)
    };
    let res = match kind {
        XmmLogic::Xor => b.xor(a, bv),
        XmmLogic::And => b.and(a, bv),
        XmmLogic::AndNot => {
            let na = b.not(a);
            b.and(na, bv)
        }
        XmmLogic::Or => b.or(a, bv),
    };
    b.write_reg(dst, res);
    true
}

#[derive(Clone, Copy)]
enum FpOp {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
}

fn lift_scalar_fp_bin(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    w: Width,
    op: FpOp,
) -> bool {
    if has_evex_decorators(instr) || instr.op_kind(0) != OpKind::Register {
        return false;
    }
    let dst = instr.op_register(0);
    if xmm_exact_reg(dst, bitness).is_none() {
        return false;
    }
    if is_vex(instr) {
        if instr.op_kind(1) != OpKind::Register
            || xmm_exact_reg(instr.op_register(1), bitness).is_none()
            || !can_access_xmm_op(instr, 2, bitness)
        {
            return false;
        }
    } else if !can_access_xmm_op(instr, 1, bitness) {
        return false;
    }
    let (a, bv, upper_src) = if is_vex(instr) {
        let src1 = instr.op_register(1);
        let (Some(a), Some(bv)) = (
            read_xmm_or_mem(instr, 1, w, bitness, b),
            read_xmm_or_mem(instr, 2, w, bitness, b),
        ) else {
            return false;
        };
        (a, bv, src1)
    } else {
        let (Some(a), Some(bv)) = (
            read_xmm_low(b, dst, w, bitness),
            read_xmm_or_mem(instr, 1, w, bitness, b),
        ) else {
            return false;
        };
        (a, bv, dst)
    };
    let res = match op {
        FpOp::Add => b.fadd(a, bv, FpNaNPolicy::X86),
        FpOp::Sub => b.fsub(a, bv, FpNaNPolicy::X86),
        FpOp::Mul => b.fmul(a, bv, FpNaNPolicy::X86),
        FpOp::Div => b.fdiv(a, bv, FpNaNPolicy::X86),
        FpOp::Min => b.fmin(a, bv, FpMinMax::X86, FpNaNPolicy::X86),
        FpOp::Max => b.fmax(a, bv, FpMinMax::X86, FpNaNPolicy::X86),
    };
    write_xmm_merge_src(b, dst, upper_src, res, bitness)
}

fn lift_scalar_fp_sqrt(instr: &Instruction, bitness: u32, b: &mut LirBuilder, w: Width) -> bool {
    if has_evex_decorators(instr) || instr.op_kind(0) != OpKind::Register {
        return false;
    }
    let dst = instr.op_register(0);
    let (src_op, upper_src) = if is_vex(instr) {
        if instr.op_kind(1) != OpKind::Register {
            return false;
        }
        (2, instr.op_register(1))
    } else {
        (1, dst)
    };
    if xmm_exact_reg(dst, bitness).is_none()
        || xmm_exact_reg(upper_src, bitness).is_none()
        || !can_access_xmm_op(instr, src_op, bitness)
    {
        return false;
    }
    let Some(src) = read_xmm_or_mem(instr, src_op, w, bitness, b) else {
        return false;
    };
    let res = b.fsqrt(src, FpNaNPolicy::X86);
    write_xmm_merge_src(b, dst, upper_src, res, bitness)
}

fn lift_ucomi(instr: &Instruction, bitness: u32, b: &mut LirBuilder, w: Width) -> bool {
    if has_evex_decorators(instr)
        || instr.op_kind(0) != OpKind::Register
        || xmm_exact_reg(instr.op_register(0), bitness).is_none()
        || !can_access_xmm_op(instr, 1, bitness)
    {
        return false;
    }
    let (Some(a), Some(bv)) = (
        read_xmm_low(b, instr.op_register(0), w, bitness),
        read_xmm_or_mem(instr, 1, w, bitness, b),
    ) else {
        return false;
    };
    let uno = b.fcmp(a, bv, FpCmpKind::Unordered);
    let eq = b.fcmp(a, bv, FpCmpKind::Eq);
    let lt = b.fcmp(a, bv, FpCmpKind::Lt);
    let zf = b.or(uno, eq);
    let cf = b.or(uno, lt);
    let f0 = b.const_bool(false);
    b.write_flag(ZF, zf);
    b.write_flag(PF, uno);
    b.write_flag(CF, cf);
    b.write_flag(OF, f0);
    b.write_flag(AF, f0);
    b.write_flag(SF, f0);
    true
}

fn lift_cmpss(instr: &Instruction, bitness: u32, b: &mut LirBuilder, w: Width) -> bool {
    if has_evex_decorators(instr) || instr.op_kind(0) != OpKind::Register {
        return false;
    }
    let dst = instr.op_register(0);
    if xmm_exact_reg(dst, bitness).is_none() {
        return false;
    }
    let is_avx = instr.op_count() == 4;
    let (src1, src2_op, imm_op) = if is_avx {
        if instr.op_kind(1) != OpKind::Register {
            return false;
        }
        (instr.op_register(1), 2, 3)
    } else {
        (dst, 1, 2)
    };
    if xmm_exact_reg(src1, bitness).is_none() || !can_access_xmm_op(instr, src2_op, bitness) {
        return false;
    }
    let (Some(a), Some(bv)) = (
        read_xmm_low(b, src1, w, bitness),
        read_xmm_or_mem(instr, src2_op, w, bitness, b),
    ) else {
        return false;
    };
    let imm = (instr.immediate(imm_op) as u8) & if is_avx { 0x1F } else { 0x07 };
    // Full AVX 5-bit compare predicate table (predicates 16..31 mirror 0..15).
    let cond = match imm & 0x0F {
        0 => b.fcmp(a, bv, FpCmpKind::Eq),
        1 => b.fcmp(a, bv, FpCmpKind::Lt),
        2 => b.fcmp(a, bv, FpCmpKind::Le),
        3 => b.fcmp(a, bv, FpCmpKind::Unordered),
        4 => b.fcmp(a, bv, FpCmpKind::Ne),
        5 => {
            let lt = b.fcmp(a, bv, FpCmpKind::Lt);
            b.not(lt)
        }
        6 => {
            let le = b.fcmp(a, bv, FpCmpKind::Le);
            b.not(le)
        }
        7 => b.fcmp(a, bv, FpCmpKind::Ordered),
        8 => {
            let uno = b.fcmp(a, bv, FpCmpKind::Unordered);
            let eq = b.fcmp(a, bv, FpCmpKind::Eq);
            b.or(uno, eq)
        }
        9 => {
            let ge = b.fcmp(a, bv, FpCmpKind::Ge);
            b.not(ge)
        }
        10 => {
            let gt = b.fcmp(a, bv, FpCmpKind::Gt);
            b.not(gt)
        }
        11 => b.const_bool(false),
        12 => {
            let ord = b.fcmp(a, bv, FpCmpKind::Ordered);
            let ne = b.fcmp(a, bv, FpCmpKind::Ne);
            b.and(ord, ne)
        }
        13 => b.fcmp(a, bv, FpCmpKind::Ge),
        14 => b.fcmp(a, bv, FpCmpKind::Gt),
        15 => b.const_bool(true),
        _ => return false,
    };
    let ones = b.const_u64(w, u64::MAX);
    let zero = b.const_u64(w, 0);
    let mask = b.select(cond, ones, zero);
    write_xmm_merge_src(b, dst, src1, mask, bitness)
}

fn lift_cvt_fp_fp(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    src_w: Width,
    dst_w: Width,
) -> bool {
    if has_evex_decorators(instr) || instr.op_kind(0) != OpKind::Register {
        return false;
    }
    let dst = instr.op_register(0);
    let (src_op, upper_src) = if is_vex(instr) {
        if instr.op_kind(1) != OpKind::Register {
            return false;
        }
        (2, instr.op_register(1))
    } else {
        (1, dst)
    };
    if xmm_exact_reg(dst, bitness).is_none()
        || xmm_exact_reg(upper_src, bitness).is_none()
        || !can_access_xmm_op(instr, src_op, bitness)
    {
        return false;
    }
    let Some(src) = read_xmm_or_mem(instr, src_op, src_w, bitness, b) else {
        return false;
    };
    let res = b.fcvt_float(src, dst_w, FpNaNPolicy::X86);
    write_xmm_merge_src(b, dst, upper_src, res, bitness)
}

fn lift_cvt_si_fp(instr: &Instruction, bitness: u32, b: &mut LirBuilder, dst_w: Width) -> bool {
    if has_evex_decorators(instr) || instr.op_kind(0) != OpKind::Register {
        return false;
    }
    let dst = instr.op_register(0);
    let (src_op, upper_src) = if is_vex(instr) {
        if instr.op_kind(1) != OpKind::Register {
            return false;
        }
        (2, instr.op_register(1))
    } else {
        (1, dst)
    };
    if xmm_exact_reg(dst, bitness).is_none()
        || xmm_exact_reg(upper_src, bitness).is_none()
        || !can_access_gpr_op(instr, src_op, bitness)
    {
        return false;
    }
    let Some(sw) = op_width(instr, src_op) else {
        return false;
    };
    if sw != Width::W32 && sw != Width::W64 {
        return false;
    }
    let Some(src) = read_op(instr, src_op, sw, bitness, b) else {
        return false;
    };
    let res = b.fcvt_int_to_float(src, true, dst_w);
    write_xmm_merge_src(b, dst, upper_src, res, bitness)
}

fn lift_cvt_fp_si(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    src_w: Width,
    round: FpRound,
) -> bool {
    if has_evex_decorators(instr)
        || instr.op_kind(0) != OpKind::Register
        || !can_access_gpr_op(instr, 0, bitness)
        || !can_access_xmm_op(instr, 1, bitness)
    {
        return false;
    }
    let dst = instr.op_register(0);
    let Some(dw) = reg_width(dst) else {
        return false;
    };
    if dw != Width::W32 && dw != Width::W64 {
        return false;
    }
    let Some(src) = read_xmm_or_mem(instr, 1, src_w, bitness, b) else {
        return false;
    };
    let res = b.fcvt_float_to_int(src, true, dw, round, FpCvtMode::X86Indefinite);
    write_gpr(b, dst, res, bitness)
}

#[derive(Clone, Copy)]
enum FmaOrder {
    O132,
    O213,
    O231,
}

fn lift_fma3(
    instr: &Instruction,
    bitness: u32,
    b: &mut LirBuilder,
    w: Width,
    order: FmaOrder,
    neg_mul: bool,
    neg_add: bool,
) -> bool {
    if has_evex_decorators(instr)
        || instr.op_kind(0) != OpKind::Register
        || instr.op_kind(1) != OpKind::Register
        || xmm_exact_reg(instr.op_register(0), bitness).is_none()
        || xmm_exact_reg(instr.op_register(1), bitness).is_none()
        || !can_access_xmm_op(instr, 2, bitness)
    {
        return false;
    }
    let dst = instr.op_register(0);
    let (Some(v0), Some(v1), Some(v2)) = (
        read_xmm_low(b, dst, w, bitness),
        read_xmm_low(b, instr.op_register(1), w, bitness),
        read_xmm_or_mem(instr, 2, w, bitness, b),
    ) else {
        return false;
    };
    let (mul_a, mul_b, add_c) = match order {
        FmaOrder::O132 => (v0, v2, v1),
        FmaOrder::O213 => (v1, v0, v2),
        FmaOrder::O231 => (v1, v2, v0),
    };
    let ma = if neg_mul { b.fneg(mul_a) } else { mul_a };
    let ac = if neg_add { b.fneg(add_c) } else { add_c };
    let raw = b.fmadd(ma, mul_b, ac, FpNaNPolicy::X86);

    // Hardware x86 FMA3 checks NaN inputs in arithmetic order (mul_a, mul_b, add_c),
    // quieting the winning NaN without flipping its sign bit for fnmadd/fnmsub.
    let quiet_bit = if w == Width::W32 {
        0x0040_0000u64
    } else {
        0x0008_0000_0000_0000u64
    };
    let qb = b.const_u64(w, quiet_bit);
    let is_na = b.fcmp(mul_a, mul_a, FpCmpKind::Unordered);
    let is_nb = b.fcmp(mul_b, mul_b, FpCmpKind::Unordered);
    let is_nc = b.fcmp(add_c, add_c, FpCmpKind::Unordered);
    let qa = b.or(mul_a, qb);
    let qbv = b.or(mul_b, qb);
    let qc = b.or(add_c, qb);
    let rc = b.select(is_nc, qc, raw);
    let rb = b.select(is_nb, qbv, rc);
    let res = b.select(is_na, qa, rb);
    write_xmm_merge_src(b, dst, dst, res, bitness)
}

// --- Intrinsic fallback (ONLY place calling InstructionInfoFactory) ---

fn emit_intrinsic(instr: &Instruction, bitness: u32, b: &mut LirBuilder) {
    let mut defs: Vec<Storage> = Vec::new();
    let mut uses: Vec<Storage> = Vec::new();
    let mut reads_mem = false;
    let mut writes_mem = false;

    crate::INFO.with(|cell| {
        let mut factory = cell.borrow_mut();
        let info = factory.info_options(instr, InstructionInfoOptions::NONE);
        for ur in info.used_registers() {
            let reg = ur.register();
            let storage = if let Some(g) = full_gpr(reg, bitness) {
                Storage::Reg(g)
            } else if let Some(x) = xmm_base_reg(reg, bitness) {
                Storage::Reg(x)
            } else {
                continue;
            };
            match ur.access() {
                OpAccess::Read | OpAccess::CondRead => {
                    if !uses.contains(&storage) {
                        uses.push(storage);
                    }
                }
                OpAccess::Write | OpAccess::CondWrite => {
                    if !defs.contains(&storage) {
                        defs.push(storage);
                    }
                }
                OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                    if !uses.contains(&storage) {
                        uses.push(storage);
                    }
                    if !defs.contains(&storage) {
                        defs.push(storage);
                    }
                }
                _ => {}
            }
        }
        for um in info.used_memory() {
            match um.access() {
                OpAccess::Read | OpAccess::CondRead => reads_mem = true,
                OpAccess::Write | OpAccess::CondWrite => writes_mem = true,
                OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                    reads_mem = true;
                    writes_mem = true;
                }
                _ => {}
            }
        }
    });

    let push_flags = |mask: u32, dst: &mut Vec<Storage>| {
        for (iced_bit, fid) in [
            (iced_x86::RflagsBits::CF, CF),
            (iced_x86::RflagsBits::PF, PF),
            (iced_x86::RflagsBits::AF, AF),
            (iced_x86::RflagsBits::ZF, ZF),
            (iced_x86::RflagsBits::SF, SF),
            (iced_x86::RflagsBits::DF, DF),
            (iced_x86::RflagsBits::OF, OF),
        ] {
            if (mask & iced_bit) != 0 {
                let s = Storage::Flag(fid);
                if !dst.contains(&s) {
                    dst.push(s);
                }
            }
        }
    };
    push_flags(instr.rflags_read(), &mut uses);
    push_flags(
        instr.rflags_written()
            | instr.rflags_cleared()
            | instr.rflags_set()
            | instr.rflags_undefined(),
        &mut defs,
    );

    let may_trap = matches!(
        instr.flow_control(),
        FlowControl::Exception | FlowControl::Interrupt
    ) || matches!(
        instr.mnemonic(),
        Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Hlt | Mnemonic::Ud0 | Mnemonic::Ud1
    );
    let name = format!("{:?}", instr.mnemonic()).to_ascii_lowercase();
    b.intrinsic(
        name,
        &[],
        &defs,
        &uses,
        reads_mem,
        writes_mem,
        may_trap,
        Width::VOID,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_lift_fallback_matches_fast_path() {
        // mov eax, edi; add eax, 1; ret
        let code: &[u8] = &[0x89, 0xf8, 0x83, 0xc0, 0x01, 0xc3];
        let va = Va(0x401000);

        let mut b_fast = LirBuilder::new(va, Width::W64, fg_core::Endian::Little);
        let n_fast = lift_bytes_into(ArchId::X86_64, code, va, 64, &mut b_fast);
        let f_fast = b_fast.finish();

        let mut b_aligned = LirBuilder::new(va, Width::W64, fg_core::Endian::Little);
        let n_aligned = lift_bytes_into_aligned(ArchId::X86_64, code, va, 64, &mut b_aligned);
        let f_aligned = b_aligned.finish();

        assert_eq!(n_fast, 3);
        assert_eq!(n_fast, n_aligned);
        assert_eq!(f_fast.arena.insts(), f_aligned.arena.insts());

        let mut blk_fast = LirBuilder::new(va, Width::W64, fg_core::Endian::Little);
        let res_fast = lift_block_into(ArchId::X86_64, code, va, 64, 16, &mut blk_fast);
        let bf_fast = blk_fast.finish();

        let mut blk_aligned = LirBuilder::new(va, Width::W64, fg_core::Endian::Little);
        let res_aligned =
            lift_block_into_aligned(ArchId::X86_64, code, va, 64, 16, &mut blk_aligned);
        let bf_aligned = blk_aligned.finish();

        assert_eq!(res_fast, (3, code.len()));
        assert_eq!(res_fast, res_aligned);
        assert_eq!(bf_fast.arena.insts(), bf_aligned.arena.insts());
    }
}
