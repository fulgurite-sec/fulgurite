// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! LIR containers, [`LirBuilder`] for instruction lifters, and O(N)
//! block-local dead-flag pruning.

use crate::arena::{IrArena, IrFunction, Origin};
use crate::effect::Reg;
use crate::op::{
    BranchData, CallData, CallTarget, FpCmpKind, FpCvtMode, FpMinMax, FpNaNPolicy, FpRound,
    IntrinsicData, JumpTarget, LocalLabel, Op, SwitchCase, SwitchData, TrapKind, VaSpan, ValId,
};
use crate::pass::{PassId, PassIdx, Tier};
use crate::storage::{AddrSpace, FlagId, FlagMask, Storage, TempId, Width};
use crate::verify::{VerifyError, verify_function, verify_lifted_insn};
use fg_core::{Endian, Va};
use serde::Serialize;

/// One micro-block inside a single lifted machine instruction (for example, the
/// loop body of x86 `rep movsb`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MicroBlock {
    /// Local label identifying this micro-block.
    pub label: LocalLabel,
    /// Ordered sequence of instruction IDs in this micro-block.
    pub insts: Vec<ValId>,
}

/// Result of lifting a single machine instruction into LIR micro-blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LiftedInsn {
    /// Address of the lifted machine instruction.
    pub va: Va,
    /// Pointer width active when lifting.
    pub ptr_width: Width,
    /// Default byte order active when lifting.
    pub endian: Endian,
    /// Backing arena for all instructions in this lifted instruction.
    pub arena: IrArena,
    /// Micro-blocks starting at entry block `LocalLabel(0)`.
    pub blocks: Vec<MicroBlock>,
}

impl LiftedInsn {
    /// Runs structural verification on this lifted instruction.
    pub fn verify(&self) -> Result<(), Vec<VerifyError>> {
        verify_lifted_insn(self)
    }

    /// Prunes provably dead flag writes within each micro-block, returning the
    /// number of removed instructions.
    ///
    /// Single-instruction CPU oracle tests leave this off so every flag write
    /// emitted by the lifter is verified against hardware.
    pub fn prune_local_dead_flags(&mut self) -> usize {
        prune_blocks_dead_flags(self.blocks.iter_mut().map(|b| &mut b.insts), &self.arena)
    }
}

/// Builder used by architecture modules (`Arch::lift`) to emit LIR for one
/// machine instruction (or a sequence of instructions in a block).
pub struct LirBuilder {
    va: Va,
    ptr_width: Width,
    endian: Endian,
    pass_idx: PassIdx,
    arena: IrArena,
    blocks: Vec<MicroBlock>,
    cur_block: usize,
    next_temp: u32,
}

impl LirBuilder {
    /// Starts a new builder for `va` with `ptr_width` and `endian`.
    pub fn new(va: Va, ptr_width: Width, endian: Endian) -> LirBuilder {
        let mut arena = IrArena::new();
        let pass_idx = arena.intern_pass(PassId::LIFT);
        LirBuilder {
            va,
            ptr_width,
            endian,
            pass_idx,
            arena,
            blocks: vec![MicroBlock {
                label: LocalLabel(0),
                insts: Vec::new(),
            }],
            cur_block: 0,
            next_temp: 0,
        }
    }

    /// Current machine instruction address attached to emitted origins.
    #[inline]
    pub fn va(&self) -> Va {
        self.va
    }

    /// Updates the machine instruction address attached to subsequent nodes.
    #[inline]
    pub fn set_va(&mut self, va: Va) {
        self.va = va;
    }

    /// Updates the pass ID attached to subsequent nodes.
    pub fn set_pass(&mut self, pass: PassId) {
        self.pass_idx = self.arena.intern_pass(pass);
    }

    /// Native pointer width for this builder.
    #[inline]
    pub fn ptr_width(&self) -> Width {
        self.ptr_width
    }

    /// Default byte order for this builder.
    #[inline]
    pub fn endian(&self) -> Endian {
        self.endian
    }

    /// Bit width of an emitted value ID.
    #[inline]
    pub fn width_of(&self, val: ValId) -> Width {
        self.arena.inst(val).map_or(Width::VOID, |inst| inst.width)
    }

    /// Allocates a fresh lifter-local temporary storage ID.
    #[inline]
    pub fn alloc_temp(&mut self) -> TempId {
        let id = TempId(self.next_temp);
        self.next_temp += 1;
        id
    }

    /// Creates a new detached micro-block label.
    pub fn new_label(&mut self) -> LocalLabel {
        let label = LocalLabel(u32::try_from(self.blocks.len()).expect("too many micro-blocks"));
        self.blocks.push(MicroBlock {
            label,
            insts: Vec::new(),
        });
        label
    }

    /// Switches emission to `label`.
    ///
    /// Panics if `label` was not allocated by this builder.
    pub fn bind_label(&mut self, label: LocalLabel) {
        let idx = label.0 as usize;
        assert!(idx < self.blocks.len(), "unknown local label {label:?}");
        self.cur_block = idx;
    }

    /// Current micro-block label.
    #[inline]
    pub fn current_label(&self) -> LocalLabel {
        self.blocks[self.cur_block].label
    }

    /// Low-level emit helper attaching the builder's current origin.
    pub fn emit(&mut self, op: Op, width: Width) -> ValId {
        let origin = Origin {
            insns: VaSpan::One(self.va),
            pass: self.pass_idx,
            rewrite_of: None,
        };
        let id = self.arena.push(op, width, origin);
        self.blocks[self.cur_block].insts.push(id);
        id
    }

    /// Emits an integer constant masked to `width`.
    pub fn const_u64(&mut self, width: Width, value: u64) -> ValId {
        let masked = if width.bits() >= 64 {
            value
        } else {
            value & (width.mask_u128() as u64)
        };
        self.emit(Op::Const(masked), width)
    }

    /// Emits a 1-bit boolean constant.
    pub fn const_bool(&mut self, value: bool) -> ValId {
        self.emit(Op::Const(u64::from(value)), Width::W1)
    }

    /// Emits a 128-bit constant masked to `width`.
    pub fn const_u128(&mut self, width: Width, value: u128) -> ValId {
        let masked = value & width.mask_u128();
        if masked <= u64::MAX as u128 {
            self.emit(Op::Const(masked as u64), width)
        } else {
            let cid = self.arena.push_const128(masked);
            self.emit(Op::Const128(cid), width)
        }
    }

    /// Emits an architecturally undefined value of `width`.
    pub fn undef(&mut self, width: Width) -> ValId {
        self.emit(Op::Undef, width)
    }

    /// Reads a full-width architectural register.
    pub fn read_reg(&mut self, reg: Reg, width: Width) -> ValId {
        self.emit(Op::Read(Storage::Reg(reg)), width)
    }

    /// Reads a single processor flag bit.
    pub fn read_flag(&mut self, flag: FlagId) -> ValId {
        self.emit(Op::Read(Storage::Flag(flag)), Width::W1)
    }

    /// Reads a lifter-local temporary.
    pub fn read_temp(&mut self, temp: TempId, width: Width) -> ValId {
        self.emit(Op::Read(Storage::Temp(temp)), width)
    }

    /// Writes a full-width architectural register.
    pub fn write_reg(&mut self, reg: Reg, val: ValId) -> ValId {
        self.emit(
            Op::Write {
                dst: Storage::Reg(reg),
                val,
            },
            Width::VOID,
        )
    }

    /// Writes a single processor flag bit.
    pub fn write_flag(&mut self, flag: FlagId, val: ValId) -> ValId {
        self.emit(
            Op::Write {
                dst: Storage::Flag(flag),
                val,
            },
            Width::VOID,
        )
    }

    /// Writes a lifter-local temporary.
    pub fn write_temp(&mut self, temp: TempId, val: ValId) -> ValId {
        self.emit(
            Op::Write {
                dst: Storage::Temp(temp),
                val,
            },
            Width::VOID,
        )
    }

    // --- Integer arithmetic ---

    /// Wrapping addition.
    pub fn add(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Add(a, b), w)
    }

    /// Wrapping subtraction.
    pub fn sub(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Sub(a, b), w)
    }

    /// Low bits of multiplication.
    pub fn mul(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Mul(a, b), w)
    }

    /// High bits of unsigned multiplication.
    pub fn umulh(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::UMulH(a, b), w)
    }

    /// High bits of signed multiplication.
    pub fn smulh(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::SMulH(a, b), w)
    }

    /// Total unsigned division (`div 0 -> 0`).
    pub fn udiv(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::UDiv(a, b), w)
    }

    /// Total signed division (`div 0 -> 0`, `INT_MIN / -1 -> INT_MIN`).
    pub fn sdiv(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::SDiv(a, b), w)
    }

    /// Total unsigned remainder (`rem 0 -> 0`).
    pub fn urem(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::URem(a, b), w)
    }

    /// Total signed remainder (`rem 0 -> 0`, `INT_MIN % -1 -> 0`).
    pub fn srem(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::SRem(a, b), w)
    }

    /// Wrapping negation (`0 - a`).
    pub fn neg(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Neg(a), w)
    }

    // --- Flag / carry primitives ---

    /// Unsigned carry-out of `a + b` (1-bit).
    pub fn carry_add(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::CarryAdd(a, b), Width::W1)
    }

    /// Signed overflow of `a + b` (1-bit).
    pub fn overflow_add(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::OverflowAdd(a, b), Width::W1)
    }

    /// Unsigned carry-out of `a + b + c` (1-bit).
    pub fn carry_adc(&mut self, a: ValId, b: ValId, c: ValId) -> ValId {
        self.emit(Op::CarryAdc(a, b, c), Width::W1)
    }

    /// Signed overflow of `a + b + c` (1-bit).
    pub fn overflow_adc(&mut self, a: ValId, b: ValId, c: ValId) -> ValId {
        self.emit(Op::OverflowAdc(a, b, c), Width::W1)
    }

    /// Unsigned borrow-out of `a - b` (1-bit).
    pub fn carry_sub(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::CarrySub(a, b), Width::W1)
    }

    /// Signed overflow of `a - b` (1-bit).
    pub fn overflow_sub(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::OverflowSub(a, b), Width::W1)
    }

    /// Unsigned borrow-out of `a - b - c` (1-bit).
    pub fn carry_sbb(&mut self, a: ValId, b: ValId, c: ValId) -> ValId {
        self.emit(Op::CarrySbb(a, b, c), Width::W1)
    }

    /// Signed overflow of `a - b - c` (1-bit).
    pub fn overflow_sbb(&mut self, a: ValId, b: ValId, c: ValId) -> ValId {
        self.emit(Op::OverflowSbb(a, b, c), Width::W1)
    }

    /// Even parity of the low byte (1-bit).
    pub fn parity(&mut self, a: ValId) -> ValId {
        self.emit(Op::Parity(a), Width::W1)
    }

    // --- Bitwise, shifts, rotates, bitops ---

    /// Bitwise AND.
    pub fn and(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::And(a, b), w)
    }

    /// Bitwise OR.
    pub fn or(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Or(a, b), w)
    }

    /// Bitwise XOR.
    pub fn xor(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Xor(a, b), w)
    }

    /// Bitwise NOT.
    pub fn not(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Not(a), w)
    }

    /// Logical shift left.
    pub fn shl(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Shl(a, b), w)
    }

    /// Logical shift right.
    pub fn lshr(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::LShr(a, b), w)
    }

    /// Arithmetic shift right.
    pub fn ashr(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::AShr(a, b), w)
    }

    /// Rotate left.
    pub fn rol(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Rol(a, b), w)
    }

    /// Rotate right.
    pub fn ror(&mut self, a: ValId, b: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Ror(a, b), w)
    }

    /// Population count.
    pub fn popcount(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::PopCount(a), w)
    }

    /// Count leading zeros.
    pub fn clz(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Clz(a), w)
    }

    /// Count trailing zeros.
    pub fn ctz(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::Ctz(a), w)
    }

    /// Reverse bit order.
    pub fn bit_reverse(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::BitReverse(a), w)
    }

    /// Reverse byte order.
    pub fn byte_swap(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::ByteSwap(a), w)
    }

    // --- Width conversions and slicing ---

    /// Zero-extend to `width`.
    pub fn zext(&mut self, a: ValId, width: Width) -> ValId {
        self.emit(Op::ZExt(a), width)
    }

    /// Sign-extend to `width`.
    pub fn sext(&mut self, a: ValId, width: Width) -> ValId {
        self.emit(Op::SExt(a), width)
    }

    /// Truncate to `width`.
    pub fn trunc(&mut self, a: ValId, width: Width) -> ValId {
        self.emit(Op::Trunc(a), width)
    }

    /// Extract `width` bits starting at bit offset `lo`.
    pub fn extract(&mut self, src: ValId, lo: u16, width: Width) -> ValId {
        self.emit(Op::Extract { src, lo }, width)
    }

    /// Concatenate `(hi, lo)`.
    pub fn concat(&mut self, hi: ValId, lo: ValId) -> ValId {
        let w = Width(
            self.width_of(hi)
                .bits()
                .saturating_add(self.width_of(lo).bits()),
        );
        self.emit(Op::Concat(hi, lo), w)
    }

    // --- Integer comparisons & select ---

    /// Equal (1-bit).
    pub fn eq(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::Eq(a, b), Width::W1)
    }

    /// Not equal (1-bit).
    pub fn ne(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::Ne(a, b), Width::W1)
    }

    /// Unsigned less than (1-bit).
    pub fn ult(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::ULt(a, b), Width::W1)
    }

    /// Unsigned less than or equal (1-bit).
    pub fn ule(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::ULe(a, b), Width::W1)
    }

    /// Signed less than (1-bit).
    pub fn slt(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::SLt(a, b), Width::W1)
    }

    /// Signed less than or equal (1-bit).
    pub fn sle(&mut self, a: ValId, b: ValId) -> ValId {
        self.emit(Op::SLe(a, b), Width::W1)
    }

    /// Conditional selection (`cond ? if_true : if_false`).
    pub fn select(&mut self, cond: ValId, if_true: ValId, if_false: ValId) -> ValId {
        let w = self.width_of(if_true);
        self.emit(
            Op::Select {
                cond,
                if_true,
                if_false,
            },
            w,
        )
    }

    // --- IEEE-754 scalar floating-point ---

    /// Scalar floating-point addition.
    pub fn fadd(&mut self, a: ValId, b: ValId, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FAdd(a, b, policy), w)
    }

    /// Scalar floating-point subtraction.
    pub fn fsub(&mut self, a: ValId, b: ValId, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FSub(a, b, policy), w)
    }

    /// Scalar floating-point multiplication.
    pub fn fmul(&mut self, a: ValId, b: ValId, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FMul(a, b, policy), w)
    }

    /// Scalar floating-point division.
    pub fn fdiv(&mut self, a: ValId, b: ValId, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FDiv(a, b, policy), w)
    }

    /// Scalar floating-point square root.
    pub fn fsqrt(&mut self, a: ValId, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FSqrt(a, policy), w)
    }

    /// Scalar floating-point round to an integral floating-point value.
    pub fn fround(&mut self, a: ValId, round: FpRound, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FRound(a, round, policy), w)
    }

    /// Scalar floating-point negation.
    pub fn fneg(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FNeg(a), w)
    }

    /// Scalar floating-point absolute value.
    pub fn fabs(&mut self, a: ValId) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FAbs(a), w)
    }

    /// Fused multiply-add `a * b + c`.
    pub fn fmadd(&mut self, a: ValId, b: ValId, c: ValId, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        let args = self.arena.push_args(&[a, b, c]);
        self.emit(Op::FMAdd { args, policy }, w)
    }

    /// Scalar floating-point minimum.
    pub fn fmin(&mut self, a: ValId, b: ValId, mode: FpMinMax, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FMin(a, b, mode, policy), w)
    }

    /// Scalar floating-point maximum.
    pub fn fmax(&mut self, a: ValId, b: ValId, mode: FpMinMax, policy: FpNaNPolicy) -> ValId {
        let w = self.width_of(a);
        self.emit(Op::FMax(a, b, mode, policy), w)
    }

    /// Scalar floating-point comparison (1-bit).
    pub fn fcmp(&mut self, a: ValId, b: ValId, kind: FpCmpKind) -> ValId {
        self.emit(Op::FCmp(a, b, kind), Width::W1)
    }

    /// Convert floating-point precision (`f32 <-> f64`).
    pub fn fcvt_float(&mut self, src: ValId, dst_width: Width, policy: FpNaNPolicy) -> ValId {
        self.emit(Op::FCvtFloat(src, policy), dst_width)
    }

    /// Convert integer to scalar floating-point.
    pub fn fcvt_int_to_float(&mut self, src: ValId, signed: bool, dst_width: Width) -> ValId {
        self.emit(Op::FCvtIntToFloat { src, signed }, dst_width)
    }

    /// Convert scalar floating-point to integer.
    pub fn fcvt_float_to_int(
        &mut self,
        src: ValId,
        signed: bool,
        dst_width: Width,
        round: FpRound,
        mode: FpCvtMode,
    ) -> ValId {
        self.emit(
            Op::FCvtFloatToInt {
                src,
                signed,
                round,
                mode,
            },
            dst_width,
        )
    }

    // --- Memory ---

    /// Load `width` bits from `addr` in `space` using the builder's default endianness.
    pub fn load(&mut self, addr: ValId, width: Width, space: AddrSpace) -> ValId {
        self.emit(
            Op::Load {
                addr,
                space,
                endian: self.endian,
            },
            width,
        )
    }

    /// Store `val` to `addr` in `space` using the builder's default endianness.
    pub fn store(&mut self, addr: ValId, val: ValId, space: AddrSpace) -> ValId {
        self.emit(
            Op::Store {
                addr,
                val,
                space,
                endian: self.endian,
            },
            Width::VOID,
        )
    }

    // --- Calls, intrinsics, control flow ---

    /// Direct call to `target`.
    pub fn call_direct(&mut self, target: Va) -> ValId {
        let cid = self.arena.push_call(CallData {
            target: CallTarget::Direct(target),
            args: crate::op::ArgRange::EMPTY,
            arg_storages: crate::op::StorageRange::EMPTY,
            rets: crate::op::ArgRange::EMPTY,
            ret_storages: crate::op::StorageRange::EMPTY,
            sp_val: None,
            conv: None,
        });
        self.emit(Op::Call(cid), Width::VOID)
    }

    /// Indirect call through `target`.
    pub fn call_indirect(&mut self, target: ValId) -> ValId {
        let cid = self.arena.push_call(CallData {
            target: CallTarget::Indirect(target),
            args: crate::op::ArgRange::EMPTY,
            arg_storages: crate::op::StorageRange::EMPTY,
            rets: crate::op::ArgRange::EMPTY,
            ret_storages: crate::op::StorageRange::EMPTY,
            sp_val: None,
            conv: None,
        });
        self.emit(Op::Call(cid), Width::VOID)
    }

    /// Emits an explicit opaque intrinsic carrying exact defs/uses/memory flags.
    #[allow(clippy::too_many_arguments)]
    pub fn intrinsic(
        &mut self,
        name: impl Into<String>,
        args: &[ValId],
        defs: &[Storage],
        uses: &[Storage],
        reads_mem: bool,
        writes_mem: bool,
        may_trap: bool,
        width: Width,
    ) -> ValId {
        let args_range = self.arena.push_args(args);
        let defs_range = self.arena.push_storages(defs);
        let uses_range = self.arena.push_storages(uses);
        let id = self.arena.push_intrinsic(IntrinsicData {
            name: name.into(),
            args: args_range,
            defs: defs_range,
            uses: uses_range,
            reads_mem,
            writes_mem,
            may_trap,
        });
        self.emit(Op::Intrinsic(id), width)
    }

    /// Emits an unconditional jump.
    pub fn jump(&mut self, target: JumpTarget) -> ValId {
        self.emit(Op::Jump(target), Width::VOID)
    }

    /// Emits a conditional branch.
    pub fn branch(&mut self, cond: ValId, taken: JumpTarget, fallthrough: JumpTarget) -> ValId {
        let bid = self.arena.push_branch(BranchData {
            cond,
            taken,
            fallthrough,
        });
        self.emit(Op::Branch(bid), Width::VOID)
    }

    /// Emits a resolved multi-way jump-table switch.
    pub fn switch(&mut self, target: ValId, cases: &[SwitchCase]) -> ValId {
        let case_range = self.arena.push_switch_cases(cases);
        let sid = self.arena.push_switch(SwitchData {
            target,
            cases: case_range,
        });
        self.emit(Op::Switch(sid), Width::VOID)
    }

    /// True if the current micro-block ends with a terminator instruction.
    #[inline]
    pub fn current_block_is_terminated(&self) -> bool {
        self.blocks[self.cur_block]
            .insts
            .last()
            .and_then(|&id| self.arena.inst(id))
            .is_some_and(|inst| inst.op.is_terminator())
    }

    /// Emits a return terminator.
    pub fn ret(&mut self) -> ValId {
        self.emit(Op::Ret, Width::VOID)
    }

    /// Emits an architectural trap terminator.
    pub fn trap(&mut self, kind: TrapKind) -> ValId {
        self.emit(Op::Trap(kind), Width::VOID)
    }

    /// Runs block-local dead-flag pruning on all micro-blocks built so far.
    pub fn prune_local_dead_flags(&mut self) -> usize {
        prune_blocks_dead_flags(self.blocks.iter_mut().map(|b| &mut b.insts), &self.arena)
    }

    /// Finalizes this builder into a [`LiftedInsn`].
    pub fn finish(self) -> LiftedInsn {
        LiftedInsn {
            va: self.va,
            ptr_width: self.ptr_width,
            endian: self.endian,
            arena: self.arena,
            blocks: self.blocks,
        }
    }

    /// Consumes this builder into its raw single-arena parts for zero-copy
    /// function lifting.
    pub fn into_parts(self) -> (IrArena, Vec<MicroBlock>, Width, Endian) {
        (self.arena, self.blocks, self.ptr_width, self.endian)
    }
}

/// Runs backward O(N) block-local dead-flag pruning across a set of blocks
/// using O(insts) total memory. Any value referenced from a block other than its
/// defining block is conservatively kept live.
pub(crate) fn prune_blocks_dead_flags<'a>(
    blocks: impl Iterator<Item = &'a mut Vec<ValId>>,
    arena: &IrArena,
) -> usize {
    let mut all: Vec<&'a mut Vec<ValId>> = blocks.collect();
    if all.is_empty() {
        return 0;
    }
    let n = arena.len();
    let mut def_block = vec![u32::MAX; n];
    for (bi, insts) in all.iter().enumerate() {
        for &vid in insts.iter() {
            if let Some(slot) = def_block.get_mut(vid.0 as usize) {
                *slot = bi as u32;
            }
        }
    }
    let mut used = vec![false; n];
    for (bi, insts) in all.iter().enumerate() {
        for &vid in insts.iter() {
            if let Some(inst) = arena.inst(vid) {
                inst.op.for_each_use(arena, |u| {
                    if let Some(&db) = def_block.get(u.0 as usize)
                        && db != u32::MAX
                        && db as usize != bi
                    {
                        used[u.0 as usize] = true;
                    }
                });
            }
        }
    }
    let mut removed = 0;
    for insts in &mut all {
        removed += prune_block_dead_flags_with_used(insts, arena, &mut used);
    }
    removed
}

/// Backward O(N) block-local dead-flag pruner reusing a single `used` bitset
/// pre-seeded with all cross-block uses.
///
/// Tracks `killed_flags`: flags guaranteed to be overwritten later in the same
/// block without being read in between. Conservatively resets `killed_flags`
/// on any terminator, call, or intrinsic that could observe flags.
fn prune_block_dead_flags_with_used(
    insts: &mut Vec<ValId>,
    arena: &IrArena,
    used: &mut [bool],
) -> usize {
    if insts.is_empty() {
        return 0;
    }
    let mut killed = FlagMask::EMPTY;
    let mut keep = vec![true; insts.len()];

    for (pos, &vid) in insts.iter().enumerate().rev() {
        let Some(inst) = arena.inst(vid) else {
            continue;
        };
        let is_used = used.get(vid.0 as usize).copied().unwrap_or(false);

        match inst.op {
            Op::Write {
                dst: Storage::Flag(flag),
                val,
            } => {
                if killed.contains(flag) {
                    keep[pos] = false;
                } else {
                    killed.insert(flag);
                    if let Some(u) = used.get_mut(val.0 as usize) {
                        *u = true;
                    }
                }
            }
            Op::Read(Storage::Flag(flag)) => {
                if is_used {
                    killed.remove(flag);
                } else {
                    keep[pos] = false;
                }
            }
            Op::Call(_) => {
                killed = FlagMask::EMPTY;
                inst.op.for_each_use(arena, |u| {
                    if let Some(slot) = used.get_mut(u.0 as usize) {
                        *slot = true;
                    }
                });
            }
            Op::Intrinsic(id) => {
                if let Some(intr) = arena.intrinsic(id) {
                    let reads_any_flag = arena
                        .storages(intr.uses)
                        .iter()
                        .any(|s| matches!(s, Storage::Flag(_)));
                    if reads_any_flag || intr.may_trap {
                        killed = FlagMask::EMPTY;
                    } else {
                        for s in arena.storages(intr.defs) {
                            if let Storage::Flag(f) = *s {
                                killed.insert(f);
                            }
                        }
                    }
                } else {
                    killed = FlagMask::EMPTY;
                }
                inst.op.for_each_use(arena, |u| {
                    if let Some(slot) = used.get_mut(u.0 as usize) {
                        *slot = true;
                    }
                });
            }
            ref op if op.is_terminator() => {
                killed = FlagMask::EMPTY;
                op.for_each_use(arena, |u| {
                    if let Some(slot) = used.get_mut(u.0 as usize) {
                        *slot = true;
                    }
                });
            }
            ref op if op.is_pure(arena) && !is_used => {
                keep[pos] = false;
            }
            ref op => {
                op.for_each_use(arena, |u| {
                    if let Some(slot) = used.get_mut(u.0 as usize) {
                        *slot = true;
                    }
                });
            }
        }
    }

    let before = insts.len();
    let mut idx = 0;
    insts.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
    before - insts.len()
}

/// Typed wrapper around an [`IrFunction`] guaranteeing `tier == Tier::Lir`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LirFunction(IrFunction);

impl LirFunction {
    /// Creates an empty LIR function container.
    pub fn new(entry: Va, ptr_width: Width, endian: Endian) -> LirFunction {
        LirFunction(IrFunction::new(entry, Tier::Lir, false, ptr_width, endian))
    }

    /// Creates an empty SSA-form LIR function container.
    pub fn new_ssa(entry: Va, ptr_width: Width, endian: Endian) -> LirFunction {
        LirFunction(IrFunction::new(entry, Tier::Lir, true, ptr_width, endian))
    }

    /// Wraps an existing [`IrFunction`], returning `None` if its tier is not [`Tier::Lir`].
    pub fn try_from_ir(ir: IrFunction) -> Option<LirFunction> {
        (ir.tier == Tier::Lir).then_some(LirFunction(ir))
    }

    /// Shared reference to the underlying [`IrFunction`].
    #[inline]
    pub fn as_ir(&self) -> &IrFunction {
        &self.0
    }

    /// Mutable reference to the underlying [`IrFunction`].
    #[inline]
    pub fn as_ir_mut(&mut self) -> &mut IrFunction {
        &mut self.0
    }

    /// Unwraps the underlying [`IrFunction`].
    #[inline]
    pub fn into_ir(self) -> IrFunction {
        self.0
    }

    /// Runs structural verification on this LIR function.
    pub fn verify(&self) -> Result<(), Vec<VerifyError>> {
        verify_function(&self.0)
    }

    /// Runs block-local dead-flag pruning across all blocks, returning the
    /// number of removed instructions.
    pub fn prune_local_dead_flags(&mut self) -> usize {
        self.0.prune_local_dead_flags()
    }
}
