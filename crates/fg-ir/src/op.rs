// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Compact IR value/node IDs, pooled descriptors, IEEE-754 policies, and the
//! shared [`Op`] instruction set for LIR and MIR.

use crate::arena::IrArena;
use crate::storage::{AddrSpace, Storage};
use fg_core::{Endian, Va};
use serde::Serialize;

/// Index of an instruction/value inside an [`IrArena`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ValId(pub u32);

/// Index of a basic block inside an `IrFunction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct BlockId(pub u32);

/// Lifter-local label for micro-blocks inside a single lifted instruction
/// (for example x86 `rep` string loops).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct LocalLabel(pub u32);

/// Index of a 128-bit constant inside `IrArena`'s constant pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ConstId(pub u32);

/// Index of a [`CallData`] record inside `IrArena`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct CallId(pub u32);

/// Index of a [`BranchData`] record inside `IrArena`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct BranchId(pub u32);

/// Index of a [`SwitchData`] record inside `IrArena`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SwitchId(pub u32);

/// One resolved jump-table entry inside a [`SwitchData`] descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct SwitchCase {
    /// Target virtual address stored in the jump table.
    pub va: Va,
    /// Corresponding basic block inside the `IrFunction`.
    pub block: BlockId,
}

/// Contiguous slice of [`SwitchCase`] entries stored in `IrArena`'s switch-case pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct SwitchCaseRange {
    /// First index in the switch-case pool.
    pub start: u32,
    /// Number of cases.
    pub len: u16,
}

impl SwitchCaseRange {
    /// Empty switch-case range.
    pub const EMPTY: SwitchCaseRange = SwitchCaseRange { start: 0, len: 0 };

    /// True if this range contains no cases.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Pooled descriptor for [`Op::Switch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct SwitchData {
    /// Dynamically computed jump target address (`ptr_width`).
    pub target: ValId,
    /// Resolved `(va, block)` targets sorted deterministically by `va`.
    pub cases: SwitchCaseRange,
}

/// Index of an [`IntrinsicData`] record inside `IrArena`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct IntrinsicId(pub u32);

/// Contiguous slice of [`ValId`] operands stored in `IrArena`'s argument pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct ArgRange {
    /// First index in the argument pool.
    pub start: u32,
    /// Number of arguments.
    pub len: u16,
}

impl ArgRange {
    /// Empty argument range.
    pub const EMPTY: ArgRange = ArgRange { start: 0, len: 0 };

    /// True if this range contains no arguments.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Contiguous slice of [`Storage`] locations stored in `IrArena`'s storage pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct StorageRange {
    /// First index in the storage pool.
    pub start: u32,
    /// Number of storage entries.
    pub len: u16,
}

impl StorageRange {
    /// Empty storage range.
    pub const EMPTY: StorageRange = StorageRange { start: 0, len: 0 };

    /// True if this range contains no storage entries.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Compact representation of zero, one, or many source machine-instruction
/// addresses attached to an IR node's origin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum VaSpan {
    /// Synthetic node not tied to a machine instruction.
    #[default]
    None,
    /// Derived from a single machine instruction.
    One(Va),
    /// Derived from multiple instructions interned in `IrArena`'s VA pool.
    Pool {
        /// First index in the VA pool.
        start: u32,
        /// Number of instruction addresses.
        len: u16,
    },
}

/// Architecture-specific NaN propagation and canonicalization rules for
/// IEEE-754 scalar floating-point operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FpNaNPolicy {
    /// x86/SSE rules: first NaN operand wins (quieted); generated NaN is `-qNaN`.
    X86,
    /// AArch64 rules: first sNaN wins (quieted), then first qNaN; generated NaN is `+qNaN`.
    Arm64,
}

/// IEEE-754 rounding mode for floating-point-to-integer conversions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FpRound {
    /// Round to nearest, ties to even (default IEEE-754 mode).
    NearestEven,
    /// Round toward zero (truncation).
    TowardZero,
    /// Round toward negative infinity.
    Floor,
    /// Round toward positive infinity.
    Ceil,
    /// Round to nearest, ties away from zero.
    NearestAway,
}

/// Semantics for scalar floating-point `min`/`max` on NaNs and signed zeros.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FpMinMax {
    /// x86 `minss`/`maxss`: returns the second operand when either operand is NaN
    /// or when both are zero (`-0.0` vs `+0.0`).
    X86,
    /// IEEE-754 / AArch64 `fmin`/`fmax`: propagates NaNs; `-0.0 < +0.0`.
    IeeePropagateNaN,
    /// IEEE-754 / AArch64 `fminnm`/`fmaxnm`: returns the numeric operand if only
    /// one operand is a quiet NaN; `-0.0 < +0.0`.
    IeeeNum,
}

/// Out-of-range and NaN behavior for float-to-integer conversions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FpCvtMode {
    /// x86 `cvt*2si`: returns the signed minimum integer indefinite value (`INT_MIN`).
    X86Indefinite,
    /// AArch64 `fcvt*`: NaN maps to `0`, out-of-range values saturate to `[MIN, MAX]`.
    Arm64Saturating,
}

/// Scalar floating-point comparison predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FpCmpKind {
    /// Ordered equal (`a == b`, false on NaN).
    Eq,
    /// Unordered or not equal (`!(a == b)`, true on NaN).
    Ne,
    /// Ordered less than (`a < b`, false on NaN).
    Lt,
    /// Ordered less than or equal (`a <= b`, false on NaN).
    Le,
    /// Ordered greater than (`a > b`, false on NaN).
    Gt,
    /// Ordered greater than or equal (`a >= b`, false on NaN).
    Ge,
    /// Either operand is NaN.
    Unordered,
    /// Neither operand is NaN.
    Ordered,
}

/// Architectural trap or fault kind emitted by [`Op::Trap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TrapKind {
    /// Divide by zero or signed overflow on divide (`#DE`).
    DivError,
    /// Explicit arithmetic overflow trap (`into`, `overflow`).
    Overflow,
    /// Software breakpoint (`int3`, `brk`).
    Breakpoint,
    /// Illegal or undefined instruction (`ud2`, `udf`).
    Illegal,
    /// Bounds-check failure.
    Bounds,
    /// Control reached a call that never returns.
    NoReturn,
    /// Other/user-defined trap.
    User,
}

/// Destination of a [`Op::Jump`] or [`BranchData`] edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum JumpTarget {
    /// Virtual address of a machine instruction (before block linking).
    Va(Va),
    /// Basic block inside an `IrFunction`.
    Block(BlockId),
    /// Micro-block label inside a `LiftedInsn`.
    Local(LocalLabel),
    /// Dynamically computed target address.
    Indirect(ValId),
}

/// Target of a [`CallData`] transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum CallTarget {
    /// Direct call to a statically known virtual address.
    Direct(Va),
    /// Indirect call through a computed address.
    Indirect(ValId),
}

/// Pooled descriptor for [`Op::Call`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct CallData {
    /// Called target.
    pub target: CallTarget,
    /// Call argument values (empty in raw LIR; populated by ABI lowering).
    pub args: ArgRange,
    /// Backing storage locations paired 1:1 with `args` when populated.
    pub arg_storages: StorageRange,
    /// Call return values (empty in raw LIR; populated by ABI lowering).
    pub rets: ArgRange,
    /// Backing storage locations paired 1:1 with `rets` when populated.
    pub ret_storages: StorageRange,
    /// Stack pointer value entering the call (when stripped from pre-call writes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sp_val: Option<ValId>,
    /// Calling convention name, if resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conv: Option<&'static str>,
}

/// Pooled descriptor for [`Op::Branch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct BranchData {
    /// 1-bit branch condition.
    pub cond: ValId,
    /// Destination when `cond` is true.
    pub taken: JumpTarget,
    /// Destination when `cond` is false.
    pub fallthrough: JumpTarget,
}

/// Pooled descriptor for [`Op::Intrinsic`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct IntrinsicData {
    /// Stable mnemonic/intrinsic name (e.g. `"cpuid"`, `"syscall"`, `"vaddps"`).
    pub name: String,
    /// Explicit input value operands.
    pub args: ArgRange,
    /// Storage locations that the intrinsic may overwrite.
    pub defs: StorageRange,
    /// Storage locations that the intrinsic may read.
    pub uses: StorageRange,
    /// True if the intrinsic may read memory.
    pub reads_mem: bool,
    /// True if the intrinsic may write memory.
    pub writes_mem: bool,
    /// True if the intrinsic may trap or terminate execution.
    pub may_trap: bool,
}

/// Shared bit-precise instruction set for LIR and MIR.
///
/// Variable-length and oversized metadata ([`CallData`], [`BranchData`],
/// [`IntrinsicData`], 128-bit constants, and 3-operand FMA args) are pooled in
/// [`IrArena`] so every `Inst` stays compact and cache-dense.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
pub enum Op {
    // --- Constants and inputs ---
    /// Integer or bit-pattern constant up to 64 bits (masked to `Inst::width`).
    Const(u64),
    /// Constant up to 128 bits stored in `IrArena`'s constant pool.
    Const128(ConstId),
    /// Architecturally undefined value (all bits marked undefined in `eval`).
    Undef,
    /// Reads the current value of a storage location.
    Read(Storage),
    /// Incoming function parameter (used in MIR).
    Param {
        /// Zero-based parameter index.
        index: u16,
        /// Optional backing register or stack slot.
        storage: Option<Storage>,
    },

    // --- Integer arithmetic ---
    /// Wrapping two's-complement addition.
    Add(ValId, ValId),
    /// Wrapping two's-complement subtraction.
    Sub(ValId, ValId),
    /// Low bits of multiplication (`a * b mod 2^w`).
    Mul(ValId, ValId),
    /// High `w` bits of unsigned `w × w -> 2w` multiplication.
    UMulH(ValId, ValId),
    /// High `w` bits of signed `w × w -> 2w` multiplication.
    SMulH(ValId, ValId),
    /// Total unsigned division (`div 0 -> 0`).
    UDiv(ValId, ValId),
    /// Total signed division (`div 0 -> 0`, `INT_MIN / -1 -> INT_MIN`).
    SDiv(ValId, ValId),
    /// Total unsigned remainder (`rem 0 -> 0`).
    URem(ValId, ValId),
    /// Total signed remainder (`rem 0 -> 0`, `INT_MIN % -1 -> 0`).
    SRem(ValId, ValId),
    /// Wrapping two's-complement negation (`0 - a`).
    Neg(ValId),

    // --- First-class flag and carry primitives (1-bit results) ---
    /// Unsigned carry-out of `a + b`.
    CarryAdd(ValId, ValId),
    /// Signed overflow of `a + b`.
    OverflowAdd(ValId, ValId),
    /// Unsigned carry-out of `a + b + c` (1-bit `c`).
    CarryAdc(ValId, ValId, ValId),
    /// Signed overflow of `a + b + c` (1-bit `c`).
    OverflowAdc(ValId, ValId, ValId),
    /// Unsigned borrow-out of `a - b` (`a <u b`).
    CarrySub(ValId, ValId),
    /// Signed overflow of `a - b`.
    OverflowSub(ValId, ValId),
    /// Unsigned borrow-out of `a - b - c` (1-bit `c`).
    CarrySbb(ValId, ValId, ValId),
    /// Signed overflow of `a - b - c` (1-bit `c`).
    OverflowSbb(ValId, ValId, ValId),
    /// Even parity of the low 8 bits (`1` if popcount of low byte is even).
    Parity(ValId),

    // --- Bitwise, shifts, rotates, and bit manipulation ---
    /// Bitwise AND.
    And(ValId, ValId),
    /// Bitwise OR.
    Or(ValId, ValId),
    /// Bitwise XOR.
    Xor(ValId, ValId),
    /// Bitwise NOT.
    Not(ValId),
    /// Logical shift left (shifts `>= width` yield `0`).
    Shl(ValId, ValId),
    /// Logical shift right (shifts `>= width` yield `0`).
    LShr(ValId, ValId),
    /// Arithmetic shift right (shifts `>= width` fill with sign bit).
    AShr(ValId, ValId),
    /// Rotate left (shift count reduced modulo `width`).
    Rol(ValId, ValId),
    /// Rotate right (shift count reduced modulo `width`).
    Ror(ValId, ValId),
    /// Population count (number of set bits).
    PopCount(ValId),
    /// Count leading zero bits (`width` when input is `0`).
    Clz(ValId),
    /// Count trailing zero bits (`width` when input is `0`).
    Ctz(ValId),
    /// Reverse bit order across the full width.
    BitReverse(ValId),
    /// Reverse byte order across a byte-aligned width.
    ByteSwap(ValId),

    // --- Width conversions and slicing ---
    /// Zero-extend to a strictly wider width.
    ZExt(ValId),
    /// Sign-extend to a strictly wider width.
    SExt(ValId),
    /// Truncate to a strictly narrower width.
    Trunc(ValId),
    /// Extract `Inst::width` bits starting at bit offset `lo`.
    Extract {
        /// Source value.
        src: ValId,
        /// Zero-based low bit offset.
        lo: u16,
    },
    /// Concatenate `(hi, lo)` so `hi` occupies the upper bits.
    Concat(ValId, ValId),

    // --- Integer comparisons (1-bit results) ---
    /// Equal.
    Eq(ValId, ValId),
    /// Not equal.
    Ne(ValId, ValId),
    /// Unsigned less than.
    ULt(ValId, ValId),
    /// Unsigned less than or equal.
    ULe(ValId, ValId),
    /// Signed less than.
    SLt(ValId, ValId),
    /// Signed less than or equal.
    SLe(ValId, ValId),

    // --- Conditional selection ---
    /// Returns `if_true` when 1-bit `cond` is `1`, else `if_false`.
    Select {
        /// 1-bit selector condition.
        cond: ValId,
        /// Value chosen when true.
        if_true: ValId,
        /// Value chosen when false.
        if_false: ValId,
    },

    // --- IEEE-754 scalar floating-point (32-bit `f32` or 64-bit `f64`) ---
    /// Scalar floating-point addition.
    FAdd(ValId, ValId, FpNaNPolicy),
    /// Scalar floating-point subtraction.
    FSub(ValId, ValId, FpNaNPolicy),
    /// Scalar floating-point multiplication.
    FMul(ValId, ValId, FpNaNPolicy),
    /// Scalar floating-point division.
    FDiv(ValId, ValId, FpNaNPolicy),
    /// Scalar floating-point square root.
    FSqrt(ValId, FpNaNPolicy),
    /// Scalar floating-point round to integral float value under `round` and `policy`.
    FRound(ValId, FpRound, FpNaNPolicy),
    /// Scalar floating-point sign flip (exact bit xor of sign bit).
    FNeg(ValId),
    /// Scalar floating-point absolute value (exact bit clear of sign bit).
    FAbs(ValId),
    /// Fused multiply-add `args[0] * args[1] + args[2]` (single rounding).
    FMAdd {
        /// Pool range containing exactly `[a, b, c]`.
        args: ArgRange,
        /// NaN propagation/canonicalization policy.
        policy: FpNaNPolicy,
    },
    /// Scalar floating-point minimum under `mode` and `policy`.
    FMin(ValId, ValId, FpMinMax, FpNaNPolicy),
    /// Scalar floating-point maximum under `mode` and `policy`.
    FMax(ValId, ValId, FpMinMax, FpNaNPolicy),
    /// Scalar floating-point comparison (1-bit result).
    FCmp(ValId, ValId, FpCmpKind),
    /// Floating-point precision conversion (`f32 <-> f64`).
    FCvtFloat(ValId, FpNaNPolicy),
    /// Integer to scalar floating-point conversion.
    FCvtIntToFloat {
        /// Source integer value (`i32` or `i64`).
        src: ValId,
        /// True for signed interpretation, false for unsigned.
        signed: bool,
    },
    /// Scalar floating-point to integer conversion.
    FCvtFloatToInt {
        /// Source floating-point value (`f32` or `f64`).
        src: ValId,
        /// True for signed destination, false for unsigned.
        signed: bool,
        /// Rounding direction.
        round: FpRound,
        /// Out-of-range and NaN handling.
        mode: FpCvtMode,
    },

    // --- Memory ---
    /// Load `Inst::width` bits from `addr` in `space`.
    Load {
        /// Pointer-width address expression.
        addr: ValId,
        /// Memory address space.
        space: AddrSpace,
        /// Byte order.
        endian: Endian,
    },
    /// Store `val` to `addr` in `space` (void result).
    Store {
        /// Pointer-width address expression.
        addr: ValId,
        /// Value to store (byte-aligned width).
        val: ValId,
        /// Memory address space.
        space: AddrSpace,
        /// Byte order.
        endian: Endian,
    },

    // --- Storage writes, SSA Phi, calls, intrinsics, control flow ---
    /// Writes `val` to `dst` (void result).
    Write {
        /// Destination storage location.
        dst: Storage,
        /// Value written.
        val: ValId,
    },
    /// SSA phi node merging incoming values in `block.preds` order.
    Phi(ArgRange),
    /// Pooled call instruction.
    Call(CallId),
    /// Pooled opaque/side-effecting intrinsic.
    Intrinsic(IntrinsicId),
    /// Architectural trap (terminator, void result).
    Trap(TrapKind),
    /// Unconditional transfer (terminator, void result).
    Jump(JumpTarget),
    /// Pooled conditional branch (terminator, void result).
    Branch(BranchId),
    /// Pooled multi-way jump-table switch (terminator, void result).
    Switch(SwitchId),
    /// Function return (terminator, void result).
    Ret,
}

impl Op {
    /// True if this op is a basic-block or micro-block terminator.
    #[inline]
    pub const fn is_terminator(&self) -> bool {
        matches!(
            self,
            Op::Trap(_) | Op::Jump(_) | Op::Branch(_) | Op::Switch(_) | Op::Ret
        )
    }

    /// True if this op always has [`crate::storage::Width::VOID`].
    #[inline]
    pub const fn is_always_void(&self) -> bool {
        matches!(
            self,
            Op::Store { .. }
                | Op::Write { .. }
                | Op::Trap(_)
                | Op::Jump(_)
                | Op::Branch(_)
                | Op::Switch(_)
                | Op::Ret
        )
    }

    /// True if this op may read memory.
    pub fn reads_memory(&self, arena: &IrArena) -> bool {
        match *self {
            Op::Load { .. } | Op::Call(_) => true,
            Op::Intrinsic(id) => arena.intrinsic(id).is_none_or(|d| d.reads_mem),
            _ => false,
        }
    }

    /// True if this op may write memory.
    pub fn writes_memory(&self, arena: &IrArena) -> bool {
        match *self {
            Op::Store { .. } | Op::Call(_) => true,
            Op::Intrinsic(id) => arena.intrinsic(id).is_none_or(|d| d.writes_mem),
            _ => false,
        }
    }

    /// True if this op may trap or abort control flow.
    pub fn may_trap(&self, arena: &IrArena) -> bool {
        match *self {
            Op::Trap(_) | Op::Call(_) => true,
            Op::Intrinsic(id) => arena.intrinsic(id).is_none_or(|d| d.may_trap),
            _ => false,
        }
    }

    /// True if this op has no side effects and can be safely eliminated when unused.
    pub fn is_pure(&self, arena: &IrArena) -> bool {
        !self.is_terminator()
            && !matches!(
                self,
                Op::Load { .. } | Op::Store { .. } | Op::Write { .. } | Op::Phi(_) | Op::Call(_)
            )
            && match *self {
                Op::Intrinsic(id) => arena
                    .intrinsic(id)
                    .is_some_and(|d| !d.writes_mem && !d.may_trap && d.defs.is_empty()),
                _ => true,
            }
    }

    /// Visits every [`ValId`] operand read by this op in deterministic order.
    pub fn for_each_use(&self, arena: &IrArena, mut f: impl FnMut(ValId)) {
        match *self {
            Op::Const(_) | Op::Const128(_) | Op::Undef | Op::Read(_) | Op::Param { .. } => {}
            Op::Neg(a)
            | Op::Not(a)
            | Op::Parity(a)
            | Op::PopCount(a)
            | Op::Clz(a)
            | Op::Ctz(a)
            | Op::BitReverse(a)
            | Op::ByteSwap(a)
            | Op::ZExt(a)
            | Op::SExt(a)
            | Op::Trunc(a)
            | Op::Extract { src: a, .. }
            | Op::FSqrt(a, _)
            | Op::FRound(a, _, _)
            | Op::FNeg(a)
            | Op::FAbs(a)
            | Op::FCvtFloat(a, _)
            | Op::FCvtIntToFloat { src: a, .. }
            | Op::FCvtFloatToInt { src: a, .. }
            | Op::Load { addr: a, .. }
            | Op::Write { val: a, .. } => f(a),
            Op::Add(a, b)
            | Op::Sub(a, b)
            | Op::Mul(a, b)
            | Op::UMulH(a, b)
            | Op::SMulH(a, b)
            | Op::UDiv(a, b)
            | Op::SDiv(a, b)
            | Op::URem(a, b)
            | Op::SRem(a, b)
            | Op::CarryAdd(a, b)
            | Op::OverflowAdd(a, b)
            | Op::CarrySub(a, b)
            | Op::OverflowSub(a, b)
            | Op::And(a, b)
            | Op::Or(a, b)
            | Op::Xor(a, b)
            | Op::Shl(a, b)
            | Op::LShr(a, b)
            | Op::AShr(a, b)
            | Op::Rol(a, b)
            | Op::Ror(a, b)
            | Op::Concat(a, b)
            | Op::Eq(a, b)
            | Op::Ne(a, b)
            | Op::ULt(a, b)
            | Op::ULe(a, b)
            | Op::SLt(a, b)
            | Op::SLe(a, b)
            | Op::FAdd(a, b, _)
            | Op::FSub(a, b, _)
            | Op::FMul(a, b, _)
            | Op::FDiv(a, b, _)
            | Op::FMin(a, b, _, _)
            | Op::FMax(a, b, _, _)
            | Op::FCmp(a, b, _)
            | Op::Store {
                addr: a, val: b, ..
            } => {
                f(a);
                f(b);
            }
            Op::CarryAdc(a, b, c)
            | Op::OverflowAdc(a, b, c)
            | Op::CarrySbb(a, b, c)
            | Op::OverflowSbb(a, b, c)
            | Op::Select {
                cond: a,
                if_true: b,
                if_false: c,
            } => {
                f(a);
                f(b);
                f(c);
            }
            Op::FMAdd { args, .. } | Op::Phi(args) => {
                for &v in arena.args(args) {
                    f(v);
                }
            }
            Op::Call(id) => {
                if let Some(call) = arena.call(id) {
                    if let CallTarget::Indirect(t) = call.target {
                        f(t);
                    }
                    if let Some(sp_v) = call.sp_val {
                        f(sp_v);
                    }
                    for &v in arena.args(call.args) {
                        f(v);
                    }
                }
            }
            Op::Intrinsic(id) => {
                if let Some(intr) = arena.intrinsic(id) {
                    for &v in arena.args(intr.args) {
                        f(v);
                    }
                }
            }
            Op::Trap(_) | Op::Ret => {}
            Op::Jump(target) => {
                if let JumpTarget::Indirect(v) = target {
                    f(v);
                }
            }
            Op::Branch(id) => {
                if let Some(br) = arena.branch(id) {
                    f(br.cond);
                    if let JumpTarget::Indirect(v) = br.taken {
                        f(v);
                    }
                    if let JumpTarget::Indirect(v) = br.fallthrough {
                        f(v);
                    }
                }
            }
            Op::Switch(id) => {
                if let Some(sw) = arena.switch(id) {
                    f(sw.target);
                }
            }
        }
    }

    /// Visits every intra-function [`BlockId`] target of a terminator op in
    /// deterministic order.
    pub fn for_each_target_block(&self, arena: &IrArena, mut f: impl FnMut(BlockId)) {
        match *self {
            Op::Jump(JumpTarget::Block(b)) => f(b),
            Op::Branch(id) => {
                if let Some(br) = arena.branch(id) {
                    if let JumpTarget::Block(b) = br.taken {
                        f(b);
                    }
                    if let JumpTarget::Block(b) = br.fallthrough {
                        f(b);
                    }
                }
            }
            Op::Switch(id) => {
                if let Some(sw) = arena.switch(id) {
                    for case in arena.switch_cases(sw.cases) {
                        f(case.block);
                    }
                }
            }
            _ => {}
        }
    }

    /// Rewrites every [`ValId`] operand read by this op in place via `f`.
    pub fn remap_uses(&mut self, arena: &mut IrArena, mut f: impl FnMut(ValId) -> ValId) {
        match self {
            Op::Const(_) | Op::Const128(_) | Op::Undef | Op::Read(_) | Op::Param { .. } => {}
            Op::Neg(a)
            | Op::Not(a)
            | Op::Parity(a)
            | Op::PopCount(a)
            | Op::Clz(a)
            | Op::Ctz(a)
            | Op::BitReverse(a)
            | Op::ByteSwap(a)
            | Op::ZExt(a)
            | Op::SExt(a)
            | Op::Trunc(a)
            | Op::Extract { src: a, .. }
            | Op::FSqrt(a, _)
            | Op::FRound(a, _, _)
            | Op::FNeg(a)
            | Op::FAbs(a)
            | Op::FCvtFloat(a, _)
            | Op::FCvtIntToFloat { src: a, .. }
            | Op::FCvtFloatToInt { src: a, .. }
            | Op::Load { addr: a, .. }
            | Op::Write { val: a, .. } => *a = f(*a),
            Op::Add(a, b)
            | Op::Sub(a, b)
            | Op::Mul(a, b)
            | Op::UMulH(a, b)
            | Op::SMulH(a, b)
            | Op::UDiv(a, b)
            | Op::SDiv(a, b)
            | Op::URem(a, b)
            | Op::SRem(a, b)
            | Op::CarryAdd(a, b)
            | Op::OverflowAdd(a, b)
            | Op::CarrySub(a, b)
            | Op::OverflowSub(a, b)
            | Op::And(a, b)
            | Op::Or(a, b)
            | Op::Xor(a, b)
            | Op::Shl(a, b)
            | Op::LShr(a, b)
            | Op::AShr(a, b)
            | Op::Rol(a, b)
            | Op::Ror(a, b)
            | Op::Concat(a, b)
            | Op::Eq(a, b)
            | Op::Ne(a, b)
            | Op::ULt(a, b)
            | Op::ULe(a, b)
            | Op::SLt(a, b)
            | Op::SLe(a, b)
            | Op::FAdd(a, b, _)
            | Op::FSub(a, b, _)
            | Op::FMul(a, b, _)
            | Op::FDiv(a, b, _)
            | Op::FMin(a, b, _, _)
            | Op::FMax(a, b, _, _)
            | Op::FCmp(a, b, _)
            | Op::Store {
                addr: a, val: b, ..
            } => {
                *a = f(*a);
                *b = f(*b);
            }
            Op::CarryAdc(a, b, c)
            | Op::OverflowAdc(a, b, c)
            | Op::CarrySbb(a, b, c)
            | Op::OverflowSbb(a, b, c)
            | Op::Select {
                cond: a,
                if_true: b,
                if_false: c,
            } => {
                *a = f(*a);
                *b = f(*b);
                *c = f(*c);
            }
            Op::FMAdd { args, .. } | Op::Phi(args) => {
                for v in arena.args_mut(*args) {
                    *v = f(*v);
                }
            }
            Op::Call(id) => {
                let ranges = arena.call_mut(*id).map(|call| {
                    if let CallTarget::Indirect(t) = &mut call.target {
                        *t = f(*t);
                    }
                    if let Some(sp_v) = &mut call.sp_val {
                        *sp_v = f(*sp_v);
                    }
                    (call.args, call.rets)
                });
                if let Some((args, rets)) = ranges {
                    for v in arena.args_mut(args) {
                        *v = f(*v);
                    }
                    for v in arena.args_mut(rets) {
                        *v = f(*v);
                    }
                }
            }
            Op::Intrinsic(id) => {
                let args = arena.intrinsic(*id).map(|intr| intr.args);
                if let Some(args) = args {
                    for v in arena.args_mut(args) {
                        *v = f(*v);
                    }
                }
            }
            Op::Trap(_) | Op::Ret => {}
            Op::Jump(target) => {
                if let JumpTarget::Indirect(v) = target {
                    *v = f(*v);
                }
            }
            Op::Branch(id) => {
                if let Some(br) = arena.branch_mut(*id) {
                    br.cond = f(br.cond);
                    if let JumpTarget::Indirect(v) = &mut br.taken {
                        *v = f(*v);
                    }
                    if let JumpTarget::Indirect(v) = &mut br.fallthrough {
                        *v = f(*v);
                    }
                }
            }
            Op::Switch(id) => {
                if let Some(sw) = arena.switch_mut(*id) {
                    sw.target = f(sw.target);
                }
            }
        }
    }
}
