// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust concrete evaluator for LIR and MIR with bit-level undefined
//! tracking, sparse paged memory, and host-ISA-independent IEEE-754 scalar FP
//! semantics.

use crate::arena::IrFunction;
use crate::effect::Reg;
use crate::lir::LiftedInsn;
use crate::op::{
    CallTarget, FpCmpKind, FpCvtMode, FpMinMax, FpNaNPolicy, FpRound, JumpTarget, Op, TrapKind,
    ValId,
};
use crate::storage::{AddrSpace, FlagId, RegisterFile, Storage, Width};
use fg_core::{Endian, Va};
use std::collections::BTreeMap;
use std::fmt;

const PAGE_SIZE: usize = 4096;
const PAGE_MASK: u64 = (PAGE_SIZE as u64) - 1;

const F32_EXP_MASK: u32 = 0x7F80_0000;
const F32_FRAC_MASK: u32 = 0x007F_FFFF;
const F32_QUIET_BIT: u32 = 0x0040_0000;
const F32_SIGN_BIT: u32 = 0x8000_0000;
const F32_CANON_NAN_X86: u32 = 0xFFC0_0000;
const F32_CANON_NAN_ARM64: u32 = 0x7FC0_0000;

const F64_EXP_MASK: u64 = 0x7FF0_0000_0000_0000;
const F64_FRAC_MASK: u64 = 0x000F_FFFF_FFFF_FFFF;
const F64_QUIET_BIT: u64 = 0x0008_0000_0000_0000;
const F64_SIGN_BIT: u64 = 0x8000_0000_0000_0000;
const F64_CANON_NAN_X86: u64 = 0xFFF8_0000_0000_0000;
const F64_CANON_NAN_ARM64: u64 = 0x7FF8_0000_0000_0000;

/// Concrete value carrying both known bit values and a per-bit undefined mask.
///
/// Invariants enforced by all constructors:
/// - Bits at positions `>= width.bits()` are `0` in both `bits` and `undef`.
/// - `bits & undef == 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalVal {
    /// Known bit values (zero where `undef` has `1`).
    pub bits: u128,
    /// Per-bit undefined mask (`1` means the bit is architecturally undefined).
    pub undef: u128,
    /// Value bit width.
    pub width: Width,
}

impl EvalVal {
    /// Fully defined value masked to `width`.
    #[inline]
    pub const fn defined(width: Width, bits: u128) -> EvalVal {
        let mask = width.mask_u128();
        EvalVal {
            bits: bits & mask,
            undef: 0,
            width,
        }
    }

    /// Fully undefined value of `width`.
    #[inline]
    pub const fn undefined(width: Width) -> EvalVal {
        EvalVal {
            bits: 0,
            undef: width.mask_u128(),
            width,
        }
    }

    /// Value with explicit per-bit undefined mask (normalized).
    #[inline]
    pub const fn with_undef(width: Width, bits: u128, undef: u128) -> EvalVal {
        let mask = width.mask_u128();
        let u = undef & mask;
        EvalVal {
            bits: bits & mask & !u,
            undef: u,
            width,
        }
    }

    /// Fully defined 1-bit boolean.
    #[inline]
    pub const fn from_bool(b: bool) -> EvalVal {
        EvalVal::defined(Width::W1, b as u128)
    }

    /// Fully defined 32-bit float bit pattern.
    #[inline]
    pub fn from_f32(v: f32) -> EvalVal {
        EvalVal::defined(Width::W32, u128::from(v.to_bits()))
    }

    /// Fully defined 64-bit float bit pattern.
    #[inline]
    pub fn from_f64(v: f64) -> EvalVal {
        EvalVal::defined(Width::W64, u128::from(v.to_bits()))
    }

    /// True if every bit in `0..width` is defined.
    #[inline]
    pub const fn is_defined(self) -> bool {
        self.undef == 0
    }

    /// Returns `Some(low_64_bits)` if all bits are defined.
    #[inline]
    pub const fn as_u64(self) -> Option<u64> {
        if self.undef == 0 {
            Some(self.bits as u64)
        } else {
            None
        }
    }

    /// Returns `Some(f32)` if this is a defined 32-bit value.
    #[inline]
    pub fn as_f32(self) -> Option<f32> {
        (self.width == Width::W32 && self.undef == 0).then(|| f32::from_bits(self.bits as u32))
    }

    /// Returns `Some(f64)` if this is a defined 64-bit value.
    #[inline]
    pub fn as_f64(self) -> Option<f64> {
        (self.width == Width::W64 && self.undef == 0).then(|| f64::from_bits(self.bits as u64))
    }

    /// True if every defined bit of `self` matches the corresponding bit in `actual`.
    #[inline]
    pub const fn matches_defined_bits(self, actual: u128) -> bool {
        let care = self.width.mask_u128() & !self.undef;
        (actual & care) == (self.bits & care)
    }
}

/// Sparse 4 KiB page storing both byte contents and byte-level undefined masks.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Page {
    data: [u8; PAGE_SIZE],
    undef: [u8; PAGE_SIZE],
}

impl Page {
    fn zeroed() -> Page {
        Page {
            data: [0; PAGE_SIZE],
            undef: [0; PAGE_SIZE],
        }
    }
}

/// Sparse paged virtual memory partitioned by [`AddrSpace`].
#[derive(Clone, Debug)]
pub struct PagedMemory {
    pages: BTreeMap<(AddrSpace, u64), Page>,
    /// Maximum number of allocated 4 KiB pages (default: 4096 = 16 MiB).
    pub max_pages: usize,
    /// When true, reads from unmapped pages return zeros instead of erroring.
    pub unmapped_zero: bool,
}

impl Default for PagedMemory {
    fn default() -> PagedMemory {
        PagedMemory {
            pages: BTreeMap::new(),
            max_pages: 4096,
            unmapped_zero: false,
        }
    }
}

impl PagedMemory {
    /// Creates an empty sparse memory map.
    pub fn new() -> PagedMemory {
        PagedMemory::default()
    }

    /// Number of currently allocated 4 KiB pages.
    #[inline]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Writes `bytes` at `addr` in `space` as fully defined bytes.
    pub fn write_bytes(
        &mut self,
        space: AddrSpace,
        addr: u64,
        bytes: &[u8],
    ) -> Result<(), EvalError> {
        for (i, &b) in bytes.iter().enumerate() {
            let cur = addr.wrapping_add(i as u64);
            self.write_byte(space, cur, b, 0)?;
        }
        Ok(())
    }

    /// Writes `len` undefined bytes at `addr` in `space`.
    pub fn write_undef_bytes(
        &mut self,
        space: AddrSpace,
        addr: u64,
        len: usize,
    ) -> Result<(), EvalError> {
        for i in 0..len {
            let cur = addr.wrapping_add(i as u64);
            self.write_byte(space, cur, 0, 0xFF)?;
        }
        Ok(())
    }

    /// Reads `len` defined/undefined bytes starting at `addr` in `space`.
    pub fn read_bytes(
        &self,
        space: AddrSpace,
        addr: u64,
        len: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), EvalError> {
        let mut data = Vec::with_capacity(len);
        let mut undef = Vec::with_capacity(len);
        for i in 0..len {
            let cur = addr.wrapping_add(i as u64);
            let (b, u) = self.read_byte(space, cur)?;
            data.push(b);
            undef.push(u);
        }
        Ok((data, undef))
    }

    fn write_byte(&mut self, space: AddrSpace, addr: u64, b: u8, u: u8) -> Result<(), EvalError> {
        let page_id = (space, addr & !PAGE_MASK);
        let off = (addr & PAGE_MASK) as usize;
        if !self.pages.contains_key(&page_id) {
            if self.pages.len() >= self.max_pages {
                return Err(EvalError::MemoryLimitExceeded);
            }
            self.pages.insert(page_id, Page::zeroed());
        }
        if let Some(page) = self.pages.get_mut(&page_id) {
            page.data[off] = b & !u;
            page.undef[off] = u;
        }
        Ok(())
    }

    fn read_byte(&self, space: AddrSpace, addr: u64) -> Result<(u8, u8), EvalError> {
        let page_id = (space, addr & !PAGE_MASK);
        let off = (addr & PAGE_MASK) as usize;
        match self.pages.get(&page_id) {
            Some(page) => Ok((page.data[off], page.undef[off])),
            None if self.unmapped_zero => Ok((0, 0)),
            None => Err(EvalError::UnmappedRead { addr, space }),
        }
    }

    /// Loads a byte-aligned value (`8..=128` bits) respecting `endian`.
    pub fn load(
        &self,
        space: AddrSpace,
        addr: u64,
        width: Width,
        endian: Endian,
    ) -> Result<EvalVal, EvalError> {
        let nbytes =
            usize::from(width.bytes().ok_or_else(|| {
                EvalError::InvalidIr(format!("non-byte-aligned load width {width}"))
            })?);
        let mut bits = 0u128;
        let mut undef = 0u128;
        for i in 0..nbytes {
            let (b, u) = self.read_byte(space, addr.wrapping_add(i as u64))?;
            let shift = match endian {
                Endian::Little => i * 8,
                Endian::Big => (nbytes - 1 - i) * 8,
            };
            bits |= u128::from(b) << shift;
            undef |= u128::from(u) << shift;
        }
        Ok(EvalVal::with_undef(width, bits, undef))
    }

    /// Stores a byte-aligned [`EvalVal`] (`8..=128` bits) respecting `endian`.
    pub fn store(
        &mut self,
        space: AddrSpace,
        addr: u64,
        val: EvalVal,
        endian: Endian,
    ) -> Result<(), EvalError> {
        let nbytes = usize::from(val.width.bytes().ok_or_else(|| {
            EvalError::InvalidIr(format!("non-byte-aligned store width {}", val.width))
        })?);
        for i in 0..nbytes {
            let shift = match endian {
                Endian::Little => i * 8,
                Endian::Big => (nbytes - 1 - i) * 8,
            };
            let b = (val.bits >> shift) as u8;
            let u = (val.undef >> shift) as u8;
            self.write_byte(space, addr.wrapping_add(i as u64), b, u)?;
        }
        Ok(())
    }

    /// Returns a deterministic snapshot of all written `(space, addr, byte, undef)`.
    pub fn dump_bytes(&self) -> Vec<(AddrSpace, u64, u8, u8)> {
        let mut out = Vec::new();
        for (&(space, base), page) in &self.pages {
            for off in 0..PAGE_SIZE {
                let b = page.data[off];
                let u = page.undef[off];
                if b != 0 || u != 0 {
                    out.push((space, base + off as u64, b, u));
                }
            }
        }
        out
    }
}

/// Machine state passed to [`eval_lifted_insn`] and [`eval_function`].
#[derive(Clone, Debug)]
pub struct EvalState {
    /// Dense register slots indexed by `RegInfo::slot`.
    pub regs: Vec<EvalVal>,
    /// Processor flag bits indexed by `FlagId::0`.
    pub flags: Vec<EvalVal>,
    /// Lifter-local scratch temporaries indexed by `TempId::0`.
    pub temps: Vec<EvalVal>,
    /// Promoted MIR stack slots indexed by `StackSlotId::0`.
    pub stack_slots: Vec<EvalVal>,
    /// Evaluated SSA values indexed by `ValId::0`.
    pub vals: Vec<EvalVal>,
    /// Sparse paged memory.
    pub mem: PagedMemory,
    /// Number of instructions executed so far.
    pub steps: usize,
    /// Maximum instructions permitted before returning [`EvalError::StepLimitExceeded`].
    pub step_limit: usize,
}

impl EvalState {
    /// Creates a zero-initialized state sized for `rf`.
    pub fn new(rf: &RegisterFile) -> EvalState {
        let mut regs = Vec::with_capacity(rf.reg_count());
        for info in rf.regs {
            let w = Width::new(info.bits).unwrap_or(Width::W64);
            regs.push(EvalVal::defined(w, 0));
        }
        let flags = vec![EvalVal::from_bool(false); rf.flag_count()];
        EvalState {
            regs,
            flags,
            temps: Vec::new(),
            stack_slots: Vec::new(),
            vals: Vec::new(),
            mem: PagedMemory::new(),
            steps: 0,
            step_limit: 100_000,
        }
    }

    /// Reads register `reg` via its dense slot in `rf`.
    pub fn get_reg(&self, rf: &RegisterFile, reg: Reg) -> Option<EvalVal> {
        let slot = rf.slot_of(reg)?;
        self.regs.get(slot).copied()
    }

    /// Writes register `reg` via its dense slot in `rf`.
    pub fn set_reg(&mut self, rf: &RegisterFile, reg: Reg, val: EvalVal) -> Result<(), EvalError> {
        let slot = rf
            .slot_of(reg)
            .ok_or(EvalError::UnknownStorage(Storage::Reg(reg)))?;
        if slot >= self.regs.len() {
            self.regs.resize(slot + 1, EvalVal::defined(Width::W64, 0));
        }
        self.regs[slot] = val;
        Ok(())
    }

    /// Reads flag `flag`.
    pub fn get_flag(&self, flag: FlagId) -> Option<EvalVal> {
        self.flags.get(usize::from(flag.0)).copied()
    }

    /// Writes flag `flag`.
    pub fn set_flag(&mut self, flag: FlagId, val: EvalVal) {
        let idx = usize::from(flag.0);
        if idx >= self.flags.len() {
            self.flags.resize(idx + 1, EvalVal::from_bool(false));
        }
        self.flags[idx] = val;
    }

    fn read_storage(&self, rf: &RegisterFile, s: Storage) -> Result<EvalVal, EvalError> {
        match s {
            Storage::Reg(r) => self.get_reg(rf, r).ok_or(EvalError::UnknownStorage(s)),
            Storage::Flag(f) => self.get_flag(f).ok_or(EvalError::UnknownStorage(s)),
            Storage::Temp(t) => self
                .temps
                .get(t.0 as usize)
                .copied()
                .ok_or(EvalError::UnknownStorage(s)),
            Storage::StackSlot(sl) => self
                .stack_slots
                .get(sl.0 as usize)
                .copied()
                .ok_or(EvalError::UnknownStorage(s)),
        }
    }

    fn write_storage(
        &mut self,
        rf: &RegisterFile,
        s: Storage,
        val: EvalVal,
    ) -> Result<(), EvalError> {
        match s {
            Storage::Reg(r) => self.set_reg(rf, r, val),
            Storage::Flag(f) => {
                self.set_flag(f, val);
                Ok(())
            }
            Storage::Temp(t) => {
                let idx = t.0 as usize;
                if idx >= self.temps.len() {
                    self.temps.resize(idx + 1, EvalVal::undefined(val.width));
                }
                self.temps[idx] = val;
                Ok(())
            }
            Storage::StackSlot(sl) => {
                let idx = sl.0 as usize;
                if idx >= self.stack_slots.len() {
                    self.stack_slots
                        .resize(idx + 1, EvalVal::undefined(val.width));
                }
                self.stack_slots[idx] = val;
                Ok(())
            }
        }
    }

    fn get_val(&self, id: ValId) -> Result<EvalVal, EvalError> {
        self.vals
            .get(id.0 as usize)
            .copied()
            .ok_or_else(|| EvalError::InvalidIr(format!("value v{} not yet evaluated", id.0)))
    }

    fn set_val(&mut self, id: ValId, val: EvalVal) {
        let idx = id.0 as usize;
        if idx >= self.vals.len() {
            self.vals.resize(idx + 1, EvalVal::undefined(Width::VOID));
        }
        self.vals[idx] = val;
    }

    fn tick(&mut self) -> Result<(), EvalError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.step_limit {
            Err(EvalError::StepLimitExceeded)
        } else {
            Ok(())
        }
    }
}

/// Normal execution boundary where evaluation stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalStop {
    /// Execution reached the end of the block with no explicit terminator.
    Fallthrough,
    /// Control transferred to a virtual address outside the current IR.
    JumpVa(Va),
    /// Control transferred through an indirect jump.
    IndirectJump(u64),
    /// Encountered a direct call.
    CallDirect(Va),
    /// Encountered an indirect call.
    CallIndirect(u64),
    /// Executed a return terminator.
    Ret,
    /// Executed an architectural trap.
    Trap(TrapKind),
    /// Encountered an opaque intrinsic.
    Intrinsic(String),
}

/// Runtime error returned by the concrete evaluator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    /// Exceeded `EvalState::step_limit`.
    StepLimitExceeded,
    /// Attempted to load from an unmapped page with `unmapped_zero == false`.
    UnmappedRead {
        /// Faulting address.
        addr: u64,
        /// Faulting address space.
        space: AddrSpace,
    },
    /// Exceeded `PagedMemory::max_pages`.
    MemoryLimitExceeded,
    /// Encountered structurally invalid IR.
    InvalidIr(String),
    /// Conditional branch depended on an undefined condition bit.
    UndefinedBranchCond,
    /// Memory access or indirect transfer used an undefined address.
    UndefinedMemoryAddr,
    /// Referenced an unknown register, flag, temporary, or stack slot.
    UnknownStorage(Storage),
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvalError::StepLimitExceeded => f.write_str("evaluation step limit exceeded"),
            EvalError::UnmappedRead { addr, space } => {
                write!(f, "unmapped memory read at {space:?}:0x{addr:x}")
            }
            EvalError::MemoryLimitExceeded => f.write_str("paged memory limit exceeded"),
            EvalError::InvalidIr(msg) => write!(f, "invalid IR: {msg}"),
            EvalError::UndefinedBranchCond => f.write_str("branch on undefined condition"),
            EvalError::UndefinedMemoryAddr => f.write_str("memory/target address is undefined"),
            EvalError::UnknownStorage(s) => write!(f, "unknown storage location {s:?}"),
        }
    }
}

impl std::error::Error for EvalError {}

/// Evaluates a single [`LiftedInsn`] starting at micro-block `LocalLabel(0)`.
pub fn eval_lifted_insn(
    lifted: &LiftedInsn,
    rf: &RegisterFile,
    state: &mut EvalState,
) -> Result<EvalStop, EvalError> {
    if lifted.blocks.is_empty() {
        return Ok(EvalStop::Fallthrough);
    }
    state.vals.clear();
    let mut cur = 0usize;
    loop {
        let block = lifted
            .blocks
            .get(cur)
            .ok_or_else(|| EvalError::InvalidIr(format!("micro-block L{cur} missing")))?;
        let mut next = None;
        for &vid in &block.insts {
            match eval_inst(&lifted.arena, vid, rf, state)? {
                StepOutcome::Continue => {}
                StepOutcome::Target(JumpTarget::Local(lbl)) => {
                    next = Some(lbl.0 as usize);
                    break;
                }
                StepOutcome::Target(JumpTarget::Va(va)) => return Ok(EvalStop::JumpVa(va)),
                StepOutcome::Target(JumpTarget::Indirect(v)) => {
                    let addr = state
                        .get_val(v)?
                        .as_u64()
                        .ok_or(EvalError::UndefinedMemoryAddr)?;
                    return Ok(EvalStop::IndirectJump(addr));
                }
                StepOutcome::Target(JumpTarget::Block(b)) => {
                    return Err(EvalError::InvalidIr(format!(
                        "block target bb{} inside lifted insn",
                        b.0
                    )));
                }
                StepOutcome::Stop(stop) => return Ok(stop),
            }
        }
        match next {
            Some(idx) => cur = idx,
            None => return Ok(EvalStop::Fallthrough),
        }
    }
}

/// Evaluates an [`IrFunction`] starting at `BlockId(0)`.
///
/// Tracks the previous block so SSA [`Op::Phi`] nodes evaluate atomically at
/// block entry before any non-phi instruction in the block runs.
pub fn eval_function(
    ir: &IrFunction,
    rf: &RegisterFile,
    state: &mut EvalState,
) -> Result<EvalStop, EvalError> {
    if ir.blocks.is_empty() {
        return Ok(EvalStop::Fallthrough);
    }
    state.vals.clear();
    if state.stack_slots.len() < ir.stack_slots.len() {
        for slot in &ir.stack_slots[state.stack_slots.len()..] {
            state.stack_slots.push(EvalVal::undefined(slot.width));
        }
    }
    let mut cur = 0usize;
    let mut prev: Option<usize> = None;
    loop {
        let block = ir
            .blocks
            .get(cur)
            .ok_or_else(|| EvalError::InvalidIr(format!("block bb{cur} missing")))?;
        // Resolve phi nodes atomically against the snapshot before updating vals.
        let mut phi_updates = Vec::new();
        let mut body_start = 0usize;
        for (i, &vid) in block.insts.iter().enumerate() {
            let inst = ir
                .arena
                .inst(vid)
                .ok_or_else(|| EvalError::InvalidIr(format!("missing inst v{}", vid.0)))?;
            if let Op::Phi(range) = inst.op {
                let pred = prev.ok_or_else(|| {
                    EvalError::InvalidIr(format!("entry block bb{cur} contains phi node"))
                })?;
                let pred_pos = block
                    .preds
                    .iter()
                    .position(|p| p.0 as usize == pred)
                    .ok_or_else(|| {
                        EvalError::InvalidIr(format!("bb{pred} is not listed in bb{cur}.preds"))
                    })?;
                let args = ir.arena.args(range);
                let src_id = *args.get(pred_pos).ok_or_else(|| {
                    EvalError::InvalidIr(format!("phi v{} missing arg {pred_pos}", vid.0))
                })?;
                phi_updates.push((vid, state.get_val(src_id)?));
                body_start = i + 1;
            } else {
                body_start = i;
                break;
            }
        }
        for (vid, v) in phi_updates {
            state.set_val(vid, v);
        }

        let mut next = None;
        for &vid in &block.insts[body_start..] {
            match eval_inst(&ir.arena, vid, rf, state)? {
                StepOutcome::Continue => {}
                StepOutcome::Target(JumpTarget::Block(b)) => {
                    next = Some(b.0 as usize);
                    break;
                }
                StepOutcome::Target(JumpTarget::Va(va)) => return Ok(EvalStop::JumpVa(va)),
                StepOutcome::Target(JumpTarget::Indirect(v)) => {
                    let addr = state
                        .get_val(v)?
                        .as_u64()
                        .ok_or(EvalError::UndefinedMemoryAddr)?;
                    return Ok(EvalStop::IndirectJump(addr));
                }
                StepOutcome::Target(JumpTarget::Local(l)) => {
                    return Err(EvalError::InvalidIr(format!(
                        "local target L{} inside function",
                        l.0
                    )));
                }
                StepOutcome::Stop(stop) => return Ok(stop),
            }
        }
        match next {
            Some(idx) => {
                prev = Some(cur);
                cur = idx;
            }
            None => return Ok(EvalStop::Fallthrough),
        }
    }
}

enum StepOutcome {
    Continue,
    Target(JumpTarget),
    Stop(EvalStop),
}

/// Evaluates a pure value [`Op`] (constants, integer/bit/flag ops, slicing,
/// comparisons, `Select`, and IEEE-754 scalar FP ops) using `get_val` to
/// resolve operands.
///
/// Returns `Ok(None)` for stateful, memory, storage, `Phi`, `Call`,
/// `Intrinsic`, and terminator operations.
pub fn eval_pure_op(
    op: Op,
    w: Width,
    arena: &crate::arena::IrArena,
    mut get_val: impl FnMut(ValId) -> Result<EvalVal, EvalError>,
) -> Result<Option<EvalVal>, EvalError> {
    let res = match op {
        Op::Const(c) => EvalVal::defined(w, u128::from(c)),
        Op::Const128(cid) => {
            let c = arena
                .const128(cid)
                .ok_or_else(|| EvalError::InvalidIr(format!("Const128 {} missing", cid.0)))?;
            EvalVal::defined(w, c)
        }
        Op::Undef => EvalVal::undefined(w),
        Op::Add(a, b) => eval_add(get_val(a)?, get_val(b)?, w),
        Op::Sub(a, b) => eval_sub(get_val(a)?, get_val(b)?, w),
        Op::Neg(a) => eval_sub(EvalVal::defined(w, 0), get_val(a)?, w),
        Op::Mul(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            if va.is_defined() && vb.is_defined() {
                EvalVal::defined(w, va.bits.wrapping_mul(vb.bits))
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::UMulH(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            if va.is_defined() && vb.is_defined() {
                EvalVal::defined(w, umulh(va.bits, vb.bits, w))
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::SMulH(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            if va.is_defined() && vb.is_defined() {
                EvalVal::defined(w, smulh(va.bits, vb.bits, w))
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::UDiv(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            if va.is_defined() && vb.is_defined() {
                let q = va.bits.checked_div(vb.bits).unwrap_or(0);
                EvalVal::defined(w, q)
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::URem(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            if va.is_defined() && vb.is_defined() {
                let r = va.bits.checked_rem(vb.bits).unwrap_or(0);
                EvalVal::defined(w, r)
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::SDiv(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            if va.is_defined() && vb.is_defined() {
                let sa = sext_to_i128(va.bits, w);
                let sb = sext_to_i128(vb.bits, w);
                let min_v = min_signed(w);
                let q = if sb == 0 {
                    0
                } else if sa == min_v && sb == -1 {
                    min_v as u128
                } else {
                    sa.wrapping_div(sb) as u128
                };
                EvalVal::defined(w, q)
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::SRem(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            if va.is_defined() && vb.is_defined() {
                let sa = sext_to_i128(va.bits, w);
                let sb = sext_to_i128(vb.bits, w);
                let min_v = min_signed(w);
                let r = if sb == 0 || (sa == min_v && sb == -1) {
                    0
                } else {
                    sa.wrapping_rem(sb) as u128
                };
                EvalVal::defined(w, r)
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::CarryAdd(a, b) => eval_carry_adc(get_val(a)?, get_val(b)?, EvalVal::from_bool(false)),
        Op::OverflowAdd(a, b) => {
            eval_overflow_adc(get_val(a)?, get_val(b)?, EvalVal::from_bool(false))
        }
        Op::CarryAdc(a, b, c) => eval_carry_adc(get_val(a)?, get_val(b)?, get_val(c)?),
        Op::OverflowAdc(a, b, c) => eval_overflow_adc(get_val(a)?, get_val(b)?, get_val(c)?),
        Op::CarrySub(a, b) => eval_carry_sbb(get_val(a)?, get_val(b)?, EvalVal::from_bool(false)),
        Op::OverflowSub(a, b) => {
            eval_overflow_sbb(get_val(a)?, get_val(b)?, EvalVal::from_bool(false))
        }
        Op::CarrySbb(a, b, c) => eval_carry_sbb(get_val(a)?, get_val(b)?, get_val(c)?),
        Op::OverflowSbb(a, b, c) => eval_overflow_sbb(get_val(a)?, get_val(b)?, get_val(c)?),
        Op::Parity(a) => {
            let va = get_val(a)?;
            let byte_mask = va.width.mask_u128() & 0xFF;
            if (va.undef & byte_mask) != 0 {
                EvalVal::undefined(Width::W1)
            } else {
                EvalVal::from_bool((va.bits as u8).count_ones().is_multiple_of(2))
            }
        }
        Op::And(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            let out_bits = va.bits & vb.bits;
            let out_undef = (va.undef & vb.undef) | (va.undef & vb.bits) | (vb.undef & va.bits);
            EvalVal::with_undef(w, out_bits, out_undef)
        }
        Op::Or(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            let mask = w.mask_u128();
            let out_bits = va.bits | vb.bits;
            let out_undef =
                (va.undef & vb.undef) | (va.undef & !vb.bits & mask) | (vb.undef & !va.bits & mask);
            EvalVal::with_undef(w, out_bits, out_undef)
        }
        Op::Xor(a, b) => {
            let (va, vb) = (get_val(a)?, get_val(b)?);
            EvalVal::with_undef(w, va.bits ^ vb.bits, va.undef | vb.undef)
        }
        Op::Not(a) => {
            let va = get_val(a)?;
            EvalVal::with_undef(w, !va.bits, va.undef)
        }
        Op::Shl(a, b) => eval_shl(get_val(a)?, get_val(b)?, w),
        Op::LShr(a, b) => eval_lshr(get_val(a)?, get_val(b)?, w),
        Op::AShr(a, b) => eval_ashr(get_val(a)?, get_val(b)?, w),
        Op::Rol(a, b) => eval_rol(get_val(a)?, get_val(b)?, w),
        Op::Ror(a, b) => eval_ror(get_val(a)?, get_val(b)?, w),
        Op::PopCount(a) => {
            let va = get_val(a)?;
            if va.is_defined() {
                EvalVal::defined(w, u128::from(va.bits.count_ones()))
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::Clz(a) => {
            let va = get_val(a)?;
            if va.is_defined() {
                let lead = if va.bits == 0 {
                    u32::from(w.bits())
                } else {
                    va.bits.leading_zeros() - (128 - u32::from(w.bits()))
                };
                EvalVal::defined(w, u128::from(lead))
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::Ctz(a) => {
            let va = get_val(a)?;
            if va.is_defined() {
                let trail = if va.bits == 0 {
                    u32::from(w.bits())
                } else {
                    va.bits.trailing_zeros()
                };
                EvalVal::defined(w, u128::from(trail))
            } else {
                EvalVal::undefined(w)
            }
        }
        Op::BitReverse(a) => {
            let va = get_val(a)?;
            let shift = 128 - u32::from(w.bits());
            let b = va.bits.reverse_bits() >> shift;
            let u = va.undef.reverse_bits() >> shift;
            EvalVal::with_undef(w, b, u)
        }
        Op::ByteSwap(a) => {
            let va = get_val(a)?;
            let nbytes = w.bytes().ok_or_else(|| {
                EvalError::InvalidIr(format!("ByteSwap width {w} not byte-aligned"))
            })?;
            let shift = 128 - u32::from(nbytes) * 8;
            let b = va.bits.swap_bytes() >> shift;
            let u = va.undef.swap_bytes() >> shift;
            EvalVal::with_undef(w, b, u)
        }
        Op::ZExt(a) => {
            let va = get_val(a)?;
            EvalVal::with_undef(w, va.bits, va.undef)
        }
        Op::SExt(a) => {
            let va = get_val(a)?;
            let src_sign = va.width.sign_bit_u128();
            let ext_mask = w.mask_u128() & !va.width.mask_u128();
            let (out_bits, out_undef) = if (va.undef & src_sign) != 0 {
                (va.bits, va.undef | ext_mask)
            } else if (va.bits & src_sign) != 0 {
                (va.bits | ext_mask, va.undef)
            } else {
                (va.bits, va.undef)
            };
            EvalVal::with_undef(w, out_bits, out_undef)
        }
        Op::Trunc(a) => {
            let va = get_val(a)?;
            EvalVal::with_undef(w, va.bits, va.undef)
        }
        Op::Extract { src, lo } => {
            let vs = get_val(src)?;
            if lo >= 128 {
                EvalVal::defined(w, 0)
            } else {
                EvalVal::with_undef(w, vs.bits >> lo, vs.undef >> lo)
            }
        }
        Op::Concat(hi, lo) => {
            let vh = get_val(hi)?;
            let vl = get_val(lo)?;
            let lbits = vl.width.bits();
            let (hb, hu) = if lbits >= 128 {
                (0, 0)
            } else {
                (vh.bits << lbits, vh.undef << lbits)
            };
            EvalVal::with_undef(w, hb | vl.bits, hu | vl.undef)
        }
        Op::Eq(a, b) => eval_cmp(get_val(a)?, get_val(b)?, |x, y, _| x == y),
        Op::Ne(a, b) => eval_cmp(get_val(a)?, get_val(b)?, |x, y, _| x != y),
        Op::ULt(a, b) => eval_cmp(get_val(a)?, get_val(b)?, |x, y, _| x < y),
        Op::ULe(a, b) => eval_cmp(get_val(a)?, get_val(b)?, |x, y, _| x <= y),
        Op::SLt(a, b) => eval_cmp(get_val(a)?, get_val(b)?, |x, y, iw| {
            sext_to_i128(x, iw) < sext_to_i128(y, iw)
        }),
        Op::SLe(a, b) => eval_cmp(get_val(a)?, get_val(b)?, |x, y, iw| {
            sext_to_i128(x, iw) <= sext_to_i128(y, iw)
        }),
        Op::Select {
            cond,
            if_true,
            if_false,
        } => {
            let vc = get_val(cond)?;
            if !vc.is_defined() {
                EvalVal::undefined(w)
            } else if vc.bits != 0 {
                get_val(if_true)?
            } else {
                get_val(if_false)?
            }
        }
        Op::FAdd(a, b, policy) => eval_fp_bin(get_val(a)?, get_val(b)?, w, policy, FpBin::Add),
        Op::FSub(a, b, policy) => eval_fp_bin(get_val(a)?, get_val(b)?, w, policy, FpBin::Sub),
        Op::FMul(a, b, policy) => eval_fp_bin(get_val(a)?, get_val(b)?, w, policy, FpBin::Mul),
        Op::FDiv(a, b, policy) => eval_fp_bin(get_val(a)?, get_val(b)?, w, policy, FpBin::Div),
        Op::FSqrt(a, policy) => eval_fp_sqrt(get_val(a)?, w, policy),
        Op::FRound(a, round, policy) => eval_fp_round(get_val(a)?, w, round, policy),
        Op::FNeg(a) => {
            let va = get_val(a)?;
            if !va.is_defined() {
                EvalVal::undefined(w)
            } else {
                EvalVal::defined(w, va.bits ^ w.sign_bit_u128())
            }
        }
        Op::FAbs(a) => {
            let va = get_val(a)?;
            if !va.is_defined() {
                EvalVal::undefined(w)
            } else {
                EvalVal::defined(w, va.bits & !w.sign_bit_u128())
            }
        }
        Op::FMAdd { args, policy } => {
            let slice = arena.args(args);
            if slice.len() != 3 {
                return Err(EvalError::InvalidIr("FMAdd requires 3 operands".into()));
            }
            eval_fmadd(
                get_val(slice[0])?,
                get_val(slice[1])?,
                get_val(slice[2])?,
                w,
                policy,
            )
        }
        Op::FMin(a, b, mode, policy) => {
            eval_fminmax(get_val(a)?, get_val(b)?, w, mode, policy, false)
        }
        Op::FMax(a, b, mode, policy) => {
            eval_fminmax(get_val(a)?, get_val(b)?, w, mode, policy, true)
        }
        Op::FCmp(a, b, kind) => eval_fcmp(get_val(a)?, get_val(b)?, kind),
        Op::FCvtFloat(src, policy) => eval_fcvt_float(get_val(src)?, w, policy)?,
        Op::FCvtIntToFloat { src, signed } => eval_fcvt_int_to_float(get_val(src)?, signed, w)?,
        Op::FCvtFloatToInt {
            src,
            signed,
            round,
            mode,
        } => eval_fcvt_float_to_int(get_val(src)?, signed, w, round, mode)?,
        _ => return Ok(None),
    };
    Ok(Some(res))
}

fn eval_inst(
    arena: &crate::arena::IrArena,
    vid: ValId,
    rf: &RegisterFile,
    state: &mut EvalState,
) -> Result<StepOutcome, EvalError> {
    state.tick()?;
    let inst = arena
        .inst(vid)
        .ok_or_else(|| EvalError::InvalidIr(format!("instruction v{} missing", vid.0)))?;
    let w = inst.width;
    let op = inst.op;

    if let Some(res) = eval_pure_op(op, w, arena, |id| state.get_val(id))? {
        state.set_val(vid, res);
        return Ok(StepOutcome::Continue);
    }

    let res = match op {
        Op::Read(s) => state.read_storage(rf, s)?,
        Op::Param { storage, .. } => match storage {
            Some(s) => state.read_storage(rf, s)?,
            None => EvalVal::undefined(w),
        },
        Op::Load {
            addr,
            space,
            endian,
        } => {
            let a = state
                .get_val(addr)?
                .as_u64()
                .ok_or(EvalError::UndefinedMemoryAddr)?;
            state.mem.load(space, a, w, endian)?
        }
        Op::Store {
            addr,
            val,
            space,
            endian,
        } => {
            let a = state
                .get_val(addr)?
                .as_u64()
                .ok_or(EvalError::UndefinedMemoryAddr)?;
            let v = state.get_val(val)?;
            state.mem.store(space, a, v, endian)?;
            return Ok(StepOutcome::Continue);
        }
        Op::Write { dst, val } => {
            let v = state.get_val(val)?;
            state.write_storage(rf, dst, v)?;
            return Ok(StepOutcome::Continue);
        }
        Op::Phi(_) => {
            return Err(EvalError::InvalidIr(
                "phi node encountered outside block head".into(),
            ));
        }
        Op::Call(id) => {
            let call = arena
                .call(id)
                .ok_or_else(|| EvalError::InvalidIr(format!("call {} missing", id.0)))?;
            if !call.arg_storages.is_empty() {
                let storages = arena.storages(call.arg_storages);
                let vals = arena.args(call.args);
                if storages.len() != vals.len() {
                    return Err(EvalError::InvalidIr(format!(
                        "call {} arg_storages ({}) != args ({})",
                        id.0,
                        storages.len(),
                        vals.len()
                    )));
                }
                for (&dst, &val_id) in storages.iter().zip(vals.iter()) {
                    let v = state.get_val(val_id)?;
                    state.write_storage(rf, dst, v)?;
                }
            }
            if let (Some(sp_reg), Some(sp_v)) = (rf.sp, call.sp_val) {
                let v = state.get_val(sp_v)?;
                state.set_reg(rf, sp_reg, v)?;
            }
            return match call.target {
                CallTarget::Direct(va) => Ok(StepOutcome::Stop(EvalStop::CallDirect(va))),
                CallTarget::Indirect(t) => {
                    let addr = state
                        .get_val(t)?
                        .as_u64()
                        .ok_or(EvalError::UndefinedMemoryAddr)?;
                    Ok(StepOutcome::Stop(EvalStop::CallIndirect(addr)))
                }
            };
        }
        Op::Intrinsic(id) => {
            let intr = arena
                .intrinsic(id)
                .ok_or_else(|| EvalError::InvalidIr(format!("intrinsic {} missing", id.0)))?;
            return Ok(StepOutcome::Stop(EvalStop::Intrinsic(intr.name.clone())));
        }
        Op::Trap(k) => return Ok(StepOutcome::Stop(EvalStop::Trap(k))),
        Op::Jump(target) => return Ok(StepOutcome::Target(target)),
        Op::Branch(id) => {
            let br = arena
                .branch(id)
                .ok_or_else(|| EvalError::InvalidIr(format!("branch {} missing", id.0)))?;
            let cond = state.get_val(br.cond)?;
            if !cond.is_defined() {
                return Err(EvalError::UndefinedBranchCond);
            }
            return Ok(StepOutcome::Target(if cond.bits != 0 {
                br.taken
            } else {
                br.fallthrough
            }));
        }
        Op::Switch(id) => {
            let sw = arena
                .switch(id)
                .ok_or_else(|| EvalError::InvalidIr(format!("switch {} missing", id.0)))?;
            let addr = state
                .get_val(sw.target)?
                .as_u64()
                .ok_or(EvalError::UndefinedMemoryAddr)?;
            let cases = arena.switch_cases(sw.cases);
            if let Ok(idx) = cases.binary_search_by_key(&Va(addr), |c| c.va) {
                return Ok(StepOutcome::Target(JumpTarget::Block(cases[idx].block)));
            }
            return Ok(StepOutcome::Stop(EvalStop::IndirectJump(addr)));
        }
        Op::Ret => return Ok(StepOutcome::Stop(EvalStop::Ret)),
        _ => {
            return Err(EvalError::InvalidIr(format!(
                "unexpected pure op {:?} in eval_inst",
                op
            )));
        }
    };
    state.set_val(vid, res);
    Ok(StepOutcome::Continue)
}

fn eval_add(a: EvalVal, b: EvalVal, w: Width) -> EvalVal {
    let any_u = a.undef | b.undef;
    if any_u == 0 {
        return EvalVal::defined(w, a.bits.wrapping_add(b.bits));
    }
    let k = any_u.trailing_zeros();
    let taint = if k >= 128 { 0 } else { u128::MAX << k };
    EvalVal::with_undef(w, a.bits.wrapping_add(b.bits), taint)
}

fn eval_sub(a: EvalVal, b: EvalVal, w: Width) -> EvalVal {
    let any_u = a.undef | b.undef;
    if any_u == 0 {
        return EvalVal::defined(w, a.bits.wrapping_sub(b.bits));
    }
    let k = any_u.trailing_zeros();
    let taint = if k >= 128 { 0 } else { u128::MAX << k };
    EvalVal::with_undef(w, a.bits.wrapping_sub(b.bits), taint)
}

fn eval_carry_adc(a: EvalVal, b: EvalVal, c: EvalVal) -> EvalVal {
    if !a.is_defined() || !b.is_defined() || !c.is_defined() {
        return EvalVal::undefined(Width::W1);
    }
    let w = a.width;
    let cin = c.bits & 1;
    let mask = w.mask_u128();
    let (sum1, ov1) = (a.bits & mask).overflowing_add(b.bits & mask);
    let (sum2, ov2) = sum1.overflowing_add(cin);
    let carry = if w.bits() == 128 {
        ov1 || ov2
    } else {
        (sum2 & !mask) != 0
    };
    EvalVal::from_bool(carry)
}

fn eval_overflow_adc(a: EvalVal, b: EvalVal, c: EvalVal) -> EvalVal {
    if !a.is_defined() || !b.is_defined() || !c.is_defined() {
        return EvalVal::undefined(Width::W1);
    }
    let w = a.width;
    let sign = w.sign_bit_u128();
    let cin = c.bits & 1;
    let sum = a.bits.wrapping_add(b.bits).wrapping_add(cin) & w.mask_u128();
    let ov = ((!(a.bits ^ b.bits)) & (a.bits ^ sum) & sign) != 0;
    EvalVal::from_bool(ov)
}

fn eval_carry_sbb(a: EvalVal, b: EvalVal, c: EvalVal) -> EvalVal {
    if !a.is_defined() || !b.is_defined() || !c.is_defined() {
        return EvalVal::undefined(Width::W1);
    }
    let w = a.width;
    let cin = c.bits & 1;
    let mask = w.mask_u128();
    let (d1, b1) = (a.bits & mask).overflowing_sub(b.bits & mask);
    let (_, b2) = d1.overflowing_sub(cin);
    EvalVal::from_bool(b1 || b2)
}

fn eval_overflow_sbb(a: EvalVal, b: EvalVal, c: EvalVal) -> EvalVal {
    if !a.is_defined() || !b.is_defined() || !c.is_defined() {
        return EvalVal::undefined(Width::W1);
    }
    let w = a.width;
    let sign = w.sign_bit_u128();
    let cin = c.bits & 1;
    let diff = a.bits.wrapping_sub(b.bits).wrapping_sub(cin) & w.mask_u128();
    let ov = ((a.bits ^ b.bits) & (a.bits ^ diff) & sign) != 0;
    EvalVal::from_bool(ov)
}

fn eval_shl(a: EvalVal, amt: EvalVal, w: Width) -> EvalVal {
    if !amt.is_defined() {
        return EvalVal::undefined(w);
    }
    if amt.bits >= u128::from(w.bits()) {
        return EvalVal::defined(w, 0);
    }
    let s = amt.bits as u32;
    EvalVal::with_undef(w, a.bits << s, a.undef << s)
}

fn eval_lshr(a: EvalVal, amt: EvalVal, w: Width) -> EvalVal {
    if !amt.is_defined() {
        return EvalVal::undefined(w);
    }
    if amt.bits >= u128::from(w.bits()) {
        return EvalVal::defined(w, 0);
    }
    let s = amt.bits as u32;
    EvalVal::with_undef(w, a.bits >> s, a.undef >> s)
}

fn eval_ashr(a: EvalVal, amt: EvalVal, w: Width) -> EvalVal {
    if !amt.is_defined() {
        return EvalVal::undefined(w);
    }
    let sign = w.sign_bit_u128();
    let wb = u32::from(w.bits());
    let s = if amt.bits >= u128::from(wb) {
        wb
    } else {
        amt.bits as u32
    };
    let fill_mask = if s == 0 {
        0
    } else if s >= wb {
        w.mask_u128()
    } else {
        w.mask_u128() & !(w.mask_u128() >> s)
    };
    let (shifted_b, shifted_u) = if s >= wb {
        (0, 0)
    } else {
        (a.bits >> s, a.undef >> s)
    };
    let (out_b, out_u) = if (a.undef & sign) != 0 {
        (shifted_b, shifted_u | fill_mask)
    } else if (a.bits & sign) != 0 {
        (shifted_b | fill_mask, shifted_u)
    } else {
        (shifted_b, shifted_u)
    };
    EvalVal::with_undef(w, out_b, out_u)
}

fn eval_rol(a: EvalVal, amt: EvalVal, w: Width) -> EvalVal {
    if !amt.is_defined() {
        return EvalVal::undefined(w);
    }
    let wb = u32::from(w.bits());
    let s = (amt.bits % u128::from(wb)) as u32;
    if s == 0 {
        return a;
    }
    let b = (a.bits << s) | (a.bits >> (wb - s));
    let u = (a.undef << s) | (a.undef >> (wb - s));
    EvalVal::with_undef(w, b, u)
}

fn eval_ror(a: EvalVal, amt: EvalVal, w: Width) -> EvalVal {
    if !amt.is_defined() {
        return EvalVal::undefined(w);
    }
    let wb = u32::from(w.bits());
    let s = (amt.bits % u128::from(wb)) as u32;
    if s == 0 {
        return a;
    }
    let b = (a.bits >> s) | (a.bits << (wb - s));
    let u = (a.undef >> s) | (a.undef << (wb - s));
    EvalVal::with_undef(w, b, u)
}

fn eval_cmp(a: EvalVal, b: EvalVal, pred: impl FnOnce(u128, u128, Width) -> bool) -> EvalVal {
    if !a.is_defined() || !b.is_defined() {
        return EvalVal::undefined(Width::W1);
    }
    EvalVal::from_bool(pred(a.bits, b.bits, a.width))
}

#[inline]
fn sext_to_i128(bits: u128, w: Width) -> i128 {
    let shift = 128 - u32::from(w.bits());
    ((bits << shift) as i128) >> shift
}

#[inline]
fn min_signed(w: Width) -> i128 {
    sext_to_i128(w.sign_bit_u128(), w)
}

/// High `w` bits of unsigned `w × w -> 2w` multiplication (works up to `w = 128`).
fn umulh(a: u128, b: u128, w: Width) -> u128 {
    let wb = w.bits();
    if wb <= 64 {
        let prod = a.wrapping_mul(b);
        return (prod >> wb) & w.mask_u128();
    }
    let (hi, lo) = mul_wide_u128(a, b);
    if wb == 128 {
        hi
    } else {
        ((hi << (128 - wb)) | (lo >> wb)) & w.mask_u128()
    }
}

/// High `w` bits of signed `w × w -> 2w` multiplication (works up to `w = 128`).
fn smulh(a: u128, b: u128, w: Width) -> u128 {
    let wb = w.bits();
    if wb <= 64 {
        let sa = sext_to_i128(a, w);
        let sb = sext_to_i128(b, w);
        let prod = sa.wrapping_mul(sb) as u128;
        return (prod >> wb) & w.mask_u128();
    }
    let sa = sext_to_i128(a, w);
    let sb = sext_to_i128(b, w);
    let (mut hi, lo) = mul_wide_u128(sa as u128, sb as u128);
    if sa < 0 {
        hi = hi.wrapping_sub(sb as u128);
    }
    if sb < 0 {
        hi = hi.wrapping_sub(sa as u128);
    }
    if wb == 128 {
        hi
    } else {
        ((hi << (128 - wb)) | (lo >> wb)) & w.mask_u128()
    }
}

/// Exact unsigned 128×128 -> (hi128, lo128) product.
fn mul_wide_u128(a: u128, b: u128) -> (u128, u128) {
    let a0 = a & 0xFFFF_FFFF_FFFF_FFFF;
    let a1 = a >> 64;
    let b0 = b & 0xFFFF_FFFF_FFFF_FFFF;
    let b1 = b >> 64;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let mid = (p00 >> 64) + (p01 & 0xFFFF_FFFF_FFFF_FFFF) + (p10 & 0xFFFF_FFFF_FFFF_FFFF);
    let lo = (p00 & 0xFFFF_FFFF_FFFF_FFFF) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (hi, lo)
}

// --- IEEE-754 scalar floating-point helpers ---

#[inline]
fn is_nan_f32(bits: u32) -> bool {
    (bits & F32_EXP_MASK) == F32_EXP_MASK && (bits & F32_FRAC_MASK) != 0
}

#[inline]
fn is_snan_f32(bits: u32) -> bool {
    is_nan_f32(bits) && (bits & F32_QUIET_BIT) == 0
}

#[inline]
fn is_nan_f64(bits: u64) -> bool {
    (bits & F64_EXP_MASK) == F64_EXP_MASK && (bits & F64_FRAC_MASK) != 0
}

#[inline]
fn is_snan_f64(bits: u64) -> bool {
    is_nan_f64(bits) && (bits & F64_QUIET_BIT) == 0
}

#[inline]
fn canon_nan_f32(policy: FpNaNPolicy) -> u32 {
    match policy {
        FpNaNPolicy::X86 => F32_CANON_NAN_X86,
        FpNaNPolicy::Arm64 => F32_CANON_NAN_ARM64,
    }
}

#[inline]
fn canon_nan_f64(policy: FpNaNPolicy) -> u64 {
    match policy {
        FpNaNPolicy::X86 => F64_CANON_NAN_X86,
        FpNaNPolicy::Arm64 => F64_CANON_NAN_ARM64,
    }
}

fn propagate_nan_bin_f32(a: u32, b: u32, policy: FpNaNPolicy) -> Option<u32> {
    match policy {
        FpNaNPolicy::X86 => {
            if is_nan_f32(a) {
                Some(a | F32_QUIET_BIT)
            } else if is_nan_f32(b) {
                Some(b | F32_QUIET_BIT)
            } else {
                None
            }
        }
        FpNaNPolicy::Arm64 => {
            if is_snan_f32(a) {
                Some(a | F32_QUIET_BIT)
            } else if is_snan_f32(b) {
                Some(b | F32_QUIET_BIT)
            } else if is_nan_f32(a) {
                Some(a)
            } else if is_nan_f32(b) {
                Some(b)
            } else {
                None
            }
        }
    }
}

fn propagate_nan_bin_f64(a: u64, b: u64, policy: FpNaNPolicy) -> Option<u64> {
    match policy {
        FpNaNPolicy::X86 => {
            if is_nan_f64(a) {
                Some(a | F64_QUIET_BIT)
            } else if is_nan_f64(b) {
                Some(b | F64_QUIET_BIT)
            } else {
                None
            }
        }
        FpNaNPolicy::Arm64 => {
            if is_snan_f64(a) {
                Some(a | F64_QUIET_BIT)
            } else if is_snan_f64(b) {
                Some(b | F64_QUIET_BIT)
            } else if is_nan_f64(a) {
                Some(a)
            } else if is_nan_f64(b) {
                Some(b)
            } else {
                None
            }
        }
    }
}

fn propagate_nan_tri_f32(a: u32, b: u32, c: u32, policy: FpNaNPolicy) -> Option<u32> {
    match policy {
        FpNaNPolicy::X86 => {
            for x in [a, b, c] {
                if is_nan_f32(x) {
                    return Some(x | F32_QUIET_BIT);
                }
            }
            None
        }
        FpNaNPolicy::Arm64 => {
            // AArch64 FPProcessNaNs3 checks addend (c), then multiplicands (a, b):
            // signaling NaNs take precedence over quiet NaNs.
            for x in [c, a, b] {
                if is_snan_f32(x) {
                    return Some(x | F32_QUIET_BIT);
                }
            }
            for x in [c, a, b] {
                if is_nan_f32(x) {
                    return Some(x);
                }
            }
            None
        }
    }
}

fn propagate_nan_tri_f64(a: u64, b: u64, c: u64, policy: FpNaNPolicy) -> Option<u64> {
    match policy {
        FpNaNPolicy::X86 => {
            for x in [a, b, c] {
                if is_nan_f64(x) {
                    return Some(x | F64_QUIET_BIT);
                }
            }
            None
        }
        FpNaNPolicy::Arm64 => {
            for x in [c, a, b] {
                if is_snan_f64(x) {
                    return Some(x | F64_QUIET_BIT);
                }
            }
            for x in [c, a, b] {
                if is_nan_f64(x) {
                    return Some(x);
                }
            }
            None
        }
    }
}

#[derive(Clone, Copy)]
enum FpBin {
    Add,
    Sub,
    Mul,
    Div,
}

fn eval_fp_bin(a: EvalVal, b: EvalVal, w: Width, policy: FpNaNPolicy, op: FpBin) -> EvalVal {
    if !a.is_defined() || !b.is_defined() {
        return EvalVal::undefined(w);
    }
    match w {
        Width::W32 => {
            let (ab, bb) = (a.bits as u32, b.bits as u32);
            if let Some(nan) = propagate_nan_bin_f32(ab, bb, policy) {
                return EvalVal::defined(Width::W32, u128::from(nan));
            }
            let (fa, fb) = (f32::from_bits(ab), f32::from_bits(bb));
            let fr = match op {
                FpBin::Add => fa + fb,
                FpBin::Sub => fa - fb,
                FpBin::Mul => fa * fb,
                FpBin::Div => fa / fb,
            };
            let rb = if is_nan_f32(fr.to_bits()) {
                canon_nan_f32(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W32, u128::from(rb))
        }
        Width::W64 => {
            let (ab, bb) = (a.bits as u64, b.bits as u64);
            if let Some(nan) = propagate_nan_bin_f64(ab, bb, policy) {
                return EvalVal::defined(Width::W64, u128::from(nan));
            }
            let (fa, fb) = (f64::from_bits(ab), f64::from_bits(bb));
            let fr = match op {
                FpBin::Add => fa + fb,
                FpBin::Sub => fa - fb,
                FpBin::Mul => fa * fb,
                FpBin::Div => fa / fb,
            };
            let rb = if is_nan_f64(fr.to_bits()) {
                canon_nan_f64(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W64, u128::from(rb))
        }
        _ => EvalVal::undefined(w),
    }
}

fn eval_fp_sqrt(a: EvalVal, w: Width, policy: FpNaNPolicy) -> EvalVal {
    if !a.is_defined() {
        return EvalVal::undefined(w);
    }
    match w {
        Width::W32 => {
            let ab = a.bits as u32;
            if is_nan_f32(ab) {
                return EvalVal::defined(Width::W32, u128::from(ab | F32_QUIET_BIT));
            }
            let fr = f32::from_bits(ab).sqrt();
            let rb = if is_nan_f32(fr.to_bits()) {
                canon_nan_f32(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W32, u128::from(rb))
        }
        Width::W64 => {
            let ab = a.bits as u64;
            if is_nan_f64(ab) {
                return EvalVal::defined(Width::W64, u128::from(ab | F64_QUIET_BIT));
            }
            let fr = f64::from_bits(ab).sqrt();
            let rb = if is_nan_f64(fr.to_bits()) {
                canon_nan_f64(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W64, u128::from(rb))
        }
        _ => EvalVal::undefined(w),
    }
}

fn eval_fmadd(a: EvalVal, b: EvalVal, c: EvalVal, w: Width, policy: FpNaNPolicy) -> EvalVal {
    if !a.is_defined() || !b.is_defined() || !c.is_defined() {
        return EvalVal::undefined(w);
    }
    match w {
        Width::W32 => {
            let (ab, bb, cb) = (a.bits as u32, b.bits as u32, c.bits as u32);
            if let Some(nan) = propagate_nan_tri_f32(ab, bb, cb, policy) {
                return EvalVal::defined(Width::W32, u128::from(nan));
            }
            let fr = f32::from_bits(ab).mul_add(f32::from_bits(bb), f32::from_bits(cb));
            let rb = if is_nan_f32(fr.to_bits()) {
                canon_nan_f32(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W32, u128::from(rb))
        }
        Width::W64 => {
            let (ab, bb, cb) = (a.bits as u64, b.bits as u64, c.bits as u64);
            if let Some(nan) = propagate_nan_tri_f64(ab, bb, cb, policy) {
                return EvalVal::defined(Width::W64, u128::from(nan));
            }
            let fr = f64::from_bits(ab).mul_add(f64::from_bits(bb), f64::from_bits(cb));
            let rb = if is_nan_f64(fr.to_bits()) {
                canon_nan_f64(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W64, u128::from(rb))
        }
        _ => EvalVal::undefined(w),
    }
}

fn eval_fminmax(
    a: EvalVal,
    b: EvalVal,
    w: Width,
    mode: FpMinMax,
    policy: FpNaNPolicy,
    is_max: bool,
) -> EvalVal {
    if !a.is_defined() || !b.is_defined() {
        return EvalVal::undefined(w);
    }
    match w {
        Width::W32 => {
            let (ab, bb) = (a.bits as u32, b.bits as u32);
            let (fa, fb) = (f32::from_bits(ab), f32::from_bits(bb));
            let rb = match mode {
                FpMinMax::X86 => {
                    if (!is_max && fa < fb) || (is_max && fa > fb) {
                        ab
                    } else {
                        bb
                    }
                }
                FpMinMax::IeeePropagateNaN => {
                    if let Some(nan) = propagate_nan_bin_f32(ab, bb, policy) {
                        nan
                    } else if fa == 0.0 && fb == 0.0 {
                        let a_neg = (ab & F32_SIGN_BIT) != 0;
                        let b_neg = (bb & F32_SIGN_BIT) != 0;
                        if is_max {
                            if !a_neg || b_neg { ab } else { bb }
                        } else if a_neg || !b_neg {
                            ab
                        } else {
                            bb
                        }
                    } else if (!is_max && fa < fb) || (is_max && fa > fb) {
                        ab
                    } else {
                        bb
                    }
                }
                FpMinMax::IeeeNum => {
                    if is_snan_f32(ab) {
                        ab | F32_QUIET_BIT
                    } else if is_snan_f32(bb) {
                        bb | F32_QUIET_BIT
                    } else if is_nan_f32(ab) && is_nan_f32(bb) {
                        propagate_nan_bin_f32(ab, bb, policy).unwrap_or(canon_nan_f32(policy))
                    } else if is_nan_f32(ab) {
                        bb
                    } else if is_nan_f32(bb) {
                        ab
                    } else if fa == 0.0 && fb == 0.0 {
                        let a_neg = (ab & F32_SIGN_BIT) != 0;
                        let b_neg = (bb & F32_SIGN_BIT) != 0;
                        if is_max {
                            if !a_neg || b_neg { ab } else { bb }
                        } else if a_neg || !b_neg {
                            ab
                        } else {
                            bb
                        }
                    } else if (!is_max && fa < fb) || (is_max && fa > fb) {
                        ab
                    } else {
                        bb
                    }
                }
            };
            EvalVal::defined(Width::W32, u128::from(rb))
        }
        Width::W64 => {
            let (ab, bb) = (a.bits as u64, b.bits as u64);
            let (fa, fb) = (f64::from_bits(ab), f64::from_bits(bb));
            let rb = match mode {
                FpMinMax::X86 => {
                    if (!is_max && fa < fb) || (is_max && fa > fb) {
                        ab
                    } else {
                        bb
                    }
                }
                FpMinMax::IeeePropagateNaN => {
                    if let Some(nan) = propagate_nan_bin_f64(ab, bb, policy) {
                        nan
                    } else if fa == 0.0 && fb == 0.0 {
                        let a_neg = (ab & F64_SIGN_BIT) != 0;
                        let b_neg = (bb & F64_SIGN_BIT) != 0;
                        if is_max {
                            if !a_neg || b_neg { ab } else { bb }
                        } else if a_neg || !b_neg {
                            ab
                        } else {
                            bb
                        }
                    } else if (!is_max && fa < fb) || (is_max && fa > fb) {
                        ab
                    } else {
                        bb
                    }
                }
                FpMinMax::IeeeNum => {
                    if is_snan_f64(ab) {
                        ab | F64_QUIET_BIT
                    } else if is_snan_f64(bb) {
                        bb | F64_QUIET_BIT
                    } else if is_nan_f64(ab) && is_nan_f64(bb) {
                        propagate_nan_bin_f64(ab, bb, policy).unwrap_or(canon_nan_f64(policy))
                    } else if is_nan_f64(ab) {
                        bb
                    } else if is_nan_f64(bb) {
                        ab
                    } else if fa == 0.0 && fb == 0.0 {
                        let a_neg = (ab & F64_SIGN_BIT) != 0;
                        let b_neg = (bb & F64_SIGN_BIT) != 0;
                        if is_max {
                            if !a_neg || b_neg { ab } else { bb }
                        } else if a_neg || !b_neg {
                            ab
                        } else {
                            bb
                        }
                    } else if (!is_max && fa < fb) || (is_max && fa > fb) {
                        ab
                    } else {
                        bb
                    }
                }
            };
            EvalVal::defined(Width::W64, u128::from(rb))
        }
        _ => EvalVal::undefined(w),
    }
}

fn eval_fcmp(a: EvalVal, b: EvalVal, kind: FpCmpKind) -> EvalVal {
    if !a.is_defined() || !b.is_defined() {
        return EvalVal::undefined(Width::W1);
    }
    let res = match a.width {
        Width::W32 => {
            let (fa, fb) = (f32::from_bits(a.bits as u32), f32::from_bits(b.bits as u32));
            let uno = fa.is_nan() || fb.is_nan();
            match kind {
                FpCmpKind::Eq => !uno && fa == fb,
                FpCmpKind::Ne => uno || fa != fb,
                FpCmpKind::Lt => !uno && fa < fb,
                FpCmpKind::Le => !uno && fa <= fb,
                FpCmpKind::Gt => !uno && fa > fb,
                FpCmpKind::Ge => !uno && fa >= fb,
                FpCmpKind::Unordered => uno,
                FpCmpKind::Ordered => !uno,
            }
        }
        Width::W64 => {
            let (fa, fb) = (f64::from_bits(a.bits as u64), f64::from_bits(b.bits as u64));
            let uno = fa.is_nan() || fb.is_nan();
            match kind {
                FpCmpKind::Eq => !uno && fa == fb,
                FpCmpKind::Ne => uno || fa != fb,
                FpCmpKind::Lt => !uno && fa < fb,
                FpCmpKind::Le => !uno && fa <= fb,
                FpCmpKind::Gt => !uno && fa > fb,
                FpCmpKind::Ge => !uno && fa >= fb,
                FpCmpKind::Unordered => uno,
                FpCmpKind::Ordered => !uno,
            }
        }
        _ => return EvalVal::undefined(Width::W1),
    };
    EvalVal::from_bool(res)
}

fn eval_fcvt_float(src: EvalVal, dst: Width, policy: FpNaNPolicy) -> Result<EvalVal, EvalError> {
    if !src.is_defined() {
        return Ok(EvalVal::undefined(dst));
    }
    match (src.width, dst) {
        (Width::W32, Width::W64) => {
            let sb = src.bits as u32;
            let rb = if is_nan_f32(sb) {
                let sign = u64::from(sb & F32_SIGN_BIT) << 32;
                let payload = u64::from(sb & F32_FRAC_MASK) << 29;
                let out = sign | F64_EXP_MASK | F64_QUIET_BIT | payload;
                if is_nan_f64(out) {
                    out
                } else {
                    canon_nan_f64(policy)
                }
            } else {
                (f32::from_bits(sb) as f64).to_bits()
            };
            Ok(EvalVal::defined(Width::W64, u128::from(rb)))
        }
        (Width::W64, Width::W32) => {
            let sb = src.bits as u64;
            let rb = if is_nan_f64(sb) {
                let sign = ((sb & F64_SIGN_BIT) >> 32) as u32;
                let payload = ((sb & F64_FRAC_MASK) >> 29) as u32;
                let out = sign | F32_EXP_MASK | F32_QUIET_BIT | payload;
                if is_nan_f32(out) {
                    out
                } else {
                    canon_nan_f32(policy)
                }
            } else {
                (f64::from_bits(sb) as f32).to_bits()
            };
            Ok(EvalVal::defined(Width::W32, u128::from(rb)))
        }
        (s, d) => Err(EvalError::InvalidIr(format!(
            "unsupported FCvtFloat {s} -> {d}"
        ))),
    }
}

fn eval_fcvt_int_to_float(src: EvalVal, signed: bool, dst: Width) -> Result<EvalVal, EvalError> {
    if !src.is_defined() {
        return Ok(EvalVal::undefined(dst));
    }
    match (src.width, signed, dst) {
        (Width::W32, true, Width::W32) => Ok(EvalVal::from_f32(src.bits as u32 as i32 as f32)),
        (Width::W32, false, Width::W32) => Ok(EvalVal::from_f32(src.bits as u32 as f32)),
        (Width::W64, true, Width::W32) => Ok(EvalVal::from_f32(src.bits as u64 as i64 as f32)),
        (Width::W64, false, Width::W32) => Ok(EvalVal::from_f32(src.bits as u64 as f32)),
        (Width::W32, true, Width::W64) => Ok(EvalVal::from_f64(src.bits as u32 as i32 as f64)),
        (Width::W32, false, Width::W64) => Ok(EvalVal::from_f64(src.bits as u32 as f64)),
        (Width::W64, true, Width::W64) => Ok(EvalVal::from_f64(src.bits as u64 as i64 as f64)),
        (Width::W64, false, Width::W64) => Ok(EvalVal::from_f64(src.bits as u64 as f64)),
        (s, _, d) => Err(EvalError::InvalidIr(format!(
            "unsupported FCvtIntToFloat {s} -> {d}"
        ))),
    }
}

fn round_f32(v: f32, round: FpRound) -> f32 {
    match round {
        FpRound::NearestEven => v.round_ties_even(),
        FpRound::TowardZero => v.trunc(),
        FpRound::Floor => v.floor(),
        FpRound::Ceil => v.ceil(),
        FpRound::NearestAway => v.round(),
    }
}

fn round_f64(v: f64, round: FpRound) -> f64 {
    match round {
        FpRound::NearestEven => v.round_ties_even(),
        FpRound::TowardZero => v.trunc(),
        FpRound::Floor => v.floor(),
        FpRound::Ceil => v.ceil(),
        FpRound::NearestAway => v.round(),
    }
}

fn eval_fp_round(a: EvalVal, w: Width, round: FpRound, policy: FpNaNPolicy) -> EvalVal {
    if !a.is_defined() {
        return EvalVal::undefined(w);
    }
    match w {
        Width::W32 => {
            let ab = a.bits as u32;
            if is_nan_f32(ab) {
                return EvalVal::defined(Width::W32, u128::from(ab | F32_QUIET_BIT));
            }
            let fr = round_f32(f32::from_bits(ab), round);
            let rb = if is_nan_f32(fr.to_bits()) {
                canon_nan_f32(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W32, u128::from(rb))
        }
        Width::W64 => {
            let ab = a.bits as u64;
            if is_nan_f64(ab) {
                return EvalVal::defined(Width::W64, u128::from(ab | F64_QUIET_BIT));
            }
            let fr = round_f64(f64::from_bits(ab), round);
            let rb = if is_nan_f64(fr.to_bits()) {
                canon_nan_f64(policy)
            } else {
                fr.to_bits()
            };
            EvalVal::defined(Width::W64, u128::from(rb))
        }
        _ => EvalVal::undefined(w),
    }
}

fn eval_fcvt_float_to_int(
    src: EvalVal,
    signed: bool,
    dst: Width,
    round: FpRound,
    mode: FpCvtMode,
) -> Result<EvalVal, EvalError> {
    if !src.is_defined() {
        return Ok(EvalVal::undefined(dst));
    }
    // Every finite f32 is exactly representable in f64, so rounding and range
    // checks in f64 are bit-exact for both f32 and f64 inputs.
    let v = match src.width {
        Width::W32 => f64::from(f32::from_bits(src.bits as u32)),
        Width::W64 => f64::from_bits(src.bits as u64),
        s => {
            return Err(EvalError::InvalidIr(format!(
                "unsupported FCvtFloatToInt source width {s}"
            )));
        }
    };
    if !matches!(dst, Width::W32 | Width::W64) {
        return Err(EvalError::InvalidIr(format!(
            "unsupported FCvtFloatToInt dest width {dst}"
        )));
    }

    if v.is_nan() {
        return Ok(match mode {
            FpCvtMode::X86Indefinite => EvalVal::defined(dst, dst.sign_bit_u128()),
            FpCvtMode::Arm64Saturating => EvalVal::defined(dst, 0),
        });
    }

    let r = round_f64(v, round);
    let out = match (signed, dst) {
        (true, Width::W32) => {
            // Exact powers of two: i32 range is [-2^31, 2^31 - 1].
            const MIN: f64 = -2_147_483_648.0; // -2^31 (exact)
            const MAX_EXACT_LIMIT: f64 = 2_147_483_648.0; // 2^31 (exact, exclusive)
            if r < MIN || r >= MAX_EXACT_LIMIT {
                match mode {
                    FpCvtMode::X86Indefinite => i32::MIN as u32 as u128,
                    FpCvtMode::Arm64Saturating if r < MIN => i32::MIN as u32 as u128,
                    FpCvtMode::Arm64Saturating => i32::MAX as u32 as u128,
                }
            } else {
                (r as i32) as u32 as u128
            }
        }
        (false, Width::W32) => {
            const MIN: f64 = 0.0;
            const MAX_EXACT_LIMIT: f64 = 4_294_967_296.0; // 2^32 (exact, exclusive)
            if r < MIN || r >= MAX_EXACT_LIMIT {
                match mode {
                    FpCvtMode::X86Indefinite => i32::MIN as u32 as u128,
                    FpCvtMode::Arm64Saturating if r < MIN => 0,
                    FpCvtMode::Arm64Saturating => u128::from(u32::MAX),
                }
            } else {
                u128::from(r as u32)
            }
        }
        (true, Width::W64) => {
            // Exact powers of two: i64 range is [-2^63, 2^63 - 1].
            // NOTE: i64::MAX as f64 rounds UP to 2^63, so compare strictly with `< 2^63`.
            const MIN: f64 = -9_223_372_036_854_775_808.0; // -2^63 (exact)
            const MAX_EXACT_LIMIT: f64 = 9_223_372_036_854_775_808.0; // 2^63 (exact, exclusive)
            if r < MIN || r >= MAX_EXACT_LIMIT {
                match mode {
                    FpCvtMode::X86Indefinite => i64::MIN as u64 as u128,
                    FpCvtMode::Arm64Saturating if r < MIN => i64::MIN as u64 as u128,
                    FpCvtMode::Arm64Saturating => i64::MAX as u64 as u128,
                }
            } else {
                (r as i64) as u64 as u128
            }
        }
        (false, Width::W64) => {
            // Exact powers of two: u64 range is [0, 2^64 - 1].
            const MIN: f64 = 0.0;
            const MAX_EXACT_LIMIT: f64 = 18_446_744_073_709_551_616.0; // 2^64 (exact, exclusive)
            if r < MIN || r >= MAX_EXACT_LIMIT {
                match mode {
                    FpCvtMode::X86Indefinite => i64::MIN as u64 as u128,
                    FpCvtMode::Arm64Saturating if r < MIN => 0,
                    FpCvtMode::Arm64Saturating => u128::from(u64::MAX),
                }
            } else {
                u128::from(r as u64)
            }
        }
        _ => unreachable!(),
    };
    Ok(EvalVal::defined(dst, out))
}
