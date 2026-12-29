// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Struct-of-Arrays (SoA) arena for instructions and provenance metadata.
//!
//! Instruction records (`insts`) and provenance records (`origins`) live in
//! lockstep parallel vectors indexed by [`ValId`]. Hot analysis passes traverse
//! `insts` without touching `origins`, preserving cache density.

use crate::op::{
    ArgRange, BlockId, BranchData, BranchId, CallData, CallId, CallTarget, ConstId, IntrinsicData,
    IntrinsicId, JumpTarget, Op, StorageRange, SwitchCase, SwitchCaseRange, SwitchData, SwitchId,
    VaSpan, ValId,
};
use crate::pass::{PassId, PassIdx, Tier};
use crate::storage::{StackSlotId, Storage, Width};
use fg_core::{Endian, Va};
use serde::Serialize;

/// One value-defining instruction or void statement inside an [`IrArena`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Inst {
    /// Operation and inline operands.
    pub op: Op,
    /// Output width (`Width::VOID` for statements with no value).
    pub width: Width,
}

/// Compact provenance record paired 1:1 with an [`Inst`] by [`ValId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Origin {
    /// Machine instruction address(es) that produced this node.
    pub insns: VaSpan,
    /// Interned index of the pass that created or last rewrote this node.
    pub pass: PassIdx,
    /// Previous node replaced by this rewrite, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewrite_of: Option<ValId>,
}

/// Arena storing instructions, parallel provenance, and pooled side tables.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IrArena {
    insts: Vec<Inst>,
    origins: Vec<Origin>,
    arg_pool: Vec<ValId>,
    const_pool: Vec<u128>,
    va_pool: Vec<Va>,
    pass_pool: Vec<PassId>,
    call_pool: Vec<CallData>,
    branch_pool: Vec<BranchData>,
    intrinsic_pool: Vec<IntrinsicData>,
    storage_pool: Vec<Storage>,
    switch_pool: Vec<SwitchData>,
    switch_case_pool: Vec<SwitchCase>,
}

impl IrArena {
    /// Creates an empty arena.
    pub fn new() -> IrArena {
        IrArena::default()
    }

    /// Creates an empty arena pre-sized for `inst_cap` instructions and origins.
    pub fn with_capacity(inst_cap: usize) -> IrArena {
        IrArena {
            insts: Vec::with_capacity(inst_cap),
            origins: Vec::with_capacity(inst_cap),
            ..IrArena::default()
        }
    }

    /// Number of instructions in this arena.
    #[inline]
    pub fn len(&self) -> usize {
        self.insts.len()
    }

    /// True if this arena contains no instructions.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.insts.is_empty()
    }

    /// True if the SoA invariant (`insts.len() == origins.len()`) holds.
    #[inline]
    pub fn soa_consistent(&self) -> bool {
        self.insts.len() == self.origins.len()
    }

    /// Interns a [`PassId`] and returns its compact [`PassIdx`].
    pub fn intern_pass(&mut self, pass: PassId) -> PassIdx {
        if let Some(idx) = self.pass_pool.iter().position(|&p| p == pass) {
            return PassIdx(idx as u16);
        }
        assert!(
            self.pass_pool.len() < u16::MAX as usize,
            "too many pass IDs"
        );
        let idx = self.pass_pool.len() as u16;
        self.pass_pool.push(pass);
        PassIdx(idx)
    }

    /// Resolves a [`PassIdx`] back to its [`PassId`].
    #[inline]
    pub fn pass(&self, idx: PassIdx) -> Option<PassId> {
        self.pass_pool.get(usize::from(idx.0)).copied()
    }

    /// Interns zero, one, or many instruction addresses into a compact [`VaSpan`].
    pub fn intern_vas(&mut self, vas: &[Va]) -> VaSpan {
        match vas {
            [] => VaSpan::None,
            [single] => VaSpan::One(*single),
            many => {
                assert!(
                    many.len() <= u16::MAX as usize,
                    "origin VA list exceeds u16::MAX"
                );
                let start = u32::try_from(self.va_pool.len()).expect("VA pool overflow");
                self.va_pool.extend_from_slice(many);
                VaSpan::Pool {
                    start,
                    len: many.len() as u16,
                }
            }
        }
    }

    /// Expands a [`VaSpan`] into a slice of addresses.
    pub fn origin_vas(&self, span: VaSpan) -> Vec<Va> {
        self.va_slice(&span).to_vec()
    }

    /// Borrows the slice of source instruction addresses for `span`.
    pub fn va_slice<'a>(&'a self, span: &'a VaSpan) -> &'a [Va] {
        match span {
            VaSpan::None => &[],
            VaSpan::One(va) => std::slice::from_ref(va),
            VaSpan::Pool { start, len } => {
                let s = *start as usize;
                let e = s + usize::from(*len);
                self.va_pool.get(s..e).unwrap_or(&[])
            }
        }
    }

    /// Appends an instruction and its parallel origin record, returning its [`ValId`].
    pub fn push(&mut self, op: Op, width: Width, origin: Origin) -> ValId {
        let id = ValId(u32::try_from(self.insts.len()).expect("IrArena overflow"));
        self.insts.push(Inst { op, width });
        self.origins.push(origin);
        id
    }

    /// Replaces an existing instruction and its origin in place.
    ///
    /// Panics if `id` is out of bounds.
    pub fn replace_inst(&mut self, id: ValId, inst: Inst, origin: Origin) {
        let idx = id.0 as usize;
        self.insts[idx] = inst;
        self.origins[idx] = origin;
    }

    /// Reads the instruction for `id`.
    #[inline]
    pub fn inst(&self, id: ValId) -> Option<&Inst> {
        self.insts.get(id.0 as usize)
    }

    /// Mutably accesses the instruction for `id`.
    #[inline]
    pub fn inst_mut(&mut self, id: ValId) -> Option<&mut Inst> {
        self.insts.get_mut(id.0 as usize)
    }

    /// Reads the origin record for `id`.
    #[inline]
    pub fn origin(&self, id: ValId) -> Option<Origin> {
        self.origins.get(id.0 as usize).copied()
    }

    /// All instructions in dense [`ValId`] order.
    #[inline]
    pub fn insts(&self) -> &[Inst] {
        &self.insts
    }

    /// Appends a slice of [`ValId`] arguments to the argument pool.
    pub fn push_args(&mut self, args: &[ValId]) -> ArgRange {
        if args.is_empty() {
            return ArgRange::EMPTY;
        }
        assert!(
            args.len() <= u16::MAX as usize,
            "arg range exceeds u16::MAX"
        );
        let start = u32::try_from(self.arg_pool.len()).expect("arg pool overflow");
        self.arg_pool.extend_from_slice(args);
        ArgRange {
            start,
            len: args.len() as u16,
        }
    }

    /// Returns the slice for `range` (empty slice if out of bounds).
    #[inline]
    pub fn args(&self, range: ArgRange) -> &[ValId] {
        if range.len == 0 {
            return &[];
        }
        let s = range.start as usize;
        let e = s.saturating_add(usize::from(range.len));
        self.arg_pool.get(s..e).unwrap_or(&[])
    }

    /// Returns a mutable slice for `range` (empty slice if out of bounds).
    #[inline]
    pub fn args_mut(&mut self, range: ArgRange) -> &mut [ValId] {
        if range.len == 0 {
            return &mut [];
        }
        let s = range.start as usize;
        let e = s.saturating_add(usize::from(range.len));
        self.arg_pool.get_mut(s..e).unwrap_or(&mut [])
    }

    /// True if `range` is completely within the argument pool.
    #[inline]
    pub fn arg_range_valid(&self, range: ArgRange) -> bool {
        range.len == 0
            || (range.start as usize).saturating_add(usize::from(range.len)) <= self.arg_pool.len()
    }

    /// Stores a 128-bit constant and returns its [`ConstId`].
    pub fn push_const128(&mut self, value: u128) -> ConstId {
        let id = ConstId(u32::try_from(self.const_pool.len()).expect("const pool overflow"));
        self.const_pool.push(value);
        id
    }

    /// Retrieves a 128-bit constant by ID.
    #[inline]
    pub fn const128(&self, id: ConstId) -> Option<u128> {
        self.const_pool.get(id.0 as usize).copied()
    }

    /// Stores a [`CallData`] descriptor and returns its [`CallId`].
    pub fn push_call(&mut self, data: CallData) -> CallId {
        let id = CallId(u32::try_from(self.call_pool.len()).expect("call pool overflow"));
        self.call_pool.push(data);
        id
    }

    /// Retrieves a [`CallData`] descriptor by ID.
    #[inline]
    pub fn call(&self, id: CallId) -> Option<&CallData> {
        self.call_pool.get(id.0 as usize)
    }

    /// Mutably retrieves a [`CallData`] descriptor by ID.
    #[inline]
    pub fn call_mut(&mut self, id: CallId) -> Option<&mut CallData> {
        self.call_pool.get_mut(id.0 as usize)
    }

    /// Stores a [`BranchData`] descriptor and returns its [`BranchId`].
    pub fn push_branch(&mut self, data: BranchData) -> BranchId {
        let id = BranchId(u32::try_from(self.branch_pool.len()).expect("branch pool overflow"));
        self.branch_pool.push(data);
        id
    }

    /// Retrieves a [`BranchData`] descriptor by ID.
    #[inline]
    pub fn branch(&self, id: BranchId) -> Option<&BranchData> {
        self.branch_pool.get(id.0 as usize)
    }

    /// Mutably retrieves a [`BranchData`] descriptor by ID.
    #[inline]
    pub fn branch_mut(&mut self, id: BranchId) -> Option<&mut BranchData> {
        self.branch_pool.get_mut(id.0 as usize)
    }

    /// Stores an [`IntrinsicData`] descriptor and returns its [`IntrinsicId`].
    pub fn push_intrinsic(&mut self, data: IntrinsicData) -> IntrinsicId {
        let id =
            IntrinsicId(u32::try_from(self.intrinsic_pool.len()).expect("intrinsic pool overflow"));
        self.intrinsic_pool.push(data);
        id
    }

    /// Retrieves an [`IntrinsicData`] descriptor by ID.
    #[inline]
    pub fn intrinsic(&self, id: IntrinsicId) -> Option<&IntrinsicData> {
        self.intrinsic_pool.get(id.0 as usize)
    }

    /// Mutably retrieves an [`IntrinsicData`] descriptor by ID.
    #[inline]
    pub fn intrinsic_mut(&mut self, id: IntrinsicId) -> Option<&mut IntrinsicData> {
        self.intrinsic_pool.get_mut(id.0 as usize)
    }

    /// Appends a slice of [`SwitchCase`] entries to the switch-case pool.
    pub fn push_switch_cases(&mut self, cases: &[SwitchCase]) -> SwitchCaseRange {
        if cases.is_empty() {
            return SwitchCaseRange::EMPTY;
        }
        assert!(
            cases.len() <= u16::MAX as usize,
            "switch case range exceeds u16::MAX"
        );
        let start = u32::try_from(self.switch_case_pool.len()).expect("switch case pool overflow");
        self.switch_case_pool.extend_from_slice(cases);
        SwitchCaseRange {
            start,
            len: cases.len() as u16,
        }
    }

    /// Returns the slice for `range` (empty slice if out of bounds).
    #[inline]
    pub fn switch_cases(&self, range: SwitchCaseRange) -> &[SwitchCase] {
        if range.len == 0 {
            return &[];
        }
        let s = range.start as usize;
        let e = s.saturating_add(usize::from(range.len));
        self.switch_case_pool.get(s..e).unwrap_or(&[])
    }

    /// Returns a mutable slice for `range` (empty slice if out of bounds).
    #[inline]
    pub fn switch_cases_mut(&mut self, range: SwitchCaseRange) -> &mut [SwitchCase] {
        if range.len == 0 {
            return &mut [];
        }
        let s = range.start as usize;
        let e = s.saturating_add(usize::from(range.len));
        self.switch_case_pool.get_mut(s..e).unwrap_or(&mut [])
    }

    /// True if `range` is completely within the switch-case pool.
    #[inline]
    pub fn switch_case_range_valid(&self, range: SwitchCaseRange) -> bool {
        range.len == 0
            || (range.start as usize).saturating_add(usize::from(range.len))
                <= self.switch_case_pool.len()
    }

    /// Stores a [`SwitchData`] descriptor and returns its [`SwitchId`].
    pub fn push_switch(&mut self, data: SwitchData) -> SwitchId {
        let id = SwitchId(u32::try_from(self.switch_pool.len()).expect("switch pool overflow"));
        self.switch_pool.push(data);
        id
    }

    /// Retrieves a [`SwitchData`] descriptor by ID.
    #[inline]
    pub fn switch(&self, id: SwitchId) -> Option<&SwitchData> {
        self.switch_pool.get(id.0 as usize)
    }

    /// Mutably retrieves a [`SwitchData`] descriptor by ID.
    #[inline]
    pub fn switch_mut(&mut self, id: SwitchId) -> Option<&mut SwitchData> {
        self.switch_pool.get_mut(id.0 as usize)
    }

    /// Appends a slice of [`Storage`] entries to the storage pool.
    pub fn push_storages(&mut self, items: &[Storage]) -> StorageRange {
        if items.is_empty() {
            return StorageRange::EMPTY;
        }
        assert!(
            items.len() <= u16::MAX as usize,
            "storage range exceeds u16::MAX"
        );
        let start = u32::try_from(self.storage_pool.len()).expect("storage pool overflow");
        self.storage_pool.extend_from_slice(items);
        StorageRange {
            start,
            len: items.len() as u16,
        }
    }

    /// Returns the slice for `range` (empty slice if out of bounds).
    #[inline]
    pub fn storages(&self, range: StorageRange) -> &[Storage] {
        if range.len == 0 {
            return &[];
        }
        let s = range.start as usize;
        let e = s.saturating_add(usize::from(range.len));
        self.storage_pool.get(s..e).unwrap_or(&[])
    }

    /// True if `range` is completely within the storage pool.
    #[inline]
    pub fn storage_range_valid(&self, range: StorageRange) -> bool {
        range.len == 0
            || (range.start as usize).saturating_add(usize::from(range.len))
                <= self.storage_pool.len()
    }
}

/// One basic block inside an [`IrFunction`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IrBlock {
    /// Block identifier (matches its index in `IrFunction::blocks`).
    pub id: BlockId,
    /// Machine instruction address starting this block, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_va: Option<Va>,
    /// Predecessor blocks in deterministic order (matching `Phi` argument order).
    pub preds: Vec<BlockId>,
    /// Ordered sequence of instruction IDs executed by this block.
    pub insts: Vec<ValId>,
}

/// Metadata for a promoted stack-frame slot in MIR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StackSlotInfo {
    /// Slot identifier.
    pub id: StackSlotId,
    /// Byte offset relative to the function's entry stack pointer.
    pub offset: i64,
    /// Access width of the slot.
    pub width: Width,
    /// Human-readable slot name (e.g. `"stack_-0x18"`).
    pub name: String,
}

/// Function-level IR container shared by LIR and MIR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IrFunction {
    /// Function entry address.
    pub entry: Va,
    /// IR tier (`Lir` or `Mir`).
    pub tier: Tier,
    /// True if the function is in strict SSA form.
    pub is_ssa: bool,
    /// Native pointer width for loads, stores, and addresses.
    pub ptr_width: Width,
    /// Default byte order for memory accesses.
    pub endian: Endian,
    /// Backing instruction/origin/side-table arena.
    pub arena: IrArena,
    /// Basic blocks in deterministic order (`blocks[0]` is the entry block).
    pub blocks: Vec<IrBlock>,
    /// Promoted stack slots (populated in MIR).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stack_slots: Vec<StackSlotInfo>,
}

impl IrFunction {
    /// Creates an empty function IR container.
    pub fn new(
        entry: Va,
        tier: Tier,
        is_ssa: bool,
        ptr_width: Width,
        endian: Endian,
    ) -> IrFunction {
        IrFunction {
            entry,
            tier,
            is_ssa,
            ptr_width,
            endian,
            arena: IrArena::new(),
            blocks: Vec::new(),
            stack_slots: Vec::new(),
        }
    }

    /// Appends a new empty basic block and returns its [`BlockId`].
    pub fn push_block(&mut self, entry_va: Option<Va>, preds: Vec<BlockId>) -> BlockId {
        let id = BlockId(u32::try_from(self.blocks.len()).expect("block overflow"));
        self.blocks.push(IrBlock {
            id,
            entry_va,
            preds,
            insts: Vec::new(),
        });
        id
    }

    /// Prunes provably dead flag writes inside each basic block using a
    /// backward O(N) `FlagMask` sweep, dropping pure instructions that only fed
    /// removed writes while preserving any value referenced from another block.
    /// Returns the number of removed instructions.
    pub fn prune_local_dead_flags(&mut self) -> usize {
        crate::lir::prune_blocks_dead_flags(
            self.blocks.iter_mut().map(|b| &mut b.insts),
            &self.arena,
        )
    }

    /// Rebuilds the backing arena keeping only instructions referenced by
    /// `self.blocks[*].insts` in deterministic order, renumbering live values
    /// densely `0..M` and dropping dead side-table entries. Returns the number
    /// of removed arena instructions.
    pub fn compact(&mut self) -> usize {
        self.compact_with_map().0
    }

    /// Same as [`IrFunction::compact`], also returning the `old_id -> new_id`
    /// mapping (`ValId(u32::MAX)` for dropped instructions).
    pub fn compact_with_map(&mut self) -> (usize, Vec<ValId>) {
        let old_len = self.arena.len();
        let mut map = vec![ValId(u32::MAX); old_len];
        let mut live_order = Vec::with_capacity(old_len);
        for block in &self.blocks {
            for &vid in &block.insts {
                let idx = vid.0 as usize;
                if idx < old_len && map[idx].0 == u32::MAX {
                    let new_id = ValId(u32::try_from(live_order.len()).expect("IrArena overflow"));
                    map[idx] = new_id;
                    live_order.push(vid);
                }
            }
        }
        let map_val = |v: ValId| -> ValId {
            map.get(v.0 as usize)
                .copied()
                .filter(|m| m.0 != u32::MAX)
                .unwrap_or(v)
        };
        let mut new_arena = IrArena::with_capacity(live_order.len());
        let mut tmp_vals: Vec<ValId> = Vec::new();
        let mut tmp_storages: Vec<Storage> = Vec::new();
        for &old_id in &live_order {
            let inst = self.arena.inst(old_id).copied().unwrap_or(Inst {
                op: Op::Undef,
                width: Width::W64,
            });
            let old_orig = self.arena.origin(old_id).unwrap_or(Origin {
                insns: VaSpan::None,
                pass: PassIdx(0),
                rewrite_of: None,
            });
            let pass_id = self
                .arena
                .pass(old_orig.pass)
                .unwrap_or(PassId::ARENA_COMPACT);
            let pass = new_arena.intern_pass(pass_id);
            let insns = match old_orig.insns {
                VaSpan::None => VaSpan::None,
                VaSpan::One(va) => VaSpan::One(va),
                VaSpan::Pool { .. } => new_arena.intern_vas(self.arena.va_slice(&old_orig.insns)),
            };
            let rewrite_of = old_orig
                .rewrite_of
                .and_then(|old| map.get(old.0 as usize).copied())
                .filter(|m| m.0 != u32::MAX);
            let origin = Origin {
                insns,
                pass,
                rewrite_of,
            };

            let op = match inst.op {
                Op::Const(c) => Op::Const(c),
                Op::Const128(cid) => {
                    let val = self.arena.const128(cid).unwrap_or(0);
                    Op::Const128(new_arena.push_const128(val))
                }
                Op::Undef => Op::Undef,
                Op::Read(s) => Op::Read(s),
                Op::Param { index, storage } => Op::Param { index, storage },
                Op::Add(a, b) => Op::Add(map_val(a), map_val(b)),
                Op::Sub(a, b) => Op::Sub(map_val(a), map_val(b)),
                Op::Mul(a, b) => Op::Mul(map_val(a), map_val(b)),
                Op::UMulH(a, b) => Op::UMulH(map_val(a), map_val(b)),
                Op::SMulH(a, b) => Op::SMulH(map_val(a), map_val(b)),
                Op::UDiv(a, b) => Op::UDiv(map_val(a), map_val(b)),
                Op::SDiv(a, b) => Op::SDiv(map_val(a), map_val(b)),
                Op::URem(a, b) => Op::URem(map_val(a), map_val(b)),
                Op::SRem(a, b) => Op::SRem(map_val(a), map_val(b)),
                Op::Neg(a) => Op::Neg(map_val(a)),
                Op::CarryAdd(a, b) => Op::CarryAdd(map_val(a), map_val(b)),
                Op::OverflowAdd(a, b) => Op::OverflowAdd(map_val(a), map_val(b)),
                Op::CarryAdc(a, b, c) => Op::CarryAdc(map_val(a), map_val(b), map_val(c)),
                Op::OverflowAdc(a, b, c) => Op::OverflowAdc(map_val(a), map_val(b), map_val(c)),
                Op::CarrySub(a, b) => Op::CarrySub(map_val(a), map_val(b)),
                Op::OverflowSub(a, b) => Op::OverflowSub(map_val(a), map_val(b)),
                Op::CarrySbb(a, b, c) => Op::CarrySbb(map_val(a), map_val(b), map_val(c)),
                Op::OverflowSbb(a, b, c) => Op::OverflowSbb(map_val(a), map_val(b), map_val(c)),
                Op::Parity(a) => Op::Parity(map_val(a)),
                Op::And(a, b) => Op::And(map_val(a), map_val(b)),
                Op::Or(a, b) => Op::Or(map_val(a), map_val(b)),
                Op::Xor(a, b) => Op::Xor(map_val(a), map_val(b)),
                Op::Not(a) => Op::Not(map_val(a)),
                Op::Shl(a, b) => Op::Shl(map_val(a), map_val(b)),
                Op::LShr(a, b) => Op::LShr(map_val(a), map_val(b)),
                Op::AShr(a, b) => Op::AShr(map_val(a), map_val(b)),
                Op::Rol(a, b) => Op::Rol(map_val(a), map_val(b)),
                Op::Ror(a, b) => Op::Ror(map_val(a), map_val(b)),
                Op::PopCount(a) => Op::PopCount(map_val(a)),
                Op::Clz(a) => Op::Clz(map_val(a)),
                Op::Ctz(a) => Op::Ctz(map_val(a)),
                Op::BitReverse(a) => Op::BitReverse(map_val(a)),
                Op::ByteSwap(a) => Op::ByteSwap(map_val(a)),
                Op::ZExt(a) => Op::ZExt(map_val(a)),
                Op::SExt(a) => Op::SExt(map_val(a)),
                Op::Trunc(a) => Op::Trunc(map_val(a)),
                Op::Extract { src, lo } => Op::Extract {
                    src: map_val(src),
                    lo,
                },
                Op::Concat(hi, lo) => Op::Concat(map_val(hi), map_val(lo)),
                Op::Eq(a, b) => Op::Eq(map_val(a), map_val(b)),
                Op::Ne(a, b) => Op::Ne(map_val(a), map_val(b)),
                Op::ULt(a, b) => Op::ULt(map_val(a), map_val(b)),
                Op::ULe(a, b) => Op::ULe(map_val(a), map_val(b)),
                Op::SLt(a, b) => Op::SLt(map_val(a), map_val(b)),
                Op::SLe(a, b) => Op::SLe(map_val(a), map_val(b)),
                Op::Select {
                    cond,
                    if_true,
                    if_false,
                } => Op::Select {
                    cond: map_val(cond),
                    if_true: map_val(if_true),
                    if_false: map_val(if_false),
                },
                Op::FAdd(a, b, p) => Op::FAdd(map_val(a), map_val(b), p),
                Op::FSub(a, b, p) => Op::FSub(map_val(a), map_val(b), p),
                Op::FMul(a, b, p) => Op::FMul(map_val(a), map_val(b), p),
                Op::FDiv(a, b, p) => Op::FDiv(map_val(a), map_val(b), p),
                Op::FSqrt(a, p) => Op::FSqrt(map_val(a), p),
                Op::FRound(a, r, p) => Op::FRound(map_val(a), r, p),
                Op::FNeg(a) => Op::FNeg(map_val(a)),
                Op::FAbs(a) => Op::FAbs(map_val(a)),
                Op::FMAdd { args, policy } => {
                    tmp_vals.clear();
                    tmp_vals.extend(self.arena.args(args).iter().copied().map(map_val));
                    let new_args = new_arena.push_args(&tmp_vals);
                    Op::FMAdd {
                        args: new_args,
                        policy,
                    }
                }
                Op::FMin(a, b, m, p) => Op::FMin(map_val(a), map_val(b), m, p),
                Op::FMax(a, b, m, p) => Op::FMax(map_val(a), map_val(b), m, p),
                Op::FCmp(a, b, k) => Op::FCmp(map_val(a), map_val(b), k),
                Op::FCvtFloat(a, p) => Op::FCvtFloat(map_val(a), p),
                Op::FCvtIntToFloat { src, signed } => Op::FCvtIntToFloat {
                    src: map_val(src),
                    signed,
                },
                Op::FCvtFloatToInt {
                    src,
                    signed,
                    round,
                    mode,
                } => Op::FCvtFloatToInt {
                    src: map_val(src),
                    signed,
                    round,
                    mode,
                },
                Op::Load {
                    addr,
                    space,
                    endian,
                } => Op::Load {
                    addr: map_val(addr),
                    space,
                    endian,
                },
                Op::Store {
                    addr,
                    val,
                    space,
                    endian,
                } => Op::Store {
                    addr: map_val(addr),
                    val: map_val(val),
                    space,
                    endian,
                },
                Op::Write { dst, val } => Op::Write {
                    dst,
                    val: map_val(val),
                },
                Op::Phi(args) => {
                    tmp_vals.clear();
                    tmp_vals.extend(self.arena.args(args).iter().copied().map(map_val));
                    Op::Phi(new_arena.push_args(&tmp_vals))
                }
                Op::Call(id) => {
                    let data = self.arena.call(id).copied().map(|call| {
                        let target = match call.target {
                            CallTarget::Direct(va) => CallTarget::Direct(va),
                            CallTarget::Indirect(t) => CallTarget::Indirect(map_val(t)),
                        };
                        tmp_vals.clear();
                        tmp_vals.extend(self.arena.args(call.args).iter().copied().map(map_val));
                        let args = new_arena.push_args(&tmp_vals);
                        let arg_storages =
                            new_arena.push_storages(self.arena.storages(call.arg_storages));
                        let old_rets = self.arena.args(call.rets);
                        let old_ret_storages = self.arena.storages(call.ret_storages);
                        let keep_paired = old_ret_storages.len() == old_rets.len();
                        tmp_vals.clear();
                        tmp_storages.clear();
                        for (i, &v) in old_rets.iter().enumerate() {
                            if let Some(&m) = map.get(v.0 as usize)
                                && m.0 != u32::MAX
                            {
                                tmp_vals.push(m);
                                if keep_paired {
                                    tmp_storages.push(old_ret_storages[i]);
                                }
                            }
                        }
                        let rets = new_arena.push_args(&tmp_vals);
                        let ret_storages = if keep_paired {
                            new_arena.push_storages(&tmp_storages)
                        } else {
                            new_arena.push_storages(old_ret_storages)
                        };
                        CallData {
                            target,
                            args,
                            arg_storages,
                            rets,
                            ret_storages,
                            sp_val: call.sp_val.map(map_val),
                            conv: call.conv,
                        }
                    });
                    match data {
                        Some(data) => Op::Call(new_arena.push_call(data)),
                        None if inst.width.is_void() => Op::Trap(crate::op::TrapKind::Illegal),
                        None => Op::Undef,
                    }
                }
                Op::Intrinsic(id) => match self.arena.intrinsic(id) {
                    Some(intr) => {
                        tmp_vals.clear();
                        tmp_vals.extend(self.arena.args(intr.args).iter().copied().map(map_val));
                        let args = new_arena.push_args(&tmp_vals);
                        let defs = new_arena.push_storages(self.arena.storages(intr.defs));
                        let uses = new_arena.push_storages(self.arena.storages(intr.uses));
                        let data = IntrinsicData {
                            name: intr.name.clone(),
                            args,
                            defs,
                            uses,
                            reads_mem: intr.reads_mem,
                            writes_mem: intr.writes_mem,
                            may_trap: intr.may_trap,
                        };
                        Op::Intrinsic(new_arena.push_intrinsic(data))
                    }
                    None if inst.width.is_void() => Op::Trap(crate::op::TrapKind::Illegal),
                    None => Op::Undef,
                },
                Op::Trap(k) => Op::Trap(k),
                Op::Jump(target) => Op::Jump(match target {
                    JumpTarget::Indirect(v) => JumpTarget::Indirect(map_val(v)),
                    other => other,
                }),
                Op::Branch(id) => match self.arena.branch(id).copied() {
                    Some(br) => {
                        let taken = match br.taken {
                            JumpTarget::Indirect(v) => JumpTarget::Indirect(map_val(v)),
                            other => other,
                        };
                        let fallthrough = match br.fallthrough {
                            JumpTarget::Indirect(v) => JumpTarget::Indirect(map_val(v)),
                            other => other,
                        };
                        Op::Branch(new_arena.push_branch(BranchData {
                            cond: map_val(br.cond),
                            taken,
                            fallthrough,
                        }))
                    }
                    None => Op::Trap(crate::op::TrapKind::Illegal),
                },
                Op::Switch(id) => match self.arena.switch(id).copied() {
                    Some(sw) => {
                        let cases = new_arena.push_switch_cases(self.arena.switch_cases(sw.cases));
                        Op::Switch(new_arena.push_switch(SwitchData {
                            target: map_val(sw.target),
                            cases,
                        }))
                    }
                    None => Op::Trap(crate::op::TrapKind::Illegal),
                },
                Op::Ret => Op::Ret,
            };
            new_arena.push(op, inst.width, origin);
        }

        for block in &mut self.blocks {
            for vid in &mut block.insts {
                *vid = map_val(*vid);
            }
        }
        let new_len = new_arena.len();
        self.arena = new_arena;
        (old_len.saturating_sub(new_len), map)
    }
}
