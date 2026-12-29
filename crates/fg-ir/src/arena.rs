// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Struct-of-Arrays (SoA) arena for instructions and provenance metadata.
//!
//! Instruction records (`insts`) and provenance records (`origins`) live in
//! lockstep parallel vectors indexed by [`ValId`]. Hot analysis passes traverse
//! `insts` without touching `origins`, preserving cache density.

use crate::op::{
    ArgRange, BlockId, BranchData, BranchId, CallData, CallId, ConstId, IntrinsicData, IntrinsicId,
    Op, StorageRange, VaSpan, ValId,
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
}

impl IrArena {
    /// Creates an empty arena.
    pub fn new() -> IrArena {
        IrArena::default()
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
        match span {
            VaSpan::None => Vec::new(),
            VaSpan::One(va) => vec![va],
            VaSpan::Pool { start, len } => {
                let s = start as usize;
                let e = s + usize::from(len);
                self.va_pool.get(s..e).unwrap_or(&[]).to_vec()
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
}
