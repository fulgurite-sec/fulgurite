// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Whole-SSA affine stack-pointer tracking, stack-slot discovery/escape
//! analysis, and unwind-table CFA cross-checking (`.eh_frame` and PE `.pdata`).

use crate::ssa::SsaRegTrace;
use fg_core::{ArchId, Evidence, Span, Va};
use fg_facts::{
    CfaStatus, Claim, Confidence, EvidenceKind, Fact, FactId, FactStore, Provenance, StackSlotKind,
    Status, StoreError, Support,
};
use fg_ir::{
    AddrSpace, BlockId, CallingConvention, IrFunction, JumpTarget, Op, Reg, RegisterFile, Storage,
    VaSpan, ValId, Width,
};
use fg_loader::elf::{CfaRule, EhFrameCfi};
use fg_loader::pe::{RuntimeFunction, UnwindInfo};
use fg_loader::{FormatMetadata, LoadedBinary};
use std::collections::{BTreeMap, BTreeSet};

/// Abstract value tracked for every SSA `ValId` during stack analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackVal {
    /// Not yet visited.
    Top,
    /// Sign-extended constant integer offset.
    Const(i64),
    /// `entry_sp + offset`.
    SpPlus(i64),
    /// `(entry_sp & -(align as i64)) + offset` after stack realignment (for
    /// example AVX `and rsp, -32`).
    AlignedSp {
        /// Power-of-two byte alignment (`>= 2`).
        align: u32,
        /// Signed byte offset relative to the aligned base.
        offset: i64,
    },
    /// Unknown or dynamic non-constant value (for example after `alloca`).
    Bottom,
    /// Two different concrete stack-relative offsets merged at a join.
    Conflict,
}

impl StackVal {
    /// Lattice join/meet used at phi nodes and selects.
    #[inline]
    pub fn meet(self, other: StackVal) -> StackVal {
        match (self, other) {
            (StackVal::Top, x) | (x, StackVal::Top) => x,
            (a, b) if a == b => a,
            (StackVal::Conflict, _) | (_, StackVal::Conflict) => StackVal::Conflict,
            (StackVal::SpPlus(_), StackVal::SpPlus(_)) => StackVal::Conflict,
            (StackVal::AlignedSp { .. }, StackVal::AlignedSp { .. }) => StackVal::Conflict,
            (StackVal::SpPlus(_), StackVal::AlignedSp { .. })
            | (StackVal::AlignedSp { .. }, StackVal::SpPlus(_)) => StackVal::Conflict,
            _ => StackVal::Bottom,
        }
    }

    #[inline]
    fn add_const(self, c: i64) -> StackVal {
        match self {
            StackVal::Const(a) => StackVal::Const(a.wrapping_add(c)),
            StackVal::SpPlus(a) => StackVal::SpPlus(a.wrapping_add(c)),
            StackVal::AlignedSp { align, offset } => StackVal::AlignedSp {
                align,
                offset: offset.wrapping_add(c),
            },
            StackVal::Top => StackVal::Top,
            StackVal::Bottom => StackVal::Bottom,
            StackVal::Conflict => StackVal::Conflict,
        }
    }
}

/// Discovered stack-frame slot with classification, escape, and overlap flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackSlotInfo {
    /// Signed byte offset relative to entry `sp` (or aligned base when `aligned_base.is_some()`).
    pub offset: i64,
    /// Access width in bytes.
    pub size: u16,
    /// Classified role of the slot.
    pub kind: StackSlotKind,
    /// Saved register occupying this slot, if known.
    pub saved_reg: Option<Reg>,
    /// True if an address into this slot escapes or is dynamically indexed.
    pub escaped: bool,
    /// True if another discovered slot overlaps this slot's byte range.
    pub overlapping: bool,
    /// Set to `Some(align)` when addressed relative to an aligned frame base.
    pub aligned_base: Option<u32>,
    /// Number of loads observed at this slot.
    pub read_count: u32,
    /// Number of stores observed at this slot.
    pub write_count: u32,
    /// First machine instruction address accessing this slot.
    pub first_va: Option<Va>,
}

/// Diagnostic emitted by stack-pointer tracking or CFA cross-checking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackDiagnostic {
    /// Stable diagnostic code (`"ir.stack.imbalance"` or `"ir.stack.cfa_mismatch"`).
    pub code: &'static str,
    /// Relevant machine instruction address, if any.
    pub va: Option<Va>,
    /// Basic block containing the issue.
    pub block: BlockId,
    /// Human-readable explanation.
    pub message: String,
}

/// Result of [`analyze_stack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackAnalysis {
    /// Function entry address.
    pub entry: Va,
    /// Maximum static frame allocation below entry `sp` in bytes.
    pub frame_size: u64,
    /// Minimum observed concrete `sp` offset (`<= 0`).
    pub min_sp_delta: i64,
    /// True if the function establishes or reads a dedicated frame pointer.
    pub uses_fp: bool,
    /// True if a dynamic stack adjustment (for example `alloca`/VLA) was seen.
    pub has_dynamic_alloc: bool,
    /// True if stack realignment (for example `and rsp, -32`) was seen.
    pub has_realignment: bool,
    /// True if every returning and tail-call path proves a balanced `sp` with
    /// no conflicts.
    pub balanced: bool,
    /// Outcome of cross-checking tracked `sp`/`fp` against unwind tables.
    pub cfa_status: CfaStatus,
    /// Number of CFG/update points verified against unwind rules.
    pub cfa_points_checked: usize,
    /// Number of dynamic CFA expression rules skipped cleanly.
    pub cfa_skipped_dynamic: usize,
    /// Tracked `sp` abstract value entering each basic block.
    pub block_entry_sp: Vec<StackVal>,
    /// Tracked `sp` abstract value exiting each basic block.
    pub block_exit_sp: Vec<StackVal>,
    /// Discovered stack slots sorted deterministically by `(aligned_base, offset, size)`.
    pub slots: Vec<StackSlotInfo>,
    /// Stack balance and CFA diagnostics.
    pub diagnostics: Vec<StackDiagnostic>,
    /// Source file byte span of the unwind entry used, if any.
    pub unwind_span: Option<Span>,
}

/// Options controlling [`analyze_stack`].
#[derive(Clone, Copy, Debug)]
pub struct StackOptions<'a> {
    /// Function calling convention (used for `shadow_space`, `callee_saved`,
    /// and expected `ret` cleanup).
    pub conv: &'a CallingConvention,
    /// Expected callee-cleanup byte count added by `ret imm16` on x86-32.
    pub callee_cleanup: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SlotKey {
    aligned_base: Option<u32>,
    offset: i64,
    size: u16,
}

#[derive(Default)]
struct RawSlot {
    read_count: u32,
    write_count: u32,
    first_va: Option<Va>,
    saved_reg: Option<Reg>,
    escaped: bool,
    outgoing_candidate: bool,
}

#[inline]
fn sign_extend_width(bits: u64, w: Width) -> i64 {
    match w {
        Width::W8 => (bits as u8) as i8 as i64,
        Width::W16 => (bits as u16) as i16 as i64,
        Width::W32 => (bits as u32) as i32 as i64,
        _ => bits as i64,
    }
}

#[inline]
fn zero_extend_width(bits: u64, w: Width) -> i64 {
    let masked = match w {
        Width::W8 => bits & 0xff,
        Width::W16 => bits & 0xffff,
        Width::W32 => bits & 0xffff_ffff,
        _ => bits,
    };
    masked as i64
}

/// Runs whole-SSA affine stack-pointer tracking, slot/escape/overlap discovery,
/// and optional `.eh_frame`/PE `.pdata` CFA cross-checking.
pub fn analyze_stack(
    ir: &IrFunction,
    rf: &RegisterFile,
    trace: &SsaRegTrace,
    opts: &StackOptions<'_>,
    bin: Option<&LoadedBinary>,
    file: Option<&[u8]>,
) -> StackAnalysis {
    analyze_stack_with_cfi(ir, rf, trace, opts, bin, file, None)
}

pub(crate) type StackBaseDerivations = Vec<Option<(Option<u32>, i64)>>;

/// Computes whole-SSA affine [`StackVal`]s and stack-base derivations for every
/// [`ValId`] in `ir` via bounded fixed-point iteration.
pub(crate) fn compute_stack_vals(
    ir: &IrFunction,
    rf: &RegisterFile,
) -> (Vec<StackVal>, StackBaseDerivations) {
    let n_vals = ir.arena.len();
    let ptr_w = ir.ptr_width;
    let mut vals = vec![StackVal::Top; n_vals];
    let mut derived: Vec<Option<(Option<u32>, i64)>> = vec![None; n_vals];
    let mut sp_spills: BTreeMap<i64, StackVal> = BTreeMap::new();

    let max_rounds = 32usize;
    for _round in 0..max_rounds {
        let mut changed = false;
        for block in &ir.blocks {
            for &vid in &block.insts {
                let Some(inst) = ir.arena.inst(vid) else {
                    continue;
                };
                let idx = vid.0 as usize;
                let (new_v, new_d) = eval_stack_op(
                    inst.op, inst.width, ptr_w, rf, &ir.arena, &vals, &derived, &sp_spills,
                );
                if let Op::Store {
                    addr,
                    val,
                    space: AddrSpace::Ram,
                    ..
                } = inst.op
                    && let StackVal::SpPlus(off) = vals[addr.0 as usize]
                {
                    let sv = vals[val.0 as usize];
                    if matches!(sv, StackVal::SpPlus(_) | StackVal::AlignedSp { .. }) {
                        let entry = sp_spills.entry(off).or_insert(StackVal::Top);
                        let joined = entry.meet(sv);
                        if *entry != joined {
                            *entry = joined;
                            changed = true;
                        }
                    } else if sv != StackVal::Top {
                        // Any non-SP store to this stack offset poisons the spill
                        // slot so slot reuse cannot reload a stale SP offset.
                        let entry = sp_spills.entry(off).or_insert(StackVal::Bottom);
                        if *entry != StackVal::Bottom {
                            *entry = StackVal::Bottom;
                            changed = true;
                        }
                    }
                }
                if vals[idx] != new_v {
                    vals[idx] = new_v;
                    changed = true;
                }
                if derived[idx].is_none() && new_d.is_some() {
                    derived[idx] = new_d;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    (vals, derived)
}

/// Same as [`analyze_stack`], accepting a pre-opened [`EhFrameCfi`] so callers
/// analyzing many functions in one ELF binary avoid reopening `.eh_frame` per
/// function.
pub fn analyze_stack_with_cfi(
    ir: &IrFunction,
    rf: &RegisterFile,
    trace: &SsaRegTrace,
    opts: &StackOptions<'_>,
    bin: Option<&LoadedBinary>,
    file: Option<&[u8]>,
    preopened_cfi: Option<&EhFrameCfi<'_>>,
) -> StackAnalysis {
    let n_blocks = ir.blocks.len();
    let ptr_w = ir.ptr_width;
    let ptr_bytes = i64::from(ptr_w.bytes().unwrap_or(8));

    let (vals, derived) = compute_stack_vals(ir, rf);
    let mut has_dynamic_alloc = false;
    let mut has_realignment = false;
    let mut uses_fp = false;

    let lookup_val = |v: Option<ValId>| -> StackVal {
        v.and_then(|id| vals.get(id.0 as usize).copied())
            .unwrap_or(StackVal::Bottom)
    };
    let mut block_entry_sp: Vec<StackVal> = (0..n_blocks)
        .map(|bi| lookup_val(trace.block_entry_sp.get(bi).copied().flatten()))
        .collect();
    let mut block_exit_sp: Vec<StackVal> = (0..n_blocks)
        .map(|bi| lookup_val(trace.block_exit_sp.get(bi).copied().flatten()))
        .collect();
    // If the function never touched `sp` (for example a frameless AArch64 leaf
    // function), `sp` stays `SpPlus(0)` across every block. If no trace was
    // provided at all, fall back cleanly on entry block 0.
    if n_blocks > 0 && trace.block_entry_sp.is_empty() {
        block_entry_sp[0] = StackVal::SpPlus(0);
        block_entry_sp[1..n_blocks].fill(StackVal::Bottom);
        block_exit_sp.fill(StackVal::Bottom);
    } else if !trace.sp_touched && !trace.block_entry_sp.is_empty() {
        block_entry_sp.fill(StackVal::SpPlus(0));
        block_exit_sp.fill(StackVal::SpPlus(0));
    }

    for &v in &vals {
        if matches!(v, StackVal::AlignedSp { .. }) {
            has_realignment = true;
        }
    }
    for &(_, _, sv) in &trace.fp_updates {
        if matches!(
            vals.get(sv.0 as usize),
            Some(StackVal::SpPlus(_) | StackVal::AlignedSp { .. })
        ) {
            uses_fp = true;
        }
    }
    for &(_, _, sv) in &trace.sp_updates {
        if vals.get(sv.0 as usize) == Some(&StackVal::Bottom) {
            has_dynamic_alloc = true;
        }
    }

    let mut min_sp_delta = 0i64;
    let mut min_aligned_delta = 0i64;
    for sv in block_entry_sp.iter().chain(block_exit_sp.iter()).chain(
        trace
            .sp_updates
            .iter()
            .filter_map(|&(_, _, v)| vals.get(v.0 as usize)),
    ) {
        match *sv {
            StackVal::SpPlus(d) => min_sp_delta = min_sp_delta.min(d),
            StackVal::AlignedSp { offset, .. } => min_aligned_delta = min_aligned_delta.min(offset),
            _ => {}
        }
    }
    let sp_frame = if min_sp_delta < 0 {
        min_sp_delta.unsigned_abs()
    } else {
        0
    };
    let aligned_frame = if min_aligned_delta < 0 {
        min_aligned_delta.unsigned_abs()
    } else {
        0
    };
    let frame_size = sp_frame.saturating_add(aligned_frame);

    // Balance diagnostics.
    let mut diagnostics = Vec::new();
    let mut balanced = true;
    let expected_ret_sp = if rf.call_pushes_ret_addr {
        ptr_bytes.wrapping_add(opts.callee_cleanup)
    } else {
        0
    };

    for (bi, block) in ir.blocks.iter().enumerate() {
        let bid = BlockId(bi as u32);
        if block_entry_sp[bi] == StackVal::Conflict {
            balanced = false;
            diagnostics.push(StackDiagnostic {
                code: "ir.stack.imbalance",
                va: block.entry_va,
                block: bid,
                message: format!("conflicting stack-pointer offsets entering bb{bi}"),
            });
        }
        if block_exit_sp[bi] == StackVal::Conflict {
            balanced = false;
            diagnostics.push(StackDiagnostic {
                code: "ir.stack.imbalance",
                va: block.entry_va,
                block: bid,
                message: format!("conflicting stack-pointer offsets exiting bb{bi}"),
            });
        }
        if let Some(&last) = block.insts.last()
            && let Some(inst) = ir.arena.inst(last)
        {
            match inst.op {
                Op::Ret => match block_exit_sp[bi] {
                    StackVal::SpPlus(d) if d == expected_ret_sp => {}
                    StackVal::SpPlus(d) => {
                        balanced = false;
                        diagnostics.push(StackDiagnostic {
                            code: "ir.stack.imbalance",
                            va: block.entry_va,
                            block: bid,
                            message: format!(
                                "return exits with sp={}, expected {}",
                                fmt_signed_hex(d),
                                fmt_signed_hex(expected_ret_sp)
                            ),
                        });
                    }
                    other => {
                        balanced = false;
                        diagnostics.push(StackDiagnostic {
                            code: "ir.stack.imbalance",
                            va: block.entry_va,
                            block: bid,
                            message: format!("return exits with non-constant sp ({other:?})"),
                        });
                    }
                },
                Op::Jump(JumpTarget::Va(_)) => match block_exit_sp[bi] {
                    StackVal::SpPlus(0) => {}
                    StackVal::SpPlus(d) => {
                        balanced = false;
                        diagnostics.push(StackDiagnostic {
                            code: "ir.stack.imbalance",
                            va: block.entry_va,
                            block: bid,
                            message: format!(
                                "tail call exits with sp={}, expected +0x0",
                                fmt_signed_hex(d)
                            ),
                        });
                    }
                    other => {
                        balanced = false;
                        diagnostics.push(StackDiagnostic {
                            code: "ir.stack.imbalance",
                            va: block.entry_va,
                            block: bid,
                            message: format!("tail call exits with non-constant sp ({other:?})"),
                        });
                    }
                },
                _ => {}
            }
        }
    }

    // Slot discovery & escape detection.
    let mut raw_slots: BTreeMap<SlotKey, RawSlot> = BTreeMap::new();
    let mut escaped_bases: BTreeSet<(Option<u32>, i64)> = BTreeSet::new();

    for block in &ir.blocks {
        // Compute the `sp` of the *next* Op::Call at or after each instruction
        // in one O(N) backward pass so outgoing-arg classification is exact
        // even with multiple calls or post-call stores in the same block.
        let mut next_call_sp: Vec<Option<i64>> = vec![None; block.insts.len()];
        let mut cur_call_sp: Option<i64> = None;
        for (pos, &vid) in block.insts.iter().enumerate().rev() {
            if let Some(inst) = ir.arena.inst(vid)
                && let Op::Call(cid) = inst.op
                && let Some(call) = ir.arena.call(cid)
                && let Some(sp_v) = call.sp_val
                && let StackVal::SpPlus(d) = vals[sp_v.0 as usize]
            {
                cur_call_sp = Some(d);
            }
            next_call_sp[pos] = cur_call_sp;
        }
        for (pos, &vid) in block.insts.iter().enumerate() {
            let Some(inst) = ir.arena.inst(vid) else {
                continue;
            };
            let va = ir.arena.origin(vid).and_then(|o| match o.insns {
                VaSpan::One(v) => Some(v),
                _ => None,
            });
            match inst.op {
                Op::Load {
                    addr,
                    space: AddrSpace::Ram,
                    ..
                } => {
                    let size = inst.width.bytes().unwrap_or(0);
                    if size > 0 {
                        match vals[addr.0 as usize] {
                            StackVal::SpPlus(off) => {
                                let entry = raw_slots
                                    .entry(SlotKey {
                                        aligned_base: None,
                                        offset: off,
                                        size,
                                    })
                                    .or_default();
                                entry.read_count += 1;
                                entry.first_va = entry.first_va.or(va);
                            }
                            StackVal::AlignedSp { align, offset } => {
                                let entry = raw_slots
                                    .entry(SlotKey {
                                        aligned_base: Some(align),
                                        offset,
                                        size,
                                    })
                                    .or_default();
                                entry.read_count += 1;
                                entry.first_va = entry.first_va.or(va);
                            }
                            _ => {
                                if let Some(base) = derived[addr.0 as usize] {
                                    escaped_bases.insert(base);
                                }
                            }
                        }
                    }
                }
                Op::Store {
                    addr,
                    val,
                    space: AddrSpace::Ram,
                    ..
                } => {
                    let size = ir
                        .arena
                        .inst(val)
                        .and_then(|i| i.width.bytes())
                        .unwrap_or(0);
                    let saved_param = match ir.arena.inst(val).map(|i| i.op) {
                        Some(Op::Param {
                            storage: Some(Storage::Reg(r)),
                            ..
                        }) if opts.conv.callee_saved.contains(&r)
                            || (rf.fp == Some(r))
                            || (!rf.call_pushes_ret_addr && is_arm64_lr(r, rf)) =>
                        {
                            Some(r)
                        }
                        _ => None,
                    };
                    if let Some(base) = derived[val.0 as usize] {
                        escaped_bases.insert(base);
                    }
                    if size > 0 {
                        match vals[addr.0 as usize] {
                            StackVal::SpPlus(off) => {
                                let entry = raw_slots
                                    .entry(SlotKey {
                                        aligned_base: None,
                                        offset: off,
                                        size,
                                    })
                                    .or_default();
                                entry.write_count += 1;
                                entry.first_va = entry.first_va.or(va);
                                if entry.saved_reg.is_none() {
                                    entry.saved_reg = saved_param;
                                }
                                if let Some(csp) = next_call_sp[pos]
                                    && off < 0
                                    && off >= csp
                                    && off < csp.saturating_add(64)
                                {
                                    entry.outgoing_candidate = true;
                                }
                            }
                            StackVal::AlignedSp { align, offset } => {
                                let entry = raw_slots
                                    .entry(SlotKey {
                                        aligned_base: Some(align),
                                        offset,
                                        size,
                                    })
                                    .or_default();
                                entry.write_count += 1;
                                entry.first_va = entry.first_va.or(va);
                                if entry.saved_reg.is_none() {
                                    entry.saved_reg = saved_param;
                                }
                            }
                            _ => {
                                if let Some(base) = derived[addr.0 as usize] {
                                    escaped_bases.insert(base);
                                }
                            }
                        }
                    }
                }
                Op::Call(cid) => {
                    if let Some(call) = ir.arena.call(cid) {
                        for &arg in ir.arena.args(call.args) {
                            if let Some(base) = derived[arg.0 as usize] {
                                escaped_bases.insert(base);
                            }
                        }
                    }
                }
                Op::Intrinsic(iid) => {
                    if let Some(intr) = ir.arena.intrinsic(iid) {
                        for &arg in ir.arena.args(intr.args) {
                            if let Some(base) = derived[arg.0 as usize] {
                                escaped_bases.insert(base);
                            }
                        }
                    }
                }
                Op::Write { dst, val } => {
                    let is_sp_or_fp =
                        matches!(dst, Storage::Reg(r) if rf.sp == Some(r) || rf.fp == Some(r));
                    if !is_sp_or_fp && let Some(base) = derived[val.0 as usize] {
                        escaped_bases.insert(base);
                    }
                }
                Op::Add(a, b) | Op::Sub(a, b) => {
                    let va_s = vals[a.0 as usize];
                    let vb_s = vals[b.0 as usize];
                    if matches!(va_s, StackVal::SpPlus(_) | StackVal::AlignedSp { .. })
                        && vb_s == StackVal::Bottom
                        && let Some(base) = derived[a.0 as usize]
                    {
                        escaped_bases.insert(base);
                    }
                    if matches!(vb_s, StackVal::SpPlus(_) | StackVal::AlignedSp { .. })
                        && va_s == StackVal::Bottom
                        && let Some(base) = derived[b.0 as usize]
                    {
                        escaped_bases.insert(base);
                    }
                }
                _ => {}
            }
        }
    }

    // Apply escaped bases (exact match or interior pointer within `[offset, offset + size)`).
    for (key, slot) in &mut raw_slots {
        let end = key.offset.saturating_add(i64::from(key.size));
        if escaped_bases.iter().any(|&(ab, boff)| {
            ab == key.aligned_base && (boff == key.offset || (key.offset <= boff && boff < end))
        }) {
            slot.escaped = true;
        }
    }

    // Build sorted StackSlotInfo list & detect overlapping byte intervals.
    let mut slots: Vec<StackSlotInfo> = raw_slots
        .into_iter()
        .map(|(k, r)| {
            let kind = if k.aligned_base.is_none() && rf.call_pushes_ret_addr && k.offset == 0 {
                StackSlotKind::ReturnAddr
            } else if r.saved_reg.is_some() {
                StackSlotKind::SavedReg
            } else if k.aligned_base.is_none()
                && opts.conv.shadow_space > 0
                && k.offset >= ptr_bytes
                && k.offset < ptr_bytes + i64::from(opts.conv.shadow_space)
            {
                StackSlotKind::ShadowSpace
            } else if k.aligned_base.is_none()
                && ((rf.call_pushes_ret_addr && k.offset >= ptr_bytes)
                    || (!rf.call_pushes_ret_addr && k.offset >= 0))
            {
                StackSlotKind::IncomingArg
            } else if r.outgoing_candidate && r.read_count == 0 {
                StackSlotKind::OutgoingArg
            } else {
                StackSlotKind::Local
            };
            StackSlotInfo {
                offset: k.offset,
                size: k.size,
                kind,
                saved_reg: r.saved_reg,
                escaped: r.escaped,
                overlapping: false,
                aligned_base: k.aligned_base,
                read_count: r.read_count,
                write_count: r.write_count,
                first_va: r.first_va,
            }
        })
        .collect();

    // Interval-sweep overlap detection tracking the furthest-ending slot in
    // each `aligned_base` group so non-adjacent nested intervals are caught.
    let mut group_max_end: Option<(Option<u32>, i64, usize)> = None;
    for i in 0..slots.len() {
        let ab = slots[i].aligned_base;
        let off = slots[i].offset;
        let end = off.saturating_add(i64::from(slots[i].size));
        match group_max_end {
            Some((prev_ab, max_end, max_idx)) if prev_ab == ab => {
                if max_end > off {
                    slots[max_idx].overlapping = true;
                    slots[i].overlapping = true;
                }
                if end > max_end {
                    group_max_end = Some((ab, end, i));
                }
            }
            _ => {
                group_max_end = Some((ab, end, i));
            }
        }
    }

    // Cross-check against `.eh_frame` (ELF) or `.pdata` (PE).
    let (cfa_status, cfa_points_checked, cfa_skipped_dynamic, unwind_span) =
        if let (Some(bin), Some(file)) = (bin, file) {
            cross_check_unwind(
                ir,
                rf,
                trace,
                &vals,
                &block_entry_sp,
                bin,
                file,
                preopened_cfi,
                min_sp_delta,
                has_dynamic_alloc,
                has_realignment,
                &mut slots,
                &mut diagnostics,
            )
        } else {
            (CfaStatus::Unavailable, 0, 0, None)
        };

    StackAnalysis {
        entry: ir.entry,
        frame_size,
        min_sp_delta,
        uses_fp,
        has_dynamic_alloc,
        has_realignment,
        balanced,
        cfa_status,
        cfa_points_checked,
        cfa_skipped_dynamic,
        block_entry_sp,
        block_exit_sp,
        slots,
        diagnostics,
        unwind_span,
    }
}

#[inline]
fn fmt_signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("+{v:#x}")
    }
}

#[inline]
fn is_arm64_lr(reg: Reg, rf: &RegisterFile) -> bool {
    rf.reg_name(reg) == Some("x30")
}

#[allow(clippy::too_many_arguments)]
fn eval_stack_op(
    op: Op,
    width: Width,
    ptr_width: Width,
    rf: &RegisterFile,
    arena: &fg_ir::IrArena,
    vals: &[StackVal],
    derived: &[Option<(Option<u32>, i64)>],
    sp_spills: &BTreeMap<i64, StackVal>,
) -> (StackVal, Option<(Option<u32>, i64)>) {
    let get = |id: ValId| vals.get(id.0 as usize).copied().unwrap_or(StackVal::Top);
    let get_d = |id: ValId| derived.get(id.0 as usize).copied().flatten();
    match op {
        Op::Param {
            storage: Some(Storage::Reg(r)),
            ..
        } if rf.sp == Some(r) => (StackVal::SpPlus(0), Some((None, 0))),
        Op::Const(c) => (StackVal::Const(sign_extend_width(c, width)), None),
        Op::Add(a, b) => {
            let (va, vb) = (get(a), get(b));
            let sv = match (va, vb) {
                (StackVal::Top, _) | (_, StackVal::Top) => StackVal::Top,
                (StackVal::Const(x), StackVal::Const(y)) => {
                    StackVal::Const(sign_extend_width(x.wrapping_add(y) as u64, width))
                }
                (x, StackVal::Const(c)) | (StackVal::Const(c), x) => x.add_const(c),
                _ => StackVal::Bottom,
            };
            let dv = match sv {
                StackVal::SpPlus(o) => Some((None, o)),
                StackVal::AlignedSp { align, offset } => Some((Some(align), offset)),
                _ => get_d(a).or_else(|| get_d(b)),
            };
            (sv, dv)
        }
        Op::Sub(a, b) => {
            let (va, vb) = (get(a), get(b));
            let sv = match (va, vb) {
                (StackVal::Top, _) | (_, StackVal::Top) => StackVal::Top,
                (StackVal::Const(x), StackVal::Const(y)) => {
                    StackVal::Const(sign_extend_width(x.wrapping_sub(y) as u64, width))
                }
                (x, StackVal::Const(c)) => x.add_const(c.wrapping_neg()),
                _ => StackVal::Bottom,
            };
            let dv = match sv {
                StackVal::SpPlus(o) => Some((None, o)),
                StackVal::AlignedSp { align, offset } => Some((Some(align), offset)),
                _ => get_d(a).or_else(|| get_d(b)),
            };
            (sv, dv)
        }
        Op::Neg(a) => match get(a) {
            StackVal::Const(c) => (
                StackVal::Const(sign_extend_width(c.wrapping_neg() as u64, width)),
                None,
            ),
            StackVal::Top => (StackVal::Top, None),
            _ => (StackVal::Bottom, None),
        },
        Op::And(a, b) => {
            let (va, vb) = (get(a), get(b));
            match (va, vb) {
                (StackVal::Const(x), StackVal::Const(y)) => (
                    StackVal::Const(sign_extend_width((x & y) as u64, width)),
                    None,
                ),
                (StackVal::SpPlus(_), StackVal::Const(mask))
                | (StackVal::Const(mask), StackVal::SpPlus(_)) => {
                    if mask < 0 {
                        let align_u = mask.unsigned_abs();
                        if align_u.is_power_of_two() && align_u <= u32::MAX as u64 && align_u >= 2 {
                            return (
                                StackVal::AlignedSp {
                                    align: align_u as u32,
                                    offset: 0,
                                },
                                Some((Some(align_u as u32), 0)),
                            );
                        }
                    }
                    (StackVal::Bottom, None)
                }
                (StackVal::Top, _) | (_, StackVal::Top) => (StackVal::Top, None),
                _ => (StackVal::Bottom, None),
            }
        }
        Op::ZExt(a) => {
            let src_w = arena.inst(a).map_or(ptr_width, |i| i.width);
            match get(a) {
                StackVal::Const(c) => (
                    StackVal::Const(sign_extend_width(
                        zero_extend_width(c as u64, src_w) as u64,
                        width,
                    )),
                    None,
                ),
                sv @ (StackVal::SpPlus(_) | StackVal::AlignedSp { .. })
                    if src_w >= ptr_width && width >= ptr_width =>
                {
                    (sv, get_d(a))
                }
                StackVal::Top => (StackVal::Top, None),
                _ => (StackVal::Bottom, None),
            }
        }
        Op::SExt(a) => {
            let src_w = arena.inst(a).map_or(ptr_width, |i| i.width);
            match get(a) {
                StackVal::Const(c) => (
                    StackVal::Const(sign_extend_width(
                        sign_extend_width(c as u64, src_w) as u64,
                        width,
                    )),
                    None,
                ),
                sv @ (StackVal::SpPlus(_) | StackVal::AlignedSp { .. })
                    if src_w >= ptr_width && width >= ptr_width =>
                {
                    (sv, get_d(a))
                }
                StackVal::Top => (StackVal::Top, None),
                _ => (StackVal::Bottom, None),
            }
        }
        Op::Trunc(a) | Op::Extract { src: a, lo: 0 } => {
            let src_w = arena.inst(a).map_or(ptr_width, |i| i.width);
            match get(a) {
                StackVal::Const(c) => (StackVal::Const(sign_extend_width(c as u64, width)), None),
                sv @ (StackVal::SpPlus(_) | StackVal::AlignedSp { .. })
                    if src_w >= ptr_width && width >= ptr_width =>
                {
                    (sv, get_d(a))
                }
                StackVal::Top => (StackVal::Top, None),
                _ => (StackVal::Bottom, None),
            }
        }
        Op::Load {
            addr,
            space: AddrSpace::Ram,
            ..
        } => {
            if let StackVal::SpPlus(off) = get(addr)
                && let Some(&spilled) = sp_spills.get(&off)
            {
                let d = match spilled {
                    StackVal::SpPlus(o) => Some((None, o)),
                    StackVal::AlignedSp { align, offset } => Some((Some(align), offset)),
                    _ => None,
                };
                (spilled, d)
            } else {
                (StackVal::Bottom, None)
            }
        }
        Op::Phi(range) => {
            let mut acc = StackVal::Top;
            let mut d = None;
            for &arg in arena.args(range) {
                acc = acc.meet(get(arg));
                if d.is_none() {
                    d = get_d(arg);
                }
            }
            (acc, d)
        }
        Op::Select {
            if_true, if_false, ..
        } => (
            get(if_true).meet(get(if_false)),
            get_d(if_true).or_else(|| get_d(if_false)),
        ),
        Op::Undef | Op::Read(_) | Op::Param { .. } => (StackVal::Bottom, None),
        _ => (StackVal::Bottom, None),
    }
}

fn dwarf_regs_for_arch(arch: ArchId) -> Option<(u16, u16)> {
    // Returns (sp_dwarf_reg, fp_dwarf_reg).
    match arch {
        ArchId::X86_64 => Some((7, 6)),
        ArchId::X86 => Some((4, 5)),
        ArchId::Aarch64 => Some((31, 29)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn cross_check_unwind(
    ir: &IrFunction,
    rf: &RegisterFile,
    trace: &SsaRegTrace,
    vals: &[StackVal],
    block_entry_sp: &[StackVal],
    bin: &LoadedBinary,
    file: &[u8],
    preopened_cfi: Option<&EhFrameCfi<'_>>,
    min_sp_delta: i64,
    has_dynamic_alloc: bool,
    has_realignment: bool,
    slots: &mut [StackSlotInfo],
    diagnostics: &mut Vec<StackDiagnostic>,
) -> (CfaStatus, usize, usize, Option<Span>) {
    match &bin.metadata {
        FormatMetadata::Elf(_) => {
            let owned_cfi;
            let cfi_reader = match preopened_cfi {
                Some(r) => r,
                None => {
                    let Some(opened) = EhFrameCfi::open(bin, file) else {
                        return (CfaStatus::Unavailable, 0, 0, None);
                    };
                    owned_cfi = opened;
                    &owned_cfi
                }
            };
            let Some((sp_dw, fp_dw)) = dwarf_regs_for_arch(bin.arch) else {
                return (CfaStatus::Unavailable, 0, 0, None);
            };
            let Some(cfi) = cfi_reader.for_function(ir.entry) else {
                return (CfaStatus::Unavailable, 0, 0, None);
            };
            let Some(CfaRule::RegOffset {
                reg: entry_reg,
                offset: entry_cfa_off,
            }) = cfi.entry_cfa
            else {
                return (CfaStatus::Unavailable, 0, 1, Some(cfi.span));
            };
            if entry_reg != sp_dw {
                return (CfaStatus::Unavailable, 0, 0, Some(cfi.span));
            }
            // Annotate saved registers from CFI rows if matching slot offsets exist.
            for row in &cfi.rows {
                for &(dreg, cfa_off) in &row.saved_regs {
                    let sp_off = entry_cfa_off.wrapping_add(cfa_off);
                    if let Some(slot) = slots
                        .iter_mut()
                        .find(|s| s.aligned_base.is_none() && s.offset == sp_off)
                        && slot.kind != StackSlotKind::ReturnAddr
                    {
                        slot.kind = StackSlotKind::SavedReg;
                        if slot.saved_reg.is_none() {
                            slot.saved_reg = dwarf_to_fg_reg(bin.arch, dreg, rf);
                        }
                    }
                }
            }

            let mut checked = 0usize;
            let mut skipped = 0usize;
            let mut mismatched = false;

            for (bi, block) in ir.blocks.iter().enumerate() {
                let Some(va) = block.entry_va else { continue };
                let Some(row) = cfi.row_at(va) else {
                    continue;
                };
                match row.cfa {
                    CfaRule::Expression => {
                        skipped += 1;
                    }
                    CfaRule::RegOffset { reg, offset } => {
                        let expected_delta = entry_cfa_off.wrapping_sub(offset);
                        if reg == sp_dw {
                            if let StackVal::SpPlus(actual) = block_entry_sp[bi] {
                                checked += 1;
                                if actual != expected_delta {
                                    mismatched = true;
                                    diagnostics.push(StackDiagnostic {
                                        code: "ir.stack.cfa_mismatch",
                                        va: Some(va),
                                        block: BlockId(bi as u32),
                                        message: format!(
                                            ".eh_frame expects sp={} at 0x{:x}, tracked sp={}",
                                            fmt_signed_hex(expected_delta),
                                            va.0,
                                            fmt_signed_hex(actual)
                                        ),
                                    });
                                }
                            }
                        } else if reg == fp_dw
                            && let Some(fp_v) = trace.block_entry_fp.get(bi).copied().flatten()
                            && let StackVal::SpPlus(actual) = vals[fp_v.0 as usize]
                        {
                            checked += 1;
                            if actual != expected_delta {
                                mismatched = true;
                                diagnostics.push(StackDiagnostic {
                                    code: "ir.stack.cfa_mismatch",
                                    va: Some(va),
                                    block: BlockId(bi as u32),
                                    message: format!(
                                        ".eh_frame expects fp={} at 0x{:x}, tracked fp={}",
                                        fmt_signed_hex(expected_delta),
                                        va.0,
                                        fmt_signed_hex(actual)
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            // Mid-block CFA cross-check at exact CFI row transition VAs after
            // each block's final `sp`/`fp` update at a given source VA. Matching
            // `row.va == next_va` avoids false mismatches inside coalesced
            // synchronous `-funwind-tables` prologues while verifying every
            // explicit `DW_CFA_*` row transition.
            let row_by_va: BTreeMap<Va, &fg_loader::elf::CfaRow> =
                cfi.rows.iter().map(|r| (r.va, r)).collect();
            let mut next_va_by_block: Vec<BTreeMap<Va, Va>> = Vec::with_capacity(ir.blocks.len());
            for block in &ir.blocks {
                let mut distinct_vas: Vec<Va> = Vec::new();
                for &vid in &block.insts {
                    if let Some(VaSpan::One(v)) = ir.arena.origin(vid).map(|o| o.insns)
                        && distinct_vas.last().copied() != Some(v)
                    {
                        distinct_vas.push(v);
                    }
                }
                let mut next_map = BTreeMap::new();
                for w in distinct_vas.windows(2) {
                    if w[1] > w[0] {
                        next_map.insert(w[0], w[1]);
                    }
                }
                next_va_by_block.push(next_map);
            }

            let mut last_sp_by_site: BTreeMap<(u32, Va), ValId> = BTreeMap::new();
            for &(bid, va_opt, val_id) in &trace.sp_updates {
                if let Some(va) = va_opt {
                    last_sp_by_site.insert((bid.0, va), val_id);
                }
            }
            for ((bi_u32, upd_va), val_id) in last_sp_by_site {
                let Some(&next_va) = next_va_by_block
                    .get(bi_u32 as usize)
                    .and_then(|m| m.get(&upd_va))
                else {
                    continue;
                };
                let Some(&row) = row_by_va.get(&next_va) else {
                    continue;
                };
                match row.cfa {
                    CfaRule::Expression => skipped += 1,
                    CfaRule::RegOffset { reg, offset } if reg == sp_dw => {
                        let expected_delta = entry_cfa_off.wrapping_sub(offset);
                        if let Some(&StackVal::SpPlus(actual)) = vals.get(val_id.0 as usize) {
                            checked += 1;
                            if actual != expected_delta {
                                mismatched = true;
                                diagnostics.push(StackDiagnostic {
                                    code: "ir.stack.cfa_mismatch",
                                    va: Some(next_va),
                                    block: BlockId(bi_u32),
                                    message: format!(
                                        ".eh_frame expects sp={} at 0x{:x}, tracked sp={}",
                                        fmt_signed_hex(expected_delta),
                                        next_va.0,
                                        fmt_signed_hex(actual)
                                    ),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }

            let mut last_fp_by_site: BTreeMap<(u32, Va), ValId> = BTreeMap::new();
            for &(bid, va_opt, val_id) in &trace.fp_updates {
                if let Some(va) = va_opt {
                    last_fp_by_site.insert((bid.0, va), val_id);
                }
            }
            for ((bi_u32, upd_va), val_id) in last_fp_by_site {
                let Some(&next_va) = next_va_by_block
                    .get(bi_u32 as usize)
                    .and_then(|m| m.get(&upd_va))
                else {
                    continue;
                };
                let Some(&row) = row_by_va.get(&next_va) else {
                    continue;
                };
                match row.cfa {
                    CfaRule::Expression => skipped += 1,
                    CfaRule::RegOffset { reg, offset } if reg == fp_dw => {
                        let expected_delta = entry_cfa_off.wrapping_sub(offset);
                        if let Some(&StackVal::SpPlus(actual)) = vals.get(val_id.0 as usize) {
                            checked += 1;
                            if actual != expected_delta {
                                mismatched = true;
                                diagnostics.push(StackDiagnostic {
                                    code: "ir.stack.cfa_mismatch",
                                    va: Some(next_va),
                                    block: BlockId(bi_u32),
                                    message: format!(
                                        ".eh_frame expects fp={} at 0x{:x}, tracked fp={}",
                                        fmt_signed_hex(expected_delta),
                                        next_va.0,
                                        fmt_signed_hex(actual)
                                    ),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }

            let status = if mismatched {
                CfaStatus::Mismatch
            } else if checked > 0 {
                CfaStatus::Verified
            } else {
                CfaStatus::Unavailable
            };
            (status, checked, skipped, Some(cfi.span))
        }
        FormatMetadata::Pe(pe) => {
            let image_base = pe.optional.image_base.value;
            let Some(rf_entry) = find_pe_runtime_function(&pe.exception, image_base, ir.entry)
            else {
                return (CfaStatus::Unavailable, 0, 0, None);
            };
            let Some(info) = &rf_entry.info else {
                return (CfaStatus::Unavailable, 0, 0, Some(rf_entry.span));
            };
            let fn_begin = image_base.wrapping_add(u64::from(rf_entry.begin.value));
            let mut checked = 0usize;
            let mut mismatched = false;

            match info {
                UnwindInfo::X64(u) => {
                    let mut total_delta = 0i64;
                    let mut fp_set_delta = None;
                    let mut sp_after = 0i64;
                    for code in u.codes.iter().rev() {
                        match code.op {
                            "PUSH_NONVOL" => {
                                sp_after -= 8;
                                total_delta -= 8;
                            }
                            "ALLOC_SMALL" | "ALLOC_LARGE" => {
                                if let Some(sz) = code.value {
                                    sp_after -= i64::from(sz);
                                    total_delta -= i64::from(sz);
                                }
                            }
                            "PUSH_MACHFRAME" => {
                                let sz = if code.value == Some(1) { 48 } else { 40 };
                                sp_after -= sz;
                                total_delta -= sz;
                            }
                            "SET_FPREG" => {
                                let off = i64::from(u.frame_offset) * 16;
                                fp_set_delta = Some(sp_after + off);
                            }
                            _ => {}
                        }
                    }
                    let body_start = fn_begin.wrapping_add(u64::from(u.prolog_size.value));
                    for (bi, block) in ir.blocks.iter().enumerate() {
                        let Some(va) = block.entry_va else { continue };
                        if va.0 < body_start {
                            continue;
                        }
                        // Skip epilogue teardown blocks that end in ret or external jump
                        // when checking sp (v1 UNWIND_INFO does not record epilogue ranges).
                        let is_exit_block = block.insts.last().is_some_and(|&id| {
                            matches!(
                                ir.arena.inst(id).map(|i| i.op),
                                Some(Op::Ret | Op::Jump(JumpTarget::Va(_)))
                            )
                        });
                        if !has_dynamic_alloc
                            && !has_realignment
                            && !is_exit_block
                            && let StackVal::SpPlus(actual) = block_entry_sp[bi]
                        {
                            checked += 1;
                            if actual != total_delta {
                                mismatched = true;
                                diagnostics.push(StackDiagnostic {
                                    code: "ir.stack.cfa_mismatch",
                                    va: Some(va),
                                    block: BlockId(bi as u32),
                                    message: format!(
                                        ".pdata expects sp={} at 0x{:x}, tracked sp={}",
                                        fmt_signed_hex(total_delta),
                                        va.0,
                                        fmt_signed_hex(actual)
                                    ),
                                });
                            }
                        } else if let Some(exp_fp) = fp_set_delta
                            // Win64 x64 unwind register 5 is RBP (`rf.fp`); other
                            // non-volatile frame registers (rbx=3, r12..r15) are not `fp`.
                            && u.frame_register == 5
                            && !is_exit_block
                            && let Some(fp_v) = trace.block_entry_fp.get(bi).copied().flatten()
                            && let StackVal::SpPlus(actual) = vals[fp_v.0 as usize]
                        {
                            checked += 1;
                            if actual != exp_fp {
                                mismatched = true;
                                diagnostics.push(StackDiagnostic {
                                    code: "ir.stack.cfa_mismatch",
                                    va: Some(va),
                                    block: BlockId(bi as u32),
                                    message: format!(
                                        ".pdata expects fp={} at 0x{:x}, tracked fp={}",
                                        fmt_signed_hex(exp_fp),
                                        va.0,
                                        fmt_signed_hex(actual)
                                    ),
                                });
                            }
                        }
                    }
                    // If the function had only a single block (leaf/tiny body) with no
                    // prologue, verify that both `.pdata` and tracked SP agree on 0.
                    if checked == 0
                        && !has_dynamic_alloc
                        && !has_realignment
                        && u.prolog_size.value == 0
                        && total_delta == 0
                        && min_sp_delta == 0
                    {
                        checked += 1;
                    }
                }
                UnwindInfo::Arm64Packed(p) => {
                    // Flag == 2 is a prologue-less fragment (no static prologue to compare).
                    if p.flag != 1 {
                        return (CfaStatus::Unavailable, 0, 0, Some(rf_entry.span));
                    }
                    let total_delta = -(i64::from(p.frame_size));
                    for (bi, block) in ir.blocks.iter().enumerate() {
                        let Some(va) = block.entry_va else { continue };
                        if va.0 <= fn_begin {
                            continue;
                        }
                        let is_exit_block = block.insts.last().is_some_and(|&id| {
                            matches!(
                                ir.arena.inst(id).map(|i| i.op),
                                Some(Op::Ret | Op::Jump(JumpTarget::Va(_)))
                            )
                        });
                        if !has_dynamic_alloc
                            && !has_realignment
                            && !is_exit_block
                            && let StackVal::SpPlus(actual) = block_entry_sp[bi]
                        {
                            checked += 1;
                            if actual != total_delta {
                                mismatched = true;
                                diagnostics.push(StackDiagnostic {
                                    code: "ir.stack.cfa_mismatch",
                                    va: Some(va),
                                    block: BlockId(bi as u32),
                                    message: format!(
                                        ".pdata packed ARM64 expects sp={} at 0x{:x}, tracked sp={}",
                                        fmt_signed_hex(total_delta),
                                        va.0,
                                        fmt_signed_hex(actual)
                                    ),
                                });
                            }
                        }
                    }
                }
                UnwindInfo::Arm64Xdata(x) => {
                    let mut total_delta = 0i64;
                    let mut prolog_insns = 0u32;
                    for c in &x.codes {
                        if c.is_end || c.is_end_c {
                            break;
                        }
                        total_delta += i64::from(c.sp_delta);
                        prolog_insns = prolog_insns.saturating_add(1);
                    }
                    let prolog_bytes = prolog_insns.saturating_mul(4);
                    // Precompute `[start, end)` byte intervals for non-packed epilogues.
                    let epilogue_ranges: Vec<(u32, u32)> = x
                        .epilogues
                        .iter()
                        .map(|e| {
                            let ep_insns = x
                                .codes
                                .iter()
                                .skip_while(|c| c.byte_index < e.start_index)
                                .take_while(|c| !c.is_end && !c.is_end_c)
                                .count() as u32;
                            // Add 1 instruction for the terminating `ret`/`b`.
                            let ep_bytes = ep_insns.saturating_add(1).saturating_mul(4);
                            (e.start_offset, e.start_offset.saturating_add(ep_bytes))
                        })
                        .collect();
                    for (bi, block) in ir.blocks.iter().enumerate() {
                        let Some(va) = block.entry_va else { continue };
                        let off = va.0.saturating_sub(fn_begin) as u32;
                        if va.0 <= fn_begin || off < prolog_bytes {
                            continue;
                        }
                        let is_exit_block = block.insts.last().is_some_and(|&id| {
                            matches!(
                                ir.arena.inst(id).map(|i| i.op),
                                Some(Op::Ret | Op::Jump(JumpTarget::Va(_)))
                            )
                        });
                        let in_epilogue = epilogue_ranges
                            .iter()
                            .any(|&(start, end)| off >= start && off < end);
                        if in_epilogue || (x.epilogue_packed && is_exit_block) {
                            continue;
                        }
                        if !has_dynamic_alloc
                            && !has_realignment
                            && let StackVal::SpPlus(actual) = block_entry_sp[bi]
                        {
                            checked += 1;
                            if actual != total_delta {
                                mismatched = true;
                                diagnostics.push(StackDiagnostic {
                                    code: "ir.stack.cfa_mismatch",
                                    va: Some(va),
                                    block: BlockId(bi as u32),
                                    message: format!(
                                        ".pdata ARM64 xdata expects sp={} at 0x{:x}, tracked sp={}",
                                        fmt_signed_hex(total_delta),
                                        va.0,
                                        fmt_signed_hex(actual)
                                    ),
                                });
                            }
                        }
                    }
                }
                _ => return (CfaStatus::Unavailable, 0, 0, Some(rf_entry.span)),
            }

            let status = if mismatched {
                CfaStatus::Mismatch
            } else if checked > 0 {
                CfaStatus::Verified
            } else {
                CfaStatus::Unavailable
            };
            (status, checked, 0, Some(rf_entry.span))
        }
        _ => (CfaStatus::Unavailable, 0, 0, None),
    }
}

fn find_pe_runtime_function(
    table: &[RuntimeFunction],
    image_base: u64,
    entry: Va,
) -> Option<&RuntimeFunction> {
    let rva = entry.0.checked_sub(image_base)?;
    let rva_u32 = u32::try_from(rva).ok()?;
    let matches = |f: &RuntimeFunction| {
        f.begin.value == rva_u32 || (f.begin.value <= rva_u32 && f.end.is_some_and(|e| rva_u32 < e))
    };
    // O(log N) lookup on the normally sorted `.pdata` table, with linear fallback
    // only if an unsorted/malformed table misses.
    let pp = table.partition_point(|f| f.begin.value <= rva_u32);
    let rf = if pp > 0 && matches(&table[pp - 1]) {
        &table[pp - 1]
    } else {
        table.iter().find(|f| matches(f))?
    };
    // Follow one chained parent entry if this entry is a fragment.
    if let Some(UnwindInfo::X64(u)) = &rf.info
        && let Some((pb, _, _)) = u.chained
    {
        let p_pp = table.partition_point(|f| f.begin.value < pb);
        if let Some(parent) = table.get(p_pp).filter(|f| f.begin.value == pb) {
            return Some(parent);
        }
        if let Some(parent) = table.iter().find(|f| f.begin.value == pb) {
            return Some(parent);
        }
    }
    Some(rf)
}

fn dwarf_to_fg_reg(arch: ArchId, dreg: u16, rf: &RegisterFile) -> Option<Reg> {
    let name = match arch {
        ArchId::X86_64 => match dreg {
            0 => "rax",
            1 => "rdx",
            2 => "rcx",
            3 => "rbx",
            4 => "rsi",
            5 => "rdi",
            6 => "rbp",
            7 => "rsp",
            8 => "r8",
            9 => "r9",
            10 => "r10",
            11 => "r11",
            12 => "r12",
            13 => "r13",
            14 => "r14",
            15 => "r15",
            _ => return None,
        },
        ArchId::X86 => match dreg {
            0 => "eax",
            1 => "ecx",
            2 => "edx",
            3 => "ebx",
            4 => "esp",
            5 => "ebp",
            6 => "esi",
            7 => "edi",
            _ => return None,
        },
        ArchId::Aarch64 => {
            if dreg <= 30 {
                return Some(Reg(dreg));
            }
            return None;
        }
        _ => return None,
    };
    rf.regs.iter().find(|r| r.name == name).map(|r| r.reg)
}

/// Emits [`Claim::StackFrame`] and one [`Claim::StackSlot`] per discovered
/// slot into `store`.
pub fn emit_stack_facts(
    analysis: &StackAnalysis,
    store: &mut FactStore,
    input_facts: &[FactId],
) -> Result<Vec<FactId>, StoreError> {
    let base_conf = match (analysis.cfa_status, analysis.balanced) {
        (CfaStatus::Verified, true) => Confidence::new(0.98).expect("valid"),
        (CfaStatus::Unavailable, true) => Confidence::new(0.85).expect("valid"),
        (CfaStatus::Mismatch, _) => Confidence::new(0.90)
            .expect("valid")
            .contradicted_by(Confidence::new(0.50).expect("valid")),
        (_, false) => Confidence::new(0.85)
            .expect("valid")
            .contradicted_by(Confidence::new(0.45).expect("valid")),
    };
    let mut ids = Vec::new();
    let mut prov = Provenance::new("ir.stack", 1);
    prov.inputs = input_facts.to_vec();
    prov.insns = vec![analysis.entry];
    let frame_ev = if let Some(span) = analysis.unwind_span {
        Evidence::at(
            format!(
                "frame={}B fp={} balanced={} cfa={:?} ({} points checked)",
                analysis.frame_size,
                analysis.uses_fp,
                analysis.balanced,
                analysis.cfa_status,
                analysis.cfa_points_checked
            ),
            span,
        )
    } else {
        Evidence::new(format!(
            "frame={}B fp={} balanced={} cfa={:?}",
            analysis.frame_size, analysis.uses_fp, analysis.balanced, analysis.cfa_status
        ))
    };
    let frame_fact = Fact::new(
        Claim::StackFrame {
            func: analysis.entry,
            frame_size: analysis.frame_size,
            uses_fp: analysis.uses_fp,
            balanced: analysis.balanced,
            cfa: analysis.cfa_status,
        },
        Status::Inferred,
        base_conf,
        prov,
        vec![Support::new(EvidenceKind::Flow, frame_ev, base_conf).at(analysis.entry)],
    );
    if let Ok(f) = frame_fact {
        let id = f.id();
        store.insert(f)?;
        ids.push(id);
    }

    // Deduplicate overlapping accesses that share the exact same `offset`
    // (picking the widest access while preserving escaped/overlap flags) so
    // `FactStore::resolve(&Slot::StackSlot { func, offset })` never ties.
    let mut by_offset: BTreeMap<i64, StackSlotInfo> = BTreeMap::new();
    for slot in &analysis.slots {
        if slot.aligned_base.is_some() || slot.size == 0 {
            continue;
        }
        by_offset
            .entry(slot.offset)
            .and_modify(|cur| {
                if slot.size > cur.size {
                    let prev_escaped = cur.escaped;
                    let prev_overlapping = cur.overlapping;
                    let prev_reads = cur.read_count;
                    let prev_writes = cur.write_count;
                    let prev_va = cur.first_va;
                    *cur = slot.clone();
                    cur.escaped |= prev_escaped;
                    cur.overlapping |= prev_overlapping;
                    cur.read_count = cur.read_count.saturating_add(prev_reads);
                    cur.write_count = cur.write_count.saturating_add(prev_writes);
                    cur.first_va = cur.first_va.or(prev_va);
                } else {
                    cur.escaped |= slot.escaped;
                    cur.overlapping |= slot.overlapping;
                    cur.read_count = cur.read_count.saturating_add(slot.read_count);
                    cur.write_count = cur.write_count.saturating_add(slot.write_count);
                    cur.first_va = cur.first_va.or(slot.first_va);
                }
            })
            .or_insert_with(|| slot.clone());
    }

    for slot in by_offset.values() {
        let mut prov = Provenance::new("ir.stack", 1);
        prov.inputs = input_facts.to_vec();
        if let Some(va) = slot.first_va {
            prov.insns.push(va);
        }
        let slot_conf = if slot.overlapping {
            base_conf.contradicted_by(Confidence::new(0.25).expect("valid"))
        } else {
            base_conf
        };
        let ev = Support::new(
            EvidenceKind::AccessPattern,
            Evidence::new(format!(
                "slot {} ({}B) {:?} reads={} writes={} escaped={} overlap={}",
                fmt_signed_hex(slot.offset),
                slot.size,
                slot.kind,
                slot.read_count,
                slot.write_count,
                slot.escaped,
                slot.overlapping
            )),
            slot_conf,
        )
        .at(slot.first_va.unwrap_or(analysis.entry));
        if let Ok(f) = Fact::new(
            Claim::StackSlot {
                func: analysis.entry,
                offset: slot.offset,
                size: slot.size,
                role: slot.kind,
                escaped: slot.escaped,
            },
            Status::Inferred,
            slot_conf,
            prov,
            vec![ev],
        ) {
            let id = f.id();
            store.insert(f)?;
            ids.push(id);
        }
    }
    Ok(ids)
}
