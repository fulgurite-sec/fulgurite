// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Medium-level IR (MIR) lowering and simplification passes:
//! - [`promote_stack_slots`] (`mir.stack_promote`): promotes non-escaping,
//!   non-overlapping, ABI-safe stack frame slots into SSA values (or
//!   `Storage::StackSlot` accesses in non-SSA MIR).
//! - [`fold_flags_and_slices`] (`mir.flag_fold`): synthesizes structured
//!   integer and NaN-exact IEEE-754 comparison predicates across x86 and
//!   AArch64, folds ARM64 `AddWithCarry` patterns, unwraps sub-register /
//!   XMM / V-register bit-slice round-trips, and simplifies affine offsets.
//! - [`run_dce`] (`mir.dce`): backward liveness dead-code elimination
//!   preserving stores, calls, traps, non-promoted loads, and side-effecting
//!   intrinsics.
//! - [`lower_non_ssa_mir`]: non-SSA MIR lowering (`--tier mir --no-ssa`).

use crate::stack::{StackAnalysis, StackVal, compute_stack_vals};
use fg_core::Va;
use fg_facts::{CfaStatus, StackSlotKind};
use fg_ir::{
    AddrSpace, ArgRange, ExplainEntry, ExplainLog, FormatOptions, FpCmpKind, Inst, IrArena,
    IrFunction, JumpTarget, LirFunction, Op, Origin, PassId, PassIdx, RegisterFile, StackSlotId,
    StackSlotInfo as MirStackSlotInfo, Storage, Tier, VaSpan, ValId, Width, format_inst,
};
use std::collections::{BTreeMap, BTreeSet};

const NONE_VAL: ValId = ValId(u32::MAX);

/// Summary metrics returned by [`promote_stack_slots`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StackPromoteStats {
    /// Number of stack slots promoted into MIR SSA variables.
    pub slots_promoted: usize,
    /// Number of `Op::Load` instructions replaced.
    pub loads_promoted: usize,
    /// Number of `Op::Store` instructions replaced.
    pub stores_promoted: usize,
    /// Number of unused x86 return-address pop loads dropped at balanced `ret`.
    pub ret_loads_dropped: usize,
    /// True if the function IR was modified.
    pub changed: bool,
}

/// Summary metrics returned by [`fold_flags_and_slices`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlagFoldStats {
    /// Number of comparison/flag expressions folded into structured predicates.
    pub flags_folded: usize,
    /// Number of sub-register / XMM / V-register slice round-trips folded.
    pub slices_folded: usize,
    /// Number of exact arithmetic/bitwise identities folded.
    pub arith_folded: usize,
    /// True if the function IR was modified.
    pub changed: bool,
}

/// Summary metrics returned by [`run_dce`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DceStats {
    /// Number of dead instructions removed from basic blocks.
    pub insts_removed: usize,
    /// Number of dead arena entries stripped by compaction.
    pub arena_compacted: usize,
    /// True if the function IR was modified.
    pub changed: bool,
}

/// Summary metrics returned by [`lower_non_ssa_mir`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NonSsaMirStats {
    /// Number of stack slots registered as `Storage::StackSlot`.
    pub slots_promoted: usize,
    /// Number of stack loads rewritten to `Op::Read(Storage::StackSlot)`.
    pub loads_promoted: usize,
    /// Number of stack stores rewritten to `Op::Write(Storage::StackSlot)`.
    pub stores_promoted: usize,
    /// Number of unused return-address pop loads dropped.
    pub ret_loads_dropped: usize,
    /// Number of dead flags pruned locally.
    pub dead_flags_pruned: usize,
    /// Number of local predicate/slice folds applied.
    pub local_folds: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SlotAddrKey {
    aligned_base: Option<u32>,
    offset: i64,
}

#[derive(Clone, Copy, Debug)]
struct CandidateSlot {
    key: SlotAddrKey,
    offset: i64,
    width: Width,
    kind: StackSlotKind,
}

#[inline]
/// Formats the canonical MIR stack-slot name for `(aligned_base, offset)`.
pub fn fmt_slot_name(aligned_base: Option<u32>, offset: i64) -> String {
    let sign_hex = if offset < 0 {
        format!("-0x{:x}", offset.unsigned_abs())
    } else {
        format!("+0x{offset:x}")
    };
    match aligned_base {
        Some(align) => format!("stack_a{align}_{sign_hex}"),
        None => format!("stack_{sign_hex}"),
    }
}

#[inline]
fn stack_val_key(sv: StackVal) -> Option<SlotAddrKey> {
    match sv {
        StackVal::SpPlus(offset) => Some(SlotAddrKey {
            aligned_base: None,
            offset,
        }),
        StackVal::AlignedSp { align, offset } => Some(SlotAddrKey {
            aligned_base: Some(align),
            offset,
        }),
        _ => None,
    }
}

#[inline]
fn is_go_conv_name(conv: Option<&str>) -> bool {
    matches!(conv, Some("go-abi0" | "go-abi-internal"))
}

fn resolve_alias(alias: &mut [ValId], mut cur: ValId) -> ValId {
    if (cur.0 as usize) >= alias.len() {
        return cur;
    }
    let mut root = cur;
    while (root.0 as usize) < alias.len() && alias[root.0 as usize] != root {
        root = alias[root.0 as usize];
    }
    while (cur.0 as usize) < alias.len() && alias[cur.0 as usize] != root {
        let next = alias[cur.0 as usize];
        alias[cur.0 as usize] = root;
        cur = next;
    }
    root
}

fn merge_vas(arena: &mut IrArena, a: VaSpan, b: VaSpan) -> VaSpan {
    let sa = arena.va_slice(&a);
    let sb = arena.va_slice(&b);
    if sb.is_empty() {
        return a;
    }
    if sa.is_empty() {
        return b;
    }
    if sa.len() == 1 && sb.len() == 1 && sa[0] == sb[0] {
        return a;
    }
    let mut merged: Vec<Va> = Vec::with_capacity(sa.len() + sb.len());
    merged.extend_from_slice(sa);
    merged.extend_from_slice(sb);
    merged.sort_unstable();
    merged.dedup();
    if merged.len() > u16::MAX as usize {
        merged.truncate(u16::MAX as usize);
    }
    arena.intern_vas(&merged)
}

fn origin_vas_vec(arena: &IrArena, vid: ValId) -> Vec<Va> {
    arena
        .origin(vid)
        .map(|o| arena.origin_vas(o.insns))
        .unwrap_or_default()
}

// ============================================================================
// 1. mir.stack_promote (SSA stack-slot promotion)
// ============================================================================

/// Promotes non-escaping, non-overlapping, ABI-safe stack frame slots in an SSA
/// [`IrFunction`] directly into SSA values and `Op::Phi` nodes, registering
/// promoted slots in `ir.stack_slots` and dropping unused x86 return-address
/// pop loads when the stack is proven balanced.
pub fn promote_stack_slots(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    stack: &StackAnalysis,
    log: &mut ExplainLog,
) -> StackPromoteStats {
    let mut stats = StackPromoteStats::default();
    if !ir.is_ssa || ir.blocks.is_empty() {
        return stats;
    }

    let (vals, _derived) = compute_stack_vals(ir, rf);

    // 1. Drop unused x86 return-address pop loads (`[entry_sp + 0]`) when stack is balanced.
    if rf.call_pushes_ret_addr && stack.balanced {
        let mut use_counts = vec![0u32; ir.arena.len()];
        for block in &ir.blocks {
            for &vid in &block.insts {
                if let Some(inst) = ir.arena.inst(vid) {
                    inst.op.for_each_use(&ir.arena, |u| {
                        if let Some(c) = use_counts.get_mut(u.0 as usize) {
                            *c = c.saturating_add(1);
                        }
                    });
                }
            }
        }
        let fmt_opts = FormatOptions::default();
        for bi in 0..ir.blocks.len() {
            let bid = ir.blocks[bi].id;
            let mut drop_any = false;
            for &vid in &ir.blocks[bi].insts {
                if use_counts.get(vid.0 as usize).copied().unwrap_or(0) == 0
                    && let Some(inst) = ir.arena.inst(vid)
                    && let Op::Load {
                        addr,
                        space: AddrSpace::Ram,
                        ..
                    } = inst.op
                    && vals.get(addr.0 as usize) == Some(&StackVal::SpPlus(0))
                {
                    drop_any = true;
                    stats.ret_loads_dropped += 1;
                    stats.changed = true;
                    log.record(|| ExplainEntry {
                        pass: PassId::MIR_STACK_PROMOTE,
                        block: Some(bid),
                        insns: origin_vas_vec(&ir.arena, vid),
                        before: format_inst(vid, &ir.arena, rf, &fmt_opts),
                        after: "<removed>".into(),
                        reason: "removed unused return-address pop load at balanced ret".into(),
                    });
                }
            }
            if drop_any {
                ir.blocks[bi].insts.retain(|&vid| {
                    !(use_counts.get(vid.0 as usize).copied().unwrap_or(0) == 0
                        && ir.arena.inst(vid).is_some_and(|inst| {
                            matches!(
                                inst.op,
                                Op::Load {
                                    addr,
                                    space: AddrSpace::Ram,
                                    ..
                                } if vals.get(addr.0 as usize) == Some(&StackVal::SpPlus(0))
                            )
                        }))
                });
            }
        }
    }

    // 2. Global frame safety gates for stack-slot promotion.
    if stack.has_dynamic_alloc
        || stack.cfa_status == CfaStatus::Mismatch
        || stack.block_entry_sp.contains(&StackVal::Conflict)
        || stack.block_exit_sp.contains(&StackVal::Conflict)
    {
        return stats;
    }

    // Scan function-wide control/call properties and locate entry sp param.
    let mut has_calls_or_mem_intrinsics = false;
    let mut has_tail_call = false;
    let mut sp_param: Option<ValId> = None;
    for (bi, block) in ir.blocks.iter().enumerate() {
        for &vid in &block.insts {
            let Some(inst) = ir.arena.inst(vid) else {
                continue;
            };
            match inst.op {
                Op::Call(_) => has_calls_or_mem_intrinsics = true,
                Op::Intrinsic(iid) => {
                    if ir
                        .arena
                        .intrinsic(iid)
                        .is_none_or(|d| d.reads_mem || d.writes_mem)
                    {
                        has_calls_or_mem_intrinsics = true;
                    }
                }
                Op::Jump(JumpTarget::Va(_) | JumpTarget::Indirect(_)) => {
                    has_tail_call = true;
                }
                Op::Param {
                    storage: Some(Storage::Reg(r)),
                    ..
                } if bi == 0 && rf.sp == Some(r) && sp_param.is_none() => {
                    sp_param = Some(vid);
                }
                _ => {}
            }
        }
    }

    // 3. Build initial candidate list from StackAnalysis::slots.
    let mut candidates: Vec<CandidateSlot> = Vec::new();
    for slot in &stack.slots {
        if slot.escaped || slot.overlapping {
            continue;
        }
        let Some(bits) = slot.size.checked_mul(8) else {
            continue;
        };
        let Some(width) = Width::new(bits) else {
            continue;
        };
        if !matches!(
            width,
            Width::W8 | Width::W16 | Width::W32 | Width::W64 | Width::W128
        ) {
            continue;
        }
        let eligible = match slot.kind {
            StackSlotKind::Local | StackSlotKind::SavedReg => {
                if has_calls_or_mem_intrinsics {
                    slot.write_count > 0 && slot.read_count > 0
                } else {
                    slot.read_count > 0 || slot.write_count > 0
                }
            }
            StackSlotKind::ShadowSpace | StackSlotKind::IncomingArg => {
                !has_tail_call
                    && slot.aligned_base.is_none()
                    && slot.read_count > 0
                    && sp_param.is_some()
            }
            StackSlotKind::ReturnAddr | StackSlotKind::OutgoingArg => false,
        };
        if !eligible {
            continue;
        }
        candidates.push(CandidateSlot {
            key: SlotAddrKey {
                aligned_base: slot.aligned_base,
                offset: slot.offset,
            },
            offset: slot.offset,
            width,
            kind: slot.kind,
        });
    }
    if candidates.is_empty() {
        return stats;
    }

    // Map key -> candidate index and verify every matching Load/Store has consistent
    // address space, endianness, and width.
    let mut key_to_cand: BTreeMap<SlotAddrKey, usize> = BTreeMap::new();
    for (ci, c) in candidates.iter().enumerate() {
        key_to_cand.insert(c.key, ci);
    }
    let mut rejected = vec![false; candidates.len()];
    for block in &ir.blocks {
        for &vid in &block.insts {
            let Some(inst) = ir.arena.inst(vid) else {
                continue;
            };
            match inst.op {
                Op::Load {
                    addr,
                    space,
                    endian,
                } => {
                    if let Some(sv) = vals.get(addr.0 as usize).copied()
                        && let Some(k) = stack_val_key(sv)
                        && let Some(&ci) = key_to_cand.get(&k)
                        && (space != AddrSpace::Ram
                            || endian != ir.endian
                            || inst.width != candidates[ci].width)
                    {
                        rejected[ci] = true;
                    }
                }
                Op::Store {
                    addr,
                    val,
                    space,
                    endian,
                } => {
                    if let Some(sv) = vals.get(addr.0 as usize).copied()
                        && let Some(k) = stack_val_key(sv)
                        && let Some(&ci) = key_to_cand.get(&k)
                    {
                        let vw = ir.arena.inst(val).map_or(Width::VOID, |i| i.width);
                        if space != AddrSpace::Ram
                            || endian != ir.endian
                            || vw != candidates[ci].width
                        {
                            rejected[ci] = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 4. Outgoing-arg and Go stack-return liveness guard when calls/mem-intrinsics exist.
    if has_calls_or_mem_intrinsics {
        reject_call_unsafe_slots(ir, &vals, &candidates, &key_to_cand, &mut rejected);
    }

    let promoted: Vec<CandidateSlot> = candidates
        .into_iter()
        .enumerate()
        .filter_map(|(i, c)| (!rejected[i]).then_some(c))
        .collect();
    if promoted.is_empty() {
        return stats;
    }

    let mut key_to_var: BTreeMap<SlotAddrKey, usize> = BTreeMap::new();
    let mut slot_ids: Vec<StackSlotId> = Vec::with_capacity(promoted.len());
    for (i, c) in promoted.iter().enumerate() {
        key_to_var.insert(c.key, i);
        let id = StackSlotId(u32::try_from(ir.stack_slots.len()).expect("stack slot overflow"));
        ir.stack_slots.push(MirStackSlotInfo {
            id,
            offset: c.offset,
            width: c.width,
            name: fmt_slot_name(c.key.aligned_base, c.offset),
        });
        slot_ids.push(id);
    }
    stats.slots_promoted = promoted.len();
    stats.changed = true;

    // 5. Mini Braun et al. SSA promotion over promoted stack slots.
    let num_blocks = ir.blocks.len();
    let num_vars = promoted.len();
    let pass_idx = ir.arena.intern_pass(PassId::MIR_STACK_PROMOTE);
    let fmt_opts = FormatOptions::default();

    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); num_blocks];
    for (bi, block) in ir.blocks.iter().enumerate() {
        if let Some(&last) = block.insts.last()
            && let Some(inst) = ir.arena.inst(last)
        {
            inst.op.for_each_target_block(&ir.arena, |t| {
                let ti = t.0 as usize;
                if ti < num_blocks && !succs[bi].contains(&ti) {
                    succs[bi].push(ti);
                }
            });
        }
    }
    let mut unfilled_preds: Vec<usize> = ir.blocks.iter().map(|b| b.preds.len()).collect();
    let sealed: Vec<bool> = (0..num_blocks)
        .map(|bi| bi == 0 || ir.blocks[bi].preds.is_empty())
        .collect();

    let init_arena_len = ir.arena.len();
    let orig_insts: Vec<Vec<ValId>> = ir.blocks.iter().map(|b| b.insts.clone()).collect();

    let mut promoter = SlotPromoter {
        ir,
        rf,
        promoted: &promoted,
        slot_ids: &slot_ids,
        sp_param,
        pass_idx,
        current_def: vec![vec![NONE_VAL; num_vars]; num_blocks],
        sealed,
        incomplete_phis: vec![Vec::new(); num_blocks],
        entry_inits: vec![None; num_vars],
        entry_init_insts: Vec::new(),
        alias: (0..init_arena_len).map(|i| ValId(i as u32)).collect(),
        dead: vec![false; init_arena_len],
        phi_users: BTreeMap::new(),
        block_phis: vec![Vec::new(); num_blocks],
        all_phis: Vec::new(),
        phi_block: BTreeMap::new(),
    };

    let mut drop_inst: Vec<bool> = vec![false; init_arena_len];
    for (bb, insts) in orig_insts.iter().enumerate() {
        let bid = promoter.ir.blocks[bb].id;
        for &vid in insts {
            let Some(inst) = promoter.ir.arena.inst(vid).copied() else {
                continue;
            };
            match inst.op {
                Op::Store {
                    addr,
                    val,
                    space: AddrSpace::Ram,
                    ..
                } => {
                    if let Some(sv) = vals.get(addr.0 as usize).copied()
                        && let Some(k) = stack_val_key(sv)
                        && let Some(&var) = key_to_var.get(&k)
                    {
                        let rv = promoter.resolve(val);
                        promoter.write_variable(var, bb, rv);
                        if (vid.0 as usize) < drop_inst.len() {
                            drop_inst[vid.0 as usize] = true;
                        }
                        stats.stores_promoted += 1;
                        let slot_name = &promoter.ir.stack_slots[slot_ids[var].0 as usize].name;
                        log.record(|| ExplainEntry {
                            pass: PassId::MIR_STACK_PROMOTE,
                            block: Some(bid),
                            insns: origin_vas_vec(&promoter.ir.arena, vid),
                            before: format_inst(vid, &promoter.ir.arena, rf, &fmt_opts),
                            after: format!("{slot_name} = v{}", rv.0),
                            reason: format!("promoted stack store to SSA slot {slot_name}"),
                        });
                    }
                }
                Op::Load {
                    addr,
                    space: AddrSpace::Ram,
                    ..
                } => {
                    if let Some(sv) = vals.get(addr.0 as usize).copied()
                        && let Some(k) = stack_val_key(sv)
                        && let Some(&var) = key_to_var.get(&k)
                    {
                        let cur = promoter.read_variable(var, bb);
                        promoter.ensure_meta(vid);
                        promoter.alias[vid.0 as usize] = cur;
                        promoter.dead[vid.0 as usize] = true;
                        if (vid.0 as usize) < drop_inst.len() {
                            drop_inst[vid.0 as usize] = true;
                        }
                        stats.loads_promoted += 1;
                        let slot_name = &promoter.ir.stack_slots[slot_ids[var].0 as usize].name;
                        log.record(|| ExplainEntry {
                            pass: PassId::MIR_STACK_PROMOTE,
                            block: Some(bid),
                            insns: origin_vas_vec(&promoter.ir.arena, vid),
                            before: format_inst(vid, &promoter.ir.arena, rf, &fmt_opts),
                            after: format!("v{} ({slot_name})", cur.0),
                            reason: format!("promoted stack load from SSA slot {slot_name}"),
                        });
                    }
                }
                _ => {}
            }
        }
        for &s in &succs[bb] {
            unfilled_preds[s] = unfilled_preds[s].saturating_sub(1);
            if unfilled_preds[s] == 0 && !promoter.sealed[s] {
                promoter.seal_block(s);
            }
        }
    }

    for bb in 0..num_blocks {
        if !promoter.sealed[bb] {
            promoter.seal_block(bb);
        }
    }

    promoter.remove_redundant_phis();

    // Rewrite every surviving instruction's operands through the alias table.
    let mut alias = std::mem::take(&mut promoter.alias);
    let dead = std::mem::take(&mut promoter.dead);
    let block_phis = std::mem::take(&mut promoter.block_phis);
    let entry_init_insts = std::mem::take(&mut promoter.entry_init_insts);
    drop(promoter);

    // Assemble final block instruction lists.
    for bb in 0..num_blocks {
        let mut out = Vec::with_capacity(ir.blocks[bb].insts.len() + block_phis[bb].len());
        let old_insts = std::mem::take(&mut ir.blocks[bb].insts);
        let mut pos = 0usize;

        // Keep existing block-head Phis first (for bb > 0), then new slot Phis.
        while pos < old_insts.len()
            && matches!(
                ir.arena.inst(old_insts[pos]).map(|i| i.op),
                Some(Op::Phi(_))
            )
        {
            out.push(old_insts[pos]);
            pos += 1;
        }
        for &p in &block_phis[bb] {
            if !dead.get(p.0 as usize).copied().unwrap_or(false) {
                out.push(p);
            }
        }

        // In bb0, keep leading Param / entry Read instructions before lazy entry inits
        // so `verify_ssa`'s entry-Read rule holds.
        if bb == 0 && !entry_init_insts.is_empty() {
            while pos < old_insts.len()
                && matches!(
                    ir.arena.inst(old_insts[pos]).map(|i| i.op),
                    Some(Op::Param { .. } | Op::Read(_))
                )
            {
                out.push(old_insts[pos]);
                pos += 1;
            }
            out.extend_from_slice(&entry_init_insts);
        }

        for &vid in &old_insts[pos..] {
            if !drop_inst.get(vid.0 as usize).copied().unwrap_or(false) {
                out.push(vid);
            }
        }
        ir.blocks[bb].insts = out;
    }

    // Remap all uses across every surviving instruction.
    for bi in 0..num_blocks {
        let len = ir.blocks[bi].insts.len();
        for i in 0..len {
            let vid = ir.blocks[bi].insts[i];
            let Some(mut op) = ir.arena.inst(vid).map(|inst| inst.op) else {
                continue;
            };
            op.remap_uses(&mut ir.arena, |u| resolve_alias(&mut alias, u));
            if let Some(m) = ir.arena.inst_mut(vid) {
                m.op = op;
            }
        }
    }

    stats
}

/// Rejects `Local`/`SavedReg` candidates whose stores reach an `Op::Call` (or
/// memory-reading `Intrinsic`) without being live-out for a subsequent `Load`
/// (outgoing stack arguments), or whose loads after a Go call could read a
/// callee stack-return slot.
fn reject_call_unsafe_slots(
    ir: &IrFunction,
    vals: &[StackVal],
    candidates: &[CandidateSlot],
    key_to_cand: &BTreeMap<SlotAddrKey, usize>,
    rejected: &mut [bool],
) {
    let n_blocks = ir.blocks.len();
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n_blocks];
    for (bi, block) in ir.blocks.iter().enumerate() {
        if let Some(&last) = block.insts.last()
            && let Some(inst) = ir.arena.inst(last)
        {
            inst.op.for_each_target_block(&ir.arena, |t| {
                let ti = t.0 as usize;
                if ti < n_blocks && !succs[bi].contains(&ti) {
                    succs[bi].push(ti);
                }
            });
        }
    }

    for (ci, cand) in candidates.iter().enumerate() {
        if rejected[ci] || !matches!(cand.kind, StackSlotKind::Local | StackSlotKind::SavedReg) {
            continue;
        }
        // Compute backward liveness (`live_in`/`live_out`: a Load of `ci` is
        // reachable before any Store to `ci`) and forward store-reaching
        // (`stored_in`/`stored_out`: a Store to `ci` reaches this point).
        let mut live_in = vec![false; n_blocks];
        let mut live_out = vec![false; n_blocks];
        let mut stored_in = vec![false; n_blocks];
        let mut stored_out = vec![false; n_blocks];

        let mut changed = true;
        while changed {
            changed = false;
            for bi in (0..n_blocks).rev() {
                let out = succs[bi].iter().any(|&s| live_in[s]);
                let mut cur = out;
                for &vid in ir.blocks[bi].insts.iter().rev() {
                    let Some(inst) = ir.arena.inst(vid) else {
                        continue;
                    };
                    match inst.op {
                        Op::Store {
                            addr,
                            space: AddrSpace::Ram,
                            ..
                        } if vals
                            .get(addr.0 as usize)
                            .copied()
                            .and_then(stack_val_key)
                            .and_then(|k| key_to_cand.get(&k).copied())
                            == Some(ci) =>
                        {
                            cur = false;
                        }
                        Op::Load {
                            addr,
                            space: AddrSpace::Ram,
                            ..
                        } if vals
                            .get(addr.0 as usize)
                            .copied()
                            .and_then(stack_val_key)
                            .and_then(|k| key_to_cand.get(&k).copied())
                            == Some(ci) =>
                        {
                            cur = true;
                        }
                        _ => {}
                    }
                }
                if live_out[bi] != out || live_in[bi] != cur {
                    live_out[bi] = out;
                    live_in[bi] = cur;
                    changed = true;
                }
            }
        }

        changed = true;
        while changed {
            changed = false;
            for bi in 0..n_blocks {
                let inp = ir.blocks[bi].preds.iter().any(|p| stored_out[p.0 as usize]);
                let mut cur = inp;
                for &vid in &ir.blocks[bi].insts {
                    let Some(inst) = ir.arena.inst(vid) else {
                        continue;
                    };
                    if let Op::Store {
                        addr,
                        space: AddrSpace::Ram,
                        ..
                    } = inst.op
                        && vals
                            .get(addr.0 as usize)
                            .copied()
                            .and_then(stack_val_key)
                            .and_then(|k| key_to_cand.get(&k).copied())
                            == Some(ci)
                    {
                        cur = true;
                    }
                }
                if stored_in[bi] != inp || stored_out[bi] != cur {
                    stored_in[bi] = inp;
                    stored_out[bi] = cur;
                    changed = true;
                }
            }
        }

        // Check every Call / memory-reading Intrinsic against `(stored_before, live_after)`.
        'blocks: for bi in 0..n_blocks {
            let n = ir.blocks[bi].insts.len();
            let mut live_after = vec![false; n];
            let mut cur_live = live_out[bi];
            for pos in (0..n).rev() {
                live_after[pos] = cur_live;
                let Some(inst) = ir.arena.inst(ir.blocks[bi].insts[pos]) else {
                    continue;
                };
                match inst.op {
                    Op::Store {
                        addr,
                        space: AddrSpace::Ram,
                        ..
                    } if vals
                        .get(addr.0 as usize)
                        .copied()
                        .and_then(stack_val_key)
                        .and_then(|k| key_to_cand.get(&k).copied())
                        == Some(ci) =>
                    {
                        cur_live = false;
                    }
                    Op::Load {
                        addr,
                        space: AddrSpace::Ram,
                        ..
                    } if vals
                        .get(addr.0 as usize)
                        .copied()
                        .and_then(stack_val_key)
                        .and_then(|k| key_to_cand.get(&k).copied())
                        == Some(ci) =>
                    {
                        cur_live = true;
                    }
                    _ => {}
                }
            }

            let mut cur_stored = stored_in[bi];
            for (pos, &vid) in ir.blocks[bi].insts.iter().enumerate() {
                let Some(inst) = ir.arena.inst(vid) else {
                    continue;
                };
                match inst.op {
                    Op::Store {
                        addr,
                        space: AddrSpace::Ram,
                        ..
                    } if vals
                        .get(addr.0 as usize)
                        .copied()
                        .and_then(stack_val_key)
                        .and_then(|k| key_to_cand.get(&k).copied())
                        == Some(ci) =>
                    {
                        cur_stored = true;
                    }
                    Op::Call(cid) => {
                        if cur_stored && !live_after[pos] {
                            rejected[ci] = true;
                            break 'blocks;
                        }
                        if let Some(call) = ir.arena.call(cid)
                            && is_go_conv_name(call.conv)
                            && live_after[pos]
                            && cand.key.aligned_base.is_none()
                        {
                            let call_sp_ok = call
                                .sp_val
                                .and_then(|sv| vals.get(sv.0 as usize).copied())
                                .is_some_and(|sv| match sv {
                                    StackVal::SpPlus(csp) => cand.offset < csp,
                                    _ => false,
                                });
                            if !call_sp_ok {
                                rejected[ci] = true;
                                break 'blocks;
                            }
                        }
                    }
                    Op::Intrinsic(iid) => {
                        if let Some(intr) = ir.arena.intrinsic(iid)
                            && ((intr.reads_mem && cur_stored && !live_after[pos])
                                || (intr.writes_mem && live_after[pos]))
                        {
                            rejected[ci] = true;
                            break 'blocks;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

enum SlotReadFrame {
    Read {
        bb: usize,
    },
    FinishSingle {
        bb: usize,
    },
    FinishPhi {
        bb: usize,
        phi: ValId,
        preds: Vec<usize>,
        next_pred: usize,
        vals: Vec<ValId>,
        write_back: bool,
    },
}

struct SlotPromoter<'a> {
    ir: &'a mut IrFunction,
    rf: &'a RegisterFile,
    promoted: &'a [CandidateSlot],
    slot_ids: &'a [StackSlotId],
    sp_param: Option<ValId>,
    pass_idx: PassIdx,
    current_def: Vec<Vec<ValId>>,
    sealed: Vec<bool>,
    incomplete_phis: Vec<Vec<(usize, ValId)>>,
    entry_inits: Vec<Option<ValId>>,
    entry_init_insts: Vec<ValId>,
    alias: Vec<ValId>,
    dead: Vec<bool>,
    phi_users: BTreeMap<ValId, Vec<ValId>>,
    block_phis: Vec<Vec<ValId>>,
    all_phis: Vec<ValId>,
    phi_block: BTreeMap<ValId, u32>,
}

impl<'a> SlotPromoter<'a> {
    fn ensure_meta(&mut self, id: ValId) {
        let need = id.0 as usize + 1;
        if self.alias.len() < need {
            let old = self.alias.len();
            self.alias.resize(need, NONE_VAL);
            for (i, slot) in self.alias.iter_mut().enumerate().take(need).skip(old) {
                *slot = ValId(i as u32);
            }
            self.dead.resize(need, false);
        }
    }

    fn resolve(&mut self, v: ValId) -> ValId {
        if v == NONE_VAL {
            return v;
        }
        self.ensure_meta(v);
        resolve_alias(&mut self.alias, v)
    }

    fn mir_origin(&self, bb: usize) -> Origin {
        Origin {
            insns: self.ir.blocks[bb]
                .entry_va
                .map_or(VaSpan::None, VaSpan::One),
            pass: self.pass_idx,
            rewrite_of: None,
        }
    }

    fn push_entry_init(&mut self, op: Op, width: Width) -> ValId {
        let id = self.ir.arena.push(
            op,
            width,
            Origin {
                insns: VaSpan::None,
                pass: self.pass_idx,
                rewrite_of: None,
            },
        );
        self.ensure_meta(id);
        self.entry_init_insts.push(id);
        id
    }

    fn get_or_create_entry_init(&mut self, var: usize) -> ValId {
        if let Some(existing) = self.entry_inits[var] {
            return self.resolve(existing);
        }
        let cand = self.promoted[var];
        let val = match cand.kind {
            StackSlotKind::IncomingArg | StackSlotKind::ShadowSpace => {
                if let Some(sp_v) = self.sp_param {
                    let addr = if cand.offset == 0 {
                        sp_v
                    } else {
                        let c =
                            self.push_entry_init(Op::Const(cand.offset as u64), self.ir.ptr_width);
                        self.push_entry_init(Op::Add(sp_v, c), self.ir.ptr_width)
                    };
                    self.push_entry_init(
                        Op::Load {
                            addr,
                            space: AddrSpace::Ram,
                            endian: self.ir.endian,
                        },
                        cand.width,
                    )
                } else {
                    self.push_entry_init(Op::Undef, cand.width)
                }
            }
            _ => self.push_entry_init(Op::Undef, cand.width),
        };
        let _ = (self.rf, self.slot_ids);
        self.entry_inits[var] = Some(val);
        val
    }

    fn push_phi_placeholder(&mut self, bb: usize, width: Width) -> ValId {
        let orig = self.mir_origin(bb);
        let id = self.ir.arena.push(Op::Phi(ArgRange::EMPTY), width, orig);
        self.ensure_meta(id);
        self.phi_block.insert(id, bb as u32);
        self.block_phis[bb].push(id);
        self.all_phis.push(id);
        id
    }

    fn write_variable(&mut self, var: usize, bb: usize, val: ValId) {
        let r = self.resolve(val);
        self.current_def[bb][var] = r;
    }

    fn read_variable(&mut self, var: usize, bb: usize) -> ValId {
        let cur = self.current_def[bb][var];
        if cur != NONE_VAL {
            return self.resolve(cur);
        }
        self.drive_read(var, SlotReadFrame::Read { bb })
    }

    fn drive_read(&mut self, var: usize, init: SlotReadFrame) -> ValId {
        let mut stack = vec![init];
        let mut last_val = NONE_VAL;
        let width = self.promoted[var].width;
        while let Some(frame) = stack.pop() {
            match frame {
                SlotReadFrame::Read { bb } => {
                    let cur = self.current_def[bb][var];
                    if cur != NONE_VAL {
                        last_val = self.resolve(cur);
                        continue;
                    }
                    if bb == 0 || (self.sealed[bb] && self.ir.blocks[bb].preds.is_empty()) {
                        let p = self.get_or_create_entry_init(var);
                        if bb != 0 {
                            self.write_variable(var, 0, p);
                        }
                        self.write_variable(var, bb, p);
                        last_val = self.resolve(p);
                    } else if !self.sealed[bb] {
                        let phi = self.push_phi_placeholder(bb, width);
                        self.incomplete_phis[bb].push((var, phi));
                        self.write_variable(var, bb, phi);
                        last_val = self.resolve(phi);
                    } else if self.ir.blocks[bb].preds.len() == 1 {
                        let pred = self.ir.blocks[bb].preds[0].0 as usize;
                        stack.push(SlotReadFrame::FinishSingle { bb });
                        stack.push(SlotReadFrame::Read { bb: pred });
                    } else {
                        let phi = self.push_phi_placeholder(bb, width);
                        self.write_variable(var, bb, phi);
                        let preds: Vec<usize> = self.ir.blocks[bb]
                            .preds
                            .iter()
                            .map(|p| p.0 as usize)
                            .collect();
                        let vals = Vec::with_capacity(preds.len());
                        stack.push(SlotReadFrame::FinishPhi {
                            bb,
                            phi,
                            preds,
                            next_pred: 0,
                            vals,
                            write_back: true,
                        });
                    }
                }
                SlotReadFrame::FinishSingle { bb } => {
                    let rv = self.resolve(last_val);
                    self.write_variable(var, bb, rv);
                    last_val = rv;
                }
                SlotReadFrame::FinishPhi {
                    bb,
                    phi,
                    preds,
                    mut next_pred,
                    mut vals,
                    write_back,
                } => {
                    if next_pred > 0 {
                        vals.push(self.resolve(last_val));
                    }
                    if next_pred < preds.len() {
                        let p = preds[next_pred];
                        next_pred += 1;
                        stack.push(SlotReadFrame::FinishPhi {
                            bb,
                            phi,
                            preds,
                            next_pred,
                            vals,
                            write_back,
                        });
                        stack.push(SlotReadFrame::Read { bb: p });
                    } else if vals.len() > u16::MAX as usize {
                        let undef = self.push_entry_init(Op::Undef, width);
                        self.alias[phi.0 as usize] = undef;
                        self.dead[phi.0 as usize] = true;
                        if write_back {
                            self.write_variable(var, bb, undef);
                        }
                        last_val = undef;
                    } else {
                        let range = self.ir.arena.push_args(&vals);
                        if let Some(inst) = self.ir.arena.inst_mut(phi) {
                            inst.op = Op::Phi(range);
                        }
                        for &v in &vals {
                            let rv = self.resolve(v);
                            if rv != phi {
                                let users = self.phi_users.entry(rv).or_default();
                                if !users.contains(&phi) {
                                    users.push(phi);
                                }
                            }
                        }
                        let res = self.try_remove_trivial_phi(phi);
                        if write_back {
                            self.write_variable(var, bb, res);
                        }
                        last_val = self.resolve(res);
                    }
                }
            }
        }
        self.resolve(last_val)
    }

    fn seal_block(&mut self, bb: usize) {
        let pending = std::mem::take(&mut self.incomplete_phis[bb]);
        for (var, phi) in pending {
            if !self.dead[phi.0 as usize] {
                let preds: Vec<usize> = self.ir.blocks[bb]
                    .preds
                    .iter()
                    .map(|p| p.0 as usize)
                    .collect();
                let vals = Vec::with_capacity(preds.len());
                self.drive_read(
                    var,
                    SlotReadFrame::FinishPhi {
                        bb,
                        phi,
                        preds,
                        next_pred: 0,
                        vals,
                        write_back: false,
                    },
                );
            }
        }
        self.sealed[bb] = true;
    }

    fn try_remove_trivial_phi(&mut self, root_phi: ValId) -> ValId {
        let mut worklist = vec![root_phi];
        while let Some(phi) = worklist.pop() {
            if self.dead[phi.0 as usize] {
                continue;
            }
            let Some((range, phi_width)) = self.ir.arena.inst(phi).and_then(|inst| match inst.op {
                Op::Phi(range) => Some((range, inst.width)),
                _ => None,
            }) else {
                continue;
            };
            let mut same: Option<ValId> = None;
            let mut trivial = true;
            for i in 0..usize::from(range.len) {
                let Some(&a) = self.ir.arena.args(range).get(i) else {
                    break;
                };
                let ra = self.resolve(a);
                if ra == phi || same == Some(ra) {
                    continue;
                }
                if same.is_some() {
                    trivial = false;
                    break;
                }
                same = Some(ra);
            }
            if !trivial {
                continue;
            }
            let replacement = match same {
                Some(s) => s,
                None => self.push_entry_init(Op::Undef, phi_width),
            };
            let replacement = self.resolve(replacement);
            if replacement == phi {
                continue;
            }
            self.alias[phi.0 as usize] = replacement;
            self.dead[phi.0 as usize] = true;
            if let Some(users) = self.phi_users.remove(&phi) {
                for u in users {
                    if u == phi || self.dead[u.0 as usize] {
                        continue;
                    }
                    let slot = self.phi_users.entry(replacement).or_default();
                    if !slot.contains(&u) {
                        slot.push(u);
                    }
                    worklist.push(u);
                }
            }
        }
        self.resolve(root_phi)
    }

    fn remove_redundant_phis(&mut self) {
        loop {
            let live_phis: Vec<ValId> = self
                .all_phis
                .iter()
                .copied()
                .filter(|&p| !self.dead[p.0 as usize])
                .collect();
            if live_phis.is_empty() {
                break;
            }
            let before = live_phis.len();
            let mut worklist = vec![live_phis];
            while let Some(cur) = worklist.pop() {
                if cur.is_empty() {
                    continue;
                }
                for scc in self.tarjan_sccs(&cur) {
                    if let Some(inner) = self.process_scc(&scc) {
                        worklist.push(inner);
                    }
                }
            }
            let after = self
                .all_phis
                .iter()
                .filter(|&&p| !self.dead[p.0 as usize])
                .count();
            if after == before {
                break;
            }
        }
    }

    fn tarjan_sccs(&mut self, subset: &[ValId]) -> Vec<Vec<ValId>> {
        let mut node_idx: BTreeMap<ValId, usize> = BTreeMap::new();
        for (i, &p) in subset.iter().enumerate() {
            node_idx.insert(p, i);
        }
        let n = subset.len();
        let mut index = 0usize;
        let mut indices = vec![usize::MAX; n];
        let mut lowlink = vec![0usize; n];
        let mut on_stack = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        let mut out: Vec<Vec<ValId>> = Vec::new();

        let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, &p) in subset.iter().enumerate() {
            let Some(Op::Phi(range)) = self.ir.arena.inst(p).map(|inst| inst.op) else {
                continue;
            };
            for k in 0..usize::from(range.len) {
                let Some(&a) = self.ir.arena.args(range).get(k) else {
                    break;
                };
                let ra = self.resolve(a);
                if let Some(&j) = node_idx.get(&ra)
                    && j != i
                {
                    edges[i].push(j);
                }
            }
        }

        enum Frame {
            Enter(usize),
            Next(usize, usize),
        }
        let mut frames = Vec::new();
        for start in 0..n {
            if indices[start] != usize::MAX {
                continue;
            }
            frames.push(Frame::Enter(start));
            while let Some(frame) = frames.pop() {
                match frame {
                    Frame::Enter(v) => {
                        indices[v] = index;
                        lowlink[v] = index;
                        index += 1;
                        stack.push(v);
                        on_stack[v] = true;
                        frames.push(Frame::Next(v, 0));
                    }
                    Frame::Next(v, ei) => {
                        if ei < edges[v].len() {
                            let w = edges[v][ei];
                            frames.push(Frame::Next(v, ei + 1));
                            if indices[w] == usize::MAX {
                                frames.push(Frame::Enter(w));
                            } else if on_stack[w] {
                                lowlink[v] = lowlink[v].min(indices[w]);
                            }
                        } else {
                            if let Some(Frame::Next(parent, _)) = frames.last() {
                                lowlink[*parent] = lowlink[*parent].min(lowlink[v]);
                            }
                            if lowlink[v] == indices[v] {
                                let mut scc = Vec::new();
                                while let Some(w) = stack.pop() {
                                    on_stack[w] = false;
                                    scc.push(subset[w]);
                                    if w == v {
                                        break;
                                    }
                                }
                                out.push(scc);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    fn process_scc(&mut self, scc: &[ValId]) -> Option<Vec<ValId>> {
        let scc_set: BTreeSet<ValId> = scc
            .iter()
            .copied()
            .filter(|&p| !self.dead[p.0 as usize])
            .collect();
        if scc_set.is_empty() {
            return None;
        }
        let mut outer: BTreeSet<ValId> = BTreeSet::new();
        let mut inner: Vec<ValId> = Vec::new();
        for &p in &scc_set {
            let Some(Op::Phi(range)) = self.ir.arena.inst(p).map(|inst| inst.op) else {
                continue;
            };
            let mut is_inner = true;
            for k in 0..usize::from(range.len) {
                let Some(&a) = self.ir.arena.args(range).get(k) else {
                    break;
                };
                let ra = self.resolve(a);
                if !scc_set.contains(&ra) {
                    outer.insert(ra);
                    is_inner = false;
                }
            }
            if is_inner {
                inner.push(p);
            }
        }
        if outer.len() == 1 {
            let repl = self.resolve(*outer.iter().next().expect("1 outer"));
            let repl_w = self.ir.arena.inst(repl).map(|i| i.width);
            for &p in &scc_set {
                if self.ir.arena.inst(p).map(|i| i.width) != repl_w {
                    return None;
                }
            }
            for &p in &scc_set {
                self.alias[p.0 as usize] = repl;
                self.dead[p.0 as usize] = true;
            }
            None
        } else if outer.is_empty() {
            let mut undef_by_width: BTreeMap<Width, ValId> = BTreeMap::new();
            for &p in &scc_set {
                let w = self.ir.arena.inst(p).map_or(Width::W64, |i| i.width);
                let u = *undef_by_width
                    .entry(w)
                    .or_insert_with(|| self.push_entry_init(Op::Undef, w));
                self.alias[p.0 as usize] = u;
                self.dead[p.0 as usize] = true;
            }
            None
        } else if inner.len() < scc_set.len() && !inner.is_empty() {
            Some(inner)
        } else {
            None
        }
    }
}

// ============================================================================
// 2. mir.flag_fold (predicates, bit-slice round-trips, exact identities)
// ============================================================================

#[inline]
fn const_u128(arena: &IrArena, id: ValId) -> Option<(u128, Width)> {
    let inst = arena.inst(id)?;
    match inst.op {
        Op::Const(c) => Some((u128::from(c) & inst.width.mask_u128(), inst.width)),
        Op::Const128(cid) => {
            let c = arena.const128(cid)?;
            Some((c & inst.width.mask_u128(), inst.width))
        }
        _ => None,
    }
}

#[inline]
fn is_const_val(arena: &IrArena, id: ValId, expected: u128) -> bool {
    const_u128(arena, id).is_some_and(|(v, _)| v == expected)
}

#[inline]
fn is_const_one_ext(arena: &IrArena, id: ValId) -> bool {
    if is_const_val(arena, id, 1) {
        return true;
    }
    if let Some(inst) = arena.inst(id)
        && let Op::ZExt(inner) = inst.op
    {
        return is_const_val(arena, inner, 1);
    }
    false
}

#[inline]
fn is_const_zero_ext(arena: &IrArena, id: ValId) -> bool {
    if is_const_val(arena, id, 0) {
        return true;
    }
    if let Some(inst) = arena.inst(id)
        && let Op::ZExt(inner) = inst.op
    {
        return is_const_val(arena, inner, 0);
    }
    false
}

/// Operand of a recognized subtraction pair `(a, rhs)`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SubRhs {
    Val(ValId),
    Const(u128, Width),
}

fn match_sub_pair(arena: &IrArena, id: ValId) -> Option<(ValId, SubRhs, VaSpan)> {
    let inst = arena.inst(id)?;
    let orig_vas = arena.origin(id).map_or(VaSpan::None, |o| o.insns);
    match inst.op {
        Op::Sub(a, b) => Some((a, SubRhs::Val(b), orig_vas)),
        Op::Add(x, y) => {
            let inner = if is_const_one_ext(arena, y) {
                x
            } else if is_const_one_ext(arena, x) {
                y
            } else {
                return None;
            };
            let inner_inst = arena.inst(inner)?;
            if let Op::Add(a, rhs_eff) = inner_inst.op {
                if let Some(Op::Not(b)) = arena.inst(rhs_eff).map(|i| i.op) {
                    return Some((a, SubRhs::Val(b), orig_vas));
                }
                if let Some(Op::Not(b)) = arena.inst(a).map(|i| i.op) {
                    return Some((rhs_eff, SubRhs::Val(b), orig_vas));
                }
                if let Some((c, w)) = const_u128(arena, rhs_eff) {
                    let b_val = (!c) & w.mask_u128();
                    return Some((a, SubRhs::Const(b_val, w), orig_vas));
                }
            }
            None
        }
        _ => None,
    }
}

fn match_sub_overflow(arena: &IrArena, id: ValId) -> Option<(ValId, SubRhs, VaSpan)> {
    let inst = arena.inst(id)?;
    let orig_vas = arena.origin(id).map_or(VaSpan::None, |o| o.insns);
    match inst.op {
        Op::OverflowSub(a, b) => Some((a, SubRhs::Val(b), orig_vas)),
        Op::OverflowAdc(a, rhs_eff, cin) if is_const_val(arena, cin, 1) => {
            if let Some(Op::Not(b)) = arena.inst(rhs_eff).map(|i| i.op) {
                return Some((a, SubRhs::Val(b), orig_vas));
            }
            if let Some((c, w)) = const_u128(arena, rhs_eff) {
                let b_val = (!c) & w.mask_u128();
                return Some((a, SubRhs::Const(b_val, w), orig_vas));
            }
            None
        }
        _ => None,
    }
}

fn match_sign_bit(arena: &IrArena, id: ValId) -> Option<(ValId, Width, VaSpan)> {
    let inst = arena.inst(id)?;
    if inst.width != Width::W1 {
        return None;
    }
    if let Op::Extract { src, lo } = inst.op {
        let sw = arena.inst(src)?.width;
        if sw.is_value() && lo + 1 == sw.bits() {
            let vas = arena.origin(id).map_or(VaSpan::None, |o| o.insns);
            return Some((src, sw, vas));
        }
    }
    None
}

fn sub_rhs_matches(arena: &IrArena, r1: SubRhs, r2: SubRhs) -> bool {
    match (r1, r2) {
        (SubRhs::Val(v1), SubRhs::Val(v2)) => {
            v1 == v2
                || match (const_u128(arena, v1), const_u128(arena, v2)) {
                    (Some((c1, w1)), Some((c2, w2))) => c1 == c2 && w1 == w2,
                    _ => false,
                }
        }
        (SubRhs::Const(c1, w1), SubRhs::Const(c2, w2)) => c1 == c2 && w1 == w2,
        (SubRhs::Val(v), SubRhs::Const(c, w)) | (SubRhs::Const(c, w), SubRhs::Val(v)) => {
            const_u128(arena, v) == Some((c, w))
        }
    }
}

fn match_fcmp(arena: &IrArena, id: ValId) -> Option<(ValId, ValId, FpCmpKind, VaSpan)> {
    let inst = arena.inst(id)?;
    if let Op::FCmp(a, b, kind) = inst.op {
        let vas = arena.origin(id).map_or(VaSpan::None, |o| o.insns);
        Some((a, b, kind, vas))
    } else {
        None
    }
}

fn match_or_uno_kind(
    arena: &IrArena,
    id: ValId,
    target_kind: FpCmpKind,
) -> Option<(ValId, ValId, VaSpan)> {
    let inst = arena.inst(id)?;
    let Op::Or(x, y) = inst.op else {
        return None;
    };
    let (ax, bx, kx, vx) = match_fcmp(arena, x)?;
    let (ay, by, ky, _) = match_fcmp(arena, y)?;
    if ax == ay
        && bx == by
        && ((kx == FpCmpKind::Unordered && ky == target_kind)
            || (ky == FpCmpKind::Unordered && kx == target_kind))
    {
        return Some((ax, bx, vx));
    }
    None
}

enum FoldAction {
    /// Replace `vid` with an existing dominating SSA value `target` (alias).
    Forward {
        target: ValId,
        kind: FoldKind,
        reason: &'static str,
    },
    /// Replace `vid`'s op in place, optionally inserting one synthesized
    /// constant right before `vid` in the current block.
    Replace {
        op: Op,
        extra_va: VaSpan,
        kind: FoldKind,
        reason: &'static str,
    },
    /// Replace `vid` with a binary op `(a, synthesized_const)` or `(synthesized_const, a)`.
    ReplaceWithConst {
        make_op: fn(ValId, ValId) -> Op,
        other: ValId,
        const_val: u128,
        const_width: Width,
        const_first: bool,
        extra_va: VaSpan,
        kind: FoldKind,
        reason: &'static str,
    },
}

#[derive(Clone, Copy)]
enum FoldKind {
    Flag,
    Slice,
    Arith,
}

/// Folds x86 and AArch64 flag expressions into structured boolean predicates,
/// unwraps sub-register / XMM / V-register bit-slice round-trips, and
/// simplifies exact arithmetic/bitwise identities while preserving provenance.
pub fn fold_flags_and_slices(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    log: &mut ExplainLog,
) -> FlagFoldStats {
    let mut stats = FlagFoldStats::default();
    if ir.blocks.is_empty() {
        return stats;
    }

    let pass_idx = ir.arena.intern_pass(PassId::MIR_FLAG_FOLD);
    let fmt_opts = FormatOptions::default();
    let mut alias: Vec<ValId> = (0..ir.arena.len()).map(|i| ValId(i as u32)).collect();

    for bi in 0..ir.blocks.len() {
        let bid = ir.blocks[bi].id;
        let old_insts = std::mem::take(&mut ir.blocks[bi].insts);
        let mut new_insts = Vec::with_capacity(old_insts.len());

        for vid in old_insts {
            // Ensure alias table covers vid.
            if (vid.0 as usize) >= alias.len() {
                let old_len = alias.len();
                alias.resize(vid.0 as usize + 1, NONE_VAL);
                for (i, slot) in alias.iter_mut().enumerate().skip(old_len) {
                    *slot = ValId(i as u32);
                }
            }

            // Remap operands through alias first so folds cascade in one pass.
            if let Some(mut op) = ir.arena.inst(vid).map(|i| i.op) {
                op.remap_uses(&mut ir.arena, |u| resolve_alias(&mut alias, u));
                if let Some(m) = ir.arena.inst_mut(vid) {
                    m.op = op;
                }
            }

            let Some(inst) = ir.arena.inst(vid).copied() else {
                new_insts.push(vid);
                continue;
            };
            // Never rewrite Phis, terminators, memory ops, calls, or intrinsics here.
            if matches!(
                inst.op,
                Op::Phi(_)
                    | Op::Load { .. }
                    | Op::Store { .. }
                    | Op::Write { .. }
                    | Op::Call(_)
                    | Op::Intrinsic(_)
                    | Op::Param { .. }
                    | Op::Read(_)
                    | Op::Const(_)
                    | Op::Const128(_)
                    | Op::Undef
            ) || inst.op.is_terminator()
            {
                new_insts.push(vid);
                continue;
            }

            let action = try_fold_inst(&ir.arena, inst.op, inst.width);
            match action {
                None => {
                    new_insts.push(vid);
                }
                Some(FoldAction::Forward {
                    target,
                    kind,
                    reason,
                }) => {
                    let target = resolve_alias(&mut alias, target);
                    let before_str = if log.is_enabled() {
                        format_inst(vid, &ir.arena, rf, &fmt_opts)
                    } else {
                        String::new()
                    };
                    let insns = if log.is_enabled() {
                        origin_vas_vec(&ir.arena, vid)
                    } else {
                        Vec::new()
                    };
                    alias[vid.0 as usize] = target;
                    record_fold_stat(&mut stats, kind);
                    log.record(|| ExplainEntry {
                        pass: PassId::MIR_FLAG_FOLD,
                        block: Some(bid),
                        insns,
                        before: before_str,
                        after: format!("v{}", target.0),
                        reason: reason.into(),
                    });
                    // Do not push `vid` to `new_insts` (forwarded to `target`).
                }
                Some(FoldAction::Replace {
                    op: new_op,
                    extra_va,
                    kind,
                    reason,
                }) => {
                    let before_str = if log.is_enabled() {
                        format_inst(vid, &ir.arena, rf, &fmt_opts)
                    } else {
                        String::new()
                    };
                    let old_orig = ir.arena.origin(vid).unwrap_or(Origin {
                        insns: VaSpan::None,
                        pass: pass_idx,
                        rewrite_of: None,
                    });
                    let merged_vas = merge_vas(&mut ir.arena, old_orig.insns, extra_va);
                    ir.arena.replace_inst(
                        vid,
                        Inst {
                            op: new_op,
                            width: inst.width,
                        },
                        Origin {
                            insns: merged_vas,
                            pass: pass_idx,
                            rewrite_of: Some(vid),
                        },
                    );
                    record_fold_stat(&mut stats, kind);
                    log.record(|| ExplainEntry {
                        pass: PassId::MIR_FLAG_FOLD,
                        block: Some(bid),
                        insns: ir.arena.origin_vas(merged_vas),
                        before: before_str,
                        after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                        reason: reason.into(),
                    });
                    new_insts.push(vid);
                }
                Some(FoldAction::ReplaceWithConst {
                    make_op,
                    other,
                    const_val,
                    const_width,
                    const_first,
                    extra_va,
                    kind,
                    reason,
                }) => {
                    let before_str = if log.is_enabled() {
                        format_inst(vid, &ir.arena, rf, &fmt_opts)
                    } else {
                        String::new()
                    };
                    let old_orig = ir.arena.origin(vid).unwrap_or(Origin {
                        insns: VaSpan::None,
                        pass: pass_idx,
                        rewrite_of: None,
                    });
                    let merged_vas = merge_vas(&mut ir.arena, old_orig.insns, extra_va);
                    let c_op = if const_width.bits() <= 64 {
                        Op::Const(const_val as u64)
                    } else {
                        Op::Const128(ir.arena.push_const128(const_val))
                    };
                    let c_id = ir.arena.push(
                        c_op,
                        const_width,
                        Origin {
                            insns: merged_vas,
                            pass: pass_idx,
                            rewrite_of: None,
                        },
                    );
                    // Extend alias for newly pushed const.
                    while alias.len() <= c_id.0 as usize {
                        let idx = alias.len() as u32;
                        alias.push(ValId(idx));
                    }
                    // Insert constant immediately BEFORE `vid` in the block for dominance.
                    new_insts.push(c_id);
                    let new_op = if const_first {
                        make_op(c_id, other)
                    } else {
                        make_op(other, c_id)
                    };
                    ir.arena.replace_inst(
                        vid,
                        Inst {
                            op: new_op,
                            width: inst.width,
                        },
                        Origin {
                            insns: merged_vas,
                            pass: pass_idx,
                            rewrite_of: Some(vid),
                        },
                    );
                    record_fold_stat(&mut stats, kind);
                    log.record(|| ExplainEntry {
                        pass: PassId::MIR_FLAG_FOLD,
                        block: Some(bid),
                        insns: ir.arena.origin_vas(merged_vas),
                        before: before_str,
                        after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                        reason: reason.into(),
                    });
                    new_insts.push(vid);
                }
            }
        }
        ir.blocks[bi].insts = new_insts;
    }

    // Final remap for back-edge Phi uses and any cross-block uses.
    if stats.changed {
        for bi in 0..ir.blocks.len() {
            let len = ir.blocks[bi].insts.len();
            for i in 0..len {
                let vid = ir.blocks[bi].insts[i];
                if let Some(mut op) = ir.arena.inst(vid).map(|inst| inst.op) {
                    op.remap_uses(&mut ir.arena, |u| resolve_alias(&mut alias, u));
                    if let Some(m) = ir.arena.inst_mut(vid) {
                        m.op = op;
                    }
                }
            }
        }
    }

    stats
}

#[inline]
fn record_fold_stat(stats: &mut FlagFoldStats, kind: FoldKind) {
    stats.changed = true;
    match kind {
        FoldKind::Flag => stats.flags_folded += 1,
        FoldKind::Slice => stats.slices_folded += 1,
        FoldKind::Arith => stats.arith_folded += 1,
    }
}

fn try_fold_inst(arena: &IrArena, op: Op, width: Width) -> Option<FoldAction> {
    let mask = width.mask_u128();
    match op {
        // --- Bit-slice & sub-register round-trips ---
        Op::Trunc(src) => {
            let src_inst = arena.inst(src)?;
            match src_inst.op {
                Op::ZExt(x) | Op::SExt(x) => {
                    let xw = arena.inst(x)?.width;
                    if xw == width {
                        return Some(FoldAction::Forward {
                            target: x,
                            kind: FoldKind::Slice,
                            reason: "unwrapped trunc(ext(x)) round-trip",
                        });
                    }
                    if xw > width {
                        return Some(FoldAction::Replace {
                            op: Op::Trunc(x),
                            extra_va: VaSpan::None,
                            kind: FoldKind::Slice,
                            reason: "simplified trunc(ext(x)) to direct trunc",
                        });
                    }
                }
                Op::Concat(_, lo) => {
                    let lw = arena.inst(lo)?.width;
                    if lw == width {
                        return Some(FoldAction::Forward {
                            target: lo,
                            kind: FoldKind::Slice,
                            reason: "unwrapped trunc(concat(_, lo)) to lo",
                        });
                    }
                    if lw > width {
                        return Some(FoldAction::Replace {
                            op: Op::Trunc(lo),
                            extra_va: VaSpan::None,
                            kind: FoldKind::Slice,
                            reason: "narrowed trunc(concat(_, lo)) to trunc(lo)",
                        });
                    }
                }
                Op::Trunc(x) => {
                    return Some(FoldAction::Replace {
                        op: Op::Trunc(x),
                        extra_va: VaSpan::None,
                        kind: FoldKind::Slice,
                        reason: "collapsed nested trunc(trunc(x))",
                    });
                }
                _ => {}
            }
            None
        }
        Op::Extract { src, lo } => {
            let src_inst = arena.inst(src)?;
            if lo == 0 && src_inst.width == width {
                return Some(FoldAction::Forward {
                    target: src,
                    kind: FoldKind::Slice,
                    reason: "eliminated identity full-width extract",
                });
            }
            match src_inst.op {
                Op::ZExt(x) | Op::SExt(x) if lo == 0 => {
                    let xw = arena.inst(x)?.width;
                    if xw == width {
                        return Some(FoldAction::Forward {
                            target: x,
                            kind: FoldKind::Slice,
                            reason: "unwrapped extract(ext(x), 0) round-trip",
                        });
                    }
                    if xw > width {
                        return Some(FoldAction::Replace {
                            op: Op::Trunc(x),
                            extra_va: VaSpan::None,
                            kind: FoldKind::Slice,
                            reason: "simplified extract(ext(x), 0) to trunc",
                        });
                    }
                }
                Op::Concat(hi, lo_v) => {
                    let lw = arena.inst(lo_v)?.width;
                    let hw = arena.inst(hi)?.width;
                    if lo == 0 && lw == width {
                        return Some(FoldAction::Forward {
                            target: lo_v,
                            kind: FoldKind::Slice,
                            reason: "unwrapped extract(concat(hi, lo), 0) to lo",
                        });
                    }
                    if lo == 0 && lw > width {
                        return Some(FoldAction::Replace {
                            op: Op::Trunc(lo_v),
                            extra_va: VaSpan::None,
                            kind: FoldKind::Slice,
                            reason: "narrowed extract(concat(hi, lo), 0) to trunc(lo)",
                        });
                    }
                    if lo == lw.bits() && hw == width {
                        return Some(FoldAction::Forward {
                            target: hi,
                            kind: FoldKind::Slice,
                            reason: "unwrapped extract(concat(hi, lo), lo_bits) to hi",
                        });
                    }
                    if lo >= lw.bits() {
                        return Some(FoldAction::Replace {
                            op: Op::Extract {
                                src: hi,
                                lo: lo - lw.bits(),
                            },
                            extra_va: VaSpan::None,
                            kind: FoldKind::Slice,
                            reason: "simplified extract from upper half of concat",
                        });
                    }
                }
                _ => {}
            }
            None
        }
        Op::ZExt(src) => {
            if let Some(Op::ZExt(x)) = arena.inst(src).map(|i| i.op) {
                return Some(FoldAction::Replace {
                    op: Op::ZExt(x),
                    extra_va: VaSpan::None,
                    kind: FoldKind::Slice,
                    reason: "collapsed nested zext(zext(x))",
                });
            }
            None
        }
        Op::SExt(src) => {
            if let Some(Op::SExt(x)) = arena.inst(src).map(|i| i.op) {
                return Some(FoldAction::Replace {
                    op: Op::SExt(x),
                    extra_va: VaSpan::None,
                    kind: FoldKind::Slice,
                    reason: "collapsed nested sext(sext(x))",
                });
            }
            None
        }

        // --- ARM64 AddWithCarry & affine arithmetic identities ---
        Op::Add(a, b) => {
            if is_const_zero_ext(arena, b) {
                return Some(FoldAction::Forward {
                    target: a,
                    kind: FoldKind::Arith,
                    reason: "eliminated add(x, 0)",
                });
            }
            if is_const_zero_ext(arena, a) {
                return Some(FoldAction::Forward {
                    target: b,
                    kind: FoldKind::Arith,
                    reason: "eliminated add(0, x)",
                });
            }
            // ARM64 SUBS/CMP: Add(Add(x, Not(y)), ZExt(1)) -> Sub(x, y)
            if let Some((lhs, rhs, vas)) = match_sub_pair(arena, a)
                && is_const_val(arena, b, 0)
            {
                let _ = (lhs, rhs, vas);
            }
            let inner_for_adc = if is_const_one_ext(arena, b) {
                Some(a)
            } else if is_const_one_ext(arena, a) {
                Some(b)
            } else {
                None
            };
            if let Some(inner) = inner_for_adc
                && let Some(Op::Add(x, y)) = arena.inst(inner).map(|i| i.op)
            {
                if let Some(Op::Not(orig_y)) = arena.inst(y).map(|i| i.op) {
                    return Some(FoldAction::Replace {
                        op: Op::Sub(x, orig_y),
                        extra_va: VaSpan::None,
                        kind: FoldKind::Arith,
                        reason: "folded AddWithCarry(x, ~y, 1) to sub(x, y)",
                    });
                }
                if let Some(Op::Not(orig_x)) = arena.inst(x).map(|i| i.op) {
                    return Some(FoldAction::Replace {
                        op: Op::Sub(y, orig_x),
                        extra_va: VaSpan::None,
                        kind: FoldKind::Arith,
                        reason: "folded AddWithCarry(~x, y, 1) to sub(y, x)",
                    });
                }
            }
            // Affine constant folding: (x +/- c1) + c2
            if let Some((c2, _)) = const_u128(arena, b) {
                if let Some(Op::Add(x, c1_id)) = arena.inst(a).map(|i| i.op)
                    && let Some((c1, _)) = const_u128(arena, c1_id)
                {
                    let sum = c1.wrapping_add(c2) & mask;
                    if sum == 0 {
                        return Some(FoldAction::Forward {
                            target: x,
                            kind: FoldKind::Arith,
                            reason: "cancelled affine offset (x + c) + (-c)",
                        });
                    }
                    return Some(FoldAction::ReplaceWithConst {
                        make_op: Op::Add,
                        other: x,
                        const_val: sum,
                        const_width: width,
                        const_first: false,
                        extra_va: VaSpan::None,
                        kind: FoldKind::Arith,
                        reason: "combined affine constants (x + c1) + c2",
                    });
                }
                if let Some(Op::Sub(x, c1_id)) = arena.inst(a).map(|i| i.op)
                    && let Some((c1, _)) = const_u128(arena, c1_id)
                {
                    let net = c2.wrapping_sub(c1) & mask;
                    if net == 0 {
                        return Some(FoldAction::Forward {
                            target: x,
                            kind: FoldKind::Arith,
                            reason: "cancelled affine offset (x - c) + c",
                        });
                    }
                    return Some(FoldAction::ReplaceWithConst {
                        make_op: Op::Add,
                        other: x,
                        const_val: net,
                        const_width: width,
                        const_first: false,
                        extra_va: VaSpan::None,
                        kind: FoldKind::Arith,
                        reason: "combined affine constants (x - c1) + c2",
                    });
                }
            }
            None
        }
        Op::Sub(a, b) => {
            if is_const_val(arena, b, 0) {
                return Some(FoldAction::Forward {
                    target: a,
                    kind: FoldKind::Arith,
                    reason: "eliminated sub(x, 0)",
                });
            }
            if let Some((c2, _)) = const_u128(arena, b) {
                if let Some(Op::Add(x, c1_id)) = arena.inst(a).map(|i| i.op)
                    && let Some((c1, _)) = const_u128(arena, c1_id)
                {
                    let net = c1.wrapping_sub(c2) & mask;
                    if net == 0 {
                        return Some(FoldAction::Forward {
                            target: x,
                            kind: FoldKind::Arith,
                            reason: "cancelled affine offset (x + c) - c",
                        });
                    }
                    return Some(FoldAction::ReplaceWithConst {
                        make_op: Op::Add,
                        other: x,
                        const_val: net,
                        const_width: width,
                        const_first: false,
                        extra_va: VaSpan::None,
                        kind: FoldKind::Arith,
                        reason: "combined affine constants (x + c1) - c2",
                    });
                }
                if let Some(Op::Sub(x, c1_id)) = arena.inst(a).map(|i| i.op)
                    && let Some((c1, _)) = const_u128(arena, c1_id)
                {
                    let sum = c1.wrapping_add(c2) & mask;
                    if sum == 0 {
                        return Some(FoldAction::Forward {
                            target: x,
                            kind: FoldKind::Arith,
                            reason: "cancelled affine offset (x - c1) - c2",
                        });
                    }
                    return Some(FoldAction::ReplaceWithConst {
                        make_op: Op::Sub,
                        other: x,
                        const_val: sum,
                        const_width: width,
                        const_first: false,
                        extra_va: VaSpan::None,
                        kind: FoldKind::Arith,
                        reason: "combined affine constants (x - c1) - c2",
                    });
                }
            }
            None
        }

        // --- Bitwise exact identities & combined flag predicates ---
        Op::And(a, b) => {
            if a == b {
                return Some(FoldAction::Forward {
                    target: a,
                    kind: FoldKind::Arith,
                    reason: "simplified and(x, x) to x",
                });
            }
            if is_const_val(arena, b, mask) {
                return Some(FoldAction::Forward {
                    target: a,
                    kind: FoldKind::Arith,
                    reason: "eliminated and(x, all_ones)",
                });
            }
            if is_const_val(arena, a, mask) {
                return Some(FoldAction::Forward {
                    target: b,
                    kind: FoldKind::Arith,
                    reason: "eliminated and(all_ones, x)",
                });
            }
            if is_const_val(arena, a, 0) || is_const_val(arena, b, 0) {
                return Some(FoldAction::Replace {
                    op: Op::Const(0),
                    extra_va: VaSpan::None,
                    kind: FoldKind::Arith,
                    reason: "folded and(x, 0) to 0",
                });
            }
            if width == Width::W1 {
                if let Some(act) = try_fold_and_pred(arena, a, b) {
                    return Some(act);
                }
                if let Some(act) = try_fold_and_pred(arena, b, a) {
                    return Some(act);
                }
            }
            None
        }
        Op::Or(a, b) => {
            if a == b {
                return Some(FoldAction::Forward {
                    target: a,
                    kind: FoldKind::Arith,
                    reason: "simplified or(x, x) to x",
                });
            }
            if is_const_val(arena, b, 0) {
                return Some(FoldAction::Forward {
                    target: a,
                    kind: FoldKind::Arith,
                    reason: "eliminated or(x, 0)",
                });
            }
            if is_const_val(arena, a, 0) {
                return Some(FoldAction::Forward {
                    target: b,
                    kind: FoldKind::Arith,
                    reason: "eliminated or(0, x)",
                });
            }
            if (is_const_val(arena, a, mask) || is_const_val(arena, b, mask)) && width.bits() <= 64
            {
                return Some(FoldAction::Replace {
                    op: Op::Const(mask as u64),
                    extra_va: VaSpan::None,
                    kind: FoldKind::Arith,
                    reason: "folded or(x, all_ones) to all_ones",
                });
            }
            if width == Width::W1 {
                if let Some(act) = try_fold_or_pred(arena, a, b) {
                    return Some(act);
                }
                if let Some(act) = try_fold_or_pred(arena, b, a) {
                    return Some(act);
                }
            }
            None
        }
        Op::Xor(a, b) => {
            if width == Width::W1 {
                // Signed `<` from `SF ^ OF` (x86 `jl` / `cmovl` / `setl`)
                if let Some(act) = try_fold_signed_lt(arena, a, b) {
                    return Some(act);
                }
                if let Some(act) = try_fold_signed_lt(arena, b, a) {
                    return Some(act);
                }
                // `test x, x; jl`: `Xor(sign(x), Const(0))` -> `SLt(x, 0)`
                if is_const_val(arena, b, 0)
                    && let Some((src, sw, vas)) = match_sign_bit(arena, a)
                {
                    return Some(FoldAction::ReplaceWithConst {
                        make_op: Op::SLt,
                        other: src,
                        const_val: 0,
                        const_width: sw,
                        const_first: false,
                        extra_va: vas,
                        kind: FoldKind::Flag,
                        reason: "folded sign-bit test to signed < 0",
                    });
                }
                if is_const_val(arena, a, 0)
                    && let Some((src, sw, vas)) = match_sign_bit(arena, b)
                {
                    return Some(FoldAction::ReplaceWithConst {
                        make_op: Op::SLt,
                        other: src,
                        const_val: 0,
                        const_width: sw,
                        const_first: false,
                        extra_va: vas,
                        kind: FoldKind::Flag,
                        reason: "folded sign-bit test to signed < 0",
                    });
                }
            }
            if is_const_val(arena, b, 0) {
                return Some(FoldAction::Forward {
                    target: a,
                    kind: FoldKind::Arith,
                    reason: "eliminated xor(x, 0)",
                });
            }
            if is_const_val(arena, a, 0) {
                return Some(FoldAction::Forward {
                    target: b,
                    kind: FoldKind::Arith,
                    reason: "eliminated xor(0, x)",
                });
            }
            None
        }

        // --- Carry/borrow primitives ---
        Op::CarrySub(a, b) => Some(FoldAction::Replace {
            op: Op::ULt(a, b),
            extra_va: VaSpan::None,
            kind: FoldKind::Flag,
            reason: "folded unsigned borrow carry_sub(a, b) to ult(a, b)",
        }),
        Op::CarryAdc(a, rhs_eff, cin) if is_const_val(arena, cin, 1) => {
            // ARM64 SUBS/CMP carry flag C == !(a <u b) == (b <=u a)
            if let Some(Op::Not(b)) = arena.inst(rhs_eff).map(|i| i.op) {
                return Some(FoldAction::Replace {
                    op: Op::ULe(b, a),
                    extra_va: VaSpan::None,
                    kind: FoldKind::Flag,
                    reason: "folded ARM64 carry_adc(a, ~b, 1) to ule(b, a)",
                });
            }
            if let Some((c, w)) = const_u128(arena, rhs_eff) {
                let b_val = (!c) & w.mask_u128();
                return Some(FoldAction::ReplaceWithConst {
                    make_op: Op::ULe,
                    other: a,
                    const_val: b_val,
                    const_width: w,
                    const_first: true,
                    extra_va: VaSpan::None,
                    kind: FoldKind::Flag,
                    reason: "folded ARM64 immediate carry_adc(a, ~imm, 1) to ule(imm, a)",
                });
            }
            None
        }

        // --- Equality/inequality predicates ---
        Op::Eq(a, b) => {
            // Eq(SubPair(x, y), 0) -> Eq(x, y)
            if let Some((lhs, rhs, vas)) = if is_const_val(arena, b, 0) {
                match_sub_pair(arena, a)
            } else if is_const_val(arena, a, 0) {
                match_sub_pair(arena, b)
            } else {
                None
            } {
                return Some(match rhs {
                    SubRhs::Val(y) => FoldAction::Replace {
                        op: Op::Eq(lhs, y),
                        extra_va: vas,
                        kind: FoldKind::Flag,
                        reason: "folded eq(a - b, 0) to eq(a, b)",
                    },
                    SubRhs::Const(c, w) => FoldAction::ReplaceWithConst {
                        make_op: Op::Eq,
                        other: lhs,
                        const_val: c,
                        const_width: w,
                        const_first: false,
                        extra_va: vas,
                        kind: FoldKind::Flag,
                        reason: "folded eq(a - imm, 0) to eq(a, imm)",
                    },
                });
            }
            // ARM64 GE (`N == V`) on SUBS/CMP -> SLe(b, a)
            if let Some(act) = try_fold_signed_ge(arena, a, b) {
                return Some(act);
            }
            if let Some(act) = try_fold_signed_ge(arena, b, a) {
                return Some(act);
            }
            // ARM64 GE (`N == V`) on FCMP (`FCmp(Lt) == FCmp(Unordered)`) -> FCmp(Ge)
            if let (Some((ax, bx, kx, vx)), Some((ay, by, ky, _))) =
                (match_fcmp(arena, a), match_fcmp(arena, b))
                && ax == ay
                && bx == by
                && ((kx == FpCmpKind::Lt && ky == FpCmpKind::Unordered)
                    || (ky == FpCmpKind::Lt && kx == FpCmpKind::Unordered))
            {
                return Some(FoldAction::Replace {
                    op: Op::FCmp(ax, bx, FpCmpKind::Ge),
                    extra_va: vx,
                    kind: FoldKind::Flag,
                    reason: "folded ARM64 fcmp N==V to ordered fcmp.ge",
                });
            }
            // ARM64 GE on ANDS/TST (`sign(x) == 0`) -> SLe(0, x)
            if is_const_val(arena, b, 0)
                && let Some((src, sw, vas)) = match_sign_bit(arena, a)
            {
                return Some(FoldAction::ReplaceWithConst {
                    make_op: Op::SLe,
                    other: src,
                    const_val: 0,
                    const_width: sw,
                    const_first: true,
                    extra_va: vas,
                    kind: FoldKind::Flag,
                    reason: "folded sign-bit == 0 to signed >= 0",
                });
            }
            if is_const_val(arena, a, 0)
                && let Some((src, sw, vas)) = match_sign_bit(arena, b)
            {
                return Some(FoldAction::ReplaceWithConst {
                    make_op: Op::SLe,
                    other: src,
                    const_val: 0,
                    const_width: sw,
                    const_first: true,
                    extra_va: vas,
                    kind: FoldKind::Flag,
                    reason: "folded sign-bit == 0 to signed >= 0",
                });
            }
            None
        }
        Op::Ne(a, b) => {
            // Ne(SubPair(x, y), 0) -> Ne(x, y)
            if let Some((lhs, rhs, vas)) = if is_const_val(arena, b, 0) {
                match_sub_pair(arena, a)
            } else if is_const_val(arena, a, 0) {
                match_sub_pair(arena, b)
            } else {
                None
            } {
                return Some(match rhs {
                    SubRhs::Val(y) => FoldAction::Replace {
                        op: Op::Ne(lhs, y),
                        extra_va: vas,
                        kind: FoldKind::Flag,
                        reason: "folded ne(a - b, 0) to ne(a, b)",
                    },
                    SubRhs::Const(c, w) => FoldAction::ReplaceWithConst {
                        make_op: Op::Ne,
                        other: lhs,
                        const_val: c,
                        const_width: w,
                        const_first: false,
                        extra_va: vas,
                        kind: FoldKind::Flag,
                        reason: "folded ne(a - imm, 0) to ne(a, imm)",
                    },
                });
            }
            // ARM64 LT (`N != V`) on SUBS/CMP -> SLt(a, b)
            if let Some(act) = try_fold_signed_lt(arena, a, b) {
                return Some(act);
            }
            if let Some(act) = try_fold_signed_lt(arena, b, a) {
                return Some(act);
            }
            // ARM64 LT on ANDS/TST (`sign(x) != 0`) -> SLt(x, 0)
            if is_const_val(arena, b, 0)
                && let Some((src, sw, vas)) = match_sign_bit(arena, a)
            {
                return Some(FoldAction::ReplaceWithConst {
                    make_op: Op::SLt,
                    other: src,
                    const_val: 0,
                    const_width: sw,
                    const_first: false,
                    extra_va: vas,
                    kind: FoldKind::Flag,
                    reason: "folded sign-bit != 0 to signed < 0",
                });
            }
            if is_const_val(arena, a, 0)
                && let Some((src, sw, vas)) = match_sign_bit(arena, b)
            {
                return Some(FoldAction::ReplaceWithConst {
                    make_op: Op::SLt,
                    other: src,
                    const_val: 0,
                    const_width: sw,
                    const_first: false,
                    extra_va: vas,
                    kind: FoldKind::Flag,
                    reason: "folded sign-bit != 0 to signed < 0",
                });
            }
            None
        }

        // --- Negation of boolean / comparison predicates ---
        Op::Not(inner) => {
            let inner_inst = arena.inst(inner)?;
            let inner_vas = arena.origin(inner).map_or(VaSpan::None, |o| o.insns);
            match inner_inst.op {
                Op::Not(x) => Some(FoldAction::Forward {
                    target: x,
                    kind: FoldKind::Arith,
                    reason: "eliminated double negation not(not(x))",
                }),
                Op::Eq(a, b) => Some(FoldAction::Replace {
                    op: Op::Ne(a, b),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(eq(a, b)) to ne(a, b)",
                }),
                Op::Ne(a, b) => Some(FoldAction::Replace {
                    op: Op::Eq(a, b),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(ne(a, b)) to eq(a, b)",
                }),
                Op::ULt(a, b) => Some(FoldAction::Replace {
                    op: Op::ULe(b, a),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(ult(a, b)) to ule(b, a)",
                }),
                Op::ULe(a, b) => Some(FoldAction::Replace {
                    op: Op::ULt(b, a),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(ule(a, b)) to ult(b, a)",
                }),
                Op::SLt(a, b) => Some(FoldAction::Replace {
                    op: Op::SLe(b, a),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(slt(a, b)) to sle(b, a)",
                }),
                Op::SLe(a, b) => Some(FoldAction::Replace {
                    op: Op::SLt(b, a),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(sle(a, b)) to slt(b, a)",
                }),
                // NaN-exact IEEE-754 negations ONLY (never Not(Lt) -> Ge!)
                Op::FCmp(a, b, FpCmpKind::Eq) => Some(FoldAction::Replace {
                    op: Op::FCmp(a, b, FpCmpKind::Ne),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(fcmp.eq) to fcmp.ne (NaN-exact)",
                }),
                Op::FCmp(a, b, FpCmpKind::Ne) => Some(FoldAction::Replace {
                    op: Op::FCmp(a, b, FpCmpKind::Eq),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(fcmp.ne) to fcmp.eq (NaN-exact)",
                }),
                Op::FCmp(a, b, FpCmpKind::Unordered) => Some(FoldAction::Replace {
                    op: Op::FCmp(a, b, FpCmpKind::Ordered),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(fcmp.uno) to fcmp.ord",
                }),
                Op::FCmp(a, b, FpCmpKind::Ordered) => Some(FoldAction::Replace {
                    op: Op::FCmp(a, b, FpCmpKind::Unordered),
                    extra_va: inner_vas,
                    kind: FoldKind::Flag,
                    reason: "folded not(fcmp.ord) to fcmp.uno",
                }),
                // x86 ucomi `jae`: Not(Or(uno, lt)) -> FCmp(Ge)
                Op::Or(x, y) if width == Width::W1 => {
                    if let Some((a, b, vas)) = match_or_uno_kind(arena, inner, FpCmpKind::Lt) {
                        return Some(FoldAction::Replace {
                            op: Op::FCmp(a, b, FpCmpKind::Ge),
                            extra_va: vas,
                            kind: FoldKind::Flag,
                            reason: "folded x86 ucomi !CF to ordered fcmp.ge",
                        });
                    }
                    // x86 ucomi `ja`: Not(Or(Or(uno, lt), Or(uno, eq))) -> FCmp(Gt)
                    if let (Some((a1, b1, v1)), Some((a2, b2, _))) = (
                        match_or_uno_kind(arena, x, FpCmpKind::Lt),
                        match_or_uno_kind(arena, y, FpCmpKind::Eq),
                    ) && a1 == a2
                        && b1 == b2
                    {
                        return Some(FoldAction::Replace {
                            op: Op::FCmp(a1, b1, FpCmpKind::Gt),
                            extra_va: v1,
                            kind: FoldKind::Flag,
                            reason: "folded x86 ucomi !(CF|ZF) to ordered fcmp.gt",
                        });
                    }
                    if let (Some((a1, b1, v1)), Some((a2, b2, _))) = (
                        match_or_uno_kind(arena, y, FpCmpKind::Lt),
                        match_or_uno_kind(arena, x, FpCmpKind::Eq),
                    ) && a1 == a2
                        && b1 == b2
                    {
                        return Some(FoldAction::Replace {
                            op: Op::FCmp(a1, b1, FpCmpKind::Gt),
                            extra_va: v1,
                            kind: FoldKind::Flag,
                            reason: "folded x86 ucomi !(CF|ZF) to ordered fcmp.gt",
                        });
                    }
                    None
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn try_fold_signed_lt(arena: &IrArena, sign_id: ValId, ov_id: ValId) -> Option<FoldAction> {
    let (src, _sw, sv) = match_sign_bit(arena, sign_id)?;
    let (a1, r1, _) = match_sub_pair(arena, src)?;
    let (a2, r2, _) = match_sub_overflow(arena, ov_id)?;
    if a1 != a2 || !sub_rhs_matches(arena, r1, r2) {
        return None;
    }
    Some(match r1 {
        SubRhs::Val(b) => FoldAction::Replace {
            op: Op::SLt(a1, b),
            extra_va: sv,
            kind: FoldKind::Flag,
            reason: "folded signed-subtract (SF ^ OF) to slt(a, b)",
        },
        SubRhs::Const(c, w) => FoldAction::ReplaceWithConst {
            make_op: Op::SLt,
            other: a1,
            const_val: c,
            const_width: w,
            const_first: false,
            extra_va: sv,
            kind: FoldKind::Flag,
            reason: "folded signed-subtract (SF ^ OF) to slt(a, imm)",
        },
    })
}

fn try_fold_signed_ge(arena: &IrArena, sign_id: ValId, ov_id: ValId) -> Option<FoldAction> {
    let (src, _sw, sv) = match_sign_bit(arena, sign_id)?;
    let (a1, r1, _) = match_sub_pair(arena, src)?;
    let (a2, r2, _) = match_sub_overflow(arena, ov_id)?;
    if a1 != a2 || !sub_rhs_matches(arena, r1, r2) {
        return None;
    }
    Some(match r1 {
        SubRhs::Val(b) => FoldAction::Replace {
            op: Op::SLe(b, a1),
            extra_va: sv,
            kind: FoldKind::Flag,
            reason: "folded signed-subtract (N == V) to sle(b, a)",
        },
        SubRhs::Const(c, w) => FoldAction::ReplaceWithConst {
            make_op: Op::SLe,
            other: a1,
            const_val: c,
            const_width: w,
            const_first: true,
            extra_va: sv,
            kind: FoldKind::Flag,
            reason: "folded signed-subtract (N == V) to sle(imm, a)",
        },
    })
}

#[inline]
fn vals_equal_or_same_const(arena: &IrArena, a: ValId, b: ValId) -> bool {
    a == b
        || match (const_u128(arena, a), const_u128(arena, b)) {
            (Some((c1, w1)), Some((c2, w2))) => c1 == c2 && w1 == w2,
            _ => false,
        }
}

fn eq_pair_matches(arena: &IrArena, x: ValId, y: ValId, a: ValId, b: ValId) -> bool {
    (vals_equal_or_same_const(arena, x, a) && vals_equal_or_same_const(arena, y, b))
        || (vals_equal_or_same_const(arena, x, b) && vals_equal_or_same_const(arena, y, a))
}

fn try_fold_or_pred(arena: &IrArena, lhs: ValId, rhs: ValId) -> Option<FoldAction> {
    let l_op = arena.inst(lhs)?.op;
    let r_op = arena.inst(rhs)?.op;
    let l_va = arena.origin(lhs).map_or(VaSpan::None, |o| o.insns);
    match (l_op, r_op) {
        (Op::ULt(a, b), Op::Eq(x, y)) if eq_pair_matches(arena, x, y, a, b) => {
            Some(FoldAction::Replace {
                op: Op::ULe(a, b),
                extra_va: l_va,
                kind: FoldKind::Flag,
                reason: "folded (a <u b) | (a == b) to ule(a, b)",
            })
        }
        (Op::SLt(a, b), Op::Eq(x, y)) if eq_pair_matches(arena, x, y, a, b) => {
            Some(FoldAction::Replace {
                op: Op::SLe(a, b),
                extra_va: l_va,
                kind: FoldKind::Flag,
                reason: "folded (a <s b) | (a == b) to sle(a, b)",
            })
        }
        // ARM64 fcmp LS: (!c | z) -> (lt | eq) -> FCmp(Le)
        (Op::FCmp(a, b, FpCmpKind::Lt), Op::FCmp(x, y, FpCmpKind::Eq)) if a == x && b == y => {
            Some(FoldAction::Replace {
                op: Op::FCmp(a, b, FpCmpKind::Le),
                extra_va: l_va,
                kind: FoldKind::Flag,
                reason: "folded fcmp.lt | fcmp.eq to ordered fcmp.le",
            })
        }
        // x86 ucomi (!ZF | PF): Or(Not(Or(uno, eq)), uno) -> FCmp(Ne)
        (Op::Not(inner), Op::FCmp(a, b, FpCmpKind::Unordered)) => {
            if let Some((a2, b2, vas)) = match_or_uno_kind(arena, inner, FpCmpKind::Eq)
                && a == a2
                && b == b2
            {
                return Some(FoldAction::Replace {
                    op: Op::FCmp(a, b, FpCmpKind::Ne),
                    extra_va: vas,
                    kind: FoldKind::Flag,
                    reason: "folded x86 ucomi (!ZF | PF) to fcmp.ne",
                });
            }
            None
        }
        _ => None,
    }
}

fn try_fold_and_pred(arena: &IrArena, lhs: ValId, rhs: ValId) -> Option<FoldAction> {
    let l_op = arena.inst(lhs)?.op;
    let r_op = arena.inst(rhs)?.op;
    let l_va = arena.origin(lhs).map_or(VaSpan::None, |o| o.insns);
    match (l_op, r_op) {
        // ARM64 HI: ULe(b, a) & Ne(a, b) -> ULt(b, a)
        (Op::ULe(b, a), Op::Ne(x, y)) if eq_pair_matches(arena, x, y, a, b) => {
            Some(FoldAction::Replace {
                op: Op::ULt(b, a),
                extra_va: l_va,
                kind: FoldKind::Flag,
                reason: "folded (b <=u a) & (a != b) to ult(b, a)",
            })
        }
        // ARM64 GT: SLe(b, a) & Ne(a, b) -> SLt(b, a)
        (Op::SLe(b, a), Op::Ne(x, y)) if eq_pair_matches(arena, x, y, a, b) => {
            Some(FoldAction::Replace {
                op: Op::SLt(b, a),
                extra_va: l_va,
                kind: FoldKind::Flag,
                reason: "folded (b <=s a) & (a != b) to slt(b, a)",
            })
        }
        // ARM64 fcmp GT: FCmp(Ne) & FCmp(Ge) -> FCmp(Gt)
        (Op::FCmp(a, b, FpCmpKind::Ne), Op::FCmp(x, y, FpCmpKind::Ge)) if a == x && b == y => {
            Some(FoldAction::Replace {
                op: Op::FCmp(a, b, FpCmpKind::Gt),
                extra_va: l_va,
                kind: FoldKind::Flag,
                reason: "folded fcmp.ne & fcmp.ge to ordered fcmp.gt",
            })
        }
        // x86 ucomi (ZF & !PF): And(Or(uno, eq), FCmp(Ordered)) -> FCmp(Eq)
        (_, Op::FCmp(a, b, FpCmpKind::Ordered)) => {
            if let Some((a2, b2, vas)) = match_or_uno_kind(arena, lhs, FpCmpKind::Eq)
                && a == a2
                && b == b2
            {
                return Some(FoldAction::Replace {
                    op: Op::FCmp(a, b, FpCmpKind::Eq),
                    extra_va: vas,
                    kind: FoldKind::Flag,
                    reason: "folded x86 ucomi (ZF & !PF) to ordered fcmp.eq",
                });
            }
            None
        }
        _ => None,
    }
}

// ============================================================================
// 3. mir.dce (dead-code elimination with ExplainLog + compaction)
// ============================================================================

/// Eliminates dead pure instructions, unused `Op::Phi`s, unused `Op::Param`s,
/// and unused post-barrier `Op::Read`s from an SSA [`IrFunction`], preserving
/// all terminators, `Op::Store`, `Op::Call`, `Op::Load`, side-effecting
/// `Op::Intrinsic`, and live `Op::Write` instructions, then compacts the arena.
pub fn run_dce(ir: &mut IrFunction, rf: &RegisterFile, log: &mut ExplainLog) -> DceStats {
    let mut stats = DceStats::default();
    if ir.blocks.is_empty() {
        return stats;
    }

    let arena_len = ir.arena.len();
    let mut has_barriers = false;
    for block in &ir.blocks {
        for &vid in &block.insts {
            if matches!(
                ir.arena.inst(vid).map(|i| i.op),
                Some(Op::Call(_) | Op::Intrinsic(_))
            ) {
                has_barriers = true;
                break;
            }
        }
        if has_barriers {
            break;
        }
    }

    let mut live = vec![false; arena_len];
    let mut worklist: Vec<ValId> = Vec::new();
    for block in &ir.blocks {
        for &vid in &block.insts {
            let Some(inst) = ir.arena.inst(vid) else {
                continue;
            };
            let must_live = match inst.op {
                Op::Store { .. } | Op::Call(_) | Op::Load { .. } | Op::Intrinsic(_) => true,
                Op::Write { dst, val } => {
                    // Drop identity callee-saved restores `Write(Reg(r), Param(Reg(r)))`
                    // when the function contains no call/intrinsic barriers.
                    let is_noop_restore = !has_barriers
                        && matches!(dst, Storage::Reg(r) if matches!(
                            ir.arena.inst(val).map(|i| i.op),
                            Some(Op::Param { storage: Some(Storage::Reg(pr)), .. }) if pr == r
                        ));
                    !is_noop_restore
                }
                op => op.is_terminator(),
            };
            if must_live && (vid.0 as usize) < arena_len && !live[vid.0 as usize] {
                live[vid.0 as usize] = true;
                worklist.push(vid);
            }
        }
    }

    while let Some(vid) = worklist.pop() {
        if let Some(inst) = ir.arena.inst(vid) {
            inst.op.for_each_use(&ir.arena, |u| {
                let idx = u.0 as usize;
                if idx < arena_len && !live[idx] {
                    live[idx] = true;
                    worklist.push(u);
                }
            });
        }
    }

    let fmt_opts = FormatOptions::default();
    for bi in 0..ir.blocks.len() {
        let bid = ir.blocks[bi].id;
        let mut removed_here = false;
        for &vid in &ir.blocks[bi].insts {
            if !live.get(vid.0 as usize).copied().unwrap_or(false) {
                removed_here = true;
                stats.insts_removed += 1;
                stats.changed = true;
                log.record(|| ExplainEntry {
                    pass: PassId::MIR_DCE,
                    block: Some(bid),
                    insns: origin_vas_vec(&ir.arena, vid),
                    before: format_inst(vid, &ir.arena, rf, &fmt_opts),
                    after: "<removed>".into(),
                    reason: "dead instruction with no live uses".into(),
                });
            }
        }
        if removed_here {
            ir.blocks[bi]
                .insts
                .retain(|&vid| live.get(vid.0 as usize).copied().unwrap_or(false));
        }
    }

    let compacted = ir.compact();
    stats.arena_compacted = compacted;
    if compacted > 0 {
        stats.changed = true;
    }
    stats
}

// ============================================================================
// 4. Non-SSA MIR lowering (--tier mir --no-ssa)
// ============================================================================

/// Lowers a non-SSA [`LirFunction`] to non-SSA [`Tier::Mir`] using verified
/// [`StackAnalysis`] slot and block-entry `sp` metadata, rewriting promoted
/// stack loads/stores to `Op::Read`/`Op::Write` on `Storage::StackSlot`,
/// pruning local dead flags, folding local predicates/slices, and compacting.
pub fn lower_non_ssa_mir(
    lir: LirFunction,
    rf: &RegisterFile,
    stack: &StackAnalysis,
    log: &mut ExplainLog,
) -> (IrFunction, NonSsaMirStats) {
    let mut stats = NonSsaMirStats::default();
    let mut ir = lir.into_ir();
    ir.tier = Tier::Mir;
    ir.is_ssa = false;
    if ir.blocks.is_empty() {
        return (ir, stats);
    }

    let pass_idx = ir.arena.intern_pass(PassId::MIR_STACK_PROMOTE);
    let fmt_opts = FormatOptions::default();

    // Only promote slots if frame is clean and block count matches StackAnalysis.
    let frame_safe = !stack.has_dynamic_alloc
        && stack.cfa_status != CfaStatus::Mismatch
        && stack.block_entry_sp.len() == ir.blocks.len()
        && !stack.block_entry_sp.contains(&StackVal::Conflict)
        && !stack.block_exit_sp.contains(&StackVal::Conflict);

    let mut has_calls_or_mem_intrinsics = false;
    let mut has_tail_call = false;
    for block in &ir.blocks {
        for &vid in &block.insts {
            if let Some(inst) = ir.arena.inst(vid) {
                match inst.op {
                    Op::Call(_) => has_calls_or_mem_intrinsics = true,
                    Op::Intrinsic(iid) => {
                        if ir
                            .arena
                            .intrinsic(iid)
                            .is_none_or(|d| d.reads_mem || d.writes_mem)
                        {
                            has_calls_or_mem_intrinsics = true;
                        }
                    }
                    Op::Jump(JumpTarget::Va(_) | JumpTarget::Indirect(_)) => {
                        has_tail_call = true;
                    }
                    _ => {}
                }
            }
        }
    }

    let mut key_to_slot: BTreeMap<SlotAddrKey, (StackSlotId, Width, StackSlotKind)> =
        BTreeMap::new();
    let mut incoming_seeds: Vec<(StackSlotId, i64, Width)> = Vec::new();
    if frame_safe {
        for slot in &stack.slots {
            if slot.escaped || slot.overlapping || slot.aligned_base.is_some() {
                continue;
            }
            let Some(bits) = slot.size.checked_mul(8) else {
                continue;
            };
            let Some(width) = Width::new(bits) else {
                continue;
            };
            if !matches!(
                width,
                Width::W8 | Width::W16 | Width::W32 | Width::W64 | Width::W128
            ) {
                continue;
            }
            let eligible = match slot.kind {
                StackSlotKind::Local | StackSlotKind::SavedReg => {
                    if has_calls_or_mem_intrinsics {
                        false
                    } else {
                        slot.read_count > 0 || slot.write_count > 0
                    }
                }
                StackSlotKind::ShadowSpace | StackSlotKind::IncomingArg => {
                    !has_tail_call && !has_calls_or_mem_intrinsics && slot.read_count > 0
                }
                StackSlotKind::ReturnAddr | StackSlotKind::OutgoingArg => false,
            };
            if !eligible {
                continue;
            }
            let id = StackSlotId(u32::try_from(ir.stack_slots.len()).expect("slot overflow"));
            ir.stack_slots.push(MirStackSlotInfo {
                id,
                offset: slot.offset,
                width,
                name: fmt_slot_name(None, slot.offset),
            });
            key_to_slot.insert(
                SlotAddrKey {
                    aligned_base: None,
                    offset: slot.offset,
                },
                (id, width, slot.kind),
            );
            if matches!(
                slot.kind,
                StackSlotKind::IncomingArg | StackSlotKind::ShadowSpace
            ) {
                incoming_seeds.push((id, slot.offset, width));
            }
        }
        stats.slots_promoted = ir.stack_slots.len();
    }

    // Propagate block-entry `fp` across blocks in a bounded fixed-point so
    // frame-pointer-addressed slots (`[rbp - k]`) are recognized in loop and
    // branch blocks, not just `bb0`.
    let n_blocks = ir.blocks.len();
    let mut entry_fp = vec![StackVal::Top; n_blocks];
    entry_fp[0] = StackVal::Bottom;
    if frame_safe && let Some(fp) = rf.fp {
        let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n_blocks];
        for (bi, block) in ir.blocks.iter().enumerate() {
            if let Some(&last) = block.insts.last()
                && let Some(inst) = ir.arena.inst(last)
            {
                inst.op.for_each_target_block(&ir.arena, |t| {
                    let ti = t.0 as usize;
                    if ti < n_blocks && !succs[bi].contains(&ti) {
                        succs[bi].push(ti);
                    }
                });
            }
        }
        for _round in 0..16 {
            let mut changed = false;
            for bi in 0..n_blocks {
                let mut reg_vals: BTreeMap<Storage, StackVal> = BTreeMap::new();
                if let Some(sp) = rf.sp
                    && let Some(&esp) = stack.block_entry_sp.get(bi)
                {
                    reg_vals.insert(Storage::Reg(sp), esp);
                }
                if matches!(
                    entry_fp[bi],
                    StackVal::SpPlus(_) | StackVal::AlignedSp { .. }
                ) {
                    reg_vals.insert(Storage::Reg(fp), entry_fp[bi]);
                }
                let mut val_sv: BTreeMap<ValId, StackVal> = BTreeMap::new();
                for &vid in &ir.blocks[bi].insts {
                    let Some(inst) = ir.arena.inst(vid) else {
                        continue;
                    };
                    let sv =
                        eval_non_ssa_stack_op(inst.op, inst.width, &ir.arena, &val_sv, &reg_vals);
                    if !inst.width.is_void() {
                        val_sv.insert(vid, sv);
                    }
                    match inst.op {
                        Op::Write { dst, val } => {
                            let vsv = val_sv.get(&val).copied().unwrap_or(StackVal::Bottom);
                            reg_vals.insert(dst, vsv);
                        }
                        Op::Call(_) | Op::Intrinsic(_) => {
                            // Conservatively clear non-callee-saved regs; keep fp if callee-saved.
                            let saved_fp = reg_vals.get(&Storage::Reg(fp)).copied();
                            reg_vals.clear();
                            if let Some(v) = saved_fp {
                                reg_vals.insert(Storage::Reg(fp), v);
                            }
                        }
                        _ => {}
                    }
                }
                let exit_fp = reg_vals
                    .get(&Storage::Reg(fp))
                    .copied()
                    .unwrap_or(StackVal::Bottom);
                for &s in &succs[bi] {
                    let joined = entry_fp[s].meet(exit_fp);
                    if entry_fp[s] != joined {
                        entry_fp[s] = joined;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    // Dry-run count matched loads/stores per candidate slot to guarantee all
    // accesses of a promoted slot are rewritten (never partial promotion).
    if !key_to_slot.is_empty() {
        let mut matched_reads: BTreeMap<SlotAddrKey, u32> = BTreeMap::new();
        let mut matched_writes: BTreeMap<SlotAddrKey, u32> = BTreeMap::new();
        for bi in 0..n_blocks {
            let mut reg_vals: BTreeMap<Storage, StackVal> = BTreeMap::new();
            if let Some(sp) = rf.sp
                && let Some(&esp) = stack.block_entry_sp.get(bi)
            {
                reg_vals.insert(Storage::Reg(sp), esp);
            }
            if let Some(fp) = rf.fp
                && matches!(
                    entry_fp[bi],
                    StackVal::SpPlus(_) | StackVal::AlignedSp { .. }
                )
            {
                reg_vals.insert(Storage::Reg(fp), entry_fp[bi]);
            }
            let mut val_sv: BTreeMap<ValId, StackVal> = BTreeMap::new();
            for &vid in &ir.blocks[bi].insts {
                let Some(inst) = ir.arena.inst(vid) else {
                    continue;
                };
                let sv = eval_non_ssa_stack_op(inst.op, inst.width, &ir.arena, &val_sv, &reg_vals);
                if !inst.width.is_void() {
                    val_sv.insert(vid, sv);
                }
                match inst.op {
                    Op::Write { dst, val } => {
                        let vsv = val_sv.get(&val).copied().unwrap_or(StackVal::Bottom);
                        reg_vals.insert(dst, vsv);
                    }
                    Op::Call(_) | Op::Intrinsic(_) => {
                        reg_vals.clear();
                    }
                    Op::Load {
                        addr,
                        space: AddrSpace::Ram,
                        endian,
                    } if endian == ir.endian => {
                        let asv = val_sv.get(&addr).copied().unwrap_or(StackVal::Bottom);
                        if let Some(k) = stack_val_key(asv)
                            && let Some(&(_, sw, _)) = key_to_slot.get(&k)
                            && inst.width == sw
                        {
                            *matched_reads.entry(k).or_insert(0) += 1;
                        }
                    }
                    Op::Store {
                        addr,
                        val,
                        space: AddrSpace::Ram,
                        endian,
                    } if endian == ir.endian => {
                        let asv = val_sv.get(&addr).copied().unwrap_or(StackVal::Bottom);
                        let vw = ir.arena.inst(val).map_or(Width::VOID, |i| i.width);
                        if let Some(k) = stack_val_key(asv)
                            && let Some(&(_, sw, _)) = key_to_slot.get(&k)
                            && vw == sw
                        {
                            *matched_writes.entry(k).or_insert(0) += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut expected_counts: BTreeMap<SlotAddrKey, (u32, u32)> = BTreeMap::new();
        for s in &stack.slots {
            if s.aligned_base.is_none() {
                expected_counts.insert(
                    SlotAddrKey {
                        aligned_base: None,
                        offset: s.offset,
                    },
                    (s.read_count, s.write_count),
                );
            }
        }
        let mut surviving_keys: BTreeSet<SlotAddrKey> = BTreeSet::new();
        for &k in key_to_slot.keys() {
            let (er, ew) = expected_counts.get(&k).copied().unwrap_or((0, 0));
            let mr = matched_reads.get(&k).copied().unwrap_or(0);
            let mw = matched_writes.get(&k).copied().unwrap_or(0);
            if mr == er && mw == ew {
                surviving_keys.insert(k);
            }
        }
        if surviving_keys.len() != key_to_slot.len() {
            // Rebuild dense StackSlotIds for only the completely matched slots.
            let old_map = std::mem::take(&mut key_to_slot);
            ir.stack_slots.clear();
            incoming_seeds.clear();
            for (k, (_, width, kind)) in old_map {
                if !surviving_keys.contains(&k) {
                    continue;
                }
                let id = StackSlotId(u32::try_from(ir.stack_slots.len()).expect("slot overflow"));
                ir.stack_slots.push(MirStackSlotInfo {
                    id,
                    offset: k.offset,
                    width,
                    name: fmt_slot_name(None, k.offset),
                });
                key_to_slot.insert(k, (id, width, kind));
                if matches!(
                    kind,
                    StackSlotKind::IncomingArg | StackSlotKind::ShadowSpace
                ) {
                    incoming_seeds.push((id, k.offset, width));
                }
            }
            stats.slots_promoted = ir.stack_slots.len();
        }
    }

    // Track per-block affine sp/fp/temp values and rewrite promoted Load/Store.
    if !key_to_slot.is_empty() || (rf.call_pushes_ret_addr && stack.balanced && frame_safe) {
        let mut use_counts = vec![0u32; ir.arena.len()];
        for block in &ir.blocks {
            for &vid in &block.insts {
                if let Some(inst) = ir.arena.inst(vid) {
                    inst.op.for_each_use(&ir.arena, |u| {
                        if let Some(c) = use_counts.get_mut(u.0 as usize) {
                            *c = c.saturating_add(1);
                        }
                    });
                }
            }
        }

        for bi in 0..ir.blocks.len() {
            let bid = ir.blocks[bi].id;
            let mut reg_vals: BTreeMap<Storage, StackVal> = BTreeMap::new();
            if let Some(sp) = rf.sp
                && let Some(&entry_sp) = stack.block_entry_sp.get(bi)
            {
                reg_vals.insert(Storage::Reg(sp), entry_sp);
            }
            if let Some(fp) = rf.fp
                && matches!(
                    entry_fp[bi],
                    StackVal::SpPlus(_) | StackVal::AlignedSp { .. }
                )
            {
                reg_vals.insert(Storage::Reg(fp), entry_fp[bi]);
            }
            let mut val_sv: BTreeMap<ValId, StackVal> = BTreeMap::new();
            let old_insts = std::mem::take(&mut ir.blocks[bi].insts);
            let mut new_insts = Vec::with_capacity(old_insts.len());

            for vid in old_insts {
                let Some(inst) = ir.arena.inst(vid).copied() else {
                    new_insts.push(vid);
                    continue;
                };
                let sv = eval_non_ssa_stack_op(inst.op, inst.width, &ir.arena, &val_sv, &reg_vals);
                if !inst.width.is_void() {
                    val_sv.insert(vid, sv);
                }
                match inst.op {
                    Op::Write { dst, val } => {
                        let vsv = val_sv.get(&val).copied().unwrap_or(StackVal::Bottom);
                        reg_vals.insert(dst, vsv);
                        new_insts.push(vid);
                    }
                    Op::Call(_) | Op::Intrinsic(_) => {
                        reg_vals.clear();
                        new_insts.push(vid);
                    }
                    Op::Load {
                        addr,
                        space: AddrSpace::Ram,
                        endian,
                    } if endian == ir.endian => {
                        let asv = val_sv.get(&addr).copied().unwrap_or(StackVal::Bottom);
                        if rf.call_pushes_ret_addr
                            && stack.balanced
                            && asv == StackVal::SpPlus(0)
                            && use_counts.get(vid.0 as usize).copied().unwrap_or(0) == 0
                        {
                            stats.ret_loads_dropped += 1;
                            log.record(|| ExplainEntry {
                                pass: PassId::MIR_STACK_PROMOTE,
                                block: Some(bid),
                                insns: origin_vas_vec(&ir.arena, vid),
                                before: format_inst(vid, &ir.arena, rf, &fmt_opts),
                                after: "<removed>".into(),
                                reason: "removed unused return-address pop load".into(),
                            });
                            continue;
                        }
                        if let Some(k) = stack_val_key(asv)
                            && let Some(&(sid, sw, _)) = key_to_slot.get(&k)
                            && inst.width == sw
                        {
                            let orig = ir.arena.origin(vid).unwrap_or(Origin {
                                insns: VaSpan::None,
                                pass: pass_idx,
                                rewrite_of: None,
                            });
                            let before_s = if log.is_enabled() {
                                format_inst(vid, &ir.arena, rf, &fmt_opts)
                            } else {
                                String::new()
                            };
                            ir.arena.replace_inst(
                                vid,
                                Inst {
                                    op: Op::Read(Storage::StackSlot(sid)),
                                    width: sw,
                                },
                                Origin {
                                    insns: orig.insns,
                                    pass: pass_idx,
                                    rewrite_of: Some(vid),
                                },
                            );
                            stats.loads_promoted += 1;
                            log.record(|| ExplainEntry {
                                pass: PassId::MIR_STACK_PROMOTE,
                                block: Some(bid),
                                insns: ir.arena.origin_vas(orig.insns),
                                before: before_s,
                                after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                                reason: "rewrote stack load to MIR stack slot read".into(),
                            });
                        }
                        new_insts.push(vid);
                    }
                    Op::Store {
                        addr,
                        val,
                        space: AddrSpace::Ram,
                        endian,
                    } if endian == ir.endian => {
                        let asv = val_sv.get(&addr).copied().unwrap_or(StackVal::Bottom);
                        let vw = ir.arena.inst(val).map_or(Width::VOID, |i| i.width);
                        if let Some(k) = stack_val_key(asv)
                            && let Some(&(sid, sw, _)) = key_to_slot.get(&k)
                            && vw == sw
                        {
                            let orig = ir.arena.origin(vid).unwrap_or(Origin {
                                insns: VaSpan::None,
                                pass: pass_idx,
                                rewrite_of: None,
                            });
                            let before_s = if log.is_enabled() {
                                format_inst(vid, &ir.arena, rf, &fmt_opts)
                            } else {
                                String::new()
                            };
                            ir.arena.replace_inst(
                                vid,
                                Inst {
                                    op: Op::Write {
                                        dst: Storage::StackSlot(sid),
                                        val,
                                    },
                                    width: Width::VOID,
                                },
                                Origin {
                                    insns: orig.insns,
                                    pass: pass_idx,
                                    rewrite_of: Some(vid),
                                },
                            );
                            stats.stores_promoted += 1;
                            log.record(|| ExplainEntry {
                                pass: PassId::MIR_STACK_PROMOTE,
                                block: Some(bid),
                                insns: ir.arena.origin_vas(orig.insns),
                                before: before_s,
                                after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                                reason: "rewrote stack store to MIR stack slot write".into(),
                            });
                        }
                        new_insts.push(vid);
                    }
                    _ => new_insts.push(vid),
                }
            }
            ir.blocks[bi].insts = new_insts;
        }

        // Seed promoted IncomingArg / ShadowSpace slots at the start of bb0.
        if !incoming_seeds.is_empty()
            && let Some(sp) = rf.sp
        {
            let mut prefix = Vec::new();
            let orig = Origin {
                insns: VaSpan::None,
                pass: pass_idx,
                rewrite_of: None,
            };
            let sp_v = ir
                .arena
                .push(Op::Read(Storage::Reg(sp)), ir.ptr_width, orig);
            prefix.push(sp_v);
            for (sid, offset, w) in incoming_seeds {
                let addr = if offset == 0 {
                    sp_v
                } else {
                    let c = ir.arena.push(Op::Const(offset as u64), ir.ptr_width, orig);
                    prefix.push(c);
                    let a = ir.arena.push(Op::Add(sp_v, c), ir.ptr_width, orig);
                    prefix.push(a);
                    a
                };
                let ld = ir.arena.push(
                    Op::Load {
                        addr,
                        space: AddrSpace::Ram,
                        endian: ir.endian,
                    },
                    w,
                    orig,
                );
                prefix.push(ld);
                let wr = ir.arena.push(
                    Op::Write {
                        dst: Storage::StackSlot(sid),
                        val: ld,
                    },
                    Width::VOID,
                    orig,
                );
                prefix.push(wr);
            }
            prefix.append(&mut ir.blocks[0].insts);
            ir.blocks[0].insts = prefix;
        }
    }

    stats.dead_flags_pruned = ir.prune_local_dead_flags();
    let fold_stats = fold_flags_and_slices(&mut ir, rf, log);
    stats.local_folds =
        fold_stats.flags_folded + fold_stats.slices_folded + fold_stats.arith_folded;
    ir.compact();
    (ir, stats)
}

fn eval_non_ssa_stack_op(
    op: Op,
    width: Width,
    _arena: &IrArena,
    val_sv: &BTreeMap<ValId, StackVal>,
    reg_vals: &BTreeMap<Storage, StackVal>,
) -> StackVal {
    let get = |id: ValId| val_sv.get(&id).copied().unwrap_or(StackVal::Bottom);
    match op {
        Op::Read(s) => reg_vals.get(&s).copied().unwrap_or(StackVal::Bottom),
        Op::Const(c) => {
            let v = match width {
                Width::W8 => (c as u8) as i8 as i64,
                Width::W16 => (c as u16) as i16 as i64,
                Width::W32 => (c as u32) as i32 as i64,
                _ => c as i64,
            };
            StackVal::Const(v)
        }
        Op::Add(a, b) => match (get(a), get(b)) {
            (StackVal::SpPlus(o), StackVal::Const(c))
            | (StackVal::Const(c), StackVal::SpPlus(o)) => StackVal::SpPlus(o.wrapping_add(c)),
            (StackVal::Const(x), StackVal::Const(y)) => StackVal::Const(x.wrapping_add(y)),
            _ => StackVal::Bottom,
        },
        Op::Sub(a, b) => match (get(a), get(b)) {
            (StackVal::SpPlus(o), StackVal::Const(c)) => StackVal::SpPlus(o.wrapping_sub(c)),
            (StackVal::Const(x), StackVal::Const(y)) => StackVal::Const(x.wrapping_sub(y)),
            _ => StackVal::Bottom,
        },
        _ => StackVal::Bottom,
    }
}
