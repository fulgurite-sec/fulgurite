// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Function-level LIR lifting over recovered [`cfg::Function`] graphs.
//!
//! Lifts an entire function directly into a single [`fg_ir::IrArena`] via
//! [`Arch::lift_block`], flattening instruction-local micro-blocks (`div`,
//! `into`, `rep movs`) in place, rewriting resolved jump tables to
//! [`Op::Switch`], simplifying identical-target branches, ordering blocks in
//! deterministic reverse post-order (inserting a pre-header when the entry
//! block has an incoming edge), and optionally running O(N) block-local
//! dead-flag pruning.

use crate::cfg;
use fg_core::Va;
use fg_facts::EdgeKind;
use fg_ir::{
    Arch, BlockId, IrBlock, IrFunction, JumpTarget, LirBuilder, LirFunction, LocalLabel,
    MicroBlock, Mode, Op, Origin, PassId, SwitchCase, SwitchData, TrapKind, VaSpan, Width,
};
use fg_loader::LoadedBinary;
use std::collections::{BTreeMap, BTreeSet};

/// Lightweight view over executable file-backed segments for fast repeated
/// function lifting without scanning symbols, relocations, or headers.
pub struct ExecImage<'a> {
    regions: Vec<(u64, u64, &'a [u8])>,
}

impl<'a> ExecImage<'a> {
    /// Extracts executable file-backed segment slices from `bin` and `file`.
    pub fn new(bin: &LoadedBinary, file: &'a [u8]) -> ExecImage<'a> {
        let regions = bin
            .segments
            .iter()
            .filter(|s| s.perms.execute && s.file_size > 0)
            .filter_map(|s| {
                let start = usize::try_from(s.file_offset.0).ok()?;
                let len = usize::try_from(s.file_size.min(s.mem_size)).ok()?;
                let bytes = file.get(start..start.checked_add(len)?)?;
                Some((s.va.0, bytes.len() as u64, bytes))
            })
            .collect();
        ExecImage { regions }
    }

    /// Returns mapped executable bytes starting at `va`, if present.
    #[inline]
    pub fn at(&self, va: Va) -> Option<&'a [u8]> {
        for &(start, len, bytes) in &self.regions {
            if va.0 >= start && va.0 - start < len {
                return Some(&bytes[(va.0 - start) as usize..]);
            }
        }
        None
    }
}

/// Options controlling [`lift_function`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiftOptions {
    /// Run O(N) block-local dead-flag pruning after CFG assembly.
    pub prune_local_dead_flags: bool,
}

impl Default for LiftOptions {
    fn default() -> LiftOptions {
        LiftOptions {
            prune_local_dead_flags: true,
        }
    }
}

impl LiftOptions {
    /// Options preserving every lifted instruction (used by concrete equivalence
    /// tests against SSA output).
    pub fn raw() -> LiftOptions {
        LiftOptions {
            prune_local_dead_flags: false,
        }
    }
}

/// Summary metrics reported by [`lift_function`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiftStats {
    /// Number of `cfg::Block` nodes visited.
    pub cfg_blocks: usize,
    /// Number of IR basic blocks emitted (after micro-block flattening, RPO,
    /// and any entry pre-header).
    pub ir_blocks: usize,
    /// Total machine instructions lifted by `Arch::lift_block`.
    pub insns_lifted: usize,
    /// Number of `Op::Intrinsic` instructions remaining in the lifted IR.
    pub intrinsics: usize,
    /// Number of instructions removed by block-local dead-flag pruning.
    pub dead_flags_pruned: usize,
}

/// Lifts a recovered [`cfg::Function`] from `bin`/`file` into a single-arena
/// [`LirFunction`] in deterministic RPO block order.
pub fn lift_function(
    bin: &LoadedBinary,
    file: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    entry: Va,
    func: &cfg::Function,
    opts: &LiftOptions,
) -> (LirFunction, LiftStats) {
    let image = ExecImage::new(bin, file);
    lift_function_in_image(&image, arch, mode, entry, func, opts)
}

/// Lifts a recovered [`cfg::Function`] using a reusable [`ExecImage`], avoiding
/// per-function segment scanning when lifting many functions.
pub fn lift_function_in_image(
    image: &ExecImage<'_>,
    arch: &dyn Arch,
    mode: Mode,
    entry: Va,
    func: &cfg::Function,
    opts: &LiftOptions,
) -> (LirFunction, LiftStats) {
    lift_function_with_reader(arch, mode, entry, func, opts, |va| image.at(va))
}

/// Lifts a [`cfg::Function`] using a custom virtual-address byte lookup
/// closure (used for synthetic in-memory unit tests as well as [`lift_function`]).
pub fn lift_function_with_reader<'a>(
    arch: &dyn Arch,
    mode: Mode,
    entry: Va,
    func: &cfg::Function,
    opts: &LiftOptions,
    read_bytes: impl Fn(Va) -> Option<&'a [u8]>,
) -> (LirFunction, LiftStats) {
    let rf = arch.registers();
    let mut stats = LiftStats::default();
    if func.blocks.is_empty() || !func.blocks.contains_key(&entry) {
        return (LirFunction::new(entry, rf.ptr_width, rf.endian), stats);
    }

    // Collect reachable cfg::Blocks from entry in deterministic order.
    let mut reachable: BTreeSet<Va> = BTreeSet::new();
    let mut work = vec![entry];
    reachable.insert(entry);
    while let Some(va) = work.pop() {
        if let Some(blk) = func.blocks.get(&va) {
            for &(succ, kind) in &blk.succs {
                if kind != EdgeKind::TailCall
                    && func.blocks.contains_key(&succ)
                    && reachable.insert(succ)
                {
                    work.push(succ);
                }
            }
        }
    }
    stats.cfg_blocks = reachable.len();

    // Ensure `entry` is emitted first so it occupies LocalLabel(0).
    let mut ordered_vas = Vec::with_capacity(reachable.len());
    ordered_vas.push(entry);
    for &va in &reachable {
        if va != entry {
            ordered_vas.push(va);
        }
    }

    let mut b = LirBuilder::new(entry, rf.ptr_width, rf.endian);
    let mut va_to_entry_label: BTreeMap<Va, usize> = BTreeMap::new();
    let mut va_to_exit_label: BTreeMap<Va, usize> = BTreeMap::new();
    let mut entry_va_for_label: BTreeMap<usize, Va> = BTreeMap::new();

    for (i, &start_va) in ordered_vas.iter().enumerate() {
        let entry_lbl = if i == 0 {
            fg_ir::LocalLabel(0)
        } else {
            b.new_label()
        };
        b.bind_label(entry_lbl);
        b.set_va(start_va);
        va_to_entry_label.insert(start_va, entry_lbl.0 as usize);
        entry_va_for_label.insert(entry_lbl.0 as usize, start_va);

        let cfg_block = &func.blocks[&start_va];
        let block_len = cfg_block.end.0.saturating_sub(start_va.0) as usize;
        if cfg_block.insns > 0
            && let Some(bytes) = read_bytes(start_va)
        {
            let slice_len = block_len.min(bytes.len());
            let (lifted_count, _) =
                arch.lift_block(&bytes[..slice_len], start_va, mode, cfg_block.insns, &mut b);
            stats.insns_lifted += lifted_count as usize;
        }

        let exit_lbl = b.current_label().0 as usize;
        va_to_exit_label.insert(start_va, exit_lbl);

        if !b.current_block_is_terminated() {
            b.set_va(cfg_block.last);
            if cfg_block.bad_decode {
                b.trap(TrapKind::Illegal);
            } else if cfg_block.no_return_call {
                b.trap(TrapKind::NoReturn);
            } else {
                let cond_taken = cfg_block
                    .succs
                    .iter()
                    .find(|(_, k)| *k == EdgeKind::CondTaken)
                    .map(|&(v, _)| v);
                let cond_fall = cfg_block
                    .succs
                    .iter()
                    .find(|(_, k)| *k == EdgeKind::CondNotTaken)
                    .map(|&(v, _)| v);
                if let (Some(taken), Some(fall)) = (cond_taken, cond_fall) {
                    let c = b.undef(Width::W1);
                    b.branch(c, JumpTarget::Va(taken), JumpTarget::Va(fall));
                } else if let Some(&(succ, _)) = cfg_block.succs.iter().find(|(_, k)| {
                    matches!(
                        k,
                        EdgeKind::Fall
                            | EdgeKind::Jump
                            | EdgeKind::CondNotTaken
                            | EdgeKind::CondTaken
                    )
                }) {
                    b.jump(JumpTarget::Va(succ));
                } else if let Some(&(succ, _)) = cfg_block
                    .succs
                    .iter()
                    .find(|(_, k)| *k == EdgeKind::TailCall)
                {
                    b.jump(JumpTarget::Va(succ));
                } else {
                    b.trap(TrapKind::Illegal);
                }
            }
        }
    }

    let (mut arena, mut micro_blocks, ptr_width, endian) = b.into_parts();
    let entry_tmp = 0usize;

    let resolve_target = |t: JumpTarget| -> JumpTarget {
        match t {
            JumpTarget::Local(lbl) => JumpTarget::Block(BlockId(lbl.0)),
            JumpTarget::Va(va) => va_to_entry_label
                .get(&va)
                .map_or(JumpTarget::Va(va), |&idx| {
                    JumpTarget::Block(BlockId(idx as u32))
                }),
            other => other,
        }
    };

    // Rewrite resolved jump tables to Op::Switch, resolve Local/Va edges to
    // temporary BlockIds, and simplify Branch(c, t, t) -> Jump(t).
    for &start_va in &ordered_vas {
        let cfg_block = &func.blocks[&start_va];
        let exit_idx = va_to_exit_label[&start_va];
        let mut switch_cases: Vec<SwitchCase> = cfg_block
            .succs
            .iter()
            .filter(|(_, k)| *k == EdgeKind::Indirect)
            .filter_map(|&(to, _)| {
                let &ti = va_to_entry_label.get(&to)?;
                Some(SwitchCase {
                    va: to,
                    block: BlockId(ti as u32),
                })
            })
            .collect();
        switch_cases.sort_by_key(|c| c.va);
        switch_cases.dedup_by_key(|c| c.va);

        if !switch_cases.is_empty()
            && switch_cases.len() <= u16::MAX as usize
            && let Some(&last_id) = micro_blocks[exit_idx].insts.last()
            && let Some(inst) = arena.inst(last_id)
            && let Op::Jump(JumpTarget::Indirect(tgt_val)) = inst.op
            && let Some(orig) = arena.origin(last_id)
        {
            let range = arena.push_switch_cases(&switch_cases);
            let sid = arena.push_switch(SwitchData {
                target: tgt_val,
                cases: range,
            });
            arena.replace_inst(
                last_id,
                fg_ir::Inst {
                    op: Op::Switch(sid),
                    width: Width::VOID,
                },
                orig,
            );
        }
    }

    let orig_mb_count = micro_blocks.len();
    for mb_idx in 0..orig_mb_count {
        let Some(&last_id) = micro_blocks[mb_idx].insts.last() else {
            continue;
        };
        let Some(inst) = arena.inst(last_id).copied() else {
            continue;
        };
        match inst.op {
            Op::Jump(t) => {
                let nt = resolve_target(t);
                if nt != t
                    && let Some(m) = arena.inst_mut(last_id)
                {
                    m.op = Op::Jump(nt);
                }
            }
            Op::Branch(bid) => {
                let (mut taken, mut fallthrough) = match arena.branch(bid) {
                    Some(br) => (resolve_target(br.taken), resolve_target(br.fallthrough)),
                    None => continue,
                };
                if taken == fallthrough {
                    if let Some(m) = arena.inst_mut(last_id) {
                        m.op = Op::Jump(taken);
                    }
                    continue;
                }
                let orig = arena.origin(last_id).unwrap_or_else(|| Origin {
                    insns: VaSpan::None,
                    pass: arena.intern_pass(PassId::LIFT),
                    rewrite_of: None,
                });
                // Split external/indirect branch arms into 1-instruction trampoline
                // blocks so SSA exit writes run only on the exiting arm.
                if matches!(taken, JumpTarget::Va(_) | JumpTarget::Indirect(_)) {
                    let tramp_idx = micro_blocks.len();
                    let jmp = arena.push(Op::Jump(taken), Width::VOID, orig);
                    micro_blocks.push(MicroBlock {
                        label: LocalLabel(tramp_idx as u32),
                        insts: vec![jmp],
                    });
                    taken = JumpTarget::Block(BlockId(tramp_idx as u32));
                }
                if matches!(fallthrough, JumpTarget::Va(_) | JumpTarget::Indirect(_)) {
                    let tramp_idx = micro_blocks.len();
                    let jmp = arena.push(Op::Jump(fallthrough), Width::VOID, orig);
                    micro_blocks.push(MicroBlock {
                        label: LocalLabel(tramp_idx as u32),
                        insts: vec![jmp],
                    });
                    fallthrough = JumpTarget::Block(BlockId(tramp_idx as u32));
                }
                if let Some(br) = arena.branch_mut(bid) {
                    br.taken = taken;
                    br.fallthrough = fallthrough;
                }
            }
            _ => {}
        }
    }

    // Compute deterministic RPO starting from entry_tmp, dropping unreachable micro-blocks.
    let mb_count = micro_blocks.len();
    let mut tmp_succs: Vec<Vec<usize>> = vec![Vec::new(); mb_count];
    for (mi, mb) in micro_blocks.iter().enumerate() {
        if let Some(&last_id) = mb.insts.last()
            && let Some(inst) = arena.inst(last_id)
        {
            inst.op.for_each_target_block(&arena, |t| {
                let ti = t.0 as usize;
                if ti < mb_count && !tmp_succs[mi].contains(&ti) {
                    tmp_succs[mi].push(ti);
                }
            });
        }
    }

    let mut visited = vec![false; mb_count];
    let mut postorder = Vec::with_capacity(mb_count);
    let mut stack: Vec<(usize, usize)> = vec![(entry_tmp, 0)];
    visited[entry_tmp] = true;
    while let Some((node, next_idx)) = stack.last_mut() {
        if *next_idx < tmp_succs[*node].len() {
            let s = tmp_succs[*node][*next_idx];
            *next_idx += 1;
            if !visited[s] {
                visited[s] = true;
                stack.push((s, 0));
            }
        } else {
            postorder.push(*node);
            stack.pop();
        }
    }
    let mut rpo = postorder;
    rpo.reverse();

    // If any reachable block jumps back to entry_tmp, prepend a synthetic empty
    // pre-header bb0 so entry always has zero predecessors in SSA.
    let has_pred_to_entry = rpo.iter().any(|&mi| tmp_succs[mi].contains(&entry_tmp));
    let shift = usize::from(has_pred_to_entry);
    let mut tmp_to_final = vec![BlockId(u32::MAX); mb_count];
    for (idx, &mi) in rpo.iter().enumerate() {
        tmp_to_final[mi] = BlockId((idx + shift) as u32);
    }

    let mut ir = IrFunction::new(entry, fg_ir::Tier::Lir, false, ptr_width, endian);
    ir.arena = arena;
    let total_blocks = rpo.len() + shift;
    ir.blocks = Vec::with_capacity(total_blocks);

    if has_pred_to_entry {
        let pass = ir.arena.intern_pass(fg_ir::PassId::LIFT);
        let jmp = ir.arena.push(
            Op::Jump(JumpTarget::Block(BlockId(1))),
            fg_ir::Width::VOID,
            fg_ir::Origin {
                insns: fg_ir::VaSpan::None,
                pass,
                rewrite_of: None,
            },
        );
        ir.blocks.push(IrBlock {
            id: BlockId(0),
            entry_va: None,
            preds: Vec::new(),
            insts: vec![jmp],
        });
    }

    let remap_target = |t: JumpTarget| -> JumpTarget {
        match t {
            JumpTarget::Block(b) => {
                let mapped = tmp_to_final
                    .get(b.0 as usize)
                    .copied()
                    .unwrap_or(BlockId(u32::MAX));
                JumpTarget::Block(mapped)
            }
            other => other,
        }
    };

    for (idx, &mi) in rpo.iter().enumerate() {
        let id = BlockId((idx + shift) as u32);
        let mut insts = std::mem::take(&mut micro_blocks[mi].insts);
        if let Some(&last_id) = insts.last()
            && let Some(inst) = ir.arena.inst(last_id).copied()
        {
            match inst.op {
                Op::Jump(t) => {
                    let nt = remap_target(t);
                    if let Some(m) = ir.arena.inst_mut(last_id) {
                        m.op = Op::Jump(nt);
                    }
                }
                Op::Branch(bid) => {
                    if let Some(br) = ir.arena.branch_mut(bid) {
                        br.taken = remap_target(br.taken);
                        br.fallthrough = remap_target(br.fallthrough);
                    }
                }
                Op::Switch(sid) => {
                    if let Some(range) = ir.arena.switch(sid).map(|s| s.cases) {
                        for case in ir.arena.switch_cases_mut(range) {
                            case.block = tmp_to_final
                                .get(case.block.0 as usize)
                                .copied()
                                .unwrap_or(BlockId(u32::MAX));
                        }
                    }
                }
                _ => {}
            }
        }
        // Keep block insts trimmed only if needed; micro-block insts already valid.
        let _ = &mut insts;
        ir.blocks.push(IrBlock {
            id,
            entry_va: entry_va_for_label.get(&mi).copied(),
            preds: Vec::new(),
            insts,
        });
    }

    // Populate predecessor lists deterministically in ascending BlockId order.
    let mut preds_sets: Vec<BTreeSet<BlockId>> = vec![BTreeSet::new(); ir.blocks.len()];
    for block in &ir.blocks {
        if let Some(&last_id) = block.insts.last()
            && let Some(inst) = ir.arena.inst(last_id)
        {
            inst.op.for_each_target_block(&ir.arena, |t| {
                if (t.0 as usize) < preds_sets.len() {
                    preds_sets[t.0 as usize].insert(block.id);
                }
            });
        }
    }
    for (bi, set) in preds_sets.into_iter().enumerate() {
        ir.blocks[bi].preds = set.into_iter().collect();
    }

    if opts.prune_local_dead_flags {
        stats.dead_flags_pruned = ir.prune_local_dead_flags();
    }

    stats.ir_blocks = ir.blocks.len();
    for block in &ir.blocks {
        for &vid in &block.insts {
            if let Some(inst) = ir.arena.inst(vid)
                && matches!(inst.op, Op::Intrinsic(_))
            {
                stats.intrinsics += 1;
            }
        }
    }

    let lir = LirFunction::try_from_ir(ir).expect("lift_function always emits Tier::Lir");
    (lir, stats)
}
