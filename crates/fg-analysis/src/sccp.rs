// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Wegman & Zadeck (TOPLAS 1991) Sparse Conditional Constant Propagation
//! (`mir.sccp`) over SSA [`IrFunction`]s, with optional read-only binary data
//! (`.rodata` / `.rdata`) constant-load folding, constant `Op::Branch` and
//! `Op::Switch` folding, and unreachable CFG / trivial-`Phi` pruning.

use fg_core::{Endian, Va};
use fg_ir::{
    AddrSpace, BlockId, EvalVal, ExplainEntry, ExplainLog, FormatOptions, Inst, IrArena,
    IrFunction, JumpTarget, Op, Origin, PassId, RegisterFile, VaSpan, ValId, Width, eval_pure_op,
    format_inst,
};
use fg_loader::LoadedBinary;
use std::collections::BTreeSet;

const NONE_VAL: ValId = ValId(u32::MAX);

/// Reusable read-only binary segment view for folding non-relocated constant
/// loads (such as x86-64 `[rip + .LC0]` and AArch64 `adrp + ldr` scalar FP
/// literals) inside [`run_sccp`].
pub struct RodataImage<'a> {
    /// Non-writable (`read && !write`), file-backed segments sorted by start VA.
    regions: Vec<(u64, u64, &'a [u8])>,
    /// Sorted relocation virtual addresses (any load overlapping `[rva .. rva + 16)`
    /// is conservatively excluded from constant folding).
    relocs: Vec<u64>,
}

impl<'a> RodataImage<'a> {
    /// Builds a read-only segment and relocation index from `bin` and `file`.
    pub fn new(bin: &LoadedBinary, file: &'a [u8]) -> RodataImage<'a> {
        let mut regions: Vec<(u64, u64, &'a [u8])> = bin
            .segments
            .iter()
            .filter(|s| s.perms.read && !s.perms.write && s.file_size > 0)
            .filter_map(|s| {
                let start = usize::try_from(s.file_offset.0).ok()?;
                let len = usize::try_from(s.file_size.min(s.mem_size)).ok()?;
                let bytes = file.get(start..start.checked_add(len)?)?;
                Some((s.va.0, bytes.len() as u64, bytes))
            })
            .collect();
        regions.sort_unstable_by_key(|r| r.0);

        let mut relocs: Vec<u64> = bin
            .relocations
            .iter()
            .filter_map(|r| r.va.map(|v| v.0))
            .collect();
        relocs.sort_unstable();
        relocs.dedup();

        RodataImage { regions, relocs }
    }

    /// Builds a [`RodataImage`] directly from `(start_va, bytes)` read-only
    /// slices and relocation addresses (useful for unit tests).
    pub fn from_parts(regions: Vec<(u64, &'a [u8])>, mut relocs: Vec<u64>) -> RodataImage<'a> {
        let mut sorted: Vec<(u64, u64, &'a [u8])> = regions
            .into_iter()
            .filter(|(_, b)| !b.is_empty())
            .map(|(va, b)| (va, b.len() as u64, b))
            .collect();
        sorted.sort_unstable_by_key(|r| r.0);
        relocs.sort_unstable();
        relocs.dedup();
        RodataImage {
            regions: sorted,
            relocs,
        }
    }

    /// Reads a constant `width`-bit value from `[addr .. addr + bytes)` if the
    /// entire range lies within a single read-only file-backed segment and
    /// overlaps no relocations.
    pub fn read_const(&self, addr: u64, width: Width, endian: Endian) -> Option<u128> {
        let nbytes = u64::from(width.bytes()?);
        let end = addr.checked_add(nbytes)?;

        // Check for any relocation within `[addr.saturating_sub(15) .. end)`.
        let lo_check = addr.saturating_sub(15);
        let idx = self.relocs.partition_point(|&r| r < lo_check);
        if let Some(&rva) = self.relocs.get(idx)
            && rva < end
        {
            return None;
        }

        // Binary-search read-only segment containing `addr`.
        let seg_idx = self.regions.partition_point(|r| r.0 <= addr);
        if seg_idx == 0 {
            return None;
        }
        let &(base, len, bytes) = &self.regions[seg_idx - 1];
        let seg_end = base.checked_add(len)?;
        if end > seg_end {
            return None;
        }
        let off = (addr - base) as usize;
        let slice = bytes.get(off..off + nbytes as usize)?;
        let mut bits = 0u128;
        for (i, &b) in slice.iter().enumerate() {
            let shift = match endian {
                Endian::Little => i * 8,
                Endian::Big => (slice.len() - 1 - i) * 8,
            };
            bits |= u128::from(b) << shift;
        }
        Some(bits & width.mask_u128())
    }
}

/// Options controlling [`run_sccp`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SccpOptions {
    /// Fold constant-address `Op::Load`s from non-relocated read-only segments.
    pub fold_rodata_loads: bool,
}

impl Default for SccpOptions {
    fn default() -> SccpOptions {
        SccpOptions {
            fold_rodata_loads: true,
        }
    }
}

/// Summary metrics returned by [`run_sccp`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SccpStats {
    /// Pure instructions folded to constants.
    pub consts_folded: usize,
    /// Read-only binary data loads folded to constants.
    pub rodata_loads_folded: usize,
    /// Conditional branches folded to unconditional jumps.
    pub branches_folded: usize,
    /// Jump-table switches folded to direct jumps.
    pub switches_folded: usize,
    /// Unreachable basic blocks pruned.
    pub blocks_pruned: usize,
    /// Phi nodes folded to constants or trivial single inputs.
    pub phis_folded: usize,
    /// True if the function IR was modified.
    pub changed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lattice {
    Top,
    Const(u128),
    Overdefined,
}

impl Lattice {
    #[inline]
    fn meet(self, other: Lattice) -> Lattice {
        match (self, other) {
            (Lattice::Top, x) | (x, Lattice::Top) => x,
            (Lattice::Const(a), Lattice::Const(b)) if a == b => Lattice::Const(a),
            _ => Lattice::Overdefined,
        }
    }
}

/// Runs Wegman & Zadeck Sparse Conditional Constant Propagation (`mir.sccp`)
/// over an SSA [`IrFunction`], folding integer and IEEE-754 scalar FP
/// constants, optional `.rodata` loads, constant `Op::Branch`/`Op::Switch`
/// terminators, and pruning unreachable blocks and dead CFG edges while
/// preserving strict SSA invariants.
pub fn run_sccp(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    rodata: Option<&RodataImage<'_>>,
    opts: &SccpOptions,
    log: &mut ExplainLog,
) -> SccpStats {
    run_sccp_with_block_map(ir, rf, rodata, opts, log).0
}

/// Same as [`run_sccp`], also returning the `old_block -> new_block` mapping
/// (`BlockId(u32::MAX)` for pruned blocks) whenever CFG pruning/renumbering ran.
pub(crate) fn run_sccp_with_block_map(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    rodata: Option<&RodataImage<'_>>,
    opts: &SccpOptions,
    log: &mut ExplainLog,
) -> (SccpStats, Option<Vec<BlockId>>) {
    let mut stats = SccpStats::default();
    if !ir.is_ssa || ir.blocks.is_empty() {
        return (stats, None);
    }

    let n_blocks = ir.blocks.len();
    let n_vals = ir.arena.len();

    // 1. Build flat CSR def-use table and `def_block` in 2 linear passes.
    let mut def_block = vec![u32::MAX; n_vals];
    let mut use_counts = vec![0u32; n_vals];
    for (bi, block) in ir.blocks.iter().enumerate() {
        for &vid in &block.insts {
            let idx = vid.0 as usize;
            if idx < n_vals {
                def_block[idx] = bi as u32;
            }
            if let Some(inst) = ir.arena.inst(vid) {
                inst.op.for_each_use(&ir.arena, |u| {
                    if let Some(c) = use_counts.get_mut(u.0 as usize) {
                        *c = c.saturating_add(1);
                    }
                });
            }
        }
    }
    let mut use_offsets = vec![0u32; n_vals + 1];
    let mut total_uses = 0u32;
    for i in 0..n_vals {
        use_offsets[i] = total_uses;
        total_uses = total_uses.saturating_add(use_counts[i]);
    }
    use_offsets[n_vals] = total_uses;
    let mut use_list = vec![NONE_VAL; total_uses as usize];
    let mut cursor = use_offsets[..n_vals].to_vec();
    for block in &ir.blocks {
        for &vid in &block.insts {
            if let Some(inst) = ir.arena.inst(vid) {
                inst.op.for_each_use(&ir.arena, |u| {
                    let idx = u.0 as usize;
                    if idx < n_vals {
                        let pos = cursor[idx] as usize;
                        if pos < use_list.len() {
                            use_list[pos] = vid;
                            cursor[idx] += 1;
                        }
                    }
                });
            }
        }
    }

    // 2. Build flat incoming-edge table matching `block.preds` 1:1.
    let mut pred_edge_offset = vec![0u32; n_blocks + 1];
    let mut total_edges = 0u32;
    for (bi, block) in ir.blocks.iter().enumerate() {
        pred_edge_offset[bi] = total_edges;
        total_edges = total_edges.saturating_add(block.preds.len() as u32);
    }
    pred_edge_offset[n_blocks] = total_edges;
    let mut edge_exec = vec![false; total_edges as usize];

    let mut block_exec = vec![false; n_blocks];
    let mut lattice = vec![Lattice::Top; n_vals];
    let mut cfg_worklist: Vec<(Option<usize>, usize)> = vec![(None, 0)];
    let mut ssa_worklist: Vec<ValId> = Vec::new();

    // Helper: mark edge `(from -> to)` executable if not already marked.
    let mark_edge = |from: usize,
                     to: usize,
                     ir: &IrFunction,
                     pred_edge_offset: &[u32],
                     edge_exec: &mut [bool],
                     cfg_worklist: &mut Vec<(Option<usize>, usize)>| {
        if to >= n_blocks {
            return;
        }
        if let Some(pos) = ir.blocks[to]
            .preds
            .iter()
            .position(|p| p.0 as usize == from)
        {
            let eidx = pred_edge_offset[to] as usize + pos;
            if !edge_exec[eidx] {
                edge_exec[eidx] = true;
                cfg_worklist.push((Some(from), to));
            }
        }
    };

    // 3. Wegman & Zadeck two-worklist fixpoint.
    while !cfg_worklist.is_empty() || !ssa_worklist.is_empty() {
        while let Some((_from, bb)) = cfg_worklist.pop() {
            let first_visit = !block_exec[bb];
            block_exec[bb] = true;
            for &vid in &ir.blocks[bb].insts {
                let Some(inst) = ir.arena.inst(vid) else {
                    continue;
                };
                if matches!(inst.op, Op::Phi(_)) {
                    let new_v = eval_phi(inst.op, bb, ir, &pred_edge_offset, &edge_exec, &lattice);
                    if update_lattice(&mut lattice, vid, new_v) {
                        ssa_worklist.push(vid);
                    }
                } else if first_visit {
                    visit_non_phi(
                        vid,
                        bb,
                        ir,
                        rodata,
                        opts,
                        &mut lattice,
                        &pred_edge_offset,
                        &mut edge_exec,
                        &mut cfg_worklist,
                        &mut ssa_worklist,
                        &mark_edge,
                    );
                } else {
                    break;
                }
            }
        }

        while let Some(def_v) = ssa_worklist.pop() {
            let di = def_v.0 as usize;
            if di >= n_vals {
                continue;
            }
            let start = use_offsets[di] as usize;
            let end = use_offsets[di + 1] as usize;
            for &user in &use_list[start..end] {
                let ui = user.0 as usize;
                if ui >= n_vals {
                    continue;
                }
                let ubb = def_block[ui] as usize;
                if ubb >= n_blocks || !block_exec[ubb] {
                    continue;
                }
                let Some(inst) = ir.arena.inst(user) else {
                    continue;
                };
                if matches!(inst.op, Op::Phi(_)) {
                    let new_v = eval_phi(inst.op, ubb, ir, &pred_edge_offset, &edge_exec, &lattice);
                    if update_lattice(&mut lattice, user, new_v) {
                        ssa_worklist.push(user);
                    }
                } else {
                    visit_non_phi(
                        user,
                        ubb,
                        ir,
                        rodata,
                        opts,
                        &mut lattice,
                        &pred_edge_offset,
                        &mut edge_exec,
                        &mut cfg_worklist,
                        &mut ssa_worklist,
                        &mark_edge,
                    );
                }
            }
        }
    }

    // 4. Rewrite constants and fold constant Branch/Switch terminators.
    let pass_idx = ir.arena.intern_pass(PassId::MIR_SCCP);
    let fmt_opts = FormatOptions::default();
    let mut cfg_changed = block_exec.iter().any(|&e| !e);

    for bi in 0..n_blocks {
        if !block_exec[bi] {
            continue;
        }
        let bid = ir.blocks[bi].id;
        let mut folded_phis_to_move: Vec<ValId> = Vec::new();
        let len = ir.blocks[bi].insts.len();

        for i in 0..len {
            let vid = ir.blocks[bi].insts[i];
            let Some(inst) = ir.arena.inst(vid).copied() else {
                continue;
            };
            match inst.op {
                Op::Const(_) | Op::Const128(_) | Op::Undef | Op::Param { .. } | Op::Read(_) => {}
                Op::Branch(br_id) => {
                    if let Some(br) = ir.arena.branch(br_id).copied()
                        && let Lattice::Const(c) = lattice
                            .get(br.cond.0 as usize)
                            .copied()
                            .unwrap_or(Lattice::Overdefined)
                    {
                        let target = if c != 0 { br.taken } else { br.fallthrough };
                        let before_s = if log.is_enabled() {
                            format_inst(vid, &ir.arena, rf, &fmt_opts)
                        } else {
                            String::new()
                        };
                        let old_orig = ir.arena.origin(vid).unwrap_or(Origin {
                            insns: VaSpan::None,
                            pass: pass_idx,
                            rewrite_of: None,
                        });
                        ir.arena.replace_inst(
                            vid,
                            Inst {
                                op: Op::Jump(target),
                                width: Width::VOID,
                            },
                            Origin {
                                insns: old_orig.insns,
                                pass: pass_idx,
                                rewrite_of: Some(vid),
                            },
                        );
                        stats.branches_folded += 1;
                        stats.changed = true;
                        cfg_changed = true;
                        log.record(|| ExplainEntry {
                            pass: PassId::MIR_SCCP,
                            block: Some(bid),
                            insns: ir.arena.origin_vas(old_orig.insns),
                            before: before_s,
                            after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                            reason: if c != 0 {
                                "branch condition proven constant true".into()
                            } else {
                                "branch condition proven constant false".into()
                            },
                        });
                    }
                }
                Op::Switch(sw_id) => {
                    if let Some(sw) = ir.arena.switch(sw_id).copied()
                        && let Lattice::Const(addr) = lattice
                            .get(sw.target.0 as usize)
                            .copied()
                            .unwrap_or(Lattice::Overdefined)
                        && addr <= u64::MAX as u128
                    {
                        let va = Va(addr as u64);
                        let cases = ir.arena.switch_cases(sw.cases);
                        let target = match cases.binary_search_by_key(&va, |c| c.va) {
                            Ok(idx) => JumpTarget::Block(cases[idx].block),
                            Err(_) => JumpTarget::Va(va),
                        };
                        let before_s = if log.is_enabled() {
                            format_inst(vid, &ir.arena, rf, &fmt_opts)
                        } else {
                            String::new()
                        };
                        let old_orig = ir.arena.origin(vid).unwrap_or(Origin {
                            insns: VaSpan::None,
                            pass: pass_idx,
                            rewrite_of: None,
                        });
                        ir.arena.replace_inst(
                            vid,
                            Inst {
                                op: Op::Jump(target),
                                width: Width::VOID,
                            },
                            Origin {
                                insns: old_orig.insns,
                                pass: pass_idx,
                                rewrite_of: Some(vid),
                            },
                        );
                        stats.switches_folded += 1;
                        stats.changed = true;
                        cfg_changed = true;
                        log.record(|| ExplainEntry {
                            pass: PassId::MIR_SCCP,
                            block: Some(bid),
                            insns: ir.arena.origin_vas(old_orig.insns),
                            before: before_s,
                            after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                            reason: format!("switch target proven constant 0x{:x}", va.0),
                        });
                    }
                }
                Op::Load {
                    addr,
                    space: AddrSpace::Ram,
                    ..
                } => {
                    if opts.fold_rodata_loads
                        && rodata.is_some()
                        && let Lattice::Const(val) = lattice
                            .get(vid.0 as usize)
                            .copied()
                            .unwrap_or(Lattice::Overdefined)
                    {
                        let ro_va = match lattice.get(addr.0 as usize).copied() {
                            Some(Lattice::Const(a)) => a as u64,
                            _ => 0,
                        };
                        let before_s = if log.is_enabled() {
                            format_inst(vid, &ir.arena, rf, &fmt_opts)
                        } else {
                            String::new()
                        };
                        let old_orig = ir.arena.origin(vid).unwrap_or(Origin {
                            insns: VaSpan::None,
                            pass: pass_idx,
                            rewrite_of: None,
                        });
                        let new_op = make_const_op(&mut ir.arena, inst.width, val);
                        ir.arena.replace_inst(
                            vid,
                            Inst {
                                op: new_op,
                                width: inst.width,
                            },
                            Origin {
                                insns: old_orig.insns,
                                pass: pass_idx,
                                rewrite_of: Some(vid),
                            },
                        );
                        stats.rodata_loads_folded += 1;
                        stats.changed = true;
                        log.record(|| ExplainEntry {
                            pass: PassId::MIR_SCCP,
                            block: Some(bid),
                            insns: ir.arena.origin_vas(old_orig.insns),
                            before: before_s,
                            after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                            reason: format!("folded read-only data load at 0x{ro_va:x}"),
                        });
                    }
                }
                Op::Phi(_) => {
                    if let Lattice::Const(val) = lattice
                        .get(vid.0 as usize)
                        .copied()
                        .unwrap_or(Lattice::Overdefined)
                    {
                        let before_s = if log.is_enabled() {
                            format_inst(vid, &ir.arena, rf, &fmt_opts)
                        } else {
                            String::new()
                        };
                        let old_orig = ir.arena.origin(vid).unwrap_or(Origin {
                            insns: VaSpan::None,
                            pass: pass_idx,
                            rewrite_of: None,
                        });
                        let new_op = make_const_op(&mut ir.arena, inst.width, val);
                        ir.arena.replace_inst(
                            vid,
                            Inst {
                                op: new_op,
                                width: inst.width,
                            },
                            Origin {
                                insns: old_orig.insns,
                                pass: pass_idx,
                                rewrite_of: Some(vid),
                            },
                        );
                        folded_phis_to_move.push(vid);
                        stats.phis_folded += 1;
                        stats.changed = true;
                        log.record(|| ExplainEntry {
                            pass: PassId::MIR_SCCP,
                            block: Some(bid),
                            insns: ir.arena.origin_vas(old_orig.insns),
                            before: before_s,
                            after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                            reason: "phi node proven constant across executable edges".into(),
                        });
                    }
                }
                op if !inst.width.is_void() && op.is_pure(&ir.arena) => {
                    if let Lattice::Const(val) = lattice
                        .get(vid.0 as usize)
                        .copied()
                        .unwrap_or(Lattice::Overdefined)
                    {
                        let before_s = if log.is_enabled() {
                            format_inst(vid, &ir.arena, rf, &fmt_opts)
                        } else {
                            String::new()
                        };
                        let old_orig = ir.arena.origin(vid).unwrap_or(Origin {
                            insns: VaSpan::None,
                            pass: pass_idx,
                            rewrite_of: None,
                        });
                        let new_op = make_const_op(&mut ir.arena, inst.width, val);
                        ir.arena.replace_inst(
                            vid,
                            Inst {
                                op: new_op,
                                width: inst.width,
                            },
                            Origin {
                                insns: old_orig.insns,
                                pass: pass_idx,
                                rewrite_of: Some(vid),
                            },
                        );
                        stats.consts_folded += 1;
                        stats.changed = true;
                        log.record(|| ExplainEntry {
                            pass: PassId::MIR_SCCP,
                            block: Some(bid),
                            insns: ir.arena.origin_vas(old_orig.insns),
                            before: before_s,
                            after: format_inst(vid, &ir.arena, rf, &fmt_opts),
                            reason: "folded pure operation to constant".into(),
                        });
                    }
                }
                _ => {}
            }
        }

        // Move any folded Phi constants immediately AFTER remaining Phi nodes so
        // `verify_ssa`'s "all phis at block head" invariant always holds.
        if !folded_phis_to_move.is_empty() {
            let moved: BTreeSet<ValId> = folded_phis_to_move.iter().copied().collect();
            let old = std::mem::take(&mut ir.blocks[bi].insts);
            let mut phis = Vec::new();
            let mut rest = Vec::with_capacity(old.len());
            for v in old {
                if moved.contains(&v) {
                    continue;
                }
                if matches!(ir.arena.inst(v).map(|i| i.op), Some(Op::Phi(_))) {
                    phis.push(v);
                } else {
                    rest.push(v);
                }
            }
            let mut rebuilt =
                Vec::with_capacity(phis.len() + folded_phis_to_move.len() + rest.len());
            rebuilt.extend(phis);
            rebuilt.extend(folded_phis_to_move);
            rebuilt.extend(rest);
            ir.blocks[bi].insts = rebuilt;
        }
    }

    // 5. Prune unreachable blocks, dead CFG predecessor edges, and trivial Phis.
    let mut block_map = None;
    if cfg_changed {
        let (pruned, trivial_phis, old_to_new) = prune_unreachable_cfg(ir, rf, log);
        stats.blocks_pruned += pruned;
        stats.phis_folded += trivial_phis;
        if pruned > 0 || trivial_phis > 0 {
            stats.changed = true;
        }
        block_map = Some(old_to_new);
    }

    (stats, block_map)
}

#[inline]
fn make_const_op(arena: &mut IrArena, width: Width, val: u128) -> Op {
    let masked = val & width.mask_u128();
    if width.bits() <= 64 {
        Op::Const(masked as u64)
    } else {
        Op::Const128(arena.push_const128(masked))
    }
}

#[inline]
fn update_lattice(lattice: &mut [Lattice], vid: ValId, new_v: Lattice) -> bool {
    let idx = vid.0 as usize;
    if idx >= lattice.len() {
        return false;
    }
    let merged = lattice[idx].meet(new_v);
    if merged != lattice[idx] {
        lattice[idx] = merged;
        true
    } else {
        false
    }
}

fn eval_phi(
    op: Op,
    bb: usize,
    ir: &IrFunction,
    pred_edge_offset: &[u32],
    edge_exec: &[bool],
    lattice: &[Lattice],
) -> Lattice {
    let Op::Phi(range) = op else {
        return Lattice::Overdefined;
    };
    let args = ir.arena.args(range);
    let base = pred_edge_offset[bb] as usize;
    let mut acc = Lattice::Top;
    for (i, &arg) in args.iter().enumerate() {
        if edge_exec.get(base + i).copied().unwrap_or(false) {
            let lv = lattice
                .get(arg.0 as usize)
                .copied()
                .unwrap_or(Lattice::Overdefined);
            acc = acc.meet(lv);
            if acc == Lattice::Overdefined {
                break;
            }
        }
    }
    acc
}

#[allow(clippy::too_many_arguments)]
fn visit_non_phi(
    vid: ValId,
    bb: usize,
    ir: &IrFunction,
    rodata: Option<&RodataImage<'_>>,
    opts: &SccpOptions,
    lattice: &mut [Lattice],
    pred_edge_offset: &[u32],
    edge_exec: &mut [bool],
    cfg_worklist: &mut Vec<(Option<usize>, usize)>,
    ssa_worklist: &mut Vec<ValId>,
    mark_edge: &impl Fn(
        usize,
        usize,
        &IrFunction,
        &[u32],
        &mut [bool],
        &mut Vec<(Option<usize>, usize)>,
    ),
) {
    let Some(inst) = ir.arena.inst(vid) else {
        return;
    };
    match inst.op {
        Op::Jump(JumpTarget::Block(t)) => {
            mark_edge(
                bb,
                t.0 as usize,
                ir,
                pred_edge_offset,
                edge_exec,
                cfg_worklist,
            );
        }
        Op::Branch(bid) => {
            if let Some(br) = ir.arena.branch(bid) {
                let cv = lattice
                    .get(br.cond.0 as usize)
                    .copied()
                    .unwrap_or(Lattice::Overdefined);
                match cv {
                    Lattice::Top => {}
                    Lattice::Const(c) => {
                        let target = if c != 0 { br.taken } else { br.fallthrough };
                        if let JumpTarget::Block(t) = target {
                            mark_edge(
                                bb,
                                t.0 as usize,
                                ir,
                                pred_edge_offset,
                                edge_exec,
                                cfg_worklist,
                            );
                        }
                    }
                    Lattice::Overdefined => {
                        if let JumpTarget::Block(t) = br.taken {
                            mark_edge(
                                bb,
                                t.0 as usize,
                                ir,
                                pred_edge_offset,
                                edge_exec,
                                cfg_worklist,
                            );
                        }
                        if let JumpTarget::Block(f) = br.fallthrough {
                            mark_edge(
                                bb,
                                f.0 as usize,
                                ir,
                                pred_edge_offset,
                                edge_exec,
                                cfg_worklist,
                            );
                        }
                    }
                }
            }
        }
        Op::Switch(sid) => {
            if let Some(sw) = ir.arena.switch(sid) {
                let tv = lattice
                    .get(sw.target.0 as usize)
                    .copied()
                    .unwrap_or(Lattice::Overdefined);
                let cases = ir.arena.switch_cases(sw.cases);
                match tv {
                    Lattice::Top => {}
                    Lattice::Const(addr) => {
                        if addr <= u64::MAX as u128
                            && let Ok(idx) = cases.binary_search_by_key(&Va(addr as u64), |c| c.va)
                        {
                            mark_edge(
                                bb,
                                cases[idx].block.0 as usize,
                                ir,
                                pred_edge_offset,
                                edge_exec,
                                cfg_worklist,
                            );
                        }
                    }
                    Lattice::Overdefined => {
                        for case in cases {
                            mark_edge(
                                bb,
                                case.block.0 as usize,
                                ir,
                                pred_edge_offset,
                                edge_exec,
                                cfg_worklist,
                            );
                        }
                    }
                }
            }
        }
        Op::Ret | Op::Trap(_) | Op::Jump(_) | Op::Store { .. } | Op::Write { .. } => {}
        _ => {
            let new_v = eval_op_lattice(inst.op, inst.width, &ir.arena, rodata, opts, lattice);
            if update_lattice(lattice, vid, new_v) {
                ssa_worklist.push(vid);
            }
        }
    }
}

fn eval_op_lattice(
    op: Op,
    width: Width,
    arena: &IrArena,
    rodata: Option<&RodataImage<'_>>,
    opts: &SccpOptions,
    lattice: &[Lattice],
) -> Lattice {
    let get = |id: ValId| {
        lattice
            .get(id.0 as usize)
            .copied()
            .unwrap_or(Lattice::Overdefined)
    };
    match op {
        Op::Const(c) => Lattice::Const(u128::from(c) & width.mask_u128()),
        Op::Const128(cid) => match arena.const128(cid) {
            Some(c) => Lattice::Const(c & width.mask_u128()),
            None => Lattice::Overdefined,
        },
        Op::Undef | Op::Param { .. } | Op::Read(_) | Op::Call(_) | Op::Intrinsic(_) => {
            Lattice::Overdefined
        }
        Op::Load {
            addr,
            space: AddrSpace::Ram,
            endian,
        } => {
            if !opts.fold_rodata_loads {
                return Lattice::Overdefined;
            }
            let Some(ro) = rodata else {
                return Lattice::Overdefined;
            };
            match get(addr) {
                Lattice::Top => Lattice::Top,
                Lattice::Const(a) if a <= u64::MAX as u128 => ro
                    .read_const(a as u64, width, endian)
                    .map_or(Lattice::Overdefined, Lattice::Const),
                _ => Lattice::Overdefined,
            }
        }
        Op::Load { .. } => Lattice::Overdefined,
        Op::Select {
            cond,
            if_true,
            if_false,
        } => match get(cond) {
            Lattice::Top => Lattice::Top,
            Lattice::Const(c) => {
                if c != 0 {
                    get(if_true)
                } else {
                    get(if_false)
                }
            }
            Lattice::Overdefined => Lattice::Overdefined,
        },
        Op::And(a, b) => match (get(a), get(b)) {
            (Lattice::Const(0), Lattice::Overdefined)
            | (Lattice::Overdefined, Lattice::Const(0)) => Lattice::Const(0),
            (Lattice::Const(x), Lattice::Const(y)) => Lattice::Const((x & y) & width.mask_u128()),
            (Lattice::Top, _) | (_, Lattice::Top) => Lattice::Top,
            _ => Lattice::Overdefined,
        },
        Op::Or(a, b) => {
            let mask = width.mask_u128();
            match (get(a), get(b)) {
                (Lattice::Const(c), Lattice::Overdefined)
                | (Lattice::Overdefined, Lattice::Const(c))
                    if c == mask =>
                {
                    Lattice::Const(mask)
                }
                (Lattice::Const(x), Lattice::Const(y)) => Lattice::Const((x | y) & mask),
                (Lattice::Top, _) | (_, Lattice::Top) => Lattice::Top,
                _ => Lattice::Overdefined,
            }
        }
        _ => {
            if width.is_void() || !op.is_pure(arena) {
                return Lattice::Overdefined;
            }
            let mut any_top = false;
            let mut any_over = false;
            op.for_each_use(arena, |u| match get(u) {
                Lattice::Top => any_top = true,
                Lattice::Overdefined => any_over = true,
                Lattice::Const(_) => {}
            });
            if any_over {
                return Lattice::Overdefined;
            }
            if any_top {
                return Lattice::Top;
            }
            // All operands are Const: evaluate via shared silicon-verified `eval_pure_op`.
            match eval_pure_op(op, width, arena, |u| {
                let uw = arena.inst(u).map_or(Width::W64, |i| i.width);
                match get(u) {
                    Lattice::Const(bits) => Ok(EvalVal::defined(uw, bits)),
                    _ => Ok(EvalVal::undefined(uw)),
                }
            }) {
                Ok(Some(v)) if v.is_defined() => Lattice::Const(v.bits),
                _ => Lattice::Overdefined,
            }
        }
    }
}

/// Recomputes reachability from `bb0`, prunes unreachable blocks and dead
/// predecessor edges, updates `Op::Phi` argument slices, eliminates newly
/// trivial phis, and renumbers surviving blocks in deterministic RPO order.
fn prune_unreachable_cfg(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    log: &mut ExplainLog,
) -> (usize, usize, Vec<BlockId>) {
    let old_n = ir.blocks.len();
    if old_n == 0 {
        return (0, 0, Vec::new());
    }

    // Build outgoing block edges from current terminators.
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); old_n];
    for (bi, block) in ir.blocks.iter().enumerate() {
        if let Some(&last) = block.insts.last()
            && let Some(inst) = ir.arena.inst(last)
        {
            inst.op.for_each_target_block(&ir.arena, |t| {
                let ti = t.0 as usize;
                if ti < old_n && !succs[bi].contains(&ti) {
                    succs[bi].push(ti);
                }
            });
        }
    }

    // Iterative DFS post-order from bb0 -> RPO.
    let mut visited = vec![false; old_n];
    let mut postorder = Vec::with_capacity(old_n);
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    visited[0] = true;
    while let Some((b, next_idx)) = stack.last_mut() {
        if *next_idx < succs[*b].len() {
            let s = succs[*b][*next_idx];
            *next_idx += 1;
            if !visited[s] {
                visited[s] = true;
                stack.push((s, 0));
            }
        } else {
            postorder.push(*b);
            stack.pop();
        }
    }
    let mut rpo = postorder;
    rpo.reverse();

    let pruned_blocks = old_n - rpo.len();
    for (bi, &v) in visited.iter().enumerate() {
        if !v {
            let entry_va = ir.blocks[bi].entry_va;
            log.record(|| ExplainEntry {
                pass: PassId::MIR_SCCP,
                block: Some(BlockId(bi as u32)),
                insns: entry_va.into_iter().collect(),
                before: format!("bb{bi}"),
                after: "<pruned>".into(),
                reason: "pruned unreachable block after constant branch/switch folding".into(),
            });
        }
    }

    // Map old block index -> new RPO BlockId.
    let mut old_to_new = vec![BlockId(u32::MAX); old_n];
    for (new_idx, &old_bi) in rpo.iter().enumerate() {
        old_to_new[old_bi] = BlockId(new_idx as u32);
    }

    // Compute exact live incoming edge sets among surviving blocks.
    let mut live_incoming: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); old_n];
    for &old_bi in &rpo {
        for &s in &succs[old_bi] {
            if visited[s] {
                live_incoming[s].insert(old_bi);
            }
        }
    }

    // Update preds & filter Phi args on surviving blocks, tracking newly trivial phis.
    let mut alias: Vec<ValId> = (0..ir.arena.len()).map(|i| ValId(i as u32)).collect();
    let mut dead_phis: BTreeSet<ValId> = BTreeSet::new();
    let mut trivial_phis_folded = 0usize;
    let fmt_opts = FormatOptions::default();

    for &old_bi in &rpo {
        let mut keep_positions = Vec::new();
        let mut new_preds = Vec::new();
        for (pos, &p) in ir.blocks[old_bi].preds.iter().enumerate() {
            let pi = p.0 as usize;
            if pi < old_n && live_incoming[old_bi].contains(&pi) {
                keep_positions.push(pos);
                new_preds.push(old_to_new[pi]);
            }
        }
        let preds_changed = keep_positions.len() != ir.blocks[old_bi].preds.len();
        ir.blocks[old_bi].preds = new_preds;

        if preds_changed {
            let inst_len = ir.blocks[old_bi].insts.len();
            for idx in 0..inst_len {
                let vid = ir.blocks[old_bi].insts[idx];
                let Some(Op::Phi(range)) = ir.arena.inst(vid).map(|i| i.op) else {
                    break;
                };
                let old_args = ir.arena.args(range);
                let filtered: Vec<ValId> = keep_positions
                    .iter()
                    .filter_map(|&p| old_args.get(p).copied())
                    .collect();
                let new_range = ir.arena.push_args(&filtered);
                if let Some(m) = ir.arena.inst_mut(vid) {
                    m.op = Op::Phi(new_range);
                }
            }
        }
    }

    // Iteratively fold trivial Phis exposed by edge removal.
    loop {
        let mut folded_any = false;
        for &old_bi in &rpo {
            let bid = old_to_new[old_bi];
            let inst_len = ir.blocks[old_bi].insts.len();
            for idx in 0..inst_len {
                let vid = ir.blocks[old_bi].insts[idx];
                if dead_phis.contains(&vid) {
                    continue;
                }
                let Some(Op::Phi(range)) = ir.arena.inst(vid).map(|i| i.op) else {
                    break;
                };
                let mut same: Option<ValId> = None;
                let mut trivial = true;
                for &a in ir.arena.args(range) {
                    let ra = resolve_alias_sccp(&mut alias, a);
                    if ra == vid || same == Some(ra) {
                        continue;
                    }
                    if same.is_some() {
                        trivial = false;
                        break;
                    }
                    same = Some(ra);
                }
                if trivial && let Some(repl) = same {
                    let before_s = if log.is_enabled() {
                        format_inst(vid, &ir.arena, rf, &fmt_opts)
                    } else {
                        String::new()
                    };
                    let insns = if log.is_enabled() {
                        ir.arena
                            .origin(vid)
                            .map(|o| ir.arena.origin_vas(o.insns))
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    alias[vid.0 as usize] = repl;
                    dead_phis.insert(vid);
                    trivial_phis_folded += 1;
                    folded_any = true;
                    log.record(|| ExplainEntry {
                        pass: PassId::MIR_SCCP,
                        block: Some(bid),
                        insns,
                        before: before_s,
                        after: format!("v{}", repl.0),
                        reason: "trivial phi eliminated after dead-edge pruning".into(),
                    });
                }
            }
        }
        if !folded_any {
            break;
        }
    }

    // Rebuild blocks in RPO order, remapping all terminator BlockIds and aliases.
    let mut old_blocks = std::mem::take(&mut ir.blocks);
    let mut new_blocks = Vec::with_capacity(rpo.len());
    let mut slots: Vec<Option<fg_ir::IrBlock>> = old_blocks.drain(..).map(Some).collect();

    let remap_target = |t: JumpTarget| -> JumpTarget {
        match t {
            JumpTarget::Block(b) => JumpTarget::Block(
                old_to_new
                    .get(b.0 as usize)
                    .copied()
                    .unwrap_or(BlockId(u32::MAX)),
            ),
            other => other,
        }
    };

    for (new_idx, &old_bi) in rpo.iter().enumerate() {
        let mut blk = slots[old_bi].take().expect("rpo block unique");
        blk.id = BlockId(new_idx as u32);
        if !dead_phis.is_empty() {
            blk.insts.retain(|v| !dead_phis.contains(v));
        }
        // Remap terminator BlockIds.
        if let Some(&last) = blk.insts.last()
            && let Some(inst) = ir.arena.inst(last).copied()
        {
            match inst.op {
                Op::Jump(t) => {
                    let nt = remap_target(t);
                    if let Some(m) = ir.arena.inst_mut(last) {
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
                            case.block = old_to_new
                                .get(case.block.0 as usize)
                                .copied()
                                .unwrap_or(BlockId(u32::MAX));
                        }
                    }
                }
                _ => {}
            }
        }
        // Remap SSA uses through alias table if any trivial phis were folded.
        if !dead_phis.is_empty() {
            for &vid in &blk.insts {
                if let Some(mut op) = ir.arena.inst(vid).map(|i| i.op) {
                    op.remap_uses(&mut ir.arena, |u| resolve_alias_sccp(&mut alias, u));
                    if let Some(m) = ir.arena.inst_mut(vid) {
                        m.op = op;
                    }
                }
            }
        }
        // Keep preds sorted deterministically matching Phi arg order.
        if blk.preds.len() > 1 {
            let mut order: Vec<usize> = (0..blk.preds.len()).collect();
            order.sort_by_key(|&i| blk.preds[i]);
            let already_sorted = order.iter().enumerate().all(|(i, &o)| i == o);
            if !already_sorted {
                blk.preds = order.iter().map(|&i| blk.preds[i]).collect();
                for &vid in &blk.insts {
                    let Some(Op::Phi(range)) = ir.arena.inst(vid).map(|i| i.op) else {
                        break;
                    };
                    let old_args = ir.arena.args(range);
                    let reordered: Vec<ValId> = order
                        .iter()
                        .filter_map(|&i| old_args.get(i).copied())
                        .collect();
                    let new_range = ir.arena.push_args(&reordered);
                    if let Some(m) = ir.arena.inst_mut(vid) {
                        m.op = Op::Phi(new_range);
                    }
                }
            }
        }
        new_blocks.push(blk);
    }

    ir.blocks = new_blocks;
    (pruned_blocks, trivial_phis_folded, old_to_new)
}

fn resolve_alias_sccp(alias: &mut [ValId], mut cur: ValId) -> ValId {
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
