// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Structural and type-width verifier for [`LiftedInsn`] and [`IrFunction`].

use crate::arena::{IrArena, IrFunction};
use crate::lir::LiftedInsn;
use crate::op::{BlockId, JumpTarget, LocalLabel, Op, ValId};
use crate::pass::Tier;
use crate::storage::{Storage, Width};
use std::collections::BTreeSet;
use std::fmt;

/// One structural or typing error reported by the IR verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyError {
    /// Function block containing the error, if applicable.
    pub block: Option<BlockId>,
    /// Micro-block label containing the error, if applicable.
    pub local_label: Option<LocalLabel>,
    /// Offending instruction value ID, if applicable.
    pub val: Option<ValId>,
    /// Human-readable description.
    pub message: String,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(b) = self.block {
            write!(f, "bb{}: ", b.0)?;
        }
        if let Some(l) = self.local_label {
            write!(f, "L{}: ", l.0)?;
        }
        if let Some(v) = self.val {
            write!(f, "v{}: ", v.0)?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for VerifyError {}

/// Verifies every micro-block and instruction of a [`LiftedInsn`].
pub fn verify_lifted_insn(lifted: &LiftedInsn) -> Result<(), Vec<VerifyError>> {
    let mut errs = Vec::new();
    let arena = &lifted.arena;
    if !arena.soa_consistent() {
        errs.push(VerifyError {
            block: None,
            local_label: None,
            val: None,
            message: "arena insts/origins length mismatch".into(),
        });
    }
    if !lifted.ptr_width.is_value() {
        errs.push(VerifyError {
            block: None,
            local_label: None,
            val: None,
            message: format!("invalid ptr_width {}", lifted.ptr_width),
        });
    }
    let label_count = lifted.blocks.len();
    for (bi, block) in lifted.blocks.iter().enumerate() {
        if block.label.0 as usize != bi {
            errs.push(VerifyError {
                block: None,
                local_label: Some(block.label),
                val: None,
                message: format!("micro-block index {bi} has label L{}", block.label.0),
            });
        }
        for (pos, &vid) in block.insts.iter().enumerate() {
            let is_last = pos + 1 == block.insts.len();
            let ctx = VerifyCtx {
                arena,
                ptr_width: lifted.ptr_width,
                tier: Some(Tier::Lir),
                is_ssa: false,
                block: None,
                local_label: Some(block.label),
                block_count: 0,
                label_count,
            };
            verify_inst(&ctx, vid, is_last, &mut errs);
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Verifies every basic block, tier invariant, and instruction of an [`IrFunction`].
pub fn verify_function(ir: &IrFunction) -> Result<(), Vec<VerifyError>> {
    let mut errs = Vec::new();
    let arena = &ir.arena;
    if !arena.soa_consistent() {
        errs.push(VerifyError {
            block: None,
            local_label: None,
            val: None,
            message: "arena insts/origins length mismatch".into(),
        });
    }
    if !ir.ptr_width.is_value() {
        errs.push(VerifyError {
            block: None,
            local_label: None,
            val: None,
            message: format!("invalid ptr_width {}", ir.ptr_width),
        });
    }
    let block_count = ir.blocks.len();
    for (bi, block) in ir.blocks.iter().enumerate() {
        if block.id.0 as usize != bi {
            errs.push(VerifyError {
                block: Some(block.id),
                local_label: None,
                val: None,
                message: format!("block index {bi} has id bb{}", block.id.0),
            });
        }
        for &pred in &block.preds {
            if pred.0 as usize >= block_count {
                errs.push(VerifyError {
                    block: Some(block.id),
                    local_label: None,
                    val: None,
                    message: format!("predecessor bb{} out of range", pred.0),
                });
            }
        }
        let mut seen_non_phi = false;
        for (pos, &vid) in block.insts.iter().enumerate() {
            let is_last = pos + 1 == block.insts.len();
            if let Some(inst) = arena.inst(vid) {
                match inst.op {
                    Op::Phi(range) => {
                        if !ir.is_ssa {
                            errs.push(VerifyError {
                                block: Some(block.id),
                                local_label: None,
                                val: Some(vid),
                                message: "phi node is only allowed in SSA form".into(),
                            });
                        } else {
                            if block.preds.is_empty() {
                                errs.push(VerifyError {
                                    block: Some(block.id),
                                    local_label: None,
                                    val: Some(vid),
                                    message:
                                        "phi node is not allowed in a block with no predecessors"
                                            .into(),
                                });
                            }
                            if seen_non_phi {
                                errs.push(VerifyError {
                                    block: Some(block.id),
                                    local_label: None,
                                    val: Some(vid),
                                    message: "phi node must appear at the start of the block"
                                        .into(),
                                });
                            }
                            if usize::from(range.len) != block.preds.len() {
                                errs.push(VerifyError {
                                    block: Some(block.id),
                                    local_label: None,
                                    val: Some(vid),
                                    message: format!(
                                        "phi has {} args, block has {} predecessors",
                                        range.len,
                                        block.preds.len()
                                    ),
                                });
                            }
                        }
                    }
                    _ => seen_non_phi = true,
                }
            }
            let ctx = VerifyCtx {
                arena,
                ptr_width: ir.ptr_width,
                tier: Some(ir.tier),
                is_ssa: ir.is_ssa,
                block: Some(block.id),
                local_label: None,
                block_count,
                label_count: 0,
            };
            verify_inst(&ctx, vid, is_last, &mut errs);
        }
    }
    if ir.is_ssa {
        verify_ssa_invariants(ir, &mut errs);
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Strictly verifies structural, dominance, CFG-symmetry, single-definition,
/// and boundary-only storage invariants on an SSA [`IrFunction`].
pub fn verify_ssa(ir: &IrFunction) -> Result<(), Vec<VerifyError>> {
    if !ir.is_ssa {
        return Err(vec![err(None, None, None, "function is not marked as SSA")]);
    }
    verify_function(ir)
}

fn verify_ssa_invariants(ir: &IrFunction, errs: &mut Vec<VerifyError>) {
    let block_count = ir.blocks.len();
    if block_count == 0 {
        return;
    }
    let arena = &ir.arena;
    let arena_len = arena.len();

    // 1. Single definition table and boundary-only storage discipline.
    let mut def_loc: Vec<Option<(usize, usize)>> = vec![None; arena_len];
    let mut write_flags: Vec<u8> = Vec::new();
    for (bi, block) in ir.blocks.iter().enumerate() {
        let bid = Some(block.id);
        let n = block.insts.len();
        let mut write_ok = false;
        let mut allow_flag_write = false;
        write_flags.clear();
        write_flags.resize(n, 0);
        for (pos, &vid) in block.insts.iter().enumerate().rev() {
            if let Some(inst) = arena.inst(vid) {
                match inst.op {
                    Op::Call(_) | Op::Intrinsic(_) => {
                        write_ok = true;
                        allow_flag_write = true;
                    }
                    Op::Ret
                    | Op::Trap(_)
                    | Op::Jump(JumpTarget::Va(_) | JumpTarget::Indirect(_)) => {
                        write_ok = true;
                        allow_flag_write = false;
                    }
                    Op::Write { .. } => {
                        write_flags[pos] = u8::from(write_ok) | (u8::from(allow_flag_write) << 1);
                    }
                    _ => {
                        write_ok = false;
                        allow_flag_write = false;
                    }
                }
            } else {
                write_ok = false;
                allow_flag_write = false;
            }
        }

        let mut seen_non_read = false;
        let mut after_barrier = false;
        for (pos, &vid) in block.insts.iter().enumerate() {
            if let Some(slot) = def_loc.get_mut(vid.0 as usize) {
                if slot.is_some() {
                    errs.push(err(
                        bid,
                        None,
                        Some(vid),
                        "value is defined more than once in SSA",
                    ));
                } else {
                    *slot = Some((bi, pos));
                }
            }
            let Some(inst) = arena.inst(vid) else {
                continue;
            };
            match inst.op {
                Op::Read(Storage::Temp(_))
                | Op::Write {
                    dst: Storage::Temp(_),
                    ..
                } => {
                    errs.push(err(
                        bid,
                        None,
                        Some(vid),
                        "temporary storage is not allowed in SSA",
                    ));
                }
                Op::Write { dst, .. } => {
                    if (write_flags[pos] & 1) == 0 {
                        errs.push(err(
                            bid,
                            None,
                            Some(vid),
                            "write in SSA must be immediately before a call, intrinsic, or exit terminator",
                        ));
                    } else if matches!(dst, Storage::Flag(_)) && (write_flags[pos] & 2) == 0 {
                        errs.push(err(
                            bid,
                            None,
                            Some(vid),
                            "flag write in SSA is only allowed immediately before a call or intrinsic",
                        ));
                    }
                }
                Op::Read(Storage::Reg(_) | Storage::Flag(_)) => {
                    let ok = (bi == 0 && !seen_non_read) || after_barrier;
                    if !ok {
                        errs.push(err(
                            bid,
                            None,
                            Some(vid),
                            "read in SSA must be at entry of bb0 or immediately after a call/intrinsic",
                        ));
                    }
                }
                _ => {}
            }
            match inst.op {
                Op::Read(Storage::Reg(_) | Storage::Flag(_)) => {}
                Op::Call(_) | Op::Intrinsic(_) => {
                    seen_non_read = true;
                    after_barrier = true;
                }
                _ => {
                    seen_non_read = true;
                    after_barrier = false;
                }
            }
        }
    }

    // 2. Build outgoing edges and verify CFG symmetry + reachability from bb0.
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); block_count];
    let mut expected_preds: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); block_count];
    for (bi, block) in ir.blocks.iter().enumerate() {
        let Some(&last) = block.insts.last() else {
            continue;
        };
        let Some(inst) = arena.inst(last) else {
            continue;
        };
        inst.op.for_each_target_block(arena, |t| {
            let ti = t.0 as usize;
            if ti < block_count {
                if !succs[bi].contains(&ti) {
                    succs[bi].push(ti);
                }
                expected_preds[ti].insert(bi);
            }
        });
    }

    let mut cfg_ok = ir.blocks[0].preds.is_empty();
    if !cfg_ok {
        errs.push(err(
            Some(ir.blocks[0].id),
            None,
            None,
            "entry block bb0 must have no predecessors in SSA",
        ));
    }

    // Iterative DFS post-order from bb0.
    let mut visited = vec![false; block_count];
    let mut postorder = Vec::with_capacity(block_count);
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
    for (bi, &v) in visited.iter().enumerate() {
        if !v {
            cfg_ok = false;
            errs.push(err(
                Some(BlockId(bi as u32)),
                None,
                None,
                format!("block bb{bi} is unreachable from entry bb0"),
            ));
        }
    }

    for (bi, block) in ir.blocks.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for &p in &block.preds {
            let pi = p.0 as usize;
            if !seen.insert(pi) {
                cfg_ok = false;
                errs.push(err(
                    Some(block.id),
                    None,
                    None,
                    format!("duplicate predecessor bb{pi}"),
                ));
            }
        }
        if seen != expected_preds[bi] {
            cfg_ok = false;
            errs.push(err(
                Some(block.id),
                None,
                None,
                format!(
                    "predecessor list {:?} does not match CFG incoming edges {:?}",
                    seen, expected_preds[bi]
                ),
            ));
        }
    }

    if !cfg_ok {
        return;
    }

    // 3. Cooper-Harvey-Kennedy iterative dominators over RPO.
    let mut rpo = postorder;
    rpo.reverse();
    let mut rpo_num = vec![usize::MAX; block_count];
    for (idx, &b) in rpo.iter().enumerate() {
        rpo_num[b] = idx;
    }
    let mut idom = vec![usize::MAX; block_count];
    idom[0] = 0;

    let intersect = |mut b1: usize, mut b2: usize, idom: &[usize]| -> usize {
        while b1 != b2 {
            if b1 >= block_count
                || b2 >= block_count
                || rpo_num[b1] == usize::MAX
                || rpo_num[b2] == usize::MAX
                || idom[b1] == usize::MAX
                || idom[b2] == usize::MAX
            {
                return usize::MAX;
            }
            while rpo_num[b1] > rpo_num[b2] {
                let next = idom[b1];
                if next == usize::MAX || next == b1 {
                    return usize::MAX;
                }
                b1 = next;
            }
            while rpo_num[b2] > rpo_num[b1] {
                let next = idom[b2];
                if next == usize::MAX || next == b2 {
                    return usize::MAX;
                }
                b2 = next;
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo.iter().skip(1) {
            let mut new_idom = usize::MAX;
            for &p in &ir.blocks[b].preds {
                let pi = p.0 as usize;
                if pi >= block_count || idom[pi] == usize::MAX {
                    continue;
                }
                let next = if new_idom == usize::MAX {
                    pi
                } else {
                    intersect(pi, new_idom, &idom)
                };
                if next != usize::MAX {
                    new_idom = next;
                }
            }
            if new_idom != usize::MAX && idom[b] != new_idom {
                idom[b] = new_idom;
                changed = true;
            }
        }
    }

    let dominates = |d: usize, mut b: usize| -> bool {
        if d >= block_count || b >= block_count || idom[d] == usize::MAX || idom[b] == usize::MAX {
            return false;
        }
        loop {
            if b == d {
                return true;
            }
            let next = idom[b];
            if next == b || next == usize::MAX {
                return false;
            }
            b = next;
        }
    };

    // 4. Verify every operand is defined and strictly dominates its use.
    for (bi, block) in ir.blocks.iter().enumerate() {
        if !visited[bi] {
            continue;
        }
        for (pos, &vid) in block.insts.iter().enumerate() {
            let Some(inst) = arena.inst(vid) else {
                continue;
            };
            if let Op::Phi(range) = inst.op {
                for (ai, &arg) in arena.args(range).iter().enumerate() {
                    let Some(&pred) = block.preds.get(ai) else {
                        continue;
                    };
                    let pi = pred.0 as usize;
                    let def = def_loc.get(arg.0 as usize).copied().flatten();
                    match def {
                        None => errs.push(err(
                            Some(block.id),
                            None,
                            Some(vid),
                            format!("phi operand v{} is not defined in any block", arg.0),
                        )),
                        Some((db, _)) if !dominates(db, pi) => errs.push(err(
                            Some(block.id),
                            None,
                            Some(vid),
                            format!(
                                "phi operand v{} defined in bb{db} does not dominate predecessor bb{pi}",
                                arg.0
                            ),
                        )),
                        Some(_) => {}
                    }
                }
            } else {
                inst.op.for_each_use(arena, |u| {
                    let def = def_loc.get(u.0 as usize).copied().flatten();
                    match def {
                        None => errs.push(err(
                            Some(block.id),
                            None,
                            Some(vid),
                            format!("operand v{} is not defined in any block", u.0),
                        )),
                        Some((db, dp)) => {
                            let ok = (db == bi && dp < pos) || (db != bi && dominates(db, bi));
                            if !ok {
                                errs.push(err(
                                    Some(block.id),
                                    None,
                                    Some(vid),
                                    format!(
                                        "operand v{} defined at bb{db}[{dp}] does not dominate use at bb{bi}[{pos}]",
                                        u.0
                                    ),
                                ));
                            }
                        }
                    }
                });
            }
        }
    }
}

fn err(
    block: Option<BlockId>,
    local_label: Option<LocalLabel>,
    val: Option<ValId>,
    message: impl Into<String>,
) -> VerifyError {
    VerifyError {
        block,
        local_label,
        val,
        message: message.into(),
    }
}

fn width_of(arena: &IrArena, id: ValId) -> Option<Width> {
    arena.inst(id).map(|i| i.width)
}

fn is_fp_width(w: Width) -> bool {
    matches!(w, Width::W32 | Width::W64)
}

struct VerifyCtx<'a> {
    arena: &'a IrArena,
    ptr_width: Width,
    tier: Option<Tier>,
    is_ssa: bool,
    block: Option<BlockId>,
    local_label: Option<LocalLabel>,
    block_count: usize,
    label_count: usize,
}

fn verify_target(ctx: &VerifyCtx<'_>, target: JumpTarget, vid: ValId, errs: &mut Vec<VerifyError>) {
    match target {
        JumpTarget::Va(_) => {}
        JumpTarget::Block(b) => {
            if b.0 as usize >= ctx.block_count {
                errs.push(err(
                    ctx.block,
                    ctx.local_label,
                    Some(vid),
                    format!("jump target bb{} out of range", b.0),
                ));
            }
        }
        JumpTarget::Local(l) => {
            if l.0 as usize >= ctx.label_count {
                errs.push(err(
                    ctx.block,
                    ctx.local_label,
                    Some(vid),
                    format!("jump target L{} out of range", l.0),
                ));
            }
        }
        JumpTarget::Indirect(t) => match width_of(ctx.arena, t) {
            Some(w) if w == ctx.ptr_width => {}
            Some(w) => errs.push(err(
                ctx.block,
                ctx.local_label,
                Some(vid),
                format!("indirect target has width {w}, expected {}", ctx.ptr_width),
            )),
            None => errs.push(err(
                ctx.block,
                ctx.local_label,
                Some(vid),
                format!("indirect target v{} out of range", t.0),
            )),
        },
    }
}

fn verify_inst(ctx: &VerifyCtx<'_>, vid: ValId, is_last: bool, errs: &mut Vec<VerifyError>) {
    let arena = ctx.arena;
    let ptr_width = ctx.ptr_width;
    let tier = ctx.tier;
    let block = ctx.block;
    let local_label = ctx.local_label;
    let Some(&inst) = arena.inst(vid) else {
        errs.push(err(
            block,
            local_label,
            Some(vid),
            "instruction ID out of arena bounds",
        ));
        return;
    };
    if let Some(origin) = arena.origin(vid)
        && arena.pass(origin.pass).is_none()
    {
        errs.push(err(
            block,
            local_label,
            Some(vid),
            format!("origin pass index {} out of range", origin.pass.0),
        ));
    }
    let out = inst.width;
    let op = inst.op;

    if op.is_terminator() && !is_last {
        errs.push(err(
            block,
            local_label,
            Some(vid),
            "terminator must be the last instruction in its block",
        ));
    }

    if op.is_always_void() {
        if !out.is_void() {
            errs.push(err(
                block,
                local_label,
                Some(vid),
                format!("statement must have void width, got {out}"),
            ));
        }
    } else if !matches!(op, Op::Call(_) | Op::Intrinsic(_)) && !out.is_value() {
        errs.push(err(
            block,
            local_label,
            Some(vid),
            format!("value op must have width 1..=128, got {out}"),
        ));
    }

    let check_val = |v: ValId, errs: &mut Vec<VerifyError>| -> Option<Width> {
        match width_of(arena, v) {
            Some(w) if w.is_value() => Some(w),
            Some(w) => {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("operand v{} has invalid width {w}", v.0),
                ));
                None
            }
            None => {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("operand v{} out of arena bounds", v.0),
                ));
                None
            }
        }
    };

    let check_bin_same =
        |a: ValId, b: ValId, expect_out: Option<Width>, errs: &mut Vec<VerifyError>| {
            let wa = check_val(a, errs);
            let wb = check_val(b, errs);
            if let (Some(wa), Some(wb)) = (wa, wb) {
                if wa != wb {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("binary operand width mismatch: {wa} vs {wb}"),
                    ));
                }
                if let Some(exp) = expect_out {
                    if out != exp {
                        errs.push(err(
                            block,
                            local_label,
                            Some(vid),
                            format!("expected output width {exp}, got {out}"),
                        ));
                    }
                } else if out != wa {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("expected output width {wa}, got {out}"),
                    ));
                }
            }
        };

    let check_storage = |s: Storage, errs: &mut Vec<VerifyError>| {
        if tier == Some(Tier::Lir) && matches!(s, Storage::StackSlot(_)) {
            errs.push(err(
                block,
                local_label,
                Some(vid),
                "StackSlot storage is not allowed in LIR",
            ));
        }
    };

    match op {
        Op::Const(_) | Op::Undef | Op::Trap(_) | Op::Ret => {}
        Op::Const128(cid) => {
            if arena.const128(cid).is_none() {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("Const128 id {} out of range", cid.0),
                ));
            }
        }
        Op::Read(s) => {
            check_storage(s, errs);
            if matches!(s, Storage::Flag(_)) && out != Width::W1 {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("flag read must have width i1, got {out}"),
                ));
            }
        }
        Op::Param { storage, .. } => {
            if let Some(s) = storage {
                check_storage(s, errs);
            }
        }
        Op::Add(a, b)
        | Op::Sub(a, b)
        | Op::Mul(a, b)
        | Op::UMulH(a, b)
        | Op::SMulH(a, b)
        | Op::UDiv(a, b)
        | Op::SDiv(a, b)
        | Op::URem(a, b)
        | Op::SRem(a, b)
        | Op::And(a, b)
        | Op::Or(a, b)
        | Op::Xor(a, b)
        | Op::Shl(a, b)
        | Op::LShr(a, b)
        | Op::AShr(a, b)
        | Op::Rol(a, b)
        | Op::Ror(a, b) => check_bin_same(a, b, None, errs),
        Op::Neg(a) | Op::Not(a) | Op::PopCount(a) | Op::Clz(a) | Op::Ctz(a) | Op::BitReverse(a) => {
            if let Some(wa) = check_val(a, errs)
                && out != wa
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("expected output width {wa}, got {out}"),
                ));
            }
        }
        Op::ByteSwap(a) => {
            if let Some(wa) = check_val(a, errs) {
                if wa.bytes().is_none() {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("ByteSwap requires byte-aligned width, got {wa}"),
                    ));
                }
                if out != wa {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("expected output width {wa}, got {out}"),
                    ));
                }
            }
        }
        Op::CarryAdd(a, b)
        | Op::OverflowAdd(a, b)
        | Op::CarrySub(a, b)
        | Op::OverflowSub(a, b)
        | Op::Eq(a, b)
        | Op::Ne(a, b)
        | Op::ULt(a, b)
        | Op::ULe(a, b)
        | Op::SLt(a, b)
        | Op::SLe(a, b) => check_bin_same(a, b, Some(Width::W1), errs),
        Op::CarryAdc(a, b, c)
        | Op::OverflowAdc(a, b, c)
        | Op::CarrySbb(a, b, c)
        | Op::OverflowSbb(a, b, c) => {
            check_bin_same(a, b, Some(Width::W1), errs);
            if let Some(wc) = check_val(c, errs)
                && wc != Width::W1
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("carry-in must be i1, got {wc}"),
                ));
            }
        }
        Op::Parity(a) => {
            check_val(a, errs);
            if out != Width::W1 {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("Parity must produce i1, got {out}"),
                ));
            }
        }
        Op::ZExt(a) | Op::SExt(a) => {
            if let Some(wa) = check_val(a, errs)
                && out <= wa
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("extend output width {out} must exceed source width {wa}"),
                ));
            }
        }
        Op::Trunc(a) => {
            if let Some(wa) = check_val(a, errs)
                && out >= wa
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("trunc output width {out} must be less than source width {wa}"),
                ));
            }
        }
        Op::Extract { src, lo } => {
            if let Some(ws) = check_val(src, errs)
                && u32::from(lo) + u32::from(out.bits()) > u32::from(ws.bits())
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!(
                        "extract range [{lo}..{}) exceeds source width {ws}",
                        u32::from(lo) + u32::from(out.bits())
                    ),
                ));
            }
        }
        Op::Concat(hi, lo) => {
            if let (Some(wh), Some(wl)) = (check_val(hi, errs), check_val(lo, errs))
                && u32::from(wh.bits()) + u32::from(wl.bits()) != u32::from(out.bits())
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("concat widths {wh} + {wl} do not match output {out}"),
                ));
            }
        }
        Op::Select {
            cond,
            if_true,
            if_false,
        } => {
            if let Some(wc) = check_val(cond, errs)
                && wc != Width::W1
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("select condition must be i1, got {wc}"),
                ));
            }
            check_bin_same(if_true, if_false, None, errs);
        }
        Op::FAdd(a, b, _)
        | Op::FSub(a, b, _)
        | Op::FMul(a, b, _)
        | Op::FDiv(a, b, _)
        | Op::FMin(a, b, _, _)
        | Op::FMax(a, b, _, _) => {
            if !is_fp_width(out) {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("scalar FP op requires i32 or i64, got {out}"),
                ));
            }
            check_bin_same(a, b, None, errs);
        }
        Op::FSqrt(a, _) | Op::FRound(a, _, _) | Op::FNeg(a) | Op::FAbs(a) => {
            if !is_fp_width(out) {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("scalar FP op requires i32 or i64, got {out}"),
                ));
            }
            if let Some(wa) = check_val(a, errs)
                && wa != out
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("expected FP width {out}, got {wa}"),
                ));
            }
        }
        Op::FMAdd { args, .. } => {
            if !arena.arg_range_valid(args) || args.len != 3 {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("FMAdd requires exactly 3 operands, got {}", args.len),
                ));
            } else {
                if !is_fp_width(out) {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("FMAdd requires i32 or i64, got {out}"),
                    ));
                }
                for &v in arena.args(args) {
                    if let Some(wv) = check_val(v, errs)
                        && wv != out
                    {
                        errs.push(err(
                            block,
                            local_label,
                            Some(vid),
                            format!("FMAdd operand width {wv} does not match {out}"),
                        ));
                    }
                }
            }
        }
        Op::FCmp(a, b, _) => {
            let wa = check_val(a, errs);
            let wb = check_val(b, errs);
            if let (Some(wa), Some(wb)) = (wa, wb) {
                if !is_fp_width(wa) {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("FCmp requires i32 or i64 operands, got {wa}"),
                    ));
                }
                if wa != wb {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("FCmp operand width mismatch: {wa} vs {wb}"),
                    ));
                }
            }
            if out != Width::W1 {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("FCmp must produce i1, got {out}"),
                ));
            }
        }
        Op::FCvtFloat(src, _) => {
            if let Some(ws) = check_val(src, errs)
                && (!is_fp_width(ws) || !is_fp_width(out) || ws == out)
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("FCvtFloat requires distinct i32/i64 widths, got {ws} -> {out}"),
                ));
            }
        }
        Op::FCvtIntToFloat { src, .. } => {
            if let Some(ws) = check_val(src, errs)
                && (!is_fp_width(ws) || !is_fp_width(out))
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("FCvtIntToFloat requires i32/i64 widths, got {ws} -> {out}"),
                ));
            }
        }
        Op::FCvtFloatToInt { src, .. } => {
            if let Some(ws) = check_val(src, errs)
                && (!is_fp_width(ws) || !is_fp_width(out))
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("FCvtFloatToInt requires i32/i64 widths, got {ws} -> {out}"),
                ));
            }
        }
        Op::Load { addr, .. } => {
            if let Some(wa) = check_val(addr, errs)
                && wa != ptr_width
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("load address has width {wa}, expected {ptr_width}"),
                ));
            }
            if out.bytes().is_none() {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("load width must be byte-aligned 8..=128, got {out}"),
                ));
            }
        }
        Op::Store { addr, val, .. } => {
            if let Some(wa) = check_val(addr, errs)
                && wa != ptr_width
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("store address has width {wa}, expected {ptr_width}"),
                ));
            }
            if let Some(wv) = check_val(val, errs)
                && wv.bytes().is_none()
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("store value width must be byte-aligned 8..=128, got {wv}"),
                ));
            }
        }
        Op::Write { dst, val } => {
            check_storage(dst, errs);
            if let Some(wv) = check_val(val, errs)
                && matches!(dst, Storage::Flag(_))
                && wv != Width::W1
            {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    format!("flag write value must have width i1, got {wv}"),
                ));
            }
        }
        Op::Phi(args) => {
            if !arena.arg_range_valid(args) {
                errs.push(err(
                    block,
                    local_label,
                    Some(vid),
                    "phi argument range out of bounds",
                ));
            } else {
                for &v in arena.args(args) {
                    if let Some(wv) = check_val(v, errs)
                        && wv != out
                    {
                        errs.push(err(
                            block,
                            local_label,
                            Some(vid),
                            format!("phi argument v{} has width {wv}, expected {out}", v.0),
                        ));
                    }
                }
            }
        }
        Op::Call(id) => match arena.call(id) {
            Some(call) => {
                if let crate::op::CallTarget::Indirect(t) = call.target
                    && let Some(wt) = check_val(t, errs)
                    && wt != ptr_width
                {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("indirect call target has width {wt}, expected {ptr_width}"),
                    ));
                }
                if let Some(sp_v) = call.sp_val
                    && let Some(ws) = check_val(sp_v, errs)
                    && ws != ptr_width
                {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("call sp_val has width {ws}, expected {ptr_width}"),
                    ));
                }
                if !arena.arg_range_valid(call.args)
                    || !arena.arg_range_valid(call.rets)
                    || !arena.storage_range_valid(call.arg_storages)
                    || !arena.storage_range_valid(call.ret_storages)
                {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        "call arg/ret range out of bounds",
                    ));
                } else {
                    for &a in arena.args(call.args) {
                        check_val(a, errs);
                    }
                    if !call.arg_storages.is_empty() {
                        if call.arg_storages.len != call.args.len {
                            errs.push(err(
                                block,
                                local_label,
                                Some(vid),
                                format!(
                                    "call arg_storages length {} does not match args length {}",
                                    call.arg_storages.len, call.args.len
                                ),
                            ));
                        }
                        for &s in arena.storages(call.arg_storages) {
                            check_storage(s, errs);
                        }
                    }
                    if !call.ret_storages.is_empty() {
                        if call.ret_storages.len != call.rets.len {
                            errs.push(err(
                                block,
                                local_label,
                                Some(vid),
                                format!(
                                    "call ret_storages length {} does not match rets length {}",
                                    call.ret_storages.len, call.rets.len
                                ),
                            ));
                        }
                        for &s in arena.storages(call.ret_storages) {
                            check_storage(s, errs);
                        }
                    }
                    if ctx.is_ssa {
                        for &r in arena.args(call.rets) {
                            check_val(r, errs);
                        }
                    }
                }
            }
            None => errs.push(err(
                block,
                local_label,
                Some(vid),
                format!("call id {} out of range", id.0),
            )),
        },
        Op::Intrinsic(id) => match arena.intrinsic(id) {
            Some(intr) => {
                if !arena.arg_range_valid(intr.args)
                    || !arena.storage_range_valid(intr.defs)
                    || !arena.storage_range_valid(intr.uses)
                {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        "intrinsic range out of bounds",
                    ));
                } else {
                    for &a in arena.args(intr.args) {
                        check_val(a, errs);
                    }
                    for &s in arena.storages(intr.defs) {
                        check_storage(s, errs);
                    }
                    for &s in arena.storages(intr.uses) {
                        check_storage(s, errs);
                    }
                }
            }
            None => errs.push(err(
                block,
                local_label,
                Some(vid),
                format!("intrinsic id {} out of range", id.0),
            )),
        },
        Op::Jump(target) => {
            verify_target(ctx, target, vid, errs);
        }
        Op::Branch(id) => match arena.branch(id) {
            Some(br) => {
                if let Some(wc) = check_val(br.cond, errs)
                    && wc != Width::W1
                {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("branch condition must be i1, got {wc}"),
                    ));
                }
                verify_target(ctx, br.taken, vid, errs);
                verify_target(ctx, br.fallthrough, vid, errs);
            }
            None => errs.push(err(
                block,
                local_label,
                Some(vid),
                format!("branch id {} out of range", id.0),
            )),
        },
        Op::Switch(id) => match arena.switch(id) {
            Some(sw) => {
                if let Some(wt) = check_val(sw.target, errs)
                    && wt != ptr_width
                {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        format!("switch target has width {wt}, expected {ptr_width}"),
                    ));
                }
                if !arena.switch_case_range_valid(sw.cases) {
                    errs.push(err(
                        block,
                        local_label,
                        Some(vid),
                        "switch case range out of bounds",
                    ));
                } else {
                    let mut prev_va: Option<fg_core::Va> = None;
                    for case in arena.switch_cases(sw.cases) {
                        if let Some(prev) = prev_va
                            && case.va <= prev
                        {
                            errs.push(err(
                                block,
                                local_label,
                                Some(vid),
                                format!(
                                    "switch cases must be strictly sorted by va: {case_va} after {prev}",
                                    case_va = case.va
                                ),
                            ));
                        }
                        prev_va = Some(case.va);
                        if case.block.0 as usize >= ctx.block_count {
                            errs.push(err(
                                block,
                                local_label,
                                Some(vid),
                                format!("switch target bb{} out of range", case.block.0),
                            ));
                        }
                    }
                }
            }
            None => errs.push(err(
                block,
                local_label,
                Some(vid),
                format!("switch id {} out of range", id.0),
            )),
        },
    }
}
