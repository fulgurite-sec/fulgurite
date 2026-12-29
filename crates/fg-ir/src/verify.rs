// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Structural and type-width verifier for [`LiftedInsn`] and [`IrFunction`].

use crate::arena::{IrArena, IrFunction};
use crate::lir::LiftedInsn;
use crate::op::{BlockId, JumpTarget, LocalLabel, Op, ValId};
use crate::pass::Tier;
use crate::storage::{Storage, Width};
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
                        if ir.tier == Tier::Lir {
                            errs.push(VerifyError {
                                block: Some(block.id),
                                local_label: None,
                                val: Some(vid),
                                message: "phi node is not allowed in LIR".into(),
                            });
                        } else if ir.is_ssa {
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
    if errs.is_empty() { Ok(()) } else { Err(errs) }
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
                if !arena.arg_range_valid(call.args) || !arena.arg_range_valid(call.rets) {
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
                    if ctx.is_ssa && ctx.tier == Some(Tier::Mir) {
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
    }
}
