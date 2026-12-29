// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Deterministic text formatter for [`LiftedInsn`] and [`IrFunction`].

use crate::arena::{IrArena, IrFunction};
use crate::lir::LiftedInsn;
use crate::op::{
    CallTarget, FpCmpKind, FpCvtMode, FpMinMax, FpNaNPolicy, FpRound, JumpTarget, Op, TrapKind,
    ValId,
};
use crate::storage::{AddrSpace, RegisterFile, Storage};
use fg_core::Va;
use std::fmt::Write;

/// Optional callback resolving a virtual address to a display symbol name.
///
/// The second argument is `true` for code targets (`CallTarget::Direct` and
/// `JumpTarget::Va`) and `false` for constant RAM addresses in `Op::Load` /
/// `Op::Store`.
pub type SymbolResolver<'a> = &'a dyn Fn(Va, bool) -> Option<String>;

/// Formatting options for IR text output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatOptions {
    /// Inline pure single-use values for compact human reading.
    pub fold_single_use_temps: bool,
    /// Append source VA and pass provenance comments to each line.
    pub show_origins: bool,
    /// Print explicit `.iN` width suffixes on instructions.
    pub show_widths: bool,
}

impl Default for FormatOptions {
    fn default() -> FormatOptions {
        FormatOptions {
            fold_single_use_temps: false,
            show_origins: false,
            show_widths: true,
        }
    }
}

impl FormatOptions {
    /// Human-friendly display mode that folds pure single-use intermediates.
    pub fn human() -> FormatOptions {
        FormatOptions {
            fold_single_use_temps: true,
            show_origins: false,
            show_widths: true,
        }
    }
}

const MAX_FOLD_DEPTH: usize = 6;

/// Formats a single [`LiftedInsn`] deterministically.
pub fn format_lifted_insn(
    lifted: &LiftedInsn,
    regs: &RegisterFile,
    opts: &FormatOptions,
) -> String {
    let mut out = String::new();
    let inlined = if opts.fold_single_use_temps {
        compute_inlined(
            lifted.blocks.iter().map(|b| b.insts.as_slice()),
            &lifted.arena,
        )
    } else {
        Vec::new()
    };
    for block in &lifted.blocks {
        let _ = writeln!(out, "L{}:", block.label.0);
        format_block_insts(
            &mut out,
            &block.insts,
            &lifted.arena,
            regs,
            opts,
            &inlined,
            None,
        );
    }
    out
}

/// Formats a single instruction `vid` from `arena` deterministically without
/// folding its operands.
pub fn format_inst(
    vid: ValId,
    arena: &IrArena,
    regs: &RegisterFile,
    opts: &FormatOptions,
) -> String {
    format_inst_with(vid, arena, regs, opts, None)
}

/// Formats a single instruction `vid` from `arena` deterministically with
/// optional symbol resolution.
pub fn format_inst_with(
    vid: ValId,
    arena: &IrArena,
    regs: &RegisterFile,
    opts: &FormatOptions,
    sym: Option<SymbolResolver<'_>>,
) -> String {
    let Some(inst) = arena.inst(vid) else {
        return format!("<invalid v{}>", vid.0);
    };
    let flat_opts = FormatOptions {
        fold_single_use_temps: false,
        ..*opts
    };
    let expr = format_op(inst.op, inst.width, arena, regs, &flat_opts, &[], sym);
    if inst.width.is_void() {
        expr
    } else {
        format!("v{} = {expr}", vid.0)
    }
}

/// Formats an [`IrFunction`] deterministically.
pub fn format_function(ir: &IrFunction, regs: &RegisterFile, opts: &FormatOptions) -> String {
    format_function_with(ir, regs, opts, None)
}

/// Formats an [`IrFunction`] deterministically with optional symbol resolution.
pub fn format_function_with(
    ir: &IrFunction,
    regs: &RegisterFile,
    opts: &FormatOptions,
    sym: Option<SymbolResolver<'_>>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "fn 0x{:x} ({:?}, ssa={}, ptr={}):",
        ir.entry.0, ir.tier, ir.is_ssa, ir.ptr_width
    );
    format_body_into(&mut out, ir, regs, opts, sym);
    out
}

/// Formats the stack-slot declarations and basic blocks of an [`IrFunction`]
/// without the leading `fn 0x...` header line.
pub fn format_body_with(
    ir: &IrFunction,
    regs: &RegisterFile,
    opts: &FormatOptions,
    sym: Option<SymbolResolver<'_>>,
) -> String {
    let mut out = String::new();
    format_body_into(&mut out, ir, regs, opts, sym);
    out
}

fn format_body_into(
    out: &mut String,
    ir: &IrFunction,
    regs: &RegisterFile,
    opts: &FormatOptions,
    sym: Option<SymbolResolver<'_>>,
) {
    for slot in &ir.stack_slots {
        let _ = writeln!(
            out,
            "  slot s{} ({}, off={:+#x}, {})",
            slot.id.0, slot.name, slot.offset, slot.width
        );
    }
    let inlined = if opts.fold_single_use_temps {
        compute_inlined(ir.blocks.iter().map(|b| b.insts.as_slice()), &ir.arena)
    } else {
        Vec::new()
    };
    for block in &ir.blocks {
        write!(out, "bb{}", block.id.0).ok();
        if let Some(va) = block.entry_va {
            let _ = write!(out, " @0x{:x}", va.0);
        }
        if !block.preds.is_empty() {
            let preds: Vec<String> = block.preds.iter().map(|p| format!("bb{}", p.0)).collect();
            let _ = write!(out, " (preds: {})", preds.join(", "));
        }
        out.push_str(":\n");
        format_block_insts(
            &mut *out,
            &block.insts,
            &ir.arena,
            regs,
            opts,
            &inlined,
            sym,
        );
    }
}

/// Computes the exact set of instructions that will be inlined into their sole
/// same-block consumer. A definition is skipped iff `inlined[vid]` is true, so
/// depth-capped nodes remain printed with zero dangling references and `Read` /
/// `Param` nodes are never reordered past later writes.
fn compute_inlined<'a>(blocks: impl Iterator<Item = &'a [ValId]>, arena: &IrArena) -> Vec<bool> {
    let all: Vec<&'a [ValId]> = blocks.collect();
    let n = arena.len();
    let mut def_block = vec![u32::MAX; n];
    let mut use_counts = vec![0u32; n];
    let mut use_block = vec![u32::MAX; n];

    for (bi, insts) in all.iter().enumerate() {
        for &vid in *insts {
            if let Some(slot) = def_block.get_mut(vid.0 as usize) {
                *slot = bi as u32;
            }
        }
    }
    for (bi, insts) in all.iter().enumerate() {
        for &vid in *insts {
            if let Some(inst) = arena.inst(vid) {
                inst.op.for_each_use(arena, |u| {
                    let idx = u.0 as usize;
                    if idx < n {
                        use_counts[idx] = use_counts[idx].saturating_add(1);
                        use_block[idx] = bi as u32;
                    }
                });
            }
        }
    }

    let mut eligible = vec![false; n];
    for i in 0..n {
        let Some(inst) = arena.inst(ValId(i as u32)) else {
            continue;
        };
        eligible[i] = !inst.width.is_void()
            && inst.op.is_pure(arena)
            && !matches!(inst.op, Op::Read(_) | Op::Param { .. })
            && use_counts[i] == 1
            && def_block[i] != u32::MAX
            && def_block[i] == use_block[i];
    }

    fn mark_children(
        vid: ValId,
        depth: usize,
        arena: &IrArena,
        eligible: &[bool],
        inlined: &mut [bool],
    ) {
        if depth >= MAX_FOLD_DEPTH {
            return;
        }
        let Some(inst) = arena.inst(vid) else {
            return;
        };
        inst.op.for_each_use(arena, |u| {
            let idx = u.0 as usize;
            if idx < eligible.len() && eligible[idx] && !inlined[idx] {
                inlined[idx] = true;
                mark_children(u, depth + 1, arena, eligible, inlined);
            }
        });
    }

    let mut inlined = vec![false; n];
    for insts in &all {
        for &vid in insts.iter().rev() {
            let idx = vid.0 as usize;
            if idx < n && !inlined[idx] {
                mark_children(vid, 0, arena, &eligible, &mut inlined);
            }
        }
    }
    inlined
}

fn is_inlined(vid: ValId, inlined: &[bool]) -> bool {
    inlined.get(vid.0 as usize).copied().unwrap_or(false)
}

fn format_block_insts(
    out: &mut String,
    insts: &[ValId],
    arena: &IrArena,
    regs: &RegisterFile,
    opts: &FormatOptions,
    inlined: &[bool],
    sym: Option<SymbolResolver<'_>>,
) {
    for &vid in insts {
        let Some(inst) = arena.inst(vid) else {
            let _ = writeln!(out, "  <invalid v{}>", vid.0);
            continue;
        };
        if opts.fold_single_use_temps && is_inlined(vid, inlined) {
            continue;
        }
        out.push_str("  ");
        if !inst.width.is_void() {
            let _ = write!(out, "v{} = ", vid.0);
        }
        let expr = format_op(inst.op, inst.width, arena, regs, opts, inlined, sym);
        out.push_str(&expr);
        if opts.show_origins
            && let Some(origin) = arena.origin(vid)
        {
            let pass = arena.pass(origin.pass).map_or("?", |p| p.0);
            let vas: Vec<String> = arena
                .origin_vas(origin.insns)
                .into_iter()
                .map(|v| format!("0x{:x}", v.0))
                .collect();
            let _ = write!(out, "  ; [{pass}");
            if !vas.is_empty() {
                let _ = write!(out, " @{}", vas.join(","));
            }
            if let Some(prev) = origin.rewrite_of {
                let _ = write!(out, " <- v{}", prev.0);
            }
            out.push(']');
        }
        out.push('\n');
    }
}

fn fmt_storage(s: Storage, regs: &RegisterFile) -> String {
    match s {
        Storage::Reg(r) => regs
            .reg_name(r)
            .map_or_else(|| format!("r{}", r.0), str::to_string),
        Storage::Flag(f) => regs
            .flag_name(f)
            .map_or_else(|| format!("f{}", f.0), str::to_string),
        Storage::Temp(t) => format!("t{}", t.0),
        Storage::StackSlot(s) => format!("s{}", s.0),
    }
}

fn fmt_space(space: AddrSpace) -> &'static str {
    match space {
        AddrSpace::Ram => "",
        AddrSpace::Fs => "fs:",
        AddrSpace::Gs => "gs:",
    }
}

fn fmt_va_with_sym(va: Va, is_code_target: bool, sym: Option<SymbolResolver<'_>>) -> String {
    if let Some(name) = sym.and_then(|resolve| resolve(va, is_code_target)) {
        format!("0x{:x} <{name}>", va.0)
    } else {
        format!("0x{:x}", va.0)
    }
}

fn fmt_target(
    t: JumpTarget,
    arena: &IrArena,
    regs: &RegisterFile,
    opts: &FormatOptions,
    inlined: &[bool],
    sym: Option<SymbolResolver<'_>>,
) -> String {
    match t {
        JumpTarget::Va(va) => fmt_va_with_sym(va, true, sym),
        JumpTarget::Block(b) => format!("bb{}", b.0),
        JumpTarget::Local(l) => format!("L{}", l.0),
        JumpTarget::Indirect(v) => fmt_val(v, arena, regs, opts, inlined, sym),
    }
}

fn fmt_val(
    vid: ValId,
    arena: &IrArena,
    regs: &RegisterFile,
    opts: &FormatOptions,
    inlined: &[bool],
    sym: Option<SymbolResolver<'_>>,
) -> String {
    if opts.fold_single_use_temps
        && is_inlined(vid, inlined)
        && let Some(inst) = arena.inst(vid)
    {
        let inner = format_op(inst.op, inst.width, arena, regs, opts, inlined, sym);
        if matches!(inst.op, Op::Const(_) | Op::Const128(_) | Op::Undef) {
            return inner;
        }
        return format!("({inner})");
    }
    format!("v{}", vid.0)
}

fn fmt_mem_addr(
    addr: ValId,
    space: AddrSpace,
    arena: &IrArena,
    regs: &RegisterFile,
    opts: &FormatOptions,
    inlined: &[bool],
    sym: Option<SymbolResolver<'_>>,
) -> String {
    let base = fmt_val(addr, arena, regs, opts, inlined, sym);
    if space == AddrSpace::Ram
        && let Some(inst) = arena.inst(addr)
        && let Op::Const(c) = inst.op
        && let Some(name) = sym.and_then(|resolve| resolve(Va(c), false))
    {
        return format!("{base} <{name}>");
    }
    base
}

fn fmt_width_suffix(w: crate::storage::Width, opts: &FormatOptions) -> String {
    if opts.show_widths && !w.is_void() {
        format!(".{w}")
    } else {
        String::new()
    }
}

fn fmt_nan_policy(p: FpNaNPolicy) -> &'static str {
    match p {
        FpNaNPolicy::X86 => "x86",
        FpNaNPolicy::Arm64 => "arm64",
    }
}

fn fmt_round(r: FpRound) -> &'static str {
    match r {
        FpRound::NearestEven => "rne",
        FpRound::TowardZero => "rtz",
        FpRound::Floor => "rtn",
        FpRound::Ceil => "rtp",
        FpRound::NearestAway => "rna",
    }
}

fn fmt_minmax(m: FpMinMax) -> &'static str {
    match m {
        FpMinMax::X86 => "x86",
        FpMinMax::IeeePropagateNaN => "ieee",
        FpMinMax::IeeeNum => "num",
    }
}

fn fmt_cvt_mode(m: FpCvtMode) -> &'static str {
    match m {
        FpCvtMode::X86Indefinite => "indef",
        FpCvtMode::Arm64Saturating => "sat",
    }
}

fn fmt_fp_cmp(k: FpCmpKind) -> &'static str {
    match k {
        FpCmpKind::Eq => "eq",
        FpCmpKind::Ne => "ne",
        FpCmpKind::Lt => "lt",
        FpCmpKind::Le => "le",
        FpCmpKind::Gt => "gt",
        FpCmpKind::Ge => "ge",
        FpCmpKind::Unordered => "uno",
        FpCmpKind::Ordered => "ord",
    }
}

fn fmt_trap(k: TrapKind) -> &'static str {
    match k {
        TrapKind::DivError => "div_error",
        TrapKind::Overflow => "overflow",
        TrapKind::Breakpoint => "breakpoint",
        TrapKind::Illegal => "illegal",
        TrapKind::Bounds => "bounds",
        TrapKind::NoReturn => "no_return",
        TrapKind::User => "user",
    }
}

fn format_op(
    op: Op,
    width: crate::storage::Width,
    arena: &IrArena,
    regs: &RegisterFile,
    opts: &FormatOptions,
    inlined: &[bool],
    sym: Option<SymbolResolver<'_>>,
) -> String {
    let ws = fmt_width_suffix(width, opts);
    let v = |id: ValId| fmt_val(id, arena, regs, opts, inlined, sym);
    match op {
        Op::Const(c) => format!("0x{c:x}{ws}"),
        Op::Const128(id) => match arena.const128(id) {
            Some(c) => format!("0x{c:x}{ws}"),
            None => format!("<bad const {}>", id.0),
        },
        Op::Undef => format!("undef{ws}"),
        Op::Read(s) => format!("{}{ws}", fmt_storage(s, regs)),
        Op::Param { index, storage } => match storage {
            Some(s) => format!("param{index}({}){ws}", fmt_storage(s, regs)),
            None => format!("param{index}{ws}"),
        },
        Op::Add(a, b) => format!("add{ws} {}, {}", v(a), v(b)),
        Op::Sub(a, b) => format!("sub{ws} {}, {}", v(a), v(b)),
        Op::Mul(a, b) => format!("mul{ws} {}, {}", v(a), v(b)),
        Op::UMulH(a, b) => format!("umulh{ws} {}, {}", v(a), v(b)),
        Op::SMulH(a, b) => format!("smulh{ws} {}, {}", v(a), v(b)),
        Op::UDiv(a, b) => format!("udiv{ws} {}, {}", v(a), v(b)),
        Op::SDiv(a, b) => format!("sdiv{ws} {}, {}", v(a), v(b)),
        Op::URem(a, b) => format!("urem{ws} {}, {}", v(a), v(b)),
        Op::SRem(a, b) => format!("srem{ws} {}, {}", v(a), v(b)),
        Op::Neg(a) => format!("neg{ws} {}", v(a)),
        Op::CarryAdd(a, b) => format!("carry_add {}, {}", v(a), v(b)),
        Op::OverflowAdd(a, b) => format!("overflow_add {}, {}", v(a), v(b)),
        Op::CarryAdc(a, b, c) => format!("carry_adc {}, {}, {}", v(a), v(b), v(c)),
        Op::OverflowAdc(a, b, c) => format!("overflow_adc {}, {}, {}", v(a), v(b), v(c)),
        Op::CarrySub(a, b) => format!("carry_sub {}, {}", v(a), v(b)),
        Op::OverflowSub(a, b) => format!("overflow_sub {}, {}", v(a), v(b)),
        Op::CarrySbb(a, b, c) => format!("carry_sbb {}, {}, {}", v(a), v(b), v(c)),
        Op::OverflowSbb(a, b, c) => format!("overflow_sbb {}, {}, {}", v(a), v(b), v(c)),
        Op::Parity(a) => format!("parity {}", v(a)),
        Op::And(a, b) => format!("and{ws} {}, {}", v(a), v(b)),
        Op::Or(a, b) => format!("or{ws} {}, {}", v(a), v(b)),
        Op::Xor(a, b) => format!("xor{ws} {}, {}", v(a), v(b)),
        Op::Not(a) => format!("not{ws} {}", v(a)),
        Op::Shl(a, b) => format!("shl{ws} {}, {}", v(a), v(b)),
        Op::LShr(a, b) => format!("lshr{ws} {}, {}", v(a), v(b)),
        Op::AShr(a, b) => format!("ashr{ws} {}, {}", v(a), v(b)),
        Op::Rol(a, b) => format!("rol{ws} {}, {}", v(a), v(b)),
        Op::Ror(a, b) => format!("ror{ws} {}, {}", v(a), v(b)),
        Op::PopCount(a) => format!("popcnt{ws} {}", v(a)),
        Op::Clz(a) => format!("clz{ws} {}", v(a)),
        Op::Ctz(a) => format!("ctz{ws} {}", v(a)),
        Op::BitReverse(a) => format!("bitrev{ws} {}", v(a)),
        Op::ByteSwap(a) => format!("bswap{ws} {}", v(a)),
        Op::ZExt(a) => format!("zext{ws} {}", v(a)),
        Op::SExt(a) => format!("sext{ws} {}", v(a)),
        Op::Trunc(a) => format!("trunc{ws} {}", v(a)),
        Op::Extract { src, lo } => format!("extract{ws} {}, {lo}", v(src)),
        Op::Concat(hi, lo) => format!("concat{ws} {}, {}", v(hi), v(lo)),
        Op::Eq(a, b) => format!("eq {}, {}", v(a), v(b)),
        Op::Ne(a, b) => format!("ne {}, {}", v(a), v(b)),
        Op::ULt(a, b) => format!("ult {}, {}", v(a), v(b)),
        Op::ULe(a, b) => format!("ule {}, {}", v(a), v(b)),
        Op::SLt(a, b) => format!("slt {}, {}", v(a), v(b)),
        Op::SLe(a, b) => format!("sle {}, {}", v(a), v(b)),
        Op::Select {
            cond,
            if_true,
            if_false,
        } => format!("select{ws} {} ? {} : {}", v(cond), v(if_true), v(if_false)),
        Op::FAdd(a, b, p) => format!("fadd.{}{ws} {}, {}", fmt_nan_policy(p), v(a), v(b)),
        Op::FSub(a, b, p) => format!("fsub.{}{ws} {}, {}", fmt_nan_policy(p), v(a), v(b)),
        Op::FMul(a, b, p) => format!("fmul.{}{ws} {}, {}", fmt_nan_policy(p), v(a), v(b)),
        Op::FDiv(a, b, p) => format!("fdiv.{}{ws} {}, {}", fmt_nan_policy(p), v(a), v(b)),
        Op::FSqrt(a, p) => format!("fsqrt.{}{ws} {}", fmt_nan_policy(p), v(a)),
        Op::FRound(a, r, p) => {
            format!("fround.{}.{}{ws} {}", fmt_round(r), fmt_nan_policy(p), v(a))
        }
        Op::FNeg(a) => format!("fneg{ws} {}", v(a)),
        Op::FAbs(a) => format!("fabs{ws} {}", v(a)),
        Op::FMAdd { args, policy } => {
            let list: Vec<String> = arena.args(args).iter().map(|&a| v(a)).collect();
            format!("fmadd.{}{ws} {}", fmt_nan_policy(policy), list.join(", "))
        }
        Op::FMin(a, b, m, p) => {
            format!(
                "fmin.{}.{}{ws} {}, {}",
                fmt_minmax(m),
                fmt_nan_policy(p),
                v(a),
                v(b)
            )
        }
        Op::FMax(a, b, m, p) => {
            format!(
                "fmax.{}.{}{ws} {}, {}",
                fmt_minmax(m),
                fmt_nan_policy(p),
                v(a),
                v(b)
            )
        }
        Op::FCmp(a, b, k) => format!("fcmp.{} {}, {}", fmt_fp_cmp(k), v(a), v(b)),
        Op::FCvtFloat(a, p) => format!("fcvt.{}{ws} {}", fmt_nan_policy(p), v(a)),
        Op::FCvtIntToFloat { src, signed } => {
            let k = if signed { "sitofp" } else { "uitofp" };
            format!("{k}{ws} {}", v(src))
        }
        Op::FCvtFloatToInt {
            src,
            signed,
            round,
            mode,
        } => {
            let k = if signed { "fptosi" } else { "fptoui" };
            format!(
                "{k}.{}.{}{ws} {}",
                fmt_round(round),
                fmt_cvt_mode(mode),
                v(src)
            )
        }
        Op::Load {
            addr,
            space,
            endian,
        } => {
            let e = match endian {
                fg_core::Endian::Little => "le",
                fg_core::Endian::Big => "be",
            };
            format!(
                "load.{e}{ws} {}[{}]",
                fmt_space(space),
                fmt_mem_addr(addr, space, arena, regs, opts, inlined, sym)
            )
        }
        Op::Store {
            addr,
            val,
            space,
            endian,
        } => {
            let e = match endian {
                fg_core::Endian::Little => "le",
                fg_core::Endian::Big => "be",
            };
            format!(
                "store.{e} {}[{}], {}",
                fmt_space(space),
                fmt_mem_addr(addr, space, arena, regs, opts, inlined, sym),
                v(val)
            )
        }
        Op::Write { dst, val } => format!("{} = {}", fmt_storage(dst, regs), v(val)),
        Op::Phi(args) => {
            let list: Vec<String> = arena.args(args).iter().map(|&a| v(a)).collect();
            format!("phi{ws} ({})", list.join(", "))
        }
        Op::Call(id) => match arena.call(id) {
            Some(call) => {
                let tgt = match call.target {
                    CallTarget::Direct(va) => fmt_va_with_sym(va, true, sym),
                    CallTarget::Indirect(t) => v(t),
                };
                let arg_vals = arena.args(call.args);
                let arg_stors = arena.storages(call.arg_storages);
                let args: Vec<String> =
                    if !arg_stors.is_empty() && arg_stors.len() == arg_vals.len() {
                        arg_stors
                            .iter()
                            .zip(arg_vals.iter())
                            .map(|(&s, &a)| format!("{}={}", fmt_storage(s, regs), v(a)))
                            .collect()
                    } else {
                        arg_vals.iter().map(|&a| v(a)).collect()
                    };
                let mut s = if let Some(conv) = call.conv {
                    format!("call<{conv}> {tgt}({})", args.join(", "))
                } else {
                    format!("call {tgt}({})", args.join(", "))
                };
                let ret_vals = arena.args(call.rets);
                if !ret_vals.is_empty() {
                    let ret_stors = arena.storages(call.ret_storages);
                    let rets: Vec<String> =
                        if !ret_stors.is_empty() && ret_stors.len() == ret_vals.len() {
                            ret_stors
                                .iter()
                                .zip(ret_vals.iter())
                                .map(|(&st, &r)| format!("{}={}", fmt_storage(st, regs), v(r)))
                                .collect()
                        } else {
                            ret_vals.iter().map(|&r| v(r)).collect()
                        };
                    let _ = write!(s, " -> ({})", rets.join(", "));
                }
                s
            }
            None => format!("<bad call {}>", id.0),
        },
        Op::Intrinsic(id) => match arena.intrinsic(id) {
            Some(intr) => {
                let args: Vec<String> = arena.args(intr.args).iter().map(|&a| v(a)).collect();
                format!("intrinsic \"{}\"({})", intr.name, args.join(", "))
            }
            None => format!("<bad intrinsic {}>", id.0),
        },
        Op::Trap(k) => format!("trap {}", fmt_trap(k)),
        Op::Jump(t) => format!("jump {}", fmt_target(t, arena, regs, opts, inlined, sym)),
        Op::Branch(id) => match arena.branch(id) {
            Some(br) => format!(
                "branch {}, {}, {}",
                v(br.cond),
                fmt_target(br.taken, arena, regs, opts, inlined, sym),
                fmt_target(br.fallthrough, arena, regs, opts, inlined, sym)
            ),
            None => format!("<bad branch {}>", id.0),
        },
        Op::Switch(id) => match arena.switch(id) {
            Some(sw) => {
                let cases: Vec<String> = arena
                    .switch_cases(sw.cases)
                    .iter()
                    .map(|c| format!("0x{:x} -> bb{}", c.va.0, c.block.0))
                    .collect();
                format!("switch {} [{}]", v(sw.target), cases.join(", "))
            }
            None => format!("<bad switch {}>", id.0),
        },
        Op::Ret => "ret".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arena::Origin;
    use crate::op::{ArgRange, CallData, StorageRange, VaSpan};
    use crate::pass::{PassId, Tier};
    use crate::storage::Width;
    use fg_core::Endian;

    #[test]
    fn format_with_symbol_resolver_annotates_calls_jumps_and_loads() {
        let mut ir = IrFunction::new(Va(0x401000), Tier::Mir, true, Width::W64, Endian::Little);
        let pass = ir.arena.intern_pass(PassId::LIFT);
        let orig = Origin {
            insns: VaSpan::One(Va(0x401000)),
            pass,
            rewrite_of: None,
        };
        let bb0 = ir.push_block(Some(Va(0x401000)), Vec::new());
        let addr = ir.arena.push(Op::Const(0x404020), Width::W64, orig);
        let load = ir.arena.push(
            Op::Load {
                addr,
                space: AddrSpace::Ram,
                endian: Endian::Little,
            },
            Width::W64,
            orig,
        );
        let args = ir.arena.push_args(&[load]);
        let call_id = ir.arena.push_call(CallData {
            target: CallTarget::Direct(Va(0x401030)),
            args,
            arg_storages: StorageRange::EMPTY,
            rets: ArgRange::EMPTY,
            ret_storages: StorageRange::EMPTY,
            sp_val: None,
            conv: Some("sysv-amd64"),
        });
        let call = ir.arena.push(Op::Call(call_id), Width::VOID, orig);
        let tail = ir
            .arena
            .push(Op::Jump(JumpTarget::Va(Va(0x401050))), Width::VOID, orig);
        ir.blocks[bb0.0 as usize]
            .insts
            .extend_from_slice(&[addr, load, call, tail]);

        let regs = RegisterFile {
            regs: &[],
            flags: &[],
            sp: Some(crate::Reg(0)),
            fp: None,
            ptr_width: Width::W64,
            endian: Endian::Little,
            call_pushes_ret_addr: true,
            slot_table: &[],
        };
        let resolver = |va: Va, is_code: bool| -> Option<String> {
            match (va.0, is_code) {
                (0x401030, true) => Some("puts@plt".into()),
                (0x401050, true) => Some("exit@plt".into()),
                (0x404020, false) => Some("g_msg".into()),
                _ => None,
            }
        };

        let plain = format_function(&ir, &regs, &FormatOptions::default());
        assert!(!plain.contains("<puts@plt>"));
        assert!(!plain.contains("<g_msg>"));

        let sym = format_function_with(&ir, &regs, &FormatOptions::default(), Some(&resolver));
        assert!(sym.contains("load.le.i64 [v0 <g_msg>]"), "{sym}");
        assert!(
            sym.contains("call<sysv-amd64> 0x401030 <puts@plt>(v1)"),
            "{sym}"
        );
        assert!(sym.contains("jump 0x401050 <exit@plt>"), "{sym}");

        let body = format_body_with(&ir, &regs, &FormatOptions::default(), Some(&resolver));
        assert!(!body.starts_with("fn 0x"), "{body}");
        assert!(body.contains("bb0 @0x401000:"), "{body}");
    }
}
