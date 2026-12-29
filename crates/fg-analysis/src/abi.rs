// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Calling-convention detection, callee summaries (including stack probes and
//! PE32 decorated symbols), call-site ABI lowering, and the one-pass
//! stack/ABI analysis orchestrator.

use crate::ssa::{
    CallEffect, CallSiteEffect, ExitLiveOut, SsaOptions, SsaRegTrace, SsaStats, StackProbeKind,
    construct_ssa_with_trace, prune_dead_ssa,
};
use crate::stack::{StackAnalysis, StackOptions, analyze_stack_with_cfi, emit_stack_facts};
use fg_core::{ArchId, Evidence, Va};
use fg_facts::{
    Claim, Confidence, EvidenceKind, Fact, FactId, FactStore, Provenance, Slot, Status, StoreError,
    Support, Verdict,
};
use fg_ir::{
    Arch, CallTarget, CallingConvention, ExplainEntry, ExplainLog, IrFunction, LirFunction, Op,
    PassId, Reg, RegisterFile, StackCleanup, Storage, VaSpan, ValId, Width,
};
use fg_loader::elf::EhFrameCfi;
use fg_loader::{Format, LoadedBinary, SeedKind, SymbolTable};
use std::collections::BTreeMap;

/// Calling convention resolved for a function, with confidence and evidence.
#[derive(Clone, Debug)]
pub struct DetectedConv {
    /// Selected architecture calling convention descriptor.
    pub conv: &'static CallingConvention,
    /// Confidence in this selection.
    pub confidence: Confidence,
    /// Fact status (`Inferred`, `Declared`, or `User` when loaded from store).
    pub status: Status,
    /// Evidence explaining why this convention was selected.
    pub evidence: Vec<Support>,
    /// Detected callee-cleanup byte count for x86-32 `ret imm16` (`stdcall`,
    /// `fastcall`, `thiscall`).
    pub callee_cleanup: Option<i64>,
}

/// Optional inter-procedural summary for a direct callee target.
#[derive(Clone, Debug)]
pub struct CalleeSummary {
    /// Calling convention followed by the callee.
    pub conv: &'static CallingConvention,
    /// Callee-cleanup bytes popped by `ret imm16` on x86-32 (`None` if unknown).
    pub callee_cleanup: Option<i64>,
    /// Argument registers actually read by the callee (when summarized).
    pub used_arg_regs: Option<Vec<Reg>>,
    /// Return registers written before `ret` by the callee (when summarized).
    pub written_ret_regs: Option<Vec<Reg>>,
    /// Special stack-probe behavior (for example `__chkstk`).
    pub is_stack_probe: StackProbeKind,
}

impl CalleeSummary {
    /// Converts this summary into a [`CallSiteEffect`] for SSA construction.
    pub fn to_call_site_effect(&self, rf: &RegisterFile) -> CallSiteEffect<'static> {
        let sp_pop_after_call = if rf.call_pushes_ret_addr {
            match (self.is_stack_probe, self.conv.cleanup, self.callee_cleanup) {
                (StackProbeKind::PreserveAll | StackProbeKind::SubEax, _, _) => {
                    rf.ptr_width.bytes().map(i64::from)
                }
                (_, StackCleanup::Caller, _) => rf.ptr_width.bytes().map(i64::from),
                (_, StackCleanup::Callee, Some(n)) => {
                    rf.ptr_width.bytes().map(|b| i64::from(b).wrapping_add(n))
                }
                (_, StackCleanup::Callee, None) => None,
            }
        } else {
            Some(0)
        };
        CallSiteEffect {
            conv: self.conv,
            sp_pop_after_call,
            probe: self.is_stack_probe,
        }
    }
}

/// Statistics returned by [`lower_calls`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbiLowerStats {
    /// Number of `Op::Call` sites lowered.
    pub calls_lowered: usize,
    /// Total argument values attached to `CallData::args`.
    pub args_attached: usize,
    /// Total return values attached to `CallData::rets`.
    pub rets_attached: usize,
    /// Pre-call `Op::Write` instructions stripped into `CallData`.
    pub writes_stripped: usize,
    /// Dead arena nodes removed by post-lowering compaction.
    pub arena_compacted: usize,
}

/// Combined result of [`analyze_function_stack_abi`].
#[derive(Clone, Debug)]
pub struct StackAbiReport {
    /// Detected calling convention for the function.
    pub conv: DetectedConv,
    /// SSA construction metrics.
    pub ssa: SsaStats,
    /// ABI call-lowering metrics.
    pub abi: AbiLowerStats,
    /// Stack-pointer tracking, slot/escape analysis, and CFA cross-check.
    pub stack: StackAnalysis,
    /// Summarized callee descriptor derived from this function.
    pub summary: CalleeSummary,
}

/// Finds a calling convention by stable name on `arch`.
pub fn find_conv(arch: &dyn Arch, name: &str) -> Option<&'static CallingConvention> {
    arch.calling_conventions().iter().find(|c| c.name == name)
}

/// Returns the platform default calling convention for `(bin.format, arch.id())`.
pub fn default_conv(bin: &LoadedBinary, arch: &dyn Arch) -> &'static CallingConvention {
    let name = match (arch.id(), bin.format) {
        (ArchId::X86_64, Format::Pe) => "win64",
        (ArchId::X86_64, Format::Elf) => "sysv-amd64",
        (ArchId::X86, _) => "cdecl",
        (ArchId::Aarch64, Format::Pe) => "win64-arm64",
        (ArchId::Aarch64, _) => "aapcs64",
        _ => {
            return arch
                .calling_conventions()
                .first()
                .expect("arch provides at least one calling convention");
        }
    };
    find_conv(arch, name).unwrap_or_else(|| {
        arch.calling_conventions()
            .first()
            .expect("arch provides at least one calling convention")
    })
}

/// Detects the calling convention of `entry`, consulting any accepted
/// [`Claim::CallingConv`] in `store` first, then Go metadata, PE32 decorated
/// symbol names, a fast pre-SSA LIR scan (`ret imm16`, live-in `ecx`/`edx`),
/// and finally the format/architecture default.
pub fn detect_convention(
    bin: &LoadedBinary,
    arch: &dyn Arch,
    entry: Va,
    lir: Option<&LirFunction>,
    store: Option<&FactStore>,
) -> DetectedConv {
    // 1. Respect existing accepted fact (including user overrides).
    if let Some(store) = store
        && let Verdict::Accepted(id) = store.resolve(&Slot::CallingConv { func: entry }).verdict
        && let Some(fact) = store.get(id)
        && let Claim::CallingConv { conv, .. } = fact.claim()
        && let Some(found) = find_conv(arch, conv)
    {
        return DetectedConv {
            conv: found,
            confidence: fact.confidence(),
            status: fact.status(),
            evidence: fact.evidence().to_vec(),
            callee_cleanup: detect_x86_32_ret_imm(lir, arch.registers()),
        };
    }

    // 2. Go runtime metadata (`.gopclntab`).
    let is_go = bin
        .seeds
        .iter()
        .any(|s| s.kind == SeedKind::GoPclntab && s.va == entry)
        || bin
            .symbols
            .iter()
            .any(|s| s.table == SymbolTable::GoPclntab && s.va == entry);
    if is_go {
        let target_name = match arch.id() {
            ArchId::X86_64 | ArchId::Aarch64 => "go-abi-internal",
            ArchId::X86 => "go-abi0",
            _ => "go-abi0",
        };
        if let Some(found) = find_conv(arch, target_name) {
            let conf = Confidence::new(0.95).expect("valid");
            return DetectedConv {
                conv: found,
                confidence: conf,
                status: Status::Declared,
                evidence: vec![
                    Support::new(
                        EvidenceKind::Format,
                        Evidence::new(format!("function listed in .gopclntab ({target_name})")),
                        conf,
                    )
                    .at(entry),
                ],
                callee_cleanup: None,
            };
        }
    }

    // 3. PE32 decorated symbol names (`_foo@N` => stdcall, `@foo@N` => fastcall).
    // Use `find_map` so an undecorated alias at the same VA does not shadow a
    // decorated symbol.
    if arch.id() == ArchId::X86
        && bin.format == Format::Pe
        && let Some((sym, (name, bytes))) = bin.symbols.iter().find_map(|s| {
            if s.va == entry && !s.name.is_empty() {
                parse_pe32_decorated_name(&s.name).map(|p| (s, p))
            } else {
                None
            }
        })
        && let Some(found) = find_conv(arch, name)
    {
        let conf = Confidence::new(0.97).expect("valid");
        // For `stdcall`, `@N` is exact stack cleanup bytes. For `fastcall`, `@N`
        // is total parameter bytes (including up to 8 bytes in ecx/edx), so derive
        // exact stack cleanup from LIR `ret imm16` when available (or 0 iff N == 0).
        let callee_cleanup = if name == "fastcall" {
            detect_x86_32_ret_imm(lir, arch.registers()).or_else(|| {
                if lir.is_some() || bytes == 0 {
                    Some(0)
                } else {
                    None
                }
            })
        } else {
            Some(bytes)
        };
        return DetectedConv {
            conv: found,
            confidence: conf,
            status: Status::Declared,
            evidence: vec![
                Support::new(
                    EvidenceKind::Symbol,
                    Evidence::new(format!(
                        "decorated symbol '{}' implies {name}({bytes})",
                        sym.name
                    )),
                    conf,
                )
                .at(entry),
            ],
            callee_cleanup,
        };
    }

    // 4. Fast pre-SSA LIR heuristic for x86-32 (`ret imm16`, live-in ecx/edx).
    let ret_imm = detect_x86_32_ret_imm(lir, arch.registers());
    if arch.id() == ArchId::X86
        && let Some(imm) = ret_imm
        && let Some(lir_fn) = lir
    {
        let (live_ecx, live_edx) = scan_x86_32_live_in_ecx_edx(lir_fn.as_ir(), arch.registers());
        let (name, conf_v, why) = if live_ecx && live_edx {
            (
                "fastcall",
                0.85f32,
                format!("ret {imm} with live-in ecx and edx"),
            )
        } else if live_ecx {
            ("thiscall", 0.80f32, format!("ret {imm} with live-in ecx"))
        } else {
            ("stdcall", 0.90f32, format!("ret {imm} callee cleanup"))
        };
        if let Some(found) = find_conv(arch, name) {
            let conf = Confidence::new(conf_v).expect("valid");
            return DetectedConv {
                conv: found,
                confidence: conf,
                status: Status::Inferred,
                evidence: vec![
                    Support::new(EvidenceKind::Pattern, Evidence::new(why), conf).at(entry),
                ],
                callee_cleanup: Some(imm),
            };
        }
    }

    // 5. Format + architecture default.
    let conv = default_conv(bin, arch);
    let conf = Confidence::new(0.95).expect("valid");
    DetectedConv {
        conv,
        confidence: conf,
        status: Status::Inferred,
        evidence: vec![
            Support::new(
                EvidenceKind::Format,
                Evidence::new(format!(
                    "default {:?} {:?} calling convention ({})",
                    bin.format,
                    arch.id(),
                    conv.name
                )),
                conf,
            )
            .at(entry),
        ],
        callee_cleanup: ret_imm.or((conv.cleanup == StackCleanup::Caller).then_some(0)),
    }
}

/// Parses x86-32 decorated names (`_Func@12` -> `("stdcall", 12)`,
/// `@Func@8` -> `("fastcall", 8)`).
pub fn parse_pe32_decorated_name(raw: &str) -> Option<(&'static str, i64)> {
    let base = raw.split('!').next_back().unwrap_or(raw);
    let (at_pos, tail) = base.rsplit_once('@')?;
    if at_pos.is_empty() || tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes: i64 = tail.parse().ok()?;
    if !(0..=4096).contains(&bytes) || bytes % 4 != 0 {
        return None;
    }
    if base.starts_with('@') {
        Some(("fastcall", bytes))
    } else if base.starts_with('_') {
        Some(("stdcall", bytes))
    } else {
        None
    }
}

fn classify_stack_probe(raw: &str, arch_id: ArchId) -> StackProbeKind {
    let base = raw.split('!').next_back().unwrap_or(raw);
    let trimmed = base
        .trim_start_matches('_')
        .split('@')
        .next()
        .unwrap_or(base);
    let is_probe = matches!(
        trimmed,
        "chkstk" | "chkstk_ms" | "alloca_probe" | "probestack" | "rust_probestack"
    );
    if !is_probe {
        return StackProbeKind::None;
    }
    match arch_id {
        ArchId::X86_64 => StackProbeKind::PreserveAll,
        ArchId::X86 => StackProbeKind::SubEax,
        _ => StackProbeKind::None,
    }
}

/// Builds callee summaries from symbols and GOT/IAT relocations (stack-probe
/// helpers and PE32 decorated stdcall/fastcall names).
pub fn build_import_summaries(bin: &LoadedBinary, arch: &dyn Arch) -> BTreeMap<Va, CalleeSummary> {
    let mut out = BTreeMap::new();
    let default = default_conv(bin, arch);
    let insert_for_name = |va: Va, name: &str, out: &mut BTreeMap<Va, CalleeSummary>| {
        let probe = classify_stack_probe(name, arch.id());
        if probe != StackProbeKind::None {
            out.insert(
                va,
                CalleeSummary {
                    conv: default,
                    callee_cleanup: Some(0),
                    used_arg_regs: None,
                    written_ret_regs: None,
                    is_stack_probe: probe,
                },
            );
            return;
        }
        if arch.id() == ArchId::X86
            && let Some((conv_name, bytes)) = parse_pe32_decorated_name(name)
            && let Some(conv) = find_conv(arch, conv_name)
        {
            // For `fastcall` (`@Func@N`), `@N` includes register args (`ecx`/`edx`),
            // so stack cleanup is only provably 0 when `bytes == 0` without LIR.
            let callee_cleanup = if conv_name == "fastcall" {
                (bytes == 0).then_some(0)
            } else {
                Some(bytes)
            };
            out.insert(
                va,
                CalleeSummary {
                    conv,
                    callee_cleanup,
                    used_arg_regs: None,
                    written_ret_regs: None,
                    is_stack_probe: StackProbeKind::None,
                },
            );
        }
    };

    for sym in &bin.symbols {
        if sym.va.0 != 0 && !sym.name.is_empty() {
            insert_for_name(sym.va, &sym.name, &mut out);
        }
    }
    for rel in &bin.relocations {
        if let (Some(va), Some(name)) = (rel.va, rel.symbol_name.as_deref()) {
            insert_for_name(va, name, &mut out);
        }
    }
    out
}

/// Summarizes an already-constructed SSA function for bottom-up inter-procedural
/// ABI lowering.
pub fn summarize_function(
    ir: &IrFunction,
    _rf: &RegisterFile,
    conv: &'static CallingConvention,
    callee_cleanup: Option<i64>,
) -> CalleeSummary {
    let mut used_args = Vec::new();
    let mut written_rets = Vec::new();
    let mut has_call = false;
    let mut has_tail_call = false;
    let mut has_intrinsic = false;
    for block in &ir.blocks {
        for (pos, &vid) in block.insts.iter().enumerate() {
            let Some(inst) = ir.arena.inst(vid) else {
                continue;
            };
            match inst.op {
                Op::Call(_) => has_call = true,
                Op::Intrinsic(_) => has_intrinsic = true,
                Op::Jump(fg_ir::JumpTarget::Va(_) | fg_ir::JumpTarget::Indirect(_)) => {
                    has_tail_call = true;
                }
                Op::Param {
                    storage: Some(Storage::Reg(r)),
                    ..
                } if (conv.int_args.contains(&r) || conv.fp_args.contains(&r))
                    && !used_args.contains(&r) =>
                {
                    used_args.push(r);
                }
                Op::Write {
                    dst: Storage::Reg(r),
                    ..
                } if (conv.int_ret.contains(&r) || conv.fp_ret.contains(&r))
                    && !written_rets.contains(&r) =>
                {
                    // Confirm this write sits in the exit cluster before `Op::Ret`.
                    let feeds_ret = block.insts[pos + 1..]
                        .iter()
                        .any(|&v| matches!(ir.arena.inst(v).map(|i| i.op), Some(Op::Ret)));
                    if feeds_ret {
                        written_rets.push(r);
                    }
                }
                _ => {}
            }
        }
    }
    // Only pure call/intrinsic-free leaf functions have a closed-world set of
    // used argument and written return registers; functions with calls, tail
    // calls, or intrinsics conservatively leave these `None` so callers never
    // strip pass-through arguments or forwarded returns.
    let is_pure_leaf = !has_call && !has_tail_call && !has_intrinsic;
    let used_arg_regs = is_pure_leaf.then_some(used_args);
    let written_ret_regs = is_pure_leaf.then_some(written_rets);
    CalleeSummary {
        conv,
        callee_cleanup,
        used_arg_regs,
        written_ret_regs,
        is_stack_probe: StackProbeKind::None,
    }
}

fn detect_x86_32_ret_imm(lir: Option<&LirFunction>, rf: &RegisterFile) -> Option<i64> {
    if rf.ptr_width != Width::W32 {
        return None;
    }
    let sp = rf.sp?;
    let ir = lir?.as_ir();
    let mut found: Option<i64> = None;
    for block in &ir.blocks {
        let Some(&last) = block.insts.last() else {
            continue;
        };
        if !matches!(ir.arena.inst(last).map(|i| i.op), Some(Op::Ret)) {
            continue;
        }
        let Some(ret_va) = ir.arena.origin(last).and_then(|o| match o.insns {
            VaSpan::One(v) => Some(v),
            _ => None,
        }) else {
            continue;
        };
        // `lift_ret` emits all `ret` `sp` updates with `ret_va` as their origin:
        // plain `ret` emits 1 write (`sp + 4`); `ret imm16` emits 2 writes
        // (`sp + 4` followed by `sp + imm16`). Ignore earlier `pop`/`add esp`.
        let sp_writes: Vec<ValId> = block
            .insts
            .iter()
            .filter_map(|&vid| {
                let is_ret_va = ir
                    .arena
                    .origin(vid)
                    .is_some_and(|o| o.insns == VaSpan::One(ret_va));
                if !is_ret_va {
                    return None;
                }
                match ir.arena.inst(vid)?.op {
                    Op::Write {
                        dst: Storage::Reg(r),
                        val,
                    } if r == sp => Some(val),
                    _ => None,
                }
            })
            .collect();
        let imm = match sp_writes.as_slice() {
            [_pop4] => Some(0),
            [_pop4, adj] => match ir.arena.inst(*adj).map(|i| i.op) {
                Some(Op::Add(a, b)) => {
                    match (
                        ir.arena.inst(a).map(|i| i.op),
                        ir.arena.inst(b).map(|i| i.op),
                    ) {
                        (Some(Op::Const(c)), _) | (_, Some(Op::Const(c))) => {
                            let v = c as u32 as i64;
                            (v > 0 && v <= u16::MAX as i64).then_some(v)
                        }
                        _ => None,
                    }
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(cur) = imm {
            found = match found {
                None => Some(cur),
                Some(prev) if prev == cur => Some(prev),
                Some(_) => return None,
            };
        }
    }
    found.filter(|&v| v > 0)
}

fn scan_x86_32_live_in_ecx_edx(ir: &IrFunction, rf: &RegisterFile) -> (bool, bool) {
    let ecx = rf.regs.iter().find(|r| r.name == "ecx").map(|r| r.reg);
    let edx = rf.regs.iter().find(|r| r.name == "edx").map(|r| r.reg);
    // If `lift_function` prepended an empty pre-header `bb0 -> Jump(bb1)` for
    // a self-looping entry block, follow it to the real entry block.
    let mut entry_block = match ir.blocks.first() {
        Some(b) => b,
        None => return (false, false),
    };
    if entry_block.insts.len() == 1
        && let Some(Op::Jump(fg_ir::JumpTarget::Block(next))) =
            ir.arena.inst(entry_block.insts[0]).map(|i| i.op)
        && let Some(target) = ir.blocks.get(next.0 as usize)
    {
        entry_block = target;
    }
    let mut ecx_written = false;
    let mut edx_written = false;
    let mut ecx_live_in = false;
    let mut edx_live_in = false;
    for &vid in &entry_block.insts {
        let Some(inst) = ir.arena.inst(vid) else {
            continue;
        };
        match inst.op {
            Op::Read(Storage::Reg(r)) => {
                if Some(r) == ecx && !ecx_written {
                    ecx_live_in = true;
                }
                if Some(r) == edx && !edx_written {
                    edx_live_in = true;
                }
            }
            Op::Write {
                dst: Storage::Reg(r),
                ..
            } => {
                if Some(r) == ecx {
                    ecx_written = true;
                }
                if Some(r) == edx {
                    edx_written = true;
                }
            }
            _ => {}
        }
    }
    (ecx_live_in, edx_live_in)
}

/// Lowers every [`Op::Call`] site in an SSA [`IrFunction`] by moving the
/// contiguous pre-call `Op::Write` cluster into `CallData::{args, arg_storages,
/// sp_val}`, recording live post-call return reads into `CallData::{rets,
/// ret_storages}`, stripping the pre-call `Op::Write` instructions, and
/// optionally compacting the arena.
pub fn lower_calls<'a>(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    resolve_site: &dyn Fn(
        CallTarget,
        Option<Va>,
    ) -> (&'static CallingConvention, Option<&'a CalleeSummary>),
    compact: bool,
    log: &mut ExplainLog,
) -> AbiLowerStats {
    lower_calls_with_trace(ir, rf, resolve_site, None, compact, log)
}

/// Same as [`lower_calls`], also remapping `trace` when compaction runs.
pub fn lower_calls_with_trace<'a>(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    resolve_site: &dyn Fn(
        CallTarget,
        Option<Va>,
    ) -> (&'static CallingConvention, Option<&'a CalleeSummary>),
    trace: Option<&mut SsaRegTrace>,
    compact: bool,
    log: &mut ExplainLog,
) -> AbiLowerStats {
    let mut stats = AbiLowerStats::default();
    if !ir.is_ssa || ir.blocks.is_empty() {
        return stats;
    }

    // Count uses of every ValId so only actually-used return reads are attached.
    let mut use_counts = vec![0u32; ir.arena.len()];
    for block in &ir.blocks {
        for &vid in &block.insts {
            if let Some(inst) = ir.arena.inst(vid) {
                inst.op.for_each_use(&ir.arena, |u| {
                    if let Some(slot) = use_counts.get_mut(u.0 as usize) {
                        *slot = slot.saturating_add(1);
                    }
                });
            }
        }
    }

    for bi in 0..ir.blocks.len() {
        let insts_len = ir.blocks[bi].insts.len();
        let mut drop_flags = vec![false; insts_len];
        let mut pos = 0usize;
        while pos < insts_len {
            let call_vid = ir.blocks[bi].insts[pos];
            let Some(Op::Call(cid)) = ir.arena.inst(call_vid).map(|i| i.op) else {
                pos += 1;
                continue;
            };
            let Some(call_copy) = ir.arena.call(cid).copied() else {
                pos += 1;
                continue;
            };
            let call_va = ir.arena.origin(call_vid).and_then(|o| match o.insns {
                VaSpan::One(v) => Some(v),
                _ => None,
            });
            let (conv, summary) = resolve_site(call_copy.target, call_va);

            // Walk backward over the contiguous pre-call Op::Write cluster,
            // tracking each write's instruction index so only writes consumed
            // into `CallData` (or pruned by a verified summary) are stripped.
            let mut cluster_start = pos;
            let mut sp_val: Option<ValId> = call_copy.sp_val;
            let mut written_args: BTreeMap<Reg, (ValId, Vec<usize>)> = BTreeMap::new();
            while cluster_start > 0 {
                let prev_idx = cluster_start - 1;
                let prev_vid = ir.blocks[bi].insts[prev_idx];
                let Some(Op::Write { dst, val }) = ir.arena.inst(prev_vid).map(|i| i.op) else {
                    break;
                };
                if let Storage::Reg(r) = dst {
                    if rf.sp == Some(r) {
                        sp_val.get_or_insert(val);
                        drop_flags[prev_idx] = true;
                        stats.writes_stripped += 1;
                    } else {
                        written_args
                            .entry(r)
                            .and_modify(|e| e.1.push(prev_idx))
                            .or_insert_with(|| (val, vec![prev_idx]));
                    }
                    cluster_start -= 1;
                } else {
                    break;
                }
            }

            // Build canonical ordered arg/arg_storage arrays and strip only
            // writes belonging to the convention's argument registers.
            let filter_args = summary.and_then(|s| s.used_arg_regs.as_deref());
            let mut arg_vals: Vec<ValId> = Vec::new();
            let mut arg_stors: Vec<Storage> = Vec::new();
            for &r in conv.int_args.iter().chain(conv.fp_args.iter()) {
                if let Some((v, idxs)) = written_args.get(&r) {
                    if filter_args.is_none_or(|allowed| allowed.contains(&r)) {
                        arg_vals.push(*v);
                        arg_stors.push(Storage::Reg(r));
                    }
                    for &idx in idxs {
                        if !drop_flags[idx] {
                            drop_flags[idx] = true;
                            stats.writes_stripped += 1;
                        }
                    }
                }
            }

            // Scan contiguous post-call Op::Read cluster for live ABI returns.
            let mut post_reads: BTreeMap<Reg, ValId> = BTreeMap::new();
            let mut rp = pos + 1;
            while rp < insts_len {
                let rv = ir.blocks[bi].insts[rp];
                let Some(Op::Read(Storage::Reg(r))) = ir.arena.inst(rv).map(|i| i.op) else {
                    break;
                };
                post_reads.entry(r).or_insert(rv);
                rp += 1;
            }
            let filter_rets = summary.and_then(|s| s.written_ret_regs.as_deref());
            let mut ret_vals: Vec<ValId> = Vec::new();
            let mut ret_stors: Vec<Storage> = Vec::new();
            for &r in conv.int_ret.iter().chain(conv.fp_ret.iter()) {
                if let Some(&rv) = post_reads.get(&r)
                    && use_counts.get(rv.0 as usize).copied().unwrap_or(0) > 0
                    && filter_rets.is_none_or(|allowed| allowed.contains(&r))
                {
                    ret_vals.push(rv);
                    ret_stors.push(Storage::Reg(r));
                }
            }

            let args_range = ir.arena.push_args(&arg_vals);
            let arg_stors_range = ir.arena.push_storages(&arg_stors);
            let rets_range = ir.arena.push_args(&ret_vals);
            let ret_stors_range = ir.arena.push_storages(&ret_stors);
            if let Some(call_mut) = ir.arena.call_mut(cid) {
                call_mut.args = args_range;
                call_mut.arg_storages = arg_stors_range;
                call_mut.rets = rets_range;
                call_mut.ret_storages = ret_stors_range;
                call_mut.sp_val = sp_val;
                call_mut.conv = Some(conv.name);
            }
            stats.calls_lowered += 1;
            stats.args_attached += arg_vals.len();
            stats.rets_attached += ret_vals.len();
            log.record(|| ExplainEntry {
                pass: PassId::ABI_LOWER,
                block: Some(ir.blocks[bi].id),
                insns: call_va.into_iter().collect(),
                before: format!(
                    "call v{} ({} pre-call writes)",
                    call_vid.0,
                    pos - cluster_start
                ),
                after: format!(
                    "call<{}> ({} args, {} rets)",
                    conv.name,
                    arg_vals.len(),
                    ret_vals.len()
                ),
                reason: "lowered call site to explicit ABI arguments and returns".into(),
            });
            pos += 1;
        }

        if drop_flags.iter().any(|&d| d) {
            let mut keep = Vec::with_capacity(insts_len);
            for (i, &vid) in ir.blocks[bi].insts.iter().enumerate() {
                if !drop_flags[i] {
                    keep.push(vid);
                }
            }
            ir.blocks[bi].insts = keep;
        }
    }

    if compact {
        let (removed, map) = ir.compact_with_map();
        stats.arena_compacted = removed;
        if let Some(trace) = trace {
            let remap = |v: ValId| -> Option<ValId> {
                map.get(v.0 as usize).copied().filter(|&m| m.0 != u32::MAX)
            };
            for slot in trace
                .block_entry_sp
                .iter_mut()
                .chain(trace.block_exit_sp.iter_mut())
                .chain(trace.block_entry_fp.iter_mut())
                .chain(trace.block_exit_fp.iter_mut())
            {
                *slot = slot.and_then(remap);
            }
            trace.sp_updates.retain_mut(|(_, _, v)| {
                if let Some(nv) = remap(*v) {
                    *v = nv;
                    true
                } else {
                    false
                }
            });
            trace.fp_updates.retain_mut(|(_, _, v)| {
                if let Some(nv) = remap(*v) {
                    *v = nv;
                    true
                } else {
                    false
                }
            });
        }
    }

    stats
}

/// Emits a [`Claim::CallingConv`] fact for `entry` into `store`.
pub fn emit_calling_conv_fact(
    entry: Va,
    detected: &DetectedConv,
    store: &mut FactStore,
    input_facts: &[FactId],
) -> Result<FactId, StoreError> {
    let mut prov = Provenance::new("ir.abi", 1);
    prov.inputs = input_facts.to_vec();
    prov.insns = vec![entry];
    let fact = Fact::new(
        Claim::CallingConv {
            func: entry,
            conv: detected.conv.name.into(),
        },
        detected.status,
        detected.confidence,
        prov,
        detected.evidence.clone(),
    )
    .expect("valid CallingConv fact");
    let id = fact.id();
    store.insert(fact)?;
    Ok(id)
}

/// One-pass orchestrator combining calling-convention detection, ABI-aware SSA
/// construction with per-callsite effects, call lowering (stripping pre-call
/// `Write`s), affine stack tracking, unwind CFA cross-checking, and optional
/// `FactStore` emission.
#[allow(clippy::too_many_arguments)]
pub fn analyze_function_stack_abi(
    lir: LirFunction,
    bin: &LoadedBinary,
    file: &[u8],
    arch: &dyn Arch,
    summaries: &BTreeMap<Va, CalleeSummary>,
    store: Option<&mut FactStore>,
    input_facts: &[FactId],
    log: &mut ExplainLog,
) -> (IrFunction, StackAbiReport) {
    analyze_function_stack_abi_with_cfi(
        lir,
        bin,
        file,
        arch,
        summaries,
        store,
        input_facts,
        None,
        log,
    )
}

/// Same as [`analyze_function_stack_abi`], accepting a pre-opened [`EhFrameCfi`]
/// so batch callers analyzing many functions in an ELF binary avoid reopening
/// `.eh_frame` per function.
#[allow(clippy::too_many_arguments)]
pub fn analyze_function_stack_abi_with_cfi(
    lir: LirFunction,
    bin: &LoadedBinary,
    file: &[u8],
    arch: &dyn Arch,
    summaries: &BTreeMap<Va, CalleeSummary>,
    store: Option<&mut FactStore>,
    input_facts: &[FactId],
    preopened_cfi: Option<&EhFrameCfi<'_>>,
    log: &mut ExplainLog,
) -> (IrFunction, StackAbiReport) {
    let rf = arch.registers();
    let entry = lir.as_ir().entry;
    let detected = detect_convention(bin, arch, entry, Some(&lir), store.as_deref());
    let default_cc = default_conv(bin, arch);
    let mut ir = lir.into_ir();

    let per_site = |target: CallTarget, _va: Option<Va>| -> CallSiteEffect<'_> {
        if let CallTarget::Direct(tva) = target
            && let Some(sum) = summaries.get(&tva)
        {
            return sum.to_call_site_effect(rf);
        }
        CallSiteEffect::from_conv(default_cc, rf)
    };
    let ssa_opts = SsaOptions {
        call_effect: CallEffect::PerSite(&per_site),
        exit_live_out: ExitLiveOut::Abi(detected.conv),
        compact_arena: true,
    };
    let (ssa, mut trace) = construct_ssa_with_trace(&mut ir, rf, &ssa_opts, log);

    let lower_resolver = |target: CallTarget,
                          _va: Option<Va>|
     -> (&'static CallingConvention, Option<&CalleeSummary>) {
        if let CallTarget::Direct(tva) = target
            && let Some(sum) = summaries.get(&tva)
        {
            return (sum.conv, Some(sum));
        }
        (default_cc, None)
    };
    let mut abi =
        lower_calls_with_trace(&mut ir, rf, &lower_resolver, Some(&mut trace), false, log);

    let stack_opts = StackOptions {
        conv: detected.conv,
        callee_cleanup: detected.callee_cleanup.unwrap_or(0),
    };
    let stack = analyze_stack_with_cfi(
        &ir,
        rf,
        &trace,
        &stack_opts,
        Some(bin),
        Some(file),
        preopened_cfi,
    );
    // Sweep any dead trace-only sp/fp nodes and dead pre-call values now that
    // stack analysis has consumed `trace`, compacting the arena once.
    abi.arena_compacted += prune_dead_ssa(&mut ir, true);
    let summary = summarize_function(&ir, rf, detected.conv, detected.callee_cleanup);

    if let Some(store) = store {
        let _ = emit_calling_conv_fact(entry, &detected, store, input_facts);
        let _ = emit_stack_facts(&stack, store, input_facts);
    }

    (
        ir,
        StackAbiReport {
            conv: detected,
            ssa,
            abi,
            stack,
            summary,
        },
    )
}
