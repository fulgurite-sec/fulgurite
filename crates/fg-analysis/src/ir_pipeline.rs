// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! End-to-end per-function IR pipeline orchestrating function lifting, SSA
//! construction, stack/ABI analysis, stack-slot promotion, flag/slice folding,
//! Wegman & Zadeck SCCP, and DCE with deterministic on-demand [`ExplainLog`].

use crate::abi::{
    CalleeSummary, StackAbiReport, analyze_function_stack_abi_with_cfi, build_import_summaries,
};
use crate::cfg;
use crate::lift::{ExecImage, LiftOptions, LiftStats, lift_function_in_image};
use crate::mir::{fold_flags_and_slices, lower_non_ssa_mir, promote_stack_slots, run_dce};
use crate::sccp::{RodataImage, SccpOptions, run_sccp_with_block_map};
use crate::stack::{StackAnalysis, StackVal};
use fg_core::Va;
use fg_facts::{FactId, FactStore};
use fg_ir::{Arch, BlockId, ExplainLog, IrFunction, MirFunction, Mode, Tier};
use fg_loader::LoadedBinary;
use fg_loader::elf::EhFrameCfi;
use std::collections::BTreeMap;

/// Reusable binary-level analysis context so callers processing many functions
/// in one binary avoid re-scanning segments, `.eh_frame`, `.rodata`, or import
/// summaries per function.
pub struct IrBinaryContext<'a> {
    /// Executable segment view for fast function lifting.
    pub exec: ExecImage<'a>,
    /// Lazy `.eh_frame` CFI reader for ELF binaries.
    pub eh_cfi: Option<EhFrameCfi<'a>>,
    /// Read-only segment and relocation index for `.rodata` constant folding.
    pub rodata: RodataImage<'a>,
    /// Callee ABI and stack-probe summaries keyed by target VA.
    pub summaries: BTreeMap<Va, CalleeSummary>,
}

impl<'a> IrBinaryContext<'a> {
    /// Builds a reusable context for `bin`, `file`, and `arch`.
    pub fn new(bin: &LoadedBinary, file: &'a [u8], arch: &dyn Arch) -> IrBinaryContext<'a> {
        IrBinaryContext {
            exec: ExecImage::new(bin, file),
            eh_cfi: EhFrameCfi::open(bin, file),
            rodata: RodataImage::new(bin, file),
            summaries: build_import_summaries(bin, arch),
        }
    }
}

/// Options controlling [`run_ir_pipeline`] and [`run_ir_pipeline_with_context`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrPipelineOptions {
    /// Target IR abstraction tier (`Lir` or `Mir`).
    pub tier: Tier,
    /// Emit SSA form (`true`) or non-SSA form (`false`).
    pub ssa: bool,
    /// Fold constant-address loads from non-relocated read-only segments in SCCP.
    pub fold_rodata_loads: bool,
    /// Promote non-escaping, non-overlapping stack slots in MIR.
    pub promote_stack_slots: bool,
    /// Maximum `(flag_fold -> sccp)` optimization rounds (stops early on fixpoint).
    pub max_opt_rounds: usize,
    /// Enable deterministic rewrite logging (`ExplainLog`).
    pub explain: bool,
}

impl Default for IrPipelineOptions {
    fn default() -> IrPipelineOptions {
        IrPipelineOptions {
            tier: Tier::Mir,
            ssa: true,
            fold_rodata_loads: true,
            promote_stack_slots: true,
            max_opt_rounds: 2,
            explain: false,
        }
    }
}

/// Aggregate MIR pass statistics returned inside [`IrPipelineResult`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MirPipelineStats {
    /// Number of stack slots promoted into MIR SSA / `Storage::StackSlot`.
    pub slots_promoted: usize,
    /// Number of unused x86 return-address pop loads dropped.
    pub ret_loads_dropped: usize,
    /// Number of flag/comparison predicates folded.
    pub flags_folded: usize,
    /// Number of sub-register / XMM / V-register slice round-trips folded.
    pub slices_folded: usize,
    /// Number of exact arithmetic/bitwise identities folded.
    pub arith_folded: usize,
    /// Number of pure instructions folded to constants by SCCP.
    pub consts_folded: usize,
    /// Number of read-only data loads folded to constants by SCCP.
    pub rodata_loads_folded: usize,
    /// Number of constant branches folded by SCCP.
    pub branches_folded: usize,
    /// Number of constant jump-table switches folded by SCCP.
    pub switches_folded: usize,
    /// Number of unreachable basic blocks pruned by SCCP.
    pub blocks_pruned: usize,
    /// Number of instructions eliminated by DCE.
    pub dce_removed: usize,
    /// Number of `(flag_fold -> sccp)` rounds executed.
    pub opt_rounds_run: usize,
}

/// Combined output of [`run_ir_pipeline`] / [`run_ir_pipeline_with_context`].
#[derive(Clone, Debug)]
pub struct IrPipelineResult {
    /// Resulting LIR or MIR function.
    pub ir: IrFunction,
    /// Function lifting metrics.
    pub lift: LiftStats,
    /// Stack/ABI analysis report (populated whenever SSA or MIR ran).
    pub stack_abi: Option<StackAbiReport>,
    /// MIR lowering and optimization metrics.
    pub mir_stats: MirPipelineStats,
    /// Deterministic rewrite log (empty when `opts.explain == false`).
    pub explain: ExplainLog,
}

impl IrPipelineResult {
    /// Unwraps `self.ir` as a typed [`MirFunction`] if `ir.tier == Tier::Mir`.
    pub fn into_mir(self) -> Option<MirFunction> {
        MirFunction::try_from_ir(self.ir)
    }
}

/// Runs the full requested IR pipeline for one function, building a one-shot
/// [`IrBinaryContext`].
#[allow(clippy::too_many_arguments)]
pub fn run_ir_pipeline(
    bin: &LoadedBinary,
    file: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    entry: Va,
    func: &cfg::Function,
    opts: &IrPipelineOptions,
    store: Option<&mut FactStore>,
    input_facts: &[FactId],
) -> IrPipelineResult {
    let ctx = IrBinaryContext::new(bin, file, arch);
    run_ir_pipeline_with_context(
        &ctx,
        bin,
        file,
        arch,
        mode,
        entry,
        func,
        opts,
        store,
        input_facts,
    )
}

/// Runs the full requested IR pipeline for one function using a reusable
/// [`IrBinaryContext`].
#[allow(clippy::too_many_arguments)]
pub fn run_ir_pipeline_with_context(
    ctx: &IrBinaryContext<'_>,
    bin: &LoadedBinary,
    file: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    entry: Va,
    func: &cfg::Function,
    opts: &IrPipelineOptions,
    store: Option<&mut FactStore>,
    input_facts: &[FactId],
) -> IrPipelineResult {
    let mut log = if opts.explain {
        ExplainLog::enabled()
    } else {
        ExplainLog::disabled()
    };
    let rf = arch.registers();
    let (lir, lift) =
        lift_function_in_image(&ctx.exec, arch, mode, entry, func, &LiftOptions::default());

    match (opts.tier, opts.ssa) {
        (Tier::Lir, false) => IrPipelineResult {
            ir: lir.into_ir(),
            lift,
            stack_abi: None,
            mir_stats: MirPipelineStats::default(),
            explain: log,
        },
        (Tier::Lir, true) => {
            let (ir, report) = analyze_function_stack_abi_with_cfi(
                lir,
                bin,
                file,
                arch,
                &ctx.summaries,
                store,
                input_facts,
                ctx.eh_cfi.as_ref(),
                &mut log,
            );
            IrPipelineResult {
                ir,
                lift,
                stack_abi: Some(report),
                mir_stats: MirPipelineStats::default(),
                explain: log,
            }
        }
        (Tier::Mir, false) => {
            // Run stack/ABI analysis on a cloned SSA view to obtain verified
            // block-entry sp offsets and escape/overlap-checked slot metadata.
            let mut analysis_log = ExplainLog::disabled();
            let (_ssa_ir, report) = analyze_function_stack_abi_with_cfi(
                lir.clone(),
                bin,
                file,
                arch,
                &ctx.summaries,
                store,
                input_facts,
                ctx.eh_cfi.as_ref(),
                &mut analysis_log,
            );
            let (ir, non_ssa_stats) = lower_non_ssa_mir(lir, rf, &report.stack, &mut log);
            let mir_stats = MirPipelineStats {
                slots_promoted: non_ssa_stats.slots_promoted,
                ret_loads_dropped: non_ssa_stats.ret_loads_dropped,
                flags_folded: non_ssa_stats.local_folds,
                ..MirPipelineStats::default()
            };
            IrPipelineResult {
                ir,
                lift,
                stack_abi: Some(report),
                mir_stats,
                explain: log,
            }
        }
        (Tier::Mir, true) => {
            let (mut ir, mut report) = analyze_function_stack_abi_with_cfi(
                lir,
                bin,
                file,
                arch,
                &ctx.summaries,
                store,
                input_facts,
                ctx.eh_cfi.as_ref(),
                &mut log,
            );
            ir.tier = Tier::Mir;
            let mut mir_stats = MirPipelineStats::default();

            if opts.promote_stack_slots {
                let ps = promote_stack_slots(&mut ir, rf, &report.stack, &mut log);
                mir_stats.slots_promoted = ps.slots_promoted;
                mir_stats.ret_loads_dropped = ps.ret_loads_dropped;
            }

            let sccp_opts = SccpOptions {
                fold_rodata_loads: opts.fold_rodata_loads,
            };
            let max_rounds = opts.max_opt_rounds.max(1);
            for round in 0..max_rounds {
                mir_stats.opt_rounds_run = round + 1;
                let fs = fold_flags_and_slices(&mut ir, rf, &mut log);
                mir_stats.flags_folded += fs.flags_folded;
                mir_stats.slices_folded += fs.slices_folded;
                mir_stats.arith_folded += fs.arith_folded;

                let (ss, block_map) =
                    run_sccp_with_block_map(&mut ir, rf, Some(&ctx.rodata), &sccp_opts, &mut log);
                if let Some(old_to_new) = block_map {
                    remap_stack_blocks(&mut report.stack, &old_to_new, ir.blocks.len());
                }
                mir_stats.consts_folded += ss.consts_folded;
                mir_stats.rodata_loads_folded += ss.rodata_loads_folded;
                mir_stats.branches_folded += ss.branches_folded;
                mir_stats.switches_folded += ss.switches_folded;
                mir_stats.blocks_pruned += ss.blocks_pruned;

                if !ss.changed {
                    break;
                }
            }

            let ds = run_dce(&mut ir, rf, &mut log);
            mir_stats.dce_removed = ds.insts_removed;

            IrPipelineResult {
                ir,
                lift,
                stack_abi: Some(report),
                mir_stats,
                explain: log,
            }
        }
    }
}

/// Remaps `StackAnalysis`'s per-block `sp` tables and diagnostic `BlockId`s
/// after SCCP prunes unreachable blocks and renumbers surviving blocks in RPO.
fn remap_stack_blocks(stack: &mut StackAnalysis, old_to_new: &[BlockId], new_len: usize) {
    let mut new_entry = vec![StackVal::Top; new_len];
    let mut new_exit = vec![StackVal::Top; new_len];
    for (old_bi, &new_bid) in old_to_new.iter().enumerate() {
        let new_bi = new_bid.0 as usize;
        if new_bid.0 != u32::MAX && new_bi < new_len {
            if let Some(&v) = stack.block_entry_sp.get(old_bi) {
                new_entry[new_bi] = v;
            }
            if let Some(&v) = stack.block_exit_sp.get(old_bi) {
                new_exit[new_bi] = v;
            }
        }
    }
    stack.block_entry_sp = new_entry;
    stack.block_exit_sp = new_exit;

    stack.diagnostics.retain_mut(|d| {
        if let Some(&new_bid) = old_to_new.get(d.block.0 as usize)
            && new_bid.0 != u32::MAX
            && (new_bid.0 as usize) < new_len
        {
            d.block = new_bid;
            true
        } else {
            false
        }
    });
}
