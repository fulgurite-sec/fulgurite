// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Function-level LIR/MIR lifting, SSA/stack/ABI reporting, and deterministic
//! rewrite explanations (`ExplainLog`) exposed through [`Session::ir`] and
//! [`Session::ir_each`].
//!
//! Re-exports all of [`fg_ir`] so front ends depending only on `fg-service` can
//! access IR types, verifiers, and instruction tokens through `fg_service::ir`.

pub use fg_ir::*;

use crate::Session;
use crate::disasm::Namer;
use crate::functions::FunctionsError;
use fg_analysis::abi::{
    CalleeSummary, StackAbiReport, analyze_function_stack_abi_with_cfi, detect_convention,
    find_conv,
};
use fg_analysis::cfg;
use fg_analysis::ir_pipeline::{
    IrBinaryContext, IrPipelineOptions, MirPipelineStats, run_ir_pipeline_with_context,
};
use fg_analysis::lift::{LiftOptions, LiftStats, lift_function_in_image};
use fg_analysis::mir::fmt_slot_name;
use fg_analysis::ssa::StackProbeKind;
use fg_analysis::stack::StackVal;
use fg_core::{ArchId, Endian, Va};
use fg_facts::{Bucket, CfaStatus, Claim, FactStore, Slot, StackSlotKind, Status, Verdict};
use fg_loader::{LoadedBinary, SeedKind, SymbolTable};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::ControlFlow;

/// Maximum unique direct internal callees pre-summarized per function.
const MAX_CALLEE_SUMMARIES_PER_FN: usize = 64;
/// Maximum CFG basic blocks in an internal callee eligible for pre-summarization.
const MAX_CALLEE_BLOCKS: usize = 256;
/// Maximum decoded machine instructions in an internal callee eligible for pre-summarization.
const MAX_CALLEE_INSNS: usize = 4096;

/// Which function(s) to lift to IR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrTarget {
    /// Every accepted recovered function in ascending entry-address order.
    All,
    /// The binary's entry point.
    Entry,
    /// A function entry address, `.cold` fragment address, or interior code address.
    Address(Va),
    /// A symbol name, `name@plt` label, Go symbol, or `sub_<hex>` / `fn_<hex>`.
    Name(String),
}

/// Options controlling [`Session::ir`] and [`Session::ir_each`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrOptions {
    /// Target IR abstraction tier (`Lir` or `Mir`).
    pub tier: Tier,
    /// Explicit SSA override (`None` defaults to `true` for `Mir`, `false` for `Lir`).
    pub ssa: Option<bool>,
    /// Inline single-use pure expressions in `body_text` (`FormatOptions::human()`).
    pub fold_expressions: bool,
    /// Append `; [pass @0xva <- vN]` provenance comments to each IR line in `body_text`.
    pub show_origins: bool,
    /// Capture the deterministic pass-by-pass rewrite log (`ExplainLog`).
    pub explain: bool,
    /// Include stack-frame analysis even when emitting raw non-SSA LIR.
    pub include_stack: bool,
    /// Fold constant loads from non-relocated read-only segments in MIR SCCP.
    pub fold_rodata_loads: bool,
    /// Promote non-escaping, non-overlapping stack slots in MIR.
    pub promote_stack_slots: bool,
    /// Pre-summarize direct internal callees (and PLT/Go targets) for accurate ABI lowering.
    pub summarize_callees: bool,
}

impl Default for IrOptions {
    fn default() -> IrOptions {
        IrOptions {
            tier: Tier::Mir,
            ssa: None,
            fold_expressions: false,
            show_origins: false,
            explain: false,
            include_stack: false,
            fold_rodata_loads: true,
            promote_stack_slots: true,
            summarize_callees: true,
        }
    }
}

impl IrOptions {
    /// Effective SSA setting after applying the tier default (`true` for `Mir`,
    /// `false` for `Lir` when `self.ssa` is `None`).
    #[inline]
    pub fn effective_ssa(&self) -> bool {
        self.ssa.unwrap_or(self.tier == Tier::Mir)
    }
}

/// Why an IR request could not be completed.
#[derive(Debug)]
pub enum IrError {
    /// Underlying function recovery failed or architecture is unsupported.
    Functions(FunctionsError),
    /// `IrTarget::Entry` was requested on a binary with no entry point.
    NoEntryPoint,
    /// No symbol, label, or `sub_<hex>` matched this name.
    UnknownName(String),
    /// Multiple distinct recovered functions share this symbol name.
    AmbiguousName {
        /// Queried symbol name.
        name: String,
        /// Candidate function entry addresses in ascending order.
        candidates: Vec<Va>,
    },
    /// The address is not inside any recovered function.
    NotAFunction {
        /// Queried or symbol address.
        va: Va,
        /// Symbol name if the query was by name.
        label: Option<String>,
    },
}

impl fmt::Display for IrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IrError::Functions(e) => e.fmt(f),
            IrError::NoEntryPoint => write!(f, "binary has no entry point"),
            IrError::UnknownName(n) => write!(f, "no function or symbol is named {n:?}"),
            IrError::AmbiguousName { name, candidates } => {
                let addrs: Vec<String> = candidates.iter().map(|v| format!("{v}")).collect();
                write!(
                    f,
                    "symbol {name:?} matches {} functions ({}); pass an explicit address",
                    candidates.len(),
                    addrs.join(", ")
                )
            }
            IrError::NotAFunction {
                va,
                label: Some(name),
            } => write!(f, "{va} ({name:?}) is not in any recovered function"),
            IrError::NotAFunction { va, label: None } => {
                write!(f, "address {va} is not in any recovered function")
            }
        }
    }
}

impl std::error::Error for IrError {}

/// Collected result of [`Session::ir`].
#[derive(Clone, Debug, Serialize)]
pub struct IrReport {
    /// Lifted function reports in deterministic order.
    pub functions: Vec<IrFunctionReport>,
}

/// Serializable mirror of [`LiftStats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IrLiftStats {
    /// Number of `cfg::Block` nodes visited.
    pub cfg_blocks: usize,
    /// Number of IR basic blocks emitted.
    pub ir_blocks: usize,
    /// Total machine instructions lifted.
    pub insns_lifted: usize,
    /// Number of `Op::Intrinsic` instructions remaining after lifting.
    pub intrinsics: usize,
    /// Number of instructions removed by block-local dead-flag pruning.
    pub dead_flags_pruned: usize,
}

impl From<LiftStats> for IrLiftStats {
    fn from(s: LiftStats) -> IrLiftStats {
        IrLiftStats {
            cfg_blocks: s.cfg_blocks,
            ir_blocks: s.ir_blocks,
            insns_lifted: s.insns_lifted,
            intrinsics: s.intrinsics,
            dead_flags_pruned: s.dead_flags_pruned,
        }
    }
}

/// Serializable mirror of [`MirPipelineStats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IrMirStats {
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

impl From<MirPipelineStats> for IrMirStats {
    fn from(s: MirPipelineStats) -> IrMirStats {
        IrMirStats {
            slots_promoted: s.slots_promoted,
            ret_loads_dropped: s.ret_loads_dropped,
            flags_folded: s.flags_folded,
            slices_folded: s.slices_folded,
            arith_folded: s.arith_folded,
            consts_folded: s.consts_folded,
            rodata_loads_folded: s.rodata_loads_folded,
            branches_folded: s.branches_folded,
            switches_folded: s.switches_folded,
            blocks_pruned: s.blocks_pruned,
            dce_removed: s.dce_removed,
            opt_rounds_run: s.opt_rounds_run,
        }
    }
}

/// Calling convention claim for a lifted function.
#[derive(Clone, Debug, Serialize)]
pub struct IrConvReport {
    /// Calling convention identifier (`"sysv-amd64"`, `"win64"`, `"aapcs64"`, ...).
    pub name: String,
    /// Confidence in this selection (`0.0..=1.0`).
    pub confidence: f32,
    /// Confidence display bucket.
    pub bucket: Bucket,
    /// Fact status (`Declared`, `Inferred`, `User`).
    pub status: Status,
    /// Plain-English evidence strings.
    pub evidence: Vec<String>,
    /// Detected callee-cleanup byte count on x86-32 (`ret imm16`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_cleanup: Option<i64>,
}

/// One discovered stack-frame slot with promotion status.
#[derive(Clone, Debug, Serialize)]
pub struct IrSlotReport {
    /// Signed byte offset relative to entry `sp` (or aligned base if `aligned_base.is_some()`).
    pub offset: i64,
    /// Access width in bytes.
    pub size: u16,
    /// Classified role of the slot.
    pub role: StackSlotKind,
    /// Saved register name occupying this slot, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_reg: Option<String>,
    /// True if the slot's address escapes or is dynamically indexed.
    pub escaped: bool,
    /// True if another discovered slot overlaps this slot's byte range.
    pub overlapping: bool,
    /// Set to `Some(align)` when addressed relative to a realigned frame base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aligned_base: Option<u32>,
    /// Number of loads observed at this slot.
    pub read_count: u32,
    /// Number of stores observed at this slot.
    pub write_count: u32,
    /// First machine instruction address accessing this slot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_va: Option<Va>,
    /// MIR promoted slot label (e.g. `"s0 (stack_-0x18)"`), if promoted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promoted_to: Option<String>,
}

/// Tracked stack-pointer value entering and exiting one basic block.
#[derive(Clone, Debug, Serialize)]
pub struct IrBlockSp {
    /// Basic block ID.
    pub block: BlockId,
    /// Block entry VA, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_va: Option<Va>,
    /// Tracked `sp` entering this block.
    pub entry_sp: String,
    /// Tracked `sp` exiting this block.
    pub exit_sp: String,
}

/// Stack-tracking or unwind CFA diagnostic.
#[derive(Clone, Debug, Serialize)]
pub struct IrDiagnostic {
    /// Stable diagnostic code (`"ir.stack.imbalance"` or `"ir.stack.cfa_mismatch"`).
    pub code: String,
    /// Relevant machine instruction address, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<Va>,
    /// Basic block containing the issue.
    pub block: BlockId,
    /// Human-readable explanation.
    pub message: String,
}

/// Stack-frame and CFA cross-check report for a lifted function.
#[derive(Clone, Debug, Serialize)]
pub struct IrStackReport {
    /// Maximum static frame allocation below entry `sp` in bytes.
    pub frame_size: u64,
    /// Minimum observed concrete `sp` offset (`<= 0`).
    pub min_sp_delta: i64,
    /// True if the function establishes or reads a dedicated frame pointer.
    pub uses_fp: bool,
    /// True if a dynamic stack adjustment (`alloca`/VLA) was observed.
    pub has_dynamic_alloc: bool,
    /// True if stack realignment (e.g. `and rsp, -32`) was observed.
    pub has_realignment: bool,
    /// True if every returning and tail-call path proves a balanced `sp`.
    pub balanced: bool,
    /// Outcome of cross-checking tracked `sp`/`fp` against `.eh_frame`/`.pdata`.
    pub cfa_status: CfaStatus,
    /// Number of CFG/update points checked against unwind rules.
    pub cfa_points_checked: usize,
    /// Number of dynamic CFA expression rules skipped cleanly.
    pub cfa_skipped_dynamic: usize,
    /// Discovered stack-frame slots sorted deterministically.
    pub slots: Vec<IrSlotReport>,
    /// Per-block tracked `sp` deltas.
    pub block_sp: Vec<IrBlockSp>,
    /// Stack balance and CFA diagnostics.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<IrDiagnostic>,
}

/// Complete IR report for one recovered function.
#[derive(Clone, Debug, Serialize)]
pub struct IrFunctionReport {
    /// Function entry address.
    pub entry: Va,
    /// Best resolved symbol or PLT label name, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Original queried address when resolved from an interior block or `.cold` fragment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_from: Option<Va>,
    /// Confidence of the underlying `IsFunction` claim.
    pub confidence: f32,
    /// Display bucket of `confidence`.
    pub bucket: Bucket,
    /// Status of the underlying `IsFunction` claim.
    pub status: Status,
    /// Pass that established the function (`seeds`, `cfg.calls`, `cfg.unwind`, ...).
    pub found_by: String,
    /// True if the function is proven never to return.
    pub no_return: bool,
    /// Emitted IR tier (`Lir` or `Mir`).
    pub tier: Tier,
    /// True if `ir` is in strict SSA form.
    pub is_ssa: bool,
    /// Native pointer width in bits (`32` or `64`).
    pub ptr_width: u16,
    /// Default byte order.
    pub endian: Endian,
    /// Detected calling convention with confidence and evidence, when analyzed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calling_conv: Option<IrConvReport>,
    /// Function lifting metrics.
    pub lift_stats: IrLiftStats,
    /// MIR optimization metrics (`Some` when `tier == Tier::Mir`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mir_stats: Option<IrMirStats>,
    /// Stack-frame and CFA cross-check report, when analyzed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<IrStackReport>,
    /// Deterministic formatted IR body with inline `<symbol>` annotations.
    pub body_text: String,
    /// Full structured IR function container.
    pub ir: IrFunction,
    /// Pass-by-pass deterministic rewrite log (populated when `options.explain` is true).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub explain: Vec<ExplainEntry>,
}

pub(crate) fn build(
    session: &Session,
    target: &IrTarget,
    options: &IrOptions,
) -> Result<IrReport, IrError> {
    let mut functions = Vec::new();
    for_each(session, target, options, &mut |rep| {
        functions.push(rep);
        ControlFlow::Continue(())
    })?;
    Ok(IrReport { functions })
}

pub(crate) fn for_each(
    session: &Session,
    target: &IrTarget,
    options: &IrOptions,
    sink: &mut dyn FnMut(IrFunctionReport) -> ControlFlow<()>,
) -> Result<(), IrError> {
    let arch = session
        .arch()
        .ok_or(IrError::Functions(FunctionsError::NoDecoder))?;
    let analysis = crate::functions::analyse(session).map_err(IrError::Functions)?;
    let (store, g) = analysis.as_ref();
    let bin = session.binary();
    let namer = Namer::new(session, arch);

    let targets = resolve_targets(bin, store, g, &namer, target)?;
    let effective_ssa = options.effective_ssa();
    let need_summaries = options.summarize_callees
        && (options.tier == Tier::Mir || effective_ssa || options.include_stack);

    let mut ctx = IrBinaryContext::new(bin, session.bytes(), arch);
    seed_gopclntab_summaries(bin, arch, &mut ctx.summaries);
    forward_plt_summaries(&namer, &mut ctx.summaries);

    let pipe_opts = IrPipelineOptions {
        tier: options.tier,
        ssa: effective_ssa,
        fold_rodata_loads: options.fold_rodata_loads,
        promote_stack_slots: options.promote_stack_slots,
        max_opt_rounds: 2,
        explain: options.explain,
    };
    let fmt_opts = FormatOptions {
        fold_single_use_temps: options.fold_expressions,
        show_origins: options.show_origins,
        show_widths: true,
    };
    let rf = arch.registers();
    let sym_resolver = |va: Va, is_code: bool| -> Option<String> {
        if is_code {
            resolve_code_symbol(va, store, g, &namer)
        } else {
            namer.exact_or_sized_data_name(va.0).and_then(sanitize_name)
        }
    };

    for (entry, resolved_from) in targets {
        let Some(func) = g.functions.get(&entry) else {
            continue;
        };
        if need_summaries {
            presummarize_direct_callees(
                entry,
                func,
                store,
                g,
                &mut ctx,
                bin,
                session.bytes(),
                arch,
            );
        }

        let mut res = run_ir_pipeline_with_context(
            &ctx,
            bin,
            session.bytes(),
            arch,
            Mode::Native,
            entry,
            func,
            &pipe_opts,
            None,
            &[],
        );

        // If the user explicitly asked for `--stack` on raw non-SSA LIR, run
        // stack/ABI analysis on the side so `--tier lir --stack` still reports
        // the full stack frame without altering the raw LIR output.
        if options.include_stack && res.stack_abi.is_none() {
            let (lir, _) = lift_function_in_image(
                &ctx.exec,
                arch,
                Mode::Native,
                entry,
                func,
                &LiftOptions::default(),
            );
            let mut side_log = ExplainLog::disabled();
            let (_ssa_ir, side_report) = analyze_function_stack_abi_with_cfi(
                lir,
                bin,
                session.bytes(),
                arch,
                &ctx.summaries,
                None,
                &[],
                ctx.eh_cfi.as_ref(),
                &mut side_log,
            );
            res.stack_abi = Some(side_report);
        }

        if let Some(ref sa) = res.stack_abi {
            ctx.summaries
                .entry(entry)
                .or_insert_with(|| sa.summary.clone());
        }

        let body_text = format_body_with(&res.ir, rf, &fmt_opts, Some(&sym_resolver));
        let report = build_function_report(
            entry,
            resolved_from,
            store,
            &namer,
            rf,
            res,
            body_text,
            options.tier,
        );
        if sink(report).is_break() {
            break;
        }
    }

    Ok(())
}

fn is_accepted_function(store: &FactStore, entry: Va) -> bool {
    matches!(
        store.resolve(&Slot::IsFunction { entry }).verdict,
        Verdict::Accepted(_)
    )
}

fn resolve_va_to_function(va: Va, store: &FactStore, g: &cfg::Cfg) -> Option<(Va, Option<Va>)> {
    if g.functions.contains_key(&va) && is_accepted_function(store, va) {
        return Some((va, None));
    }
    if let Some(&owner) = g.fragments.get(&va)
        && g.functions.contains_key(&owner)
        && is_accepted_function(store, owner)
    {
        return Some((owner, Some(va)));
    }
    for (&entry, func) in &g.functions {
        if !is_accepted_function(store, entry) {
            continue;
        }
        // `blocks` is sorted by block start VA: find the last block starting at or before `va`.
        if let Some((&_start, block)) = func.blocks.range(..=va).next_back()
            && va < block.end
        {
            return Some((entry, Some(va)));
        }
    }
    None
}

fn parse_synthetic_sub_name(query: &str) -> Option<Va> {
    let hex = query
        .strip_prefix("sub_")
        .or_else(|| query.strip_prefix("fn_"))?;
    if hex.is_empty() {
        return None;
    }
    u64::from_str_radix(hex, 16).ok().map(Va)
}

fn resolve_targets(
    bin: &LoadedBinary,
    store: &FactStore,
    g: &cfg::Cfg,
    namer: &Namer,
    target: &IrTarget,
) -> Result<Vec<(Va, Option<Va>)>, IrError> {
    match target {
        IrTarget::All => Ok(g
            .functions
            .keys()
            .copied()
            .filter(|&entry| is_accepted_function(store, entry))
            .map(|entry| (entry, None))
            .collect()),
        IrTarget::Entry => {
            let entry_va = bin.entry.as_ref().ok_or(IrError::NoEntryPoint)?.value;
            let resolved =
                resolve_va_to_function(entry_va, store, g).ok_or(IrError::NotAFunction {
                    va: entry_va,
                    label: Some("entry".into()),
                })?;
            Ok(vec![resolved])
        }
        IrTarget::Address(va) => {
            let resolved = resolve_va_to_function(*va, store, g).ok_or(IrError::NotAFunction {
                va: *va,
                label: None,
            })?;
            Ok(vec![resolved])
        }
        IrTarget::Name(query) => {
            let mut matched: BTreeMap<Va, Option<Va>> = BTreeMap::new();

            // 1. Accepted `Slot::Name` claims on recovered functions.
            for &entry in g.functions.keys() {
                if !is_accepted_function(store, entry) {
                    continue;
                }
                if let Verdict::Accepted(id) = store.resolve(&Slot::Name { entity: entry }).verdict
                    && let Some(fact) = store.get(id)
                    && let Claim::Name { name, .. } = fact.claim()
                    && name == query
                {
                    matched.entry(entry).or_insert(None);
                }
            }

            // 2. All symbol/label VAs matching `query`.
            let sym_vas = namer.find_all(bin, query);
            for va in &sym_vas {
                if let Some((entry, from)) = resolve_va_to_function(*va, store, g) {
                    matched
                        .entry(entry)
                        .and_modify(|existing| {
                            if from.is_none() {
                                *existing = None;
                            }
                        })
                        .or_insert(from);
                }
            }

            // 3. Synthetic `sub_<hex>` / `fn_<hex>` fallback when no real symbol matched.
            if matched.is_empty()
                && let Some(va) = parse_synthetic_sub_name(query)
                && g.functions.contains_key(&va)
                && is_accepted_function(store, va)
            {
                matched.insert(va, None);
            }

            match matched.len() {
                0 => {
                    if let Some(&first_va) = sym_vas.first() {
                        Err(IrError::NotAFunction {
                            va: first_va,
                            label: Some(query.clone()),
                        })
                    } else {
                        Err(IrError::UnknownName(query.clone()))
                    }
                }
                1 => Ok(matched.into_iter().collect()),
                _ => Err(IrError::AmbiguousName {
                    name: query.clone(),
                    candidates: matched.into_keys().collect(),
                }),
            }
        }
    }
}

fn seed_gopclntab_summaries(
    bin: &LoadedBinary,
    arch: &dyn Arch,
    summaries: &mut BTreeMap<Va, CalleeSummary>,
) {
    let target_conv = match arch.id() {
        ArchId::X86_64 | ArchId::Aarch64 => "go-abi-internal",
        ArchId::X86 => "go-abi0",
        _ => return,
    };
    let Some(conv) = find_conv(arch, target_conv) else {
        return;
    };
    let make = || CalleeSummary {
        conv,
        callee_cleanup: Some(0),
        used_arg_regs: None,
        written_ret_regs: None,
        is_stack_probe: StackProbeKind::None,
    };
    for seed in &bin.seeds {
        if seed.kind == SeedKind::GoPclntab {
            summaries.entry(seed.va).or_insert_with(make);
        }
    }
    for sym in &bin.symbols {
        if sym.table == SymbolTable::GoPclntab && sym.va.0 != 0 {
            summaries.entry(sym.va).or_insert_with(make);
        }
    }
}

fn forward_plt_summaries(namer: &Namer, summaries: &mut BTreeMap<Va, CalleeSummary>) {
    let mut additions = Vec::new();
    for (&plt_va, &slot_va) in namer.plt_slots() {
        if let Some(summary) = summaries.get(&Va(slot_va)) {
            additions.push((Va(plt_va), summary.clone()));
        }
    }
    for (plt_va, summary) in additions {
        summaries.entry(plt_va).or_insert(summary);
    }
}

fn sanitize_name(name: String) -> Option<String> {
    (!name.is_empty() && !name.chars().any(char::is_control)).then_some(name)
}

fn fact_name(store: &FactStore, entity: Va) -> Option<String> {
    match store.resolve(&Slot::Name { entity }).verdict {
        Verdict::Accepted(id) => match store.get(id).map(|f| f.claim()) {
            Some(Claim::Name { name, .. }) => sanitize_name(name.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn resolve_code_symbol(va: Va, store: &FactStore, g: &cfg::Cfg, namer: &Namer) -> Option<String> {
    if let Some(name) = fact_name(store, va) {
        return Some(name);
    }
    if let Some(name) = namer.exact_label_or_slot(va.0).and_then(sanitize_name) {
        return Some(name);
    }
    // Never invent `<previous_fn+0x...>` for an unnamed recovered function entry.
    if g.functions.contains_key(&va) {
        return None;
    }
    if let Some((owner, Some(_))) = resolve_va_to_function(va, store, g)
        && va > owner
        && let Some(owner_name) =
            fact_name(store, owner).or_else(|| namer.exact_label(owner.0).and_then(sanitize_name))
    {
        return Some(format!("{owner_name}+{:#x}", va.0 - owner.0));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn presummarize_direct_callees(
    caller_entry: Va,
    caller_func: &cfg::Function,
    store: &FactStore,
    g: &cfg::Cfg,
    ctx: &mut IrBinaryContext<'_>,
    bin: &LoadedBinary,
    bytes: &[u8],
    arch: &dyn Arch,
) {
    let mut callees = BTreeSet::new();
    for &(_call_va, target_va) in &caller_func.calls {
        if target_va != caller_entry && !ctx.summaries.contains_key(&target_va) {
            callees.insert(target_va);
        }
    }

    let mut summarized = 0usize;
    for callee_va in callees {
        if summarized >= MAX_CALLEE_SUMMARIES_PER_FN {
            break;
        }
        if !is_accepted_function(store, callee_va) {
            continue;
        }
        let Some(callee_fn) = g.functions.get(&callee_va) else {
            continue;
        };
        if callee_fn.blocks.len() > MAX_CALLEE_BLOCKS {
            continue;
        }
        let total_insns: usize = callee_fn.blocks.values().map(|b| b.insns as usize).sum();
        if total_insns > MAX_CALLEE_INSNS {
            continue;
        }

        // Non-leaf callees always have conservative `used_arg_regs = None` and
        // `written_ret_regs = None` in `summarize_function`; only `conv` and
        // x86-32 `ret imm16` cleanup can affect callers, so avoid full SSA/stack/CFI.
        if !callee_fn.calls.is_empty() {
            let det = if arch.id() == ArchId::X86 {
                let (lir, _) = lift_function_in_image(
                    &ctx.exec,
                    arch,
                    Mode::Native,
                    callee_va,
                    callee_fn,
                    &LiftOptions::default(),
                );
                detect_convention(bin, arch, callee_va, Some(&lir), Some(store))
            } else {
                detect_convention(bin, arch, callee_va, None, Some(store))
            };
            ctx.summaries.insert(
                callee_va,
                CalleeSummary {
                    conv: det.conv,
                    callee_cleanup: det.callee_cleanup,
                    used_arg_regs: None,
                    written_ret_regs: None,
                    is_stack_probe: StackProbeKind::None,
                },
            );
            summarized += 1;
            continue;
        }

        // Leaf callees: lift and run SSA/ABI summary without `.eh_frame` CFI
        // (CFA status is not part of `CalleeSummary`).
        let (lir, _) = lift_function_in_image(
            &ctx.exec,
            arch,
            Mode::Native,
            callee_va,
            callee_fn,
            &LiftOptions::default(),
        );
        let mut log = ExplainLog::disabled();
        let (_ssa_ir, report) = analyze_function_stack_abi_with_cfi(
            lir,
            bin,
            bytes,
            arch,
            &ctx.summaries,
            None,
            &[],
            None,
            &mut log,
        );
        ctx.summaries.insert(callee_va, report.summary);
        summarized += 1;
    }
}

fn fmt_stack_val(v: StackVal) -> String {
    match v {
        StackVal::Top => "unvisited".into(),
        StackVal::Const(c) => format!("const({c:+#x})"),
        StackVal::SpPlus(off) => format!("sp{off:+#x}"),
        StackVal::AlignedSp { align, offset } => format!("align({align}){offset:+#x}"),
        StackVal::Bottom => "unknown".into(),
        StackVal::Conflict => "conflict".into(),
    }
}

fn build_stack_report(sa: &StackAbiReport, ir: &IrFunction, rf: &RegisterFile) -> IrStackReport {
    let slots = sa
        .stack
        .slots
        .iter()
        .map(|s| {
            let expected_name = fmt_slot_name(s.aligned_base, s.offset);
            let promoted_to = ir
                .stack_slots
                .iter()
                .find(|ms| {
                    ms.offset == s.offset
                        && u32::from(s.size).saturating_mul(8) == u32::from(ms.width.bits())
                        && ms.name == expected_name
                })
                .map(|ms| format!("s{} ({})", ms.id.0, ms.name));
            IrSlotReport {
                offset: s.offset,
                size: s.size,
                role: s.kind,
                saved_reg: s.saved_reg.map(|r| {
                    rf.reg_name(r)
                        .map_or_else(|| format!("r{}", r.0), str::to_string)
                }),
                escaped: s.escaped,
                overlapping: s.overlapping,
                aligned_base: s.aligned_base,
                read_count: s.read_count,
                write_count: s.write_count,
                first_va: s.first_va,
                promoted_to,
            }
        })
        .collect();

    let block_count = sa
        .stack
        .block_entry_sp
        .len()
        .min(sa.stack.block_exit_sp.len());
    let block_sp = (0..block_count)
        .map(|bi| IrBlockSp {
            block: BlockId(bi as u32),
            entry_va: ir.blocks.get(bi).and_then(|b| b.entry_va),
            entry_sp: fmt_stack_val(sa.stack.block_entry_sp[bi]),
            exit_sp: fmt_stack_val(sa.stack.block_exit_sp[bi]),
        })
        .collect();

    let diagnostics = sa
        .stack
        .diagnostics
        .iter()
        .map(|d| IrDiagnostic {
            code: d.code.to_string(),
            va: d.va,
            block: d.block,
            message: d.message.clone(),
        })
        .collect();

    IrStackReport {
        frame_size: sa.stack.frame_size,
        min_sp_delta: sa.stack.min_sp_delta,
        uses_fp: sa.stack.uses_fp,
        has_dynamic_alloc: sa.stack.has_dynamic_alloc,
        has_realignment: sa.stack.has_realignment,
        balanced: sa.stack.balanced,
        cfa_status: sa.stack.cfa_status,
        cfa_points_checked: sa.stack.cfa_points_checked,
        cfa_skipped_dynamic: sa.stack.cfa_skipped_dynamic,
        slots,
        block_sp,
        diagnostics,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_function_report(
    entry: Va,
    resolved_from: Option<Va>,
    store: &FactStore,
    namer: &Namer,
    rf: &RegisterFile,
    res: fg_analysis::ir_pipeline::IrPipelineResult,
    body_text: String,
    requested_tier: Tier,
) -> IrFunctionReport {
    let (confidence, bucket, status, found_by) =
        match store.resolve(&Slot::IsFunction { entry }).verdict {
            Verdict::Accepted(id) => match store.get(id) {
                Some(fact) => (
                    fact.confidence().value(),
                    fact.confidence().bucket(),
                    fact.status(),
                    fact.provenance().pass.clone(),
                ),
                None => (0.0, Bucket::Weak, Status::Inferred, String::new()),
            },
            _ => (0.0, Bucket::Weak, Status::Inferred, String::new()),
        };

    let name =
        fact_name(store, entry).or_else(|| namer.exact_label(entry.0).and_then(sanitize_name));

    let no_return = matches!(
        store.resolve(&Slot::NoReturn { entry }).verdict,
        Verdict::Accepted(_)
    );

    let calling_conv = res.stack_abi.as_ref().map(|sa| IrConvReport {
        name: sa.conv.conv.name.to_string(),
        confidence: sa.conv.confidence.value(),
        bucket: sa.conv.confidence.bucket(),
        status: sa.conv.status,
        evidence: sa
            .conv
            .evidence
            .iter()
            .map(|e| e.evidence.text.clone())
            .collect(),
        callee_cleanup: sa.conv.callee_cleanup,
    });

    let stack = res
        .stack_abi
        .as_ref()
        .map(|sa| build_stack_report(sa, &res.ir, rf));

    let mir_stats = (requested_tier == Tier::Mir).then(|| IrMirStats::from(res.mir_stats));
    let ptr_width = res.ir.ptr_width.bits();
    let endian = res.ir.endian;
    let tier = res.ir.tier;
    let is_ssa = res.ir.is_ssa;

    IrFunctionReport {
        entry,
        name,
        resolved_from,
        confidence,
        bucket,
        status,
        found_by,
        no_return,
        tier,
        is_ssa,
        ptr_width,
        endian,
        calling_conv,
        lift_stats: IrLiftStats::from(res.lift),
        mir_stats,
        stack,
        body_text,
        ir: res.ir,
        explain: res.explain.entries().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_analysis::abi::{AbiLowerStats, DetectedConv};
    use fg_analysis::ssa::SsaStats;
    use fg_analysis::stack::{StackAnalysis, StackSlotInfo as AnalysisSlotInfo};
    use fg_facts::Confidence;

    #[test]
    fn sanitize_name_rejects_control_characters() {
        assert_eq!(sanitize_name("puts@plt".into()), Some("puts@plt".into()));
        assert_eq!(sanitize_name("main.main".into()), Some("main.main".into()));
        assert_eq!(sanitize_name(String::new()), None);
        assert_eq!(sanitize_name("evil\x1b[31m".into()), None);
        assert_eq!(sanitize_name("evil\n  v99 = 0x1".into()), None);
        assert_eq!(sanitize_name("evil\r".into()), None);
        assert_eq!(sanitize_name("evil\0".into()), None);
    }

    #[test]
    fn build_stack_report_matches_realigned_slots_without_collision() {
        let rf = fg_arch_x86::X86_64.registers();
        let mut ir = IrFunction::new(Va(0x1000), Tier::Mir, true, Width::W64, Endian::Little);
        ir.push_block(Some(Va(0x1000)), Vec::new());
        ir.stack_slots.push(StackSlotInfo {
            id: StackSlotId(0),
            offset: -0x10,
            width: Width::W64,
            name: fmt_slot_name(None, -0x10),
        });
        ir.stack_slots.push(StackSlotInfo {
            id: StackSlotId(1),
            offset: -0x10,
            width: Width::W64,
            name: fmt_slot_name(Some(32), -0x10),
        });

        let conv = &fg_arch_x86::X86_64.calling_conventions()[0];
        let sa = StackAbiReport {
            conv: DetectedConv {
                conv,
                confidence: Confidence::new(0.95).unwrap(),
                status: Status::Inferred,
                evidence: Vec::new(),
                callee_cleanup: Some(0),
            },
            ssa: SsaStats::default(),
            abi: AbiLowerStats::default(),
            stack: StackAnalysis {
                entry: Va(0x1000),
                frame_size: 0x40,
                min_sp_delta: -0x40,
                uses_fp: true,
                has_dynamic_alloc: false,
                has_realignment: true,
                balanced: true,
                cfa_status: CfaStatus::Verified,
                cfa_points_checked: 1,
                cfa_skipped_dynamic: 0,
                block_entry_sp: vec![StackVal::SpPlus(0)],
                block_exit_sp: vec![StackVal::SpPlus(0)],
                slots: vec![
                    AnalysisSlotInfo {
                        offset: -0x10,
                        size: 8,
                        kind: StackSlotKind::SavedReg,
                        saved_reg: None,
                        escaped: false,
                        overlapping: false,
                        aligned_base: None,
                        read_count: 1,
                        write_count: 1,
                        first_va: Some(Va(0x1000)),
                    },
                    AnalysisSlotInfo {
                        offset: -0x10,
                        size: 8,
                        kind: StackSlotKind::Local,
                        saved_reg: None,
                        escaped: false,
                        overlapping: false,
                        aligned_base: Some(32),
                        read_count: 1,
                        write_count: 1,
                        first_va: Some(Va(0x1010)),
                    },
                ],
                diagnostics: Vec::new(),
                unwind_span: None,
            },
            summary: CalleeSummary {
                conv,
                callee_cleanup: Some(0),
                used_arg_regs: None,
                written_ret_regs: None,
                is_stack_probe: StackProbeKind::None,
            },
        };

        let rep = build_stack_report(&sa, &ir, rf);
        assert_eq!(rep.slots.len(), 2);
        assert_eq!(
            rep.slots[0].promoted_to.as_deref(),
            Some("s0 (stack_-0x10)")
        );
        assert_eq!(
            rep.slots[1].promoted_to.as_deref(),
            Some("s1 (stack_a32_-0x10)")
        );
    }
}
