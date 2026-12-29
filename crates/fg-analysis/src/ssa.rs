// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Direct SSA construction via Braun et al. (CC 2013), including on-the-fly
//! trivial phi elimination and Section 3.2 Tarjan SCC redundant-phi cycle
//! cleanup for irreducible CFGs.
//!
//! Only storages actually touched inside the function receive compact `0..K`
//! variable slots. Calls and exits are parameterized via [`CallEffect`] and
//! [`ExitLiveOut`] so Step 4 uses conservative pre-ABI barriers and Step 5 can
//! plug in exact ABI conventions without changing the SSA engine.

use fg_core::Va;
use fg_ir::{
    ArgRange, BlockId, CallTarget, CallingConvention, ExplainEntry, ExplainLog, IrFunction,
    JumpTarget, Op, Origin, PassId, PassIdx, RegisterFile, StackCleanup, Storage, VaSpan, ValId,
    Width,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const NONE_VAL: ValId = ValId(u32::MAX);
const MAX_DENSE_DEF_CELLS: usize = 4_000_000;

/// Special stack-probe helper behavior (for example Win64 `__chkstk` or Rust
/// `__probestack`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StackProbeKind {
    /// Normal call following its calling convention.
    #[default]
    None,
    /// Preserves all GPRs and FP registers (Win64 `__chkstk`, `___chkstk_ms`).
    PreserveAll,
    /// Preserves GPRs/FP registers and subtracts pre-call `eax`/`rax` from `sp`
    /// after popping the return address (32-bit `_alloca_probe` / `_chkstk`).
    SubEax,
}

/// Resolved ABI effect for a single [`Op::Call`] site.
#[derive(Clone, Copy, Debug)]
pub struct CallSiteEffect<'a> {
    /// Calling convention active at this call site.
    pub conv: &'a CallingConvention,
    /// Signed byte adjustment applied to `sp` after the call returns (for
    /// example `+8` on x86-64 caller cleanup, `+4 + N` on x86-32 stdcall with
    /// `N`-byte callee cleanup, `0` on AArch64). `None` means callee cleanup is
    /// unknown and `sp` must be clobbered.
    pub sp_pop_after_call: Option<i64>,
    /// Optional stack-probe helper semantics.
    pub probe: StackProbeKind,
}

impl<'a> CallSiteEffect<'a> {
    /// Derives the default effect for `conv` on `rf`.
    pub fn from_conv(conv: &'a CallingConvention, rf: &RegisterFile) -> CallSiteEffect<'a> {
        let sp_pop_after_call = if rf.call_pushes_ret_addr {
            match conv.cleanup {
                StackCleanup::Caller => rf.ptr_width.bytes().map(i64::from),
                StackCleanup::Callee => None,
            }
        } else {
            Some(0)
        };
        CallSiteEffect {
            conv,
            sp_pop_after_call,
            probe: StackProbeKind::None,
        }
    }
}

/// Per-call-site resolver callback used by [`CallEffect::PerSite`].
pub type CallSiteResolver<'a> = dyn Fn(CallTarget, Option<Va>) -> CallSiteEffect<'a> + 'a;

/// Policy describing which registers a [`Op::Call`] reads and preserves.
#[derive(Clone, Copy)]
pub enum CallEffect<'a> {
    /// Conservative pre-ABI barrier: calls may read any register modified so
    /// far and clobber all active registers and flags.
    Conservative,
    /// Single ABI-driven barrier applied to every call site in the function.
    Abi(&'a CallingConvention),
    /// Per-call-site ABI resolver allowing mixed calling conventions, callee
    /// cleanup deltas, and stack-probe helpers within one function.
    PerSite(&'a CallSiteResolver<'a>),
}

impl fmt::Debug for CallEffect<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallEffect::Conservative => f.write_str("Conservative"),
            CallEffect::Abi(cc) => f.debug_tuple("Abi").field(&cc.name).finish(),
            CallEffect::PerSite(_) => f.write_str("PerSite(<fn>)"),
        }
    }
}

/// Compact `sp`/`fp` SSA value trace recorded during [`construct_ssa_with_trace`]
/// for direct consumption by stack-pointer tracking and CFA verification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SsaRegTrace {
    /// True if the function reads or writes the stack pointer anywhere.
    pub sp_touched: bool,
    /// SSA value of `sp` entering each basic block (indexed by `BlockId`).
    pub block_entry_sp: Vec<Option<ValId>>,
    /// SSA value of `sp` exiting each basic block (indexed by `BlockId`).
    pub block_exit_sp: Vec<Option<ValId>>,
    /// SSA value of `fp` entering each basic block (indexed by `BlockId`).
    pub block_entry_fp: Vec<Option<ValId>>,
    /// SSA value of `fp` exiting each basic block (indexed by `BlockId`).
    pub block_exit_fp: Vec<Option<ValId>>,
    /// Every in-block `sp` update as `(block, source_va, new_val)`.
    pub sp_updates: Vec<(BlockId, Option<Va>, ValId)>,
    /// Every in-block `fp` update as `(block, source_va, new_val)`.
    pub fp_updates: Vec<(BlockId, Option<Va>, ValId)>,
}

/// Policy describing which modified registers are written out at function
/// exits (`Op::Ret` and external/indirect tail-call `Op::Jump`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitLiveOut<'a> {
    /// Keep final writes for all registers modified in the function (not flags).
    ModifiedRegs,
    /// Keep only ABI return registers, callee-saved registers, and the stack
    /// pointer.
    Abi(&'a CallingConvention),
}

/// Options controlling [`construct_ssa`].
#[derive(Clone, Copy, Debug)]
pub struct SsaOptions<'a> {
    /// Call barrier policy.
    pub call_effect: CallEffect<'a>,
    /// Exit live-out policy.
    pub exit_live_out: ExitLiveOut<'a>,
    /// Compact dead nodes out of `IrArena` after SSA construction.
    pub compact_arena: bool,
}

impl Default for SsaOptions<'static> {
    fn default() -> SsaOptions<'static> {
        SsaOptions {
            call_effect: CallEffect::Conservative,
            exit_live_out: ExitLiveOut::ModifiedRegs,
            compact_arena: true,
        }
    }
}

/// Summary metrics reported by [`construct_ssa`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SsaStats {
    /// Total phi nodes allocated during construction.
    pub phis_inserted: usize,
    /// Phi nodes eliminated on the fly by trivial-phi folding.
    pub trivial_phis_removed: usize,
    /// Redundant phi nodes eliminated by Tarjan SCC cycle cleanup.
    pub scc_phis_removed: usize,
    /// Lazy entry `Op::Param` nodes emitted at the head of `bb0`.
    pub entry_params: usize,
    /// Dead instructions stripped by post-SSA `IrFunction::compact`.
    pub arena_compacted: usize,
}

/// Backing table for `current_def[(block, var)]` with a bounded-memory sparse
/// fallback for pathologically large functions.
enum DefTable {
    Dense { vars: usize, cells: Vec<ValId> },
    Sparse { blocks: Vec<BTreeMap<u32, ValId>> },
}

impl DefTable {
    fn new(num_blocks: usize, vars: usize) -> DefTable {
        if let Some(total) = num_blocks.checked_mul(vars)
            && total <= MAX_DENSE_DEF_CELLS
        {
            DefTable::Dense {
                vars,
                cells: vec![NONE_VAL; total],
            }
        } else {
            DefTable::Sparse {
                blocks: vec![BTreeMap::new(); num_blocks],
            }
        }
    }

    #[inline]
    fn get(&self, bb: usize, var: usize) -> Option<ValId> {
        match self {
            DefTable::Dense { vars, cells } => {
                let v = cells[bb * vars + var];
                (v != NONE_VAL).then_some(v)
            }
            DefTable::Sparse { blocks } => blocks[bb].get(&(var as u32)).copied(),
        }
    }

    #[inline]
    fn set(&mut self, bb: usize, var: usize, val: ValId) {
        match self {
            DefTable::Dense { vars, cells } => cells[bb * *vars + var] = val,
            DefTable::Sparse { blocks } => {
                blocks[bb].insert(var as u32, val);
            }
        }
    }
}

enum ReadFrame {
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

struct SsaBuilder<'a, 'b> {
    ir: &'a mut IrFunction,
    rf: &'a RegisterFile,
    opts: SsaOptions<'b>,
    ssa_pass: PassIdx,
    active: Vec<Storage>,
    reg_to_var: Vec<u32>,
    flag_to_var: Vec<u32>,
    other_to_var: BTreeMap<Storage, usize>,
    var_width: Vec<Width>,
    written_regs: Vec<usize>,
    sp_var: Option<usize>,
    fp_var: Option<usize>,
    has_barriers: bool,
    current_def: DefTable,
    sealed: Vec<bool>,
    incomplete_phis: Vec<Vec<(usize, ValId)>>,
    entry_params: Vec<Option<ValId>>,
    entry_defs: Vec<ValId>,
    next_param_idx: u16,
    alias: Vec<ValId>,
    dead: Vec<bool>,
    phi_users: BTreeMap<ValId, Vec<ValId>>,
    block_phis: Vec<Vec<ValId>>,
    block_body: Vec<Vec<ValId>>,
    all_phis: Vec<ValId>,
    phi_block: BTreeMap<ValId, u32>,
    stats: SsaStats,
}

impl<'a, 'b> SsaBuilder<'a, 'b> {
    #[inline]
    fn var_of(&self, s: Storage) -> Option<usize> {
        match s {
            Storage::Reg(r) => {
                if let Some(slot) = self.rf.slot_of(r)
                    && let Some(&v) = self.reg_to_var.get(slot)
                    && v != u32::MAX
                {
                    return Some(v as usize);
                }
                self.other_to_var.get(&s).copied()
            }
            Storage::Flag(f) => {
                if let Some(&v) = self.flag_to_var.get(usize::from(f.0))
                    && v != u32::MAX
                {
                    return Some(v as usize);
                }
                self.other_to_var.get(&s).copied()
            }
            _ => self.other_to_var.get(&s).copied(),
        }
    }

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

    fn resolve(&mut self, mut v: ValId) -> ValId {
        if v == NONE_VAL {
            return v;
        }
        self.ensure_meta(v);
        let mut root = v;
        while self.alias[root.0 as usize] != root {
            root = self.alias[root.0 as usize];
        }
        while self.alias[v.0 as usize] != root {
            let next = self.alias[v.0 as usize];
            self.alias[v.0 as usize] = root;
            v = next;
        }
        root
    }

    fn ssa_origin(&self, bb: usize) -> Origin {
        Origin {
            insns: self.ir.blocks[bb]
                .entry_va
                .map_or(VaSpan::None, VaSpan::One),
            pass: self.ssa_pass,
            rewrite_of: None,
        }
    }

    fn push_entry_def(&mut self, op: Op, width: Width) -> ValId {
        let id = self.ir.arena.push(
            op,
            width,
            Origin {
                insns: VaSpan::None,
                pass: self.ssa_pass,
                rewrite_of: None,
            },
        );
        self.ensure_meta(id);
        self.entry_defs.push(id);
        id
    }

    fn push_body(&mut self, bb: usize, op: Op, width: Width, origin: Origin) -> ValId {
        let id = self.ir.arena.push(op, width, origin);
        self.ensure_meta(id);
        self.block_body[bb].push(id);
        id
    }

    fn push_phi_placeholder(&mut self, bb: usize, width: Width) -> ValId {
        let orig = self.ssa_origin(bb);
        let id = self.ir.arena.push(Op::Phi(ArgRange::EMPTY), width, orig);
        self.ensure_meta(id);
        self.phi_block.insert(id, bb as u32);
        self.block_phis[bb].push(id);
        self.all_phis.push(id);
        self.stats.phis_inserted += 1;
        id
    }

    fn write_variable(&mut self, var: usize, bb: usize, val: ValId) {
        let r = self.resolve(val);
        self.current_def.set(bb, var, r);
    }

    fn read_variable(&mut self, var: usize, bb: usize, log: &mut ExplainLog) -> ValId {
        if let Some(v) = self.current_def.get(bb, var) {
            return self.resolve(v);
        }
        self.drive_read(var, ReadFrame::Read { bb }, log)
    }

    fn drive_read(&mut self, var: usize, init: ReadFrame, log: &mut ExplainLog) -> ValId {
        let mut stack = vec![init];
        let mut last_val = NONE_VAL;
        while let Some(frame) = stack.pop() {
            match frame {
                ReadFrame::Read { bb } => {
                    if let Some(v) = self.current_def.get(bb, var) {
                        last_val = self.resolve(v);
                        continue;
                    }
                    let width = self.var_width[var];
                    if bb == 0 || (self.sealed[bb] && self.ir.blocks[bb].preds.is_empty()) {
                        let p = if let Some(existing) = self.entry_params[var] {
                            self.resolve(existing)
                        } else {
                            let storage = self.active[var];
                            let created = if matches!(storage, Storage::Temp(_)) {
                                self.push_entry_def(Op::Undef, width)
                            } else {
                                let idx = self.next_param_idx;
                                self.next_param_idx = self.next_param_idx.saturating_add(1);
                                self.stats.entry_params += 1;
                                self.push_entry_def(
                                    Op::Param {
                                        index: idx,
                                        storage: Some(storage),
                                    },
                                    width,
                                )
                            };
                            self.entry_params[var] = Some(created);
                            if bb != 0 {
                                self.write_variable(var, 0, created);
                            }
                            created
                        };
                        self.write_variable(var, bb, p);
                        last_val = self.resolve(p);
                    } else if !self.sealed[bb] {
                        let phi = self.push_phi_placeholder(bb, width);
                        self.incomplete_phis[bb].push((var, phi));
                        self.write_variable(var, bb, phi);
                        last_val = self.resolve(phi);
                    } else if self.ir.blocks[bb].preds.len() == 1 {
                        let pred = self.ir.blocks[bb].preds[0].0 as usize;
                        stack.push(ReadFrame::FinishSingle { bb });
                        stack.push(ReadFrame::Read { bb: pred });
                    } else {
                        let phi = self.push_phi_placeholder(bb, width);
                        self.write_variable(var, bb, phi);
                        let preds: Vec<usize> = self.ir.blocks[bb]
                            .preds
                            .iter()
                            .map(|p| p.0 as usize)
                            .collect();
                        let vals = Vec::with_capacity(preds.len());
                        stack.push(ReadFrame::FinishPhi {
                            bb,
                            phi,
                            preds,
                            next_pred: 0,
                            vals,
                            write_back: true,
                        });
                    }
                }
                ReadFrame::FinishSingle { bb } => {
                    let rv = self.resolve(last_val);
                    self.write_variable(var, bb, rv);
                    last_val = rv;
                }
                ReadFrame::FinishPhi {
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
                        stack.push(ReadFrame::FinishPhi {
                            bb,
                            phi,
                            preds,
                            next_pred,
                            vals,
                            write_back,
                        });
                        stack.push(ReadFrame::Read { bb: p });
                    } else if vals.len() > u16::MAX as usize {
                        let phi_w = self
                            .ir
                            .arena
                            .inst(phi)
                            .map_or(self.var_width[var], |i| i.width);
                        let undef = self.push_entry_def(Op::Undef, phi_w);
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
                        let res = self.try_remove_trivial_phi(phi, log);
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

    fn add_phi_operands(
        &mut self,
        var: usize,
        bb: usize,
        phi: ValId,
        log: &mut ExplainLog,
    ) -> ValId {
        let preds: Vec<usize> = self.ir.blocks[bb]
            .preds
            .iter()
            .map(|p| p.0 as usize)
            .collect();
        let vals = Vec::with_capacity(preds.len());
        self.drive_read(
            var,
            ReadFrame::FinishPhi {
                bb,
                phi,
                preds,
                next_pred: 0,
                vals,
                write_back: false,
            },
            log,
        )
    }

    fn try_remove_trivial_phi(&mut self, root_phi: ValId, log: &mut ExplainLog) -> ValId {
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
                None => self.push_entry_def(Op::Undef, phi_width),
            };
            let replacement = self.resolve(replacement);
            if replacement == phi {
                continue;
            }
            self.alias[phi.0 as usize] = replacement;
            self.dead[phi.0 as usize] = true;
            self.stats.trivial_phis_removed += 1;
            let bb = self.phi_block.get(&phi).copied().unwrap_or(u32::MAX);
            let entry_va = if bb != u32::MAX {
                self.ir.blocks[bb as usize].entry_va
            } else {
                None
            };
            log.record(|| ExplainEntry {
                pass: PassId::SSA_CONSTRUCT,
                block: (bb != u32::MAX).then_some(BlockId(bb)),
                insns: entry_va.into_iter().collect(),
                before: format!("v{} = phi", phi.0),
                after: format!("v{}", replacement.0),
                reason: "trivial phi eliminated during SSA construction".into(),
            });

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

    fn seal_block(&mut self, bb: usize, log: &mut ExplainLog) {
        let pending = std::mem::take(&mut self.incomplete_phis[bb]);
        for (var, phi) in pending {
            if !self.dead[phi.0 as usize] {
                self.add_phi_operands(var, bb, phi, log);
            }
        }
        self.sealed[bb] = true;
    }

    fn reg_in_slice(&self, var: usize, regs: &[fg_ir::Reg]) -> bool {
        matches!(self.active[var], Storage::Reg(r) if regs.contains(&r))
    }

    fn resolve_call_effect(&self, cid: fg_ir::CallId, orig: Origin) -> Option<CallSiteEffect<'b>> {
        match self.opts.call_effect {
            CallEffect::Conservative => None,
            CallEffect::Abi(cc) => Some(CallSiteEffect::from_conv(cc, self.rf)),
            CallEffect::PerSite(f) => {
                let target = self.ir.arena.call(cid)?.target;
                let va = match orig.insns {
                    VaSpan::One(v) => Some(v),
                    _ => None,
                };
                Some(f(target, va))
            }
        }
    }

    fn emit_call_writes(
        &mut self,
        bb: usize,
        orig: Origin,
        site: Option<CallSiteEffect<'b>>,
        log: &mut ExplainLog,
    ) {
        for wi in 0..self.written_regs.len() {
            let var = self.written_regs[wi];
            let include = match site {
                None => true,
                Some(eff) => {
                    let cc = eff.conv;
                    let is_sub_eax_arg = eff.probe == StackProbeKind::SubEax
                        && self.rf.regs.first().is_some_and(
                            |r| matches!(self.active[var], Storage::Reg(ar) if ar == r.reg),
                        );
                    self.reg_in_slice(var, cc.int_args)
                        || self.reg_in_slice(var, cc.fp_args)
                        || is_sub_eax_arg
                        || matches!(self.active[var], Storage::Reg(r) if self.rf.sp == Some(r))
                }
            };
            if !include {
                continue;
            }
            let val = self.read_variable(var, bb, log);
            let dst = self.active[var];
            self.push_body(bb, Op::Write { dst, val }, Width::VOID, orig);
        }
    }

    fn emit_call_clobbers(
        &mut self,
        bb: usize,
        orig: Origin,
        site: Option<CallSiteEffect<'b>>,
        sp_before: Option<ValId>,
        probe_arg_before: Option<ValId>,
        log: &mut ExplainLog,
    ) -> Option<ValId> {
        // Capture pre-call values for registers whose low bits are callee-saved
        // (for example AAPCS64 v8..v15 low 64 bits) before clobbering anything.
        let mut partial_saves: Vec<(usize, ValId, u16)> = Vec::new();
        if let Some(eff) = site
            && !matches!(
                eff.probe,
                StackProbeKind::PreserveAll | StackProbeKind::SubEax
            )
        {
            for &(reg, keep_bits) in eff.conv.callee_saved_low {
                if let Some(var) = self.var_of(Storage::Reg(reg)) {
                    let vw = self.var_width[var];
                    if vw.is_value() && keep_bits > 0 && keep_bits < vw.bits() {
                        let prev = self.read_variable(var, bb, log);
                        partial_saves.push((var, prev, keep_bits));
                    }
                }
            }
        }

        // First emit all post-call Read clobbers contiguously right after Op::Call
        // so verify_ssa's barrier-only Read rule holds.
        let mut sp_after_clobber = None;
        for var in 0..self.active.len() {
            let storage = self.active[var];
            let clobber = match (storage, site) {
                (Storage::Reg(_) | Storage::Flag(_), None) => true,
                (Storage::Flag(_), Some(_)) => true,
                (Storage::Reg(r), Some(eff)) => {
                    if eff.probe == StackProbeKind::PreserveAll {
                        false
                    } else if eff.probe == StackProbeKind::SubEax {
                        // When the probe size in eax is unavailable, clobber sp
                        // inside the contiguous post-call Read cluster so verify_ssa holds.
                        self.rf.sp == Some(r) && probe_arg_before.is_none()
                    } else if self.rf.sp == Some(r) {
                        // Handled below via exact sp adjustment when known.
                        eff.sp_pop_after_call.is_none()
                    } else {
                        !eff.conv.callee_saved.contains(&r)
                            && !eff.conv.callee_saved_low.iter().any(|&(cr, _)| cr == r)
                    }
                }
                _ => false,
            };
            if clobber {
                let w = self.var_width[var];
                let fresh = self.push_body(bb, Op::Read(storage), w, orig);
                self.write_variable(var, bb, fresh);
                if self.sp_var == Some(var) {
                    sp_after_clobber = Some(fresh);
                }
            }
        }

        // Apply partial-save upper-bit clobbers (low `keep_bits` preserved, upper
        // bits explicitly marked Undef).
        for (var, prev, keep_bits) in partial_saves {
            let vw = self.var_width[var];
            let (Some(lo_w), Some(hi_w)) =
                (Width::new(keep_bits), Width::new(vw.bits() - keep_bits))
            else {
                continue;
            };
            let lo = self.push_body(bb, Op::Trunc(prev), lo_w, orig);
            let hi = self.push_body(bb, Op::Undef, hi_w, orig);
            let merged = self.push_body(bb, Op::Concat(hi, lo), vw, orig);
            self.write_variable(var, bb, merged);
        }

        // Apply exact x86 return-address pop / callee cleanup / stack probe delta.
        if let (Some(eff), Some(sp_var), Some(sp_in)) = (site, self.sp_var, sp_before) {
            let sp_w = self.var_width[sp_var];
            match eff.probe {
                StackProbeKind::SubEax => {
                    if let Some(mut amt) = probe_arg_before {
                        let mut base = sp_in;
                        if let Some(pop) = eff.sp_pop_after_call
                            && pop != 0
                        {
                            let c = self.push_body(bb, Op::Const(pop as u64), sp_w, orig);
                            base = self.push_body(bb, Op::Add(base, c), sp_w, orig);
                        }
                        let aw = self.ir.arena.inst(amt).map_or(sp_w, |i| i.width);
                        if aw != sp_w && aw.is_value() && sp_w.is_value() {
                            amt = if sp_w > aw {
                                self.push_body(bb, Op::ZExt(amt), sp_w, orig)
                            } else {
                                self.push_body(bb, Op::Trunc(amt), sp_w, orig)
                            };
                        }
                        let sp_out = self.push_body(bb, Op::Sub(base, amt), sp_w, orig);
                        self.write_variable(sp_var, bb, sp_out);
                        return Some(sp_out);
                    }
                    return sp_after_clobber;
                }
                StackProbeKind::PreserveAll | StackProbeKind::None => {
                    if let Some(delta) = eff.sp_pop_after_call {
                        if delta != 0 {
                            let c = self.push_body(bb, Op::Const(delta as u64), sp_w, orig);
                            let sp_out = self.push_body(bb, Op::Add(sp_in, c), sp_w, orig);
                            self.write_variable(sp_var, bb, sp_out);
                            return Some(sp_out);
                        }
                        return Some(sp_in);
                    }
                    return sp_after_clobber;
                }
            }
        }
        sp_after_clobber
    }

    fn emit_exit_writes(
        &mut self,
        bb: usize,
        orig: Origin,
        is_tail_call: bool,
        log: &mut ExplainLog,
    ) {
        for wi in 0..self.written_regs.len() {
            let var = self.written_regs[wi];
            let include = match self.opts.exit_live_out {
                ExitLiveOut::ModifiedRegs => true,
                ExitLiveOut::Abi(cc) => {
                    let is_low_saved = matches!(
                        self.active[var],
                        Storage::Reg(r) if cc.callee_saved_low.iter().any(|&(cr, _)| cr == r)
                    );
                    let is_tail_arg = is_tail_call
                        && (self.reg_in_slice(var, cc.int_args)
                            || self.reg_in_slice(var, cc.fp_args));
                    self.reg_in_slice(var, cc.int_ret)
                        || self.reg_in_slice(var, cc.fp_ret)
                        || self.reg_in_slice(var, cc.callee_saved)
                        || is_low_saved
                        || is_tail_arg
                        || matches!(self.active[var], Storage::Reg(r) if self.rf.sp == Some(r))
                }
            };
            if !include {
                continue;
            }
            let val = self.read_variable(var, bb, log);
            if !self.has_barriers && self.entry_params[var] == Some(val) {
                continue;
            }
            let dst = self.active[var];
            self.push_body(bb, Op::Write { dst, val }, Width::VOID, orig);
        }
    }

    /// Braun et al. (CC 2013) Section 3.2 Algorithm 5: remove redundant phi
    /// cycles produced in irreducible CFGs via Tarjan's SCC decomposition.
    fn remove_redundant_phis(&mut self, log: &mut ExplainLog) {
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
            let removed_before = self.stats.scc_phis_removed;
            self.process_phi_set(&live_phis, log);
            if self.stats.scc_phis_removed == removed_before {
                break;
            }
        }
    }

    fn process_phi_set(&mut self, subset: &[ValId], log: &mut ExplainLog) {
        let mut worklist: Vec<Vec<ValId>> = Vec::new();
        if !subset.is_empty() {
            worklist.push(subset.to_vec());
        }
        while let Some(cur) = worklist.pop() {
            if cur.is_empty() {
                continue;
            }
            let sccs = self.tarjan_sccs(&cur);
            for scc in sccs {
                if let Some(inner) = self.process_scc(&scc, log) {
                    worklist.push(inner);
                }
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

        // Precompute operand edges inside `subset` using resolved phi operands.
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

        // Iterative Tarjan SCC so deep phi chains cannot overflow the call stack.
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
                            // Propagate lowlink back to parent if any.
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

    fn process_scc(&mut self, scc: &[ValId], log: &mut ExplainLog) -> Option<Vec<ValId>> {
        if scc.is_empty() || scc.iter().all(|&p| self.dead[p.0 as usize]) {
            return None;
        }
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
            let repl = *outer.iter().next().expect("outer has 1 element");
            let repl = self.resolve(repl);
            let repl_w = self.ir.arena.inst(repl).map(|i| i.width);
            for &p in &scc_set {
                let pw = self.ir.arena.inst(p).map(|i| i.width);
                if pw != repl_w {
                    return None;
                }
            }
            for &p in &scc_set {
                self.alias[p.0 as usize] = repl;
                self.dead[p.0 as usize] = true;
                self.stats.scc_phis_removed += 1;
                let bb = self.phi_block.get(&p).copied().unwrap_or(u32::MAX);
                log.record(|| ExplainEntry {
                    pass: PassId::SSA_CONSTRUCT,
                    block: (bb != u32::MAX).then_some(BlockId(bb)),
                    insns: if bb != u32::MAX {
                        self.ir.blocks[bb as usize].entry_va.into_iter().collect()
                    } else {
                        Vec::new()
                    },
                    before: format!("v{} = phi (scc)", p.0),
                    after: format!("v{}", repl.0),
                    reason: "redundant phi cycle eliminated (Braun et al. §3.2)".into(),
                });
            }
            None
        } else if outer.is_empty() {
            let mut undef_by_width: BTreeMap<Width, ValId> = BTreeMap::new();
            for &p in &scc_set {
                let w = self.ir.arena.inst(p).map_or(Width::W64, |i| i.width);
                let u = *undef_by_width
                    .entry(w)
                    .or_insert_with(|| self.push_entry_def(Op::Undef, w));
                self.alias[p.0 as usize] = u;
                self.dead[p.0 as usize] = true;
                self.stats.scc_phis_removed += 1;
            }
            None
        } else if inner.len() < scc_set.len() && !inner.is_empty() {
            Some(inner)
        } else {
            None
        }
    }
}

/// Converts a non-SSA [`IrFunction`] (in RPO order with entry at `bb0` and
/// zero predecessors on `bb0`) into strict pruned SSA form.
pub fn construct_ssa(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    opts: &SsaOptions<'_>,
    log: &mut ExplainLog,
) -> SsaStats {
    construct_ssa_inner(ir, rf, opts, log, false).0
}

/// Same as [`construct_ssa`], also returning a compact [`SsaRegTrace`] mapping
/// every basic block entry/exit and in-block update of `sp`/`fp` to its final
/// SSA [`ValId`] (post-alias-rewrite and post-compaction).
pub fn construct_ssa_with_trace(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    opts: &SsaOptions<'_>,
    log: &mut ExplainLog,
) -> (SsaStats, SsaRegTrace) {
    construct_ssa_inner(ir, rf, opts, log, true)
}

fn construct_ssa_inner(
    ir: &mut IrFunction,
    rf: &RegisterFile,
    opts: &SsaOptions<'_>,
    log: &mut ExplainLog,
    want_trace: bool,
) -> (SsaStats, SsaRegTrace) {
    if ir.blocks.is_empty() || ir.is_ssa {
        return (SsaStats::default(), SsaRegTrace::default());
    }
    let num_blocks = ir.blocks.len();

    // Pre-scan active storages and canonical widths.
    let mut active_set: BTreeSet<Storage> = BTreeSet::new();
    let mut written_set: BTreeSet<Storage> = BTreeSet::new();
    let mut observed_width: BTreeMap<Storage, Width> = BTreeMap::new();
    let mut has_barriers = false;
    for block in &ir.blocks {
        for &vid in &block.insts {
            let Some(inst) = ir.arena.inst(vid) else {
                continue;
            };
            match inst.op {
                Op::Read(s) => {
                    active_set.insert(s);
                    observed_width.entry(s).or_insert(inst.width);
                }
                Op::Write { dst, val } => {
                    active_set.insert(dst);
                    if matches!(dst, Storage::Reg(_)) {
                        written_set.insert(dst);
                    }
                    let vw = ir.arena.inst(val).map_or(Width::W64, |i| i.width);
                    observed_width.entry(dst).or_insert(vw);
                }
                Op::Call(_) => {
                    has_barriers = true;
                }
                Op::Intrinsic(id) => {
                    has_barriers = true;
                    if let Some(intr) = ir.arena.intrinsic(id) {
                        for &s in ir.arena.storages(intr.defs) {
                            active_set.insert(s);
                            if matches!(s, Storage::Reg(_)) {
                                written_set.insert(s);
                            }
                        }
                        for &s in ir.arena.storages(intr.uses) {
                            active_set.insert(s);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let fp_written = rf
        .fp
        .is_some_and(|r| written_set.contains(&Storage::Reg(r)));

    let mut active: Vec<Storage> = active_set.into_iter().collect();
    active.sort_by_key(|&s| match s {
        Storage::Reg(r) => (0u8, rf.slot_of(r).unwrap_or(usize::MAX), r.0 as u32),
        Storage::Flag(f) => (1u8, f.0 as usize, 0),
        Storage::Temp(t) => (2u8, t.0 as usize, 0),
        Storage::StackSlot(sl) => (3u8, sl.0 as usize, 0),
    });
    let var_count = active.len();
    let mut reg_to_var = vec![u32::MAX; rf.reg_count()];
    let mut flag_to_var = vec![u32::MAX; rf.flag_count().max(64)];
    let mut other_to_var = BTreeMap::new();
    let mut var_width = Vec::with_capacity(var_count);
    let mut written_regs = Vec::new();
    let mut sp_var = None;
    let mut fp_var = None;
    for (i, &s) in active.iter().enumerate() {
        match s {
            Storage::Reg(r) => {
                if rf.sp == Some(r) {
                    sp_var = Some(i);
                }
                if rf.fp == Some(r) {
                    fp_var = Some(i);
                }
                if let Some(slot) = rf.slot_of(r)
                    && slot < reg_to_var.len()
                {
                    reg_to_var[slot] = i as u32;
                } else {
                    other_to_var.insert(s, i);
                }
            }
            Storage::Flag(f) => {
                let fi = usize::from(f.0);
                if fi < flag_to_var.len() {
                    flag_to_var[fi] = i as u32;
                } else {
                    other_to_var.insert(s, i);
                }
            }
            _ => {
                other_to_var.insert(s, i);
            }
        }
        let w = match s {
            Storage::Reg(r) => rf
                .info_of(r)
                .and_then(|info| Width::new(info.bits))
                .unwrap_or(ir.ptr_width),
            Storage::Flag(_) => Width::W1,
            Storage::Temp(_) | Storage::StackSlot(_) => {
                observed_width.get(&s).copied().unwrap_or(ir.ptr_width)
            }
        };
        var_width.push(w);
        if written_set.contains(&s) {
            written_regs.push(i);
        }
    }

    // Precompute successors and predecessor counters for online block sealing.
    let mut unfilled_preds: Vec<usize> = ir.blocks.iter().map(|b| b.preds.len()).collect();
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

    let initial_arena_len = ir.arena.len();
    let ssa_pass = ir.arena.intern_pass(PassId::SSA_CONSTRUCT);
    let orig_insts: Vec<Vec<ValId>> = ir.blocks.iter().map(|b| b.insts.clone()).collect();
    let sealed: Vec<bool> = (0..num_blocks)
        .map(|bi| bi == 0 || ir.blocks[bi].preds.is_empty())
        .collect();

    let mut builder = SsaBuilder {
        ir,
        rf,
        opts: *opts,
        ssa_pass,
        active,
        reg_to_var,
        flag_to_var,
        other_to_var,
        var_width,
        written_regs,
        sp_var,
        fp_var,
        has_barriers,
        current_def: DefTable::new(num_blocks, var_count),
        sealed,
        incomplete_phis: vec![Vec::new(); num_blocks],
        entry_params: vec![None; var_count],
        entry_defs: Vec::new(),
        next_param_idx: 0,
        alias: (0..initial_arena_len).map(|i| ValId(i as u32)).collect(),
        dead: vec![false; initial_arena_len],
        phi_users: BTreeMap::new(),
        block_phis: vec![Vec::new(); num_blocks],
        block_body: vec![Vec::new(); num_blocks],
        all_phis: Vec::new(),
        phi_block: BTreeMap::new(),
        stats: SsaStats::default(),
    };

    let mut raw_entry_sp: Vec<Option<ValId>> = vec![None; num_blocks];
    let mut raw_exit_sp: Vec<Option<ValId>> = vec![None; num_blocks];
    let mut raw_entry_fp: Vec<Option<ValId>> = vec![None; num_blocks];
    let mut raw_exit_fp: Vec<Option<ValId>> = vec![None; num_blocks];
    let mut raw_sp_updates: Vec<(BlockId, Option<Va>, ValId)> = Vec::new();
    let mut raw_fp_updates: Vec<(BlockId, Option<Va>, ValId)> = Vec::new();

    // Main Braun et al. construction pass over blocks in RPO order.
    for (bb, insts) in orig_insts.into_iter().enumerate() {
        if want_trace {
            if let Some(sv) = builder.sp_var {
                raw_entry_sp[bb] = Some(builder.read_variable(sv, bb, log));
            }
            if fp_written && let Some(fv) = builder.fp_var {
                raw_entry_fp[bb] = Some(builder.read_variable(fv, bb, log));
            }
        }
        for vid in insts {
            let (op, width, origin) = match builder.ir.arena.inst(vid).copied() {
                Some(inst) => (
                    inst.op,
                    inst.width,
                    builder
                        .ir
                        .arena
                        .origin(vid)
                        .unwrap_or_else(|| builder.ssa_origin(bb)),
                ),
                None => continue,
            };
            let insn_va = match origin.insns {
                VaSpan::One(v) => Some(v),
                _ => None,
            };
            match op {
                Op::Read(s) => {
                    if let Some(var) = builder.var_of(s) {
                        let mut v = builder.read_variable(var, bb, log);
                        let vw = builder.var_width[var];
                        if vw != width && width.is_value() && vw.is_value() {
                            v = if width < vw {
                                builder.push_body(bb, Op::Trunc(v), width, origin)
                            } else {
                                builder.push_body(bb, Op::ZExt(v), width, origin)
                            };
                        }
                        builder.ensure_meta(vid);
                        builder.alias[vid.0 as usize] = v;
                        builder.dead[vid.0 as usize] = true;
                    } else {
                        builder.block_body[bb].push(vid);
                    }
                }
                Op::Write { dst, val } => {
                    if let Some(var) = builder.var_of(dst) {
                        let mut rv = builder.resolve(val);
                        let canon_w = builder.var_width[var];
                        let val_w = builder.ir.arena.inst(rv).map_or(canon_w, |i| i.width);
                        if val_w != canon_w && val_w.is_value() && canon_w.is_value() {
                            rv = if canon_w > val_w {
                                builder.push_body(bb, Op::ZExt(rv), canon_w, origin)
                            } else {
                                builder.push_body(bb, Op::Trunc(rv), canon_w, origin)
                            };
                        }
                        builder.write_variable(var, bb, rv);
                        if want_trace {
                            if builder.sp_var == Some(var) {
                                raw_sp_updates.push((BlockId(bb as u32), insn_va, rv));
                            }
                            if builder.fp_var == Some(var) {
                                raw_fp_updates.push((BlockId(bb as u32), insn_va, rv));
                            }
                        }
                        builder.ensure_meta(vid);
                        builder.dead[vid.0 as usize] = true;
                    } else {
                        builder.block_body[bb].push(vid);
                    }
                }
                Op::Intrinsic(id) => {
                    let (uses, defs): (Vec<Storage>, Vec<Storage>) =
                        match builder.ir.arena.intrinsic(id) {
                            Some(intr) => (
                                builder.ir.arena.storages(intr.uses).to_vec(),
                                builder.ir.arena.storages(intr.defs).to_vec(),
                            ),
                            None => (Vec::new(), Vec::new()),
                        };
                    let mut seen_u = BTreeSet::new();
                    for s in uses {
                        if matches!(s, Storage::Reg(_) | Storage::Flag(_))
                            && seen_u.insert(s)
                            && let Some(var) = builder.var_of(s)
                        {
                            let val = builder.read_variable(var, bb, log);
                            builder.push_body(bb, Op::Write { dst: s, val }, Width::VOID, origin);
                        }
                    }
                    builder.block_body[bb].push(vid);
                    let mut seen_d = BTreeSet::new();
                    for s in defs {
                        if matches!(s, Storage::Reg(_) | Storage::Flag(_))
                            && seen_d.insert(s)
                            && let Some(var) = builder.var_of(s)
                        {
                            let w = builder.var_width[var];
                            let fresh = builder.push_body(bb, Op::Read(s), w, origin);
                            builder.write_variable(var, bb, fresh);
                            if want_trace {
                                if builder.sp_var == Some(var) {
                                    raw_sp_updates.push((BlockId(bb as u32), insn_va, fresh));
                                }
                                if builder.fp_var == Some(var) {
                                    raw_fp_updates.push((BlockId(bb as u32), insn_va, fresh));
                                }
                            }
                        }
                    }
                }
                Op::Call(cid) => {
                    let site = builder.resolve_call_effect(cid, origin);
                    let sp_before = builder.sp_var.map(|sv| builder.read_variable(sv, bb, log));
                    let probe_arg_before =
                        if site.is_some_and(|e| e.probe == StackProbeKind::SubEax) {
                            // x86-32 `_alloca_probe` / `_chkstk` passes allocation size in eax (Reg(0)).
                            builder
                                .rf
                                .regs
                                .first()
                                .and_then(|r| builder.var_of(Storage::Reg(r.reg)))
                                .map(|var| builder.read_variable(var, bb, log))
                        } else {
                            None
                        };
                    builder.emit_call_writes(bb, origin, site, log);
                    builder.block_body[bb].push(vid);
                    let sp_after = builder.emit_call_clobbers(
                        bb,
                        origin,
                        site,
                        sp_before,
                        probe_arg_before,
                        log,
                    );
                    if want_trace && let Some(sp_v) = sp_after {
                        raw_sp_updates.push((BlockId(bb as u32), insn_va, sp_v));
                    }
                }
                Op::Ret => {
                    builder.emit_exit_writes(bb, origin, false, log);
                    builder.block_body[bb].push(vid);
                }
                Op::Jump(JumpTarget::Va(_) | JumpTarget::Indirect(_)) => {
                    builder.emit_exit_writes(bb, origin, true, log);
                    builder.block_body[bb].push(vid);
                }
                _ => {
                    builder.block_body[bb].push(vid);
                }
            }
        }
        if want_trace {
            if let Some(sv) = builder.sp_var {
                raw_exit_sp[bb] = Some(builder.read_variable(sv, bb, log));
            }
            if fp_written && let Some(fv) = builder.fp_var {
                raw_exit_fp[bb] = Some(builder.read_variable(fv, bb, log));
            }
        }
        for &s in &succs[bb] {
            unfilled_preds[s] = unfilled_preds[s].saturating_sub(1);
            if unfilled_preds[s] == 0 && !builder.sealed[s] {
                builder.seal_block(s, log);
            }
        }
    }

    // Seal any blocks left unsealed by degenerate cycles.
    for bb in 0..num_blocks {
        if !builder.sealed[bb] {
            builder.seal_block(bb, log);
        }
    }

    // Section 3.2: Tarjan SCC cleanup for redundant phi cycles in irreducible CFGs.
    builder.remove_redundant_phis(log);

    // Rewrite every operand in all surviving instructions through the alias table.
    let mut all_live = Vec::new();
    all_live.extend(builder.entry_defs.iter().copied());
    for bb in 0..num_blocks {
        for &p in &builder.block_phis[bb] {
            if !builder.dead[p.0 as usize] {
                all_live.push(p);
            }
        }
        all_live.extend(builder.block_body[bb].iter().copied());
    }
    let mut alias = std::mem::take(&mut builder.alias);
    for vid in all_live {
        let Some(mut op) = builder.ir.arena.inst(vid).map(|i| i.op) else {
            continue;
        };
        op.remap_uses(&mut builder.ir.arena, |v| resolve_alias(&mut alias, v));
        if let Some(m) = builder.ir.arena.inst_mut(vid) {
            m.op = op;
        }
    }
    // Resolve trace values through the alias table before dropping builder.
    if want_trace {
        for v in raw_entry_sp
            .iter_mut()
            .chain(raw_exit_sp.iter_mut())
            .chain(raw_entry_fp.iter_mut())
            .chain(raw_exit_fp.iter_mut())
            .flatten()
        {
            *v = resolve_alias(&mut alias, *v);
        }
        for (_, _, v) in raw_sp_updates.iter_mut().chain(raw_fp_updates.iter_mut()) {
            *v = resolve_alias(&mut alias, *v);
        }
    }
    builder.alias = alias;

    // Assemble final block instruction lists.
    for bb in 0..num_blocks {
        let mut out = Vec::new();
        if bb == 0 {
            out.extend(builder.entry_defs.iter().copied());
        }
        for &p in &builder.block_phis[bb] {
            if !builder.dead[p.0 as usize] {
                out.push(p);
            }
        }
        out.extend(builder.block_body[bb].iter().copied());
        builder.ir.blocks[bb].insts = out;
    }

    let sp_touched = builder.sp_var.is_some();
    let mut stats = builder.stats;
    drop(builder);

    // Dead post-barrier Read, unused entry Param, dead Phi, and dead pure-op sweep.
    // When tracing, keep traced sp/fp values alive so compaction never erases them.
    let mut trace_roots: Vec<ValId> = Vec::new();
    if want_trace {
        trace_roots.extend(
            raw_entry_sp
                .iter()
                .chain(raw_exit_sp.iter())
                .chain(raw_entry_fp.iter())
                .chain(raw_exit_fp.iter())
                .flatten()
                .copied(),
        );
        trace_roots.extend(
            raw_sp_updates
                .iter()
                .chain(raw_fp_updates.iter())
                .map(|&(_, _, v)| v),
        );
    }
    sweep_dead_ssa_values(ir, &trace_roots);
    ir.is_ssa = true;

    let mut trace = if want_trace {
        SsaRegTrace {
            sp_touched,
            block_entry_sp: raw_entry_sp,
            block_exit_sp: raw_exit_sp,
            block_entry_fp: raw_entry_fp,
            block_exit_fp: raw_exit_fp,
            sp_updates: raw_sp_updates,
            fp_updates: raw_fp_updates,
        }
    } else {
        SsaRegTrace::default()
    };

    if opts.compact_arena {
        let (removed, map) = ir.compact_with_map();
        stats.arena_compacted = removed;
        if want_trace {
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
    (stats, trace)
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

/// Sweeps dead pure operations, unused post-barrier `Read`s, unused `Param`s,
/// and dead `Phi`s from an SSA [`IrFunction`], optionally compacting its arena.
pub fn prune_dead_ssa(ir: &mut IrFunction, compact: bool) -> usize {
    if !ir.is_ssa || ir.blocks.is_empty() {
        return 0;
    }
    sweep_dead_ssa_values(ir, &[]);
    if compact { ir.compact() } else { 0 }
}

fn sweep_dead_ssa_values(ir: &mut IrFunction, extra_roots: &[ValId]) {
    let arena_len = ir.arena.len();
    let mut live = vec![false; arena_len];
    let mut worklist = Vec::new();

    for &vid in extra_roots {
        let idx = vid.0 as usize;
        if idx < arena_len && !live[idx] {
            live[idx] = true;
            worklist.push(vid);
        }
    }

    for block in &ir.blocks {
        for &vid in &block.insts {
            let Some(inst) = ir.arena.inst(vid) else {
                continue;
            };
            let must_live = inst.op.is_terminator()
                || matches!(
                    inst.op,
                    Op::Store { .. }
                        | Op::Write { .. }
                        | Op::Call(_)
                        | Op::Intrinsic(_)
                        | Op::Load { .. }
                );
            if must_live && !live[vid.0 as usize] {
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

    for block in &mut ir.blocks {
        block
            .insts
            .retain(|&vid| live.get(vid.0 as usize).copied().unwrap_or(false));
    }
}
