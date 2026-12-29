// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Pass identifiers, explain-log records, and the layer-clean [`IrPass`] trait.
//!
//! `fg-ir` stays at layer 1 with no dependency on `fg-facts`, so [`IrPass`] is
//! generic over the read-only context `Ctx` supplied by higher layers (such as
//! `fg-analysis`'s fact view).

use crate::arena::IrFunction;
use crate::op::BlockId;
use fg_core::Va;
use serde::Serialize;
use std::fmt;

/// IR abstraction tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Low-level IR: 1:N per machine instruction, explicit flags and registers.
    Lir,
    /// Medium-level IR: stack slots, ABI calls, optional SSA and dead-flag removal.
    Mir,
}

/// Stable identifier of an IR-producing or IR-rewriting pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PassId(pub &'static str);

impl PassId {
    /// Default pass ID assigned to instruction lifters.
    pub const LIFT: PassId = PassId("lift");
    /// Local dead-flag pruning pass run over lifted blocks.
    pub const LOCAL_DEAD_FLAGS: PassId = PassId("lir.dead_flags");
    /// Braun et al. SSA construction pass.
    pub const SSA_CONSTRUCT: PassId = PassId("ssa.construct");
    /// Dead arena instruction compaction pass.
    pub const ARENA_COMPACT: PassId = PassId("ir.compact");
    /// Stack-pointer tracking and unwind CFA cross-check pass.
    pub const STACK_TRACK: PassId = PassId("ir.stack");
    /// Call-site ABI lowering pass.
    pub const ABI_LOWER: PassId = PassId("ir.abi");
    /// MIR stack-slot promotion pass.
    pub const MIR_STACK_PROMOTE: PassId = PassId("mir.stack_promote");
    /// MIR flag predicate and bit-slice folding pass.
    pub const MIR_FLAG_FOLD: PassId = PassId("mir.flag_fold");
    /// MIR sparse conditional constant propagation pass.
    pub const MIR_SCCP: PassId = PassId("mir.sccp");
    /// MIR dead-code elimination pass.
    pub const MIR_DCE: PassId = PassId("mir.dce");
}

impl fmt::Display for PassId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Compact interned index for a [`PassId`] inside an `IrArena`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PassIdx(pub u16);

/// One deterministic rewrite recorded when [`ExplainLog`] is enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExplainEntry {
    /// Pass that performed the rewrite.
    pub pass: PassId,
    /// Block containing the rewritten node, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block: Option<BlockId>,
    /// Machine instruction addresses contributing to the rewritten node.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub insns: Vec<Va>,
    /// Formatted IR fragment before the rewrite.
    pub before: String,
    /// Formatted IR fragment after the rewrite.
    pub after: String,
    /// Short plain-English justification for the rewrite.
    pub reason: String,
}

/// On-demand log of IR rewrites.
///
/// When disabled, [`ExplainLog::record`] never invokes its closure, so normal
/// analysis incurs zero formatting or allocation overhead.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ExplainLog {
    enabled: bool,
    entries: Vec<ExplainEntry>,
}

impl ExplainLog {
    /// Creates a disabled log that discards all entries at zero allocation cost.
    pub fn disabled() -> ExplainLog {
        ExplainLog {
            enabled: false,
            entries: Vec::new(),
        }
    }

    /// Creates an enabled log that captures every rewrite entry in order.
    pub fn enabled() -> ExplainLog {
        ExplainLog {
            enabled: true,
            entries: Vec::new(),
        }
    }

    /// True if entries are being recorded.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Recorded entries in emission order.
    #[inline]
    pub fn entries(&self) -> &[ExplainEntry] {
        &self.entries
    }

    /// Records a rewrite entry only if logging is enabled.
    #[inline]
    pub fn record(&mut self, build: impl FnOnce() -> ExplainEntry) {
        if self.enabled {
            self.entries.push(build());
        }
    }

    /// Clears all recorded entries while preserving the enabled flag.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Summary returned by an [`IrPass`] run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PassResult {
    /// True if the pass modified the function IR.
    pub changed: bool,
    /// Number of individual rewrites performed.
    pub rewrites: usize,
}

/// Deterministic transformation over an [`IrFunction`].
pub trait IrPass<Ctx> {
    /// Stable identifier of this pass.
    fn id(&self) -> PassId;

    /// Tier this pass operates on.
    fn tier(&self) -> Tier;

    /// Executes the pass on `ir` with read-only context `ctx`.
    fn run(&self, ir: &mut IrFunction, ctx: &Ctx, log: &mut ExplainLog) -> PassResult;
}
