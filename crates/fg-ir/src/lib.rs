// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Fulgurite's intermediate representation.
//!
//! This crate holds the architecture-neutral instruction model ([`Insn`]), the
//! [`Arch`] trait every decoder and lifter implements, and the M2 IR stack:
//! compact Struct-of-Arrays arenas, shared bit-precise integer and IEEE-754
//! scalar FP ops, typed [`LirFunction`] and [`MirFunction`] containers,
//! provenance/explain-log plumbing, a structural verifier, a deterministic
//! formatter, and a pure-Rust concrete evaluator ([`eval`]).

pub mod arch;
pub mod arena;
pub mod effect;
pub mod eval;
pub mod format;
pub mod insn;
pub mod lir;
pub mod mir;
pub mod op;
pub mod pass;
pub mod storage;
pub mod token;
pub mod verify;

pub use arch::Arch;
pub use arena::{Inst, IrArena, IrBlock, IrFunction, Origin, StackSlotInfo};
pub use effect::{Addr, BinOp, Cond, Effect, Flags, Index, Reg, RegPart, Value};
pub use eval::{
    EvalError, EvalState, EvalStop, EvalVal, PagedMemory, eval_function, eval_lifted_insn,
    eval_pure_op,
};
pub use format::{
    FormatOptions, SymbolResolver, format_body_with, format_function, format_function_with,
    format_inst, format_inst_with, format_lifted_insn,
};
pub use insn::{Access, DecodeError, Flow, Insn, InsnBytes, MemRef, Mode};
pub use lir::{LiftedInsn, LirBuilder, LirFunction, MicroBlock};
pub use mir::MirFunction;
pub use op::{
    ArgRange, BlockId, BranchData, BranchId, CallData, CallId, CallTarget, ConstId, FpCmpKind,
    FpCvtMode, FpMinMax, FpNaNPolicy, FpRound, IntrinsicData, IntrinsicId, JumpTarget, LocalLabel,
    Op, StorageRange, SwitchCase, SwitchCaseRange, SwitchData, SwitchId, TrapKind, VaSpan, ValId,
};
pub use pass::{ExplainEntry, ExplainLog, IrPass, PassId, PassIdx, PassResult, Tier};
pub use storage::{
    AddrSpace, CallingConvention, FlagId, FlagInfo, FlagMask, NO_SLOT, RegClass, RegInfo,
    RegisterFile, StackCleanup, StackSlotId, Storage, TempId, Width,
};
pub use token::{Syntax, Token, TokenKind, tokens_text};
pub use verify::{VerifyError, verify_function, verify_lifted_insn, verify_ssa};
