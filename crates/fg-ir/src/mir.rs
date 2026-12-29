// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Typed wrapper for medium-level IR ([`MirFunction`]).

use crate::arena::{IrFunction, StackSlotInfo};
use crate::pass::Tier;
use crate::storage::{StackSlotId, Width};
use crate::verify::{VerifyError, verify_function};
use fg_core::{Endian, Va};
use serde::Serialize;

/// Typed wrapper around an [`IrFunction`] guaranteeing `tier == Tier::Mir`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MirFunction(IrFunction);

impl MirFunction {
    /// Creates an empty MIR function container.
    pub fn new(entry: Va, ptr_width: Width, endian: Endian, is_ssa: bool) -> MirFunction {
        MirFunction(IrFunction::new(entry, Tier::Mir, is_ssa, ptr_width, endian))
    }

    /// Wraps an existing [`IrFunction`], returning `None` if its tier is not [`Tier::Mir`].
    pub fn try_from_ir(ir: IrFunction) -> Option<MirFunction> {
        (ir.tier == Tier::Mir).then_some(MirFunction(ir))
    }

    /// Shared reference to the underlying [`IrFunction`].
    #[inline]
    pub fn as_ir(&self) -> &IrFunction {
        &self.0
    }

    /// Mutable reference to the underlying [`IrFunction`].
    #[inline]
    pub fn as_ir_mut(&mut self) -> &mut IrFunction {
        &mut self.0
    }

    /// Unwraps the underlying [`IrFunction`].
    #[inline]
    pub fn into_ir(self) -> IrFunction {
        self.0
    }

    /// Promoted stack slots declared on this MIR function.
    #[inline]
    pub fn stack_slots(&self) -> &[StackSlotInfo] {
        &self.0.stack_slots
    }

    /// Registers a promoted stack slot and returns its [`StackSlotId`].
    pub fn add_stack_slot(
        &mut self,
        offset: i64,
        width: Width,
        name: impl Into<String>,
    ) -> StackSlotId {
        let id = StackSlotId(u32::try_from(self.0.stack_slots.len()).expect("stack slot overflow"));
        self.0.stack_slots.push(StackSlotInfo {
            id,
            offset,
            width,
            name: name.into(),
        });
        id
    }

    /// Runs structural verification on this MIR function.
    pub fn verify(&self) -> Result<(), Vec<VerifyError>> {
        verify_function(&self.0)
    }
}
