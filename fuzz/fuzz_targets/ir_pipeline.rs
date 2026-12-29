// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Fuzzes the end-to-end `Session::ir` pipeline: loads arbitrary bytes, recovers
//! functions, lifts bounded functions across all four `(Tier, ssa)` modes (plus
//! toggled `explain`, `fold_expressions`, `show_origins`, and `include_stack`),
//! and asserts `verify_function` (non-SSA) and strict `verify_ssa` (SSA) on
//! every emitted IR function. Nothing may panic or produce invalid IR.

#![no_main]

use fg_service::Session;
use fg_service::ir::{IrOptions, IrTarget, Tier, verify_function, verify_ssa};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 65_536;
const MAX_FUNC_CODE_BYTES: u64 = 8_192;
const MAX_FUNCS_PER_INPUT: usize = 4;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(session) = Session::from_bytes("fuzz", data.to_vec().into(), &Default::default()) else {
        return;
    };
    if session.arch().is_none() {
        return;
    }
    let Ok(funcs) = session.functions() else {
        return;
    };
    if funcs.functions.is_empty() {
        return;
    }

    let flags = data[0];
    let explain = (flags & 1) != 0;
    let fold_expressions = (flags & 2) != 0;
    let show_origins = (flags & 4) != 0;
    let include_stack = (flags & 8) != 0;

    let eligible: Vec<_> = funcs
        .functions
        .iter()
        .filter(|f| f.code_bytes <= MAX_FUNC_CODE_BYTES)
        .collect();
    if eligible.is_empty() {
        return;
    }

    let start = usize::from(flags) % eligible.len();
    let count = eligible.len().min(MAX_FUNCS_PER_INPUT);

    for i in 0..count {
        let f = eligible[(start + i) % eligible.len()];
        let target = IrTarget::Address(f.entry);
        for (tier, ssa) in [
            (Tier::Lir, false),
            (Tier::Lir, true),
            (Tier::Mir, false),
            (Tier::Mir, true),
        ] {
            let opts = IrOptions {
                tier,
                ssa: Some(ssa),
                fold_expressions,
                show_origins,
                explain,
                include_stack,
                ..IrOptions::default()
            };
            if let Ok(report) = session.ir(&target, &opts) {
                for rep in &report.functions {
                    if rep.is_ssa {
                        verify_ssa(&rep.ir).expect("SSA IR must pass verify_ssa");
                    } else {
                        verify_function(&rep.ir).expect("non-SSA IR must pass verify_function");
                    }
                }
            }
        }
    }
});
