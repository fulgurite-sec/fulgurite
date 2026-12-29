// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Fuzzes the x86-64, x86-32, and AArch64 LIR lifters: decodes arbitrary byte
//! streams, lifts every decoded instruction into LIR, verifies structural and
//! width invariants, and runs `fg_ir::eval_lifted_insn` with bounded step fuel.
//! Nothing may panic or emit `InvalidIr`.

#![no_main]

use fg_arch_arm64::ARM64;
use fg_arch_x86::{X86_32, X86_64};
use fg_core::Va;
use fg_ir::{Arch, EvalError, EvalState, LirBuilder, Mode, eval_lifted_insn, verify_lifted_insn};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let slice = &data[..data.len().min(2048)];
    for (arch, mode) in [(&X86_64, Mode::X86_64), (&X86_32, Mode::X86_32)] {
        let rf = arch.registers();
        let mut at = 0usize;
        while at < slice.len() {
            let va = Va(0x1_0000 + at as u64);
            match arch.decode(&slice[at..], va, mode) {
                Ok(insn) => {
                    let mut b = LirBuilder::new(va, rf.ptr_width, rf.endian);
                    assert!(arch.lift(&insn, &mut b));
                    let lifted = b.finish();
                    verify_lifted_insn(&lifted).expect("lifted IR must verify");
                    let mut state = EvalState::new(rf);
                    state.step_limit = 512;
                    state.mem.unmapped_zero = true;
                    let res = eval_lifted_insn(&lifted, rf, &mut state);
                    assert!(
                        !matches!(res, Err(EvalError::InvalidIr(_))),
                        "evaluator reported InvalidIr: {res:?}"
                    );
                    at += insn.len() as usize;
                }
                Err(_) => at += 1,
            }
        }
    }

    // AArch64: 4-byte aligned instruction stream.
    let rf = ARM64.registers();
    let mut at = 0usize;
    while at + 4 <= slice.len() {
        let va = Va(0x10_0000 + at as u64);
        if let Ok(insn) = ARM64.decode(&slice[at..at + 4], va, Mode::Native) {
            let mut b = LirBuilder::new(va, rf.ptr_width, rf.endian);
            assert!(ARM64.lift(&insn, &mut b));
            let lifted = b.finish();
            verify_lifted_insn(&lifted).expect("lifted ARM64 IR must verify");
            let mut state = EvalState::new(rf);
            state.step_limit = 512;
            state.mem.unmapped_zero = true;
            let res = eval_lifted_insn(&lifted, rf, &mut state);
            assert!(
                !matches!(res, Err(EvalError::InvalidIr(_))),
                "ARM64 evaluator reported InvalidIr: {res:?}"
            );
        }
        at += 4;
    }
});
