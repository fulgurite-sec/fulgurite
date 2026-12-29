// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Synthetic and compiled-binary tests for M2 Step 5: affine stack-pointer
//! tracking, slot/escape/overlap discovery, `.eh_frame`/`.pdata` CFA
//! cross-checking, calling-convention detection, callee summaries, and ABI
//! call lowering (stripping pre-call `Op::Write` clusters).

use fg_analysis::{
    abi::{
        CalleeSummary, analyze_function_stack_abi, build_import_summaries, detect_convention,
        find_conv, lower_calls_with_trace, parse_pe32_decorated_name,
    },
    cfg,
    lift::{ExecImage, LiftOptions, lift_function_in_image},
    seeds,
    ssa::{
        CallEffect, CallSiteEffect, ExitLiveOut, SsaOptions, StackProbeKind,
        construct_ssa_with_trace,
    },
    stack::{StackOptions, StackVal, analyze_stack},
};
use fg_arch_arm64::{ARM64, ARM64_CONVS};
use fg_arch_x86::{X86_32, X86_64, X86_64_CONVS};
use fg_core::{Endian, Va};
use fg_facts::{CfaStatus, Claim, FactStore, Slot, StackSlotKind, Verdict};
use fg_ir::{
    Arch, CallData, CallTarget, EvalState, EvalStop, EvalVal, ExplainLog, IrFunction, JumpTarget,
    Mode, Op, Origin, PassId, Reg, Storage, Tier, VaSpan, Width, eval_function, verify_ssa,
};
use fg_loader::{LoadOptions, SymbolKind};
use fg_store::Cache;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

const C_STACK_FIXTURE: &str = r#"
#include <stddef.h>
#include <stdint.h>

__attribute__((noinline))
uint64_t sink_ptr(uint64_t *p, uint64_t extra) {
    return *p + extra;
}

__attribute__((noinline))
uint64_t many_args(
    uint64_t a, uint64_t b, uint64_t c, uint64_t d,
    uint64_t e, uint64_t f, uint64_t g, uint64_t h
) {
    return (a ^ b) + (c ^ d) + (e ^ f) + (g ^ h);
}

__attribute__((noinline))
uint64_t escaped_local(uint64_t x, uint64_t y) {
    uint64_t buf = x + y;
    uint64_t r = sink_ptr(&buf, x);
    return r + many_args(x, y, r, 1, 2, 3, 4, 5);
}

__attribute__((noinline))
double fp_caller(double a, double b, double c) {
    double s = a * b + c;
    return s > 3.0 ? s - a : s + b;
}

__attribute__((noinline))
uint64_t shrink_wrapped(int flag, uint64_t x, uint64_t y) {
    if (flag == 0) {
        return x + 1u;
    }
    return escaped_local(x, y);
}

__attribute__((noinline))
uint64_t dyn_alloca(int n, uint64_t seed) {
    if (n <= 0 || n > 16) {
        return seed;
    }
    uint64_t *buf = __builtin_alloca((size_t)n * 8u);
    buf[0] = seed;
    return sink_ptr(buf, seed);
}

int main(void) {
    return (int)(shrink_wrapped(1, 5, 7) + (uint64_t)fp_caller(1.5, 2.5, 3.0) + dyn_alloca(2, 9));
}
"#;

const AARCH64_STACK_FIXTURE: &str = r#"
typedef unsigned long uint64_t;
typedef unsigned int uint32_t;

__attribute__((noinline))
uint64_t sink_ptr(uint64_t *p, uint64_t extra) {
    return *p + extra;
}

__attribute__((noinline))
uint64_t many_args(
    uint64_t a, uint64_t b, uint64_t c, uint64_t d,
    uint64_t e, uint64_t f, uint64_t g, uint64_t h,
    uint64_t i
) {
    return (a ^ b) + (c ^ d) + (e ^ f) + (g ^ h) + i;
}

__attribute__((noinline))
uint64_t escaped_local(uint64_t x, uint64_t y) {
    uint64_t buf = x + y;
    uint64_t r = sink_ptr(&buf, x);
    return r + many_args(x, y, r, 1, 2, 3, 4, 5, 6);
}

__attribute__((noinline))
double fp_caller(double a, double b, double c) {
    double s = a * b + c;
    return s > 3.0 ? s - a : s + b;
}

int _start(void) {
    return (int)(escaped_local(5, 7) + (uint64_t)fp_caller(1.5, 2.5, 3.0));
}
"#;

const PE32_CONV_FIXTURE: &str = r#"
#include <stdint.h>

__attribute__((noinline, stdcall))
int stdcall_fn(int a, int b, int c) {
    return a + b * 2 + c * 3;
}

__attribute__((noinline, fastcall))
int fastcall_fn(int a, int b, int c) {
    return a * 5 + b * 7 + c;
}

__attribute__((noinline, cdecl))
int cdecl_fn(int a, int b) {
    return stdcall_fn(a, b, 3) + fastcall_fn(a, b, 4);
}

int main(void) {
    return cdecl_fn(2, 3);
}
"#;

const GO_FIXTURE: &str = r#"
package main

//go:noinline
func addMix(a, b int64) int64 {
	return (a * 3) ^ (b + 7)
}

func main() {
	_ = addMix(10, 20)
}
"#;

fn find_reg(arch: &dyn Arch, name: &str) -> Reg {
    arch.registers()
        .regs
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("register {name} not found"))
        .reg
}

fn compile_c(compiler: &str, out_name: &str, source: &str, flags: &[&str]) -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("fg_stack_abi_{}_{out_name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("fixture.c");
    let bin = dir.join(out_name);
    std::fs::write(&src, source).unwrap();
    let status = Command::new(compiler)
        .args(flags)
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .unwrap_or_else(|e| panic!("failed to run {compiler}: {e}"));
    assert!(status.success(), "{compiler} failed for {out_name}");
    let bytes = std::fs::read(&bin).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

fn find_lld() -> (PathBuf, bool) {
    if Command::new("ld.lld")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return (PathBuf::from("ld.lld"), false);
    }
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc --print sysroot");
    let sysroot = PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
    let lld = std::fs::read_dir(sysroot.join("lib/rustlib"))
        .expect("read rustlib")
        .filter_map(|e| e.ok())
        .map(|d| d.path().join("bin/rust-lld"))
        .find(|p| p.exists())
        .expect("neither ld.lld nor rust-lld found");
    (lld, true)
}

fn compile_aarch64_freestanding(out_name: &str) -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("fg_stack_abi_{}_{out_name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("fixture.c");
    let obj = dir.join("fixture.o");
    let bin = dir.join(out_name);
    std::fs::write(&src, AARCH64_STACK_FIXTURE).unwrap();

    let status = Command::new("clang")
        .args([
            "--target=aarch64-linux-gnu",
            "-O2",
            "-funwind-tables",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-nostdlib",
            "-c",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .status()
        .expect("run clang for aarch64");
    assert!(status.success(), "clang failed for {out_name}");

    let (lld, is_rust_lld) = find_lld();
    let mut link = Command::new(&lld);
    if is_rust_lld {
        link.args(["-flavor", "gnu"]);
    }
    let status = link
        .args(["--eh-frame-hdr", "-e", "_start", "-o"])
        .arg(&bin)
        .arg(&obj)
        .status()
        .expect("run lld for aarch64");
    assert!(status.success(), "lld failed for {out_name}");

    let bytes = std::fs::read(&bin).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

#[test]
fn x86_64_multi_call_sp_balance_and_eval_equiv_after_lower_calls() {
    let rf = X86_64.registers();
    let conv = &X86_64_CONVS[0];
    let rsp = find_reg(&X86_64, "rsp");
    let rbx = find_reg(&X86_64, "rbx");
    let rdi = find_reg(&X86_64, "rdi");
    let rsi = find_reg(&X86_64, "rsi");
    let rax = find_reg(&X86_64, "rax");

    let mut ir = IrFunction::new(Va(0x1000), Tier::Lir, false, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0x1000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
    let c8 = ir.arena.push(Op::Const(8), Width::W64, o);
    let c16 = ir.arena.push(Op::Const(16), Width::W64, o);
    let c1 = ir.arena.push(Op::Const(11), Width::W64, o);
    let c2 = ir.arena.push(Op::Const(22), Width::W64, o);

    // push rbx; sub rsp, 16
    let sp0 = ir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, o);
    let sp1 = ir.arena.push(Op::Sub(sp0, c8), Width::W64, o);
    let w_sp1 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp1,
        },
        Width::VOID,
        o,
    );
    let rbx0 = ir.arena.push(Op::Read(Storage::Reg(rbx)), Width::W64, o);
    let st_rbx = ir.arena.push(
        Op::Store {
            addr: sp1,
            val: rbx0,
            space: fg_ir::AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::VOID,
        o,
    );
    let sp2 = ir.arena.push(Op::Sub(sp1, c16), Width::W64, o);
    let w_sp2 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp2,
        },
        Width::VOID,
        o,
    );

    // call 0x2000 (pushes ret addr => rsp -= 8; caller cleanup pops +8)
    let w_rdi = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rdi),
            val: c1,
        },
        Width::VOID,
        o,
    );
    let w_rsi = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsi),
            val: c2,
        },
        Width::VOID,
        o,
    );
    let sp_call1 = ir.arena.push(Op::Sub(sp2, c8), Width::W64, o);
    let w_sp_call1 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp_call1,
        },
        Width::VOID,
        o,
    );
    let cid1 = ir.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x2000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: None,
    });
    let call1 = ir.arena.push(Op::Call(cid1), Width::VOID, o);
    let r_rax1 = ir.arena.push(Op::Read(Storage::Reg(rax)), Width::W64, o);

    // call 0x3000 (verifies sp was restored to sp2 by +8 pop!)
    let sp_after1 = ir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, o);
    let sp_call2 = ir.arena.push(Op::Sub(sp_after1, c8), Width::W64, o);
    let w_sp_call2 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp_call2,
        },
        Width::VOID,
        o,
    );
    let w_rdi2 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rdi),
            val: r_rax1,
        },
        Width::VOID,
        o,
    );
    let cid2 = ir.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x3000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: None,
    });
    let call2 = ir.arena.push(Op::Call(cid2), Width::VOID, o);
    let r_rax2 = ir.arena.push(Op::Read(Storage::Reg(rax)), Width::W64, o);

    // add rsp, 16; pop rbx; ret
    let sp_after2 = ir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, o);
    let sp3 = ir.arena.push(Op::Add(sp_after2, c16), Width::W64, o);
    let ld_rbx = ir.arena.push(
        Op::Load {
            addr: sp3,
            space: fg_ir::AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::W64,
        o,
    );
    let w_rbx = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rbx),
            val: ld_rbx,
        },
        Width::VOID,
        o,
    );
    let sp4 = ir.arena.push(Op::Add(sp3, c8), Width::W64, o);
    // ret pops return address (+8)
    let sp5 = ir.arena.push(Op::Add(sp4, c8), Width::W64, o);
    let w_sp5 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp5,
        },
        Width::VOID,
        o,
    );
    let w_ret = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: r_rax2,
        },
        Width::VOID,
        o,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, o);

    ir.blocks[bb0.0 as usize].insts.extend([
        c8, c16, c1, c2, sp0, sp1, w_sp1, rbx0, st_rbx, sp2, w_sp2, w_rdi, w_rsi, sp_call1,
        w_sp_call1, call1, r_rax1, sp_after1, sp_call2, w_sp_call2, w_rdi2, call2, r_rax2,
        sp_after2, sp3, ld_rbx, w_rbx, sp4, sp5, w_sp5, w_ret, ret,
    ]);

    let ssa_opts = SsaOptions {
        call_effect: CallEffect::Abi(conv),
        exit_live_out: ExitLiveOut::Abi(conv),
        compact_arena: true,
    };
    let mut log = ExplainLog::disabled();
    let (_stats, mut trace) = construct_ssa_with_trace(&mut ir, rf, &ssa_opts, &mut log);
    verify_ssa(&ir).expect("SSA verifies");

    // Eval BEFORE lower_calls (pre-call Op::Write cluster still in block).
    let mut s_before = EvalState::new(rf);
    s_before
        .set_reg(rf, rsp, EvalVal::defined(Width::W64, 0x80000))
        .unwrap();
    s_before
        .set_reg(rf, rbx, EvalVal::defined(Width::W64, 0x1234))
        .unwrap();
    let stop_before = eval_function(&ir, rf, &mut s_before).unwrap();
    assert_eq!(stop_before, EvalStop::CallDirect(Va(0x2000)));

    // Lower calls (Choice 2B: strips pre-call Op::Write cluster).
    let resolver = |_t: CallTarget, _va: Option<Va>| (conv, None);
    let mut lower_log = ExplainLog::enabled();
    let lstats = lower_calls_with_trace(
        &mut ir,
        rf,
        &resolver,
        Some(&mut trace),
        true,
        &mut lower_log,
    );
    assert_eq!(lstats.calls_lowered, 2);
    assert!(lstats.writes_stripped >= 4);
    assert_eq!(lower_log.entries().len(), 2);
    verify_ssa(&ir).expect("lowered SSA verifies");

    // Eval AFTER lower_calls: must match register state identically at CallDirect!
    let mut s_after = EvalState::new(rf);
    s_after
        .set_reg(rf, rsp, EvalVal::defined(Width::W64, 0x80000))
        .unwrap();
    s_after
        .set_reg(rf, rbx, EvalVal::defined(Width::W64, 0x1234))
        .unwrap();
    let stop_after = eval_function(&ir, rf, &mut s_after).unwrap();
    assert_eq!(stop_after, stop_before);
    for r in [rsp, rdi, rsi, rbx] {
        assert_eq!(
            s_after.get_reg(rf, r),
            s_before.get_reg(rf, r),
            "reg {r:?} mismatch after lower_calls"
        );
    }

    let analysis = analyze_stack(
        &ir,
        rf,
        &trace,
        &StackOptions {
            conv,
            callee_cleanup: 0,
        },
        None,
        None,
    );
    assert!(analysis.balanced, "diagnostics: {:?}", analysis.diagnostics);
    assert_eq!(analysis.frame_size, 0x20);
    assert!(analysis.diagnostics.is_empty());
    assert!(
        analysis.slots.iter().any(|s| s.offset == -8
            && s.kind == StackSlotKind::SavedReg
            && s.saved_reg == Some(rbx)),
        "expected saved rbx at -8, got {:?}",
        analysis.slots
    );
}

#[test]
fn arm64_v8_low64_preserved_upper64_undef() {
    let rf = ARM64.registers();
    let conv = &ARM64_CONVS[0];
    assert_eq!(conv.name, "aapcs64");
    let v8 = find_reg(&ARM64, "v8");
    let x0 = find_reg(&ARM64, "x0");

    let mut ir = IrFunction::new(Va(0x4000), Tier::Lir, false, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0x4000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x4000)), vec![]);
    let c128 = ir
        .arena
        .push_const128(0x1122_3344_5566_7788_AABB_CCDD_EEFF_0011u128);
    let val = ir.arena.push(Op::Const128(c128), Width::W128, o);
    let w_v8 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(v8),
            val,
        },
        Width::VOID,
        o,
    );
    let cid = ir.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x5000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: None,
    });
    let call = ir.arena.push(Op::Call(cid), Width::VOID, o);
    let r_v8 = ir.arena.push(Op::Read(Storage::Reg(v8)), Width::W128, o);
    let lo = ir.arena.push(Op::Trunc(r_v8), Width::W64, o);
    let w_x0 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(x0),
            val: lo,
        },
        Width::VOID,
        o,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, o);
    ir.blocks[bb0.0 as usize]
        .insts
        .extend([val, w_v8, call, r_v8, lo, w_x0, ret]);

    let ssa_opts = SsaOptions {
        call_effect: CallEffect::Abi(conv),
        exit_live_out: ExitLiveOut::Abi(conv),
        compact_arena: true,
    };
    let mut log = ExplainLog::disabled();
    construct_ssa_with_trace(&mut ir, rf, &ssa_opts, &mut log);
    verify_ssa(&ir).expect("arm64 v8 partial-save SSA verifies");

    // Must contain Concat(Undef.i64, Trunc.i64(Const128)) and NO post-call Read(v8).
    let has_read_v8 = ir.blocks[0].insts.iter().any(|&vid| {
        matches!(ir.arena.inst(vid).map(|i| i.op), Some(Op::Read(Storage::Reg(r))) if r == v8)
    });
    assert!(!has_read_v8, "v8 must not be fully clobbered by Read(v8)");
    let has_partial_concat = ir.blocks[0].insts.iter().any(|&vid| {
        if let Some(Op::Concat(hi, lo)) = ir.arena.inst(vid).map(|i| i.op) {
            matches!(
                ir.arena.inst(hi).map(|i| (i.op, i.width)),
                Some((Op::Undef, Width::W64))
            ) && matches!(
                ir.arena.inst(lo).map(|i| (i.op, i.width)),
                Some((Op::Trunc(_), Width::W64))
            )
        } else {
            false
        }
    });
    assert!(
        has_partial_concat,
        "expected Concat(Undef.i64, Trunc.i64) for AAPCS64 v8 upper-64 clobber"
    );
}

#[test]
fn x86_32_mixed_convs_and_unknown_cleanup() {
    let rf = X86_32.registers();
    let cdecl = find_conv(&X86_32, "cdecl").unwrap();
    let stdcall = find_conv(&X86_32, "stdcall").unwrap();
    let fastcall = find_conv(&X86_32, "fastcall").unwrap();
    let esp = find_reg(&X86_32, "esp");
    let ebp = find_reg(&X86_32, "ebp");
    assert_eq!(parse_pe32_decorated_name("_Foo@12"), Some(("stdcall", 12)));
    assert_eq!(parse_pe32_decorated_name("@Bar@8"), Some(("fastcall", 8)));
    assert_eq!(parse_pe32_decorated_name("KERNEL32.dll!CreateFileW"), None);

    let mut ir = IrFunction::new(Va(0x1000), Tier::Lir, false, Width::W32, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0x1000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
    let c4 = ir.arena.push(Op::Const(4), Width::W32, o);
    let sp0 = ir.arena.push(Op::Read(Storage::Reg(esp)), Width::W32, o);
    let sp1 = ir.arena.push(Op::Sub(sp0, c4), Width::W32, o);
    let w_ebp = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(ebp),
            val: sp1,
        },
        Width::VOID,
        o,
    );
    // Call 1: stdcall(8) => sp += 12 after call (4 ret + 8 args).
    let sp_c1 = ir.arena.push(Op::Sub(sp1, c4), Width::W32, o);
    let w_sp1 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(esp),
            val: sp_c1,
        },
        Width::VOID,
        o,
    );
    let cid1 = ir.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x2000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: None,
    });
    let call1 = ir.arena.push(Op::Call(cid1), Width::VOID, o);
    // Call 2: unknown Win32 stdcall import => sp clobbered to Bottom, then restored via ebp.
    let cid2 = ir.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x9000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: None,
    });
    let call2 = ir.arena.push(Op::Call(cid2), Width::VOID, o);
    let r_ebp = ir.arena.push(Op::Read(Storage::Reg(ebp)), Width::W32, o);
    let sp_rest = ir.arena.push(Op::Add(r_ebp, c4), Width::W32, o);
    let sp_ret = ir.arena.push(Op::Add(sp_rest, c4), Width::W32, o);
    let w_sp_ret = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(esp),
            val: sp_ret,
        },
        Width::VOID,
        o,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, o);
    ir.blocks[bb0.0 as usize].insts.extend([
        c4, sp0, sp1, w_ebp, sp_c1, w_sp1, call1, call2, r_ebp, sp_rest, sp_ret, w_sp_ret, ret,
    ]);

    let resolver = |t: CallTarget, _va: Option<Va>| -> CallSiteEffect<'_> {
        match t {
            CallTarget::Direct(Va(0x2000)) => CallSiteEffect {
                conv: stdcall,
                sp_pop_after_call: Some(12),
                probe: StackProbeKind::None,
            },
            CallTarget::Direct(Va(0x3000)) => CallSiteEffect {
                conv: fastcall,
                sp_pop_after_call: Some(8),
                probe: StackProbeKind::None,
            },
            _ => CallSiteEffect::from_conv(stdcall, rf), // unknown callee cleanup
        }
    };
    let mut log = ExplainLog::disabled();
    let (_stats, trace) = construct_ssa_with_trace(
        &mut ir,
        rf,
        &SsaOptions {
            call_effect: CallEffect::PerSite(&resolver),
            exit_live_out: ExitLiveOut::Abi(cdecl),
            compact_arena: true,
        },
        &mut log,
    );
    verify_ssa(&ir).expect("mixed x86-32 SSA verifies");
    let st = analyze_stack(
        &ir,
        rf,
        &trace,
        &StackOptions {
            conv: cdecl,
            callee_cleanup: 0,
        },
        None,
        None,
    );
    assert!(st.uses_fp);
    assert!(
        st.balanced,
        "ebp restore should rebalance stack: {:?}",
        st.diagnostics
    );
    assert_eq!(st.block_exit_sp[0], StackVal::SpPlus(4));
}

#[test]
fn deliberate_imbalance_and_realignment() {
    let rf = X86_64.registers();
    let conv = &X86_64_CONVS[0];
    let rsp = find_reg(&X86_64, "rsp");
    let rbp = find_reg(&X86_64, "rbp");
    let rdi = find_reg(&X86_64, "rdi");

    // 1. Conflicting sp entering join block bb3 (-8 vs -16).
    let mut ir = IrFunction::new(Va(0x1000), Tier::Lir, false, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0x1000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x1000)), vec![]);
    let bb1 = ir.push_block(Some(Va(0x1010)), vec![bb0]);
    let bb2 = ir.push_block(Some(Va(0x1020)), vec![bb0]);
    let bb3 = ir.push_block(Some(Va(0x1030)), vec![bb1, bb2]);
    let c8 = ir.arena.push(Op::Const(8), Width::W64, o);
    let c16 = ir.arena.push(Op::Const(16), Width::W64, o);
    let c0 = ir.arena.push(Op::Const(0), Width::W64, o);
    let r_rdi = ir.arena.push(Op::Read(Storage::Reg(rdi)), Width::W64, o);
    let cond = ir.arena.push(Op::Eq(r_rdi, c0), Width::W1, o);
    let br = ir.arena.push_branch(fg_ir::BranchData {
        cond,
        taken: JumpTarget::Block(bb1),
        fallthrough: JumpTarget::Block(bb2),
    });
    let b0 = ir.arena.push(Op::Branch(br), Width::VOID, o);
    ir.blocks[bb0.0 as usize]
        .insts
        .extend([c8, c16, c0, r_rdi, cond, b0]);

    let s1_in = ir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, o);
    let s1 = ir.arena.push(Op::Sub(s1_in, c8), Width::W64, o);
    let ws1 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: s1,
        },
        Width::VOID,
        o,
    );
    let j1 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, o);
    ir.blocks[bb1.0 as usize].insts.extend([s1_in, s1, ws1, j1]);

    let s2_in = ir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, o);
    let s2 = ir.arena.push(Op::Sub(s2_in, c16), Width::W64, o);
    let ws2 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: s2,
        },
        Width::VOID,
        o,
    );
    let j2 = ir
        .arena
        .push(Op::Jump(JumpTarget::Block(bb3)), Width::VOID, o);
    ir.blocks[bb2.0 as usize].insts.extend([s2_in, s2, ws2, j2]);

    let ret = ir.arena.push(Op::Ret, Width::VOID, o);
    ir.blocks[bb3.0 as usize].insts.push(ret);

    let mut log = ExplainLog::disabled();
    let (_, trace) = construct_ssa_with_trace(
        &mut ir,
        rf,
        &SsaOptions {
            call_effect: CallEffect::Abi(conv),
            exit_live_out: ExitLiveOut::Abi(conv),
            compact_arena: true,
        },
        &mut log,
    );
    let st = analyze_stack(
        &ir,
        rf,
        &trace,
        &StackOptions {
            conv,
            callee_cleanup: 0,
        },
        None,
        None,
    );
    assert!(!st.balanced);
    assert_eq!(st.block_entry_sp[3], StackVal::Conflict);
    assert!(
        st.diagnostics
            .iter()
            .any(|d| d.code == "ir.stack.imbalance")
    );

    // 2. AVX realignment (`and rsp, -32`) + frame-pointer restore (`mov rsp, rbp; pop rbp; ret`).
    let mut rir = IrFunction::new(Va(0x2000), Tier::Lir, false, Width::W64, Endian::Little);
    let p = rir.arena.intern_pass(PassId::LIFT);
    let ro = Origin {
        insns: VaSpan::One(Va(0x2000)),
        pass: p,
        rewrite_of: None,
    };
    let rbb = rir.push_block(Some(Va(0x2000)), vec![]);
    let rc8 = rir.arena.push(Op::Const(8), Width::W64, ro);
    let rm32 = rir.arena.push(Op::Const((-32i64) as u64), Width::W64, ro);
    let rsp0 = rir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, ro);
    let rsp1 = rir.arena.push(Op::Sub(rsp0, rc8), Width::W64, ro);
    let wr_rbp = rir.arena.push(
        Op::Write {
            dst: Storage::Reg(rbp),
            val: rsp1,
        },
        Width::VOID,
        ro,
    );
    let rsp_al = rir.arena.push(Op::And(rsp1, rm32), Width::W64, ro);
    let st_al = rir.arena.push(
        Op::Store {
            addr: rsp_al,
            val: rc8,
            space: fg_ir::AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::VOID,
        ro,
    );
    let rsp_w_al = rir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: rsp_al,
        },
        Width::VOID,
        ro,
    );
    let rbp_r = rir.arena.push(Op::Read(Storage::Reg(rbp)), Width::W64, ro);
    let rsp_end = rir.arena.push(Op::Add(rbp_r, rc8), Width::W64, ro);
    let rsp_ret = rir.arena.push(Op::Add(rsp_end, rc8), Width::W64, ro);
    let w_end = rir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: rsp_ret,
        },
        Width::VOID,
        ro,
    );
    let rret = rir.arena.push(Op::Ret, Width::VOID, ro);
    rir.blocks[rbb.0 as usize].insts.extend([
        rc8, rm32, rsp0, rsp1, wr_rbp, rsp_al, st_al, rsp_w_al, rbp_r, rsp_end, rsp_ret, w_end,
        rret,
    ]);
    let (_, rtrace) = construct_ssa_with_trace(
        &mut rir,
        rf,
        &SsaOptions {
            call_effect: CallEffect::Abi(conv),
            exit_live_out: ExitLiveOut::Abi(conv),
            compact_arena: true,
        },
        &mut log,
    );
    let rst = analyze_stack(
        &rir,
        rf,
        &rtrace,
        &StackOptions {
            conv,
            callee_cleanup: 0,
        },
        None,
        None,
    );
    assert!(rst.has_realignment);
    assert!(rst.uses_fp);
    assert!(
        rst.balanced,
        "expected balanced after fp restore: {:?}",
        rst.diagnostics
    );
    assert!(rst.slots.iter().any(|s| s.aligned_base == Some(32)));
}

#[test]
fn overlapping_and_escaped_slot_detection() {
    let rf = X86_64.registers();
    let conv = &X86_64_CONVS[0];
    let rsp = find_reg(&X86_64, "rsp");
    let rdi = find_reg(&X86_64, "rdi");

    let mut ir = IrFunction::new(Va(0x3000), Tier::Lir, false, Width::W64, Endian::Little);
    let pass = ir.arena.intern_pass(PassId::LIFT);
    let o = Origin {
        insns: VaSpan::One(Va(0x3000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = ir.push_block(Some(Va(0x3000)), vec![]);
    let c8 = ir.arena.push(Op::Const(8), Width::W64, o);
    let c16 = ir.arena.push(Op::Const(16), Width::W64, o);
    let c32 = ir.arena.push(Op::Const(32), Width::W64, o);
    let c42_64 = ir.arena.push(Op::Const(42), Width::W64, o);
    let c42_32 = ir.arena.push(Op::Const(42), Width::W32, o);
    let sp0 = ir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, o);
    let sp1 = ir.arena.push(Op::Sub(sp0, c32), Width::W64, o);
    let w_sp1 = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp1,
        },
        Width::VOID,
        o,
    );
    // Overlapping writes at sp0 - 16 (8B) and sp0 - 12 (4B).
    let c4 = ir.arena.push(Op::Const(4), Width::W64, o);
    let a16 = ir.arena.push(Op::Sub(sp0, c16), Width::W64, o);
    let a12 = ir.arena.push(Op::Add(a16, c4), Width::W64, o);
    let st64 = ir.arena.push(
        Op::Store {
            addr: a16,
            val: c42_64,
            space: fg_ir::AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::VOID,
        o,
    );
    let st32 = ir.arena.push(
        Op::Store {
            addr: a12,
            val: c42_32,
            space: fg_ir::AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::VOID,
        o,
    );
    // Escaped local at sp0 - 24 passed to call.
    let c24 = ir.arena.push(Op::Const(24), Width::W64, o);
    let a24 = ir.arena.push(Op::Sub(sp0, c24), Width::W64, o);
    let st24 = ir.arena.push(
        Op::Store {
            addr: a24,
            val: c42_64,
            space: fg_ir::AddrSpace::Ram,
            endian: Endian::Little,
        },
        Width::VOID,
        o,
    );
    let w_rdi = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rdi),
            val: a24,
        },
        Width::VOID,
        o,
    );
    let sp_call = ir.arena.push(Op::Sub(sp1, c8), Width::W64, o);
    let w_spc = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp_call,
        },
        Width::VOID,
        o,
    );
    let cid = ir.arena.push_call(CallData {
        target: CallTarget::Direct(Va(0x9999)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: None,
    });
    let call = ir.arena.push(Op::Call(cid), Width::VOID, o);
    let sp_after = ir.arena.push(Op::Read(Storage::Reg(rsp)), Width::W64, o);
    let sp_end = ir.arena.push(Op::Add(sp_after, c32), Width::W64, o);
    let sp_ret = ir.arena.push(Op::Add(sp_end, c8), Width::W64, o);
    let w_end = ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rsp),
            val: sp_ret,
        },
        Width::VOID,
        o,
    );
    let ret = ir.arena.push(Op::Ret, Width::VOID, o);
    let c4_val = ir.arena.insts().len() - 1; // avoid manual lookup
    let _ = c4_val;
    ir.blocks[bb0.0 as usize].insts.extend([
        c8,
        c16,
        c32,
        c42_64,
        c42_32,
        sp0,
        sp1,
        w_sp1,
        a16,
        match ir.arena.inst(a12).unwrap().op {
            Op::Add(_, rhs) => rhs,
            _ => unreachable!(),
        },
        a12,
        st64,
        st32,
        c24,
        a24,
        st24,
        w_rdi,
        sp_call,
        w_spc,
        call,
        sp_after,
        sp_end,
        sp_ret,
        w_end,
        ret,
    ]);

    let mut log = ExplainLog::disabled();
    let (_, mut trace) = construct_ssa_with_trace(
        &mut ir,
        rf,
        &SsaOptions {
            call_effect: CallEffect::Abi(conv),
            exit_live_out: ExitLiveOut::Abi(conv),
            compact_arena: true,
        },
        &mut log,
    );
    let resolver = |_t: CallTarget, _va: Option<Va>| (conv, None);
    lower_calls_with_trace(&mut ir, rf, &resolver, Some(&mut trace), true, &mut log);
    let st = analyze_stack(
        &ir,
        rf,
        &trace,
        &StackOptions {
            conv,
            callee_cleanup: 0,
        },
        None,
        None,
    );
    let s16 = st.slots.iter().find(|s| s.offset == -16).unwrap();
    let s12 = st.slots.iter().find(|s| s.offset == -12).unwrap();
    let s24 = st.slots.iter().find(|s| s.offset == -24).unwrap();
    assert!(s16.overlapping && s12.overlapping);
    assert!(!s24.overlapping);
    assert!(
        s24.escaped,
        "address passed in CallData::args must mark slot escaped"
    );
}

fn check_compiled_binary(
    label: &str,
    bytes: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    expect_conv: &str,
    expect_cfa: bool,
    funcs: &[&str],
) -> (
    FactStore,
    BTreeMap<String, fg_analysis::abi::StackAbiReport>,
) {
    let bin = fg_loader::load(bytes, &LoadOptions::default()).expect("load compiled binary");
    let sym_map: BTreeMap<String, Va> = bin
        .symbols
        .iter()
        .filter(|s| s.defined && s.kind == SymbolKind::Function && s.va.0 != 0)
        .map(|s| (s.name.clone(), s.va))
        .collect();
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).expect("seed facts");
    let cfg_res = cfg::recover(&bin, bytes, arch, mode, &mut store).expect("cfg recover");
    let image = ExecImage::new(&bin, bytes);
    let summaries = build_import_summaries(&bin, arch);
    let cfi = fg_loader::elf::EhFrameCfi::open(&bin, bytes);
    let mut reports = BTreeMap::new();

    for &name in funcs {
        let Some(&entry) = sym_map
            .get(name)
            .or_else(|| sym_map.get(&format!("_{name}")))
            .or_else(|| {
                sym_map
                    .iter()
                    .find(|(k, _)| k.starts_with(&format!("_{name}@")))
                    .map(|(_, v)| v)
            })
            .or_else(|| {
                sym_map
                    .iter()
                    .find(|(k, _)| k.starts_with(&format!("@{name}@")))
                    .map(|(_, v)| v)
            })
        else {
            continue;
        };
        let Some(func) = cfg_res.functions.get(&entry) else {
            continue;
        };
        let (lir, _) = lift_function_in_image(&image, arch, mode, entry, func, &LiftOptions::raw());
        let mut log = ExplainLog::disabled();
        let (ir, report) = fg_analysis::abi::analyze_function_stack_abi_with_cfi(
            lir,
            &bin,
            bytes,
            arch,
            &summaries,
            Some(&mut store),
            &[],
            cfi.as_ref(),
            &mut log,
        );
        verify_ssa(&ir).unwrap_or_else(|e| panic!("{label} {name}: verify_ssa failed: {e:?}"));
        if expect_cfa {
            assert_ne!(
                report.stack.cfa_status,
                CfaStatus::Mismatch,
                "{label} {name}: unexpected CFA mismatch: {:?}",
                report.stack.diagnostics
            );
        }
        assert_eq!(
            report.conv.conv.name, expect_conv,
            "{label} {name}: expected {expect_conv}, got {}",
            report.conv.conv.name
        );
        reports.insert(name.to_string(), report);
    }

    assert!(!reports.is_empty(), "{label}: no target functions tested");
    (store, reports)
}

#[test]
fn compiled_x86_64_elf_o0_and_o2_with_cache_round_trip() {
    let funcs = [
        "sink_ptr",
        "many_args",
        "escaped_local",
        "fp_caller",
        "shrink_wrapped",
        "dyn_alloca",
    ];
    for (label, flags) in [
        ("x86_64-O0", &["-O0", "-fno-omit-frame-pointer"][..]),
        ("x86_64-O2", &["-O2"][..]),
    ] {
        let bytes = compile_c("gcc", label, C_STACK_FIXTURE, flags);
        let (store, reports) = check_compiled_binary(
            label,
            &bytes,
            &X86_64,
            Mode::X86_64,
            "sysv-amd64",
            true,
            &funcs,
        );
        let verified = reports
            .values()
            .filter(|r| r.stack.cfa_status == CfaStatus::Verified)
            .count();
        assert!(
            verified >= 1,
            "{label}: expected at least 1 CFA-verified function"
        );
        let esc = &reports["escaped_local"];
        assert!(
            esc.stack.slots.iter().any(|s| s.escaped),
            "{label}: expected escaped stack slot in escaped_local, got {:?}",
            esc.stack.slots
        );
        let alloca_r = &reports["dyn_alloca"];
        assert!(
            alloca_r.stack.uses_fp || alloca_r.stack.has_dynamic_alloc,
            "{label}: dyn_alloca should detect fp or dynamic alloc"
        );

        // Verify fg-store v2 cache round-trips all emitted CallingConv/StackFrame/StackSlot facts.
        let mut cache = Cache::in_memory().unwrap();
        cache.save(label, &store).unwrap();
        let back = cache.load(label).unwrap().unwrap();
        let entry = reports["escaped_local"].stack.entry;
        assert!(matches!(
            back.resolve(&Slot::CallingConv { func: entry }).verdict,
            Verdict::Accepted(_)
        ));
        assert!(matches!(
            back.resolve(&Slot::StackFrame { func: entry }).verdict,
            Verdict::Accepted(_)
        ));
        let has_slot_fact = back
            .iter()
            .any(|f| matches!(f.claim(), Claim::StackSlot { func, .. } if *func == entry));
        assert!(has_slot_fact, "{label}: expected persisted StackSlot facts");
    }
}

#[test]
fn compiled_x86_32_elf_o2_cfa_and_stack() {
    let bytes = compile_c("gcc", "x86_32-O2", C_STACK_FIXTURE, &["-m32", "-O2"]);
    let (_store, reports) = check_compiled_binary(
        "x86_32-O2",
        &bytes,
        &X86_32,
        Mode::X86_32,
        "cdecl",
        true,
        &[
            "sink_ptr",
            "many_args",
            "escaped_local",
            "fp_caller",
            "shrink_wrapped",
        ],
    );
    assert!(
        reports
            .values()
            .any(|r| r.stack.cfa_status == CfaStatus::Verified),
        "x86_32-O2: expected at least 1 CFA-verified function"
    );
}

#[test]
fn compiled_aarch64_elf_o2_cfa_and_stack() {
    let bytes = compile_aarch64_freestanding("aarch64-O2");
    let (_store, reports) = check_compiled_binary(
        "aarch64-O2",
        &bytes,
        &ARM64,
        Mode::Native,
        "aapcs64",
        true,
        &["sink_ptr", "many_args", "escaped_local", "fp_caller"],
    );
    assert!(
        reports
            .values()
            .any(|r| r.stack.cfa_status == CfaStatus::Verified),
        "aarch64-O2: expected at least 1 CFA-verified function"
    );
    // Regression (#1): frameless AArch64 leaf function (`sink_ptr`) never
    // touches `sp` and must still be balanced (and CFA-verified).
    let sink = &reports["sink_ptr"];
    assert!(
        sink.stack.balanced,
        "aarch64-O2 sink_ptr should be balanced, diagnostics={:?}",
        sink.stack.diagnostics
    );
    assert_eq!(sink.stack.cfa_status, CfaStatus::Verified);
}

#[test]
fn compiled_pe64_and_pe32_convs_and_pdata() {
    let pe64 = compile_c(
        "x86_64-w64-mingw32-gcc",
        "pe64-O2.exe",
        C_STACK_FIXTURE,
        &["-O2"],
    );
    let (_store64, reports64) = check_compiled_binary(
        "pe64-O2",
        &pe64,
        &X86_64,
        Mode::X86_64,
        "win64",
        true,
        &[
            "sink_ptr",
            "many_args",
            "escaped_local",
            "fp_caller",
            "shrink_wrapped",
        ],
    );
    assert!(
        reports64
            .values()
            .any(|r| r.stack.cfa_status == CfaStatus::Verified),
        "pe64-O2: expected at least 1 .pdata CFA-verified function"
    );

    let pe32 = compile_c(
        "i686-w64-mingw32-gcc",
        "pe32-O2.exe",
        PE32_CONV_FIXTURE,
        &["-O2"],
    );
    let bin = fg_loader::load(&pe32, &LoadOptions::default()).expect("load pe32");
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).expect("seed facts");
    let cfg_res =
        cfg::recover(&bin, &pe32, &X86_32, Mode::X86_32, &mut store).expect("cfg recover");
    let image = ExecImage::new(&bin, &pe32);
    let mut seen = BTreeMap::new();
    for sym in bin.symbols.iter().filter(|s| s.defined && s.va.0 != 0) {
        if (sym.name.contains("stdcall_fn")
            || sym.name.contains("fastcall_fn")
            || sym.name.contains("cdecl_fn"))
            && let Some(func) = cfg_res.functions.get(&sym.va)
        {
            let (lir, _) = lift_function_in_image(
                &image,
                &X86_32,
                Mode::X86_32,
                sym.va,
                func,
                &LiftOptions::raw(),
            );
            let det = detect_convention(&bin, &X86_32, sym.va, Some(&lir), None);
            seen.insert(sym.name.clone(), det.conv.name);
        }
    }
    assert!(
        seen.values().any(|&v| v == "stdcall"),
        "expected stdcall detection in pe32, got {seen:?}"
    );
    assert!(
        seen.values().any(|&v| v == "fastcall"),
        "expected fastcall detection in pe32, got {seen:?}"
    );
    assert!(
        seen.values().any(|&v| v == "cdecl"),
        "expected cdecl detection in pe32, got {seen:?}"
    );

    // Regression (#2): decorated `@fastcall_fn@12` takes 2 regs + 1 stack arg
    // (`ret 4`, NOT `ret 12`), so full stack+ABI analysis must be balanced with
    // `callee_cleanup == Some(4)` (and `_stdcall_fn@12` balanced with `Some(12)`).
    let pe32_summaries = fg_analysis::abi::build_import_summaries(&bin, &X86_32);
    for sym in bin.symbols.iter().filter(|s| s.defined && s.va.0 != 0) {
        if (sym.name.contains("stdcall_fn") || sym.name.contains("fastcall_fn"))
            && let Some(func) = cfg_res.functions.get(&sym.va)
        {
            let (lir, _) = lift_function_in_image(
                &image,
                &X86_32,
                Mode::X86_32,
                sym.va,
                func,
                &LiftOptions::raw(),
            );
            let mut log = ExplainLog::disabled();
            let (ir, report) = analyze_function_stack_abi(
                lir,
                &bin,
                &pe32,
                &X86_32,
                &pe32_summaries,
                None,
                &[],
                &mut log,
            );
            verify_ssa(&ir).expect("pe32 function SSA verifies");
            assert!(
                report.stack.balanced,
                "pe32 {} should be balanced, diagnostics={:?}, cleanup={:?}",
                sym.name, report.stack.diagnostics, report.conv.callee_cleanup
            );
            if sym.name.contains("fastcall_fn") {
                assert_eq!(report.conv.callee_cleanup, Some(4));
            } else {
                assert_eq!(report.conv.callee_cleanup, Some(12));
            }
        }
    }

    // Stripped PE32 heuristic check: clear symbols and verify LIR alone detects
    // stdcall, fastcall, and cdecl via `ret imm16` + live-in ecx/edx.
    let mut stripped = bin.clone();
    stripped.symbols.clear();
    let mut stripped_seen = BTreeMap::new();
    for sym in bin.symbols.iter().filter(|s| s.defined && s.va.0 != 0) {
        if (sym.name.contains("stdcall_fn")
            || sym.name.contains("fastcall_fn")
            || sym.name.contains("cdecl_fn"))
            && let Some(func) = cfg_res.functions.get(&sym.va)
        {
            let (lir, _) = lift_function_in_image(
                &image,
                &X86_32,
                Mode::X86_32,
                sym.va,
                func,
                &LiftOptions::raw(),
            );
            let det = detect_convention(&stripped, &X86_32, sym.va, Some(&lir), None);
            stripped_seen.insert(sym.name.clone(), det.conv.name);
        }
    }
    assert!(
        stripped_seen.values().any(|&v| v == "stdcall"),
        "expected stripped stdcall detection in pe32, got {stripped_seen:?}"
    );
    assert!(
        stripped_seen.values().any(|&v| v == "fastcall"),
        "expected stripped fastcall detection in pe32, got {stripped_seen:?}"
    );
    assert!(
        stripped_seen.values().any(|&v| v == "cdecl"),
        "expected stripped cdecl detection in pe32, got {stripped_seen:?}"
    );
}

#[test]
fn deliberate_eh_frame_cfa_mismatch_lowers_confidence() {
    let bytes = compile_c("gcc", "x86_64-cfa-mismatch", C_STACK_FIXTURE, &["-O2"]);
    let bin = fg_loader::load(&bytes, &LoadOptions::default()).expect("load x86_64 elf");
    let entry = bin
        .symbols
        .iter()
        .find(|s| s.defined && s.kind == SymbolKind::Function && s.name == "escaped_local")
        .expect("escaped_local symbol")
        .va;
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).expect("seed facts");
    let cfg_res = cfg::recover(&bin, &bytes, &X86_64, Mode::X86_64, &mut store).expect("cfg");
    let func = cfg_res.functions.get(&entry).expect("escaped_local cfg");
    let (lir, _) = lift_function_in_image(
        &ExecImage::new(&bin, &bytes),
        &X86_64,
        Mode::X86_64,
        entry,
        func,
        &LiftOptions::raw(),
    );
    let rf = X86_64.registers();
    let conv = &X86_64_CONVS[0];
    let mut ir = lir.into_ir();
    let mut log = ExplainLog::disabled();
    let (_, mut trace) = construct_ssa_with_trace(
        &mut ir,
        rf,
        &SsaOptions {
            call_effect: CallEffect::Abi(conv),
            exit_live_out: ExitLiveOut::Abi(conv),
            compact_arena: true,
        },
        &mut log,
    );
    // Corrupt the tracked sp value at every block entry to simulate a wrong CFA.
    let bogus = ir.arena.push(
        Op::Const(0x100),
        Width::W64,
        Origin {
            insns: VaSpan::None,
            pass: fg_ir::PassIdx(0),
            rewrite_of: None,
        },
    );
    let sp_param = trace.block_entry_sp[0].expect("entry sp param");
    let bad_sp = ir.arena.push(
        Op::Sub(sp_param, bogus),
        Width::W64,
        Origin {
            insns: VaSpan::None,
            pass: fg_ir::PassIdx(0),
            rewrite_of: None,
        },
    );
    ir.blocks[0].insts.push(bogus);
    ir.blocks[0].insts.push(bad_sp);
    for slot in trace.block_entry_sp.iter_mut().skip(1) {
        *slot = Some(bad_sp);
    }
    for (_, _, v) in &mut trace.sp_updates {
        *v = bad_sp;
    }

    let analysis = analyze_stack(
        &ir,
        rf,
        &trace,
        &StackOptions {
            conv,
            callee_cleanup: 0,
        },
        Some(&bin),
        Some(&bytes),
    );
    assert_eq!(analysis.cfa_status, CfaStatus::Mismatch);
    assert!(
        analysis
            .diagnostics
            .iter()
            .any(|d| d.code == "ir.stack.cfa_mismatch"),
        "expected ir.stack.cfa_mismatch, got {:?}",
        analysis.diagnostics
    );
    let mut fact_store = FactStore::new();
    fg_analysis::stack::emit_stack_facts(&analysis, &mut fact_store, &[]).expect("emit facts");
    let Verdict::Accepted(fid) = fact_store
        .resolve(&Slot::StackFrame { func: entry })
        .verdict
    else {
        panic!("missing StackFrame fact");
    };
    let conf = fact_store.get(fid).unwrap().confidence().value();
    assert!(
        conf < 0.6,
        "expected lowered confidence on CFA mismatch, got {conf}"
    );
}

#[test]
fn compiled_go_elf_detects_go_abi_internal() {
    if !Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    for (goarch, arch, mode) in [
        ("amd64", &X86_64 as &dyn Arch, Mode::X86_64),
        ("arm64", &ARM64 as &dyn Arch, Mode::Native),
    ] {
        let dir = std::env::temp_dir().join(format!("fg_go_abi_{goarch}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("main.go");
        let bin_path = dir.join("app");
        std::fs::write(&src, GO_FIXTURE).unwrap();
        let status = Command::new("go")
            .env("GOOS", "linux")
            .env("GOARCH", goarch)
            .env("CGO_ENABLED", "0")
            .args(["build", "-o"])
            .arg(&bin_path)
            .arg(&src)
            .status()
            .expect("run go build");
        assert!(status.success(), "go build failed for {goarch}");
        let bytes = std::fs::read(&bin_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let bin = fg_loader::load(&bytes, &LoadOptions::default()).expect("load go elf");
        let add_va = bin
            .symbols
            .iter()
            .find(|s| s.name == "main.addMix")
            .expect("main.addMix symbol in gopclntab")
            .va;
        let det = detect_convention(&bin, arch, add_va, None, None);
        assert_eq!(det.conv.name, "go-abi-internal", "goarch={goarch}");

        let mut store = FactStore::new();
        seeds::add_seed_facts(&bin, &mut store).expect("seed facts");
        let cfg_res = cfg::recover(&bin, &bytes, arch, mode, &mut store).expect("cfg recover");
        if let Some(func) = cfg_res.functions.get(&add_va) {
            let (lir, _) = lift_function_in_image(
                &ExecImage::new(&bin, &bytes),
                arch,
                mode,
                add_va,
                func,
                &LiftOptions::raw(),
            );
            let summaries = BTreeMap::<Va, CalleeSummary>::new();
            let mut log = ExplainLog::disabled();
            let (ir, report) = analyze_function_stack_abi(
                lir,
                &bin,
                &bytes,
                arch,
                &summaries,
                None,
                &[],
                &mut log,
            );
            verify_ssa(&ir).expect("go function SSA verifies");
            assert_eq!(report.conv.conv.name, "go-abi-internal");
        }
    }
}

#[test]
fn audit_high_and_medium_regressions() {
    use fg_analysis::abi::summarize_function;
    use fg_analysis::ssa::{CallSiteEffect, StackProbeKind};
    use fg_ir::{AddrSpace, LirBuilder};

    let finish_ir = |entry: Va, b: LirBuilder| -> IrFunction {
        let (arena, blocks, ptr_w, endian) = b.into_parts();
        let mut ir = IrFunction::new(entry, Tier::Lir, false, ptr_w, endian);
        ir.arena = arena;
        for mb in blocks {
            let bid = ir.push_block(Some(entry), vec![]);
            ir.blocks[bid.0 as usize].insts = mb.insts;
        }
        ir
    };

    // 1. SubEax stack probe with inactive `eax` must produce valid SSA (no Read after Add).
    {
        let rf = X86_32.registers();
        let esp = rf.sp.unwrap();
        let cdecl = find_conv(&X86_32, "cdecl").unwrap();
        let mut b = LirBuilder::new(Va(0x1000), Width::W32, Endian::Little);
        b.set_va(Va(0x1000));
        let sp0 = b.read_reg(esp, Width::W32);
        let c4 = b.const_u64(Width::W32, 4);
        let sp1 = b.sub(sp0, c4);
        b.write_reg(esp, sp1);
        b.set_va(Va(0x1003));
        b.call_direct(Va(0x2000));
        b.set_va(Va(0x1008));
        b.ret();
        let mut ir = finish_ir(Va(0x1000), b);
        let per_site = |_t: fg_ir::CallTarget, _va: Option<Va>| CallSiteEffect {
            conv: cdecl,
            sp_pop_after_call: Some(4),
            probe: StackProbeKind::SubEax,
        };
        let opts = SsaOptions {
            call_effect: CallEffect::PerSite(&per_site),
            exit_live_out: ExitLiveOut::Abi(cdecl),
            compact_arena: true,
        };
        let mut log = ExplainLog::disabled();
        let (_stats, _trace) = construct_ssa_with_trace(&mut ir, rf, &opts, &mut log);
        verify_ssa(&ir).expect("SubEax with inactive eax must pass verify_ssa");
    }

    // 2. Tail-call preserves argument register writes (`rdi`) under ExitLiveOut::Abi,
    // and passthrough return preserves `rax` + returns `used_arg_regs: None`.
    {
        let rf = X86_64.registers();
        let rdi = rf.regs.iter().find(|r| r.name == "rdi").unwrap().reg;
        let rax = rf.regs.iter().find(|r| r.name == "rax").unwrap().reg;
        let conv = &X86_64_CONVS[0];

        // Tail call: `mov rdi, 42; jmp 0x5000`
        let mut b = LirBuilder::new(Va(0x1000), Width::W64, Endian::Little);
        b.set_va(Va(0x1000));
        let v42 = b.const_u64(Width::W64, 42);
        b.write_reg(rdi, v42);
        b.set_va(Va(0x1005));
        b.jump(fg_ir::JumpTarget::Va(Va(0x5000)));
        let mut ir = finish_ir(Va(0x1000), b);
        let opts = SsaOptions {
            call_effect: CallEffect::Abi(conv),
            exit_live_out: ExitLiveOut::Abi(conv),
            compact_arena: true,
        };
        let mut log = ExplainLog::disabled();
        let (_s, _t) = construct_ssa_with_trace(&mut ir, rf, &opts, &mut log);
        verify_ssa(&ir).expect("tail call SSA verifies");
        let has_rdi_write = ir.blocks[0].insts.iter().any(|&vid| {
            matches!(
                ir.arena.inst(vid).map(|i| i.op),
                Some(Op::Write {
                    dst: Storage::Reg(r),
                    ..
                }) if r == rdi
            )
        });
        assert!(has_rdi_write, "tail call must preserve rdi exit write");
        let sum = summarize_function(&ir, rf, conv, Some(0));
        assert!(sum.used_arg_regs.is_none());
        assert!(sum.written_ret_regs.is_none());

        // Passthrough return: `call 0x6000; ret` must NOT synthesize fake
        // entry Op::Param for unreferenced rdx/xmm0/xmm1, and summarize_function
        // must return written_ret_regs == None so callers preserve rax returns.
        let mut b2 = LirBuilder::new(Va(0x1100), Width::W64, Endian::Little);
        b2.set_va(Va(0x1100));
        b2.call_direct(Va(0x6000));
        b2.set_va(Va(0x1105));
        b2.ret();
        let mut ir2 = finish_ir(Va(0x1100), b2);
        let (_s2, _t2) = construct_ssa_with_trace(&mut ir2, rf, &opts, &mut log);
        verify_ssa(&ir2).expect("passthrough return SSA verifies");
        let has_fake_param = ir2.blocks[0].insts.iter().any(|&vid| {
            matches!(
                ir2.arena.inst(vid).map(|i| i.op),
                Some(Op::Param {
                    storage: Some(Storage::Reg(_)),
                    ..
                })
            )
        });
        assert!(
            !has_fake_param,
            "passthrough call-then-ret must not synthesize fake entry params"
        );
        let sum2 = summarize_function(&ir2, rf, conv, Some(0));
        assert!(sum2.used_arg_regs.is_none());
        assert!(sum2.written_ret_regs.is_none());

        // ARM64 PAC leaf intrinsic (`paciasp; ret`) must not synthesize fake
        // x0..x1/v0..v3 params, and summarize_function must return None.
        let arm_rf = ARM64.registers();
        let arm_conv = &ARM64_CONVS[0];
        let mut b3 = LirBuilder::new(Va(0x1200), Width::W64, Endian::Little);
        b3.set_va(Va(0x1200));
        b3.intrinsic(
            "paciasp",
            &[],
            &[Storage::Reg(Reg(30))],
            &[Storage::Reg(Reg(30))],
            false,
            false,
            false,
            Width::VOID,
        );
        b3.set_va(Va(0x1204));
        b3.ret();
        let mut ir3 = finish_ir(Va(0x1200), b3);
        let arm_opts = SsaOptions {
            call_effect: CallEffect::Abi(arm_conv),
            exit_live_out: ExitLiveOut::Abi(arm_conv),
            compact_arena: true,
        };
        let (_s3, _t3) = construct_ssa_with_trace(&mut ir3, arm_rf, &arm_opts, &mut log);
        verify_ssa(&ir3).expect("ARM64 PAC leaf SSA verifies");
        let has_fake_arm_param = ir3.blocks[0].insts.iter().any(|&vid| {
            matches!(
                ir3.arena.inst(vid).map(|i| i.op),
                Some(Op::Param {
                    storage: Some(Storage::Reg(r)),
                    ..
                }) if r != Reg(30)
            )
        });
        assert!(
            !has_fake_arm_param,
            "ARM64 PAC leaf must not synthesize fake x0/x1/v0..v3 params"
        );
        let sum3 = summarize_function(&ir3, arm_rf, arm_conv, Some(0));
        assert!(sum3.used_arg_regs.is_none());
        assert!(sum3.written_ret_regs.is_none());

        // `prune_dead_ssa` sweeps dead trace-only sp arithmetic before Trap(NoReturn).
        let rsp = rf.sp.unwrap();
        let mut b4 = LirBuilder::new(Va(0x1300), Width::W64, Endian::Little);
        b4.set_va(Va(0x1300));
        let sp0 = b4.read_reg(rsp, Width::W64);
        let c8 = b4.const_u64(Width::W64, 8);
        let sp1 = b4.sub(sp0, c8);
        b4.write_reg(rsp, sp1);
        b4.set_va(Va(0x1304));
        b4.call_direct(Va(0x7000));
        b4.set_va(Va(0x1309));
        b4.trap(fg_ir::TrapKind::NoReturn);
        let mut ir4 = finish_ir(Va(0x1300), b4);
        let (_s4, _t4) = construct_ssa_with_trace(&mut ir4, rf, &opts, &mut log);
        let before_count = ir4.blocks[0].insts.len();
        let removed = fg_analysis::ssa::prune_dead_ssa(&mut ir4, true);
        verify_ssa(&ir4).expect("pruned NoReturn SSA verifies");
        assert!(
            removed > 0 && ir4.blocks[0].insts.len() < before_count,
            "prune_dead_ssa should drop dead post-call sp+8 before Trap(NoReturn)"
        );
        let _ = rax;
    }

    // 3. Non-adjacent 3-interval overlap, interior escape, sp_spills overwrite
    // invalidation, Trunc(SpPlus) -> Bottom, and un-restored AlignedSp imbalance.
    {
        let rf = X86_64.registers();
        let rsp = rf.sp.unwrap();
        let rdi = rf.regs.iter().find(|r| r.name == "rdi").unwrap().reg;
        let conv = &X86_64_CONVS[0];

        let mut b = LirBuilder::new(Va(0x2000), Width::W64, Endian::Little);
        b.set_va(Va(0x2000));
        let sp0 = b.read_reg(rsp, Width::W64);
        let c64 = b.const_u64(Width::W64, 64);
        let sp1 = b.sub(sp0, c64);
        b.write_reg(rsp, sp1);
        // 3 overlapping slots: [-32, -16) (16B), [-28, -24) (4B), [-20, -16) (4B)
        let o32 = b.const_u64(Width::W64, (-32i64) as u64);
        let a32 = b.add(sp0, o32);
        let o28 = b.const_u64(Width::W64, (-28i64) as u64);
        let a28 = b.add(sp0, o28);
        let o20 = b.const_u64(Width::W64, (-20i64) as u64);
        let a20 = b.add(sp0, o20);
        let v16 = b.const_u64(Width::W128, 1);
        b.store(a32, v16, AddrSpace::Ram);
        let _ = b.load(a28, Width::W32, AddrSpace::Ram);
        let _ = b.load(a20, Width::W32, AddrSpace::Ram);
        // Interior escape: pass pointer `sp - 28` inside `[-32, -16)` to call.
        b.write_reg(rdi, a28);
        b.call_direct(Va(0x9000));
        // Spill SP to `[sp0 - 48]`, then overwrite `[sp0 - 48]` with Const(7),
        // then reload and write to rsp -> must NOT reload stale `SpPlus`, and
        // truncating `sp0` to 32-bit + realigning without restore must be imbalanced.
        let o48 = b.const_u64(Width::W64, (-48i64) as u64);
        let spill_addr = b.add(sp0, o48);
        b.store(spill_addr, sp1, AddrSpace::Ram);
        let c7 = b.const_u64(Width::W64, 7);
        b.store(spill_addr, c7, AddrSpace::Ram);
        let reloaded = b.load(spill_addr, Width::W64, AddrSpace::Ram);
        let _trunc_sp = b.trunc(sp0, Width::W32);
        let mask32 = b.const_u64(Width::W64, (-32i64) as u64);
        let aligned = b.and(sp1, mask32);
        b.write_reg(rsp, aligned);
        // Keep `reloaded` live by storing to an unrelated slot.
        let o56 = b.const_u64(Width::W64, (-56i64) as u64);
        let a56 = b.add(sp0, o56);
        b.store(a56, reloaded, AddrSpace::Ram);
        b.ret();

        let mut ir = finish_ir(Va(0x2000), b);
        let opts = SsaOptions {
            call_effect: CallEffect::Abi(conv),
            exit_live_out: ExitLiveOut::Abi(conv),
            compact_arena: true,
        };
        let mut log = ExplainLog::disabled();
        let (_s, mut trace) = construct_ssa_with_trace(&mut ir, rf, &opts, &mut log);
        lower_calls_with_trace(
            &mut ir,
            rf,
            &|_, _| (conv, None),
            Some(&mut trace),
            true,
            &mut log,
        );
        verify_ssa(&ir).expect("regression IR verifies");

        let analysis = analyze_stack(
            &ir,
            rf,
            &trace,
            &StackOptions {
                conv,
                callee_cleanup: 0,
            },
            None,
            None,
        );
        // Un-restored AlignedSp at `ret` must be flagged imbalanced!
        assert!(!analysis.balanced);
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|d| d.code == "ir.stack.imbalance")
        );
        // All 3 overlapping slots (including non-adjacent [-20, -16)) must be overlapping.
        for (off, sz) in [(-32i64, 16u16), (-28, 4), (-20, 4)] {
            let sl = analysis
                .slots
                .iter()
                .find(|s| s.offset == off && s.size == sz)
                .unwrap_or_else(|| panic!("missing slot ({off}, {sz}) in {:?}", analysis.slots));
            assert!(sl.overlapping, "slot ({off}, {sz}) should be overlapping");
        }
        // Interior escape at -28 must mark the enclosing [-32, -16) slot escaped.
        let big = analysis
            .slots
            .iter()
            .find(|s| s.offset == -32 && s.size == 16)
            .unwrap();
        assert!(
            big.escaped,
            "enclosing [-32, -16) slot must be escaped by interior ptr -28"
        );
    }
}
