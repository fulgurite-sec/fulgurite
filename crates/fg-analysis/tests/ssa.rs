// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Synthetic and compiled-binary tests for function lifting, Braun et al. SSA
//! construction (including Tarjan SCC irreducible-CFG cleanup), strict
//! dominance verification, and LIR vs SSA-LIR concrete execution equivalence.

use fg_analysis::{
    cfg,
    lift::{
        ExecImage, LiftOptions, lift_function, lift_function_in_image, lift_function_with_reader,
    },
    seeds,
    ssa::{CallEffect, ExitLiveOut, SsaOptions, construct_ssa},
};
use fg_arch_arm64::ARM64;
use fg_arch_x86::{X86_32, X86_64, X86_64_CONVS};
use fg_core::{Endian, Va};
use fg_facts::{EdgeKind, FactStore};
use fg_ir::{
    Arch, BlockId, EvalState, EvalStop, EvalVal, ExplainLog, FormatOptions, JumpTarget,
    LirFunction, Mode, Op, Origin, PassId, Reg, Storage, TrapKind, VaSpan, Width, eval_function,
    format_function, verify_function, verify_ssa,
};
use fg_loader::{LoadOptions, SymbolKind};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

const C_FIXTURE: &str = r#"
#include <stdint.h>
#include <stdlib.h>

__attribute__((noinline))
uint64_t arith_loop(uint64_t n, uint64_t a) {
    uint64_t acc = a;
    for (uint64_t i = 0; i < n; i++) {
        acc = (acc * 33u) ^ (i + 7u);
        if ((i & 3u) == 0u) {
            acc += (i << 2);
        }
    }
    return acc;
}

__attribute__((noinline))
uint64_t switch_table(uint64_t x) {
    switch (x & 7u) {
        case 0: return 0x101u;
        case 1: return 0x203u;
        case 2: return 0x407u;
        case 3: return 0x80fu;
        case 4: return 0x101fu;
        case 5: return 0x203fu;
        case 6: return 0x407fu;
        default: return 0x80ffu;
    }
}

__attribute__((noinline))
uint64_t irred_loop(uint64_t a, uint64_t b, uint64_t flag) {
    uint64_t x = a;
    if (flag & 1u) {
        goto L2;
    }
L1:
    x = x + 3u;
    if (b == 0u) {
        return x;
    }
    b--;
L2:
    x = x ^ 0x55u;
    if (b == 0u) {
        return x;
    }
    b--;
    if (x & 1u) {
        goto L1;
    }
    return x + b;
}

__attribute__((noinline))
double fp_math(double x, double y) {
    double s = x + y;
    double p = s * 1.5;
    if (p > 10.0) {
        return p - x;
    }
    return p + y;
}

__attribute__((noinline))
uint32_t bitfield_mix(uint32_t x, uint32_t y) {
    uint32_t t = ((x << 5) | (x >> 27)) ^ (y & 0x00ffu);
    t += (uint32_t)((uint8_t)x);
    t ^= (uint32_t)((uint16_t)(y >> 8));
    return t;
}

__attribute__((noinline))
uint64_t caller_with_noret(int x) {
    if (x < 0) {
        abort();
    }
    return arith_loop((uint64_t)x, 19u);
}

int main(void) {
    return (int)(arith_loop(4, 1) + switch_table(3) + irred_loop(1, 3, 0)
        + (uint64_t)fp_math(2.0, 5.0) + bitfield_mix(9, 12) + caller_with_noret(2));
}
"#;

const AARCH64_C_FIXTURE: &str = r#"
typedef unsigned long uint64_t;
typedef unsigned int uint32_t;
typedef unsigned short uint16_t;
typedef unsigned char uint8_t;

__attribute__((noinline, noreturn))
void abort(void) {
    __builtin_trap();
}

__attribute__((noinline))
uint64_t arith_loop(uint64_t n, uint64_t a) {
    uint64_t acc = a;
    for (uint64_t i = 0; i < n; i++) {
        acc = (acc * 33u) ^ (i + 7u);
        if ((i & 3u) == 0u) {
            acc += (i << 2);
        }
    }
    return acc;
}

__attribute__((noinline))
uint64_t switch_table(uint64_t x) {
    switch (x & 7u) {
        case 0: return 0x101u;
        case 1: return 0x203u;
        case 2: return 0x407u;
        case 3: return 0x80fu;
        case 4: return 0x101fu;
        case 5: return 0x203fu;
        case 6: return 0x407fu;
        default: return 0x80ffu;
    }
}

__attribute__((noinline))
uint64_t irred_loop(uint64_t a, uint64_t b, uint64_t flag) {
    uint64_t x = a;
    if (flag & 1u) {
        goto L2;
    }
L1:
    x = x + 3u;
    if (b == 0u) {
        return x;
    }
    b--;
L2:
    x = x ^ 0x55u;
    if (b == 0u) {
        return x;
    }
    b--;
    if (x & 1u) {
        goto L1;
    }
    return x + b;
}

__attribute__((noinline))
double fp_math(double x, double y) {
    double s = x + y;
    double p = s * 1.5;
    if (p > 10.0) {
        return p - x;
    }
    return p + y;
}

__attribute__((noinline))
uint32_t bitfield_mix(uint32_t x, uint32_t y) {
    uint32_t t = ((x << 5) | (x >> 27)) ^ (y & 0x00ffu);
    t += (uint32_t)((uint8_t)x);
    t ^= (uint32_t)((uint16_t)(y >> 8));
    return t;
}

__attribute__((noinline))
uint64_t caller_with_noret(int x) {
    if (x < 0) {
        abort();
    }
    return arith_loop((uint64_t)x, 19u);
}

int main(void) {
    return (int)(arith_loop(4, 1) + switch_table(3) + irred_loop(1, 3, 0)
        + (uint64_t)fp_math(2.0, 5.0) + bitfield_mix(9, 12) + caller_with_noret(2));
}

int _start(void) {
    return main();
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

fn compile_fixture(compiler: &str, out_name: &str, flags: &[&str]) -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("fg_ssa_test_{}_{out_name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("fixture.c");
    let bin = dir.join(out_name);
    std::fs::write(&src, C_FIXTURE).unwrap();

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
        .arg("--print")
        .arg("sysroot")
        .output()
        .expect("rustc --print sysroot");
    assert!(out.status.success(), "rustc --print sysroot failed");
    let sysroot = PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
    let lld = std::fs::read_dir(sysroot.join("lib/rustlib"))
        .expect("read rustlib")
        .filter_map(|e| e.ok())
        .map(|d| d.path().join("bin/rust-lld"))
        .find(|p| p.exists())
        .expect("neither ld.lld nor rust-lld found");
    (lld, true)
}

fn compile_aarch64_fixture(out_name: &str) -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("fg_ssa_test_{}_{out_name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("fixture.c");
    let obj = dir.join("fixture.o");
    let bin = dir.join(out_name);
    std::fs::write(&src, AARCH64_C_FIXTURE).unwrap();

    let cc_status = Command::new("clang")
        .args([
            "--target=aarch64-linux-gnu",
            "-O2",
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
        .unwrap_or_else(|e| panic!("failed to run clang for {out_name}: {e}"));
    assert!(cc_status.success(), "clang failed for {out_name}");

    let (lld, is_rust_lld) = find_lld();
    let mut link = Command::new(&lld);
    if is_rust_lld {
        link.args(["-flavor", "gnu"]);
    }
    let ld_status = link
        .args(["-e", "_start", "-o"])
        .arg(&bin)
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| panic!("failed to run {} for {out_name}: {e}", lld.display()));
    assert!(ld_status.success(), "lld failed for {out_name}");

    let bytes = std::fs::read(&bin).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

fn check_compiled_target(
    label: &str,
    bytes: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    equiv_funcs: &[&str],
) {
    let bin = fg_loader::load(bytes, &LoadOptions::default()).expect("load compiled binary");
    let sym_map: BTreeMap<String, Va> = bin
        .symbols
        .iter()
        .filter(|s| s.defined && s.kind == SymbolKind::Function && s.va.0 != 0)
        .map(|s| {
            let name = s.name.trim_start_matches('_').to_string();
            (name, s.va)
        })
        .collect();

    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).expect("seed facts");
    let recovered = cfg::recover(&bin, bytes, arch, mode, &mut store).expect("cfg recover");
    assert!(!recovered.functions.is_empty(), "{label}: no functions");

    let rf = arch.registers();
    let ssa_opts = SsaOptions::default();
    let mut verified = 0usize;
    let mut total_phis = 0usize;
    let mut total_scc_removed = 0usize;

    for (&entry, func) in &recovered.functions {
        let (lir, _lift_stats) = lift_function(
            &bin,
            bytes,
            arch,
            mode,
            entry,
            func,
            &LiftOptions::default(),
        );
        if lir.as_ir().blocks.is_empty() {
            continue;
        }
        verify_function(lir.as_ir()).unwrap_or_else(|errs| {
            panic!("{label} fn {entry} LIR verify failed: {errs:?}");
        });

        let mut log_on = ExplainLog::enabled();
        let mut ssa_on = lir.clone().into_ir();
        let stats = construct_ssa(&mut ssa_on, rf, &ssa_opts, &mut log_on);
        verify_ssa(&ssa_on).unwrap_or_else(|errs| {
            let dump = format_function(&ssa_on, rf, &FormatOptions::default());
            panic!("{label} fn {entry} SSA verify failed: {errs:?}\n{dump}");
        });

        // Determinism: ExplainLog enabled vs disabled must emit bit-identical IR.
        let mut log_off = ExplainLog::disabled();
        let mut ssa_off = lir.into_ir();
        construct_ssa(&mut ssa_off, rf, &ssa_opts, &mut log_off);
        assert_eq!(ssa_on, ssa_off, "{label} fn {entry}: ExplainLog changed IR");

        total_phis += stats.phis_inserted;
        total_scc_removed += stats.scc_phis_removed;
        verified += 1;
    }

    assert!(
        verified >= 6,
        "{label}: expected >= 6 verified functions, got {verified}"
    );

    // Verify TrapKind::NoReturn appears on caller_with_noret if recovered with abort().
    if let Some(&noret_va) = sym_map.get("caller_with_noret")
        && let Some(func) = recovered.functions.get(&noret_va)
    {
        let (lir, _) = lift_function(
            &bin,
            bytes,
            arch,
            mode,
            noret_va,
            func,
            &LiftOptions::default(),
        );
        let has_noret_trap = lir.as_ir().blocks.iter().any(|blk| {
            blk.insts.iter().any(|&vid| {
                matches!(
                    lir.as_ir().arena.inst(vid).map(|i| i.op),
                    Some(Op::Trap(TrapKind::NoReturn))
                )
            })
        });
        assert!(
            has_noret_trap,
            "{label}: caller_with_noret missing TrapKind::NoReturn"
        );
    }

    // Concrete execution equivalence between raw non-SSA LIR and compacted SSA LIR.
    if !equiv_funcs.is_empty() {
        let sp = rf.sp.expect("arch has sp");
        let ret_addr = 0xDEAD_BEEF_0000_0000u64;
        let stack_base = 0x0000_7FFF_0010_0000u64;

        let ro_segs: Vec<(u64, &[u8])> = bin
            .segments
            .iter()
            .filter(|s| s.file_size > 0 && !s.perms.write)
            .filter_map(|s| {
                let start = usize::try_from(s.file_offset.0).ok()?;
                let len = usize::try_from(s.file_size.min(s.mem_size)).ok()?;
                Some((s.va.0, bytes.get(start..start.checked_add(len)?)?))
            })
            .collect();

        let make_state = |a: u64, b: u64, c: u64| -> EvalState {
            let mut st = EvalState::new(rf);
            st.mem.unmapped_zero = true;
            st.step_limit = 1_000_000;
            for &(va, seg_bytes) in &ro_segs {
                let _ = st.mem.write_bytes(fg_ir::AddrSpace::Ram, va, seg_bytes);
            }
            st.set_reg(rf, sp, EvalVal::defined(Width::W64, u128::from(stack_base)))
                .unwrap();
            if arch.id() == fg_core::ArchId::X86_64 {
                st.set_reg(
                    rf,
                    find_reg(arch, "rdi"),
                    EvalVal::defined(Width::W64, u128::from(a)),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "rsi"),
                    EvalVal::defined(Width::W64, u128::from(b)),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "rdx"),
                    EvalVal::defined(Width::W64, u128::from(c)),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "xmm0"),
                    EvalVal::defined(Width::W128, u128::from((a as f64).to_bits())),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "xmm1"),
                    EvalVal::defined(Width::W128, u128::from((b as f64).to_bits())),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "rbp"),
                    EvalVal::defined(Width::W64, u128::from(stack_base + 0x100)),
                )
                .unwrap();
                st.mem
                    .store(
                        fg_ir::AddrSpace::Ram,
                        stack_base,
                        EvalVal::defined(Width::W64, u128::from(ret_addr)),
                        Endian::Little,
                    )
                    .unwrap();
            } else {
                st.set_reg(
                    rf,
                    find_reg(arch, "x0"),
                    EvalVal::defined(Width::W64, u128::from(a)),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "x1"),
                    EvalVal::defined(Width::W64, u128::from(b)),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "x2"),
                    EvalVal::defined(Width::W64, u128::from(c)),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "v0"),
                    EvalVal::defined(Width::W128, u128::from((a as f64).to_bits())),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "v1"),
                    EvalVal::defined(Width::W128, u128::from((b as f64).to_bits())),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "x29"),
                    EvalVal::defined(Width::W64, u128::from(stack_base + 0x100)),
                )
                .unwrap();
                st.set_reg(
                    rf,
                    find_reg(arch, "x30"),
                    EvalVal::defined(Width::W64, u128::from(ret_addr)),
                )
                .unwrap();
            }
            st
        };

        let inputs: &[(u64, u64, u64)] = &[
            (0, 0, 0),
            (1, 5, 1),
            (7, 3, 0),
            (10, 4, 1),
            (15, 19, 0),
            (3, 9, 1),
            (6, 2, 0),
            (255, 25, 1),
        ];

        for &fname in equiv_funcs {
            let &va = sym_map
                .get(fname)
                .unwrap_or_else(|| panic!("{label}: symbol {fname} not found"));
            let func = recovered
                .functions
                .get(&va)
                .unwrap_or_else(|| panic!("{label}: function {fname}@{va} not recovered"));
            let (raw_lir, _) =
                lift_function(&bin, bytes, arch, mode, va, func, &LiftOptions::raw());
            let mut ssa_ir =
                lift_function(&bin, bytes, arch, mode, va, func, &LiftOptions::default())
                    .0
                    .into_ir();
            let mut log = ExplainLog::disabled();
            construct_ssa(&mut ssa_ir, rf, &ssa_opts, &mut log);
            verify_ssa(&ssa_ir).unwrap();

            for &(a, b, c) in inputs {
                let mut s_raw = make_state(a, b, c);
                let mut s_ssa = make_state(a, b, c);
                let stop_raw = eval_function(raw_lir.as_ir(), rf, &mut s_raw).unwrap_or_else(|e| {
                    panic!("{label} {fname} raw eval failed on ({a},{b},{c}): {e}")
                });
                let stop_ssa = eval_function(&ssa_ir, rf, &mut s_ssa).unwrap_or_else(|e| {
                    panic!("{label} {fname} ssa eval failed on ({a},{b},{c}): {e}")
                });
                assert_eq!(stop_raw, EvalStop::Ret, "{label} {fname} raw stop");
                assert_eq!(stop_ssa, EvalStop::Ret, "{label} {fname} ssa stop");
                for info in rf.regs {
                    let r_raw = s_raw.get_reg(rf, info.reg).unwrap();
                    let r_ssa = s_ssa.get_reg(rf, info.reg).unwrap();
                    assert_eq!(
                        r_raw, r_ssa,
                        "{label} {fname} reg {} mismatch on ({a},{b},{c}): raw={r_raw:?} ssa={r_ssa:?}",
                        info.name
                    );
                }
                assert_eq!(
                    s_raw.mem.dump_bytes(),
                    s_ssa.mem.dump_bytes(),
                    "{label} {fname} memory mismatch on ({a},{b},{c})"
                );
            }
        }
    }

    println!(
        "ssa_target[{label}]: verified={verified} phis={total_phis} scc_removed={total_scc_removed}"
    );
}

#[test]
fn synthetic_ssa_self_loop_irreducible_and_barriers() {
    let rf = X86_64.registers();
    let rax = find_reg(&X86_64, "rax");
    let rbx = find_reg(&X86_64, "rbx");
    let rcx = find_reg(&X86_64, "rcx");

    // 1. Self-looping entry lifted from raw x86-64 bytes (`dec eax; jnz entry; ret`).
    let code: &[u8] = &[0xFF, 0xC8, 0x75, 0xFC, 0xC3];
    let mut blocks = BTreeMap::new();
    blocks.insert(
        Va(0x1000),
        cfg::Block {
            end: Va(0x1004),
            last: Va(0x1002),
            insns: 2,
            succs: vec![
                (Va(0x1000), EdgeKind::CondTaken),
                (Va(0x1004), EdgeKind::CondNotTaken),
            ],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    blocks.insert(
        Va(0x1004),
        cfg::Block {
            end: Va(0x1005),
            last: Va(0x1004),
            insns: 1,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    let func = cfg::Function {
        blocks,
        calls: vec![],
        addr_refs: vec![],
        through_slots: BTreeMap::new(),
    };
    let (raw_lir, _) = lift_function_with_reader(
        &X86_64,
        Mode::X86_64,
        Va(0x1000),
        &func,
        &LiftOptions::raw(),
        |va| {
            let off = va.0.checked_sub(0x1000)? as usize;
            code.get(off..)
        },
    );
    assert!(
        raw_lir.as_ir().blocks[0].preds.is_empty(),
        "pre-header bb0 must have no predecessors"
    );
    let mut ssa_ir = raw_lir.clone().into_ir();
    let mut log = ExplainLog::enabled();
    let stats = construct_ssa(&mut ssa_ir, rf, &SsaOptions::default(), &mut log);
    verify_ssa(&ssa_ir).expect("self-loop entry SSA verifies");
    assert!(stats.phis_inserted >= 1);

    for n in [1u64, 3, 7] {
        let mut s_raw = EvalState::new(rf);
        let mut s_ssa = EvalState::new(rf);
        s_raw.mem.unmapped_zero = true;
        s_ssa.mem.unmapped_zero = true;
        s_raw
            .set_reg(rf, rax, EvalVal::defined(Width::W64, u128::from(n)))
            .unwrap();
        s_ssa
            .set_reg(rf, rax, EvalVal::defined(Width::W64, u128::from(n)))
            .unwrap();
        assert_eq!(
            eval_function(raw_lir.as_ir(), rf, &mut s_raw).unwrap(),
            EvalStop::Ret
        );
        assert_eq!(
            eval_function(&ssa_ir, rf, &mut s_ssa).unwrap(),
            EvalStop::Ret
        );
        assert_eq!(s_raw.get_reg(rf, rax), s_ssa.get_reg(rf, rax));
    }

    // 2. Irreducible two-entry loop: verify Braun §3.2 Tarjan SCC collapses redundant phi cycle.
    let mut irr = LirFunction::new(Va(0x2000), Width::W64, Endian::Little).into_ir();
    let pass = irr.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x2000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = irr.push_block(Some(Va(0x2000)), vec![]);
    let bb1 = irr.push_block(Some(Va(0x2010)), vec![bb0, BlockId(2)]);
    let bb2 = irr.push_block(Some(Va(0x2020)), vec![bb0, bb1]);
    let bb3 = irr.push_block(Some(Va(0x2030)), vec![bb1, bb2]);

    let c0 = irr.arena.push(Op::Const(42), Width::W64, orig);
    let wr0 = irr.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: c0,
        },
        Width::VOID,
        orig,
    );
    let p_cond = irr
        .arena
        .push(Op::Read(Storage::Reg(rcx)), Width::W64, orig);
    let zero = irr.arena.push(Op::Const(0), Width::W64, orig);
    let cond0 = irr.arena.push(Op::Ne(p_cond, zero), Width::W1, orig);
    let br0 = irr.arena.push_branch(fg_ir::BranchData {
        cond: cond0,
        taken: JumpTarget::Block(bb1),
        fallthrough: JumpTarget::Block(bb2),
    });
    let br0_i = irr.arena.push(Op::Branch(br0), Width::VOID, orig);
    irr.blocks[bb0.0 as usize]
        .insts
        .extend([c0, wr0, p_cond, zero, cond0, br0_i]);

    // Neither bb1 nor bb2 modifies rax — phis in bb1/bb2 form a redundant cycle around 42.
    let cond1 = irr.arena.push(Op::Const(1), Width::W1, orig);
    let br1 = irr.arena.push_branch(fg_ir::BranchData {
        cond: cond1,
        taken: JumpTarget::Block(bb2),
        fallthrough: JumpTarget::Block(bb3),
    });
    let br1_i = irr.arena.push(Op::Branch(br1), Width::VOID, orig);
    irr.blocks[bb1.0 as usize].insts.extend([cond1, br1_i]);

    let cond2 = irr.arena.push(Op::Const(0), Width::W1, orig);
    let br2 = irr.arena.push_branch(fg_ir::BranchData {
        cond: cond2,
        taken: JumpTarget::Block(bb1),
        fallthrough: JumpTarget::Block(bb3),
    });
    let br2_i = irr.arena.push(Op::Branch(br2), Width::VOID, orig);
    irr.blocks[bb2.0 as usize].insts.extend([cond2, br2_i]);

    let rr = irr
        .arena
        .push(Op::Read(Storage::Reg(rax)), Width::W64, orig);
    let wr_out = irr.arena.push(
        Op::Write {
            dst: Storage::Reg(rbx),
            val: rr,
        },
        Width::VOID,
        orig,
    );
    let ret = irr.arena.push(Op::Ret, Width::VOID, orig);
    irr.blocks[bb3.0 as usize].insts.extend([rr, wr_out, ret]);

    let mut irr_log = ExplainLog::enabled();
    let irr_stats = construct_ssa(&mut irr, rf, &SsaOptions::default(), &mut irr_log);
    verify_ssa(&irr).expect("irreducible CFG SSA verifies");
    assert!(
        irr_stats.scc_phis_removed >= 2,
        "expected SCC cleanup to remove cycle, got {irr_stats:?}"
    );
    let remaining_phis = irr
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter())
        .filter(|&&v| matches!(irr.arena.inst(v).map(|i| i.op), Some(Op::Phi(_))))
        .count();
    assert_eq!(
        remaining_phis, 0,
        "all redundant cycle phis should be eliminated"
    );

    // 3. Conservative Call barrier prevents propagating `1` across a call.
    let mut call_ir = LirFunction::new(Va(0x3000), Width::W64, Endian::Little).into_ir();
    let cp = call_ir.arena.intern_pass(PassId::LIFT);
    let co = Origin {
        insns: VaSpan::One(Va(0x3000)),
        pass: cp,
        rewrite_of: None,
    };
    let cb0 = call_ir.push_block(Some(Va(0x3000)), vec![]);
    let one = call_ir.arena.push(Op::Const(1), Width::W64, co);
    let w1 = call_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: one,
        },
        Width::VOID,
        co,
    );
    let cid = call_ir.arena.push_call(fg_ir::CallData {
        target: fg_ir::CallTarget::Direct(Va(0x4000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: None,
    });
    let call_i = call_ir.arena.push(Op::Call(cid), Width::VOID, co);
    let r_after = call_ir
        .arena
        .push(Op::Read(Storage::Reg(rax)), Width::W64, co);
    let two = call_ir.arena.push(Op::Const(2), Width::W64, co);
    let sum = call_ir.arena.push(Op::Add(r_after, two), Width::W64, co);
    let w2 = call_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: sum,
        },
        Width::VOID,
        co,
    );
    let cret = call_ir.arena.push(Op::Ret, Width::VOID, co);
    call_ir.blocks[cb0.0 as usize]
        .insts
        .extend([one, w1, call_i, r_after, two, sum, w2, cret]);

    let call_opts = SsaOptions {
        call_effect: CallEffect::Conservative,
        exit_live_out: ExitLiveOut::ModifiedRegs,
        compact_arena: true,
    };
    let mut clog = ExplainLog::disabled();
    construct_ssa(&mut call_ir, rf, &call_opts, &mut clog);
    verify_ssa(&call_ir).expect("call barrier SSA verifies");
    // Ensure Add consumes a post-call Read(rax), not Const(1).
    let add_uses_read = call_ir.blocks[0].insts.iter().any(|&vid| {
        if let Some(Op::Add(a, _)) = call_ir.arena.inst(vid).map(|i| i.op) {
            matches!(call_ir.arena.inst(a).map(|i| i.op), Some(Op::Read(Storage::Reg(r))) if r == rax)
        } else {
            false
        }
    });
    assert!(
        add_uses_read,
        "Add must consume post-call Read(rax), not pre-call constant"
    );
}

#[test]
fn synthetic_rep_movsb_div_bad_decode_and_intrinsic_defs_uses() {
    let rf = X86_64.registers();
    // x86-64: `div rcx; rep movsb; ret`
    let code: &[u8] = &[0x48, 0xF7, 0xF1, 0xF3, 0xA4, 0xC3];
    let mut blocks = BTreeMap::new();
    blocks.insert(
        Va(0x1000),
        cfg::Block {
            end: Va(0x1006),
            last: Va(0x1005),
            insns: 3,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    let func = cfg::Function {
        blocks,
        calls: vec![],
        addr_refs: vec![],
        through_slots: BTreeMap::new(),
    };
    let (lir, stats) = lift_function_with_reader(
        &X86_64,
        Mode::X86_64,
        Va(0x1000),
        &func,
        &LiftOptions::default(),
        |va| {
            let off = va.0.checked_sub(0x1000)? as usize;
            code.get(off..)
        },
    );
    assert!(
        stats.ir_blocks >= 4,
        "expected flattened micro-blocks, got {}",
        stats.ir_blocks
    );
    let mut ssa_ir = lir.into_ir();
    let mut log = ExplainLog::disabled();
    construct_ssa(&mut ssa_ir, rf, &SsaOptions::default(), &mut log);
    verify_ssa(&ssa_ir).expect("div + rep movsb SSA verifies");

    // bad_decode emits TrapKind::Illegal.
    let mut bad_blocks = BTreeMap::new();
    bad_blocks.insert(
        Va(0x2000),
        cfg::Block {
            end: Va(0x2000),
            last: Va(0x2000),
            insns: 0,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: true,
            no_return_call: false,
        },
    );
    let bad_func = cfg::Function {
        blocks: bad_blocks,
        calls: vec![],
        addr_refs: vec![],
        through_slots: BTreeMap::new(),
    };
    let (bad_lir, _) = lift_function_with_reader(
        &X86_64,
        Mode::X86_64,
        Va(0x2000),
        &bad_func,
        &LiftOptions::default(),
        |_| None,
    );
    assert!(matches!(
        bad_lir
            .as_ir()
            .arena
            .inst(bad_lir.as_ir().blocks[0].insts[0])
            .map(|i| i.op),
        Some(Op::Trap(TrapKind::Illegal))
    ));

    // ARM64 Intrinsic defs/uses barrier test (e.g. MRS x0, ...).
    let arm_rf = ARM64.registers();
    let mut intr_ir = LirFunction::new(Va(0x5000), Width::W64, Endian::Little).into_ir();
    let ip = intr_ir.arena.intern_pass(PassId::LIFT);
    let io = Origin {
        insns: VaSpan::One(Va(0x5000)),
        pass: ip,
        rewrite_of: None,
    };
    let x0 = find_reg(&ARM64, "x0");
    let ib = intr_ir.push_block(Some(Va(0x5000)), vec![]);
    let c10 = intr_ir.arena.push(Op::Const(10), Width::W64, io);
    let w0 = intr_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(x0),
            val: c10,
        },
        Width::VOID,
        io,
    );
    let defs = intr_ir.arena.push_storages(&[Storage::Reg(x0)]);
    let uses = intr_ir.arena.push_storages(&[Storage::Reg(x0)]);
    let iid = intr_ir.arena.push_intrinsic(fg_ir::IntrinsicData {
        name: "test_intr".into(),
        args: fg_ir::ArgRange::EMPTY,
        defs,
        uses,
        reads_mem: false,
        writes_mem: false,
        may_trap: false,
    });
    let intr = intr_ir.arena.push(Op::Intrinsic(iid), Width::VOID, io);
    let r0 = intr_ir
        .arena
        .push(Op::Read(Storage::Reg(x0)), Width::W64, io);
    let w1 = intr_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(x0),
            val: r0,
        },
        Width::VOID,
        io,
    );
    let iret = intr_ir.arena.push(Op::Ret, Width::VOID, io);
    intr_ir.blocks[ib.0 as usize]
        .insts
        .extend([c10, w0, intr, r0, w1, iret]);

    let mut ilog = ExplainLog::disabled();
    construct_ssa(&mut intr_ir, arm_rf, &SsaOptions::default(), &mut ilog);
    verify_ssa(&intr_ir).expect("intrinsic barrier SSA verifies");
    let ret_uses_post_read = intr_ir.blocks[0].insts.iter().any(|&vid| {
        if let Some(Op::Write { dst: Storage::Reg(r), val }) = intr_ir.arena.inst(vid).map(|i| i.op) {
            r == x0 && matches!(intr_ir.arena.inst(val).map(|i| i.op), Some(Op::Read(Storage::Reg(rr))) if rr == x0)
        } else {
            false
        }
    });
    assert!(
        ret_uses_post_read,
        "ret write must consume post-intrinsic Read(x0)"
    );
}

#[test]
fn compiled_binaries_ssa_and_concrete_equivalence() {
    // Keep clippy/unused warnings out if PathBuf is only used implicitly.
    let _ = PathBuf::new();

    let x64_o0 = compile_fixture(
        "gcc",
        "ssa_x64_o0",
        &["-O0", "-fno-stack-protector", "-no-pie"],
    );
    let x64_o2 = compile_fixture(
        "gcc",
        "ssa_x64_o2",
        &["-O2", "-fno-stack-protector", "-no-pie"],
    );
    let aa64_o2 = compile_aarch64_fixture("ssa_aa64_o2");
    let pe64_o2 = compile_fixture(
        "x86_64-w64-mingw32-gcc",
        "ssa_pe64_o2.exe",
        &["-O2", "-fno-stack-protector"],
    );
    let pe32_o2 = compile_fixture(
        "i686-w64-mingw32-gcc",
        "ssa_pe32_o2.exe",
        &["-O2", "-fno-stack-protector"],
    );

    let equiv = &[
        "arith_loop",
        "switch_table",
        "irred_loop",
        "fp_math",
        "bitfield_mix",
    ];
    check_compiled_target("x86_64-O0", &x64_o0, &X86_64, Mode::X86_64, equiv);
    check_compiled_target("x86_64-O2", &x64_o2, &X86_64, Mode::X86_64, equiv);
    check_compiled_target("aarch64-O2", &aa64_o2, &ARM64, Mode::Native, equiv);
    check_compiled_target("pe64-O2", &pe64_o2, &X86_64, Mode::X86_64, &[]);
    check_compiled_target("pe32-O2", &pe32_o2, &X86_32, Mode::X86_32, &[]);
}

#[test]
fn synthetic_switch_rewrite_and_abi_policy_hooks() {
    let rf = X86_64.registers();
    let rax = find_reg(&X86_64, "rax");
    let rbx = find_reg(&X86_64, "rbx");
    let r11 = find_reg(&X86_64, "r11");

    // 1. x86-64 `jmp rax` with resolved EdgeKind::Indirect switch targets:
    //    0x1000: ff e0           jmp rax
    //    0x1010: b8 11 00 00 00  mov eax, 0x11
    //    0x1015: c3              ret
    //    0x1020: b8 22 00 00 00  mov eax, 0x22
    //    0x1025: c3              ret
    let b0: &[u8] = &[0xFF, 0xE0];
    let b1: &[u8] = &[0xB8, 0x11, 0x00, 0x00, 0x00, 0xC3];
    let b2: &[u8] = &[0xB8, 0x22, 0x00, 0x00, 0x00, 0xC3];
    let mut blocks = BTreeMap::new();
    blocks.insert(
        Va(0x1000),
        cfg::Block {
            end: Va(0x1002),
            last: Va(0x1000),
            insns: 1,
            succs: vec![
                (Va(0x1010), EdgeKind::Indirect),
                (Va(0x1020), EdgeKind::Indirect),
            ],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    blocks.insert(
        Va(0x1010),
        cfg::Block {
            end: Va(0x1016),
            last: Va(0x1015),
            insns: 2,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    blocks.insert(
        Va(0x1020),
        cfg::Block {
            end: Va(0x1026),
            last: Va(0x1025),
            insns: 2,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    let func = cfg::Function {
        blocks,
        calls: vec![],
        addr_refs: vec![],
        through_slots: BTreeMap::new(),
    };
    let (lir, _) = lift_function_with_reader(
        &X86_64,
        Mode::X86_64,
        Va(0x1000),
        &func,
        &LiftOptions::default(),
        |va| match va.0 {
            0x1000 => Some(b0),
            0x1010 => Some(b1),
            0x1020 => Some(b2),
            _ => None,
        },
    );
    let has_switch = lir.as_ir().blocks.iter().any(|blk| {
        blk.insts
            .last()
            .and_then(|&id| lir.as_ir().arena.inst(id))
            .is_some_and(|i| matches!(i.op, Op::Switch(_)))
    });
    assert!(
        has_switch,
        "lift_function must rewrite resolved jmp rax to Op::Switch"
    );

    let mut sw_ssa = lir.into_ir();
    let mut sw_log = ExplainLog::disabled();
    construct_ssa(&mut sw_ssa, rf, &SsaOptions::default(), &mut sw_log);
    verify_ssa(&sw_ssa).expect("switch SSA verifies");

    for (target, expected) in [(0x1010u64, 0x11u64), (0x1020, 0x22)] {
        let mut st = EvalState::new(rf);
        st.mem.unmapped_zero = true;
        st.set_reg(rf, rax, EvalVal::defined(Width::W64, u128::from(target)))
            .unwrap();
        assert_eq!(eval_function(&sw_ssa, rf, &mut st).unwrap(), EvalStop::Ret);
        assert_eq!(st.get_reg(rf, rax).unwrap().as_u64(), Some(expected));
    }

    // 2. CallEffect::Abi + ExitLiveOut::Abi using sysv-amd64 (`X86_64_CONVS[0]`):
    //    - rbx (callee-saved) propagates across Call without post-call Read(rbx)
    //    - rax (caller-saved) is clobbered across Call (Add consumes Read(rax))
    //    - r11 (scratch, non-arg) is not written before Ret (or Call), while rax IS written before Ret
    let conv = &X86_64_CONVS[0];
    assert_eq!(conv.name, "sysv-amd64");
    let mut abi_ir = LirFunction::new(Va(0x6000), Width::W64, Endian::Little).into_ir();
    let pass = abi_ir.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x6000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = abi_ir.push_block(Some(Va(0x6000)), vec![]);
    let c7 = abi_ir.arena.push(Op::Const(7), Width::W64, orig);
    let c9 = abi_ir.arena.push(Op::Const(9), Width::W64, orig);
    let c11 = abi_ir.arena.push(Op::Const(11), Width::W64, orig);
    let wr_rbx = abi_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rbx),
            val: c7,
        },
        Width::VOID,
        orig,
    );
    let wr_rax = abi_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: c9,
        },
        Width::VOID,
        orig,
    );
    let wr_r11 = abi_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(r11),
            val: c11,
        },
        Width::VOID,
        orig,
    );
    let cid = abi_ir.arena.push_call(fg_ir::CallData {
        target: fg_ir::CallTarget::Direct(Va(0x7000)),
        args: fg_ir::ArgRange::EMPTY,
        arg_storages: fg_ir::StorageRange::EMPTY,
        rets: fg_ir::ArgRange::EMPTY,
        ret_storages: fg_ir::StorageRange::EMPTY,
        sp_val: None,
        conv: Some(conv.name),
    });
    let call_i = abi_ir.arena.push(Op::Call(cid), Width::VOID, orig);
    let rd_rax = abi_ir
        .arena
        .push(Op::Read(Storage::Reg(rax)), Width::W64, orig);
    let rd_rbx = abi_ir
        .arena
        .push(Op::Read(Storage::Reg(rbx)), Width::W64, orig);
    let sum = abi_ir.arena.push(Op::Add(rd_rax, rd_rbx), Width::W64, orig);
    let wr_ret_rax = abi_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: sum,
        },
        Width::VOID,
        orig,
    );
    let ret = abi_ir.arena.push(Op::Ret, Width::VOID, orig);
    abi_ir.blocks[bb0.0 as usize].insts.extend([
        c7, c9, c11, wr_rbx, wr_rax, wr_r11, call_i, rd_rax, rd_rbx, sum, wr_ret_rax, ret,
    ]);

    let abi_opts = SsaOptions {
        call_effect: CallEffect::Abi(conv),
        exit_live_out: ExitLiveOut::Abi(conv),
        compact_arena: true,
    };
    let mut alog = ExplainLog::disabled();
    construct_ssa(&mut abi_ir, rf, &abi_opts, &mut alog);
    verify_ssa(&abi_ir).expect("ABI-policy SSA verifies");

    let has_post_call_read_rbx = abi_ir.blocks[0].insts.iter().any(|&vid| {
        matches!(abi_ir.arena.inst(vid).map(|i| i.op), Some(Op::Read(Storage::Reg(r))) if r == rbx)
    });
    assert!(
        !has_post_call_read_rbx,
        "callee-saved rbx must propagate across sysv-amd64 call without Read(rbx)"
    );

    let add_uses_post_call_rax_and_const7 = abi_ir.blocks[0].insts.iter().any(|&vid| {
        if let Some(Op::Add(a, b)) = abi_ir.arena.inst(vid).map(|i| i.op) {
            matches!(abi_ir.arena.inst(a).map(|i| i.op), Some(Op::Read(Storage::Reg(r))) if r == rax)
                && matches!(abi_ir.arena.inst(b).map(|i| i.op), Some(Op::Const(7)))
        } else {
            false
        }
    });
    assert!(
        add_uses_post_call_rax_and_const7,
        "post-call Add must read clobbered rax and propagated Const(7) for rbx"
    );

    let writes_r11 = abi_ir.blocks[0].insts.iter().any(|&vid| {
        matches!(abi_ir.arena.inst(vid).map(|i| i.op), Some(Op::Write { dst: Storage::Reg(r), .. }) if r == r11)
    });
    let writes_rax_before_ret = abi_ir.blocks[0]
        .insts
        .iter()
        .rev()
        .skip(1)
        .take_while(|&&vid| matches!(abi_ir.arena.inst(vid).map(|i| i.op), Some(Op::Write { .. })))
        .any(|&vid| {
            matches!(abi_ir.arena.inst(vid).map(|i| i.op), Some(Op::Write { dst: Storage::Reg(r), .. }) if r == rax)
        });
    assert!(
        !writes_r11,
        "scratch r11 must not be written under CallEffect::Abi/ExitLiveOut::Abi"
    );
    assert!(
        writes_rax_before_ret,
        "return reg rax must be written before Ret under ExitLiveOut::Abi"
    );
}

#[test]
fn high_priority_audit_regressions() {
    let rf = X86_64.registers();
    let rax = find_reg(&X86_64, "rax");
    let rdi = find_reg(&X86_64, "rdi");

    // 1. Deep linear CFG chain (20,000 blocks): must not overflow the stack in Braun SSA.
    const CHAIN_LEN: usize = 20_000;
    let mut deep = LirFunction::new(Va(0x10000), Width::W64, Endian::Little).into_ir();
    let pass = deep.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0x10000)),
        pass,
        rewrite_of: None,
    };
    let mut bbs = Vec::with_capacity(CHAIN_LEN);
    for i in 0..CHAIN_LEN {
        let preds = if i == 0 {
            vec![]
        } else {
            vec![BlockId((i - 1) as u32)]
        };
        bbs.push(deep.push_block(Some(Va(0x10000 + (i as u64) * 4)), preds));
    }
    let init_val = deep.arena.push(Op::Const(0x1234), Width::W64, orig);
    let init_wr = deep.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: init_val,
        },
        Width::VOID,
        orig,
    );
    let j0 = deep
        .arena
        .push(Op::Jump(JumpTarget::Block(bbs[1])), Width::VOID, orig);
    deep.blocks[0].insts.extend([init_val, init_wr, j0]);
    for i in 1..(CHAIN_LEN - 1) {
        let j = deep
            .arena
            .push(Op::Jump(JumpTarget::Block(bbs[i + 1])), Width::VOID, orig);
        deep.blocks[i].insts.push(j);
    }
    let rd = deep
        .arena
        .push(Op::Read(Storage::Reg(rax)), Width::W64, orig);
    let one = deep.arena.push(Op::Const(1), Width::W64, orig);
    let inc = deep.arena.push(Op::Add(rd, one), Width::W64, orig);
    let out_wr = deep.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: inc,
        },
        Width::VOID,
        orig,
    );
    let ret = deep.arena.push(Op::Ret, Width::VOID, orig);
    deep.blocks[CHAIN_LEN - 1]
        .insts
        .extend([rd, one, inc, out_wr, ret]);

    let mut dlog = ExplainLog::disabled();
    construct_ssa(&mut deep, rf, &SsaOptions::default(), &mut dlog);
    verify_ssa(&deep).expect("20,000-block deep chain SSA verifies");
    let mut dst = EvalState::new(rf);
    dst.step_limit = 100_000;
    assert_eq!(eval_function(&deep, rf, &mut dst).unwrap(), EvalStop::Ret);
    assert_eq!(dst.get_reg(rf, rax).unwrap().as_u64(), Some(0x1235));

    // 2. Conditional tail call preserves modified registers only on the taken arm:
    //    0x1000: b8 33 00 00 00     mov eax, 0x33
    //    0x1005: 85 ff              test edi, edi
    //    0x1007: 0f 85 f3 7f 00 00  jnz 0x9000   (external tail call)
    //    0x100d: b8 44 00 00 00     mov eax, 0x44
    //    0x1012: c3                 ret
    let tc_b0: &[u8] = &[
        0xB8, 0x33, 0x00, 0x00, 0x00, 0x85, 0xFF, 0x0F, 0x85, 0xF3, 0x7F, 0x00, 0x00,
    ];
    let tc_b1: &[u8] = &[0xB8, 0x44, 0x00, 0x00, 0x00, 0xC3];
    let mut tc_blocks = BTreeMap::new();
    tc_blocks.insert(
        Va(0x1000),
        cfg::Block {
            end: Va(0x100D),
            last: Va(0x1007),
            insns: 3,
            succs: vec![
                (Va(0x9000), EdgeKind::TailCall),
                (Va(0x100D), EdgeKind::CondNotTaken),
            ],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    tc_blocks.insert(
        Va(0x100D),
        cfg::Block {
            end: Va(0x1013),
            last: Va(0x1012),
            insns: 2,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    let tc_func = cfg::Function {
        blocks: tc_blocks,
        calls: vec![],
        addr_refs: vec![],
        through_slots: BTreeMap::new(),
    };
    let (tc_lir, _) = lift_function_with_reader(
        &X86_64,
        Mode::X86_64,
        Va(0x1000),
        &tc_func,
        &LiftOptions::default(),
        |va| match va.0 {
            0x1000 => Some(tc_b0),
            0x100D => Some(tc_b1),
            _ => None,
        },
    );
    let mut tc_ssa = tc_lir.into_ir();
    let mut tlog = ExplainLog::disabled();
    construct_ssa(&mut tc_ssa, rf, &SsaOptions::default(), &mut tlog);
    verify_ssa(&tc_ssa).expect("conditional tail call SSA verifies");

    let mut st_taken = EvalState::new(rf);
    st_taken.mem.unmapped_zero = true;
    st_taken
        .set_reg(rf, rdi, EvalVal::defined(Width::W64, 1))
        .unwrap();
    assert_eq!(
        eval_function(&tc_ssa, rf, &mut st_taken).unwrap(),
        EvalStop::JumpVa(Va(0x9000))
    );
    assert_eq!(st_taken.get_reg(rf, rax).unwrap().as_u64(), Some(0x33));

    let mut st_fall = EvalState::new(rf);
    st_fall.mem.unmapped_zero = true;
    st_fall
        .set_reg(rf, rdi, EvalVal::defined(Width::W64, 0))
        .unwrap();
    assert_eq!(
        eval_function(&tc_ssa, rf, &mut st_fall).unwrap(),
        EvalStop::Ret
    );
    assert_eq!(st_fall.get_reg(rf, rax).unwrap().as_u64(), Some(0x44));

    // 3. ExecImage reuse produces identical IR to lift_function.
    let bytes = compile_fixture(
        "gcc",
        "ssa_exec_image",
        &["-O2", "-fno-stack-protector", "-no-pie"],
    );
    let bin = fg_loader::load(&bytes, &LoadOptions::default()).unwrap();
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).unwrap();
    let recovered = cfg::recover(&bin, &bytes, &X86_64, Mode::X86_64, &mut store).unwrap();
    let image = ExecImage::new(&bin, &bytes);
    let (&entry, func) = recovered.functions.iter().next().unwrap();
    let (a, sa) = lift_function(
        &bin,
        &bytes,
        &X86_64,
        Mode::X86_64,
        entry,
        func,
        &LiftOptions::default(),
    );
    let (b, sb) = lift_function_in_image(
        &image,
        &X86_64,
        Mode::X86_64,
        entry,
        func,
        &LiftOptions::default(),
    );
    assert_eq!(a, b);
    assert_eq!(sa, sb);

    // 4. Non-terminating fallback conditional branch preserves both CondTaken/CondNotTaken edges.
    let mut fb_blocks = BTreeMap::new();
    fb_blocks.insert(
        Va(0x2000),
        cfg::Block {
            end: Va(0x2004),
            last: Va(0x2000),
            insns: 1,
            succs: vec![
                (Va(0x2010), EdgeKind::CondTaken),
                (Va(0x2004), EdgeKind::CondNotTaken),
            ],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    fb_blocks.insert(
        Va(0x2004),
        cfg::Block {
            end: Va(0x2005),
            last: Va(0x2004),
            insns: 1,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    fb_blocks.insert(
        Va(0x2010),
        cfg::Block {
            end: Va(0x2011),
            last: Va(0x2010),
            insns: 1,
            succs: vec![],
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        },
    );
    let fb_func = cfg::Function {
        blocks: fb_blocks,
        calls: vec![],
        addr_refs: vec![],
        through_slots: BTreeMap::new(),
    };
    let ret_bytes: &[u8] = &[0xC3];
    let nop_bytes: &[u8] = &[0x90];
    let (fb_lir, _) = lift_function_with_reader(
        &X86_64,
        Mode::X86_64,
        Va(0x2000),
        &fb_func,
        &LiftOptions::default(),
        |va| match va.0 {
            0x2000 => Some(nop_bytes),
            0x2004 | 0x2010 => Some(ret_bytes),
            _ => None,
        },
    );
    let has_branch = fb_lir.as_ir().blocks[0]
        .insts
        .last()
        .and_then(|&id| fb_lir.as_ir().arena.inst(id))
        .is_some_and(|i| matches!(i.op, Op::Branch(_)));
    assert!(
        has_branch,
        "non-terminating block with CondTaken+CondNotTaken must emit Op::Branch"
    );
    let mut fb_ssa = fb_lir.into_ir();
    let mut flog = ExplainLog::disabled();
    construct_ssa(&mut fb_ssa, rf, &SsaOptions::default(), &mut flog);
    verify_ssa(&fb_ssa).expect("fallback conditional branch SSA verifies");
}

#[test]
fn barrier_restore_to_entry_param_keeps_writes() {
    let rf = X86_64.registers();
    let rdi = find_reg(&X86_64, "rdi");
    let r12 = find_reg(&X86_64, "r12");
    let conv = &X86_64_CONVS[0];

    let is_param_rdi = |ir: &fg_ir::IrFunction, vid: fg_ir::ValId| -> bool {
        matches!(
            ir.arena.inst(vid).map(|i| i.op),
            Some(Op::Param {
                storage: Some(Storage::Reg(r)),
                ..
            }) if r == rdi
        )
    };

    let cluster_writes_matching = |ir: &fg_ir::IrFunction,
                                   barrier_pos: usize,
                                   dst_reg: Reg,
                                   pred: &dyn Fn(&fg_ir::IrFunction, fg_ir::ValId) -> bool|
     -> bool {
        let insts = &ir.blocks[0].insts;
        let mut p = barrier_pos;
        while p > 0 {
            p -= 1;
            let vid = insts[p];
            match ir.arena.inst(vid).map(|i| i.op) {
                Some(Op::Write {
                    dst: Storage::Reg(r),
                    val,
                }) => {
                    if r == dst_reg && pred(ir, val) {
                        return true;
                    }
                }
                _ => break,
            }
        }
        false
    };

    let is_post_call_read_r12 = |ir: &fg_ir::IrFunction, vid: fg_ir::ValId| -> bool {
        matches!(
            ir.arena.inst(vid).map(|i| i.op),
            Some(Op::Read(Storage::Reg(r))) if r == r12
        )
    };

    // (a) Call barrier restore: r12 = rdi; rdi = 1; call 0x7000; rdi = r12; call 0x8000; rdi = r12; ret
    let build_call_restore = || {
        let mut ir = LirFunction::new(Va(0x9000), Width::W64, Endian::Little).into_ir();
        let pass = ir.arena.intern_pass(PassId::LIFT);
        let orig = Origin {
            insns: VaSpan::One(Va(0x9000)),
            pass,
            rewrite_of: None,
        };
        let bb0 = ir.push_block(Some(Va(0x9000)), vec![]);
        let rd_rdi = ir.arena.push(Op::Read(Storage::Reg(rdi)), Width::W64, orig);
        let wr_r12 = ir.arena.push(
            Op::Write {
                dst: Storage::Reg(r12),
                val: rd_rdi,
            },
            Width::VOID,
            orig,
        );
        let c1 = ir.arena.push(Op::Const(1), Width::W64, orig);
        let wr_rdi_1 = ir.arena.push(
            Op::Write {
                dst: Storage::Reg(rdi),
                val: c1,
            },
            Width::VOID,
            orig,
        );
        let cid1 = ir.arena.push_call(fg_ir::CallData {
            target: fg_ir::CallTarget::Direct(Va(0x7000)),
            args: fg_ir::ArgRange::EMPTY,
            arg_storages: fg_ir::StorageRange::EMPTY,
            rets: fg_ir::ArgRange::EMPTY,
            ret_storages: fg_ir::StorageRange::EMPTY,
            sp_val: None,
            conv: Some(conv.name),
        });
        let call1 = ir.arena.push(Op::Call(cid1), Width::VOID, orig);
        let rd_r12_a = ir.arena.push(Op::Read(Storage::Reg(r12)), Width::W64, orig);
        let wr_rdi_a = ir.arena.push(
            Op::Write {
                dst: Storage::Reg(rdi),
                val: rd_r12_a,
            },
            Width::VOID,
            orig,
        );
        let cid2 = ir.arena.push_call(fg_ir::CallData {
            target: fg_ir::CallTarget::Direct(Va(0x8000)),
            args: fg_ir::ArgRange::EMPTY,
            arg_storages: fg_ir::StorageRange::EMPTY,
            rets: fg_ir::ArgRange::EMPTY,
            ret_storages: fg_ir::StorageRange::EMPTY,
            sp_val: None,
            conv: Some(conv.name),
        });
        let call2 = ir.arena.push(Op::Call(cid2), Width::VOID, orig);
        let rd_r12_b = ir.arena.push(Op::Read(Storage::Reg(r12)), Width::W64, orig);
        let wr_rdi_b = ir.arena.push(
            Op::Write {
                dst: Storage::Reg(rdi),
                val: rd_r12_b,
            },
            Width::VOID,
            orig,
        );
        let ret = ir.arena.push(Op::Ret, Width::VOID, orig);
        ir.blocks[bb0.0 as usize].insts.extend([
            rd_rdi, wr_r12, c1, wr_rdi_1, call1, rd_r12_a, wr_rdi_a, call2, rd_r12_b, wr_rdi_b, ret,
        ]);
        ir
    };

    // Under Abi, callee-saved r12 preserves Param(rdi) across call 0x7000, so call 0x8000 must
    // receive Write(rdi, Param(rdi)). Under Conservative, call 0x7000 clobbers all regs (including
    // r12), so call 0x7000 must receive Write(r12, Param(rdi)), and call 0x8000 + ret must receive
    // Write(rdi, Read(r12)).
    for (label, opts, is_conservative) in [
        (
            "abi",
            SsaOptions {
                call_effect: CallEffect::Abi(conv),
                exit_live_out: ExitLiveOut::Abi(conv),
                compact_arena: true,
            },
            false,
        ),
        (
            "conservative",
            SsaOptions {
                call_effect: CallEffect::Conservative,
                exit_live_out: ExitLiveOut::ModifiedRegs,
                compact_arena: true,
            },
            true,
        ),
    ] {
        let mut ir = build_call_restore();
        let mut log = ExplainLog::disabled();
        construct_ssa(&mut ir, rf, &opts, &mut log);
        verify_ssa(&ir).unwrap_or_else(|e| panic!("{label}: verify_ssa failed: {e:?}"));

        assert!(
            ir.blocks[0].insts.iter().any(|&v| is_param_rdi(&ir, v)),
            "{label}: Param(rdi) must survive dead-value sweep"
        );
        let call1_pos = ir.blocks[0]
            .insts
            .iter()
            .position(|&v| {
                matches!(
                    ir.arena.inst(v).map(|i| i.op),
                    Some(Op::Call(id))
                        if matches!(
                            ir.arena.call(id).map(|c| c.target),
                            Some(fg_ir::CallTarget::Direct(Va(0x7000)))
                        )
                )
            })
            .expect("first call 0x7000 present");
        let call2_pos = ir.blocks[0]
            .insts
            .iter()
            .position(|&v| {
                matches!(
                    ir.arena.inst(v).map(|i| i.op),
                    Some(Op::Call(id))
                        if matches!(
                            ir.arena.call(id).map(|c| c.target),
                            Some(fg_ir::CallTarget::Direct(Va(0x8000)))
                        )
                )
            })
            .expect("second call 0x8000 present");
        if is_conservative {
            assert!(
                cluster_writes_matching(&ir, call1_pos, r12, &is_param_rdi),
                "{label}: Write(r12, Param(rdi)) must be emitted before call 0x7000"
            );
            assert!(
                cluster_writes_matching(&ir, call2_pos, rdi, &is_post_call_read_r12),
                "{label}: Write(rdi, Read(r12)) must be emitted before call 0x8000"
            );
            let ret_pos = ir.blocks[0]
                .insts
                .iter()
                .position(|&v| matches!(ir.arena.inst(v).map(|i| i.op), Some(Op::Ret)))
                .expect("ret present");
            assert!(
                cluster_writes_matching(&ir, ret_pos, rdi, &is_post_call_read_r12),
                "{label}: Write(rdi, Read(r12)) must be emitted before ret"
            );
        } else {
            assert!(
                cluster_writes_matching(&ir, call2_pos, rdi, &is_param_rdi),
                "{label}: Write(rdi, Param(rdi)) must be emitted before call 0x8000"
            );
        }
    }

    // (b) Intrinsic barrier restore: r12 = rdi; rdi = 1; intrinsic(uses=[rdi], defs=[rdi]); rdi = r12; ret
    let mut intr_ir = LirFunction::new(Va(0xA000), Width::W64, Endian::Little).into_ir();
    let pass = intr_ir.arena.intern_pass(PassId::LIFT);
    let orig = Origin {
        insns: VaSpan::One(Va(0xA000)),
        pass,
        rewrite_of: None,
    };
    let bb0 = intr_ir.push_block(Some(Va(0xA000)), vec![]);
    let rd_rdi = intr_ir
        .arena
        .push(Op::Read(Storage::Reg(rdi)), Width::W64, orig);
    let wr_r12 = intr_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(r12),
            val: rd_rdi,
        },
        Width::VOID,
        orig,
    );
    let c1 = intr_ir.arena.push(Op::Const(1), Width::W64, orig);
    let wr_rdi_1 = intr_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rdi),
            val: c1,
        },
        Width::VOID,
        orig,
    );
    let uses = intr_ir.arena.push_storages(&[Storage::Reg(rdi)]);
    let defs = intr_ir.arena.push_storages(&[Storage::Reg(rdi)]);
    let iid = intr_ir.arena.push_intrinsic(fg_ir::IntrinsicData {
        name: "restore_intr".into(),
        args: fg_ir::ArgRange::EMPTY,
        defs,
        uses,
        reads_mem: false,
        writes_mem: false,
        may_trap: false,
    });
    let intr = intr_ir.arena.push(Op::Intrinsic(iid), Width::VOID, orig);
    let rd_r12 = intr_ir
        .arena
        .push(Op::Read(Storage::Reg(r12)), Width::W64, orig);
    let wr_rdi_2 = intr_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(rdi),
            val: rd_r12,
        },
        Width::VOID,
        orig,
    );
    let ret = intr_ir.arena.push(Op::Ret, Width::VOID, orig);
    intr_ir.blocks[bb0.0 as usize]
        .insts
        .extend([rd_rdi, wr_r12, c1, wr_rdi_1, intr, rd_r12, wr_rdi_2, ret]);

    let mut ilog = ExplainLog::disabled();
    construct_ssa(&mut intr_ir, rf, &SsaOptions::default(), &mut ilog);
    verify_ssa(&intr_ir).expect("intrinsic restore SSA verifies");
    assert!(
        intr_ir.blocks[0]
            .insts
            .iter()
            .any(|&v| is_param_rdi(&intr_ir, v)),
        "intrinsic: Param(rdi) must survive dead-value sweep"
    );
    let ret_pos = intr_ir.blocks[0]
        .insts
        .iter()
        .position(|&v| matches!(intr_ir.arena.inst(v).map(|i| i.op), Some(Op::Ret)))
        .expect("ret present");
    assert!(
        cluster_writes_matching(&intr_ir, ret_pos, rdi, &is_param_rdi),
        "intrinsic: Write(rdi, Param(rdi)) must be emitted before ret"
    );

    // (c) Intrinsic with Storage::Temp in defs must not create a spurious SSA var
    //     or leave Temp reads/writes after SSA construction.
    let mut tmp_ir = LirFunction::new(Va(0xB000), Width::W64, Endian::Little).into_ir();
    let tpass = tmp_ir.arena.intern_pass(PassId::LIFT);
    let torig = Origin {
        insns: VaSpan::One(Va(0xB000)),
        pass: tpass,
        rewrite_of: None,
    };
    let tbb0 = tmp_ir.push_block(Some(Va(0xB000)), vec![]);
    let tdefs = tmp_ir
        .arena
        .push_storages(&[Storage::Temp(fg_ir::TempId(0)), Storage::Reg(r12)]);
    let tiid = tmp_ir.arena.push_intrinsic(fg_ir::IntrinsicData {
        name: "temp_def_intr".into(),
        args: fg_ir::ArgRange::EMPTY,
        defs: tdefs,
        uses: fg_ir::StorageRange::EMPTY,
        reads_mem: false,
        writes_mem: false,
        may_trap: false,
    });
    let tintr = tmp_ir.arena.push(Op::Intrinsic(tiid), Width::VOID, torig);
    let tr_r12 = tmp_ir
        .arena
        .push(Op::Read(Storage::Reg(r12)), Width::W64, torig);
    let tw_rax = tmp_ir.arena.push(
        Op::Write {
            dst: Storage::Reg(find_reg(&X86_64, "rax")),
            val: tr_r12,
        },
        Width::VOID,
        torig,
    );
    let tret = tmp_ir.arena.push(Op::Ret, Width::VOID, torig);
    tmp_ir.blocks[tbb0.0 as usize]
        .insts
        .extend([tintr, tr_r12, tw_rax, tret]);
    let mut tlog = ExplainLog::disabled();
    construct_ssa(&mut tmp_ir, rf, &SsaOptions::default(), &mut tlog);
    verify_ssa(&tmp_ir).expect("intrinsic with Temp def must verify");

    // (d) Nested irreducible SCC: outer 2-entry loop (bb1 <-> bb2) with an inner
    //     self-coupled phi cluster (bb3 <-> bb4) must converge via the iterative
    //     `process_phi_set` worklist without recursion and pass verify_ssa.
    let mut nsc = LirFunction::new(Va(0xC000), Width::W64, Endian::Little).into_ir();
    let np = nsc.arena.intern_pass(PassId::LIFT);
    let no = Origin {
        insns: VaSpan::One(Va(0xC000)),
        pass: np,
        rewrite_of: None,
    };
    let rax = find_reg(&X86_64, "rax");
    let rbx = find_reg(&X86_64, "rbx");
    let nb0 = nsc.push_block(Some(Va(0xC000)), vec![]);
    let nb1 = nsc.push_block(Some(Va(0xC010)), vec![nb0]);
    let nb2 = nsc.push_block(Some(Va(0xC020)), vec![nb0, nb1]);
    let nb3 = nsc.push_block(Some(Va(0xC030)), vec![nb1]);
    let nb4 = nsc.push_block(Some(Va(0xC040)), vec![nb2, nb3]);
    let nb5 = nsc.push_block(Some(Va(0xC050)), vec![nb3, nb4]);
    nsc.blocks[nb1.0 as usize].preds.push(nb2);
    nsc.blocks[nb3.0 as usize].preds.push(nb4);

    let zero = nsc.arena.push(Op::Const(0), Width::W64, no);
    let one = nsc.arena.push(Op::Const(1), Width::W64, no);
    let r_rdi = nsc.arena.push(Op::Read(Storage::Reg(rdi)), Width::W64, no);
    let w_rax0 = nsc.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: r_rdi,
        },
        Width::VOID,
        no,
    );
    let w_rbx0 = nsc.arena.push(
        Op::Write {
            dst: Storage::Reg(rbx),
            val: one,
        },
        Width::VOID,
        no,
    );
    let c0 = nsc.arena.push(Op::Eq(r_rdi, zero), Width::W1, no);
    let br0 = nsc.arena.push_branch(fg_ir::BranchData {
        cond: c0,
        taken: JumpTarget::Block(nb1),
        fallthrough: JumpTarget::Block(nb2),
    });
    let b0 = nsc.arena.push(Op::Branch(br0), Width::VOID, no);
    nsc.blocks[nb0.0 as usize]
        .insts
        .extend([zero, one, r_rdi, w_rax0, w_rbx0, c0, b0]);

    let c1 = nsc.arena.push(Op::Read(Storage::Reg(rbx)), Width::W64, no);
    let c1_eq = nsc.arena.push(Op::Eq(c1, zero), Width::W1, no);
    let br1 = nsc.arena.push_branch(fg_ir::BranchData {
        cond: c1_eq,
        taken: JumpTarget::Block(nb2),
        fallthrough: JumpTarget::Block(nb3),
    });
    let b1 = nsc.arena.push(Op::Branch(br1), Width::VOID, no);
    nsc.blocks[nb1.0 as usize].insts.extend([c1, c1_eq, b1]);

    let c2 = nsc.arena.push(Op::Read(Storage::Reg(rbx)), Width::W64, no);
    let c2_eq = nsc.arena.push(Op::Eq(c2, zero), Width::W1, no);
    let br2 = nsc.arena.push_branch(fg_ir::BranchData {
        cond: c2_eq,
        taken: JumpTarget::Block(nb1),
        fallthrough: JumpTarget::Block(nb4),
    });
    let b2 = nsc.arena.push(Op::Branch(br2), Width::VOID, no);
    nsc.blocks[nb2.0 as usize].insts.extend([c2, c2_eq, b2]);

    let c3 = nsc.arena.push(Op::Read(Storage::Reg(rbx)), Width::W64, no);
    let c3_eq = nsc.arena.push(Op::Eq(c3, zero), Width::W1, no);
    let br3 = nsc.arena.push_branch(fg_ir::BranchData {
        cond: c3_eq,
        taken: JumpTarget::Block(nb4),
        fallthrough: JumpTarget::Block(nb5),
    });
    let b3 = nsc.arena.push(Op::Branch(br3), Width::VOID, no);
    nsc.blocks[nb3.0 as usize].insts.extend([c3, c3_eq, b3]);

    let c4 = nsc.arena.push(Op::Read(Storage::Reg(rbx)), Width::W64, no);
    let c4_eq = nsc.arena.push(Op::Eq(c4, zero), Width::W1, no);
    let br4 = nsc.arena.push_branch(fg_ir::BranchData {
        cond: c4_eq,
        taken: JumpTarget::Block(nb3),
        fallthrough: JumpTarget::Block(nb5),
    });
    let b4 = nsc.arena.push(Op::Branch(br4), Width::VOID, no);
    nsc.blocks[nb4.0 as usize].insts.extend([c4, c4_eq, b4]);

    let r_rax_end = nsc.arena.push(Op::Read(Storage::Reg(rax)), Width::W64, no);
    let w_rax_end = nsc.arena.push(
        Op::Write {
            dst: Storage::Reg(rax),
            val: r_rax_end,
        },
        Width::VOID,
        no,
    );
    let nret = nsc.arena.push(Op::Ret, Width::VOID, no);
    nsc.blocks[nb5.0 as usize]
        .insts
        .extend([r_rax_end, w_rax_end, nret]);

    let mut nlog = ExplainLog::disabled();
    let nstats = construct_ssa(&mut nsc, rf, &SsaOptions::default(), &mut nlog);
    verify_ssa(&nsc).expect("nested irreducible SCC SSA must verify");
    assert!(
        nstats.scc_phis_removed >= 1,
        "expected redundant nested-SCC phis removed, got {nstats:?}"
    );
}
