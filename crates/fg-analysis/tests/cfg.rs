// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Function-start recovery on stripped binaries, scored against the symbols
//! the stripping removed: the test program itself, and a C program built here
//! with gcc and clang at -O2, with and without unwind tables.

use fg_analysis::{cfg, seeds};
use fg_core::Va;
use fg_facts::{FactStore, Slot, Verdict};
use fg_ir::{Arch, Mode};
use fg_loader::{LoadOptions, LoadedBinary, SymbolKind, SymbolTable};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Every way code is reached that recovery must handle without symbols.
const PROGRAM: &str = include_str!("data/program.c");

struct Score {
    truth: usize,
    hit: usize,
    extra: Vec<u64>,
    missed: Vec<u64>,
    missed_names: Vec<String>,
    /// Names of the functions found not to return (PLT stubs left out).
    no_return: BTreeSet<String>,
    /// Names of the functions with an indirect jump not resolved.
    unresolved: BTreeSet<String>,
    /// Targets of each resolved indirect jump, by the name of its function.
    tables: Vec<(String, usize)>,
}

/// Recovers functions from `bytes` with the static symbol table removed (what
/// `strip` does) and scores them against it. Compiler-split `.cold` parts are
/// function chunks, not functions; PLT stubs are not scored.
fn score(bytes: &[u8]) -> Score {
    let mut bin = fg_loader::load(bytes, &LoadOptions::default()).unwrap();
    let exec = |b: &LoadedBinary, va: u64| {
        b.segments
            .iter()
            .any(|s| s.perms.execute && va >= s.va.0 && va - s.va.0 < s.mem_size)
    };
    let truth: BTreeSet<u64> = bin
        .symbols
        .iter()
        .filter(|s| {
            s.defined
                && s.kind == SymbolKind::Function
                && s.table != SymbolTable::GoPclntab
                && exec(&bin, s.va.0)
        })
        .filter(|s| {
            !s.name.contains(".cold")
                && !matches!(
                    s.name.as_str(),
                    "runtime.text"
                        | "runtime.etext"
                        | "go:buildid"
                        | "go.buildid"
                        | "_go:buildid"
                        | "_go.buildid"
                )
        })
        .map(|s| s.va.0)
        .collect();
    let names: std::collections::BTreeMap<u64, String> = bin
        .symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Function)
        .map(|s| (s.va.0, s.name.clone()))
        .collect();
    bin.symbols
        .retain(|s| !matches!(s.table, SymbolTable::Static | SymbolTable::Coff));

    let (arch, mode): (&dyn Arch, Mode) = match bin.arch {
        fg_core::ArchId::Aarch64 => (&fg_arch_arm64::ARM64, Mode::Native),
        id => (
            fg_arch_x86::X86::for_arch(id).unwrap(),
            if bin.bitness == fg_core::Bitness::Bits64 {
                Mode::X86_64
            } else {
                Mode::X86_32
            },
        ),
    };
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).unwrap();
    let g = cfg::recover(&bin, bytes, arch, mode, &mut store).unwrap();

    // No function's blocks run into another function's entry: decoding stops at
    // calls that never return instead of running on into the next function.
    for (e, f) in &g.functions {
        for (s, b) in &f.blocks {
            if let Some((other, _)) = g
                .functions
                .range(*s..b.end)
                .find(|(o, _)| *o != e && *o != s)
            {
                panic!(
                    "the function at {e} has a block {s}..{} over the entry {other}",
                    b.end
                );
            }
        }
    }
    // Every recovered function is an accepted fact whose evidence says why.
    for &e in g.functions.keys() {
        let Verdict::Accepted(id) = store.resolve(&Slot::IsFunction { entry: e }).verdict else {
            panic!("{e} is not an accepted function");
        };
        assert!(!store.get(id).unwrap().evidence().is_empty());
    }
    // Through the cache and back: the same facts, and re-running every pass on
    // the reloaded store changes nothing.
    let mut cache = fg_store::Cache::in_memory().unwrap();
    cache.save("bin", &store).unwrap();
    let mut store = cache.load("bin").unwrap().unwrap();
    assert_eq!(seeds::add_seed_facts(&bin, &mut store).unwrap(), 0);
    // Running recovery again finds the same functions and adds nothing.
    let n = store.len();
    let again = cfg::recover(&bin, bytes, arch, mode, &mut store).unwrap();
    assert_eq!(store.len(), n);
    assert_eq!(
        again.functions.keys().collect::<Vec<_>>(),
        g.functions.keys().collect::<Vec<_>>()
    );

    let plt: Vec<(u64, u64)> = bin
        .sections
        .iter()
        .filter(|s| s.name.starts_with(".plt") || s.name.starts_with(".iplt"))
        .filter_map(|s| s.va.map(|v| (v.0, v.0 + s.size)))
        .collect();
    let found: BTreeSet<u64> = g.functions.keys().map(|v| v.0).collect();
    let in_plt = |v: u64| plt.iter().any(|&(a, b)| v >= a && v < b);
    let name = |v: Va| {
        let n = names.get(&v.0).cloned().unwrap_or_else(|| v.to_string());
        n.split('.').next().unwrap_or(&n).to_string()
    };
    let unresolved = g
        .functions
        .iter()
        .filter(|(_, f)| f.blocks.values().any(|b| b.unresolved))
        .map(|(&e, _)| name(e))
        .collect();
    let mut tables = Vec::new();
    for (&e, f) in &g.functions {
        for b in f.blocks.values() {
            if let Some(t) = g.tables.get(&b.last) {
                tables.push((name(e), t.len()));
            }
        }
    }
    let no_return = g
        .no_return
        .iter()
        .filter(|v| !in_plt(v.0))
        .map(|v| {
            let n = names.get(&v.0).cloned().unwrap_or_else(|| v.to_string());
            // A compiler's clone (`die.constprop.0`) is the function.
            n.split('.').next().unwrap_or(&n).to_string()
        })
        .collect();
    Score {
        truth: truth.len(),
        hit: truth.intersection(&found).count(),
        extra: found
            .difference(&truth)
            .copied()
            .filter(|&v| !in_plt(v))
            .collect(),
        missed: truth.difference(&found).copied().collect(),
        missed_names: truth
            .difference(&found)
            .map(|v| names.get(v).cloned().unwrap_or_default())
            .collect(),
        no_return,
        unresolved,
        tables,
    }
}

#[test]
fn the_test_program_itself() {
    let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    if fg_loader::detect(&bytes) != Some(fg_loader::Format::Elf) {
        eprintln!("note: not an ELF test binary; skipped");
        return;
    }
    let s = score(&bytes);
    eprintln!(
        "self: {} functions, {} found, {} extra",
        s.truth,
        s.hit,
        s.extra.len()
    );
    assert!(s.truth > 500);
    assert!(s.missed.is_empty(), "missed {:x?}", s.missed);
    assert!(s.extra.is_empty(), "extra {:x?}", s.extra);
}

fn out_dir() -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cfg-corpus");
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn c_at_o2_with_and_without_unwind_tables() {
    let dir = out_dir();
    let src = dir.join("program.c");
    std::fs::write(&src, PROGRAM).unwrap();
    let mut built = 0;
    for cc in ["gcc", "clang"] {
        // Retpolines (x86 only; elsewhere the build fails and is skipped):
        // every indirect call goes through a thunk that calls a label inside
        // itself, with a capture loop after the call.
        let retpoline: &[&str] = match cc {
            "gcc" => &["-mindirect-branch=thunk", "-fcf-protection=none"],
            _ => &["-mretpoline", "-fcf-protection=none"],
        };
        for (tag, flags) in [
            ("uw", &[][..]),
            (
                "nouw",
                &["-fno-asynchronous-unwind-tables", "-fno-unwind-tables"][..],
            ),
            ("retpoline", retpoline),
        ] {
            for (kind, link) in [
                ("pie", &["-pie", "-fPIE"][..]),
                ("so", &["-shared", "-fPIC"][..]),
                // Absolute jump tables (`jmp [8*rax + table]`).
                ("exe", &["-no-pie", "-fno-pie"][..]),
            ] {
                let out = dir.join(format!("{cc}-{tag}-{kind}"));
                let st = Command::new(cc)
                    // `-fcf-protection` (an `endbr64` at every function) is
                    // the default on several distributions.
                    .args(["-O2", "-fcf-protection=full", "-o"])
                    .arg(&out)
                    .args(flags)
                    .args(link)
                    .arg(&src)
                    .status();
                if !matches!(st, Ok(s) if s.success()) {
                    eprintln!("note: {cc} unavailable or failed; skipped");
                    continue;
                }
                built += 1;
                let s = score(&std::fs::read(&out).unwrap());
                eprintln!(
                    "{cc}-{tag}-{kind}: {} functions, {} found, extra {:x?}, missed {:x?}",
                    s.truth, s.hit, s.extra, s.missed
                );
                // With retpolines clang compiles the call through `table` to
                // compares and still emits its thunk, which then nothing
                // references and no FDE covers.
                let allowed: &[&str] = match (cc, tag, kind) {
                    ("clang", "retpoline", _) => &["__llvm_retpoline_r11"],
                    _ => &[],
                };
                assert!(
                    s.missed_names.iter().all(|n| allowed.contains(&n.as_str())),
                    "{cc}-{tag}-{kind}: missed {:?} at {:x?}",
                    s.missed_names,
                    s.missed
                );
                assert!(
                    s.extra.is_empty(),
                    "{cc}-{tag}-{kind}: extra {:x?}",
                    s.extra
                );
                // Exactly the functions that never return, and no others: a
                // wrong one would hide the code after every call to it.
                // `_start` ends in a call to `__libc_start_main` and `hlt`.
                let mut expect: BTreeSet<String> =
                    ["die", "give_up", "spin"].map(String::from).into();
                if kind != "so" {
                    expect.insert("_start".into());
                }
                assert_eq!(
                    s.no_return, expect,
                    "{cc}-{tag}-{kind}: no-return functions"
                );
                // The switch's jump table is read: eight cases, each its own
                // code (retpolines turn it into compares).
                eprintln!("  tables {:?}, unresolved {:?}", s.tables, s.unresolved);
                // Every indirect jump is resolved but crt's, which jump through
                // a pointer read at run time.
                assert!(
                    s.unresolved
                        .iter()
                        .all(|n| n.ends_with("register_tm_clones")),
                    "{cc}-{tag}-{kind}: unresolved in {:?}",
                    s.unresolved
                );
                if tag != "retpoline" {
                    assert!(
                        s.tables.iter().any(|(n, k)| n == "classify" && *k >= 8),
                        "{cc}-{tag}-{kind}: {:?}",
                        s.tables
                    );
                }
            }
        }
    }
    if built == 0 {
        eprintln!("note: no C compiler; skipped");
    }
}

/// A freestanding AArch64 program (no C library for the target is needed):
/// a jump table, function pointers, and calls through the PLT into a shared
/// library, one of them to `abort`.
const AARCH64_PROGRAM: &str = include_str!("data/aarch64.c");

const AARCH64_LIBRARY: &str = include_str!("data/aarch64-dep.c");

/// `rust-lld`, the linker that ships with Rust, if it is installed.
fn rust_lld() -> Option<PathBuf> {
    let out = Command::new("rustc")
        .arg("--print")
        .arg("sysroot")
        .output()
        .ok()?;
    let sysroot = PathBuf::from(String::from_utf8(out.stdout).ok()?.trim());
    std::fs::read_dir(sysroot.join("lib/rustlib"))
        .ok()?
        .flatten()
        .map(|d| d.path().join("bin/rust-lld"))
        .find(|p| p.exists())
}

#[test]
fn aarch64_tables_address_pairs_and_plt() {
    let Some(lld) = rust_lld() else {
        eprintln!("note: rust-lld not found; skipped");
        return;
    };
    let dir = out_dir().join("aarch64");
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    };
    let (prog, lib) = (
        write("prog.c", AARCH64_PROGRAM),
        write("dep.c", AARCH64_LIBRARY),
    );
    let run = |cmd: &mut Command| matches!(cmd.status(), Ok(s) if s.success());
    let cc = |src: &Path, obj: &Path, flags: &[&str]| {
        run(Command::new("clang")
            .args([
                "--target=aarch64-linux-gnu",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
            ])
            .args(["-nostdlib", "-mbranch-protection=standard", "-c", "-o"])
            .arg(obj)
            .args(flags)
            .arg(src))
    };
    let dep_o = dir.join("dep.o");
    let libdep = dir.join("libdep.so");
    if !cc(&lib, &dep_o, &["-fPIC"])
        || !run(Command::new(&lld)
            .args(["-flavor", "gnu", "-shared", "-soname", "libdep.so", "-o"])
            .arg(&libdep)
            .arg(&dep_o))
    {
        eprintln!("note: clang cannot build for AArch64; skipped");
        return;
    }
    for (tag, unwind) in [
        // Freestanding code gets no unwind tables unless asked.
        ("uw", &["-fasynchronous-unwind-tables"][..]),
        (
            "nouw",
            &["-fno-asynchronous-unwind-tables", "-fno-unwind-tables"][..],
        ),
    ] {
        for (kind, cflags, lflags) in [
            ("pie", &["-fPIE"][..], &["-pie"][..]),
            ("exe", &["-fno-pic"][..], &["-no-pie"][..]),
        ] {
            let obj = dir.join(format!("prog-{tag}-{kind}.o"));
            let out = dir.join(format!("prog-{tag}-{kind}"));
            let flags: Vec<&str> = cflags.iter().chain(unwind).copied().collect();
            assert!(cc(&prog, &obj, &flags), "{tag}-{kind}: compile");
            assert!(
                run(Command::new(&lld)
                    .args(["-flavor", "gnu", "-e", "_start", "-z", "now"])
                    .args(lflags)
                    .arg("-o")
                    .arg(&out)
                    .arg(&obj)
                    .arg(&libdep)),
                "{tag}-{kind}: link"
            );
            let s = score(&std::fs::read(&out).unwrap());
            eprintln!(
                "aarch64-{tag}-{kind}: {} functions, {} found, extra {:x?}, missed {:?}\n  tables {:?}, unresolved {:?}, no-return {:?}",
                s.truth, s.hit, s.extra, s.missed_names, s.tables, s.unresolved, s.no_return
            );
            assert!(
                s.missed.is_empty(),
                "aarch64-{tag}-{kind}: missed {:?}",
                s.missed_names
            );
            assert!(
                s.extra.is_empty(),
                "aarch64-{tag}-{kind}: extra {:x?}",
                s.extra
            );
            // The PLT stubs' `br x17` goes through the import's slot; the
            // switch's table is read.
            assert!(
                s.unresolved.is_empty(),
                "aarch64-{tag}-{kind}: {:?}",
                s.unresolved
            );
            assert!(
                s.tables.iter().any(|(n, k)| n == "classify" && *k >= 7),
                "aarch64-{tag}-{kind}: {:?}",
                s.tables
            );
            // `die` calls `abort` through the PLT. `_start` calls `classify`,
            // which starts right after it: without unwind tables nothing but
            // that call says `classify` is a function, and a call to the code
            // right after a function's own may be a stack trick, so `_start`
            // may return.
            let mut expect: BTreeSet<String> = ["die"].map(String::from).into();
            if tag == "uw" {
                expect.insert("_start".into());
            }
            assert_eq!(s.no_return, expect, "aarch64-{tag}-{kind}");
        }
    }
}

/// Found by fuzzing (2026-10-21): a branch to bytes that do not decode makes a
/// block with no instructions (it ends where it starts). The check for blocks
/// running over a function that only an FDE declares asked for the entries
/// strictly inside each block, a range that is empty and invalid for such a
/// block, and panicked.
#[test]
fn a_branch_to_undecodable_bytes_beside_an_fde_only_function() {
    let dir = out_dir();
    let src = dir.join("bad-branch.s");
    std::fs::write(
        &src,
        "\t.text\n\t.globl _start\n_start:\n\t.cfi_startproc\n\ttest %edi, %edi\n\tje 1f\n\
         \tret\n1:\t.byte 0x06\n\t.cfi_endproc\n\
         alone:\n\t.cfi_startproc\n\tmov $60, %eax\n\tsyscall\n\tret\n\t.cfi_endproc\n",
    )
    .unwrap();
    let out = dir.join("bad-branch");
    let st = Command::new("gcc")
        .args(["-nostdlib", "-static", "-Wl,--build-id=none", "-o"])
        .arg(&out)
        .arg(&src)
        .status();
    if !matches!(st, Ok(s) if s.success()) {
        eprintln!("note: gcc unavailable or failed; skipped");
        return;
    }
    let s = score(&std::fs::read(&out).unwrap());
    assert!(s.missed.is_empty(), "missed {:x?}", s.missed);
}

/// Threaded computed-goto VM (Lua `luaV_execute` shape), standalone callback
/// pointer table, and a register-pressured switch loop.
const DISPATCH_PROGRAM: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*cb_fn)(int);
__attribute__((noinline)) static int cb_inc(int x) { return x + 1; }
__attribute__((noinline)) static int cb_dec(int x) { return x - 1; }
__attribute__((noinline)) static int cb_dbl(int x) { return x * 2; }
static cb_fn callbacks[] = { cb_inc, cb_dec, cb_dbl };

__attribute__((noinline)) static int helper_vm(int x) { return x * 13 + 7; }
__attribute__((noinline)) static int helper_sw(int x, int y) { return (x ^ y) + 31; }

__attribute__((noinline)) int run_vm(const unsigned char *code, int acc) {
    static const void *const disptab[10] = {
        &&op_halt, &&op_inc, &&op_dec, &&op_dbl, &&op_xor,
        &&op_mul,  &&op_sub, &&op_add, &&op_call, &&op_neg
    };
    const unsigned char *pc = code;
#define DISPATCH() goto *disptab[*pc++ % 10]
    DISPATCH();
op_inc:  acc += 1; DISPATCH();
op_dec:  acc -= 1; DISPATCH();
op_dbl:  acc *= 2; DISPATCH();
op_xor:  acc ^= 0x5a; DISPATCH();
op_mul:  acc *= 3; DISPATCH();
op_sub:  acc -= 7; DISPATCH();
op_add:  acc += 11; DISPATCH();
op_call: acc = helper_vm(acc); DISPATCH();
op_neg:  acc = -acc; DISPATCH();
op_halt: return acc;
#undef DISPATCH
}

__attribute__((noinline)) int eval_loop(const int *ops, int n, const char *s, int a, int b, int c, int d) {
    int acc = a + b;
    for (int i = 0; i < n; i++) {
        int op = ops[i];
        int k = a * 3 + b * 5 + c * 7 + d * 11;
        switch (op) {
        case 0: acc += k + puts(s); break;
        case 1: acc -= helper_sw(acc, k); break;
        case 2: acc ^= (int)strlen(s) + a; break;
        case 3: acc += b * c - d; break;
        case 4: acc = (acc << 1) + printf("%d\n", k); break;
        case 5: acc += atoi(s) + d; break;
        case 6: acc -= putchar(s[0]); break;
        case 7: acc += (int)strlen(s) + c; break;
        default: acc += 1; break;
        }
        a ^= acc; b += c; c -= d; d += i;
    }
    return acc;
}

int main(int argc, char **argv) {
    unsigned char prog[] = {1, 3, 8, 2, 4, 5, 6, 7, 9, 0};
    int ops[] = {0, 1, 2, 3, 4, 5, 6, 7, 8};
    int r = run_vm(prog, argc);
    r = callbacks[(unsigned)argc % 3](r);
    r += eval_loop(ops, 9, argc > 0 ? argv[0] : "x", argc, argc + 1, argc + 2, argc + 3);
    printf("%d\n", r);
    return 0;
}
"#;

#[test]
fn computed_goto_dispatch_and_mingw_pe() {
    let dir = out_dir().join("dispatch");
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("dispatch.c");
    std::fs::write(&src, DISPATCH_PROGRAM).unwrap();

    // ELF without unwind tables: every `disptab` label must stay inside
    // `run_vm` (zero extra functions), while `helper_vm`, `helper_sw`, and the
    // standalone `callbacks` table must still be recovered.
    for cc in ["gcc", "clang"] {
        for (kind, link) in [
            ("pie", &["-pie", "-fPIE"][..]),
            ("exe", &["-no-pie", "-fno-pie"][..]),
        ] {
            let out = dir.join(format!("{cc}-nouw-{kind}"));
            let st = Command::new(cc)
                .args([
                    "-O2",
                    "-fno-asynchronous-unwind-tables",
                    "-fno-unwind-tables",
                    "-o",
                ])
                .arg(&out)
                .args(link)
                .arg(&src)
                .status();
            if !matches!(st, Ok(s) if s.success()) {
                eprintln!("note: {cc} unavailable or failed; skipped");
                continue;
            }
            let s = score(&std::fs::read(&out).unwrap());
            assert!(
                s.missed.is_empty(),
                "{cc}-nouw-{kind}: missed {:?} at {:x?}",
                s.missed_names,
                s.missed
            );
            assert!(s.extra.is_empty(), "{cc}-nouw-{kind}: extra {:x?}", s.extra);
        }
    }

    // MinGW PE (64-bit with `.pdata`, and 32-bit without `.pdata`).
    for (tag, cc) in [
        ("mingw64", "x86_64-w64-mingw32-gcc"),
        ("mingw32", "i686-w64-mingw32-gcc"),
    ] {
        let out = dir.join(format!("{tag}.exe"));
        let st = Command::new(cc)
            .args(["-O2", "-o"])
            .arg(&out)
            .arg(&src)
            .status();
        if !matches!(st, Ok(s) if s.success()) {
            eprintln!("note: {cc} unavailable or failed; skipped");
            continue;
        }
        let bytes = std::fs::read(&out).unwrap();
        let bin = fg_loader::load(&bytes, &LoadOptions::default()).unwrap();
        let sym_va = |name: &str| {
            bin.symbols
                .iter()
                .find(|s| s.defined && (s.name == name || s.name == format!("_{name}")))
                .map(|s| s.va.0)
        };
        let s = score(&bytes);
        // Every user function in the fixture must be recovered.
        for name in [
            "main",
            "run_vm",
            "eval_loop",
            "helper_vm",
            "helper_sw",
            "cb_inc",
            "cb_dec",
            "cb_dbl",
        ] {
            let va = sym_va(name).unwrap_or_else(|| panic!("{tag}: missing symbol {name}"));
            assert!(
                !s.missed.contains(&va),
                "{tag}: missed user function {name} at {va:#x}"
            );
        }
        // None of `run_vm`'s `disptab` labels may be reported as extra functions.
        let run_vm = sym_va("run_vm").unwrap();
        let next_fn = bin
            .symbols
            .iter()
            .filter(|sym| sym.defined && sym.kind == SymbolKind::Function && sym.va.0 > run_vm)
            .map(|sym| sym.va.0)
            .min()
            .unwrap();
        let inside_run_vm: Vec<u64> = s
            .extra
            .iter()
            .copied()
            .filter(|&va| va > run_vm && va < next_fn)
            .collect();
        assert!(
            inside_run_vm.is_empty(),
            "{tag}: dispatch labels inside run_vm ({run_vm:#x}..{next_fn:#x}) promoted as functions: {inside_run_vm:x?}"
        );
    }
}

const GO_CFG_FIXTURE: &str = r#"package main

import (
	"fmt"
	"os"
)

type Eval interface {
	Run(int) int
	Extra() string
}

type OpA struct{ K int }

func (a *OpA) Run(x int) int {
	switch x & 7 {
	case 0:
		return x + a.K
	case 1:
		return x*5 + 3
	case 2:
		return x ^ 0x3c
	case 3:
		return x - a.K
	case 4:
		return x * x
	case 5:
		return (x << 1) + 9
	case 6:
		return x/2 + 1
	default:
		return x + 17
	}
}

func (a *OpA) Extra() string { return "op-a" }

type OpB struct{ M int }

func (b *OpB) Run(x int) int { return x + b.M }
func (b *OpB) Extra() string { return "op-b" }

func main() {
	var e Eval
	if len(os.Args) > 1 {
		e = &OpA{K: len(os.Args)}
	} else {
		e = &OpB{M: 11}
	}
	fmt.Println(e.Run(len(os.Args)))
}
"#;

#[test]
fn go_stripped_binaries_across_architectures() {
    if !matches!(Command::new("go").arg("version").status(), Ok(s) if s.success()) {
        eprintln!("note: go toolchain not available; skipped");
        return;
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("go_cfg_recovery");
    let gocache = dir.join("gocache");
    let _ = std::fs::create_dir_all(&gocache);
    let src = dir.join("main.go");
    std::fs::write(&src, GO_CFG_FIXTURE).unwrap();

    for (goos, goarch) in [
        ("linux", "amd64"),
        ("linux", "386"),
        ("linux", "arm64"),
        ("windows", "amd64"),
    ] {
        let ext = if goos == "windows" { ".exe" } else { "" };
        let out = dir.join(format!("go-{goos}-{goarch}{ext}"));
        let st = Command::new("go")
            .env("CGO_ENABLED", "0")
            .env("GOOS", goos)
            .env("GOARCH", goarch)
            .env("GOCACHE", &gocache)
            .args(["build", "-trimpath", "-o"])
            .arg(&out)
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "go build failed for {goos}/{goarch}");

        let bytes = std::fs::read(&out).unwrap();
        let s = score(&bytes);
        let recall = 100.0 * s.hit as f64 / s.truth.max(1) as f64;
        let precision = 100.0 * s.hit as f64 / (s.hit + s.extra.len()).max(1) as f64;
        eprintln!(
            "go {goos}/{goarch}: truth {} hit {} missed {} extra {} (recall {recall:.2}%, precision {precision:.2}%)",
            s.truth,
            s.hit,
            s.missed.len(),
            s.extra.len()
        );
        assert!(
            recall >= 99.9,
            "go {goos}/{goarch}: recall {recall:.2}% < 99.9% (missed: {:?})",
            &s.missed_names[..s.missed_names.len().min(10)]
        );
        assert!(
            precision >= 99.9,
            "go {goos}/{goarch}: precision {precision:.2}% < 99.9% (extra: {:x?})",
            &s.extra[..s.extra.len().min(10)]
        );
    }
}

/// Regression tests for AArch64 CFG and xref recovery:
/// 1. `ld.lld` in-place `nop; adr` relaxation at `func + 0` (both called and
///    uncalled FDE functions at `-O0` and `-O2`) must not miss `func + 0` or
///    create a duplicate function at `func + 4`.
/// 2. Cross-block hoisted `adrp` + `add` pairs in a `-nounwind` build must
///    recover callback targets and emit `XrefKind::Address` references.
/// 3. 5-instruction BTI `abort@plt` stubs must stop Round 1 fallthrough in a
///    `-nounwind` build so the function immediately following `bl abort@plt` is
///    not swallowed.
/// 4. Masked switches (`switch (x & 7)`) and `-O0` frame-spilled switches on
///    AArch64 must resolve cleanly.
#[test]
fn aarch64_linker_relaxation_hoisted_adrp_and_masked_switch() {
    let Some(lld) = rust_lld() else {
        eprintln!("note: rust-lld not found; skipped");
        return;
    };
    let dir = out_dir().join("aarch64_gaps");
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    };
    let run = |cmd: &mut Command| matches!(cmd.status(), Ok(s) if s.success());
    let cc = |src: &Path, obj: &Path, flags: &[&str]| {
        run(Command::new("clang")
            .args([
                "--target=aarch64-linux-gnu",
                "-ffreestanding",
                "-fno-builtin",
                "-nostdlib",
                "-c",
                "-o",
            ])
            .arg(obj)
            .args(flags)
            .arg(src))
    };

    let dep_c = write("dep.c", AARCH64_LIBRARY);
    let dep_o = dir.join("dep.o");
    let libdep = dir.join("libdep.so");
    if !cc(
        &dep_c,
        &dep_o,
        &["-O2", "-fPIC", "-mbranch-protection=standard"],
    ) || !run(Command::new(&lld)
        .args(["-flavor", "gnu", "-shared", "-soname", "libdep.so", "-o"])
        .arg(&libdep)
        .arg(&dep_o))
    {
        eprintln!("note: clang cannot build for AArch64; skipped");
        return;
    }

    // Part 1 & 4: `ld.lld` `nop; adr` relaxation at `func + 0` (both called
    // and uncalled FDE functions) plus a masked `switch (x & 7)` at `-O0` and `-O2`.
    let relax_c = write(
        "relax.c",
        r#"
extern int dep_value(int);
static const unsigned crc_table[4] = {1, 2, 3, 4};
const char *file_name;
int ignore_epipe;

__attribute__((noinline)) const unsigned *get_crc_table(void) { return crc_table; }
__attribute__((noinline)) void close_stdout_set_file_name(const char *f) { file_name = f; }
__attribute__((noinline)) void close_stdout_set_ignore_EPIPE(int v) { ignore_epipe = v; }
__attribute__((noinline)) int get_ignore_epipe(void) { return ignore_epipe; }

__attribute__((noinline)) int masked_switch(int x, int v) {
    switch (x & 7) {
    case 0: return dep_value(v) + 1;
    case 1: return v * 3 + 2;
    case 2: return dep_value(v ^ 5);
    case 3: return v - 11;
    case 4: return dep_value(v + 7) * 2;
    case 5: return (v << 2) ^ 9;
    case 6: return dep_value(v - 3) + v;
    default: return v + 19;
    }
}

int _start(int x) {
    return get_ignore_epipe() + masked_switch(x, ignore_epipe);
}
"#,
    );
    for opt in ["-O0", "-O2"] {
        let obj = dir.join(format!("relax{opt}.o"));
        let exe = dir.join(format!("relax{opt}"));
        assert!(
            cc(
                &relax_c,
                &obj,
                &[opt, "-fPIE", "-fasynchronous-unwind-tables"]
            ),
            "relax{opt}: compile"
        );
        assert!(
            run(Command::new(&lld)
                .args([
                    "-flavor",
                    "gnu",
                    "-pie",
                    "--eh-frame-hdr",
                    "-e",
                    "_start",
                    "-o"
                ])
                .arg(&exe)
                .arg(&obj)
                .arg(&libdep)),
            "relax{opt}: link"
        );
        let bytes = std::fs::read(&exe).unwrap();
        let s = score(&bytes);
        assert!(
            s.missed.is_empty(),
            "relax{opt}: missed {:?} at {:x?}",
            s.missed_names,
            s.missed
        );
        assert!(s.extra.is_empty(), "relax{opt}: extra {:x?}", s.extra);
        assert!(
            s.unresolved.is_empty(),
            "relax{opt}: unresolved {:?}",
            s.unresolved
        );
    }

    // Part 2 & 3: Cross-block hoisted `adrp` + `add` (no unwind tables) and
    // 5-instruction BTI `abort@plt` stub followed immediately by another function.
    let split_s = write(
        "split.s",
        r#"
    .text
    .p2align 2
    .globl _start
    .type _start, @function
_start:
    bti c
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    adrp x8, cb_a
    cbz x0, .Lelse
    add x0, x8, :lo12:cb_a
    b .Lcall
.Lelse:
    add x0, x8, :lo12:cb_b
.Lcall:
    blr x0
    bl die_here
    ldp x29, x30, [sp], #16
    ret

    .p2align 2
    .type die_here, @function
die_here:
    bti c
    bl abort

    .p2align 2
    .type after_die, @function
after_die:
    bti c
    mov w0, #7
    ret

    .p2align 2
    .type cb_a, @function
cb_a:
    bti c
    bl after_die
    add w0, w0, #1
    ret

    .p2align 2
    .type cb_b, @function
cb_b:
    bti c
    mov w0, #2
    ret
"#,
    );
    let split_o = dir.join("split.o");
    let split_exe = dir.join("split");
    assert!(
        cc(
            &split_s,
            &split_o,
            &[
                "-fno-asynchronous-unwind-tables",
                "-fno-unwind-tables",
                "-mbranch-protection=standard"
            ]
        ),
        "split: assemble"
    );
    assert!(
        run(Command::new(&lld)
            .args([
                "-flavor",
                "gnu",
                "-pie",
                "-z",
                "force-bti",
                "-e",
                "_start",
                "-o"
            ])
            .arg(&split_exe)
            .arg(&split_o)
            .arg(&libdep)),
        "split: link"
    );
    let bytes = std::fs::read(&split_exe).unwrap();
    let s = score(&bytes);
    assert!(
        s.missed.is_empty(),
        "split: missed {:?} at {:x?}",
        s.missed_names,
        s.missed
    );
    assert!(s.extra.is_empty(), "split: extra {:x?}", s.extra);
    assert!(
        s.no_return.contains("die_here"),
        "split: die_here should be no-return: {:?}",
        s.no_return
    );

    // Cross-block `adrp` + `add` references must also appear in `fg_analysis::xrefs`.
    let bin = fg_loader::load(&bytes, &LoadOptions::default()).unwrap();
    let mut stripped = bin.clone();
    stripped
        .symbols
        .retain(|sym| sym.table != SymbolTable::Static);
    let mut store = fg_facts::FactStore::new();
    fg_analysis::seeds::add_seed_facts(&stripped, &mut store).unwrap();
    let cfg = fg_analysis::cfg::recover(
        &stripped,
        &bytes,
        &fg_arch_arm64::ARM64,
        fg_ir::Mode::Native,
        &mut store,
    )
    .unwrap();
    let xrefs = fg_analysis::xrefs::collect(
        &stripped,
        &bytes,
        &fg_arch_arm64::ARM64,
        fg_ir::Mode::Native,
        &cfg,
    );
    for name in ["cb_a", "cb_b"] {
        let va = bin
            .symbols
            .iter()
            .find(|sym| sym.defined && sym.name == name)
            .map(|sym| sym.va)
            .unwrap();
        assert!(
            xrefs
                .to(va)
                .iter()
                .any(|r| r.kind == fg_analysis::xrefs::XrefKind::Address),
            "split: xrefs missing Address ref to {name} ({va})"
        );
    }
}

/// Regression fixture for epilogue-verified tail calls (`cfg.tailcalls`) and
/// post-CFG gap sweep (`cfg.sweep`) in non-unwind binaries:
/// - unreferenced framed and shrink-wrapped functions,
/// - a frameless leaf helper called only by an unreferenced swept function
///   (verifying `cfg.sweep -> cfg.calls` feedback),
/// - epilogue tail calls to both framed and frameless targets,
/// - a switch table, a `.cold` abort fragment, and a loop with shared epilogue.
const NOUW_SWEEP_PROGRAM: &str = r#"
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) static int tail_framed(int a, int b) {
    int buf[8];
    for (int i = 0; i < 8; i++) buf[i] = a * i + b;
    printf("%d\n", buf[a & 7]);
    return buf[b & 7] + 1;
}

__attribute__((noinline)) static int tail_leaf(int x) {
    return (x * 37) ^ (x >> 3) ^ 0x55aa;
}

__attribute__((noinline)) int caller_to_framed(int a, int b) {
    int t = printf("f %d\n", a);
    return tail_framed(t + a, b + 1);
}

__attribute__((noinline)) int caller_to_leaf(int a, int b) {
    int t = puts(a > 0 ? "pos" : "neg");
    return tail_leaf(t + a + b);
}

__attribute__((noinline)) static int unref_leaf_helper(int x) {
    return (x * 17) + 3;
}

__attribute__((noinline, used)) static int unref_framed(const char *s, int n) {
    int acc = 0;
    for (int i = 0; i < n; i++) {
        acc += printf("%s %d\n", s, i);
    }
    return unref_leaf_helper(acc + n);
}

__attribute__((noinline, used)) static int unref_shrink(const int *p, int n) {
    if (!p || n <= 0) return 0;
    int acc = 0;
    for (int i = 0; i < n; i++) {
        acc += printf("%d\n", p[i]);
    }
    return acc + 1;
}

__attribute__((noinline)) int with_cold_and_loop(int x, const int *arr) {
    if (__builtin_expect(x == 999999, 0)) {
        fprintf(stderr, "fatal %d\n", x);
        abort();
    }
    int acc = 0;
    for (int i = 0; i < x; i++) {
        if (arr[i] < 0) {
            acc -= arr[i];
            continue;
        }
        acc += arr[i];
    }
    return acc;
}

__attribute__((noinline)) int switch_fn(int x, const char *s) {
    switch (x) {
    case 0: return puts(s);
    case 1: return printf("a %s\n", s);
    case 2: return atoi(s) * 3;
    case 3: return putchar(s[0]);
    case 4: return fputs(s, stderr);
    case 5: return atoi(s) ^ 0x1234;
    case 6: return printf("b %s\n", s);
    case 7: return puts("seven");
    default: return -1;
    }
}

int main(int argc, char **argv) {
    int arr[4] = {1, -2, 3, 4};
    int r = caller_to_framed(argc, argc + 1);
    r += caller_to_leaf(argc, r);
    r += with_cold_and_loop(argc & 3, arr);
    r += switch_fn(argc, argv[0]);
    return r & 1;
}
"#;

/// Runs recovery on stripped `bytes` and returns `(score, store)` for pass
/// and evidence assertions.
fn score_with_store(bytes: &[u8]) -> (Score, FactStore) {
    let mut bin = fg_loader::load(bytes, &LoadOptions::default()).unwrap();
    bin.symbols
        .retain(|s| !matches!(s.table, SymbolTable::Static | SymbolTable::Coff));
    let (arch, mode): (&dyn Arch, Mode) = match bin.arch {
        fg_core::ArchId::Aarch64 => (&fg_arch_arm64::ARM64, Mode::Native),
        id => (
            fg_arch_x86::X86::for_arch(id).unwrap(),
            if bin.bitness == fg_core::Bitness::Bits64 {
                Mode::X86_64
            } else {
                Mode::X86_32
            },
        ),
    };
    let mut store = FactStore::new();
    seeds::add_seed_facts(&bin, &mut store).unwrap();
    cfg::recover(&bin, bytes, arch, mode, &mut store).unwrap();
    (score(bytes), store)
}

fn count_pass_facts(store: &FactStore, pass: &str) -> Vec<fg_facts::Fact> {
    store
        .slots()
        .filter_map(|slot| {
            let Slot::IsFunction { .. } = *slot else {
                return None;
            };
            let Verdict::Accepted(id) = store.resolve(slot).verdict else {
                return None;
            };
            let f = store.get(id)?;
            (f.provenance().pass == pass).then(|| f.clone())
        })
        .collect()
}

#[test]
fn nounwind_epilogue_tailcalls_and_gap_sweep() {
    let dir = out_dir().join("nouw_sweep");
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("nouw_sweep.c");
    std::fs::write(&src, NOUW_SWEEP_PROGRAM).unwrap();

    for cc in ["gcc", "clang"] {
        for (tag, unwind) in [
            ("uw", &[][..]),
            (
                "nouw",
                &["-fno-asynchronous-unwind-tables", "-fno-unwind-tables"][..],
            ),
        ] {
            for cet in ["-fcf-protection=full", "-fcf-protection=none"] {
                for (kind, link) in [
                    ("pie", &["-pie", "-fPIE"][..]),
                    ("exe", &["-no-pie", "-fno-pie"][..]),
                ] {
                    let cet_tag = if cet.ends_with("full") {
                        "cet"
                    } else {
                        "nocet"
                    };
                    let out = dir.join(format!("{cc}-{tag}-{cet_tag}-{kind}"));
                    let st = Command::new(cc)
                        .args(["-O2", cet, "-o"])
                        .arg(&out)
                        .args(unwind)
                        .args(link)
                        .arg(&src)
                        .status();
                    if !matches!(st, Ok(s) if s.success()) {
                        eprintln!("note: {cc} unavailable or failed; skipped");
                        continue;
                    }
                    let bytes = std::fs::read(&out).unwrap();
                    let (s, store) = score_with_store(&bytes);
                    let sweep_facts = count_pass_facts(&store, cfg::PASS_SWEEP);
                    if tag == "uw" {
                        assert!(
                            sweep_facts.is_empty(),
                            "{cc}-{tag}-{cet_tag}-{kind}: expected 0 cfg.sweep facts when .eh_frame is present, got {}",
                            sweep_facts.len()
                        );
                        assert!(
                            s.missed.is_empty(),
                            "{cc}-{tag}-{cet_tag}-{kind}: missed {:?} at {:x?}",
                            s.missed_names,
                            s.missed
                        );
                        assert!(
                            s.extra.is_empty(),
                            "{cc}-{tag}-{cet_tag}-{kind}: extra {:x?}",
                            s.extra
                        );
                    } else {
                        assert!(
                            !sweep_facts.is_empty(),
                            "{cc}-{tag}-{cet_tag}-{kind}: expected cfg.sweep facts on -nounwind build"
                        );
                        for f in &sweep_facts {
                            assert_eq!(f.status(), fg_facts::Status::Inferred);
                            assert!(
                                f.evidence()
                                    .iter()
                                    .any(|e| e.kind == fg_facts::EvidenceKind::Pattern),
                                "cfg.sweep fact must carry EvidenceKind::Pattern"
                            );
                        }
                        let allowed: &[&str] = match (cc, cet_tag) {
                            // Without CET, gcc shrink-wraps `unref_shrink` with
                            // a frameless `test; je .Lret` before `push r13`
                            // (`.Lret` after the body). It must stay unguessed
                            // rather than promoting the interior `push r13`.
                            ("gcc", "nocet") => &["unref_shrink"],
                            _ => &[],
                        };
                        assert!(
                            s.missed_names.iter().all(|n| allowed.contains(&n.as_str())),
                            "{cc}-{tag}-{cet_tag}-{kind}: missed {:?} at {:x?}",
                            s.missed_names,
                            s.missed
                        );
                        assert!(
                            s.extra.is_empty(),
                            "{cc}-{tag}-{cet_tag}-{kind}: extra {:x?}",
                            s.extra
                        );
                        let tail_facts = count_pass_facts(&store, cfg::PASS_TAILCALLS);
                        assert!(
                            tail_facts.iter().any(|f| {
                                f.evidence()
                                    .iter()
                                    .any(|e| e.evidence.text.contains("after frame epilogue"))
                            }),
                            "{cc}-{tag}-{cet_tag}-{kind}: expected epilogue tail-call fact"
                        );
                    }
                }
            }
        }
    }

    // MinGW 32-bit PE: epilogue tail calls + swept unreferenced functions
    // across GCC `lea esi, [esi+0x0]` padding, with no user-code extras.
    let mingw_out = dir.join("mingw32.exe");
    let st = Command::new("i686-w64-mingw32-gcc")
        .args(["-O2", "-o"])
        .arg(&mingw_out)
        .arg(&src)
        .status();
    if matches!(st, Ok(s) if s.success()) {
        let bytes = std::fs::read(&mingw_out).unwrap();
        let bin = fg_loader::load(&bytes, &LoadOptions::default()).unwrap();
        let (s, store) = score_with_store(&bytes);
        let sweep_facts = count_pass_facts(&store, cfg::PASS_SWEEP);
        assert!(!sweep_facts.is_empty(), "mingw32: expected cfg.sweep facts");
        for name in [
            "main",
            "caller_to_framed",
            "caller_to_leaf",
            "tail_framed",
            "tail_leaf",
            "unref_framed",
            "unref_shrink",
            "unref_leaf_helper",
            "with_cold_and_loop",
            "switch_fn",
        ] {
            let va = bin
                .symbols
                .iter()
                .find(|sym| sym.defined && sym.name == format!("_{name}"))
                .map(|sym| sym.va.0)
                .unwrap_or_else(|| panic!("mingw32: missing symbol _{name}"));
            assert!(
                !s.missed.contains(&va),
                "mingw32: missed user function _{name} at {va:#x}"
            );
        }
    }

    // AArch64: epilogue tail call (`ldp x29, x30, [sp], #imm; b target`) and
    // swept framed function (`stp x29, x30, [sp, #-imm]!`), plus 0 sweep facts
    // when `.eh_frame` is present.
    if let Some(lld) = rust_lld() {
        let a64_c = dir.join("a64_sweep.c");
        std::fs::write(
            &a64_c,
            r#"
extern int ext(int);
__attribute__((noinline)) static int tc_target(int a, int b) {
    int r = ext(a);
    return r + ext(b);
}
__attribute__((noinline)) int tc_caller(int a, int b) {
    int t = ext(a);
    return tc_target(t, b + 1);
}
__attribute__((noinline)) static int unref_helper(int x) {
    return x * 13 + 7;
}
__attribute__((noinline, used)) static int unref_a64(int a) {
    int t = ext(a);
    return unref_helper(t + ext(a + 1));
}
int _start(int x) {
    return tc_caller(x, x + 2);
}
"#,
        )
        .unwrap();
        let dep_c = dir.join("dep.c");
        std::fs::write(&dep_c, "int ext(int x) { return x + 1; }\n").unwrap();
        let dep_o = dir.join("dep.o");
        let libdep = dir.join("libdep.so");
        let run = |cmd: &mut Command| matches!(cmd.status(), Ok(s) if s.success());
        if run(Command::new("clang")
            .args([
                "--target=aarch64-linux-gnu",
                "-O2",
                "-fPIC",
                "-ffreestanding",
                "-fno-builtin",
                "-nostdlib",
                "-c",
                "-o",
            ])
            .arg(&dep_o)
            .arg(&dep_c))
            && run(Command::new(&lld)
                .args(["-flavor", "gnu", "-shared", "-soname", "libdep.so", "-o"])
                .arg(&libdep)
                .arg(&dep_o))
        {
            for (tag, unwind) in [
                ("uw", "-fasynchronous-unwind-tables"),
                ("nouw", "-fno-asynchronous-unwind-tables"),
            ] {
                let obj = dir.join(format!("a64-{tag}.o"));
                let exe = dir.join(format!("a64-{tag}"));
                assert!(run(Command::new("clang")
                    .args([
                        "--target=aarch64-linux-gnu",
                        "-O2",
                        "-fPIE",
                        "-ffreestanding",
                        "-fno-builtin",
                        "-nostdlib",
                        unwind,
                        "-c",
                        "-o",
                    ])
                    .arg(&obj)
                    .arg(&a64_c)));
                assert!(run(Command::new(&lld)
                    .args(["-flavor", "gnu", "-pie", "-e", "_start", "-o"])
                    .arg(&exe)
                    .arg(&obj)
                    .arg(&libdep)));
                let bytes = std::fs::read(&exe).unwrap();
                let (s, store) = score_with_store(&bytes);
                let sweep_facts = count_pass_facts(&store, cfg::PASS_SWEEP);
                if tag == "uw" {
                    assert!(
                        sweep_facts.is_empty(),
                        "aarch64-uw: expected 0 cfg.sweep facts, got {}",
                        sweep_facts.len()
                    );
                } else {
                    assert!(
                        !sweep_facts.is_empty(),
                        "aarch64-nouw: expected cfg.sweep facts"
                    );
                }
                assert!(
                    s.missed.is_empty(),
                    "aarch64-{tag}: missed {:?} at {:x?}",
                    s.missed_names,
                    s.missed
                );
                assert!(s.extra.is_empty(), "aarch64-{tag}: extra {:x?}", s.extra);
            }
        }
    }
}
