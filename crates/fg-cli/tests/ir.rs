// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for `fulg ir` and `Session::ir` / `Session::ir_each`.

use fg_service::Session;
use fg_service::ir::{IrOptions, IrTarget, Tier, verify_function, verify_ssa};
use std::path::{Path, PathBuf};
use std::process::Command;

fn fulg() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fulg"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fulg-ir-{tag}"));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn tool_ok(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn find_lld() -> Option<String> {
    if tool_ok("ld.lld", &["--version"]) {
        return Some("ld.lld".into());
    }
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let lib_dir = Path::new(&sysroot).join("lib/rustlib");
    for entry in std::fs::read_dir(&lib_dir).ok()?.flatten() {
        let candidate = entry.path().join("bin/rust-lld");
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

const SAMPLE_C: &str = r#"
#include <stdio.h>

int g_bias = 7;

__attribute__((noinline))
int leaf_mix(int a, int b) {
    int acc = a * 3 + b;
    if (acc > 10) {
        acc -= 4;
    } else {
        acc += 2;
    }
    return acc;
}

__attribute__((noinline))
int sum_loop(int n) {
    int total = g_bias;
    for (int i = 0; i < n; i++) {
        total += leaf_mix(i, n);
    }
    return total;
}

int main(int argc, char **argv) {
    (void)argv;
    int v = sum_loop(argc + 3);
    if (v > 0) {
        puts("ok");
    }
    return v & 0x7f;
}
"#;

#[test]
fn ir_modes_targets_flags_and_json_on_x86_64() {
    if !tool_ok("gcc", &["--version"]) {
        eprintln!("note: gcc not available; skipped");
        return;
    }
    let dir = temp_dir("x86_64");
    let src = dir.join("sample.c");
    let bin = dir.join("sample_o0");
    std::fs::write(&src, SAMPLE_C).unwrap();
    let st = Command::new("gcc")
        .args(["-O0", "-fno-omit-frame-pointer", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap();
    assert!(st.success(), "gcc failed");

    // 1. Default (`--tier mir`, SSA=true) by symbol name with `--stack` and `--explain`.
    let out1 = fulg()
        .args(["ir", "--stack", "--explain"])
        .arg(&bin)
        .arg("leaf_mix")
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let text1 = String::from_utf8(out1.stdout).unwrap();
    assert!(text1.contains("fn leaf_mix @ 0x"), "{text1}");
    assert!(text1.contains("[mir, ssa, 64-bit]"), "{text1}");
    assert!(text1.contains("abi:       sysv-amd64"), "{text1}");
    assert!(text1.contains("stack frame ("), "{text1}");
    assert!(text1.contains("explain ("), "{text1}");

    // Determinism: a second run with `--explain` must be bit-identical.
    let out2 = fulg()
        .args(["ir", "--stack", "--explain"])
        .arg(&bin)
        .arg("leaf_mix")
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(text1, String::from_utf8(out2.stdout).unwrap());

    // 2. Symbolized direct call target (`<leaf_mix>`) in `sum_loop` and `<puts@plt>` in `main`.
    let sum_out = fulg()
        .args(["ir", "--origins", "--fold"])
        .arg(&bin)
        .arg("sum_loop")
        .output()
        .unwrap();
    assert!(sum_out.status.success());
    let sum_text = String::from_utf8(sum_out.stdout).unwrap();
    assert!(sum_text.contains("<leaf_mix>"), "{sum_text}");
    assert!(
        sum_text.contains("; ["),
        "expected --origins comments:\n{sum_text}"
    );

    // 3. Tier/SSA defaults: `--tier lir` defaults to `no-ssa`; `--tier lir --ssa` enables SSA;
    //    `--tier mir --no-ssa` emits non-SSA MIR.
    let lir_raw = fulg()
        .args(["ir", "--tier", "lir", "--stack"])
        .arg(&bin)
        .arg("leaf_mix")
        .output()
        .unwrap();
    assert!(lir_raw.status.success());
    let lir_raw_txt = String::from_utf8(lir_raw.stdout).unwrap();
    assert!(
        lir_raw_txt.contains("[lir, no-ssa, 64-bit]"),
        "{lir_raw_txt}"
    );
    assert!(
        lir_raw_txt.contains("stack frame ("),
        "--tier lir --stack should still emit stack details:\n{lir_raw_txt}"
    );

    let lir_ssa = fulg()
        .args(["ir", "--tier", "lir", "--ssa"])
        .arg(&bin)
        .arg("leaf_mix")
        .output()
        .unwrap();
    assert!(lir_ssa.status.success());
    let lir_ssa_txt = String::from_utf8(lir_ssa.stdout).unwrap();
    assert!(lir_ssa_txt.contains("[lir, ssa, 64-bit]"), "{lir_ssa_txt}");

    let mir_nossa = fulg()
        .args(["ir", "--tier", "mir", "--no-ssa"])
        .arg(&bin)
        .arg("leaf_mix")
        .output()
        .unwrap();
    assert!(mir_nossa.status.success());
    let mir_nossa_txt = String::from_utf8(mir_nossa.stdout).unwrap();
    assert!(
        mir_nossa_txt.contains("[mir, no-ssa, 64-bit]"),
        "{mir_nossa_txt}"
    );

    // 4. JSON output (`fulgurite.ir.v1`), exact VA, interior VA (`resolved_from`), `sub_<hex>`, `entry`.
    let json_out = fulg()
        .args(["ir", "--json", "--explain"])
        .arg(&bin)
        .arg("leaf_mix")
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(v["schema"], "fulgurite.ir.v1");
    assert_eq!(v["tier"], "mir");
    assert_eq!(v["ssa"], true);
    let fns = v["functions"].as_array().unwrap();
    assert_eq!(fns.len(), 1);
    let entry_va = fns[0]["entry"].as_u64().unwrap();
    assert_eq!(fns[0]["name"], "leaf_mix");
    assert!(fns[0]["stack"]["balanced"].as_bool().unwrap());

    // Interior instruction address resolves back to `leaf_mix` with `resolved_from`.
    let interior_arg = format!("{:#x}", entry_va + 4);
    let int_out = fulg()
        .args(["ir", "--json"])
        .arg(&bin)
        .arg(&interior_arg)
        .output()
        .unwrap();
    assert!(int_out.status.success());
    let iv: serde_json::Value = serde_json::from_slice(&int_out.stdout).unwrap();
    assert_eq!(iv["functions"][0]["entry"].as_u64().unwrap(), entry_va);
    assert_eq!(
        iv["functions"][0]["resolved_from"].as_u64().unwrap(),
        entry_va + 4
    );

    // Synthetic `sub_<hex>` lookup.
    let sub_arg = format!("sub_{entry_va:x}");
    let sub_out = fulg()
        .args(["ir"])
        .arg(&bin)
        .arg(&sub_arg)
        .output()
        .unwrap();
    assert!(sub_out.status.success());
    assert!(
        String::from_utf8(sub_out.stdout)
            .unwrap()
            .contains("fn leaf_mix")
    );

    // `entry` target.
    let entry_out = fulg().args(["ir"]).arg(&bin).arg("entry").output().unwrap();
    assert!(entry_out.status.success());

    // `--all --json` streaming.
    let all_out = fulg()
        .args(["ir", "--all", "--json"])
        .arg(&bin)
        .output()
        .unwrap();
    assert!(all_out.status.success());
    let av: serde_json::Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert_eq!(av["schema"], "fulgurite.ir.v1");
    assert!(av["functions"].as_array().unwrap().len() >= 3);

    // Error cases: unknown symbol and data symbol (`g_bias`).
    let bad_sym = fulg()
        .args(["ir"])
        .arg(&bin)
        .arg("definitely_not_a_symbol")
        .output()
        .unwrap();
    assert!(!bad_sym.status.success());
    assert!(
        String::from_utf8_lossy(&bad_sym.stderr).contains("no function or symbol"),
        "{}",
        String::from_utf8_lossy(&bad_sym.stderr)
    );

    let data_sym = fulg()
        .args(["ir"])
        .arg(&bin)
        .arg("g_bias")
        .output()
        .unwrap();
    assert!(!data_sym.status.success());
    assert!(
        String::from_utf8_lossy(&data_sym.stderr).contains("not in any recovered function"),
        "{}",
        String::from_utf8_lossy(&data_sym.stderr)
    );
}

#[test]
fn ambiguous_duplicate_static_symbol_reports_candidates() {
    if !tool_ok("gcc", &["--version"]) {
        eprintln!("note: gcc not available; skipped");
        return;
    }
    let dir = temp_dir("ambiguous");
    let a_c = dir.join("a.c");
    let b_c = dir.join("b.c");
    let bin = dir.join("dup_static");
    std::fs::write(
        &a_c,
        "__attribute__((noinline)) static int dup_helper(int x) { return x + 1; }\n\
         int call_b(int x);\n\
         int main(int argc, char **argv) { (void)argv; return dup_helper(argc) + call_b(argc); }\n",
    )
    .unwrap();
    std::fs::write(
        &b_c,
        "__attribute__((noinline)) static int dup_helper(int x) { return x * 3; }\n\
         int call_b(int x) { return dup_helper(x); }\n",
    )
    .unwrap();
    let st = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&bin)
        .arg(&a_c)
        .arg(&b_c)
        .status()
        .unwrap();
    assert!(st.success());

    let out = fulg()
        .args(["ir"])
        .arg(&bin)
        .arg("dup_helper")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "duplicate static symbol must not silently pick one"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("matches 2 functions"), "{err}");
    assert!(err.contains("pass an explicit address"), "{err}");
}

#[test]
fn x86_32_stripped_stdcall_callee_preserves_caller_balance() {
    if !tool_ok("gcc", &["-m32", "--version"]) {
        eprintln!("note: gcc -m32 not available; skipped");
        return;
    }
    let dir = temp_dir("x86_32_stdcall");
    let src = dir.join("stdcall.c");
    let bin = dir.join("stdcall32.so");
    std::fs::write(
        &src,
        r#"
__attribute__((noinline, stdcall))
static int helper_std(int a, int b) {
    return a * 5 + b;
}

__attribute__((noinline))
int caller_fn(int x, int y) {
    volatile int local_a = x + 1;
    int r = helper_std(local_a, y + 2);
    return r + local_a;
}
"#,
    )
    .unwrap();
    let st = Command::new("gcc")
        .args([
            "-m32",
            "-O0",
            "-fPIC",
            "-ffreestanding",
            "-nostdlib",
            "-shared",
            "-o",
        ])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap();
    if !st.success() {
        eprintln!("note: gcc -m32 link failed (missing 32-bit runtime); skipped");
        return;
    }

    let session = Session::open(&bin).unwrap();
    let rep = session
        .ir(&IrTarget::Name("caller_fn".into()), &IrOptions::default())
        .unwrap();
    assert_eq!(rep.functions.len(), 1);
    let f = &rep.functions[0];
    verify_ssa(&f.ir).unwrap();
    let st_rep = f.stack.as_ref().expect("stack report");
    assert!(
        st_rep.balanced,
        "caller_fn sp should remain balanced across stdcall helper_std: {st_rep:?}"
    );
}

#[test]
fn multi_arch_session_ir_verifies_aarch64_and_pe64() {
    // 1. AArch64 freestanding binary via clang + lld.
    if tool_ok("clang", &["--version"])
        && let Some(lld) = find_lld()
    {
        let dir = temp_dir("aarch64");
        let src = dir.join("a64.c");
        let obj = dir.join("a64.o");
        let bin = dir.join("a64.elf");
        std::fs::write(
            &src,
            r#"
__attribute__((noinline))
long a64_add(long a, long b) {
    long acc = a + b;
    for (long i = 0; i < 4; i++) acc += i;
    return acc;
}
long _start(long x) { return a64_add(x, 9); }
"#,
        )
        .unwrap();
        let c_ok = Command::new("clang")
            .args([
                "--target=aarch64-linux-gnu",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-nostdlib",
                "-c",
                "-o",
            ])
            .arg(&obj)
            .arg(&src)
            .status()
            .is_ok_and(|s| s.success());
        if c_ok
            && Command::new(&lld)
                .args(["-flavor", "gnu", "-e", "_start", "-no-pie", "-o"])
                .arg(&bin)
                .arg(&obj)
                .status()
                .is_ok_and(|s| s.success())
        {
            let session = Session::open(&bin).unwrap();
            let rep = session.ir(&IrTarget::All, &IrOptions::default()).unwrap();
            assert!(rep.functions.len() >= 2);
            for f in &rep.functions {
                verify_ssa(&f.ir).unwrap();
            }
            let out = fulg()
                .args(["ir"])
                .arg(&bin)
                .arg("_start")
                .output()
                .unwrap();
            assert!(out.status.success());
            let txt = String::from_utf8(out.stdout).unwrap();
            assert!(txt.contains("<a64_add>"), "{txt}");
        }
    }

    // 2. PE64 via MinGW if installed.
    if tool_ok("x86_64-w64-mingw32-gcc", &["--version"]) {
        let dir = temp_dir("pe64");
        let src = dir.join("pe.c");
        let bin = dir.join("pe64.exe");
        std::fs::write(
            &src,
            r#"
__attribute__((noinline))
int pe_add(int a, int b) { return a * 2 + b; }
int main(void) { return pe_add(3, 4); }
"#,
        )
        .unwrap();
        if Command::new("x86_64-w64-mingw32-gcc")
            .args(["-O2", "-o"])
            .arg(&bin)
            .arg(&src)
            .status()
            .is_ok_and(|s| s.success())
        {
            let session = Session::open(&bin).unwrap();
            let rep = session
                .ir(&IrTarget::Name("pe_add".into()), &IrOptions::default())
                .unwrap();
            assert_eq!(rep.functions.len(), 1);
            verify_ssa(&rep.functions[0].ir).unwrap();
            assert_eq!(
                rep.functions[0]
                    .calling_conv
                    .as_ref()
                    .map(|c| c.name.as_str()),
                Some("win64")
            );
        }
    }

    // 3. Self-test `fulg ir` on `fulg`'s own `main` in both SSA and non-SSA modes.
    let fulg_bin = env!("CARGO_BIN_EXE_fulg");
    if fg_service::loader::detect(&std::fs::read(fulg_bin).unwrap())
        == Some(fg_service::loader::Format::Elf)
    {
        let session = Session::open(fulg_bin).unwrap();
        let mir_ssa = session
            .ir(&IrTarget::Name("main".into()), &IrOptions::default())
            .unwrap();
        assert_eq!(mir_ssa.functions.len(), 1);
        verify_ssa(&mir_ssa.functions[0].ir).unwrap();

        let lir_raw = session
            .ir(
                &IrTarget::Name("main".into()),
                &IrOptions {
                    tier: Tier::Lir,
                    ssa: None,
                    ..IrOptions::default()
                },
            )
            .unwrap();
        assert!(!lir_raw.functions[0].is_ssa);
        verify_function(&lir_raw.functions[0].ir).unwrap();
    }
}

#[test]
fn stripped_unnamed_functions_never_borrow_previous_symbol() {
    if !tool_ok("gcc", &["--version"]) {
        eprintln!("note: gcc not available; skipped");
        return;
    }
    let dir = temp_dir("stripped_names");
    let src = dir.join("sample.c");
    let bin = dir.join("sample_stripped");
    std::fs::write(&src, SAMPLE_C).unwrap();
    let st = Command::new("gcc")
        .args(["-O0", "-s", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap();
    assert!(st.success(), "gcc -s failed");

    let out = fulg()
        .args(["ir", "--all", "--json"])
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let fns = v["functions"].as_array().unwrap();
    assert!(fns.len() >= 3);

    let mut saw_unnamed = false;
    for f in fns {
        if let Some(name) = f["name"].as_str() {
            assert!(
                !name.contains("+0x"),
                "function entry name must never fabricate sym+offset: {name}"
            );
        } else {
            saw_unnamed = true;
        }
        let body = f["body_text"].as_str().unwrap();
        for line in body.lines() {
            if line.contains("call<") || line.contains("call ") {
                assert!(
                    !line.contains("+0x"),
                    "direct call to unnamed function must not borrow previous symbol: {line}"
                );
            }
        }
    }
    assert!(
        saw_unnamed,
        "expected stripped binary to contain unnamed functions"
    );
}

#[test]
fn sccp_pruned_blocks_keep_stack_block_sp_aligned() {
    if !tool_ok("gcc", &["--version"]) {
        eprintln!("note: gcc not available; skipped");
        return;
    }
    let dir = temp_dir("sccp_block_sp");
    let src = dir.join("const_branch.c");
    let bin = dir.join("const_branch_o0");
    std::fs::write(
        &src,
        r#"
__attribute__((noinline))
int const_prune(int x) {
    int flag = 1;
    int res = x + 3;
    if (flag == 0) {
        res = res * 17 + 99;
    } else {
        res = res - 1;
    }
    return res;
}
int main(int argc, char **argv) { (void)argv; return const_prune(argc); }
"#,
    )
    .unwrap();
    let st = Command::new("gcc")
        .args(["-O0", "-fno-stack-protector", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap();
    assert!(st.success(), "gcc failed");

    let session = Session::open(&bin).unwrap();
    let rep = session
        .ir(&IrTarget::Name("const_prune".into()), &IrOptions::default())
        .unwrap();
    assert_eq!(rep.functions.len(), 1);
    let f = &rep.functions[0];
    verify_ssa(&f.ir).unwrap();
    let ms = f.mir_stats.as_ref().expect("mir_stats");
    assert!(
        ms.blocks_pruned > 0,
        "expected SCCP to prune dead branch in -O0 const_prune: {ms:?}"
    );
    let st_rep = f.stack.as_ref().expect("stack report");
    assert_eq!(
        st_rep.block_sp.len(),
        f.ir.blocks.len(),
        "block_sp length must match post-SCCP ir.blocks"
    );
    for (bi, (bsp, blk)) in st_rep.block_sp.iter().zip(f.ir.blocks.iter()).enumerate() {
        assert_eq!(bsp.block, blk.id, "block id mismatch at {bi}");
        assert_eq!(bsp.entry_va, blk.entry_va, "entry_va mismatch at {bi}");
    }
}
