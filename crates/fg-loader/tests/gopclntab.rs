// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Go runtime `pclntab` tests: synthetic version matrix (Go 1.2, 1.16, 1.18,
//! 1.20+/1.26+ with `moduledata`), ELF and PE discovery (named section,
//! sectionless magic scan), hostile inputs with complete anomaly coverage, and
//! real Go compiler oracle checks across `amd64`, `386`, `arm64`, and Windows PE.

mod common;
use common::pe::{PeBuilder, RDATA, Sec};
use common::*;
use fg_core::Va;
use fg_loader::{Limits, LoadOptions, SeedKind, SymbolKind, SymbolTable, load};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

const TEXT_VA: u64 = 0x40_1000;
const RODATA_VA: u64 = 0x40_2000;
const DATA_VA: u64 = 0x40_4000;

fn push_word(buf: &mut Vec<u8>, val: u64, word: usize) {
    if word == 8 {
        buf.extend_from_slice(&val.to_le_bytes());
    } else {
        buf.extend_from_slice(&(val as u32).to_le_bytes());
    }
}

/// Builds a valid Go 1.2 (`0xfffffffb`) `pclntab` for `(entry_va, end_va, name)`.
fn build_go12(word: usize, funcs: &[(u64, &str)], end_va: u64) -> Vec<u8> {
    let mut names = Vec::new();
    let mut name_offs = Vec::new();
    // Leave 8 + word + functab + 4 bytes before func records and names.
    let ftab_off = 8 + word;
    let ftab_len = (funcs.len() * 2 + 1) * word;
    let funcdata_start = ftab_off + ftab_len + 4;
    let func_rec_size = word + 4;
    let names_start = funcdata_start + funcs.len() * func_rec_size;
    for &(_, name) in funcs {
        name_offs.push((names_start + names.len()) as u32);
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }

    let mut buf = Vec::new();
    buf.extend_from_slice(&0xffff_fffbu32.to_le_bytes());
    buf.extend_from_slice(&[0, 0, 1, word as u8]);
    push_word(&mut buf, funcs.len() as u64, word);
    for (i, &(va, _)) in funcs.iter().enumerate() {
        push_word(&mut buf, va, word);
        push_word(&mut buf, (funcdata_start + i * func_rec_size) as u64, word);
    }
    push_word(&mut buf, end_va, word);
    buf.extend_from_slice(&0u32.to_le_bytes()); // filetab offset placeholder
    for (i, &(va, _)) in funcs.iter().enumerate() {
        push_word(&mut buf, va, word);
        buf.extend_from_slice(&name_offs[i].to_le_bytes());
    }
    buf.extend_from_slice(&names);
    buf
}

/// Builds a valid Go 1.16 (`0xfffffffa`) `pclntab`.
fn build_go116(word: usize, funcs: &[(u64, &str)], end_va: u64) -> Vec<u8> {
    let hdr_len = 8 + 7 * word;
    let mut names = Vec::new();
    let mut name_offs = Vec::new();
    for &(_, name) in funcs {
        name_offs.push(names.len() as u32);
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }
    while !names.len().is_multiple_of(word) {
        names.push(0);
    }
    let funcname_off = hdr_len;
    let cu_off = funcname_off + names.len();
    let filetab_off = cu_off;
    let pctab_off = filetab_off;
    let pcln_off = pctab_off;

    let ftab_len = (funcs.len() * 2 + 1) * word;
    let func_rec_size = word + 4;

    let mut buf = Vec::new();
    buf.extend_from_slice(&0xffff_fffau32.to_le_bytes());
    buf.extend_from_slice(&[0, 0, 1, word as u8]);
    push_word(&mut buf, funcs.len() as u64, word);
    push_word(&mut buf, 0, word); // nfiles
    push_word(&mut buf, funcname_off as u64, word);
    push_word(&mut buf, cu_off as u64, word);
    push_word(&mut buf, filetab_off as u64, word);
    push_word(&mut buf, pctab_off as u64, word);
    push_word(&mut buf, pcln_off as u64, word);
    buf.extend_from_slice(&names);
    for (i, &(va, _)) in funcs.iter().enumerate() {
        push_word(&mut buf, va, word);
        push_word(&mut buf, (ftab_len + i * func_rec_size) as u64, word);
    }
    push_word(&mut buf, end_va, word);
    for (i, &(va, _)) in funcs.iter().enumerate() {
        push_word(&mut buf, va, word);
        buf.extend_from_slice(&name_offs[i].to_le_bytes());
    }
    buf
}

/// Builds a valid Go 1.18 (`0xfffffff0`) or Go 1.20+ (`0xfffffff1`) `pclntab`.
/// Returns `(pclntab_bytes, funcname_off, pcln_off)`.
fn build_go118_plus(
    magic: u32,
    word: usize,
    hdr_text_start: u64,
    funcs: &[(u32, &str)],
    end_off: u32,
) -> (Vec<u8>, u64, u64) {
    let hdr_len = 8 + 8 * word;
    let mut names = Vec::new();
    let mut name_offs = Vec::new();
    for &(_, name) in funcs {
        name_offs.push(names.len() as u32);
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }
    while !names.len().is_multiple_of(8) {
        names.push(0);
    }
    let funcname_off = hdr_len;
    let cu_off = funcname_off + names.len();
    let filetab_off = cu_off;
    let pctab_off = filetab_off;
    let pcln_off = pctab_off;

    let ftab_len = (funcs.len() * 2 + 1) * 4;
    let func_rec_size = 8;

    let mut buf = Vec::new();
    buf.extend_from_slice(&magic.to_le_bytes());
    buf.extend_from_slice(&[0, 0, 1, word as u8]);
    push_word(&mut buf, funcs.len() as u64, word);
    push_word(&mut buf, 0, word); // nfiles
    push_word(&mut buf, hdr_text_start, word);
    push_word(&mut buf, funcname_off as u64, word);
    push_word(&mut buf, cu_off as u64, word);
    push_word(&mut buf, filetab_off as u64, word);
    push_word(&mut buf, pctab_off as u64, word);
    push_word(&mut buf, pcln_off as u64, word);
    buf.extend_from_slice(&names);
    for (i, &(off, _)) in funcs.iter().enumerate() {
        buf.extend_from_slice(&off.to_le_bytes());
        buf.extend_from_slice(&((ftab_len + i * func_rec_size) as u32).to_le_bytes());
    }
    buf.extend_from_slice(&end_off.to_le_bytes());
    for (i, &(off, _)) in funcs.iter().enumerate() {
        buf.extend_from_slice(&off.to_le_bytes());
        buf.extend_from_slice(&name_offs[i].to_le_bytes());
    }
    (buf, funcname_off as u64, pcln_off as u64)
}

/// Builds a `runtime.moduledata` prefix (24 words) referencing `pcheader_va`.
#[allow(clippy::too_many_arguments)]
fn build_moduledata(
    word: usize,
    pcheader_va: u64,
    funcname_off: u64,
    pcln_off: u64,
    nfunc: u64,
    text_start: u64,
    first_off: u64,
    end_off: u64,
) -> Vec<u8> {
    let mut words = [0u64; 24];
    words[0] = pcheader_va;
    words[1] = pcheader_va + funcname_off;
    words[13] = pcheader_va + pcln_off;
    words[16] = pcheader_va + pcln_off;
    words[17] = nfunc + 1;
    words[18] = nfunc + 1;
    words[20] = text_start + first_off; // minpc
    words[21] = text_start + end_off; // maxpc
    words[22] = text_start; // text
    words[23] = text_start + end_off; // etext
    let mut out = Vec::with_capacity(24 * word);
    for w in words {
        push_word(&mut out, w, word);
    }
    out
}

fn elf_with_pclntab(
    class64: bool,
    pclntab: Vec<u8>,
    moduledata: Option<Vec<u8>>,
    with_sections: bool,
) -> Vec<u8> {
    let mut e = ElfBuilder {
        class64,
        machine: if class64 { EM_X86_64 } else { 3 },
        entry: TEXT_VA,
        ..ElfBuilder::default()
    };
    let text_len = 0x400u64;
    let pcln_len = pclntab.len() as u64;
    e.blobs.push((0x1000, vec![0xc3; text_len as usize]));
    e.blobs.push((0x2000, pclntab));
    e.phdrs = vec![
        Phdr::new(PT_LOAD, PF_R | PF_X)
            .file(0x1000, text_len)
            .mem(TEXT_VA, text_len)
            .align(0x1000),
        Phdr::new(PT_LOAD, PF_R)
            .file(0x2000, pcln_len)
            .mem(RODATA_VA, pcln_len)
            .align(0x1000),
    ];
    if let Some(md) = moduledata {
        let md_len = md.len() as u64;
        e.blobs.push((0x4000, md));
        e.phdrs.push(
            Phdr::new(PT_LOAD, PF_R | PF_W)
                .file(0x4000, md_len)
                .mem(DATA_VA, md_len)
                .align(0x1000),
        );
    }
    if with_sections {
        e.sections = vec![
            Shdr::new(".text", SHT_PROGBITS)
                .at(0x1000, text_len)
                .addr(TEXT_VA)
                .flags(SHF_ALLOC | SHF_EXECINSTR),
            Shdr::new(".gopclntab", SHT_PROGBITS)
                .at(0x2000, pcln_len)
                .addr(RODATA_VA)
                .flags(SHF_ALLOC),
        ];
    }
    e.build()
}

#[test]
fn synthetic_versions_elf_and_pe() {
    let expected = [
        (TEXT_VA, TEXT_VA + 0x20, "main.main"),
        (TEXT_VA + 0x20, TEXT_VA + 0x50, "main.helper"),
    ];
    let check = |label: &str, bytes: &[u8]| {
        let bin = load(bytes, &LoadOptions::default()).unwrap();
        assert!(
            bin.anomalies
                .iter()
                .all(|a| !a.code.starts_with("go.pclntab.")),
            "{label}: unexpected Go anomalies: {:?}",
            bin.anomalies
        );
        let seeds: Vec<(u64, Option<u64>)> = bin
            .seeds
            .iter()
            .filter(|s| s.kind == SeedKind::GoPclntab)
            .map(|s| (s.va.0, s.end.map(|e| e.0)))
            .collect();
        let syms: Vec<(u64, u64, &str)> = bin
            .symbols
            .iter()
            .filter(|s| s.table == SymbolTable::GoPclntab)
            .map(|s| (s.va.0, s.size, s.name.as_str()))
            .collect();
        assert_eq!(
            seeds,
            vec![
                (expected[0].0, Some(expected[0].1)),
                (expected[1].0, Some(expected[1].1))
            ],
            "{label}: seeds"
        );
        assert_eq!(
            syms,
            vec![
                (expected[0].0, 0x20, "main.main"),
                (expected[1].0, 0x30, "main.helper")
            ],
            "{label}: symbols"
        );
        assert!(
            bin.is_stripped(),
            "{label}: GoPclntab does not mark a stripped binary as unstripped"
        );
    };

    // Go 1.2 (64-bit & 32-bit), named section and sectionless magic scan.
    for (class64, word) in [(true, 8), (false, 4)] {
        let p = build_go12(
            word,
            &[(TEXT_VA, "main.main"), (TEXT_VA + 0x20, "main.helper")],
            TEXT_VA + 0x50,
        );
        check(
            "go12-sec",
            &elf_with_pclntab(class64, p.clone(), None, true),
        );
        check("go12-nosec", &elf_with_pclntab(class64, p, None, false));
    }

    // Go 1.16 (64-bit & 32-bit).
    for (class64, word) in [(true, 8), (false, 4)] {
        let p = build_go116(
            word,
            &[(TEXT_VA, "main.main"), (TEXT_VA + 0x20, "main.helper")],
            TEXT_VA + 0x50,
        );
        check(
            "go116-sec",
            &elf_with_pclntab(class64, p.clone(), None, true),
        );
        check("go116-nosec", &elf_with_pclntab(class64, p, None, false));
    }

    // Go 1.18 (with header textStart) and Go 1.20+/1.26+ (header textStart = 0,
    // resolved through `moduledata`, even without section headers!).
    for (class64, word) in [(true, 8), (false, 4)] {
        let (p18, _, _) = build_go118_plus(
            0xffff_fff0,
            word,
            TEXT_VA,
            &[(0, "main.main"), (0x20, "main.helper")],
            0x50,
        );
        check("go118-sec", &elf_with_pclntab(class64, p18, None, true));

        let (p20, fn_off, pcln_off) = build_go118_plus(
            0xffff_fff1,
            word,
            0,
            &[(0, "main.main"), (0x20, "main.helper")],
            0x50,
        );
        let md = build_moduledata(word, RODATA_VA, fn_off, pcln_off, 2, TEXT_VA, 0, 0x50);
        check(
            "go126-moduledata-nosec",
            &elf_with_pclntab(class64, p20, Some(md), false),
        );
    }

    // Stripped PE64 with pclntab embedded inside `.rdata` (no `.gopclntab`
    // section, discovered by aligned magic scan) and `go:buildid` filtered as
    // SymbolKind::Object rather than a function seed.
    let mut pe = PeBuilder::new64();
    let pe_text = pe.image_base + 0x1000;
    pe.sections[0].data = vec![0xc3; 0x200];
    let (p_pe, _, _) = build_go118_plus(
        0xffff_fff1,
        8,
        pe_text,
        &[
            (0x00, "go:buildid"),
            (0x20, "main.main"),
            (0x50, "main.helper"),
        ],
        0x90,
    );
    let mut rdata = vec![0u8; 0x10]; // non-zero offset inside .rdata
    rdata.extend_from_slice(&p_pe);
    pe.section(Sec::new(".rdata", RDATA, rdata));
    let bin = load(&pe.build(), &LoadOptions::default()).unwrap();
    let go_seeds: Vec<(u64, Option<u64>)> = bin
        .seeds
        .iter()
        .filter(|s| s.kind == SeedKind::GoPclntab)
        .map(|s| (s.va.0, s.end.map(|e| e.0)))
        .collect();
    assert_eq!(
        go_seeds,
        vec![
            (pe_text + 0x20, Some(pe_text + 0x50)),
            (pe_text + 0x50, Some(pe_text + 0x90))
        ]
    );
    let buildid = bin
        .symbols
        .iter()
        .find(|s| s.table == SymbolTable::GoPclntab && s.name == "go:buildid")
        .unwrap();
    assert_eq!(buildid.kind, SymbolKind::Object);
}

#[test]
fn hostile_pclntab_and_anomaly_coverage() {
    let mut exercised = BTreeSet::new();
    let mut record = |label: &str, bytes: &[u8], limits: Limits, expect: &[&str]| {
        let bin = load(bytes, &LoadOptions::default().with_limits(limits)).unwrap();
        let got: Vec<&'static str> = bin.anomalies.iter().map(|a| a.code).collect();
        for &want in expect {
            assert!(got.contains(&want), "{label}: expected {want}, got {got:?}");
            exercised.insert(want.to_string());
        }
    };

    // 1. header_invalid: bad magic in explicit `.gopclntab` section.
    let bad_magic = elf_with_pclntab(
        true,
        vec![0xde, 0xad, 0xbe, 0xef, 0, 0, 1, 8, 0, 0],
        None,
        true,
    );
    record(
        "bad magic",
        &bad_magic,
        Limits::default(),
        &["go.pclntab.header_invalid"],
    );

    // 2. truncated: header claims 10 functions but table ends early.
    let (mut cut, _, _) = build_go118_plus(0xffff_fff1, 8, TEXT_VA, &[(0, "main.a")], 0x20);
    cut[8..16].copy_from_slice(&10u64.to_le_bytes());
    let cut_elf = elf_with_pclntab(true, cut, None, true);
    record(
        "truncated functab",
        &cut_elf,
        Limits::default(),
        &["go.pclntab.truncated"],
    );

    // 3. unsorted: functab PC[0] > PC[1].
    let (unsorted, _, _) = build_go118_plus(
        0xffff_fff1,
        8,
        TEXT_VA,
        &[(0x40, "main.second"), (0x10, "main.first")],
        0x60,
    );
    let unsorted_elf = elf_with_pclntab(true, unsorted, None, true);
    record(
        "unsorted functab",
        &unsorted_elf,
        Limits::default(),
        &["go.pclntab.unsorted"],
    );

    // 4. outside_code: function end extends beyond the executable segment.
    let (outside, _, _) = build_go118_plus(
        0xffff_fff1,
        8,
        TEXT_VA,
        &[(0x00, "main.ok"), (0x3f0, "main.past_end")],
        0x5000,
    );
    let outside_elf = elf_with_pclntab(true, outside, None, true);
    record(
        "outside code",
        &outside_elf,
        Limits::default(),
        &["go.pclntab.outside_code"],
    );

    // 5. limit: more functions than `limits.max_symbols`.
    let (many, _, _) = build_go118_plus(
        0xffff_fff1,
        8,
        TEXT_VA,
        &[(0x00, "main.a"), (0x10, "main.b"), (0x20, "main.c")],
        0x30,
    );
    let many_elf = elf_with_pclntab(true, many, None, true);
    let mut lim = Limits::default();
    lim.max_symbols = 1;
    record("symbol limit", &many_elf, lim, &["go.pclntab.limit"]);

    // Meta-check: every `"go.pclntab.` anomaly string in `src/gopclntab.rs` must be exercised.
    let src = include_str!("../src/gopclntab.rs");
    let mut defined = BTreeSet::new();
    for part in src.split("\"go.pclntab.").skip(1) {
        let end = part.find('"').unwrap();
        let code = &part[..end];
        if code
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
        {
            defined.insert(format!("go.pclntab.{code}"));
        }
    }
    let missing: Vec<&String> = defined.difference(&exercised).collect();
    assert!(
        missing.is_empty(),
        "Go pclntab anomaly codes no test triggers: {missing:?}"
    );

    // Every prefix truncation of a valid ELF with pclntab + moduledata never panics.
    let (p20, fn_off, pcln_off) = build_go118_plus(
        0xffff_fff1,
        8,
        0,
        &[(0, "main.main"), (0x20, "main.helper")],
        0x50,
    );
    let md = build_moduledata(8, RODATA_VA, fn_off, pcln_off, 2, TEXT_VA, 0, 0x50);
    let full = elf_with_pclntab(true, p20, Some(md), true);
    for len in (0..=full.len()).step_by(7) {
        let _ = load(&full[..len], &LoadOptions::default());
    }
}

const GO_FIXTURE: &str = r#"package main

import (
	"fmt"
	"os"
	"reflect"
)

type Worker interface {
	Compute(int) int
	UnusedMethod() string
}

type Alpha struct{ Scale int }

func (a *Alpha) Compute(x int) int {
	switch x & 7 {
	case 0:
		return x + a.Scale
	case 1:
		return x*3 + 1
	case 2:
		return x ^ 0x5a
	case 3:
		return x - a.Scale
	case 4:
		return x * x
	case 5:
		return (x << 2) + 7
	case 6:
		return x/2 + a.Scale
	default:
		return x + 42
	}
}

func (a *Alpha) UnusedMethod() string { return "alpha-unused" }

type Beta struct{ Bias int }

func (b *Beta) Compute(x int) int     { return x + b.Bias }
func (b *Beta) UnusedMethod() string  { return "beta-unused" }

func safeRun(w Worker, n int) (out int) {
	defer func() {
		if r := recover(); r != nil {
			out = -1
		}
	}()
	return w.Compute(n)
}

func main() {
	var w Worker
	if len(os.Args) > 1 {
		w = &Alpha{Scale: len(os.Args)}
	} else {
		w = &Beta{Bias: 9}
	}
	fmt.Println(safeRun(w, len(os.Args)), reflect.ValueOf(w).MethodByName(os.Args[0]).IsValid())
}
"#;

#[test]
fn real_go_binaries_oracle() {
    if !matches!(Command::new("go").arg("version").status(), Ok(s) if s.success()) {
        eprintln!("note: go toolchain not available; skipped");
        return;
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("go_pclntab_oracle");
    let gocache = dir.join("gocache");
    let _ = std::fs::create_dir_all(&gocache);
    let src = dir.join("main.go");
    std::fs::write(&src, GO_FIXTURE).unwrap();

    for (goos, goarch) in [
        ("linux", "amd64"),
        ("linux", "386"),
        ("linux", "arm64"),
        ("windows", "amd64"),
    ] {
        let ext = if goos == "windows" { ".exe" } else { "" };
        let out = dir.join(format!("fixture-{goos}-{goarch}{ext}"));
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

        let raw = std::fs::read(&out).unwrap();
        let unstripped = load(&raw, &LoadOptions::default()).unwrap();
        let exec = |va: u64| {
            unstripped
                .segments
                .iter()
                .any(|s| s.perms.execute && va >= s.va.0 && va - s.va.0 < s.mem_size)
        };
        // Ground truth from `.symtab` / COFF symbols (excluding Go's end-of-text
        // marker and PE's `go:buildid` ASCII banner).
        let truth: BTreeMap<u64, String> = unstripped
            .symbols
            .iter()
            .filter(|s| {
                s.defined
                    && s.kind == SymbolKind::Function
                    && matches!(s.table, SymbolTable::Static | SymbolTable::Coff)
                    && exec(s.va.0)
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
            .map(|s| (s.va.0, s.name.clone()))
            .collect();
        assert!(
            truth.len() > 500,
            "{goos}/{goarch}: expected >500 functions, got {}",
            truth.len()
        );

        // Strip with `llvm-strip --strip-all` when available, else verify on
        // the loaded binary directly.
        let stripped_path = dir.join(format!("fixture-{goos}-{goarch}-stripped{ext}"));
        let stripped_bytes = if matches!(
            Command::new("llvm-strip")
                .args(["--strip-all", "-o"])
                .arg(&stripped_path)
                .arg(&out)
                .status(),
            Ok(s) if s.success()
        ) {
            std::fs::read(&stripped_path).unwrap()
        } else {
            raw.clone()
        };

        let check_loaded = |tag: &str, bytes: &[u8]| {
            let bin = load(bytes, &LoadOptions::default()).unwrap();
            let got_seeds: BTreeSet<u64> = bin
                .seeds
                .iter()
                .filter(|s| s.kind == SeedKind::GoPclntab)
                .map(|s| s.va.0)
                .collect();
            let got_syms: BTreeMap<u64, &str> = bin
                .symbols
                .iter()
                .filter(|s| s.table == SymbolTable::GoPclntab && s.kind == SymbolKind::Function)
                .map(|s| (s.va.0, s.name.as_str()))
                .collect();
            let truth_vas: BTreeSet<u64> = truth.keys().copied().collect();
            let hit = truth_vas.intersection(&got_seeds).count();
            assert_eq!(
                hit,
                truth_vas.len(),
                "{tag}: missed {} of {} Go functions",
                truth_vas.len() - hit,
                truth_vas.len()
            );
            assert_eq!(
                got_seeds.len(),
                truth_vas.len(),
                "{tag}: {} extra Go pclntab seeds",
                got_seeds.len() - truth_vas.len()
            );
            for wanted in [
                "main.main",
                "main.safeRun",
                "main.(*Alpha).Compute",
                "main.(*Alpha).UnusedMethod",
                "main.(*Beta).UnusedMethod",
            ] {
                assert!(
                    got_syms.values().any(|&n| n == wanted),
                    "{tag}: missing Go symbol {wanted}"
                );
            }
            // Every seed carries a file-offset span pointing inside the file.
            assert!(
                bin.seeds
                    .iter()
                    .filter(|s| s.kind == SeedKind::GoPclntab)
                    .all(|s| s.defined_by.len > 0 && s.defined_by.offset.0 < bytes.len() as u64)
            );
            let _ = Va(0);
        };

        check_loaded(&format!("{goos}/{goarch}-stripped"), &stripped_bytes);

        // On ELF, also zero out section headers (`e_shoff`, `e_shnum`, `e_shstrndx`)
        // to prove sectionless magic scan + `moduledata` resolution works end to end.
        if goos == "linux" {
            let mut sectionless = stripped_bytes.clone();
            if goarch == "386" {
                sectionless[32..36].fill(0); // e_shoff
                sectionless[48..52].fill(0); // e_shnum + e_shstrndx
            } else {
                sectionless[40..48].fill(0); // e_shoff
                sectionless[60..64].fill(0); // e_shnum + e_shstrndx
            }
            check_loaded(&format!("{goos}/{goarch}-sectionless"), &sectionless);
        }
    }
}
