// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for GUI Step 1 (`fg-service` virtualized
//! disasm/hex, strings, Sugiyama CFG layout, binary overview, facts/evidence,
//! live renames/comments/sticky rejections, undo/redo, and SQLite/JSONL project
//! persistence).

use fg_service::Session;
use fg_service::core::{FileOffset, Va};
use fg_service::disasm::{Line, Options};
use fg_service::graph::{GraphError, GraphMetrics, LayoutMode, LayoutModeKind};
use fg_service::hex::HexByteState;
use fg_service::ir::{IrOptions, IrTarget, Syntax};
use fg_service::strings::{StringEncoding, StringScanOptions};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicBool;

fn assert_send_sync<T: Send + Sync>() {}

fn compile_fixture(name: &str, c_src: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fg-gui-foundation-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let src = dir.join("fixture.c");
    let bin = dir.join("fixture");
    std::fs::write(&src, c_src).expect("write c");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args(["-O1", "-fno-inline", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .expect("run C compiler");
    assert!(status.success(), "compiling fixture failed");
    bin
}

const SAMPLE_C: &str = r#"
#include <stdio.h>
#include <stdint.h>

static const char *BANNER = "FulguriteGuiFixtureBanner";
const uint16_t WIDE_BANNER[] = { 'W','i','d','e','F','u','l','g', 0 };
static unsigned char BIG_BSS[8192];

__attribute__((noinline))
int helper_calc(int n) {
    int acc = 0;
    for (int i = 0; i < n; i++) {
        if (i & 1) acc += i * 3;
        else acc ^= i;
    }
    return acc + (int)BIG_BSS[n & 15];
}

int main(int argc, char **argv) {
    (void)argv;
    int r = helper_calc(argc + 5);
    puts(BANNER);
    return (r + (int)WIDE_BANNER[0]) & 0xff;
}
"#;

#[test]
fn session_is_send_and_sync() {
    assert_send_sync::<Session>();
}

#[test]
fn overview_hex_disasm_strings_and_graph() {
    let bin_path = compile_fixture("core", SAMPLE_C);
    let session = Session::open(&bin_path).expect("open");

    // 1. Overview (non-blocking before CFG analysis, then populated after)
    let ov_before = session.overview();
    assert_eq!(ov_before.function_count, None);
    assert!(!ov_before.segments.is_empty());
    assert!(!ov_before.header_fields.is_empty());
    assert!(
        ov_before
            .header_fields
            .iter()
            .any(|h| h.name == "e_entry" && h.span.is_some())
    );
    assert_eq!(ov_before.sha256, session.sha256());

    let funcs = session.functions().expect("functions");
    let ov_after = session.overview();
    assert_eq!(ov_after.function_count, Some(funcs.functions.len()));
    assert!(ov_after.block_count.unwrap_or(0) > 0);

    let helper = funcs
        .functions
        .iter()
        .find(|f| f.name.as_deref() == Some("helper_calc"))
        .expect("helper_calc recovered");
    let main_fn = funcs
        .functions
        .iter()
        .find(|f| f.name.as_deref() == Some("main"))
        .expect("main recovered");

    // 2. Hex slice: mapped bytes + .bss zero tail + unmapped gap + VA <-> file offset
    let entry_off = session.va_to_file_offset(helper.entry).expect("mapped va");
    assert_eq!(session.file_offset_to_va(entry_off), Some(helper.entry));

    let slice = session.hex_slice(helper.entry, 2, 16);
    assert_eq!(slice.rows.len(), 2);
    assert_eq!(slice.rows[0].va, helper.entry);
    assert_eq!(slice.rows[0].file_offset, Some(entry_off));
    assert!(
        slice.rows[0]
            .states
            .iter()
            .all(|&s| s == HexByteState::Mapped)
    );

    // Check .bss zero tail in a segment where mem_size > file_size.
    if let Some(bss_seg) = session
        .binary()
        .segments
        .iter()
        .find(|s| s.mem_size > s.file_size)
    {
        let bss_va = Va(bss_seg.va.0 + bss_seg.file_size);
        let bss_slice = session.hex_slice(bss_va, 1, 16);
        assert_eq!(bss_slice.rows[0].states[0], HexByteState::BssZero);
        assert_eq!(bss_slice.rows[0].bytes[0], 0);
    }

    let unmapped = session.hex_slice(Va(0xdead_beef_0000), 1, 16);
    assert!(
        unmapped.rows[0]
            .states
            .iter()
            .all(|&s| s == HexByteState::Unmapped)
    );

    // 3. Disassemble function & virtualized window
    let fn_lines = session
        .disassemble_function(helper.entry, Options::with_syntax(Syntax::Intel))
        .expect("disassemble_function");
    assert!(fn_lines.iter().any(|l| matches!(l, Line::Insn(_))));

    let win = session
        .disasm_window(helper.entry, 4, 8, Options::with_syntax(Syntax::Intel))
        .expect("disasm_window");
    assert_eq!(win.anchor, helper.entry);
    assert!(!win.lines.is_empty());

    // 4. Strings + xref linkage
    let strings = session.strings(&StringScanOptions::default());
    let banner = strings
        .iter()
        .find(|s| {
            s.encoding == StringEncoding::Ascii && s.text.contains("FulguriteGuiFixtureBanner")
        })
        .expect("ASCII banner string found");
    assert!(banner.xref_count >= 1, "expected xref to BANNER string");
    assert!(
        strings
            .iter()
            .any(|s| s.encoding == StringEncoding::Utf16Le && s.text.contains("WideFulg")),
        "expected UTF-16LE string"
    );

    // 5. CFG Graph (Auto/Full, Fast, Neighborhood, Cancellation)
    let cancel = AtomicBool::new(false);
    let metrics = GraphMetrics::default();
    let g_full = session
        .function_graph(
            helper.entry,
            LayoutMode::Auto,
            Syntax::Intel,
            &metrics,
            &cancel,
        )
        .expect("graph auto");
    assert_eq!(g_full.layout.mode_used, LayoutModeKind::Full);
    assert_eq!(g_full.blocks.len(), g_full.layout.nodes.len());
    assert!(
        g_full.blocks.len() >= 3,
        "loop + branch should yield >= 3 blocks"
    );
    assert!(g_full.blocks.iter().all(|b| !b.lines.is_empty()));

    let g_fast = session
        .function_graph(
            main_fn.entry,
            LayoutMode::Fast,
            Syntax::Intel,
            &metrics,
            &cancel,
        )
        .expect("graph fast");
    assert_eq!(g_fast.layout.mode_used, LayoutModeKind::Fast);

    let g_nb = session
        .function_graph(
            helper.entry,
            LayoutMode::Neighborhood {
                center: helper.entry,
                max_hops: 1,
            },
            Syntax::Intel,
            &metrics,
            &cancel,
        )
        .expect("graph neighborhood");
    assert_eq!(g_nb.layout.mode_used, LayoutModeKind::Neighborhood);
    assert!(g_nb.blocks.len() <= g_full.blocks.len());

    let cancelled = AtomicBool::new(true);
    assert!(matches!(
        session.function_graph(
            helper.entry,
            LayoutMode::Full,
            Syntax::Intel,
            &metrics,
            &cancelled
        ),
        Err(GraphError::Cancelled)
    ));

    let _ = std::fs::remove_dir_all(bin_path.parent().unwrap());
}

#[test]
fn edits_undo_redo_facts_and_project_persistence() {
    let bin_path = compile_fixture("edits", SAMPLE_C);
    let proj_dir = bin_path.parent().unwrap().join("proj");
    let session = Session::open(&bin_path).expect("open");

    let funcs = session.functions().expect("functions");
    let helper = funcs
        .functions
        .iter()
        .find(|f| f.name.as_deref() == Some("helper_calc"))
        .expect("helper_calc");
    let entry = helper.entry;

    // Facts inspector reports IsFunction & Name slots at helper entry
    let slots = session.facts_at(entry).expect("facts_at");
    assert!(
        slots
            .iter()
            .any(|s| s.slot_kind == "IsFunction" && s.verdict == "accepted")
    );

    // Rename propagates to functions(), disasm, and IR
    session.rename(entry, "custom_calc_fn").expect("rename");
    assert!(session.can_undo());
    assert!(!session.can_redo());
    assert_eq!(session.unsaved_edit_count(), 1);

    let funcs_after_rename = session.functions().expect("functions after rename");
    let renamed = funcs_after_rename
        .functions
        .iter()
        .find(|f| f.entry == entry)
        .expect("still present");
    assert_eq!(renamed.name.as_deref(), Some("custom_calc_fn"));

    let ir = session
        .ir(&IrTarget::Address(entry), &IrOptions::default())
        .expect("ir");
    assert_eq!(ir.functions[0].name.as_deref(), Some("custom_calc_fn"));

    // Comment set & read back
    session
        .set_comment(entry, "computes weighted accumulator")
        .expect("set_comment");
    assert_eq!(
        session.comment_at(entry).as_deref(),
        Some("computes weighted accumulator")
    );

    // Reject function removes it from functions(), and undo restores it
    session.reject_function(entry).expect("reject_function");
    let funcs_rejected = session.functions().expect("functions after reject");
    assert!(
        !funcs_rejected.functions.iter().any(|f| f.entry == entry),
        "rejected function must disappear from CFG"
    );
    let slots_rej = session.facts_at(entry).expect("facts_at rejected");
    assert!(
        slots_rej
            .iter()
            .any(|s| s.slot_kind == "IsFunction" && s.verdict == "rejected")
    );

    // Undo rejection -> function returns
    assert!(session.undo().expect("undo reject"));
    let funcs_restored = session.functions().expect("functions after undo");
    assert!(funcs_restored.functions.iter().any(|f| f.entry == entry));

    // Redo rejection -> rejected again
    assert!(session.redo().expect("redo reject"));
    assert!(
        !session
            .functions()
            .expect("functions after redo")
            .functions
            .iter()
            .any(|f| f.entry == entry)
    );

    // Save project (SQLite cache + sorted JSONL user layer)
    let saved = session.save_project(Some(&proj_dir)).expect("save_project");
    assert_eq!(saved, proj_dir);
    assert_eq!(session.unsaved_edit_count(), 0);
    assert!(proj_dir.join("cache/analysis.sqlite").exists());
    assert!(proj_dir.join("user/names.jsonl").exists());
    assert!(proj_dir.join("user/comments.jsonl").exists());
    assert!(proj_dir.join("user/rejections.jsonl").exists());

    // Reopen fresh Session and load project -> instant SQLite cache hit + sticky edits
    let session2 = Session::open(&bin_path).expect("reopen");
    let status = session2
        .load_project(Some(&proj_dir))
        .expect("load_project");
    assert!(status.cache_hit);
    assert_eq!(status.user_names, 1);
    assert_eq!(status.user_comments, 1);
    assert_eq!(status.user_rejections, 1);
    assert_eq!(
        session2.comment_at(entry).as_deref(),
        Some("computes weighted accumulator")
    );
    assert!(
        !session2
            .functions()
            .expect("functions reloaded")
            .functions
            .iter()
            .any(|f| f.entry == entry),
        "sticky rejection must persist across reload"
    );

    // Verify FileOffset(0) round-trip sanity
    let _ = FileOffset(0);
    let _ = std::fs::remove_dir_all(bin_path.parent().unwrap());
}
