// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Text rendering of `fulg ir` reports.

use fg_service::facts::{Bucket, CfaStatus, StackSlotKind};
use fg_service::ir::{IrFunctionReport, IrStackReport, Tier};
use std::fmt::Write;

/// Formats a confidence value rounded down to 2 decimal places so `0.999` is
/// never displayed as `1.00`.
fn fmt_conf(confidence: f32, bucket: Bucket) -> String {
    format!("{:.2} {:?}", (confidence * 100.0).floor() / 100.0, bucket)
}

fn tier_name(t: Tier) -> &'static str {
    match t {
        Tier::Lir => "lir",
        Tier::Mir => "mir",
    }
}

fn cfa_name(s: CfaStatus) -> &'static str {
    match s {
        CfaStatus::Verified => "verified",
        CfaStatus::Mismatch => "MISMATCH",
        CfaStatus::Unavailable => "unavailable",
    }
}

fn slot_role_name(k: StackSlotKind) -> &'static str {
    match k {
        StackSlotKind::Local => "local",
        StackSlotKind::SavedReg => "saved_reg",
        StackSlotKind::ReturnAddr => "ret_addr",
        StackSlotKind::IncomingArg => "in_arg",
        StackSlotKind::OutgoingArg => "out_arg",
        StackSlotKind::ShadowSpace => "shadow",
    }
}

/// Renders one [`IrFunctionReport`] to human-readable text.
pub fn render_function(o: &mut String, r: &IrFunctionReport, show_stack: bool, show_explain: bool) {
    let title = r
        .name
        .as_deref()
        .map_or_else(|| format!("sub_{:x}", r.entry.0), str::to_string);
    let ssa_str = if r.is_ssa { "ssa" } else { "no-ssa" };
    let _ = write!(
        o,
        "fn {title} @ {:#x}  [{}, {}, {}-bit]",
        r.entry.0,
        tier_name(r.tier),
        ssa_str,
        r.ptr_width
    );
    if let Some(from) = r.resolved_from {
        let _ = write!(o, "  (from {from})");
    }
    if r.no_return {
        o.push_str("  [no return]");
    }
    o.push('\n');

    let _ = writeln!(
        o,
        "  function:  {} ({})",
        fmt_conf(r.confidence, r.bucket),
        r.found_by
    );

    if let Some(conv) = &r.calling_conv {
        let _ = write!(
            o,
            "  abi:       {} ({}, {:?})",
            conv.name,
            fmt_conf(conv.confidence, conv.bucket),
            conv.status
        );
        if let Some(cleanup) = conv.callee_cleanup
            && cleanup > 0
        {
            let _ = write!(o, ", callee cleanup +{cleanup:#x}");
        }
        o.push('\n');
    }

    if let Some(st) = &r.stack {
        let fp = if st.uses_fp { "yes" } else { "no" };
        let bal = if st.balanced { "yes" } else { "NO" };
        let _ = write!(
            o,
            "  frame:     {:#x} bytes, fp: {fp}, balanced: {bal}, cfa: {}",
            st.frame_size,
            cfa_name(st.cfa_status)
        );
        if st.cfa_points_checked > 0 {
            let _ = write!(o, " ({} pts)", st.cfa_points_checked);
        }
        if st.has_dynamic_alloc {
            o.push_str(" [dynamic alloc]");
        }
        if st.has_realignment {
            o.push_str(" [realigned]");
        }
        o.push('\n');
    }

    let live_insts: usize = r.ir.blocks.iter().map(|b| b.insts.len()).sum();
    let _ = write!(
        o,
        "  pipeline:  {} lifted ({} intrinsics) -> {} blocks, {} insts",
        r.lift_stats.insns_lifted,
        r.lift_stats.intrinsics,
        r.ir.blocks.len(),
        live_insts
    );
    if let Some(ms) = &r.mir_stats {
        let _ = write!(
            o,
            " ({} slots promoted, {} flag/slice/arith folds, {} const/rodata/branch folds, {} DCE)",
            ms.slots_promoted,
            ms.flags_folded + ms.slices_folded + ms.arith_folded,
            ms.consts_folded + ms.rodata_loads_folded + ms.branches_folded + ms.switches_folded,
            ms.dce_removed
        );
    }
    o.push('\n');

    if let Some(st) = &r.stack {
        for d in &st.diagnostics {
            let _ = write!(o, "  ! {} (bb{}", d.code, d.block.0);
            if let Some(va) = d.va {
                let _ = write!(o, " @{va}");
            }
            let _ = writeln!(o, "): {}", d.message);
        }
        if show_stack {
            render_stack_details(o, st);
        }
    }

    o.push_str(&r.body_text);

    if show_explain {
        let _ = writeln!(o, "explain ({} rewrites):", r.explain.len());
        for entry in &r.explain {
            let _ = write!(o, "  [{}]", entry.pass);
            if let Some(bb) = entry.block {
                let _ = write!(o, " bb{}", bb.0);
            }
            if !entry.insns.is_empty() {
                let vas: Vec<String> = entry.insns.iter().map(|v| format!("{v}")).collect();
                let _ = write!(o, " @{}", vas.join(","));
            }
            let _ = writeln!(o, ": {}", entry.reason);
            let _ = writeln!(o, "    - {}", entry.before);
            let _ = writeln!(o, "    + {}", entry.after);
        }
    }
}

fn render_stack_details(o: &mut String, st: &IrStackReport) {
    let _ = writeln!(
        o,
        "stack frame (min_sp={:+#x}, {} slots, {} blocks):",
        st.min_sp_delta,
        st.slots.len(),
        st.block_sp.len()
    );
    if !st.slots.is_empty() {
        let _ = writeln!(
            o,
            "  {:<12} {:>4}  {:<10} {:<8} {:<16} {:>7}  {:<14} Promoted",
            "Offset", "Size", "Role", "Saved", "Flags", "R/W", "First VA"
        );
        for s in &st.slots {
            let off = match s.aligned_base {
                Some(a) => format!("a{a}:{:+#x}", s.offset),
                None => format!("{:+#x}", s.offset),
            };
            let saved = s.saved_reg.as_deref().unwrap_or("-");
            let mut flags = Vec::new();
            if s.escaped {
                flags.push("escaped");
            }
            if s.overlapping {
                flags.push("overlap");
            }
            let flags_s = if flags.is_empty() {
                "-".to_string()
            } else {
                flags.join(",")
            };
            let rw = format!("{}/{}", s.read_count, s.write_count);
            let first = s
                .first_va
                .map_or_else(|| "-".to_string(), |v| format!("{v}"));
            let promoted = s.promoted_to.as_deref().unwrap_or("-");
            let _ = writeln!(
                o,
                "  {:<12} {:>4}  {:<10} {:<8} {:<16} {:>7}  {:<14} {}",
                off,
                s.size,
                slot_role_name(s.role),
                saved,
                flags_s,
                rw,
                first,
                promoted
            );
        }
    }
    if !st.block_sp.is_empty() {
        let _ = writeln!(o, "  block sp:");
        for b in &st.block_sp {
            let va_s = b.entry_va.map_or_else(String::new, |v| format!(" @{v}"));
            let _ = writeln!(
                o,
                "    bb{}{va_s}: {} -> {}",
                b.block.0, b.entry_sp, b.exit_sp
            );
        }
    }
}
