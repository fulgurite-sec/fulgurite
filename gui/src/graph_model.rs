// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust `QAbstractListModel`s (`GraphNodeListModel`, `GraphStubListModel`)
//! and batched GPU SVG cubic-Bezier path builder for the interactive CFG Graph.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!(<QtCore/QAbstractListModel>);
        type QAbstractListModel;

        include!("cxx-qt-lib/qbytearray.h");
        type QByteArray = cxx_qt_lib::QByteArray;

        include!("cxx-qt-lib/qhash.h");
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;

        include!("cxx-qt-lib/qmodelindex.h");
        type QModelIndex = cxx_qt_lib::QModelIndex;

        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;

        include!("cxx-qt-lib/qvariant.h");
        type QVariant = cxx_qt_lib::QVariant;
    }

    #[auto_cxx_name]
    unsafe extern "RustQt" {
        // ==================== GraphNodeListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        #[qproperty(f64, bounds_width)]
        #[qproperty(f64, bounds_height)]
        #[qproperty(QString, function_name)]
        #[qproperty(QString, function_entry_hex)]
        #[qproperty(QString, content_mode)]
        #[qproperty(QString, mode_used)]
        #[qproperty(i32, total_blocks)]
        #[qproperty(i32, shown_blocks)]
        #[qproperty(bool, is_large_function)]
        #[qproperty(i32, neighborhood_hops)]
        #[qproperty(QString, neighborhood_center_hex)]
        #[qproperty(QString, layout_status_text)]
        #[qproperty(QString, fallback_note)]
        #[qproperty(i32, selected_block_index)]
        #[qproperty(i32, selected_line_index)]
        #[qproperty(QString, edges_true_path)]
        #[qproperty(QString, arrows_true_path)]
        #[qproperty(QString, edges_false_path)]
        #[qproperty(QString, arrows_false_path)]
        #[qproperty(QString, edges_uncond_path)]
        #[qproperty(QString, arrows_uncond_path)]
        #[qproperty(QString, edges_loop_path)]
        #[qproperty(QString, arrows_loop_path)]
        #[qproperty(QString, edges_indirect_path)]
        #[qproperty(QString, arrows_indirect_path)]
        #[qproperty(QString, selected_edges_path)]
        #[qproperty(QString, selected_arrows_path)]
        #[qproperty(QString, minimap_blocks_json)]
        type GraphNodeListModel = super::GraphNodeListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut GraphNodeListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut GraphNodeListModel>);

        #[qsignal]
        fn graph_reloaded(self: Pin<&mut GraphNodeListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &GraphNodeListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &GraphNodeListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &GraphNodeListModel) -> QHash_i32_QByteArray;

        /// Reloads the laid-out CFG snapshot from `AppHub` and rebuilds batched SVG edge paths.
        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut GraphNodeListModel>);

        /// Re-renders block StyledText HTML using the newly active theme palette.
        #[qinvokable]
        fn rehighlight(self: Pin<&mut GraphNodeListModel>);

        /// Updates selected block/line, highlighted edges, and minimap without resetting delegates.
        #[qinvokable]
        fn set_cursor_va(self: Pin<&mut GraphNodeListModel>, va_hex: QString);

        /// Returns the hex VA of line `line_index` inside block `block_index`.
        #[qinvokable]
        fn line_va_hex(self: &GraphNodeListModel, block_index: i32, line_index: i32) -> QString;

        /// Returns the direct branch/call target VA hex of a line (or empty string).
        #[qinvokable]
        fn line_target_va_hex(
            self: &GraphNodeListModel,
            block_index: i32,
            line_index: i32,
        ) -> QString;

        #[qinvokable]
        fn selected_block_x(self: &GraphNodeListModel) -> f64;

        #[qinvokable]
        fn selected_block_y(self: &GraphNodeListModel) -> f64;

        #[qinvokable]
        fn selected_block_width(self: &GraphNodeListModel) -> f64;

        #[qinvokable]
        fn selected_block_height(self: &GraphNodeListModel) -> f64;

        // ==================== GraphStubListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type GraphStubListModel = super::GraphStubListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut GraphStubListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut GraphStubListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &GraphStubListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &GraphStubListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &GraphStubListModel) -> QHash_i32_QByteArray;

        /// Reloads indirect-jump / jump-table stub badges from `AppHub`.
        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut GraphStubListModel>);
    }
}

use crate::highlight::{render_graph_asm_line_styled, render_graph_ir_line_styled};
use crate::hub::{GraphBlockData, GraphEdgeData, GraphStubData, hub};
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use fg_service::graph::GraphEdgeKind;
use std::fmt::Write;
use std::pin::Pin;

const USER_ROLE: i32 = 256;
const ARROW_LEN: f32 = 8.0;
const ARROW_HALF_WIDTH: f32 = 4.2;
const STROKE_PULLBACK: f32 = 4.0;

fn qvar_str(s: &str) -> QVariant {
    QVariant::from(&QString::from(s))
}

fn qvar_bool(b: bool) -> QVariant {
    QVariant::from(&b)
}

fn qvar_i32(v: i32) -> QVariant {
    QVariant::from(&v)
}

fn qvar_f64(v: f64) -> QVariant {
    QVariant::from(&v)
}

fn parse_hex_va(s: &str) -> u64 {
    let trimmed = s.trim();
    let hex = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let hex = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    u64::from_str_radix(hex, 16).unwrap_or(0)
}

/// Batched GPU SVG paths grouped by CFG edge semantic style.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchedEdgePaths {
    pub true_edges: String,
    pub true_arrows: String,
    pub false_edges: String,
    pub false_arrows: String,
    pub uncond_edges: String,
    pub uncond_arrows: String,
    pub loop_edges: String,
    pub loop_arrows: String,
    pub indirect_edges: String,
    pub indirect_arrows: String,
}

/// Appends one cubic Bezier curve (shortened slightly at `p3`) and its exact
/// arrival-tangent arrowhead triangle to `edge_out` and `arrow_out`.
pub fn append_cubic_and_arrow(
    edge_out: &mut String,
    arrow_out: &mut String,
    p0: (f32, f32),
    c1: (f32, f32),
    c2: (f32, f32),
    p3: (f32, f32),
) {
    let mut dx = p3.0 - c2.0;
    let mut dy = p3.1 - c2.1;
    let mut len = (dx * dx + dy * dy).sqrt();
    if len < 1e-3 {
        dx = p3.0 - p0.0;
        dy = p3.1 - p0.1;
        len = (dx * dx + dy * dy).sqrt();
    }

    if len < 1e-3 {
        let _ = write!(
            edge_out,
            "M {:.1} {:.1} C {:.1} {:.1} {:.1} {:.1} {:.1} {:.1} ",
            p0.0, p0.1, c1.0, c1.1, c2.0, c2.1, p3.0, p3.1
        );
        return;
    }

    let ux = dx / len;
    let uy = dy / len;
    let nx = -uy;
    let ny = ux;

    let ex = p3.0 - ux * STROKE_PULLBACK;
    let ey = p3.1 - uy * STROKE_PULLBACK;
    let _ = write!(
        edge_out,
        "M {:.1} {:.1} C {:.1} {:.1} {:.1} {:.1} {:.1} {:.1} ",
        p0.0, p0.1, c1.0, c1.1, c2.0, c2.1, ex, ey
    );

    let bx = p3.0 - ux * ARROW_LEN;
    let by = p3.1 - uy * ARROW_LEN;
    let p1x = bx + nx * ARROW_HALF_WIDTH;
    let p1y = by + ny * ARROW_HALF_WIDTH;
    let p2x = bx - nx * ARROW_HALF_WIDTH;
    let p2y = by - ny * ARROW_HALF_WIDTH;
    let _ = write!(
        arrow_out,
        "M {:.1} {:.1} L {:.1} {:.1} L {:.1} {:.1} Z ",
        p3.0, p3.1, p1x, p1y, p2x, p2y
    );
}

/// Groups all CFG edges and indirect-jump stub connectors into 5 batched SVG paths.
#[must_use]
pub fn build_batched_edge_paths(
    edges: &[GraphEdgeData],
    stubs: &[GraphStubData],
) -> BatchedEdgePaths {
    let mut out = BatchedEdgePaths::default();
    for e in edges {
        let (ep, ap) = match e.kind {
            GraphEdgeKind::True => (&mut out.true_edges, &mut out.true_arrows),
            GraphEdgeKind::False => (&mut out.false_edges, &mut out.false_arrows),
            GraphEdgeKind::Unconditional => (&mut out.uncond_edges, &mut out.uncond_arrows),
            GraphEdgeKind::LoopBack => (&mut out.loop_edges, &mut out.loop_arrows),
            GraphEdgeKind::Indirect => (&mut out.indirect_edges, &mut out.indirect_arrows),
        };
        append_cubic_and_arrow(ep, ap, e.p0, e.c1, e.c2, e.p3);
    }
    for s in stubs {
        append_cubic_and_arrow(
            &mut out.indirect_edges,
            &mut out.indirect_arrows,
            s.p0,
            s.c1,
            s.c2,
            s.p3,
        );
    }
    out
}

/// Builds SVG edge + arrowhead paths for edges incident to `selected_block_id`.
#[must_use]
pub fn build_selected_edge_paths(
    edges: &[GraphEdgeData],
    selected_block_id: Option<usize>,
) -> (String, String) {
    let Some(sel_id) = selected_block_id else {
        return (String::new(), String::new());
    };
    let mut ep = String::new();
    let mut ap = String::new();
    for e in edges {
        if e.from == sel_id || e.to == sel_id {
            append_cubic_and_arrow(&mut ep, &mut ap, e.p0, e.c1, e.c2, e.p3);
        }
    }
    (ep, ap)
}

/// Serializes compact minimap block rectangles as a JSON array of `[x,y,w,h,flag]`.
/// Flags: `0` normal, `1` selected, `2` entry, `3` error / no-return.
#[must_use]
pub fn build_minimap_blocks_json(blocks: &[GraphBlockData], selected_index: i32) -> String {
    let mut out = String::with_capacity(blocks.len() * 32 + 2);
    out.push('[');
    for (idx, b) in blocks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let flag = if idx as i32 == selected_index {
            1
        } else if b.bad_decode || b.no_return_call {
            3
        } else if b.is_entry {
            2
        } else {
            0
        };
        let _ = write!(
            out,
            "[{:.1},{:.1},{:.1},{:.1},{}]",
            b.x, b.y, b.width, b.height, flag
        );
    }
    out.push(']');
    out
}

fn find_block_and_line(blocks: &[GraphBlockData], va: u64) -> (i32, i32) {
    if va == 0 {
        return (-1, -1);
    }
    for (b_idx, blk) in blocks.iter().enumerate() {
        if let Some(l_idx) = blk.lines.iter().position(|l| l.va == va) {
            return (b_idx as i32, l_idx as i32);
        }
        if va >= blk.start_va && va < blk.end_va {
            return (b_idx as i32, 0);
        }
    }
    (-1, -1)
}

// ============================================================================
// 1. GraphNodeListModel
// ============================================================================

pub struct GraphNodeListModelRust {
    row_total: i32,
    bounds_width: f64,
    bounds_height: f64,
    function_name: QString,
    function_entry_hex: QString,
    content_mode: QString,
    mode_used: QString,
    total_blocks: i32,
    shown_blocks: i32,
    is_large_function: bool,
    neighborhood_hops: i32,
    neighborhood_center_hex: QString,
    layout_status_text: QString,
    fallback_note: QString,
    selected_block_index: i32,
    selected_line_index: i32,
    edges_true_path: QString,
    arrows_true_path: QString,
    edges_false_path: QString,
    arrows_false_path: QString,
    edges_uncond_path: QString,
    arrows_uncond_path: QString,
    edges_loop_path: QString,
    arrows_loop_path: QString,
    edges_indirect_path: QString,
    arrows_indirect_path: QString,
    selected_edges_path: QString,
    selected_arrows_path: QString,
    minimap_blocks_json: QString,

    blocks: Vec<GraphBlockData>,
    edges: Vec<GraphEdgeData>,
}

impl Default for GraphNodeListModelRust {
    fn default() -> Self {
        Self {
            row_total: 0,
            bounds_width: 0.0,
            bounds_height: 0.0,
            function_name: QString::from(""),
            function_entry_hex: QString::from(""),
            content_mode: QString::from("asm"),
            mode_used: QString::from("full"),
            total_blocks: 0,
            shown_blocks: 0,
            is_large_function: false,
            neighborhood_hops: 2,
            neighborhood_center_hex: QString::from(""),
            layout_status_text: QString::from(""),
            fallback_note: QString::from(""),
            selected_block_index: -1,
            selected_line_index: -1,
            edges_true_path: QString::from(""),
            arrows_true_path: QString::from(""),
            edges_false_path: QString::from(""),
            arrows_false_path: QString::from(""),
            edges_uncond_path: QString::from(""),
            arrows_uncond_path: QString::from(""),
            edges_loop_path: QString::from(""),
            arrows_loop_path: QString::from(""),
            edges_indirect_path: QString::from(""),
            arrows_indirect_path: QString::from(""),
            selected_edges_path: QString::from(""),
            selected_arrows_path: QString::from(""),
            minimap_blocks_json: QString::from("[]"),
            blocks: Vec::new(),
            edges: Vec::new(),
        }
    }
}

impl qobject::GraphNodeListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().blocks.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("blockId"));
        roles.insert(USER_ROLE + 1, QByteArray::from("label"));
        roles.insert(USER_ROLE + 2, QByteArray::from("startHex"));
        roles.insert(USER_ROLE + 3, QByteArray::from("blockX"));
        roles.insert(USER_ROLE + 4, QByteArray::from("blockY"));
        roles.insert(USER_ROLE + 5, QByteArray::from("blockWidth"));
        roles.insert(USER_ROLE + 6, QByteArray::from("blockHeight"));
        roles.insert(USER_ROLE + 7, QByteArray::from("isEntry"));
        roles.insert(USER_ROLE + 8, QByteArray::from("noReturnCall"));
        roles.insert(USER_ROLE + 9, QByteArray::from("badDecode"));
        roles.insert(USER_ROLE + 10, QByteArray::from("unresolvedIndirect"));
        roles.insert(USER_ROLE + 11, QByteArray::from("hiddenPreds"));
        roles.insert(USER_ROLE + 12, QByteArray::from("hiddenSuccs"));
        roles.insert(USER_ROLE + 13, QByteArray::from("lineCount"));
        roles.insert(USER_ROLE + 14, QByteArray::from("bodyHtml"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(blk) = self.rust().blocks.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_i32(blk.id as i32),
            x if x == USER_ROLE + 1 => qvar_str(&blk.label),
            x if x == USER_ROLE + 2 => qvar_str(&blk.start_hex),
            x if x == USER_ROLE + 3 => qvar_f64(f64::from(blk.x)),
            x if x == USER_ROLE + 4 => qvar_f64(f64::from(blk.y)),
            x if x == USER_ROLE + 5 => qvar_f64(f64::from(blk.width)),
            x if x == USER_ROLE + 6 => qvar_f64(f64::from(blk.height)),
            x if x == USER_ROLE + 7 => qvar_bool(blk.is_entry),
            x if x == USER_ROLE + 8 => qvar_bool(blk.no_return_call),
            x if x == USER_ROLE + 9 => qvar_bool(blk.bad_decode),
            x if x == USER_ROLE + 10 => qvar_bool(blk.unresolved_indirect),
            x if x == USER_ROLE + 11 => qvar_i32(blk.hidden_preds as i32),
            x if x == USER_ROLE + 12 => qvar_i32(blk.hidden_succs as i32),
            x if x == USER_ROLE + 13 => qvar_i32(blk.lines.len() as i32),
            x if x == USER_ROLE + 14 => qvar_str(&blk.body_styled_html),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let snap = hub().graph_snapshot.lock().ok().and_then(|g| g.clone());
        let cursor_va = hub().cursor_va.lock().map(|g| *g).unwrap_or(0);

        let Some(snap) = snap else {
            self.as_mut().begin_reset_model();
            {
                let mut r = self.as_mut().rust_mut();
                r.blocks.clear();
                r.edges.clear();
            }
            self.as_mut().end_reset_model();
            self.as_mut().set_row_total(0);
            self.as_mut().set_bounds_width(0.0);
            self.as_mut().set_bounds_height(0.0);
            self.as_mut().set_function_name(QString::from(""));
            self.as_mut().set_function_entry_hex(QString::from(""));
            self.as_mut().set_total_blocks(0);
            self.as_mut().set_shown_blocks(0);
            self.as_mut().set_is_large_function(false);
            self.as_mut().set_layout_status_text(QString::from(""));
            self.as_mut().set_fallback_note(QString::from(""));
            self.as_mut().set_selected_block_index(-1);
            self.as_mut().set_selected_line_index(-1);
            self.as_mut().set_edges_true_path(QString::from(""));
            self.as_mut().set_arrows_true_path(QString::from(""));
            self.as_mut().set_edges_false_path(QString::from(""));
            self.as_mut().set_arrows_false_path(QString::from(""));
            self.as_mut().set_edges_uncond_path(QString::from(""));
            self.as_mut().set_arrows_uncond_path(QString::from(""));
            self.as_mut().set_edges_loop_path(QString::from(""));
            self.as_mut().set_arrows_loop_path(QString::from(""));
            self.as_mut().set_edges_indirect_path(QString::from(""));
            self.as_mut().set_arrows_indirect_path(QString::from(""));
            self.as_mut().set_selected_edges_path(QString::from(""));
            self.as_mut().set_selected_arrows_path(QString::from(""));
            self.as_mut().set_minimap_blocks_json(QString::from("[]"));
            return;
        };

        let batched = build_batched_edge_paths(&snap.edges, &snap.stubs);
        let (sel_blk, sel_line) = find_block_and_line(&snap.blocks, cursor_va);
        let sel_id = usize::try_from(sel_blk)
            .ok()
            .and_then(|i| snap.blocks.get(i))
            .map(|b| b.id);
        let (sel_edges, sel_arrows) = build_selected_edge_paths(&snap.edges, sel_id);
        let minimap = build_minimap_blocks_json(&snap.blocks, sel_blk);

        let mode_label = match snap.mode_used.as_str() {
            "fast" => "Fast layout".to_string(),
            "neighborhood" => format!("Neighborhood · {} hops", snap.neighborhood_hops),
            _ => "Sugiyama layout".to_string(),
        };
        let status_text = format!(
            "Graph: {} · {} ({:.1} ms)",
            snap.function_name, mode_label, snap.layout_elapsed_ms
        );
        let entry_hex = format!("0x{:x}", snap.function_entry);
        let total = snap.blocks.len() as i32;

        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.blocks = snap.blocks;
            r.edges = snap.edges;
        }
        self.as_mut().end_reset_model();

        self.as_mut().set_row_total(total);
        self.as_mut().set_bounds_width(f64::from(snap.bounds_width));
        self.as_mut()
            .set_bounds_height(f64::from(snap.bounds_height));
        self.as_mut()
            .set_function_name(QString::from(snap.function_name.as_str()));
        self.as_mut()
            .set_function_entry_hex(QString::from(entry_hex.as_str()));
        self.as_mut()
            .set_content_mode(QString::from(snap.content_mode.as_str()));
        self.as_mut()
            .set_mode_used(QString::from(snap.mode_used.as_str()));
        self.as_mut().set_total_blocks(snap.total_blocks as i32);
        self.as_mut().set_shown_blocks(snap.shown_blocks as i32);
        self.as_mut().set_is_large_function(snap.is_large_function);
        self.as_mut()
            .set_neighborhood_hops(snap.neighborhood_hops as i32);
        self.as_mut()
            .set_neighborhood_center_hex(QString::from(snap.neighborhood_center_hex.as_str()));
        self.as_mut()
            .set_layout_status_text(QString::from(status_text.as_str()));
        self.as_mut()
            .set_fallback_note(QString::from(snap.fallback_note.as_str()));
        self.as_mut().set_selected_block_index(sel_blk);
        self.as_mut().set_selected_line_index(sel_line);
        self.as_mut()
            .set_edges_true_path(QString::from(batched.true_edges.as_str()));
        self.as_mut()
            .set_arrows_true_path(QString::from(batched.true_arrows.as_str()));
        self.as_mut()
            .set_edges_false_path(QString::from(batched.false_edges.as_str()));
        self.as_mut()
            .set_arrows_false_path(QString::from(batched.false_arrows.as_str()));
        self.as_mut()
            .set_edges_uncond_path(QString::from(batched.uncond_edges.as_str()));
        self.as_mut()
            .set_arrows_uncond_path(QString::from(batched.uncond_arrows.as_str()));
        self.as_mut()
            .set_edges_loop_path(QString::from(batched.loop_edges.as_str()));
        self.as_mut()
            .set_arrows_loop_path(QString::from(batched.loop_arrows.as_str()));
        self.as_mut()
            .set_edges_indirect_path(QString::from(batched.indirect_edges.as_str()));
        self.as_mut()
            .set_arrows_indirect_path(QString::from(batched.indirect_arrows.as_str()));
        self.as_mut()
            .set_selected_edges_path(QString::from(sel_edges.as_str()));
        self.as_mut()
            .set_selected_arrows_path(QString::from(sel_arrows.as_str()));
        self.as_mut()
            .set_minimap_blocks_json(QString::from(minimap.as_str()));
        self.as_mut().graph_reloaded();
    }

    pub fn rehighlight(mut self: Pin<&mut Self>) {
        if self.rust().blocks.is_empty() {
            return;
        }
        let palette = hub()
            .palette
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| fg_theme::default_theme().palette);
        let show_origins = hub().ir_show_origins.lock().map(|g| *g).unwrap_or(false);

        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            for blk in &mut r.blocks {
                let mut html_parts = Vec::with_capacity(blk.lines.len());
                for line in &mut blk.lines {
                    let styled = if let Some(ref ir) = line.ir_row {
                        render_graph_ir_line_styled(ir, &palette, show_origins)
                    } else if line.raw_tokens.is_empty() && line.plain_text.starts_with("; (") {
                        format!(
                            "<i><font color=\"{}\">{}</font></i>",
                            palette.text_muted.to_hex_rgb(),
                            crate::highlight::escape_html(&line.plain_text)
                        )
                    } else {
                        render_graph_asm_line_styled(
                            line.va,
                            &line.raw_tokens,
                            line.flow,
                            &line.plain_text,
                            line.comment.as_deref(),
                            &palette,
                        )
                    };
                    line.styled_html = styled.clone();
                    html_parts.push(styled);
                }
                blk.body_styled_html = html_parts.join("<br>");
            }
        }
        self.as_mut().end_reset_model();
    }

    pub fn set_cursor_va(mut self: Pin<&mut Self>, va_hex: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        let (sel_blk, sel_line) = find_block_and_line(&self.rust().blocks, va);
        let sel_id = usize::try_from(sel_blk)
            .ok()
            .and_then(|i| self.rust().blocks.get(i))
            .map(|b| b.id);
        let (sel_edges, sel_arrows) = build_selected_edge_paths(&self.rust().edges, sel_id);
        let minimap = build_minimap_blocks_json(&self.rust().blocks, sel_blk);

        self.as_mut().set_selected_block_index(sel_blk);
        self.as_mut().set_selected_line_index(sel_line);
        self.as_mut()
            .set_selected_edges_path(QString::from(sel_edges.as_str()));
        self.as_mut()
            .set_selected_arrows_path(QString::from(sel_arrows.as_str()));
        self.as_mut()
            .set_minimap_blocks_json(QString::from(minimap.as_str()));
    }

    pub fn line_va_hex(&self, block_index: i32, line_index: i32) -> QString {
        let Ok(b_idx) = usize::try_from(block_index) else {
            return QString::from("");
        };
        let Some(blk) = self.rust().blocks.get(b_idx) else {
            return QString::from("");
        };
        if let Ok(l_idx) = usize::try_from(line_index)
            && let Some(line) = blk.lines.get(l_idx)
        {
            return QString::from(line.va_hex.as_str());
        }
        QString::from(blk.start_hex.as_str())
    }

    pub fn line_target_va_hex(&self, block_index: i32, line_index: i32) -> QString {
        let Ok(b_idx) = usize::try_from(block_index) else {
            return QString::from("");
        };
        let Ok(l_idx) = usize::try_from(line_index) else {
            return QString::from("");
        };
        let Some(line) = self
            .rust()
            .blocks
            .get(b_idx)
            .and_then(|b| b.lines.get(l_idx))
        else {
            return QString::from("");
        };
        QString::from(line.target_va_hex.as_str())
    }

    pub fn selected_block_x(&self) -> f64 {
        usize::try_from(*self.selected_block_index())
            .ok()
            .and_then(|i| self.rust().blocks.get(i))
            .map_or(0.0, |b| f64::from(b.x))
    }

    pub fn selected_block_y(&self) -> f64 {
        usize::try_from(*self.selected_block_index())
            .ok()
            .and_then(|i| self.rust().blocks.get(i))
            .map_or(0.0, |b| f64::from(b.y))
    }

    pub fn selected_block_width(&self) -> f64 {
        usize::try_from(*self.selected_block_index())
            .ok()
            .and_then(|i| self.rust().blocks.get(i))
            .map_or(0.0, |b| f64::from(b.width))
    }

    pub fn selected_block_height(&self) -> f64 {
        usize::try_from(*self.selected_block_index())
            .ok()
            .and_then(|i| self.rust().blocks.get(i))
            .map_or(0.0, |b| f64::from(b.height))
    }
}

// ============================================================================
// 2. GraphStubListModel
// ============================================================================

#[derive(Default)]
pub struct GraphStubListModelRust {
    row_total: i32,
    stubs: Vec<GraphStubData>,
}

impl qobject::GraphStubListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().stubs.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("fromHex"));
        roles.insert(USER_ROLE + 1, QByteArray::from("label"));
        roles.insert(USER_ROLE + 2, QByteArray::from("resolved"));
        roles.insert(USER_ROLE + 3, QByteArray::from("targetCount"));
        roles.insert(USER_ROLE + 4, QByteArray::from("stubX"));
        roles.insert(USER_ROLE + 5, QByteArray::from("stubY"));
        roles.insert(USER_ROLE + 6, QByteArray::from("stubWidth"));
        roles.insert(USER_ROLE + 7, QByteArray::from("stubHeight"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(stub) = self.rust().stubs.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(&stub.from_hex),
            x if x == USER_ROLE + 1 => qvar_str(&stub.label),
            x if x == USER_ROLE + 2 => qvar_bool(stub.resolved),
            x if x == USER_ROLE + 3 => qvar_i32(stub.target_count as i32),
            x if x == USER_ROLE + 4 => qvar_f64(f64::from(stub.x)),
            x if x == USER_ROLE + 5 => qvar_f64(f64::from(stub.y)),
            x if x == USER_ROLE + 6 => qvar_f64(f64::from(stub.width)),
            x if x == USER_ROLE + 7 => qvar_f64(f64::from(stub.height)),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let stubs = hub()
            .graph_snapshot
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.stubs.clone()))
            .unwrap_or_default();
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().stubs = stubs;
        self.as_mut().end_reset_model();
        let total = self.rust().stubs.len() as i32;
        self.as_mut().set_row_total(total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_edge(from: usize, to: usize, kind: GraphEdgeKind) -> GraphEdgeData {
        GraphEdgeData {
            from,
            to,
            kind,
            p0: (100.0, 50.0),
            c1: (100.0, 80.0),
            c2: (100.0, 120.0),
            p3: (100.0, 150.0),
        }
    }

    #[test]
    fn batched_edge_paths_bucket_all_five_kinds_and_stubs() {
        let edges = vec![
            mk_edge(0, 1, GraphEdgeKind::True),
            mk_edge(0, 2, GraphEdgeKind::False),
            mk_edge(1, 3, GraphEdgeKind::Unconditional),
            mk_edge(3, 0, GraphEdgeKind::LoopBack),
            mk_edge(2, 4, GraphEdgeKind::Indirect),
        ];
        let stubs = vec![GraphStubData {
            from_hex: "0x1020".into(),
            label: "switch table · 4 resolved targets".into(),
            resolved: true,
            target_count: 4,
            x: 80.0,
            y: 220.0,
            width: 240.0,
            height: 28.0,
            p0: (200.0, 180.0),
            c1: (200.0, 195.0),
            c2: (200.0, 205.0),
            p3: (200.0, 220.0),
        }];
        let batched = build_batched_edge_paths(&edges, &stubs);
        assert!(batched.true_edges.starts_with("M 100.0 50.0 C "));
        assert!(batched.true_arrows.contains(" Z "));
        assert!(!batched.false_edges.is_empty());
        assert!(!batched.uncond_edges.is_empty());
        assert!(!batched.loop_edges.is_empty());
        // Indirect bucket contains both the indirect edge and the stub connector.
        assert_eq!(batched.indirect_edges.matches("M ").count(), 2);
        assert_eq!(batched.indirect_arrows.matches(" Z ").count(), 2);

        let (sel_e, sel_a) = build_selected_edge_paths(&edges, Some(0));
        // Block 0 has 2 outgoing (0->1, 0->2) and 1 incoming (3->0) edge.
        assert_eq!(sel_e.matches("M ").count(), 3);
        assert_eq!(sel_a.matches(" Z ").count(), 3);
    }

    #[test]
    fn degenerate_bezier_tangent_does_not_nan() {
        let mut ep = String::new();
        let mut ap = String::new();
        append_cubic_and_arrow(
            &mut ep,
            &mut ap,
            (10.0, 10.0),
            (10.0, 10.0),
            (10.0, 10.0),
            (10.0, 10.0),
        );
        assert!(!ep.contains("NaN"));
        assert!(ap.is_empty());
    }

    #[test]
    fn minimap_blocks_json_encodes_flags_cleanly() {
        let blocks = vec![
            GraphBlockData {
                id: 0,
                label: "bb0".into(),
                start_va: 0x401000,
                end_va: 0x401010,
                start_hex: "0x401000".into(),
                x: 24.0,
                y: 24.0,
                width: 260.0,
                height: 80.0,
                is_entry: true,
                no_return_call: false,
                bad_decode: false,
                unresolved_indirect: false,
                hidden_preds: 0,
                hidden_succs: 0,
                lines: Vec::new(),
                body_styled_html: String::new(),
            },
            GraphBlockData {
                id: 1,
                label: "bb1".into(),
                start_va: 0x401010,
                end_va: 0x401020,
                start_hex: "0x401010".into(),
                x: 24.0,
                y: 140.0,
                width: 260.0,
                height: 60.0,
                is_entry: false,
                no_return_call: true,
                bad_decode: false,
                unresolved_indirect: false,
                hidden_preds: 0,
                hidden_succs: 0,
                lines: Vec::new(),
                body_styled_html: String::new(),
            },
        ];
        let json = build_minimap_blocks_json(&blocks, 0);
        assert_eq!(json, "[[24.0,24.0,260.0,80.0,1],[24.0,140.0,260.0,60.0,3]]");
    }
}
