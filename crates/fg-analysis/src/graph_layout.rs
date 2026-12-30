// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Deterministic Sugiyama-style layered CFG layout for function graphs.
//!
//! Produces pixel-ready node rectangles and cubic Bezier edge routes directly
//! in Rust so the GUI (and future SVG/CLI exporters) share one deterministic,
//! non-overlapping layout engine.
//!
//! Large functions (`> DEFAULT_LARGE_FUNCTION_THRESHOLD` basic blocks) are
//! handled gracefully via three modes:
//! - [`LayoutMode::Neighborhood`]: default in [`LayoutMode::Auto`] for large
//!   functions; extracts a bidirectional BFS subgraph around the cursor in a
//!   few milliseconds with hidden-neighbor counts on boundary blocks.
//! - [`LayoutMode::Fast`]: lays out every block while skipping multi-sweep
//!   crossing minimization.
//! - [`LayoutMode::Full`]: full layered Sugiyama layout with barycenter
//!   crossing reduction and cooperative cancellation via [`AtomicBool`].

use crate::cfg;
use fg_core::Va;
use fg_facts::EdgeKind;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

/// Default block-count threshold above which [`LayoutMode::Auto`] switches
/// from [`LayoutMode::Full`] to [`LayoutMode::Neighborhood`].
pub const DEFAULT_LARGE_FUNCTION_THRESHOLD: usize = 1000;

/// Default neighborhood hop radius used when [`LayoutMode::Auto`] opens a
/// large function.
pub const DEFAULT_NEIGHBORHOOD_HOPS: usize = 2;

/// Font and spacing metrics used to size basic-block cards and route edges.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct GraphMetrics {
    /// Approximate monospace glyph advance in logical pixels.
    pub char_width: f32,
    /// Height of one disassembly/IR line in logical pixels.
    pub line_height: f32,
    /// Height of a block card's title bar.
    pub header_height: f32,
    /// Horizontal inner padding inside a block card (per side).
    pub pad_x: f32,
    /// Vertical inner padding inside a block card (per side).
    pub pad_y: f32,
    /// Minimum horizontal gap between adjacent block cards in the same layer.
    pub node_gap_x: f32,
    /// Vertical gap between consecutive layers.
    pub layer_gap_y: f32,
    /// Minimum block card width.
    pub min_node_width: f32,
    /// Maximum block card width.
    pub max_node_width: f32,
}

impl Default for GraphMetrics {
    fn default() -> GraphMetrics {
        GraphMetrics {
            char_width: 6.8,
            line_height: 18.0,
            header_height: 26.0,
            pad_x: 10.0,
            pad_y: 6.0,
            node_gap_x: 40.0,
            layer_gap_y: 44.0,
            min_node_width: 240.0,
            max_node_width: 480.0,
        }
    }
}

/// Requested layout strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutMode {
    /// Uses [`LayoutMode::Full`] up to [`DEFAULT_LARGE_FUNCTION_THRESHOLD`]
    /// blocks, otherwise [`LayoutMode::Neighborhood`] around the function entry.
    Auto,
    /// Full Sugiyama layered layout with barycenter crossing minimization.
    Full,
    /// Single-pass topological layering skipping crossing-reduction sweeps.
    Fast,
    /// Bidirectional BFS subgraph within `max_hops` of the block containing
    /// `center`.
    Neighborhood {
        /// Virtual address to center the subgraph on.
        center: Va,
        /// Maximum edge hops in either direction from the center block.
        max_hops: usize,
    },
}

/// The resolved layout mode that produced a [`GraphLayout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutModeKind {
    /// Full Sugiyama layered layout.
    Full,
    /// Fast layout without crossing-reduction sweeps.
    Fast,
    /// Local neighborhood subgraph around a cursor block.
    Neighborhood,
}

/// Visual/semantic classification of a routed CFG edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphEdgeKind {
    /// Taken branch of a conditional jump.
    True,
    /// Fall-through / not-taken branch of a conditional jump.
    False,
    /// Unconditional forward jump or fall-through.
    Unconditional,
    /// Back-edge closing a loop.
    LoopBack,
    /// Edge from an indirect jump (jump table).
    Indirect,
}

/// A 2D point in logical graph coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct CubicPoint {
    /// Horizontal coordinate.
    pub x: f32,
    /// Vertical coordinate.
    pub y: f32,
}

/// One laid-out basic block card.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct GraphNode {
    /// Dense node index (`0..nodes.len()`).
    pub id: usize,
    /// Block start address.
    pub start: Va,
    /// Block end address (exclusive).
    pub end: Va,
    /// Instruction count in this block.
    pub insns: u32,
    /// Top-left X coordinate.
    pub x: f32,
    /// Top-left Y coordinate.
    pub y: f32,
    /// Card width.
    pub width: f32,
    /// Card height.
    pub height: f32,
    /// Sugiyama layer index (0 at top).
    pub layer: usize,
    /// True if this is the function's entry block.
    pub is_entry: bool,
    /// True if this block ends in a no-return call.
    pub no_return_call: bool,
    /// True if decoding failed at the end of this block.
    pub bad_decode: bool,
    /// True if this block ends in an unresolved indirect jump.
    pub unresolved_indirect: bool,
    /// Predecessors outside the visible subgraph (non-zero only in Neighborhood mode).
    pub hidden_preds: usize,
    /// Successors outside the visible subgraph (non-zero only in Neighborhood mode).
    pub hidden_succs: usize,
}

/// One routed cubic Bezier CFG edge between two visible nodes.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct GraphEdge {
    /// Source node index.
    pub from: usize,
    /// Destination node index.
    pub to: usize,
    /// Source block start VA.
    pub from_va: Va,
    /// Destination block start VA.
    pub to_va: Va,
    /// Semantic/visual edge kind.
    pub kind: GraphEdgeKind,
    /// Cubic start point.
    pub p0: CubicPoint,
    /// First Bezier control point.
    pub c1: CubicPoint,
    /// Second Bezier control point.
    pub c2: CubicPoint,
    /// Cubic end point (arrowhead lands here).
    pub p3: CubicPoint,
    /// True if this edge was classified as a DFS back-edge.
    pub is_back_edge: bool,
}

/// Visual stub badge attached to a block ending in an indirect jump or jump table.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct IndirectStub {
    /// Source node index.
    pub from: usize,
    /// Source block start VA.
    pub from_va: Va,
    /// Number of resolved targets (`0` if unresolved).
    pub target_count: usize,
    /// True when the indirect jump was resolved via a bounded jump table.
    pub resolved: bool,
    /// Top-left X coordinate of the stub badge.
    pub x: f32,
    /// Top-left Y coordinate of the stub badge.
    pub y: f32,
    /// Stub badge width.
    pub width: f32,
    /// Stub badge height.
    pub height: f32,
    /// Connector curve start point.
    pub p0: CubicPoint,
    /// Connector curve control point 1.
    pub c1: CubicPoint,
    /// Connector curve control point 2.
    pub c2: CubicPoint,
    /// Connector curve end point.
    pub p3: CubicPoint,
}

/// Complete laid-out CFG ready for GPU rendering.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct GraphLayout {
    /// Resolved mode used to compute this layout.
    pub mode_used: LayoutModeKind,
    /// Total basic blocks in the function.
    pub total_blocks: usize,
    /// Number of basic blocks included in this layout.
    pub shown_blocks: usize,
    /// True when `total_blocks > DEFAULT_LARGE_FUNCTION_THRESHOLD`.
    pub is_large_function: bool,
    /// Total canvas width needed to enclose all nodes, edges, and stubs.
    pub bounds_width: f32,
    /// Total canvas height needed to enclose all nodes, edges, and stubs.
    pub bounds_height: f32,
    /// Visible basic-block cards.
    pub nodes: Vec<GraphNode>,
    /// Routed edges between visible nodes.
    pub edges: Vec<GraphEdge>,
    /// Indirect-jump / jump-table stub badges.
    pub indirect_stubs: Vec<IndirectStub>,
}

/// Errors returned by [`layout_function`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// Cooperative cancellation was requested via the `cancel` flag.
    Cancelled,
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LayoutError::Cancelled => write!(f, "CFG layout cancelled"),
        }
    }
}

impl std::error::Error for LayoutError {}

#[inline]
fn check_cancel(cancel: &AtomicBool) -> Result<(), LayoutError> {
    if cancel.load(Ordering::Relaxed) {
        Err(LayoutError::Cancelled)
    } else {
        Ok(())
    }
}

/// Computes a deterministic layered CFG layout for `func`.
pub fn layout_function(
    entry: Va,
    func: &cfg::Function,
    tables: &BTreeMap<Va, Vec<Va>>,
    block_dims: &dyn Fn(Va, &cfg::Block) -> (f32, f32),
    mode: LayoutMode,
    metrics: &GraphMetrics,
    cancel: &AtomicBool,
) -> Result<GraphLayout, LayoutError> {
    check_cancel(cancel)?;
    let total_blocks = func.blocks.len();
    let is_large_function = total_blocks > DEFAULT_LARGE_FUNCTION_THRESHOLD;

    if total_blocks == 0 {
        return Ok(GraphLayout {
            mode_used: match mode {
                LayoutMode::Fast => LayoutModeKind::Fast,
                LayoutMode::Neighborhood { .. } => LayoutModeKind::Neighborhood,
                LayoutMode::Auto | LayoutMode::Full => LayoutModeKind::Full,
            },
            total_blocks: 0,
            shown_blocks: 0,
            is_large_function: false,
            bounds_width: 0.0,
            bounds_height: 0.0,
            nodes: Vec::new(),
            edges: Vec::new(),
            indirect_stubs: Vec::new(),
        });
    }

    let resolved_mode = match mode {
        LayoutMode::Auto => {
            if is_large_function {
                LayoutMode::Neighborhood {
                    center: entry,
                    max_hops: DEFAULT_NEIGHBORHOOD_HOPS,
                }
            } else {
                LayoutMode::Full
            }
        }
        other => other,
    };

    let (mode_used, visible_vas, hidden_preds_map, hidden_succs_map) = match resolved_mode {
        LayoutMode::Neighborhood { center, max_hops } => {
            let (vis, hp, hs) = extract_neighborhood(entry, func, center, max_hops);
            (LayoutModeKind::Neighborhood, vis, hp, hs)
        }
        LayoutMode::Fast => (
            LayoutModeKind::Fast,
            func.blocks.keys().copied().collect::<Vec<_>>(),
            BTreeMap::new(),
            BTreeMap::new(),
        ),
        LayoutMode::Full | LayoutMode::Auto => (
            LayoutModeKind::Full,
            func.blocks.keys().copied().collect::<Vec<_>>(),
            BTreeMap::new(),
            BTreeMap::new(),
        ),
    };

    check_cancel(cancel)?;

    let n = visible_vas.len();
    let va_to_id: BTreeMap<Va, usize> = visible_vas
        .iter()
        .enumerate()
        .map(|(i, &va)| (va, i))
        .collect();

    // Collect internal edges between visible blocks, deduplicating by (from, to, kind).
    let mut adj: Vec<Vec<(usize, EdgeKind)>> = vec![Vec::new(); n];
    let mut raw_edges: Vec<(usize, usize, EdgeKind)> = Vec::new();
    for (u, &va) in visible_vas.iter().enumerate() {
        let Some(blk) = func.blocks.get(&va) else {
            continue;
        };
        let mut seen = BTreeSet::new();
        for &(target, kind) in &blk.succs {
            if let Some(&v) = va_to_id.get(&target)
                && seen.insert((v, kind))
            {
                adj[u].push((v, kind));
                raw_edges.push((u, v, kind));
            }
        }
    }

    // Iterative DFS from entry (then any unvisited nodes in VA order) to find back-edges.
    let entry_id = va_to_id.get(&entry).copied().unwrap_or(0);
    let back_edges = find_back_edges(n, entry_id, &adj);

    check_cancel(cancel)?;

    // Build forward DAG adjacency (excluding back-edges) for topological longest-path layering.
    let mut dag_succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut dag_preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indeg: Vec<usize> = vec![0; n];
    for &(u, v, _) in &raw_edges {
        if u == v || back_edges.contains(&(u, v)) {
            continue;
        }
        if !dag_succs[u].contains(&v) {
            dag_succs[u].push(v);
            dag_preds[v].push(u);
            indeg[v] += 1;
        }
    }

    let mut layer_of = vec![0usize; n];
    let mut queue = VecDeque::new();
    if indeg[entry_id] == 0 {
        queue.push_back(entry_id);
    }
    for (u, &d) in indeg.iter().enumerate() {
        if d == 0 && u != entry_id {
            queue.push_back(u);
        }
    }
    let mut visited_topo = 0usize;
    while let Some(u) = queue.pop_front() {
        visited_topo += 1;
        let next_layer = layer_of[u] + 1;
        for &v in &dag_succs[u] {
            if next_layer > layer_of[v] {
                layer_of[v] = next_layer;
            }
            indeg[v] -= 1;
            if indeg[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    // Safety fallback if any node remained unvisited due to residual cycles.
    if visited_topo < n {
        for u in 0..n {
            if indeg[u] > 0 {
                layer_of[u] = dag_preds[u]
                    .iter()
                    .map(|&p| layer_of[p] + 1)
                    .max()
                    .unwrap_or(0);
            }
        }
    }

    let num_layers = layer_of.iter().copied().max().unwrap_or(0) + 1;
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); num_layers];
    for (u, &l) in layer_of.iter().enumerate() {
        layers[l].push(u);
    }

    // Crossing reduction (barycenter heuristic) in Full & Neighborhood modes.
    if mode_used != LayoutModeKind::Fast && num_layers > 1 {
        let mut pos_in_layer = vec![0usize; n];
        for sweep in 0..4 {
            check_cancel(cancel)?;
            if sweep % 2 == 0 {
                for l in 1..num_layers {
                    update_positions(&layers[l - 1], &mut pos_in_layer);
                    sort_layer_by_barycenter(&mut layers[l], &dag_preds, &pos_in_layer);
                }
            } else {
                for l in (0..num_layers - 1).rev() {
                    update_positions(&layers[l + 1], &mut pos_in_layer);
                    sort_layer_by_barycenter(&mut layers[l], &dag_succs, &pos_in_layer);
                }
            }
        }
    }

    check_cancel(cancel)?;

    // Measure every visible block once.
    let mut widths = vec![metrics.min_node_width; n];
    let mut heights = vec![metrics.header_height + metrics.line_height; n];
    for (u, &va) in visible_vas.iter().enumerate() {
        if let Some(blk) = func.blocks.get(&va) {
            let (w, h) = block_dims(va, blk);
            widths[u] = w.clamp(metrics.min_node_width, metrics.max_node_width);
            heights[u] = h.max(metrics.header_height + metrics.line_height);
        }
    }

    // Horizontal coordinate assignment: center each layer around the widest layer,
    // then run gentle parent/child median refinement while preserving strict non-overlap.
    let layer_widths: Vec<f32> = layers
        .iter()
        .map(|row| {
            if row.is_empty() {
                0.0
            } else {
                row.iter().map(|&u| widths[u]).sum::<f32>()
                    + metrics.node_gap_x * (row.len().saturating_sub(1) as f32)
            }
        })
        .collect();
    let max_layer_w = layer_widths.iter().copied().fold(0.0f32, f32::max);
    let has_back_edges = !back_edges.is_empty();
    let left_margin = if has_back_edges { 64.0 } else { 24.0 };
    let top_margin = 24.0;

    let mut xs = vec![0.0f32; n];
    for (l, row) in layers.iter().enumerate() {
        let mut cursor = left_margin + (max_layer_w - layer_widths[l]) * 0.5;
        for &u in row {
            xs[u] = cursor;
            cursor += widths[u] + metrics.node_gap_x;
        }
    }

    if mode_used != LayoutModeKind::Fast && num_layers > 1 {
        for _ in 0..2 {
            // Top-down alignment toward parents
            for row in layers.iter().skip(1) {
                refine_row_x(
                    row,
                    &dag_preds,
                    &widths,
                    &mut xs,
                    metrics.node_gap_x,
                    left_margin,
                );
            }
            // Bottom-up alignment toward children
            for row in layers.iter().rev().skip(1) {
                refine_row_x(
                    row,
                    &dag_succs,
                    &widths,
                    &mut xs,
                    metrics.node_gap_x,
                    left_margin,
                );
            }
        }
    }

    // Normalize X so the leftmost node always sits at `left_margin`.
    let min_x = xs.iter().copied().fold(f32::INFINITY, f32::min);
    if min_x.is_finite() {
        let shift = left_margin - min_x;
        for x in &mut xs {
            *x += shift;
        }
    }

    // Vertical coordinate assignment per layer.
    let mut ys = vec![0.0f32; n];
    let mut y_cursor = top_margin;
    for row in &layers {
        let row_h = row.iter().map(|&u| heights[u]).fold(0.0f32, f32::max);
        for &u in row {
            ys[u] = y_cursor;
        }
        y_cursor += row_h + metrics.layer_gap_y;
    }

    let mut nodes = Vec::with_capacity(n);
    for (u, &va) in visible_vas.iter().enumerate() {
        let blk = &func.blocks[&va];
        nodes.push(GraphNode {
            id: u,
            start: va,
            end: blk.end,
            insns: blk.insns,
            x: xs[u],
            y: ys[u],
            width: widths[u],
            height: heights[u],
            layer: layer_of[u],
            is_entry: va == entry,
            no_return_call: blk.no_return_call,
            bad_decode: blk.bad_decode,
            unresolved_indirect: blk.unresolved,
            hidden_preds: hidden_preds_map.get(&va).copied().unwrap_or(0),
            hidden_succs: hidden_succs_map.get(&va).copied().unwrap_or(0),
        });
    }

    // Count outgoing/incoming forward ports for even port distribution.
    let mut out_fwd: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_fwd: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, &(u, v, _)) in raw_edges.iter().enumerate() {
        if u != v && !back_edges.contains(&(u, v)) {
            out_fwd[u].push(idx);
            in_fwd[v].push(idx);
        }
    }

    // Sort ports left-to-right by partner X center to minimize local port crossings.
    for (u, list) in out_fwd.iter_mut().enumerate() {
        list.sort_by(|&a, &b| {
            let va_x = nodes[raw_edges[a].1].x + nodes[raw_edges[a].1].width * 0.5;
            let vb_x = nodes[raw_edges[b].1].x + nodes[raw_edges[b].1].width * 0.5;
            va_x.total_cmp(&vb_x)
                .then_with(|| raw_edges[a].1.cmp(&raw_edges[b].1))
                .then_with(|| u.cmp(&u))
        });
    }
    for list in &mut in_fwd {
        list.sort_by(|&a, &b| {
            let ua_x = nodes[raw_edges[a].0].x + nodes[raw_edges[a].0].width * 0.5;
            let ub_x = nodes[raw_edges[b].0].x + nodes[raw_edges[b].0].width * 0.5;
            ua_x.total_cmp(&ub_x)
                .then_with(|| raw_edges[a].0.cmp(&raw_edges[b].0))
        });
    }

    let mut edges = Vec::with_capacity(raw_edges.len());
    let mut back_lane = 0usize;
    let mut max_right = 0.0f32;
    let mut max_bottom = 0.0f32;
    for node in &nodes {
        max_right = max_right.max(node.x + node.width);
        max_bottom = max_bottom.max(node.y + node.height);
    }

    for (idx, &(u, v, ekind)) in raw_edges.iter().enumerate() {
        let is_back = u == v || back_edges.contains(&(u, v));
        let kind = if is_back {
            GraphEdgeKind::LoopBack
        } else {
            match ekind {
                EdgeKind::CondTaken => GraphEdgeKind::True,
                EdgeKind::CondNotTaken => GraphEdgeKind::False,
                EdgeKind::Indirect => GraphEdgeKind::Indirect,
                EdgeKind::Fall | EdgeKind::Jump | EdgeKind::Call | EdgeKind::TailCall => {
                    GraphEdgeKind::Unconditional
                }
            }
        };

        let src = &nodes[u];
        let dst = &nodes[v];
        let (p0, c1, c2, p3) = if is_back {
            let lane_offset = 24.0 + (back_lane as f32) * 14.0;
            back_lane += 1;
            let gutter_x = (src.x.min(dst.x) - lane_offset).max(8.0);
            let p0 = CubicPoint {
                x: src.x,
                y: src.y + src.height * 0.55,
            };
            let p3 = CubicPoint {
                x: dst.x,
                y: dst.y + dst.height * 0.45,
            };
            let c1 = CubicPoint {
                x: gutter_x,
                y: p0.y,
            };
            let c2 = CubicPoint {
                x: gutter_x,
                y: p3.y,
            };
            (p0, c1, c2, p3)
        } else {
            let out_pos = out_fwd[u].iter().position(|&e| e == idx).unwrap_or(0);
            let out_len = out_fwd[u].len().max(1);
            let in_pos = in_fwd[v].iter().position(|&e| e == idx).unwrap_or(0);
            let in_len = in_fwd[v].len().max(1);
            let p0 = CubicPoint {
                x: src.x + src.width * ((out_pos as f32 + 1.0) / (out_len as f32 + 1.0)),
                y: src.y + src.height,
            };
            let p3 = CubicPoint {
                x: dst.x + dst.width * ((in_pos as f32 + 1.0) / (in_len as f32 + 1.0)),
                y: dst.y,
            };
            let dy = (p3.y - p0.y).abs().max(24.0) * 0.45;
            let c1 = CubicPoint {
                x: p0.x,
                y: p0.y + dy,
            };
            let c2 = CubicPoint {
                x: p3.x,
                y: p3.y - dy,
            };
            (p0, c1, c2, p3)
        };

        edges.push(GraphEdge {
            from: u,
            to: v,
            from_va: src.start,
            to_va: dst.start,
            kind,
            p0,
            c1,
            c2,
            p3,
            is_back_edge: is_back,
        });
    }

    // Emit indirect-jump / jump-table stub badges below relevant visible blocks.
    let mut indirect_stubs = Vec::new();
    let stub_w = 240.0f32;
    let stub_h = 28.0f32;
    let mut stub_y_floor = max_bottom + 24.0;
    for node in &nodes {
        let blk = &func.blocks[&node.start];
        let table_targets = tables.get(&blk.last).map(Vec::len).unwrap_or(0);
        if blk.unresolved || table_targets > 0 {
            let sx = (node.x + (node.width - stub_w) * 0.5).max(left_margin);
            let preferred_y = node.y + node.height + 32.0;
            // Place below the node if clear of other nodes, otherwise in the bottom stub band.
            let overlaps_node = nodes.iter().any(|other| {
                rects_overlap(
                    sx,
                    preferred_y,
                    stub_w,
                    stub_h,
                    other.x - 8.0,
                    other.y - 8.0,
                    other.width + 16.0,
                    other.height + 16.0,
                )
            });
            let sy = if overlaps_node {
                let y = stub_y_floor;
                stub_y_floor += stub_h + 14.0;
                y
            } else {
                preferred_y
            };
            let p0 = CubicPoint {
                x: node.x + node.width * 0.5,
                y: node.y + node.height,
            };
            let p3 = CubicPoint {
                x: sx + stub_w * 0.5,
                y: sy,
            };
            let dy = (p3.y - p0.y).abs().max(18.0) * 0.45;
            max_right = max_right.max(sx + stub_w);
            max_bottom = max_bottom.max(sy + stub_h);
            indirect_stubs.push(IndirectStub {
                from: node.id,
                from_va: node.start,
                target_count: table_targets,
                resolved: table_targets > 0,
                x: sx,
                y: sy,
                width: stub_w,
                height: stub_h,
                p0,
                c1: CubicPoint {
                    x: p0.x,
                    y: p0.y + dy,
                },
                c2: CubicPoint {
                    x: p3.x,
                    y: p3.y - dy,
                },
                p3,
            });
        }
    }

    Ok(GraphLayout {
        mode_used,
        total_blocks,
        shown_blocks: nodes.len(),
        is_large_function,
        bounds_width: max_right + 32.0,
        bounds_height: max_bottom + 32.0,
        nodes,
        edges,
        indirect_stubs,
    })
}

fn extract_neighborhood(
    entry: Va,
    func: &cfg::Function,
    center: Va,
    max_hops: usize,
) -> (Vec<Va>, BTreeMap<Va, usize>, BTreeMap<Va, usize>) {
    // Resolve `center` to the block containing it, falling back to `entry` or first block.
    let start_va = func
        .blocks
        .iter()
        .find(|&(start, blk)| center >= *start && center < blk.end)
        .map(|(&start, _)| start)
        .or_else(|| func.blocks.contains_key(&entry).then_some(entry))
        .unwrap_or_else(|| *func.blocks.keys().next().expect("non-empty blocks"));

    let mut preds: BTreeMap<Va, Vec<Va>> = BTreeMap::new();
    let mut succs: BTreeMap<Va, Vec<Va>> = BTreeMap::new();
    for (&va, blk) in &func.blocks {
        let mut s_list = Vec::new();
        for &(t, _) in &blk.succs {
            if func.blocks.contains_key(&t) && !s_list.contains(&t) {
                s_list.push(t);
                preds.entry(t).or_default().push(va);
            }
        }
        succs.insert(va, s_list);
    }

    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert(start_va);
    q.push_back((start_va, 0usize));

    while let Some((cur, depth)) = q.pop_front() {
        if depth >= max_hops {
            continue;
        }
        if let Some(s_list) = succs.get(&cur) {
            for &nxt in s_list {
                if visited.insert(nxt) {
                    q.push_back((nxt, depth + 1));
                }
            }
        }
        if let Some(p_list) = preds.get(&cur) {
            for &prv in p_list {
                if visited.insert(prv) {
                    q.push_back((prv, depth + 1));
                }
            }
        }
    }

    let mut hidden_preds = BTreeMap::new();
    let mut hidden_succs = BTreeMap::new();
    for &va in &visited {
        let hp = preds
            .get(&va)
            .map_or(0, |ps| ps.iter().filter(|p| !visited.contains(p)).count());
        let hs = succs
            .get(&va)
            .map_or(0, |ss| ss.iter().filter(|s| !visited.contains(s)).count());
        if hp > 0 {
            hidden_preds.insert(va, hp);
        }
        if hs > 0 {
            hidden_succs.insert(va, hs);
        }
    }

    (visited.into_iter().collect(), hidden_preds, hidden_succs)
}

fn find_back_edges(
    n: usize,
    entry_id: usize,
    adj: &[Vec<(usize, EdgeKind)>],
) -> BTreeSet<(usize, usize)> {
    // Iterative DFS color: 0 = white, 1 = gray (on stack), 2 = black (done).
    let mut color = vec![0u8; n];
    let mut back_edges = BTreeSet::new();
    let mut roots = Vec::with_capacity(n);
    roots.push(entry_id);
    for u in 0..n {
        if u != entry_id {
            roots.push(u);
        }
    }

    let mut stack: Vec<(usize, usize)> = Vec::new();
    for root in roots {
        if color[root] != 0 {
            continue;
        }
        color[root] = 1;
        stack.push((root, 0));
        while let Some((u, idx)) = stack.last_mut() {
            let u_val = *u;
            if *idx < adj[u_val].len() {
                let v = adj[u_val][*idx].0;
                *idx += 1;
                if color[v] == 1 {
                    back_edges.insert((u_val, v));
                } else if color[v] == 0 {
                    color[v] = 1;
                    stack.push((v, 0));
                }
            } else {
                color[u_val] = 2;
                stack.pop();
            }
        }
    }
    back_edges
}

fn update_positions(layer: &[usize], pos: &mut [usize]) {
    for (idx, &u) in layer.iter().enumerate() {
        pos[u] = idx;
    }
}

fn sort_layer_by_barycenter(layer: &mut [usize], neighbors: &[Vec<usize>], pos: &[usize]) {
    let mut keyed: Vec<(f32, usize)> = layer
        .iter()
        .enumerate()
        .map(|(orig, &u)| {
            let nb = &neighbors[u];
            let bc = if nb.is_empty() {
                orig as f32
            } else {
                nb.iter().map(|&v| pos[v] as f32).sum::<f32>() / (nb.len() as f32)
            };
            (bc, u)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (slot, (_, u)) in layer.iter_mut().zip(keyed) {
        *slot = u;
    }
}

fn refine_row_x(
    row: &[usize],
    neighbors: &[Vec<usize>],
    widths: &[f32],
    xs: &mut [f32],
    gap: f32,
    left_margin: f32,
) {
    if row.is_empty() {
        return;
    }

    #[derive(Clone, Copy)]
    struct Cluster {
        start_idx: usize,
        count: usize,
        total_w: f32,
        sum_offset_diff: f32,
        left: f32,
    }

    let targets: Vec<f32> = row
        .iter()
        .map(|&u| {
            let nb = &neighbors[u];
            if nb.is_empty() {
                xs[u]
            } else {
                let mut centers: Vec<f32> = nb.iter().map(|&v| xs[v] + widths[v] * 0.5).collect();
                centers.sort_by(f32::total_cmp);
                let median = centers[centers.len() / 2];
                median - widths[u] * 0.5
            }
        })
        .collect();

    // O(k) 1D contiguous-cluster least-squares centering: merges overlapping
    // siblings around their mean desired offset so fan-out spreads symmetrically
    // left and right instead of ratcheting rightward.
    let mut stack: Vec<Cluster> = Vec::with_capacity(row.len());
    for (i, &target) in targets.iter().enumerate() {
        let mut cur = Cluster {
            start_idx: i,
            count: 1,
            total_w: widths[row[i]],
            sum_offset_diff: target,
            left: target,
        };
        while let Some(prev) = stack.last_mut() {
            if prev.left + prev.total_w + gap > cur.left {
                let shift_offset = prev.total_w + gap;
                prev.sum_offset_diff += cur.sum_offset_diff - shift_offset * (cur.count as f32);
                prev.total_w += gap + cur.total_w;
                prev.count += cur.count;
                prev.left = prev.sum_offset_diff / (prev.count as f32);
                cur = stack.pop().expect("non-empty stack");
            } else {
                break;
            }
        }
        stack.push(cur);
    }

    // Clamp cluster positions monotonically from left_margin to preserve non-overlap.
    let mut min_left = left_margin;
    for cluster in &mut stack {
        if cluster.left < min_left {
            cluster.left = min_left;
        }
        let mut cursor = cluster.left;
        for &u in &row[cluster.start_idx..cluster.start_idx + cluster.count] {
            xs[u] = cursor;
            cursor += widths[u] + gap;
        }
        min_left = cluster.left + cluster.total_w + gap;
    }
}

#[allow(clippy::too_many_arguments)]
fn rects_overlap(ax: f32, ay: f32, aw: f32, ah: f32, bx: f32, by: f32, bw: f32, bh: f32) -> bool {
    ax < bx + bw && ax + aw > bx && ay < by + bh && ay + ah > by
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_block(start: u64, end: u64, succs: Vec<(u64, EdgeKind)>) -> (Va, cfg::Block) {
        (
            Va(start),
            cfg::Block {
                end: Va(end),
                last: Va(end.saturating_sub(2).max(start)),
                insns: 3,
                succs: succs.into_iter().map(|(t, k)| (Va(t), k)).collect(),
                unresolved: false,
                import: None,
                bad_decode: false,
                no_return_call: false,
            },
        )
    }

    fn assert_no_node_overlaps(layout: &GraphLayout) {
        for i in 0..layout.nodes.len() {
            let a = &layout.nodes[i];
            for b in &layout.nodes[i + 1..] {
                assert!(
                    !rects_overlap(a.x, a.y, a.width, a.height, b.x, b.y, b.width, b.height),
                    "nodes {} ({}) and {} ({}) overlap: ({},{},{},{}) vs ({},{},{},{})",
                    a.id,
                    a.start,
                    b.id,
                    b.start,
                    a.x,
                    a.y,
                    a.width,
                    a.height,
                    b.x,
                    b.y,
                    b.width,
                    b.height
                );
            }
        }
    }

    #[test]
    fn diamond_and_loop_layout() {
        let mut func = cfg::Function::default();
        let blocks = [
            mk_block(
                0x1000,
                0x1010,
                vec![
                    (0x1010, EdgeKind::CondTaken),
                    (0x1020, EdgeKind::CondNotTaken),
                ],
            ),
            mk_block(0x1010, 0x1020, vec![(0x1030, EdgeKind::Jump)]),
            mk_block(0x1020, 0x1030, vec![(0x1030, EdgeKind::Fall)]),
            mk_block(
                0x1030,
                0x1040,
                vec![
                    (0x1000, EdgeKind::CondTaken),
                    (0x1040, EdgeKind::CondNotTaken),
                ],
            ),
            mk_block(0x1040, 0x1050, vec![]),
        ];
        for (va, b) in blocks {
            func.blocks.insert(va, b);
        }
        let tables = BTreeMap::new();
        let metrics = GraphMetrics::default();
        let cancel = AtomicBool::new(false);
        let dims = |_: Va, _: &cfg::Block| (260.0, 96.0);

        let a = layout_function(
            Va(0x1000),
            &func,
            &tables,
            &dims,
            LayoutMode::Auto,
            &metrics,
            &cancel,
        )
        .expect("layout");
        let b = layout_function(
            Va(0x1000),
            &func,
            &tables,
            &dims,
            LayoutMode::Auto,
            &metrics,
            &cancel,
        )
        .expect("layout deterministic");
        assert_eq!(a, b);
        assert_eq!(a.mode_used, LayoutModeKind::Full);
        assert_eq!(a.shown_blocks, 5);
        assert_no_node_overlaps(&a);
        assert!(
            a.edges
                .iter()
                .any(|e| e.kind == GraphEdgeKind::LoopBack && e.is_back_edge)
        );
        assert!(a.edges.iter().any(|e| e.kind == GraphEdgeKind::True));
        assert!(a.edges.iter().any(|e| e.kind == GraphEdgeKind::False));
    }

    #[test]
    fn large_function_three_modes_and_cancel() {
        let mut func = cfg::Function::default();
        let count = 1200u64;
        for i in 0..count {
            let start = 0x10000 + i * 0x10;
            let succs = if i + 1 < count {
                vec![(start + 0x10, EdgeKind::Fall)]
            } else {
                vec![]
            };
            let (va, b) = mk_block(start, start + 0x10, succs);
            func.blocks.insert(va, b);
        }
        let tables = BTreeMap::new();
        let metrics = GraphMetrics::default();
        let dims = |_: Va, _: &cfg::Block| (240.0, 80.0);

        // Auto switches to Neighborhood for > 1000 blocks.
        let cancel = AtomicBool::new(false);
        let auto_layout = layout_function(
            Va(0x10000),
            &func,
            &tables,
            &dims,
            LayoutMode::Auto,
            &metrics,
            &cancel,
        )
        .expect("auto neighborhood");
        assert!(auto_layout.is_large_function);
        assert_eq!(auto_layout.mode_used, LayoutModeKind::Neighborhood);
        assert_eq!(auto_layout.total_blocks, 1200);
        assert_eq!(auto_layout.shown_blocks, 3); // entry + 2 hops
        assert_no_node_overlaps(&auto_layout);

        // Fast lays out all 1200 blocks without recursion overflow or overlap.
        let fast_layout = layout_function(
            Va(0x10000),
            &func,
            &tables,
            &dims,
            LayoutMode::Fast,
            &metrics,
            &cancel,
        )
        .expect("fast");
        assert_eq!(fast_layout.mode_used, LayoutModeKind::Fast);
        assert_eq!(fast_layout.shown_blocks, 1200);
        assert_no_node_overlaps(&fast_layout);

        // Cancellation returns Err(LayoutError::Cancelled).
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            layout_function(
                Va(0x10000),
                &func,
                &tables,
                &dims,
                LayoutMode::Full,
                &metrics,
                &cancelled
            ),
            Err(LayoutError::Cancelled)
        );
    }

    #[test]
    fn indirect_jump_table_stub_emitted() {
        let mut func = cfg::Function::default();
        let (va, mut blk) = mk_block(0x2000, 0x2010, vec![]);
        blk.unresolved = false;
        let last = blk.last;
        func.blocks.insert(va, blk);
        let mut tables = BTreeMap::new();
        tables.insert(last, vec![Va(0x2100), Va(0x2120), Va(0x2140)]);
        let layout = layout_function(
            Va(0x2000),
            &func,
            &tables,
            &|_, _| (260.0, 90.0),
            LayoutMode::Full,
            &GraphMetrics::default(),
            &AtomicBool::new(false),
        )
        .expect("layout");
        assert_eq!(layout.indirect_stubs.len(), 1);
        assert!(layout.indirect_stubs[0].resolved);
        assert_eq!(layout.indirect_stubs[0].target_count, 3);
    }

    #[test]
    fn wide_fanout_stays_centered_without_rightward_drift() {
        let mut func = cfg::Function::default();
        let fanout = 24u64;
        let entry_succs: Vec<(u64, EdgeKind)> = (0..fanout)
            .map(|i| (0x2000 + i * 0x10, EdgeKind::Indirect))
            .collect();
        let (entry_va, entry_blk) = mk_block(0x1000, 0x1010, entry_succs);
        func.blocks.insert(entry_va, entry_blk);

        for i in 0..fanout {
            let child_va = 0x2000 + i * 0x10;
            let grand_va = 0x3000 + i * 0x10;
            let (cv, cb) = mk_block(child_va, child_va + 0x10, vec![(grand_va, EdgeKind::Fall)]);
            let (gv, gb) = mk_block(grand_va, grand_va + 0x10, vec![]);
            func.blocks.insert(cv, cb);
            func.blocks.insert(gv, gb);
        }

        let layout = layout_function(
            Va(0x1000),
            &func,
            &BTreeMap::new(),
            &|_, _| (260.0, 90.0),
            LayoutMode::Full,
            &GraphMetrics::default(),
            &AtomicBool::new(false),
        )
        .expect("layout");

        assert_no_node_overlaps(&layout);

        let min_x = layout
            .nodes
            .iter()
            .map(|n| n.x)
            .fold(f32::INFINITY, f32::min);
        assert!(
            (min_x - 24.0).abs() < 0.5,
            "leftmost node should sit at left_margin (24.0), got {min_x}"
        );

        let entry = layout.nodes.iter().find(|n| n.is_entry).expect("entry");
        let entry_cx = entry.x + entry.width * 0.5;
        let child_min = layout
            .nodes
            .iter()
            .filter(|n| n.layer == 1)
            .map(|n| n.x)
            .fold(f32::INFINITY, f32::min);
        let child_max = layout
            .nodes
            .iter()
            .filter(|n| n.layer == 1)
            .map(|n| n.x + n.width)
            .fold(0.0f32, f32::max);
        let children_mid = (child_min + child_max) * 0.5;
        assert!(
            (entry_cx - children_mid).abs() <= entry.width,
            "entry center {entry_cx} drifted from children midpoint {children_mid}"
        );
        assert!(
            layout.bounds_width < 24.0 * (260.0 + 40.0) + 200.0,
            "bounds_width bloated to {}",
            layout.bounds_width
        );
    }
}
