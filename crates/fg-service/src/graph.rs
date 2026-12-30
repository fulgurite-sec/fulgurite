// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Function CFG graph construction: pairs deterministic Sugiyama layout from
//! `fg-analysis::graph_layout` with decoded per-block assembly lines.

pub use fg_analysis::graph_layout::{
    CubicPoint, DEFAULT_LARGE_FUNCTION_THRESHOLD, DEFAULT_NEIGHBORHOOD_HOPS, GraphEdge,
    GraphEdgeKind, GraphLayout, GraphMetrics, GraphNode, IndirectStub, LayoutError, LayoutMode,
    LayoutModeKind,
};

use crate::Session;
use crate::disasm::{Line, Options};
use crate::functions::FunctionsError;
use fg_core::Va;
use fg_ir::{Flow, Syntax, Token};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

/// One decoded instruction or bad-byte line inside a [`GraphBlockView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GraphBlockLine {
    /// Virtual address of the instruction or bad byte.
    pub va: Va,
    /// Compact lowercase hex bytes.
    pub bytes_hex: String,
    /// Plain formatted text of the instruction.
    pub text: String,
    /// Syntax-colored display tokens.
    pub tokens: Vec<Token>,
    /// Control-flow classification of the instruction, if decoded cleanly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<Flow>,
    /// Optional user comment attached to `va`.
    pub comment: Option<String>,
}

/// One laid-out basic block together with its rendered lines.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct GraphBlockView {
    /// Node index matching [`GraphNode::id`].
    pub id: usize,
    /// Block start VA.
    pub start: Va,
    /// Block end VA (exclusive).
    pub end: Va,
    /// Top-left X coordinate.
    pub x: f32,
    /// Top-left Y coordinate.
    pub y: f32,
    /// Card width.
    pub width: f32,
    /// Card height.
    pub height: f32,
    /// Sugiyama layer index.
    pub layer: usize,
    /// True if this is the function entry block.
    pub is_entry: bool,
    /// True if this block ends in a no-return call.
    pub no_return_call: bool,
    /// True if decoding failed at the end of this block.
    pub bad_decode: bool,
    /// True if this block ends in an unresolved indirect jump.
    pub unresolved_indirect: bool,
    /// Hidden predecessors outside the visible neighborhood.
    pub hidden_preds: usize,
    /// Hidden successors outside the visible neighborhood.
    pub hidden_succs: usize,
    /// Decoded lines inside this block.
    pub lines: Vec<GraphBlockLine>,
}

/// Complete laid-out function graph ready for rendering.
#[derive(Clone, Debug, Serialize)]
pub struct FunctionGraph {
    /// Function entry VA.
    pub entry: Va,
    /// Display name of the function, if known.
    pub name: Option<String>,
    /// Layout geometry, edges, and indirect-jump stubs.
    pub layout: GraphLayout,
    /// Visible block views in node-id order.
    pub blocks: Vec<GraphBlockView>,
}

/// Why a function graph could not be built.
#[derive(Debug)]
pub enum GraphError {
    /// Underlying function recovery failed or architecture is unsupported.
    Functions(FunctionsError),
    /// No accepted function starts at this entry address.
    UnknownFunction(Va),
    /// Cooperative cancellation was triggered.
    Cancelled,
}

impl fmt::Display for GraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GraphError::Functions(e) => e.fmt(f),
            GraphError::UnknownFunction(va) => write!(f, "no recovered function starts at {va}"),
            GraphError::Cancelled => write!(f, "CFG layout cancelled"),
        }
    }
}

impl std::error::Error for GraphError {}

/// Builds the laid-out [`FunctionGraph`] for the recovered function at `entry`.
pub fn build(
    session: &Session,
    entry: Va,
    mode: LayoutMode,
    syntax: Syntax,
    metrics: &GraphMetrics,
    cancel: &AtomicBool,
) -> Result<FunctionGraph, GraphError> {
    build_with_block_sizes(session, entry, mode, syntax, metrics, cancel, None, true)
}

/// Builds the laid-out [`FunctionGraph`] for `entry` with optional pre-measured
/// per-block dimensions (for example, MIR block cards) and optional assembly
/// line decoding.
#[allow(clippy::too_many_arguments)]
pub fn build_with_block_sizes(
    session: &Session,
    entry: Va,
    mode: LayoutMode,
    syntax: Syntax,
    metrics: &GraphMetrics,
    cancel: &AtomicBool,
    custom_sizes: Option<&BTreeMap<Va, (f32, f32)>>,
    decode_asm: bool,
) -> Result<FunctionGraph, GraphError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(GraphError::Cancelled);
    }
    let arch = session
        .arch()
        .ok_or(GraphError::Functions(FunctionsError::NoDecoder))?;
    let analysis = crate::functions::analyse(session).map_err(GraphError::Functions)?;
    let (_, cfg) = analysis.as_ref();
    let func = cfg
        .functions
        .get(&entry)
        .ok_or(GraphError::UnknownFunction(entry))?;

    let namer = crate::disasm::Namer::new(session, arch);
    let name = namer.exact_label(entry.0);
    let opts = Options::with_syntax(syntax);

    // Estimate block dimensions without decoding hidden blocks up front when the
    // function is large in Auto/Neighborhood mode or when custom sizes are supplied.
    let mut decoded_cache: BTreeMap<Va, Vec<GraphBlockLine>> = BTreeMap::new();
    let decode_small_eagerly = decode_asm
        && custom_sizes.is_none()
        && func.blocks.len() <= DEFAULT_LARGE_FUNCTION_THRESHOLD
        && !matches!(mode, LayoutMode::Neighborhood { .. });

    if decode_small_eagerly {
        for (&start, blk) in &func.blocks {
            if cancel.load(Ordering::Relaxed) {
                return Err(GraphError::Cancelled);
            }
            decoded_cache.insert(start, decode_block_lines(session, start, blk.end, opts));
        }
    }

    let layout = fg_analysis::graph_layout::layout_function(
        entry,
        func,
        &cfg.tables,
        &|start, blk| {
            if let Some(sizes) = custom_sizes
                && let Some(&(w, h)) = sizes.get(&start)
            {
                return (w, h);
            }
            if let Some(lines) = decoded_cache.get(&start) {
                measure_block(lines, metrics)
            } else {
                let est_lines = (blk.insns.max(1) as f32).min(64.0);
                let w = metrics
                    .min_node_width
                    .max(300.0)
                    .min(metrics.max_node_width);
                let h =
                    metrics.header_height + metrics.pad_y * 2.0 + est_lines * metrics.line_height;
                (w, h)
            }
        },
        mode,
        metrics,
        cancel,
    )
    .map_err(|LayoutError::Cancelled| GraphError::Cancelled)?;

    // Decode only the visible nodes when assembly lines were requested.
    let mut blocks = Vec::with_capacity(layout.nodes.len());
    for node in &layout.nodes {
        if cancel.load(Ordering::Relaxed) {
            return Err(GraphError::Cancelled);
        }
        let lines = if decode_asm {
            match decoded_cache.remove(&node.start) {
                Some(l) => l,
                None => decode_block_lines(session, node.start, node.end, opts),
            }
        } else {
            Vec::new()
        };
        blocks.push(GraphBlockView {
            id: node.id,
            start: node.start,
            end: node.end,
            x: node.x,
            y: node.y,
            width: node.width,
            height: node.height,
            layer: node.layer,
            is_entry: node.is_entry,
            no_return_call: node.no_return_call,
            bad_decode: node.bad_decode,
            unresolved_indirect: node.unresolved_indirect,
            hidden_preds: node.hidden_preds,
            hidden_succs: node.hidden_succs,
            lines,
        });
    }

    Ok(FunctionGraph {
        entry,
        name,
        layout,
        blocks,
    })
}

fn decode_block_lines(session: &Session, start: Va, end: Va, opts: Options) -> Vec<GraphBlockLine> {
    let target = crate::disasm::Target::Range { start, end };
    let Ok(lines) = crate::disasm::disassemble(session, &target, opts) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in lines {
        match line {
            Line::Insn(il) => {
                let text: String = il.tokens.iter().map(|t| t.text.as_str()).collect();
                let bytes_hex = format_bytes_hex(il.insn.bytes.as_slice());
                let comment = session.comment_at(il.insn.va);
                out.push(GraphBlockLine {
                    va: il.insn.va,
                    bytes_hex,
                    text,
                    tokens: il.tokens,
                    flow: Some(il.insn.flow),
                    comment,
                });
            }
            Line::Bad { va, bytes, error } => {
                out.push(GraphBlockLine {
                    va,
                    bytes_hex: format_bytes_hex(&bytes),
                    text: format!("<bad: {error}>"),
                    tokens: Vec::new(),
                    flow: None,
                    comment: session.comment_at(va),
                });
            }
            Line::Region { .. } | Line::Label { .. } => {}
        }
    }
    out
}

fn measure_block(lines: &[GraphBlockLine], m: &GraphMetrics) -> (f32, f32) {
    let max_chars = lines
        .iter()
        .map(|l| {
            let extra = l.comment.as_ref().map_or(0, |c| c.len() + 3);
            10 + l.text.len() + extra
        })
        .max()
        .unwrap_or(24);
    let w =
        (max_chars as f32 * m.char_width + m.pad_x * 2.0).clamp(m.min_node_width, m.max_node_width);
    let h = m.header_height + m.pad_y * 2.0 + (lines.len().max(1) as f32) * m.line_height;
    (w, h)
}

fn format_bytes_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Session;

    fn sample_elf_session() -> Option<Session> {
        for path in ["/bin/true", "/usr/bin/true"] {
            if let Ok(sess) = Session::open(path) {
                return Some(sess);
            }
        }
        None
    }

    #[test]
    fn custom_block_sizes_and_skip_asm_decode() {
        let Some(sess) = sample_elf_session() else {
            return;
        };
        let funcs = sess.functions().expect("recover functions");
        let Some(first) = funcs.functions.first() else {
            return;
        };
        let metrics = GraphMetrics::default();
        let cancel = AtomicBool::new(false);

        let full = sess
            .function_graph(
                first.entry,
                LayoutMode::Auto,
                Syntax::Intel,
                &metrics,
                &cancel,
            )
            .expect("build default graph");
        assert!(!full.blocks.is_empty());
        assert!(!full.blocks[0].lines.is_empty());

        let mut custom = BTreeMap::new();
        custom.insert(full.blocks[0].start, (412.0, 144.0));
        let mir_sized = sess
            .function_graph_with_block_sizes(
                first.entry,
                LayoutMode::Auto,
                Syntax::Intel,
                &metrics,
                &cancel,
                Some(&custom),
                false,
            )
            .expect("build custom-sized graph");
        assert_eq!(mir_sized.blocks.len(), full.blocks.len());
        let b0 = mir_sized
            .blocks
            .iter()
            .find(|b| b.start == full.blocks[0].start)
            .expect("entry block present");
        assert!((b0.width - 412.0).abs() < 0.01);
        assert!((b0.height - 144.0).abs() < 0.01);
        assert!(mir_sized.blocks.iter().all(|b| b.lines.is_empty()));
    }

    #[test]
    fn pre_cancelled_graph_aborts_immediately() {
        let Some(sess) = sample_elf_session() else {
            return;
        };
        let funcs = sess.functions().expect("recover functions");
        let Some(first) = funcs.functions.first() else {
            return;
        };
        let metrics = GraphMetrics::default();
        let cancel = AtomicBool::new(true);
        let res = sess.function_graph(
            first.entry,
            LayoutMode::Auto,
            Syntax::Intel,
            &metrics,
            &cancel,
        );
        assert!(matches!(res, Err(GraphError::Cancelled)));
    }
}
