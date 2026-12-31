// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Thread-safe shared state hub synchronizing `AppController`, `ThemeBridge`,
//! and the virtualized `QAbstractListModel`s with zero raw pointers.

use crate::diagnostics::{DiagnosticReport, GuiConfig};
use crate::highlight::{DisasmRowData, IrRowData};
use fg_service::graph::GraphEdgeKind;
use fg_service::hex::HexByteState;
use fg_service::ir::{Flow, TokenKind};
use fg_theme::openvsx::OpenVsxEntry;
use fg_theme::{Theme, ThemePalette, ThemeRegistry, default_theme};
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CONSOLE_ROWS: usize = 500;

/// Compact function entry displayed in `FunctionListModel`.
#[derive(Clone, Debug)]
pub struct FunctionRowData {
    pub entry: u64,
    pub entry_hex: String,
    pub display_name: String,
    pub size_bytes: u64,
    pub size_text: String,
    pub blocks_text: String,
    pub confidence: f32,
    pub confidence_text: String,
    /// `"certain"`, `"strong"`, `"weak"`, `"guess"`, or `"user"`.
    pub confidence_tier: &'static str,
    pub is_no_return: bool,
    pub is_unresolved: bool,
    pub found_by: String,
}

/// One entry in the `Ctrl+K` Command Palette.
#[derive(Clone, Debug)]
pub struct CommandRowData {
    /// `"cmd"`, `"fn"`, or `"theme"`.
    pub kind: &'static str,
    pub title: String,
    pub subtitle: String,
    pub shortcut: String,
    pub action_id: String,
    pub action_arg: String,
}

/// One 16-byte row cached in `HexListModel`.
#[derive(Clone, Debug)]
pub struct HexRowData {
    pub va: u64,
    pub va_hex: String,
    pub file_off_hex: String,
    pub bytes: Vec<u8>,
    pub states: Vec<HexByteState>,
}

/// Synced byte range highlighted across Disassembly, IR, and Hex View.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HexSelection {
    pub start: u64,
    pub len: u64,
}

impl HexSelection {
    /// Exclusive end VA of the highlighted byte range.
    #[must_use]
    pub fn end(self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// One incoming or outgoing cross-reference displayed in `XrefsListModel`.
#[derive(Clone, Debug)]
pub struct XrefRowData {
    /// `"IN"` or `"OUT"`.
    pub direction: &'static str,
    /// Hex address displayed and jumped to on double-click (`from` for IN, `to` for OUT).
    pub jump_va_hex: String,
    pub site: String,
    pub kind_label: String,
    /// `"call"`, `"branch"`, `"data"`, or `"ptr"`.
    pub kind_tier: &'static str,
    pub via: String,
    pub certain: bool,
}

/// One fact slot entry displayed in `FactsListModel`.
#[derive(Clone, Debug)]
pub struct FactSlotRowData {
    pub slot_kind: String,
    pub verdict: String,
    pub claim: String,
    pub pass: String,
    pub status: String,
    pub confidence_text: String,
    /// `"certain"`, `"strong"`, `"weak"`, `"guess"`, or `"user"`.
    pub confidence_tier: &'static str,
    pub evidence_lines: String,
    pub competing_count: i32,
}

/// One stack-frame slot displayed in `StackFrameListModel`.
#[derive(Clone, Debug)]
pub struct StackSlotRowData {
    pub label: String,
    pub offset_hex: String,
    pub size_text: String,
    pub role: String,
    pub promoted_to: String,
    pub is_promoted: bool,
    pub escaped: bool,
    pub overlapping: bool,
    pub access_summary: String,
    pub first_va_hex: String,
}

/// One activity log entry displayed in `ConsoleListModel`.
#[derive(Clone, Debug)]
pub struct ConsoleRowData {
    pub timestamp: String,
    /// `"info"`, `"ok"`, `"warn"`, or `"err"`.
    pub level: &'static str,
    pub message: String,
}

/// One instruction or MIR line inside a laid-out CFG basic block.
#[derive(Clone, Debug)]
pub struct GraphLineData {
    pub va: u64,
    pub va_hex: String,
    pub target_va_hex: String,
    pub styled_html: String,
    pub raw_tokens: Vec<(TokenKind, String)>,
    pub flow: Option<Flow>,
    pub plain_text: String,
    pub comment: Option<String>,
    pub ir_row: Option<IrRowData>,
}

/// One laid-out basic block card in the CFG Graph view.
#[derive(Clone, Debug)]
pub struct GraphBlockData {
    pub id: usize,
    pub label: String,
    pub start_va: u64,
    pub end_va: u64,
    pub start_hex: String,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub is_entry: bool,
    pub no_return_call: bool,
    pub bad_decode: bool,
    pub unresolved_indirect: bool,
    pub hidden_preds: usize,
    pub hidden_succs: usize,
    pub lines: Vec<GraphLineData>,
    pub body_styled_html: String,
}

/// One routed cubic Bezier CFG edge between two visible blocks.
#[derive(Clone, Debug)]
pub struct GraphEdgeData {
    pub from: usize,
    pub to: usize,
    pub kind: GraphEdgeKind,
    pub p0: (f32, f32),
    pub c1: (f32, f32),
    pub c2: (f32, f32),
    pub p3: (f32, f32),
}

/// One indirect jump / switch-table stub badge attached to a block.
#[derive(Clone, Debug)]
pub struct GraphStubData {
    pub from_hex: String,
    pub label: String,
    pub resolved: bool,
    pub target_count: usize,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub p0: (f32, f32),
    pub c1: (f32, f32),
    pub c2: (f32, f32),
    pub p3: (f32, f32),
}

/// Complete laid-out CFG snapshot shared from `GraphWorker` to `GraphNodeListModel`.
#[derive(Clone, Debug)]
pub struct GraphSnapshot {
    pub function_entry: u64,
    pub function_name: String,
    /// `"asm"` or `"mir"`.
    pub content_mode: String,
    /// `"full"`, `"fast"`, or `"neighborhood"`.
    pub mode_used: String,
    pub total_blocks: usize,
    pub shown_blocks: usize,
    pub is_large_function: bool,
    pub neighborhood_hops: usize,
    pub neighborhood_center_hex: String,
    pub layout_elapsed_ms: f64,
    pub bounds_width: f32,
    pub bounds_height: f32,
    pub fallback_note: String,
    pub blocks: Vec<GraphBlockData>,
    pub edges: Vec<GraphEdgeData>,
    pub stubs: Vec<GraphStubData>,
}

/// Summary metadata displayed at the top of the Binary Overview tab.
#[derive(Clone, Debug, Default)]
pub struct OverviewSummaryData {
    pub format_name: String,
    pub arch_text: String,
    pub binary_kind: String,
    pub entry_hex: String,
    pub file_size_text: String,
    pub sha256_hex: String,
    pub build_id: String,
    pub is_stripped: bool,
    pub libraries_text: String,
    pub library_count: i32,
    pub symbol_count: i32,
    pub import_count: i32,
    pub export_count: i32,
    pub rwx_count: i32,
    pub anomaly_count: i32,
    pub function_count_text: String,
    pub block_count_text: String,
}

/// One exploit-mitigation check displayed in `MitigationListModel`.
#[derive(Clone, Debug)]
pub struct MitigationRowData {
    pub name: String,
    pub verdict_label: &'static str,
    /// `"good"`, `"warn"`, `"bad"`, or `"muted"`.
    pub verdict_tier: &'static str,
    pub summary: String,
    pub why_it_matters: String,
    pub evidence_text: String,
    /// First evidence file-offset query (`"off:0x..."`) or empty.
    pub span_query: String,
    /// Compact label for the first evidence span (`"0x120 (+4 B)"`) or empty.
    pub span_label: String,
}

/// One loader-truth segment or advisory section displayed in `RegionListModel`.
#[derive(Clone, Debug)]
pub struct RegionRowData {
    pub name: String,
    pub va_hex: String,
    pub mem_size_text: String,
    pub file_offset_hex: String,
    pub file_offset_query: String,
    pub file_size_text: String,
    pub perms_text: String,
    pub is_rwx: bool,
    pub defined_by_label: String,
    pub defined_by_query: String,
}

/// One format header field with file-byte provenance displayed in `HeaderFieldListModel`.
#[derive(Clone, Debug)]
pub struct HeaderFieldRowData {
    pub group: String,
    pub name: String,
    pub value: String,
    pub span_label: String,
    pub span_query: String,
}

/// One loader anomaly displayed in `AnomalyListModel`.
#[derive(Clone, Debug)]
pub struct AnomalyRowData {
    pub severity_label: &'static str,
    /// `"bad"`, `"warn"`, or `"info"`.
    pub severity_tier: &'static str,
    pub code: String,
    pub message: String,
    pub os_behaviour: String,
    pub span_label: String,
    pub span_query: String,
}

/// Complete Overview snapshot shared from `AnalysisWorker` to Overview models.
#[derive(Clone, Debug, Default)]
pub struct OverviewSnapshot {
    pub summary: OverviewSummaryData,
    pub mitigations: Vec<MitigationRowData>,
    pub segments: Vec<RegionRowData>,
    pub sections: Vec<RegionRowData>,
    pub headers: Vec<HeaderFieldRowData>,
    pub anomalies: Vec<AnomalyRowData>,
}

/// One symbol, import, or export row displayed in `SymbolsListModel`.
#[derive(Clone, Debug)]
pub struct SymbolRowData {
    pub name: String,
    pub va: u64,
    pub va_hex: String,
    pub size: u64,
    pub size_text: String,
    pub table_label: &'static str,
    /// `"import"`, `"export"`, `"func"`, or `"data"`.
    pub category: &'static str,
    pub is_import: bool,
    pub is_export: bool,
    pub is_func: bool,
    pub is_static: bool,
    pub is_dynamic: bool,
    pub kind_label: &'static str,
    pub binding_label: &'static str,
    pub detail: String,
}

/// One extracted string row displayed in `StringsListModel`.
#[derive(Clone, Debug)]
pub struct StringRowData {
    pub va: u64,
    pub va_hex: String,
    pub file_offset_hex: String,
    pub file_offset_query: String,
    pub byte_len: u32,
    pub len_text: String,
    /// `"ascii"`, `"utf16le"`, or `"utf16be"`.
    pub encoding_id: &'static str,
    pub encoding_label: &'static str,
    pub section: String,
    pub text: String,
    pub xref_count: usize,
    pub first_xref_hex: String,
}

/// Shared application snapshot read by QML models on the Qt main thread.
pub struct AppHub {
    pub config: Mutex<GuiConfig>,
    pub keybind_preset: Mutex<String>,
    pub palette: Mutex<ThemePalette>,
    pub active_theme_id: Mutex<String>,
    pub themes: Mutex<Vec<Theme>>,
    pub store_entries: Mutex<Vec<OpenVsxEntry>>,
    pub functions: Mutex<Vec<FunctionRowData>>,
    pub disasm_rows: Mutex<Vec<DisasmRowData>>,
    pub ir_rows: Mutex<Vec<IrRowData>>,
    pub ir_show_origins: Mutex<bool>,
    pub selected_function_va: Mutex<u64>,
    pub cursor_va: Mutex<u64>,
    pub hex_rows: Mutex<Vec<HexRowData>>,
    pub hex_window_start: Mutex<u64>,
    pub hex_selection: Mutex<HexSelection>,
    pub xrefs_in: Mutex<Vec<XrefRowData>>,
    pub xrefs_out: Mutex<Vec<XrefRowData>>,
    pub fact_slots: Mutex<Vec<FactSlotRowData>>,
    pub stack_slots: Mutex<Vec<StackSlotRowData>>,
    pub console_rows: Mutex<Vec<ConsoleRowData>>,
    pub graph_snapshot: Mutex<Option<GraphSnapshot>>,
    pub overview: Mutex<Option<OverviewSnapshot>>,
    pub symbols: Mutex<Vec<SymbolRowData>>,
    pub strings: Mutex<Vec<StringRowData>>,
    pub diagnostics_report: Mutex<DiagnosticReport>,
    pub startup_binary: Mutex<Option<String>>,
    pub smoke_test_mode: Mutex<bool>,
    pub smoke_test_failed: AtomicBool,
}

static HUB: OnceLock<AppHub> = OnceLock::new();

/// Initializes (if needed) and returns the process-wide [`AppHub`].
pub fn hub() -> &'static AppHub {
    HUB.get_or_init(|| {
        let cfg_path = GuiConfig::default_path();
        let config = GuiConfig::load_or_default(&cfg_path);
        let themes_dir = fg_theme::store::default_themes_dir();
        let registry = ThemeRegistry::load_dir(&themes_dir).unwrap_or_default();
        let active = registry
            .get(&config.active_theme_id)
            .cloned()
            .unwrap_or_else(default_theme);
        let themes: Vec<Theme> = registry.list().into_iter().cloned().collect();

        let keybind_preset = config.keybind_preset.clone();
        AppHub {
            active_theme_id: Mutex::new(active.id.clone()),
            palette: Mutex::new(active.palette),
            themes: Mutex::new(themes),
            config: Mutex::new(config),
            keybind_preset: Mutex::new(keybind_preset),
            store_entries: Mutex::new(Vec::new()),
            functions: Mutex::new(Vec::new()),
            disasm_rows: Mutex::new(Vec::new()),
            ir_rows: Mutex::new(Vec::new()),
            ir_show_origins: Mutex::new(false),
            selected_function_va: Mutex::new(0),
            cursor_va: Mutex::new(0),
            hex_rows: Mutex::new(Vec::new()),
            hex_window_start: Mutex::new(0),
            hex_selection: Mutex::new(HexSelection::default()),
            xrefs_in: Mutex::new(Vec::new()),
            xrefs_out: Mutex::new(Vec::new()),
            fact_slots: Mutex::new(Vec::new()),
            stack_slots: Mutex::new(Vec::new()),
            console_rows: Mutex::new(Vec::new()),
            graph_snapshot: Mutex::new(None),
            overview: Mutex::new(None),
            symbols: Mutex::new(Vec::new()),
            strings: Mutex::new(Vec::new()),
            diagnostics_report: Mutex::new(DiagnosticReport::empty_preview()),
            startup_binary: Mutex::new(None),
            smoke_test_mode: Mutex::new(false),
            smoke_test_failed: AtomicBool::new(false),
        }
    })
}

/// Appends one entry to the bounded Console activity log.
pub fn push_console(level: &'static str, message: impl Into<String>) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let hh = (secs / 3600) % 24;
    let mm = (secs / 60) % 60;
    let ss = secs % 60;
    let entry = ConsoleRowData {
        timestamp: format!("{hh:02}:{mm:02}:{ss:02}"),
        level,
        message: message.into(),
    };
    if let Ok(mut guard) = hub().console_rows.lock() {
        guard.push(entry);
        if guard.len() > MAX_CONSOLE_ROWS {
            let drain = guard.len() - MAX_CONSOLE_ROWS;
            guard.drain(0..drain);
        }
    }
}

/// Formats byte sizes compactly (`42 B`, `1.4 KB`, `2.3 MB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}
