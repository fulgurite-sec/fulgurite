// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Thread-safe shared state hub synchronizing `AppController`, `ThemeBridge`,
//! and the virtualized `QAbstractListModel`s with zero raw pointers.

use crate::diagnostics::{DiagnosticReport, GuiConfig};
use crate::highlight::{DisasmRowData, IrRowData};
use fg_service::hex::HexByteState;
use fg_theme::openvsx::OpenVsxEntry;
use fg_theme::{Theme, ThemePalette, ThemeRegistry, default_theme};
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

/// Shared application snapshot read by QML models on the Qt main thread.
pub struct AppHub {
    pub config: Mutex<GuiConfig>,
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
    pub diagnostics_report: Mutex<DiagnosticReport>,
    pub startup_binary: Mutex<Option<String>>,
    pub smoke_test_mode: Mutex<bool>,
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

        AppHub {
            active_theme_id: Mutex::new(active.id.clone()),
            palette: Mutex::new(active.palette),
            themes: Mutex::new(themes),
            config: Mutex::new(config),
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
            diagnostics_report: Mutex::new(DiagnosticReport::empty_preview()),
            startup_binary: Mutex::new(None),
            smoke_test_mode: Mutex::new(false),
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
