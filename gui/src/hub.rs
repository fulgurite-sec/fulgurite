// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Thread-safe shared state hub synchronizing `AppController`, `ThemeBridge`,
//! and the virtualized `QAbstractListModel`s with zero raw pointers.

use crate::diagnostics::{DiagnosticReport, GuiConfig};
use crate::highlight::{DisasmRowData, IrRowData};
use fg_theme::openvsx::OpenVsxEntry;
use fg_theme::{Theme, ThemePalette, ThemeRegistry, default_theme};
use std::sync::{Mutex, OnceLock};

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
    /// `"certain"`, `"strong"`, `"plausible"`, `"guess"`, or `"user"`.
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
            diagnostics_report: Mutex::new(DiagnosticReport::empty_preview()),
            startup_binary: Mutex::new(None),
            smoke_test_mode: Mutex::new(false),
        }
    })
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
