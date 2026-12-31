// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! `AppController` QObject: orchestrates binary loading, background analysis,
//! function/VA navigation with Back/Forward history, Disasm↔IR↔Hex↔Facts sync,
//! live edits (Rename, Comment, Reject) with Undo/Redo & persistence, and the
//! startup Anonymous Diagnostics prompt.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(bool, has_binary)]
        #[qproperty(bool, is_analyzing)]
        #[qproperty(QString, binary_name)]
        #[qproperty(QString, format_tag)]
        #[qproperty(QString, arch_chip)]
        #[qproperty(QString, pie_level)]
        #[qproperty(QString, nx_level)]
        #[qproperty(QString, relro_label)]
        #[qproperty(QString, relro_level)]
        #[qproperty(QString, canary_level)]
        #[qproperty(QString, function_header)]
        #[qproperty(QString, selected_function_hex)]
        #[qproperty(QString, cursor_va_hex)]
        #[qproperty(QString, cursor_location_label)]
        #[qproperty(QString, status_text)]
        #[qproperty(QString, syntax_mode)]
        #[qproperty(QString, ir_tier)]
        #[qproperty(bool, ir_ssa)]
        #[qproperty(bool, ir_fold)]
        #[qproperty(bool, ir_origins)]
        #[qproperty(QString, ir_stats_badge)]
        #[qproperty(QString, conv_badge)]
        #[qproperty(bool, can_go_back)]
        #[qproperty(bool, can_go_forward)]
        // --- Live Edits & Persistence ---
        #[qproperty(i32, unsaved_edits)]
        #[qproperty(bool, can_undo)]
        #[qproperty(bool, can_redo)]
        #[qproperty(QString, persistence_status)]
        // --- Xrefs ---
        #[qproperty(QString, xref_scope)]
        #[qproperty(QString, xref_target_label)]
        #[qproperty(i32, xref_in_count)]
        // --- Winning Fact ---
        #[qproperty(QString, winning_slot)]
        #[qproperty(QString, winning_claim)]
        #[qproperty(QString, winning_pass)]
        #[qproperty(QString, winning_status)]
        #[qproperty(QString, winning_conf_text)]
        #[qproperty(QString, winning_conf_tier)]
        #[qproperty(QString, winning_evidence)]
        #[qproperty(bool, can_reject_current)]
        // --- Instruction Provenance ---
        #[qproperty(QString, prov_va_hex)]
        #[qproperty(QString, prov_section)]
        #[qproperty(QString, prov_file_offset)]
        #[qproperty(QString, prov_block)]
        #[qproperty(QString, prov_sp_delta)]
        #[qproperty(QString, prov_mir_ops)]
        #[qproperty(QString, prov_reads)]
        #[qproperty(QString, prov_writes)]
        #[qproperty(QString, prov_current_name)]
        #[qproperty(QString, prov_current_comment)]
        // --- Stack Frame ---
        #[qproperty(QString, stack_summary_text)]
        #[qproperty(QString, stack_cfa_status)]
        #[qproperty(bool, stack_balanced)]
        // --- CFG Graph ---
        #[qproperty(bool, graph_active)]
        #[qproperty(bool, graph_busy)]
        #[qproperty(QString, graph_content_mode)]
        #[qproperty(QString, graph_layout_mode)]
        #[qproperty(i32, graph_hops)]
        #[qproperty(QString, graph_status_banner)]
        // --- Anonymous Diagnostics Prompt ---
        #[qproperty(bool, show_diagnostics_prompt)]
        #[qproperty(bool, diagnostics_opt_in)]
        #[qproperty(bool, diagnostics_suppressed)]
        #[qproperty(QString, diagnostics_endpoint_label)]
        #[qproperty(QString, diagnostics_endpoint_value)]
        #[qproperty(QString, diagnostics_preview_json)]
        #[qproperty(QString, diagnostics_status)]
        // --- Binary Overview Summary ---
        #[qproperty(QString, ov_format)]
        #[qproperty(QString, ov_arch)]
        #[qproperty(QString, ov_kind)]
        #[qproperty(QString, ov_entry_hex)]
        #[qproperty(QString, ov_file_size)]
        #[qproperty(QString, ov_sha256)]
        #[qproperty(QString, ov_build_id)]
        #[qproperty(bool, ov_stripped)]
        #[qproperty(QString, ov_libraries)]
        #[qproperty(i32, ov_library_count)]
        #[qproperty(i32, ov_symbol_count)]
        #[qproperty(i32, ov_import_count)]
        #[qproperty(i32, ov_export_count)]
        #[qproperty(i32, ov_rwx_count)]
        #[qproperty(i32, ov_anomaly_count)]
        #[qproperty(QString, ov_func_count_text)]
        #[qproperty(QString, ov_block_count_text)]
        // --- Strings Scan State ---
        #[qproperty(bool, strings_busy)]
        #[qproperty(i32, strings_min_len)]
        #[qproperty(bool, strings_include_exec)]
        #[qproperty(QString, strings_status)]
        // --- Settings & Keybind Presets ---
        #[qproperty(QString, default_ir_tier)]
        #[qproperty(i32, default_string_min_len)]
        #[qproperty(QString, mono_font_family)]
        #[qproperty(QString, settings_error)]
        #[qproperty(QString, keybind_preset)]
        #[qproperty(QString, key_palette)]
        #[qproperty(QString, key_goto)]
        #[qproperty(QString, key_toggle_graph)]
        #[qproperty(QString, key_rename)]
        #[qproperty(QString, key_comment)]
        #[qproperty(QString, key_xrefs)]
        #[qproperty(QString, key_nav_back)]
        #[qproperty(QString, key_nav_forward)]
        #[qproperty(bool, key_nav_back_single_key)]
        #[qproperty(bool, key_xrefs_single_key)]
        // --- Usability: Error Banner, Recent Files & FileDialog Folder ---
        #[qproperty(QString, error_banner)]
        #[qproperty(QString, recent_files_json)]
        #[qproperty(QString, last_open_folder_url)]
        type AppController = super::AppControllerRust;

        #[qsignal]
        fn functions_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn disasm_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn ir_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn hex_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn xrefs_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn facts_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn stack_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn console_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn graph_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn overview_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn symbols_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn strings_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn keybinds_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn cursor_synced(self: Pin<&mut AppController>, va_hex: QString);

        #[qsignal]
        fn smoke_test_finished(self: Pin<&mut AppController>);

        /// Opens a binary from a filesystem path or Qt `file://` URL.
        #[qinvokable]
        fn open_binary(self: Pin<&mut AppController>, path_or_url: QString);

        /// Selects a recovered function by hex entry VA (`0x...`).
        #[qinvokable]
        fn select_function(self: Pin<&mut AppController>, entry_hex: QString);

        /// Moves cursor to `va_hex` within the current view (syncing Disasm <-> IR <-> Hex <-> Facts).
        #[qinvokable]
        fn sync_cursor(self: Pin<&mut AppController>, va_hex: QString);

        /// Navigates to an arbitrary address (jumps across functions & pushes history).
        #[qinvokable]
        fn navigate_va(self: Pin<&mut AppController>, va_hex: QString);

        /// Resolves a Go-To query (`0x...`, `entry`, `sub_<hex>`, or symbol name).
        #[qinvokable]
        fn go_to_query(self: Pin<&mut AppController>, query: QString);

        /// Navigates backward in history (`Alt+Left`).
        #[qinvokable]
        fn go_back(self: Pin<&mut AppController>);

        /// Navigates forward in history (`Alt+Right`).
        #[qinvokable]
        fn go_forward(self: Pin<&mut AppController>);

        /// Switches assembly syntax (`"intel"` or `"att"`).
        #[qinvokable]
        fn set_syntax(self: Pin<&mut AppController>, mode: QString);

        /// Switches IR tier (`"mir"` or `"lir"`).
        #[qinvokable]
        fn set_ir_tier_mode(self: Pin<&mut AppController>, tier: QString);

        /// Toggles SSA form in IR Inspector.
        #[qinvokable]
        fn toggle_ir_ssa(self: Pin<&mut AppController>);

        /// Toggles Flat vs Folded expression rendering in IR Inspector.
        #[qinvokable]
        fn set_ir_fold_mode(self: Pin<&mut AppController>, fold: bool);

        /// Toggles inline provenance origin badges in IR Inspector.
        #[qinvokable]
        fn toggle_ir_origins(self: Pin<&mut AppController>);

        /// Switches Xref scope between `"function"` and `"cursor"`.
        #[qinvokable]
        fn set_xref_scope_mode(self: Pin<&mut AppController>, scope: QString);

        /// Shifts Hex View one page backward (512 bytes).
        #[qinvokable]
        fn hex_page_prev(self: Pin<&mut AppController>);

        /// Shifts Hex View one page forward (512 bytes).
        #[qinvokable]
        fn hex_page_next(self: Pin<&mut AppController>);

        /// Jumps Hex View to a virtual address (`0x...`) or file offset (`off:0x...`).
        #[qinvokable]
        fn hex_goto(self: Pin<&mut AppController>, query: QString);

        /// Assigns a human symbol name to `va_hex` (`N`).
        #[qinvokable]
        fn rename_at(self: Pin<&mut AppController>, va_hex: QString, new_name: QString);

        /// Sets or clears (when empty) an inline analyst comment at `va_hex` (`;`).
        #[qinvokable]
        fn set_comment_at(self: Pin<&mut AppController>, va_hex: QString, text: QString);

        /// Stickily rejects `IsFunction(entry_hex)` and re-projects the CFG.
        #[qinvokable]
        fn reject_function_at(self: Pin<&mut AppController>, entry_hex: QString);

        /// Undoes the most recent edit (`Ctrl+Z`).
        #[qinvokable]
        fn undo_edit(self: Pin<&mut AppController>);

        /// Redoes the most recently undone edit (`Ctrl+Shift+Z`).
        #[qinvokable]
        fn redo_edit(self: Pin<&mut AppController>);

        /// Saves SQLite analysis cache + sorted JSONL user edits (`Ctrl+S`).
        #[qinvokable]
        fn save_project(self: Pin<&mut AppController>);

        /// Marks the CFG Graph view active/inactive (lazy-loads layout when activated).
        #[qinvokable]
        fn activate_graph_view(self: Pin<&mut AppController>, active: bool);

        /// Switches CFG block content between `"asm"` and `"mir"`.
        #[qinvokable]
        fn set_graph_content(self: Pin<&mut AppController>, mode: QString);

        /// Switches CFG layout mode (`"auto"`, `"neighborhood"`, `"fast"`, or `"full"`).
        #[qinvokable]
        fn set_graph_mode(self: Pin<&mut AppController>, mode: QString);

        /// Sets the BFS hop radius (`1..=4`) for Neighborhood graph mode.
        #[qinvokable]
        fn set_graph_hop_radius(self: Pin<&mut AppController>, hops: i32);

        /// Re-centers Neighborhood graph mode around `va_hex`.
        #[qinvokable]
        fn recenter_graph_neighborhood(self: Pin<&mut AppController>, va_hex: QString);

        /// Resets CFG layout mode to Auto and re-runs layout for the current function.
        #[qinvokable]
        fn reset_graph_layout(self: Pin<&mut AppController>);

        /// Cancels any in-flight CFG graph layout immediately via `AtomicBool`.
        #[qinvokable]
        fn cancel_graph_layout(self: Pin<&mut AppController>);

        /// User chose "Yes, Share Anonymous Stats" in the startup diagnostics prompt.
        #[qinvokable]
        fn accept_diagnostics(self: Pin<&mut AppController>);

        /// User chose "Not Now" (closes prompt for this session; asks again next launch).
        #[qinvokable]
        fn dismiss_diagnostics_for_now(self: Pin<&mut AppController>);

        /// User chose "Don't Ask Again" (persists suppression & disables opt-in).
        #[qinvokable]
        fn suppress_diagnostics_prompt(self: Pin<&mut AppController>);

        /// Reopens the diagnostics prompt from the top bar or command palette.
        #[qinvokable]
        fn reopen_diagnostics_prompt(self: Pin<&mut AppController>);

        /// Re-scans binary strings with custom minimum length and executable-segment option.
        #[qinvokable]
        fn rescan_strings(self: Pin<&mut AppController>, min_len: i32, include_exec: bool);

        /// Jumps Hex View to an exact file offset (`"off:0x..."`) from Overview evidence or headers.
        #[qinvokable]
        fn jump_to_file_offset(self: Pin<&mut AppController>, offset_query: QString);

        /// Applies a curated keybinding preset (`"fulgurite"`, `"ida"`, `"binja"`, `"ghidra"`).
        #[qinvokable]
        fn apply_keybind_preset(self: Pin<&mut AppController>, preset_id: QString);

        /// Applies and persists Settings dialog preferences (returns `true` on success).
        #[qinvokable]
        fn apply_settings(
            self: Pin<&mut AppController>,
            syntax: QString,
            ir_tier: QString,
            string_min_len: i32,
            diag_opt_in: bool,
            diag_suppressed: bool,
            diag_endpoint: QString,
        ) -> bool;

        /// Applies and persists the user-selected system monospace font family.
        #[qinvokable]
        fn set_mono_font(self: Pin<&mut AppController>, font_family: QString);

        /// Returns installed system monospace font families as a JSON array when
        /// fast native discovery is available (e.g. `fc-list` on Linux), or `""`
        /// to signal QML to fall back to filtered `Qt.fontFamilies()` probing.
        #[qinvokable]
        fn list_system_mono_fonts(&self) -> QString;

        /// Dismisses the top error banner.
        #[qinvokable]
        fn dismiss_error_banner(self: Pin<&mut AppController>);

        /// Clears all saved recent binary paths.
        #[qinvokable]
        fn clear_recent_files(self: Pin<&mut AppController>);

        /// Removes one path from the recent binary list.
        #[qinvokable]
        fn remove_recent_file(self: Pin<&mut AppController>, path: QString);

        /// Displays a brief clipboard copy confirmation in the status bar.
        #[qinvokable]
        fn notify_copied(self: Pin<&mut AppController>, label: QString);
    }

    impl cxx_qt::Threading for AppController {}
    impl cxx_qt::Initialize for AppController {}
}

use crate::diagnostics::GuiConfig;
use crate::hub::{HexSelection, format_bytes, hub, push_console};
use crate::keybinds::{KeybindMap, KeybindPreset};
use crate::theme_bridge::strip_file_url;
use crate::worker::{
    AnalysisWorker, CursorInspectInfo, EditStateInfo, FunctionLoadedInfo, GraphContentMode,
    GraphEvent, GraphModeRequest, GraphWorker, GuiIrConfig, NetCmd, NetEvent, NetWorker,
    StackFrameInfo, WorkerCmd, WorkerEvent,
};
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use fg_service::ir::{Syntax, Tier};
use std::path::PathBuf;
use std::pin::Pin;

const MAX_NAV_HISTORY: usize = 256;
const HEX_PAGE_STEP: u64 = 512;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct NavEntry {
    function_entry: u64,
    cursor_va: u64,
}

pub struct AppControllerRust {
    has_binary: bool,
    is_analyzing: bool,
    binary_name: QString,
    format_tag: QString,
    arch_chip: QString,
    pie_level: QString,
    nx_level: QString,
    relro_label: QString,
    relro_level: QString,
    canary_level: QString,
    function_header: QString,
    selected_function_hex: QString,
    cursor_va_hex: QString,
    cursor_location_label: QString,
    status_text: QString,
    syntax_mode: QString,
    ir_tier: QString,
    ir_ssa: bool,
    ir_fold: bool,
    ir_origins: bool,
    ir_stats_badge: QString,
    conv_badge: QString,
    can_go_back: bool,
    can_go_forward: bool,

    unsaved_edits: i32,
    can_undo: bool,
    can_redo: bool,
    persistence_status: QString,

    xref_scope: QString,
    xref_target_label: QString,
    xref_in_count: i32,

    winning_slot: QString,
    winning_claim: QString,
    winning_pass: QString,
    winning_status: QString,
    winning_conf_text: QString,
    winning_conf_tier: QString,
    winning_evidence: QString,
    can_reject_current: bool,

    prov_va_hex: QString,
    prov_section: QString,
    prov_file_offset: QString,
    prov_block: QString,
    prov_sp_delta: QString,
    prov_mir_ops: QString,
    prov_reads: QString,
    prov_writes: QString,
    prov_current_name: QString,
    prov_current_comment: QString,

    stack_summary_text: QString,
    stack_cfa_status: QString,
    stack_balanced: bool,

    graph_active: bool,
    graph_busy: bool,
    graph_content_mode: QString,
    graph_layout_mode: QString,
    graph_hops: i32,
    graph_status_banner: QString,

    show_diagnostics_prompt: bool,
    diagnostics_opt_in: bool,
    diagnostics_suppressed: bool,
    diagnostics_endpoint_label: QString,
    diagnostics_endpoint_value: QString,
    diagnostics_preview_json: QString,
    diagnostics_status: QString,

    ov_format: QString,
    ov_arch: QString,
    ov_kind: QString,
    ov_entry_hex: QString,
    ov_file_size: QString,
    ov_sha256: QString,
    ov_build_id: QString,
    ov_stripped: bool,
    ov_libraries: QString,
    ov_library_count: i32,
    ov_symbol_count: i32,
    ov_import_count: i32,
    ov_export_count: i32,
    ov_rwx_count: i32,
    ov_anomaly_count: i32,
    ov_func_count_text: QString,
    ov_block_count_text: QString,

    strings_busy: bool,
    strings_min_len: i32,
    strings_include_exec: bool,
    strings_status: QString,

    default_ir_tier: QString,
    default_string_min_len: i32,
    mono_font_family: QString,
    settings_error: QString,
    keybind_preset: QString,
    key_palette: QString,
    key_goto: QString,
    key_toggle_graph: QString,
    key_rename: QString,
    key_comment: QString,
    key_xrefs: QString,
    key_nav_back: QString,
    key_nav_forward: QString,
    key_nav_back_single_key: bool,
    key_xrefs_single_key: bool,

    error_banner: QString,
    recent_files_json: QString,
    last_open_folder_url: QString,

    worker: Option<AnalysisWorker>,
    graph_worker: Option<GraphWorker>,
    net: Option<NetWorker>,
    current_binary_sha256: String,
    last_sent_diagnostics_json: String,
    selected_function_va: u64,
    cursor_va: u64,
    graph_neighborhood_center: u64,
    graph_loaded_entry: u64,
    graph_dirty: bool,
    back_stack: Vec<NavEntry>,
    forward_stack: Vec<NavEntry>,
    smoke_test: bool,
    smoke_graph_done: bool,
    smoke_strings_done: bool,
}

impl Default for AppControllerRust {
    fn default() -> Self {
        let cfg = hub().config.lock().map(|g| g.clone()).unwrap_or_default();
        let preview = hub()
            .diagnostics_report
            .lock()
            .map(|g| g.to_pretty_json())
            .unwrap_or_else(|_| "{}".into());
        let smoke_test = hub().smoke_test_mode.lock().map(|g| *g).unwrap_or(false);
        let endpoint_value = cfg.diagnostics_endpoint.clone().unwrap_or_default();
        let endpoint_label = cfg
            .effective_endpoint()
            .unwrap_or_else(|| "Local preview only (no collector endpoint configured)".into());
        let preset = KeybindPreset::from_id(&cfg.keybind_preset);
        let kb = preset.map();
        let ir_tier_str = if cfg.default_ir_tier == "lir" {
            "lir"
        } else {
            "mir"
        };
        let min_len = cfg.default_string_min_len.clamp(2, 64) as i32;
        let mono_font_str = if cfg.mono_font_family.trim().is_empty() {
            "JetBrains Mono"
        } else {
            cfg.mono_font_family.trim()
        };
        let recent_json = encode_recent_files_json(&cfg.recent_files);
        let folder_url = cfg
            .last_open_dir
            .as_deref()
            .map(dir_path_to_file_url)
            .unwrap_or_default();

        Self {
            has_binary: false,
            is_analyzing: false,
            binary_name: QString::from("No binary loaded"),
            format_tag: QString::from(""),
            arch_chip: QString::from(""),
            pie_level: QString::from("muted"),
            nx_level: QString::from("muted"),
            relro_label: QString::from("RELRO"),
            relro_level: QString::from("muted"),
            canary_level: QString::from("muted"),
            function_header: QString::from("Disassembly"),
            selected_function_hex: QString::from(""),
            cursor_va_hex: QString::from(""),
            cursor_location_label: QString::from(""),
            status_text: QString::from("Open an ELF or PE binary to begin (Ctrl+O)"),
            syntax_mode: QString::from(cfg.syntax_mode.as_str()),
            ir_tier: QString::from(ir_tier_str),
            ir_ssa: ir_tier_str == "mir",
            ir_fold: false,
            ir_origins: false,
            ir_stats_badge: QString::from(""),
            conv_badge: QString::from(""),
            can_go_back: false,
            can_go_forward: false,

            unsaved_edits: 0,
            can_undo: false,
            can_redo: false,
            persistence_status: QString::from("SQLite cache ready · JSONL user layer ready"),

            xref_scope: QString::from("function"),
            xref_target_label: QString::from(""),
            xref_in_count: 0,

            winning_slot: QString::from(""),
            winning_claim: QString::from(""),
            winning_pass: QString::from("—"),
            winning_status: QString::from("—"),
            winning_conf_text: QString::from("—"),
            winning_conf_tier: QString::from("guess"),
            winning_evidence: QString::from(""),
            can_reject_current: false,

            prov_va_hex: QString::from(""),
            prov_section: QString::from("—"),
            prov_file_offset: QString::from("—"),
            prov_block: QString::from("—"),
            prov_sp_delta: QString::from("—"),
            prov_mir_ops: QString::from("—"),
            prov_reads: QString::from("—"),
            prov_writes: QString::from("—"),
            prov_current_name: QString::from(""),
            prov_current_comment: QString::from(""),

            stack_summary_text: QString::from("No stack frame analyzed"),
            stack_cfa_status: QString::from("—"),
            stack_balanced: true,

            graph_active: false,
            graph_busy: false,
            graph_content_mode: QString::from("asm"),
            graph_layout_mode: QString::from("auto"),
            graph_hops: 2,
            graph_status_banner: QString::from(""),

            show_diagnostics_prompt: false,
            diagnostics_opt_in: false,
            diagnostics_suppressed: cfg.diagnostics_prompt_suppressed,
            diagnostics_endpoint_label: QString::from(endpoint_label.as_str()),
            diagnostics_endpoint_value: QString::from(endpoint_value.as_str()),
            diagnostics_preview_json: QString::from(preview.as_str()),
            diagnostics_status: QString::from("Off"),

            ov_format: QString::from(""),
            ov_arch: QString::from(""),
            ov_kind: QString::from(""),
            ov_entry_hex: QString::from(""),
            ov_file_size: QString::from(""),
            ov_sha256: QString::from(""),
            ov_build_id: QString::from(""),
            ov_stripped: false,
            ov_libraries: QString::from(""),
            ov_library_count: 0,
            ov_symbol_count: 0,
            ov_import_count: 0,
            ov_export_count: 0,
            ov_rwx_count: 0,
            ov_anomaly_count: 0,
            ov_func_count_text: QString::from("—"),
            ov_block_count_text: QString::from("—"),

            strings_busy: false,
            strings_min_len: min_len,
            strings_include_exec: false,
            strings_status: QString::from(""),

            default_ir_tier: QString::from(ir_tier_str),
            default_string_min_len: min_len,
            mono_font_family: QString::from(mono_font_str),
            settings_error: QString::from(""),
            keybind_preset: QString::from(preset.id()),
            key_palette: QString::from(kb.palette),
            key_goto: QString::from(kb.goto),
            key_toggle_graph: QString::from(kb.toggle_graph),
            key_rename: QString::from(kb.rename),
            key_comment: QString::from(kb.comment),
            key_xrefs: QString::from(kb.xrefs),
            key_nav_back: QString::from(kb.nav_back),
            key_nav_forward: QString::from(kb.nav_forward),
            key_nav_back_single_key: KeybindMap::is_single_key(kb.nav_back),
            key_xrefs_single_key: KeybindMap::is_single_key(kb.xrefs),

            error_banner: QString::from(""),
            recent_files_json: QString::from(recent_json.as_str()),
            last_open_folder_url: QString::from(folder_url.as_str()),

            worker: None,
            graph_worker: None,
            net: None,
            current_binary_sha256: String::new(),
            last_sent_diagnostics_json: String::new(),
            selected_function_va: 0,
            cursor_va: 0,
            graph_neighborhood_center: 0,
            graph_loaded_entry: 0,
            graph_dirty: true,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            smoke_test,
            smoke_graph_done: false,
            smoke_strings_done: false,
        }
    }
}

impl cxx_qt::Initialize for qobject::AppController {
    fn initialize(mut self: Pin<&mut Self>) {
        let qt_thread = self.qt_thread();
        let worker = AnalysisWorker::spawn(move |event| {
            let _ = qt_thread.queue(move |mut obj| {
                obj.as_mut().handle_worker_event(event);
            });
        });
        let qt_thread_graph = self.qt_thread();
        let graph_worker = GraphWorker::spawn(worker.shared_session(), move |event| {
            let _ = qt_thread_graph.queue(move |mut obj| {
                obj.as_mut().handle_graph_event(event);
            });
        });
        let qt_thread_net = self.qt_thread();
        let net = NetWorker::spawn(move |event| {
            let _ = qt_thread_net.queue(move |mut obj| {
                if let NetEvent::DiagnosticsSent(res) = event {
                    let msg = match res {
                        Ok(()) => "Anonymous calibration stats sent",
                        Err(_) => "Diagnostics send skipped (collector unreachable)",
                    };
                    obj.as_mut().set_diagnostics_status(QString::from(msg));
                }
            });
        });
        {
            let mut r = self.as_mut().rust_mut();
            r.worker = Some(worker);
            r.graph_worker = Some(graph_worker);
            r.net = Some(net);
        }

        let startup = hub().startup_binary.lock().ok().and_then(|mut g| g.take());
        if let Some(path) = startup {
            self.as_mut().open_binary(QString::from(path.as_str()));
        } else if self.rust().smoke_test {
            let qt_quit = self.qt_thread();
            let _ = qt_quit.queue(|mut obj| {
                obj.as_mut().smoke_test_finished();
            });
        }
    }
}

impl qobject::AppController {
    fn current_syntax(&self) -> Syntax {
        if self.syntax_mode().to_string() == "att" {
            Syntax::Att
        } else {
            Syntax::Intel
        }
    }

    fn current_ir_cfg(&self) -> GuiIrConfig {
        let tier = if self.ir_tier().to_string() == "lir" {
            Tier::Lir
        } else {
            Tier::Mir
        };
        GuiIrConfig {
            tier,
            ssa: *self.ir_ssa(),
            fold: *self.ir_fold(),
        }
    }

    fn is_xref_scope_cursor(&self) -> bool {
        self.xref_scope().to_string() == "cursor"
    }

    fn push_history(mut self: Pin<&mut Self>) {
        let cur = NavEntry {
            function_entry: self.rust().selected_function_va,
            cursor_va: self.rust().cursor_va,
        };
        if cur.cursor_va == 0 {
            return;
        }
        {
            let mut r = self.as_mut().rust_mut();
            if r.back_stack.last().copied() != Some(cur) {
                r.back_stack.push(cur);
                if r.back_stack.len() > MAX_NAV_HISTORY {
                    r.back_stack.remove(0);
                }
            }
            r.forward_stack.clear();
        }
        self.as_mut().sync_nav_flags();
    }

    fn sync_nav_flags(mut self: Pin<&mut Self>) {
        let back = !self.rust().back_stack.is_empty();
        let fwd = !self.rust().forward_stack.is_empty();
        self.as_mut().set_can_go_back(back);
        self.as_mut().set_can_go_forward(fwd);
    }

    fn apply_stack_info(mut self: Pin<&mut Self>, stack: StackFrameInfo) {
        if let Ok(mut guard) = hub().stack_slots.lock() {
            *guard = stack.slots;
        }
        self.as_mut()
            .set_stack_summary_text(QString::from(stack.summary_text.as_str()));
        self.as_mut()
            .set_stack_cfa_status(QString::from(stack.cfa_status.as_str()));
        self.as_mut().set_stack_balanced(stack.balanced);
        self.as_mut().stack_updated();
    }

    fn apply_cursor_inspect(mut self: Pin<&mut Self>, info: CursorInspectInfo) {
        let in_count = info.xrefs_in.len() as i32;
        if let Ok(mut g) = hub().hex_rows.lock() {
            *g = info.hex_rows;
        }
        if let Ok(mut g) = hub().hex_window_start.lock() {
            *g = info.hex_window_start;
        }
        if let Ok(mut g) = hub().hex_selection.lock() {
            *g = info.hex_selection;
        }
        if let Ok(mut g) = hub().xrefs_in.lock() {
            *g = info.xrefs_in;
        }
        if let Ok(mut g) = hub().xrefs_out.lock() {
            *g = info.xrefs_out;
        }
        if let Ok(mut g) = hub().fact_slots.lock() {
            *g = info.fact_slots;
        }

        self.as_mut().set_xref_in_count(in_count);
        self.as_mut()
            .set_xref_target_label(QString::from(info.xref_target_label.as_str()));
        self.as_mut()
            .set_winning_slot(QString::from(info.winning_fact.slot.as_str()));
        self.as_mut()
            .set_winning_claim(QString::from(info.winning_fact.claim.as_str()));
        self.as_mut()
            .set_winning_pass(QString::from(info.winning_fact.pass.as_str()));
        self.as_mut()
            .set_winning_status(QString::from(info.winning_fact.status.as_str()));
        self.as_mut()
            .set_winning_conf_text(QString::from(info.winning_fact.conf_text.as_str()));
        self.as_mut()
            .set_winning_conf_tier(QString::from(info.winning_fact.conf_tier));
        self.as_mut()
            .set_winning_evidence(QString::from(info.winning_fact.evidence.as_str()));
        self.as_mut()
            .set_can_reject_current(info.winning_fact.can_reject);

        self.as_mut()
            .set_prov_va_hex(QString::from(info.provenance.va_hex.as_str()));
        self.as_mut().set_cursor_location_label(QString::from(
            info.provenance.cursor_location_label.as_str(),
        ));
        self.as_mut()
            .set_prov_section(QString::from(info.provenance.section_text.as_str()));
        self.as_mut()
            .set_prov_file_offset(QString::from(info.provenance.file_offset_text.as_str()));
        self.as_mut()
            .set_prov_block(QString::from(info.provenance.block_text.as_str()));
        self.as_mut()
            .set_prov_sp_delta(QString::from(info.provenance.sp_delta_text.as_str()));
        self.as_mut()
            .set_prov_mir_ops(QString::from(info.provenance.mir_ops_text.as_str()));
        self.as_mut()
            .set_prov_reads(QString::from(info.provenance.reads_text.as_str()));
        self.as_mut()
            .set_prov_writes(QString::from(info.provenance.writes_text.as_str()));
        self.as_mut()
            .set_prov_current_name(QString::from(info.provenance.current_name.as_str()));
        self.as_mut()
            .set_prov_current_comment(QString::from(info.provenance.current_comment.as_str()));

        self.as_mut().hex_updated();
        self.as_mut().xrefs_updated();
        self.as_mut().facts_updated();
    }

    fn apply_function_loaded(mut self: Pin<&mut Self>, info: FunctionLoadedInfo) {
        if let Ok(mut guard) = hub().disasm_rows.lock() {
            *guard = info.disasm_rows;
        }
        if let Ok(mut guard) = hub().ir_rows.lock() {
            *guard = info.ir_rows;
        }
        if let Ok(mut guard) = hub().selected_function_va.lock() {
            *guard = info.function_entry;
        }
        if let Ok(mut guard) = hub().cursor_va.lock() {
            *guard = info.cursor_va;
        }
        {
            let mut r = self.as_mut().rust_mut();
            r.selected_function_va = info.function_entry;
            r.cursor_va = info.cursor_va;
        }
        let fn_hex = if info.function_entry != 0 {
            format!("0x{:x}", info.function_entry)
        } else {
            String::new()
        };
        let cur_hex = format!("0x{:x}", info.cursor_va);
        self.as_mut()
            .set_function_header(QString::from(info.function_name.as_str()));
        self.as_mut()
            .set_selected_function_hex(QString::from(fn_hex.as_str()));
        self.as_mut()
            .set_cursor_va_hex(QString::from(cur_hex.as_str()));
        self.as_mut()
            .set_ir_stats_badge(QString::from(info.ir_stats_badge.as_str()));
        self.as_mut()
            .set_conv_badge(QString::from(info.conv_badge.as_str()));
        self.as_mut().disasm_updated();
        self.as_mut().ir_updated();
        self.as_mut().apply_stack_info(info.stack);
        self.as_mut().apply_cursor_inspect(info.inspect);
        self.as_mut().cursor_synced(QString::from(cur_hex.as_str()));
        {
            let mut r = self.as_mut().rust_mut();
            r.graph_neighborhood_center = 0;
            r.graph_dirty = true;
        }
        self.as_mut().request_graph_if_active(true);
    }

    fn handle_graph_event(mut self: Pin<&mut Self>, event: GraphEvent) {
        let latest_gen = self
            .rust()
            .graph_worker
            .as_ref()
            .map_or(0, GraphWorker::current_generation);

        match event {
            GraphEvent::Ready {
                generation,
                snapshot,
            } => {
                if generation != latest_gen {
                    return;
                }
                let entry = snapshot.function_entry;
                if let Ok(mut guard) = hub().graph_snapshot.lock() {
                    *guard = Some(*snapshot);
                }
                {
                    let mut r = self.as_mut().rust_mut();
                    r.graph_loaded_entry = entry;
                    r.graph_dirty = false;
                }
                self.as_mut().set_graph_busy(false);
                self.as_mut().set_graph_status_banner(QString::from(""));
                self.as_mut().graph_updated();
                if self.rust().smoke_test {
                    self.as_mut().rust_mut().smoke_graph_done = true;
                    self.as_mut().maybe_finish_smoke_test();
                }
            }
            GraphEvent::Cancelled { generation } => {
                if generation != latest_gen {
                    return;
                }
                self.as_mut().set_graph_busy(false);
                self.as_mut()
                    .set_graph_status_banner(QString::from("CFG layout cancelled"));
            }
            GraphEvent::Error {
                generation,
                message,
            } => {
                if generation != latest_gen {
                    return;
                }
                self.as_mut().set_graph_busy(false);
                self.as_mut()
                    .set_graph_status_banner(QString::from(message.as_str()));
                push_console("warn", message);
                self.as_mut().console_updated();
                if self.rust().smoke_test {
                    self.as_mut().rust_mut().smoke_graph_done = true;
                    self.as_mut().maybe_finish_smoke_test();
                }
            }
        }
    }

    fn maybe_finish_smoke_test(self: Pin<&mut Self>) {
        if self.rust().smoke_test && self.rust().smoke_graph_done && self.rust().smoke_strings_done
        {
            let qt_quit = self.qt_thread();
            let _ = qt_quit.queue(|mut obj| {
                obj.as_mut().smoke_test_finished();
            });
        }
    }

    fn request_graph_if_active(mut self: Pin<&mut Self>, force: bool) {
        if !*self.graph_active() {
            self.as_mut().rust_mut().graph_dirty = true;
            return;
        }
        let entry = self.rust().selected_function_va;
        if entry == 0 {
            if let Ok(mut guard) = hub().graph_snapshot.lock() {
                *guard = None;
            }
            self.as_mut().set_graph_busy(false);
            self.as_mut().graph_updated();
            return;
        }
        if !force && !self.rust().graph_dirty && self.rust().graph_loaded_entry == entry {
            return;
        }

        let cursor_va = self.rust().cursor_va;
        let center = if self.rust().graph_neighborhood_center != 0 {
            self.rust().graph_neighborhood_center
        } else if cursor_va != 0 {
            cursor_va
        } else {
            entry
        };
        let hops = (*self.graph_hops()).clamp(1, 4) as usize;
        let mode_str = self.graph_layout_mode().to_string();
        let mode = match mode_str.as_str() {
            "neighborhood" => GraphModeRequest::Neighborhood {
                center,
                max_hops: hops,
            },
            "fast" => GraphModeRequest::Fast,
            "full" => GraphModeRequest::Full,
            _ => GraphModeRequest::Auto,
        };
        let content = if self.graph_content_mode().to_string() == "mir" {
            GraphContentMode::Mir
        } else {
            GraphContentMode::Asm
        };
        let syntax = self.current_syntax();
        let ir_fold = *self.ir_fold();
        let show_origins = *self.ir_origins();
        let banner = match mode {
            GraphModeRequest::Full => "Computing Full Sugiyama layout...",
            GraphModeRequest::Fast => "Computing Fast CFG layout...",
            GraphModeRequest::Neighborhood { .. } => "Computing Neighborhood subgraph...",
            GraphModeRequest::Auto => "Computing CFG layout...",
        };

        self.as_mut().set_graph_busy(true);
        self.as_mut().set_graph_status_banner(QString::from(banner));
        if let Some(ref gw) = self.rust().graph_worker {
            gw.request(
                entry,
                cursor_va,
                mode,
                content,
                syntax,
                ir_fold,
                show_origins,
            );
        }
    }

    fn apply_edit_state(mut self: Pin<&mut Self>, st: EditStateInfo) {
        self.as_mut().set_can_undo(st.can_undo);
        self.as_mut().set_can_redo(st.can_redo);
        self.as_mut().set_unsaved_edits(st.unsaved_edits);
        self.as_mut()
            .set_persistence_status(QString::from(st.persistence_status.as_str()));
        self.as_mut()
            .set_status_text(QString::from(st.console_msg.as_str()));
        push_console(st.console_level, st.console_msg);
        self.as_mut().console_updated();
    }

    fn handle_worker_event(mut self: Pin<&mut Self>, event: WorkerEvent) {
        let latest_gen = self
            .rust()
            .worker
            .as_ref()
            .map_or(0, AnalysisWorker::current_generation);
        let latest_insp = self
            .rust()
            .worker
            .as_ref()
            .map_or(0, AnalysisWorker::current_inspect_generation);

        match event {
            WorkerEvent::BinaryOpened(info) => {
                if info.generation != latest_gen {
                    return;
                }
                let summary = info.overview.summary.clone();
                if let Ok(mut guard) = hub().overview.lock() {
                    *guard = Some(*info.overview);
                }
                if let Ok(mut guard) = hub().symbols.lock() {
                    *guard = info.symbols;
                }
                if let Ok(mut guard) = hub().strings.lock() {
                    guard.clear();
                }
                self.as_mut().set_has_binary(true);
                self.as_mut().set_is_analyzing(true);
                self.as_mut().set_error_banner(QString::from(""));
                self.as_mut().rust_mut().current_binary_sha256 = summary.sha256_hex.clone();
                let (proj_opt_in, suppressed) = hub()
                    .config
                    .lock()
                    .map(|cfg| {
                        (
                            cfg.is_project_diagnostics_opted_in(&summary.sha256_hex),
                            cfg.diagnostics_prompt_suppressed,
                        )
                    })
                    .unwrap_or((false, false));
                self.as_mut().set_diagnostics_opt_in(proj_opt_in);
                self.as_mut().set_diagnostics_suppressed(suppressed);
                if proj_opt_in {
                    self.as_mut().set_show_diagnostics_prompt(false);
                    self.as_mut().set_diagnostics_status(QString::from(
                        "Opted in for this project (zero-PII stats)",
                    ));
                } else {
                    self.as_mut()
                        .set_diagnostics_status(QString::from("Off (this project)"));
                    let show_prompt = !self.rust().smoke_test && !suppressed;
                    self.as_mut().set_show_diagnostics_prompt(show_prompt);
                }
                if !self.rust().smoke_test {
                    let mut recent_json = String::new();
                    let mut folder_url = String::new();
                    if let Ok(mut cfg) = hub().config.lock() {
                        cfg.record_recent_file(&info.full_path);
                        let _ = cfg.save(&GuiConfig::default_path());
                        recent_json = encode_recent_files_json(&cfg.recent_files);
                        folder_url = cfg
                            .last_open_dir
                            .as_deref()
                            .map(dir_path_to_file_url)
                            .unwrap_or_default();
                    }
                    self.as_mut()
                        .set_recent_files_json(QString::from(recent_json.as_str()));
                    self.as_mut()
                        .set_last_open_folder_url(QString::from(folder_url.as_str()));
                }
                self.as_mut().set_strings_busy(true);
                self.as_mut()
                    .set_strings_status(QString::from("Scanning strings..."));
                self.as_mut().set_unsaved_edits(0);
                self.as_mut().set_can_undo(false);
                self.as_mut().set_can_redo(false);
                self.as_mut()
                    .set_binary_name(QString::from(info.binary_name.as_str()));
                self.as_mut()
                    .set_format_tag(QString::from(info.format_tag.as_str()));
                self.as_mut()
                    .set_arch_chip(QString::from(info.arch_chip.as_str()));
                self.as_mut().set_pie_level(QString::from(info.pie_level));
                self.as_mut().set_nx_level(QString::from(info.nx_level));
                self.as_mut()
                    .set_relro_label(QString::from(info.relro_label));
                self.as_mut()
                    .set_relro_level(QString::from(info.relro_level));
                self.as_mut()
                    .set_canary_level(QString::from(info.canary_level));
                self.as_mut()
                    .set_ov_format(QString::from(summary.format_name.as_str()));
                self.as_mut()
                    .set_ov_arch(QString::from(summary.arch_text.as_str()));
                self.as_mut()
                    .set_ov_kind(QString::from(summary.binary_kind.as_str()));
                self.as_mut()
                    .set_ov_entry_hex(QString::from(summary.entry_hex.as_str()));
                self.as_mut()
                    .set_ov_file_size(QString::from(summary.file_size_text.as_str()));
                self.as_mut()
                    .set_ov_sha256(QString::from(summary.sha256_hex.as_str()));
                self.as_mut()
                    .set_ov_build_id(QString::from(summary.build_id.as_str()));
                self.as_mut().set_ov_stripped(summary.is_stripped);
                self.as_mut()
                    .set_ov_libraries(QString::from(summary.libraries_text.as_str()));
                self.as_mut().set_ov_library_count(summary.library_count);
                self.as_mut().set_ov_symbol_count(summary.symbol_count);
                self.as_mut().set_ov_import_count(summary.import_count);
                self.as_mut().set_ov_export_count(summary.export_count);
                self.as_mut().set_ov_rwx_count(summary.rwx_count);
                self.as_mut().set_ov_anomaly_count(summary.anomaly_count);
                self.as_mut()
                    .set_ov_func_count_text(QString::from(summary.function_count_text.as_str()));
                self.as_mut()
                    .set_ov_block_count_text(QString::from(summary.block_count_text.as_str()));
                self.as_mut().overview_updated();
                self.as_mut().symbols_updated();
                self.as_mut().strings_updated();
                self.as_mut().set_status_text(QString::from(
                    format!(
                        "Loaded {} ({}) — recovering functions & CFG...",
                        info.binary_name,
                        format_bytes(info.file_size)
                    )
                    .as_str(),
                ));
            }
            WorkerEvent::AnalysisReady(info) => {
                if info.generation != latest_gen {
                    return;
                }
                let fn_count = info.functions.len();
                let fn_str = fn_count.to_string();
                let blk_str = info.total_blocks.to_string();
                if let Ok(mut guard) = hub().overview.lock()
                    && let Some(ref mut ov) = *guard
                {
                    ov.summary.function_count_text = fn_str.clone();
                    ov.summary.block_count_text = blk_str.clone();
                }
                self.as_mut()
                    .set_ov_func_count_text(QString::from(fn_str.as_str()));
                self.as_mut()
                    .set_ov_block_count_text(QString::from(blk_str.as_str()));
                if let Ok(mut guard) = hub().functions.lock() {
                    *guard = info.functions;
                }
                let preview_json = info.diagnostic_report.to_pretty_json();
                if let Ok(mut guard) = hub().diagnostics_report.lock() {
                    *guard = info.diagnostic_report;
                }
                self.as_mut()
                    .set_diagnostics_preview_json(QString::from(preview_json.as_str()));
                self.as_mut().set_is_analyzing(false);
                self.as_mut()
                    .set_persistence_status(QString::from(info.persistence_status.as_str()));
                self.as_mut().set_status_text(QString::from(
                    format!(
                        "Analysis complete ({:.2}s) · {} functions · {} blocks · {}",
                        info.elapsed_ms as f64 / 1000.0,
                        fn_count,
                        info.total_blocks,
                        format_bytes(info.total_code_bytes)
                    )
                    .as_str(),
                ));
                push_console("ok", info.console_msg);
                self.as_mut().console_updated();
                self.as_mut().functions_updated();
                self.as_mut().maybe_send_diagnostics(&preview_json);
                if self.rust().smoke_test && fn_count == 0 {
                    self.as_mut().rust_mut().smoke_graph_done = true;
                    self.as_mut().maybe_finish_smoke_test();
                }
            }
            WorkerEvent::StringsReady {
                generation,
                strings,
                min_len,
                include_executable,
                elapsed_ms,
            } => {
                if generation != latest_gen {
                    return;
                }
                let count = strings.len();
                if let Ok(mut guard) = hub().strings.lock() {
                    *guard = strings;
                }
                self.as_mut().set_strings_busy(false);
                self.as_mut().set_strings_min_len(min_len as i32);
                self.as_mut().set_strings_include_exec(include_executable);
                self.as_mut().set_strings_status(QString::from(
                    format!("{count} strings ({elapsed_ms} ms)").as_str(),
                ));
                self.as_mut().strings_updated();
                if self.rust().smoke_test {
                    self.as_mut().rust_mut().smoke_strings_done = true;
                    self.as_mut().maybe_finish_smoke_test();
                }
            }
            WorkerEvent::FunctionLoaded(info) => {
                if info.generation != latest_gen {
                    return;
                }
                self.as_mut().apply_function_loaded(info);
                if self.rust().smoke_test {
                    if self.rust().selected_function_va != 0 {
                        self.as_mut().activate_graph_view(true);
                    } else {
                        self.as_mut().rust_mut().smoke_graph_done = true;
                        self.as_mut().maybe_finish_smoke_test();
                    }
                }
            }
            WorkerEvent::CursorInspected(info) => {
                if info.inspect_gen != latest_insp {
                    return;
                }
                self.as_mut().apply_cursor_inspect(info);
            }
            WorkerEvent::HexWindowLoaded {
                inspect_gen,
                rows,
                window_start,
                selection,
            } => {
                if inspect_gen != latest_insp {
                    return;
                }
                if let Ok(mut g) = hub().hex_rows.lock() {
                    *g = rows;
                }
                if let Ok(mut g) = hub().hex_window_start.lock() {
                    *g = window_start;
                }
                if let Ok(mut g) = hub().hex_selection.lock() {
                    *g = selection;
                }
                self.as_mut().hex_updated();
            }
            WorkerEvent::DisasmOnlyLoaded {
                generation,
                cursor_va,
                disasm_rows,
            } => {
                if generation != latest_gen {
                    return;
                }
                if let Ok(mut guard) = hub().disasm_rows.lock() {
                    *guard = disasm_rows;
                }
                if let Ok(mut guard) = hub().cursor_va.lock() {
                    *guard = cursor_va;
                }
                self.as_mut().disasm_updated();
                if self.graph_content_mode().to_string() == "asm" {
                    self.as_mut().request_graph_if_active(true);
                } else {
                    self.as_mut().rust_mut().graph_dirty = true;
                }
            }
            WorkerEvent::IrOnlyLoaded {
                generation,
                ir_rows,
                ir_stats_badge,
                conv_badge,
                stack,
            } => {
                if generation != latest_gen {
                    return;
                }
                if let Ok(mut guard) = hub().ir_rows.lock() {
                    *guard = ir_rows;
                }
                self.as_mut()
                    .set_ir_stats_badge(QString::from(ir_stats_badge.as_str()));
                self.as_mut()
                    .set_conv_badge(QString::from(conv_badge.as_str()));
                self.as_mut().ir_updated();
                self.as_mut().apply_stack_info(stack);
                if self.graph_content_mode().to_string() == "mir" {
                    self.as_mut().request_graph_if_active(true);
                } else {
                    self.as_mut().rust_mut().graph_dirty = true;
                }
            }
            WorkerEvent::EditApplied {
                generation,
                functions,
                loaded,
                edit_state,
                diagnostic_report,
            } => {
                if generation != latest_gen {
                    return;
                }
                if let Some(fns) = functions {
                    if let Ok(mut guard) = hub().functions.lock() {
                        *guard = fns;
                    }
                    self.as_mut().functions_updated();
                }
                if let Some(info) = loaded {
                    self.as_mut().apply_function_loaded(info);
                }
                self.as_mut().apply_edit_state(edit_state);
                if let Some(report) = diagnostic_report {
                    let preview_json = report.to_pretty_json();
                    if let Ok(mut guard) = hub().diagnostics_report.lock() {
                        *guard = *report;
                    }
                    self.as_mut()
                        .set_diagnostics_preview_json(QString::from(preview_json.as_str()));
                    self.as_mut().maybe_send_diagnostics(&preview_json);
                }
            }
            WorkerEvent::ProjectSaved {
                generation,
                edit_state,
            } => {
                if generation != latest_gen {
                    return;
                }
                self.as_mut().apply_edit_state(edit_state);
            }
            WorkerEvent::StatusError {
                generation,
                message,
            } => {
                if generation != latest_gen {
                    return;
                }
                self.as_mut().set_is_analyzing(false);
                self.as_mut()
                    .set_error_banner(QString::from(message.as_str()));
                self.as_mut()
                    .set_status_text(QString::from(message.as_str()));
                push_console("err", &message);
                self.as_mut().console_updated();
                if self.rust().smoke_test {
                    eprintln!("fulgurite: smoke-test error: {message}");
                    hub()
                        .smoke_test_failed
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    self.as_mut().smoke_test_finished();
                }
            }
        }
    }

    fn maybe_send_diagnostics(mut self: Pin<&mut Self>, payload_json: &str) {
        if !*self.diagnostics_opt_in() || self.rust().smoke_test {
            return;
        }
        if payload_json == self.rust().last_sent_diagnostics_json {
            return;
        }
        let endpoint = hub()
            .config
            .lock()
            .ok()
            .and_then(|cfg| cfg.effective_endpoint());
        let Some(endpoint) = endpoint else {
            self.as_mut().set_diagnostics_status(QString::from(
                "Opted in (local preview — no collector endpoint configured)",
            ));
            return;
        };
        self.as_mut().rust_mut().last_sent_diagnostics_json = payload_json.to_string();
        if let Some(ref net) = self.rust().net {
            net.send(NetCmd::SendDiagnostics {
                endpoint,
                payload_json: payload_json.to_string(),
            });
        }
    }

    pub fn open_binary(mut self: Pin<&mut Self>, path_or_url: QString) {
        let path_str = strip_file_url(&path_or_url.to_string());
        if path_str.is_empty() {
            return;
        }
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        {
            if let Some(ref gw) = self.rust().graph_worker {
                gw.cancel_active();
            }
            if let Ok(mut guard) = hub().graph_snapshot.lock() {
                *guard = None;
            }
            let mut r = self.as_mut().rust_mut();
            r.last_sent_diagnostics_json.clear();
            r.back_stack.clear();
            r.forward_stack.clear();
            r.selected_function_va = 0;
            r.cursor_va = 0;
            r.graph_neighborhood_center = 0;
            r.graph_loaded_entry = 0;
            r.graph_dirty = true;
            r.smoke_graph_done = false;
            r.smoke_strings_done = false;
        }
        let string_min_len = (*self.default_string_min_len()).clamp(2, 64) as usize;
        self.as_mut().set_graph_busy(false);
        self.as_mut().set_graph_status_banner(QString::from(""));
        self.as_mut().graph_updated();
        self.as_mut().sync_nav_flags();
        self.as_mut().set_error_banner(QString::from(""));
        self.as_mut().set_is_analyzing(true);
        self.as_mut()
            .set_status_text(QString::from(format!("Opening {path_str}...").as_str()));
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::OpenBinary {
                path: PathBuf::from(path_str),
                syntax,
                ir_cfg,
                xref_scope_cursor,
                string_min_len,
                generation,
            });
        }
    }

    pub fn select_function(mut self: Pin<&mut Self>, entry_hex: QString) {
        let entry = parse_hex_va(&entry_hex.to_string());
        if entry == 0 {
            return;
        }
        self.as_mut().push_history();
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::SelectFunction {
                entry,
                cursor_va: entry,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn sync_cursor(mut self: Pin<&mut Self>, va_hex: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        if va == 0 {
            return;
        }
        let function_entry = self.rust().selected_function_va;
        self.as_mut().rust_mut().cursor_va = va;
        if let Ok(mut guard) = hub().cursor_va.lock() {
            *guard = va;
        }
        let insn_len = hub()
            .disasm_rows
            .lock()
            .ok()
            .and_then(|rows| {
                rows.iter()
                    .find(|r| r.va == va && r.byte_len > 0)
                    .map(|r| r.byte_len as u64)
            })
            .unwrap_or(1);
        if let Ok(mut sel) = hub().hex_selection.lock() {
            *sel = HexSelection {
                start: va,
                len: insn_len,
            };
        }

        let formatted = format!("0x{va:x}");
        self.as_mut()
            .set_cursor_va_hex(QString::from(formatted.as_str()));
        self.as_mut()
            .cursor_synced(QString::from(formatted.as_str()));

        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let inspect_gen = worker.next_inspect_generation();
            worker.send(WorkerCmd::InspectCursor {
                va,
                function_entry,
                insn_len,
                xref_scope_cursor,
                ir_cfg,
                inspect_gen,
            });
        }
    }

    pub fn navigate_va(mut self: Pin<&mut Self>, va_hex: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        if va == 0 {
            return;
        }
        self.as_mut().push_history();
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::NavigateVa {
                va,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn go_to_query(mut self: Pin<&mut Self>, query: QString) {
        let q = query.to_string();
        if q.trim().is_empty() {
            return;
        }
        self.as_mut().push_history();
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::LookupGoTo {
                query: q,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn go_back(mut self: Pin<&mut Self>) {
        let prev = {
            let mut r = self.as_mut().rust_mut();
            let Some(prev) = r.back_stack.pop() else {
                return;
            };
            let cur = NavEntry {
                function_entry: r.selected_function_va,
                cursor_va: r.cursor_va,
            };
            if cur.cursor_va != 0 {
                r.forward_stack.push(cur);
            }
            prev
        };
        self.as_mut().sync_nav_flags();
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            if prev.function_entry != 0 {
                worker.send(WorkerCmd::SelectFunction {
                    entry: prev.function_entry,
                    cursor_va: prev.cursor_va,
                    syntax,
                    ir_cfg,
                    xref_scope_cursor,
                    generation,
                });
            } else {
                worker.send(WorkerCmd::NavigateVa {
                    va: prev.cursor_va,
                    syntax,
                    ir_cfg,
                    xref_scope_cursor,
                    generation,
                });
            }
        }
    }

    pub fn go_forward(mut self: Pin<&mut Self>) {
        let next = {
            let mut r = self.as_mut().rust_mut();
            let Some(next) = r.forward_stack.pop() else {
                return;
            };
            let cur = NavEntry {
                function_entry: r.selected_function_va,
                cursor_va: r.cursor_va,
            };
            if cur.cursor_va != 0 {
                r.back_stack.push(cur);
            }
            next
        };
        self.as_mut().sync_nav_flags();
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            if next.function_entry != 0 {
                worker.send(WorkerCmd::SelectFunction {
                    entry: next.function_entry,
                    cursor_va: next.cursor_va,
                    syntax,
                    ir_cfg,
                    xref_scope_cursor,
                    generation,
                });
            } else {
                worker.send(WorkerCmd::NavigateVa {
                    va: next.cursor_va,
                    syntax,
                    ir_cfg,
                    xref_scope_cursor,
                    generation,
                });
            }
        }
    }

    pub fn set_syntax(mut self: Pin<&mut Self>, mode: QString) {
        let m = if mode.to_string() == "att" {
            "att"
        } else {
            "intel"
        };
        if self.syntax_mode().to_string() == m {
            return;
        }
        self.as_mut().set_syntax_mode(QString::from(m));
        if !self.rust().smoke_test
            && let Ok(mut cfg) = hub().config.lock()
        {
            cfg.syntax_mode = m.to_string();
            let _ = cfg.save(&GuiConfig::default_path());
        }
        let syntax = self.current_syntax();
        let entry = self.rust().selected_function_va;
        let cursor_va = self.rust().cursor_va;
        if cursor_va != 0
            && let Some(ref worker) = self.rust().worker
        {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::ReloadSyntax {
                entry,
                cursor_va,
                syntax,
                generation,
            });
        }
    }

    pub fn set_ir_tier_mode(mut self: Pin<&mut Self>, tier: QString) {
        let t = if tier.to_string() == "lir" {
            "lir"
        } else {
            "mir"
        };
        if self.ir_tier().to_string() == t {
            return;
        }
        self.as_mut().set_ir_tier(QString::from(t));
        self.as_mut().set_ir_ssa(t == "mir");
        self.as_mut().reload_current_ir();
    }

    pub fn toggle_ir_ssa(mut self: Pin<&mut Self>) {
        let next = !*self.ir_ssa();
        self.as_mut().set_ir_ssa(next);
        self.as_mut().reload_current_ir();
    }

    pub fn set_ir_fold_mode(mut self: Pin<&mut Self>, fold: bool) {
        if *self.ir_fold() == fold {
            return;
        }
        self.as_mut().set_ir_fold(fold);
        self.as_mut().reload_current_ir();
    }

    pub fn toggle_ir_origins(mut self: Pin<&mut Self>) {
        let next = !*self.ir_origins();
        self.as_mut().set_ir_origins(next);
        if let Ok(mut guard) = hub().ir_show_origins.lock() {
            *guard = next;
        }
        self.as_mut().ir_updated();
        if self.graph_content_mode().to_string() == "mir" {
            self.as_mut().request_graph_if_active(true);
        }
    }

    fn reload_current_ir(self: Pin<&mut Self>) {
        let entry = self.rust().selected_function_va;
        if entry == 0 {
            return;
        }
        let ir_cfg = self.current_ir_cfg();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::ReloadIr {
                entry,
                ir_cfg,
                generation,
            });
        }
    }

    pub fn set_xref_scope_mode(mut self: Pin<&mut Self>, scope: QString) {
        let next = if scope.to_string() == "cursor" {
            "cursor"
        } else {
            "function"
        };
        if self.xref_scope().to_string() == next {
            return;
        }
        self.as_mut().set_xref_scope(QString::from(next));
        let va = self.rust().cursor_va;
        if va != 0 {
            let hex = format!("0x{va:x}");
            self.as_mut().sync_cursor(QString::from(hex.as_str()));
        }
    }

    pub fn hex_page_prev(self: Pin<&mut Self>) {
        let start = hub().hex_window_start.lock().map(|g| *g).unwrap_or(0);
        let sel = hub().hex_selection.lock().map(|g| *g).unwrap_or_default();
        if let Some(ref worker) = self.rust().worker {
            let inspect_gen = worker.next_inspect_generation();
            worker.send(WorkerCmd::ShiftHexWindow {
                start_va: start.saturating_sub(HEX_PAGE_STEP),
                sel_start: sel.start,
                sel_len: sel.len,
                inspect_gen,
            });
        }
    }

    pub fn hex_page_next(self: Pin<&mut Self>) {
        let start = hub().hex_window_start.lock().map(|g| *g).unwrap_or(0);
        let sel = hub().hex_selection.lock().map(|g| *g).unwrap_or_default();
        if let Some(ref worker) = self.rust().worker {
            let inspect_gen = worker.next_inspect_generation();
            worker.send(WorkerCmd::ShiftHexWindow {
                start_va: start.saturating_add(HEX_PAGE_STEP),
                sel_start: sel.start,
                sel_len: sel.len,
                inspect_gen,
            });
        }
    }

    pub fn hex_goto(self: Pin<&mut Self>, query: QString) {
        let q = query.to_string();
        if q.trim().is_empty() {
            return;
        }
        let sel = hub().hex_selection.lock().map(|g| *g).unwrap_or_default();
        if let Some(ref worker) = self.rust().worker {
            let inspect_gen = worker.next_inspect_generation();
            worker.send(WorkerCmd::HexGoto {
                query: q,
                sel_start: sel.start,
                sel_len: sel.len,
                inspect_gen,
            });
        }
    }

    pub fn rename_at(self: Pin<&mut Self>, va_hex: QString, new_name: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        if va == 0 {
            return;
        }
        let entry = self.rust().selected_function_va;
        let cursor_va = self.rust().cursor_va;
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::RenameAt {
                va,
                name: new_name.to_string(),
                entry,
                cursor_va,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn set_comment_at(self: Pin<&mut Self>, va_hex: QString, text: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        if va == 0 {
            return;
        }
        let entry = self.rust().selected_function_va;
        let cursor_va = self.rust().cursor_va;
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::CommentAt {
                va,
                text: text.to_string(),
                entry,
                cursor_va,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn reject_function_at(self: Pin<&mut Self>, entry_hex: QString) {
        let entry = parse_hex_va(&entry_hex.to_string());
        if entry == 0 {
            return;
        }
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::RejectFunction {
                entry,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn undo_edit(self: Pin<&mut Self>) {
        if !*self.can_undo() {
            return;
        }
        let entry = self.rust().selected_function_va;
        let cursor_va = self.rust().cursor_va;
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::UndoEdit {
                entry,
                cursor_va,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn redo_edit(self: Pin<&mut Self>) {
        if !*self.can_redo() {
            return;
        }
        let entry = self.rust().selected_function_va;
        let cursor_va = self.rust().cursor_va;
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        let xref_scope_cursor = self.is_xref_scope_cursor();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::RedoEdit {
                entry,
                cursor_va,
                syntax,
                ir_cfg,
                xref_scope_cursor,
                generation,
            });
        }
    }

    pub fn save_project(self: Pin<&mut Self>) {
        if !*self.has_binary() {
            return;
        }
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::SaveProject { generation });
        }
    }

    pub fn activate_graph_view(mut self: Pin<&mut Self>, active: bool) {
        if *self.graph_active() == active {
            return;
        }
        self.as_mut().set_graph_active(active);
        if active {
            self.as_mut().request_graph_if_active(false);
        }
    }

    pub fn set_graph_content(mut self: Pin<&mut Self>, mode: QString) {
        let next = if mode.to_string() == "mir" {
            "mir"
        } else {
            "asm"
        };
        if self.graph_content_mode().to_string() == next {
            return;
        }
        self.as_mut().set_graph_content_mode(QString::from(next));
        self.as_mut().request_graph_if_active(true);
    }

    pub fn set_graph_mode(mut self: Pin<&mut Self>, mode: QString) {
        let m = mode.to_string();
        let next = match m.as_str() {
            "neighborhood" => "neighborhood",
            "fast" => "fast",
            "full" => "full",
            _ => "auto",
        };
        self.as_mut().set_graph_layout_mode(QString::from(next));
        if next == "neighborhood" && self.rust().graph_neighborhood_center == 0 {
            let c = self.rust().cursor_va;
            self.as_mut().rust_mut().graph_neighborhood_center = c;
        }
        self.as_mut().request_graph_if_active(true);
    }

    pub fn set_graph_hop_radius(mut self: Pin<&mut Self>, hops: i32) {
        let clamped = hops.clamp(1, 4);
        if *self.graph_hops() == clamped && self.graph_layout_mode().to_string() == "neighborhood" {
            return;
        }
        self.as_mut().set_graph_hops(clamped);
        self.as_mut()
            .set_graph_layout_mode(QString::from("neighborhood"));
        self.as_mut().request_graph_if_active(true);
    }

    pub fn recenter_graph_neighborhood(mut self: Pin<&mut Self>, va_hex: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        if va == 0 {
            return;
        }
        self.as_mut().rust_mut().graph_neighborhood_center = va;
        self.as_mut()
            .set_graph_layout_mode(QString::from("neighborhood"));
        self.as_mut().request_graph_if_active(true);
    }

    pub fn reset_graph_layout(mut self: Pin<&mut Self>) {
        self.as_mut().rust_mut().graph_neighborhood_center = 0;
        self.as_mut().set_graph_layout_mode(QString::from("auto"));
        self.as_mut().set_graph_hops(2);
        self.as_mut().request_graph_if_active(true);
    }

    pub fn cancel_graph_layout(mut self: Pin<&mut Self>) {
        if let Some(ref gw) = self.rust().graph_worker {
            gw.cancel_active();
        }
        self.as_mut().set_graph_busy(false);
        self.as_mut()
            .set_graph_status_banner(QString::from("CFG layout cancelled"));
    }

    pub fn accept_diagnostics(mut self: Pin<&mut Self>) {
        let sha = self.rust().current_binary_sha256.clone();
        self.as_mut().set_diagnostics_opt_in(true);
        self.as_mut().set_show_diagnostics_prompt(false);
        if !self.rust().smoke_test
            && let Ok(mut cfg) = hub().config.lock()
        {
            if !sha.is_empty() {
                cfg.set_project_diagnostics_opt_in(&sha, true);
            }
            let _ = cfg.save(&GuiConfig::default_path());
        }
        let preview = self.diagnostics_preview_json().to_string();
        self.as_mut()
            .set_diagnostics_status(QString::from("Opted in for this project (zero-PII stats)"));
        if *self.has_binary() && !*self.is_analyzing() {
            self.as_mut().maybe_send_diagnostics(&preview);
        }
    }

    pub fn dismiss_diagnostics_for_now(mut self: Pin<&mut Self>) {
        self.as_mut().set_diagnostics_opt_in(false);
        self.as_mut().set_show_diagnostics_prompt(false);
    }

    pub fn suppress_diagnostics_prompt(mut self: Pin<&mut Self>) {
        let sha = self.rust().current_binary_sha256.clone();
        self.as_mut().set_diagnostics_opt_in(false);
        self.as_mut().set_diagnostics_suppressed(true);
        self.as_mut().set_show_diagnostics_prompt(false);
        self.as_mut().set_diagnostics_status(QString::from("Off"));
        if !self.rust().smoke_test
            && let Ok(mut cfg) = hub().config.lock()
        {
            if !sha.is_empty() {
                cfg.set_project_diagnostics_opt_in(&sha, false);
            }
            cfg.diagnostics_prompt_suppressed = true;
            let _ = cfg.save(&GuiConfig::default_path());
        }
    }

    pub fn reopen_diagnostics_prompt(mut self: Pin<&mut Self>) {
        self.as_mut().set_show_diagnostics_prompt(true);
    }

    pub fn rescan_strings(mut self: Pin<&mut Self>, min_len: i32, include_exec: bool) {
        if !*self.has_binary() {
            return;
        }
        let clamped = min_len.clamp(2, 64) as usize;
        self.as_mut().set_strings_busy(true);
        self.as_mut().set_strings_min_len(clamped as i32);
        self.as_mut().set_strings_include_exec(include_exec);
        self.as_mut()
            .set_strings_status(QString::from("Scanning strings..."));
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.current_generation();
            worker.send(WorkerCmd::ScanStrings {
                min_len: clamped,
                include_executable: include_exec,
                generation,
            });
        }
    }

    pub fn jump_to_file_offset(self: Pin<&mut Self>, offset_query: QString) {
        let q = offset_query.to_string();
        if q.trim().is_empty() {
            return;
        }
        self.hex_goto(QString::from(q.as_str()));
    }

    pub fn apply_keybind_preset(mut self: Pin<&mut Self>, preset_id: QString) {
        let preset = KeybindPreset::from_id(&preset_id.to_string());
        let kb = preset.map();
        if let Ok(mut g) = hub().keybind_preset.lock() {
            *g = preset.id().to_string();
        }
        if !self.rust().smoke_test
            && let Ok(mut cfg) = hub().config.lock()
        {
            cfg.keybind_preset = preset.id().to_string();
            let _ = cfg.save(&GuiConfig::default_path());
        }
        self.as_mut().set_keybind_preset(QString::from(preset.id()));
        self.as_mut().set_key_palette(QString::from(kb.palette));
        self.as_mut().set_key_goto(QString::from(kb.goto));
        self.as_mut()
            .set_key_toggle_graph(QString::from(kb.toggle_graph));
        self.as_mut().set_key_rename(QString::from(kb.rename));
        self.as_mut().set_key_comment(QString::from(kb.comment));
        self.as_mut().set_key_xrefs(QString::from(kb.xrefs));
        self.as_mut().set_key_nav_back(QString::from(kb.nav_back));
        self.as_mut()
            .set_key_nav_forward(QString::from(kb.nav_forward));
        self.as_mut()
            .set_key_nav_back_single_key(KeybindMap::is_single_key(kb.nav_back));
        self.as_mut()
            .set_key_xrefs_single_key(KeybindMap::is_single_key(kb.xrefs));
        self.as_mut().keybinds_updated();
        push_console(
            "info",
            format!("Keybinding preset switched to {}", preset.display_name()),
        );
        self.as_mut().console_updated();
    }

    pub fn apply_settings(
        mut self: Pin<&mut Self>,
        syntax: QString,
        ir_tier: QString,
        string_min_len: i32,
        diag_opt_in: bool,
        diag_suppressed: bool,
        diag_endpoint: QString,
    ) -> bool {
        let ep_raw = diag_endpoint.to_string();
        let ep_trimmed = ep_raw.trim();
        if !ep_trimmed.is_empty() && !ep_trimmed.starts_with("https://") {
            self.as_mut().set_settings_error(QString::from(
                "Diagnostics endpoint must start with https:// (or leave empty for default).",
            ));
            return false;
        }
        self.as_mut().set_settings_error(QString::from(""));

        let syn = if syntax.to_string() == "att" {
            "att"
        } else {
            "intel"
        };
        let tier = if ir_tier.to_string() == "lir" {
            "lir"
        } else {
            "mir"
        };
        let min_len = string_min_len.clamp(2, 64) as usize;
        let endpoint_opt = if ep_trimmed.is_empty() {
            None
        } else {
            Some(ep_trimmed.to_string())
        };

        let sha = self.rust().current_binary_sha256.clone();
        let mut eff_label = "Local preview only (no collector endpoint configured)".to_string();
        if let Ok(mut cfg) = hub().config.lock() {
            cfg.syntax_mode = syn.to_string();
            cfg.default_ir_tier = tier.to_string();
            cfg.default_string_min_len = min_len;
            cfg.diagnostics_opt_in = diag_opt_in;
            if !sha.is_empty() {
                cfg.set_project_diagnostics_opt_in(&sha, diag_opt_in);
            }
            cfg.diagnostics_prompt_suppressed = diag_suppressed;
            cfg.diagnostics_endpoint = endpoint_opt.clone();
            eff_label = cfg
                .effective_endpoint()
                .unwrap_or_else(|| "Local preview only (no collector endpoint configured)".into());
            if !self.rust().smoke_test {
                let _ = cfg.save(&GuiConfig::default_path());
            }
        }

        self.as_mut().set_default_ir_tier(QString::from(tier));
        self.as_mut().set_default_string_min_len(min_len as i32);
        self.as_mut().set_diagnostics_opt_in(diag_opt_in);
        self.as_mut().set_diagnostics_suppressed(diag_suppressed);
        self.as_mut()
            .set_diagnostics_endpoint_value(QString::from(ep_trimmed));
        self.as_mut()
            .set_diagnostics_endpoint_label(QString::from(eff_label.as_str()));
        self.as_mut()
            .set_diagnostics_status(QString::from(if diag_opt_in {
                "Opted in (zero-PII calibration stats)"
            } else {
                "Off"
            }));

        self.as_mut().set_syntax(QString::from(syn));
        self.as_mut().set_ir_tier_mode(QString::from(tier));
        push_console("ok", "Saved GUI settings");
        self.as_mut().console_updated();
        true
    }

    pub fn set_mono_font(mut self: Pin<&mut Self>, font_family: QString) {
        let font_clean: String = font_family
            .to_string()
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let font_final = if font_clean.trim().is_empty() {
            "JetBrains Mono".to_string()
        } else {
            font_clean.trim().to_string()
        };
        if let Ok(mut cfg) = hub().config.lock() {
            cfg.mono_font_family.clone_from(&font_final);
            if !self.rust().smoke_test {
                let _ = cfg.save(&GuiConfig::default_path());
            }
        }
        self.as_mut()
            .set_mono_font_family(QString::from(font_final.as_str()));
    }

    pub fn list_system_mono_fonts(&self) -> QString {
        match discover_system_mono_fonts() {
            Some(fonts) => {
                let json = serde_json::to_string(&fonts).unwrap_or_default();
                QString::from(json.as_str())
            }
            None => QString::from(""),
        }
    }

    pub fn dismiss_error_banner(mut self: Pin<&mut Self>) {
        self.as_mut().set_error_banner(QString::from(""));
    }

    pub fn clear_recent_files(mut self: Pin<&mut Self>) {
        if let Ok(mut cfg) = hub().config.lock() {
            cfg.recent_files.clear();
            if !self.rust().smoke_test {
                let _ = cfg.save(&GuiConfig::default_path());
            }
        }
        self.as_mut().set_recent_files_json(QString::from("[]"));
    }

    pub fn remove_recent_file(mut self: Pin<&mut Self>, path: QString) {
        let target = path.to_string();
        let mut recent_json = "[]".to_string();
        if let Ok(mut cfg) = hub().config.lock() {
            cfg.recent_files.retain(|p| p != &target);
            if !self.rust().smoke_test {
                let _ = cfg.save(&GuiConfig::default_path());
            }
            recent_json = encode_recent_files_json(&cfg.recent_files);
        }
        self.as_mut()
            .set_recent_files_json(QString::from(recent_json.as_str()));
    }

    pub fn notify_copied(mut self: Pin<&mut Self>, label: QString) {
        let lbl = label.to_string();
        let msg = if lbl.is_empty() {
            "Copied to clipboard".to_string()
        } else {
            format!("Copied {lbl} to clipboard")
        };
        self.as_mut().set_status_text(QString::from(msg.as_str()));
    }
}

fn encode_recent_files_json(paths: &[String]) -> String {
    let entries: Vec<serde_json::Value> = paths
        .iter()
        .map(|p| {
            let name = std::path::Path::new(p)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(p.as_str());
            serde_json::json!({ "name": name, "path": p })
        })
        .collect();
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
}

fn dir_path_to_file_url(dir: &str) -> String {
    let norm = dir.replace('\\', "/");
    if norm.starts_with('/') {
        format!("file://{norm}")
    } else {
        format!("file:///{norm}")
    }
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

#[cfg(target_os = "linux")]
fn discover_system_mono_fonts() -> Option<Vec<String>> {
    let out = std::process::Command::new("fc-list")
        .args([":mono", "family"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let families = parse_fc_list_families(&text);
    if families.is_empty() {
        None
    } else {
        Some(families)
    }
}

#[cfg(not(target_os = "linux"))]
fn discover_system_mono_fonts() -> Option<Vec<String>> {
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_fc_list_families(raw: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut families = Vec::new();
    for line in raw.lines() {
        for part in line.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            if seen.insert(key) {
                families.push(trimmed.to_string());
            }
        }
    }
    families.sort_by_key(|f| f.to_ascii_lowercase());
    families
}

#[cfg(test)]
mod tests {
    use super::parse_fc_list_families;

    #[test]
    fn parse_fc_list_families_dedups_splits_and_sorts() {
        let sample =
            "JetBrains Mono,JetBrains Mono NL\n  Fira Code \njetbrains mono\nAdwaita Mono,\n";
        let got = parse_fc_list_families(sample);
        assert_eq!(
            got,
            vec![
                "Adwaita Mono",
                "Fira Code",
                "JetBrains Mono",
                "JetBrains Mono NL"
            ]
        );
    }
}
