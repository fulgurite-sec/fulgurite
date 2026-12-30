// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! `AppController` QObject: orchestrates binary loading, background analysis,
//! function/VA navigation with Back/Forward history, Disasm↔IR cursor sync,
//! syntax & IR mode toggles, and the startup Anonymous Diagnostics prompt.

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
        // --- Anonymous Diagnostics Prompt ---
        #[qproperty(bool, show_diagnostics_prompt)]
        #[qproperty(bool, diagnostics_opt_in)]
        #[qproperty(bool, diagnostics_suppressed)]
        #[qproperty(QString, diagnostics_endpoint_label)]
        #[qproperty(QString, diagnostics_preview_json)]
        #[qproperty(QString, diagnostics_status)]
        type AppController = super::AppControllerRust;

        #[qsignal]
        fn functions_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn disasm_updated(self: Pin<&mut AppController>);

        #[qsignal]
        fn ir_updated(self: Pin<&mut AppController>);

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

        /// Moves cursor to `va_hex` within the current view (syncing Disasm <-> IR).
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
    }

    impl cxx_qt::Threading for AppController {}
    impl cxx_qt::Initialize for AppController {}
}

use crate::diagnostics::GuiConfig;
use crate::hub::{format_bytes, hub};
use crate::theme_bridge::strip_file_url;
use crate::worker::{
    AnalysisWorker, GuiIrConfig, NetCmd, NetEvent, NetWorker, WorkerCmd, WorkerEvent,
};
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use fg_service::ir::{Syntax, Tier};
use std::path::PathBuf;
use std::pin::Pin;

const MAX_NAV_HISTORY: usize = 256;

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

    show_diagnostics_prompt: bool,
    diagnostics_opt_in: bool,
    diagnostics_suppressed: bool,
    diagnostics_endpoint_label: QString,
    diagnostics_preview_json: QString,
    diagnostics_status: QString,

    worker: Option<AnalysisWorker>,
    net: Option<NetWorker>,
    selected_function_va: u64,
    cursor_va: u64,
    back_stack: Vec<NavEntry>,
    forward_stack: Vec<NavEntry>,
    smoke_test: bool,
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
        let endpoint_label = cfg
            .effective_endpoint()
            .unwrap_or_else(|| "Local preview only (no collector endpoint configured)".into());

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
            status_text: QString::from("Open an ELF or PE binary to begin (Ctrl+O)"),
            syntax_mode: QString::from(cfg.syntax_mode.as_str()),
            ir_tier: QString::from("mir"),
            ir_ssa: true,
            ir_fold: false,
            ir_origins: false,
            ir_stats_badge: QString::from(""),
            conv_badge: QString::from(""),
            can_go_back: false,
            can_go_forward: false,

            show_diagnostics_prompt: !smoke_test && !cfg.diagnostics_prompt_suppressed,
            diagnostics_opt_in: cfg.diagnostics_opt_in,
            diagnostics_suppressed: cfg.diagnostics_prompt_suppressed,
            diagnostics_endpoint_label: QString::from(endpoint_label.as_str()),
            diagnostics_preview_json: QString::from(preview.as_str()),
            diagnostics_status: QString::from(if cfg.diagnostics_opt_in {
                "Opted in (zero-PII calibration stats)"
            } else {
                "Off"
            }),

            worker: None,
            net: None,
            selected_function_va: 0,
            cursor_va: 0,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            smoke_test,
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

    fn handle_worker_event(mut self: Pin<&mut Self>, event: WorkerEvent) {
        let latest_gen = self
            .rust()
            .worker
            .as_ref()
            .map_or(0, AnalysisWorker::current_generation);

        match event {
            WorkerEvent::BinaryOpened(info) => {
                if info.generation != latest_gen {
                    return;
                }
                self.as_mut().set_has_binary(true);
                self.as_mut().set_is_analyzing(true);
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
                self.as_mut().functions_updated();
                self.as_mut().maybe_send_diagnostics(&preview_json);
            }
            WorkerEvent::FunctionLoaded(info) => {
                if info.generation != latest_gen {
                    return;
                }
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
                self.as_mut().cursor_synced(QString::from(cur_hex.as_str()));

                if self.rust().smoke_test {
                    self.as_mut().smoke_test_finished();
                }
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
            }
            WorkerEvent::IrOnlyLoaded {
                generation,
                ir_rows,
                ir_stats_badge,
                conv_badge,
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
                    .set_status_text(QString::from(message.as_str()));
                if self.rust().smoke_test {
                    self.as_mut().smoke_test_finished();
                }
            }
        }
    }

    fn maybe_send_diagnostics(mut self: Pin<&mut Self>, payload_json: &str) {
        if !*self.diagnostics_opt_in() || self.rust().smoke_test {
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
        {
            let mut r = self.as_mut().rust_mut();
            r.back_stack.clear();
            r.forward_stack.clear();
            r.selected_function_va = 0;
            r.cursor_va = 0;
        }
        self.as_mut().sync_nav_flags();
        self.as_mut().set_is_analyzing(true);
        self.as_mut()
            .set_status_text(QString::from(format!("Opening {path_str}...").as_str()));
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::OpenBinary {
                path: PathBuf::from(path_str),
                syntax,
                ir_cfg,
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
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::SelectFunction {
                entry,
                cursor_va: entry,
                syntax,
                ir_cfg,
                generation,
            });
        }
    }

    pub fn sync_cursor(mut self: Pin<&mut Self>, va_hex: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        if va == 0 {
            return;
        }
        self.as_mut().rust_mut().cursor_va = va;
        if let Ok(mut guard) = hub().cursor_va.lock() {
            *guard = va;
        }
        let formatted = format!("0x{va:x}");
        self.as_mut()
            .set_cursor_va_hex(QString::from(formatted.as_str()));
        self.as_mut()
            .cursor_synced(QString::from(formatted.as_str()));
    }

    pub fn navigate_va(mut self: Pin<&mut Self>, va_hex: QString) {
        let va = parse_hex_va(&va_hex.to_string());
        if va == 0 {
            return;
        }
        self.as_mut().push_history();
        let syntax = self.current_syntax();
        let ir_cfg = self.current_ir_cfg();
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::NavigateVa {
                va,
                syntax,
                ir_cfg,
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
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            worker.send(WorkerCmd::LookupGoTo {
                query: q,
                syntax,
                ir_cfg,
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
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            if prev.function_entry != 0 {
                worker.send(WorkerCmd::SelectFunction {
                    entry: prev.function_entry,
                    cursor_va: prev.cursor_va,
                    syntax,
                    ir_cfg,
                    generation,
                });
            } else {
                worker.send(WorkerCmd::NavigateVa {
                    va: prev.cursor_va,
                    syntax,
                    ir_cfg,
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
        if let Some(ref worker) = self.rust().worker {
            let generation = worker.next_generation();
            if next.function_entry != 0 {
                worker.send(WorkerCmd::SelectFunction {
                    entry: next.function_entry,
                    cursor_va: next.cursor_va,
                    syntax,
                    ir_cfg,
                    generation,
                });
            } else {
                worker.send(WorkerCmd::NavigateVa {
                    va: next.cursor_va,
                    syntax,
                    ir_cfg,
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
        if let Ok(mut cfg) = hub().config.lock() {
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

    pub fn accept_diagnostics(mut self: Pin<&mut Self>) {
        self.as_mut().set_diagnostics_opt_in(true);
        self.as_mut().set_show_diagnostics_prompt(false);
        if let Ok(mut cfg) = hub().config.lock() {
            cfg.diagnostics_opt_in = true;
            let _ = cfg.save(&GuiConfig::default_path());
        }
        let preview = self.diagnostics_preview_json().to_string();
        self.as_mut()
            .set_diagnostics_status(QString::from("Opted in (zero-PII calibration stats)"));
        if *self.has_binary() {
            self.as_mut().maybe_send_diagnostics(&preview);
        }
    }

    pub fn dismiss_diagnostics_for_now(mut self: Pin<&mut Self>) {
        self.as_mut().set_show_diagnostics_prompt(false);
    }

    pub fn suppress_diagnostics_prompt(mut self: Pin<&mut Self>) {
        self.as_mut().set_diagnostics_opt_in(false);
        self.as_mut().set_diagnostics_suppressed(true);
        self.as_mut().set_show_diagnostics_prompt(false);
        self.as_mut().set_diagnostics_status(QString::from("Off"));
        if let Ok(mut cfg) = hub().config.lock() {
            cfg.diagnostics_opt_in = false;
            cfg.diagnostics_prompt_suppressed = true;
            let _ = cfg.save(&GuiConfig::default_path());
        }
    }

    pub fn reopen_diagnostics_prompt(mut self: Pin<&mut Self>) {
        self.as_mut().set_show_diagnostics_prompt(true);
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
