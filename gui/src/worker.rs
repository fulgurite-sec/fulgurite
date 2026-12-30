// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Background analysis worker (with bounded LRU IR cache, cursor inspection,
//! and live user edits) plus explicit-action Open VSX / diagnostics network worker.

use crate::diagnostics::DiagnosticReport;
use crate::highlight::{
    DisasmRowData, IrRowData, group_ir_rows_by_block, parse_ir_rows, render_graph_asm_line_styled,
    render_graph_ir_line_styled,
};
use crate::http::NativeHttpTransport;
use crate::hub::{
    FactSlotRowData, FunctionRowData, GraphBlockData, GraphEdgeData, GraphLineData, GraphSnapshot,
    GraphStubData, HexRowData, HexSelection, OverviewSnapshot, StackSlotRowData, StringRowData,
    SymbolRowData, XrefRowData, format_bytes, hub,
};
use crate::overview_model::{build_overview_snapshot, build_symbol_rows};
use crate::strings_model::build_string_rows;
use fg_service::Session;
use fg_service::core::{Bitness, FileOffset, Va};
use fg_service::disasm::Options as DisasmOptions;
use fg_service::edits::SlotFactsView;
use fg_service::facts::{Bucket, CfaStatus, StackSlotKind, Status};
use fg_service::graph::{
    DEFAULT_NEIGHBORHOOD_HOPS, FunctionGraph, GraphError, GraphMetrics, LayoutMode, LayoutModeKind,
};
use fg_service::ir::{Flow, IrOptions, IrStackReport, IrTarget, Syntax, Tier};
use fg_service::loader::{Format, Mitigation, Verdict as MitVerdict};
use fg_service::strings::StringScanOptions;
use fg_service::xrefs::{XrefKind, XrefLine, XrefTarget};
use fg_theme::Theme;
use fg_theme::openvsx::{OpenVsxEntry, OpenVsxSearchParams, install_from_entry, search};
use fg_theme::store::default_themes_dir;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

const MAX_IR_CACHE: usize = 32;
pub const HEX_WINDOW_ROWS: usize = 64;
const HEX_BYTES_PER_ROW: usize = 16;

/// IR display configuration requested by the GUI.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GuiIrConfig {
    pub tier: Tier,
    pub ssa: bool,
    pub fold: bool,
}

impl Default for GuiIrConfig {
    fn default() -> Self {
        Self {
            tier: Tier::Mir,
            ssa: true,
            fold: false,
        }
    }
}

/// Binary metadata emitted immediately after `Session::open`.
#[derive(Clone, Debug)]
pub struct BinaryOpenedInfo {
    pub generation: u64,
    pub full_path: String,
    pub binary_name: String,
    pub format_tag: String,
    pub arch_chip: String,
    pub file_size: u64,
    pub pie_level: &'static str,
    pub nx_level: &'static str,
    pub relro_label: &'static str,
    pub relro_level: &'static str,
    pub canary_level: &'static str,
    pub overview: Box<OverviewSnapshot>,
    pub symbols: Vec<SymbolRowData>,
}

/// Full analysis summary emitted once function recovery completes.
#[derive(Clone, Debug)]
pub struct AnalysisReadyInfo {
    pub generation: u64,
    pub functions: Vec<FunctionRowData>,
    pub total_blocks: usize,
    pub total_code_bytes: u64,
    pub elapsed_ms: u64,
    pub diagnostic_report: DiagnosticReport,
    pub persistence_status: String,
    pub console_msg: String,
}

/// Summary of the winning fact at the inspected address/function.
#[derive(Clone, Debug, Default)]
pub struct WinningFactInfo {
    pub slot: String,
    pub claim: String,
    pub pass: String,
    pub status: String,
    pub conf_text: String,
    pub conf_tier: &'static str,
    pub evidence: String,
    pub can_reject: bool,
}

/// Detailed provenance metadata for the cursor instruction.
#[derive(Clone, Debug, Default)]
pub struct ProvenanceInfo {
    pub va_hex: String,
    pub cursor_location_label: String,
    pub section_text: String,
    pub file_offset_text: String,
    pub block_text: String,
    pub sp_delta_text: String,
    pub mir_ops_text: String,
    pub reads_text: String,
    pub writes_text: String,
    pub current_name: String,
    pub current_comment: String,
}

/// Stack-frame summary and slots for the selected function.
#[derive(Clone, Debug, Default)]
pub struct StackFrameInfo {
    pub summary_text: String,
    pub cfa_status: String,
    pub balanced: bool,
    pub slots: Vec<StackSlotRowData>,
}

/// Synchronized Hex, Xrefs, Facts, and Provenance payload for the current cursor.
#[derive(Clone, Debug)]
pub struct CursorInspectInfo {
    pub inspect_gen: u64,
    pub hex_rows: Vec<HexRowData>,
    pub hex_window_start: u64,
    pub hex_selection: HexSelection,
    pub xrefs_in: Vec<XrefRowData>,
    pub xrefs_out: Vec<XrefRowData>,
    pub xref_target_label: String,
    pub fact_slots: Vec<FactSlotRowData>,
    pub winning_fact: WinningFactInfo,
    pub provenance: ProvenanceInfo,
}

/// Loaded disassembly + IR + cursor inspection payload for one selected function or address.
#[derive(Clone, Debug)]
pub struct FunctionLoadedInfo {
    pub generation: u64,
    pub function_entry: u64,
    pub function_name: String,
    pub cursor_va: u64,
    pub disasm_rows: Vec<DisasmRowData>,
    pub ir_rows: Vec<IrRowData>,
    pub ir_stats_badge: String,
    pub conv_badge: String,
    pub stack: StackFrameInfo,
    pub inspect: CursorInspectInfo,
}

/// Edit state snapshot emitted after Rename, Comment, Reject, Undo, Redo, or Save.
#[derive(Clone, Debug)]
pub struct EditStateInfo {
    pub can_undo: bool,
    pub can_redo: bool,
    pub unsaved_edits: i32,
    pub persistence_status: String,
    pub console_level: &'static str,
    pub console_msg: String,
}

/// Commands accepted by the background analysis worker.
#[derive(Debug)]
pub enum WorkerCmd {
    OpenBinary {
        path: PathBuf,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        string_min_len: usize,
        generation: u64,
    },
    SelectFunction {
        entry: u64,
        cursor_va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    NavigateVa {
        va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    ReloadSyntax {
        entry: u64,
        cursor_va: u64,
        syntax: Syntax,
        generation: u64,
    },
    ReloadIr {
        entry: u64,
        ir_cfg: GuiIrConfig,
        generation: u64,
    },
    LookupGoTo {
        query: String,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    InspectCursor {
        va: u64,
        function_entry: u64,
        insn_len: u64,
        xref_scope_cursor: bool,
        ir_cfg: GuiIrConfig,
        inspect_gen: u64,
    },
    ShiftHexWindow {
        start_va: u64,
        sel_start: u64,
        sel_len: u64,
        inspect_gen: u64,
    },
    HexGoto {
        query: String,
        sel_start: u64,
        sel_len: u64,
        inspect_gen: u64,
    },
    RenameAt {
        va: u64,
        name: String,
        entry: u64,
        cursor_va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    CommentAt {
        va: u64,
        text: String,
        entry: u64,
        cursor_va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    RejectFunction {
        entry: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    UndoEdit {
        entry: u64,
        cursor_va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    RedoEdit {
        entry: u64,
        cursor_va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        xref_scope_cursor: bool,
        generation: u64,
    },
    SaveProject {
        generation: u64,
    },
    ScanStrings {
        min_len: usize,
        include_executable: bool,
        generation: u64,
    },
}

/// Events emitted by the background analysis worker.
#[derive(Debug)]
pub enum WorkerEvent {
    BinaryOpened(BinaryOpenedInfo),
    AnalysisReady(AnalysisReadyInfo),
    StringsReady {
        generation: u64,
        strings: Vec<StringRowData>,
        min_len: usize,
        include_executable: bool,
        elapsed_ms: u64,
    },
    FunctionLoaded(FunctionLoadedInfo),
    CursorInspected(CursorInspectInfo),
    HexWindowLoaded {
        inspect_gen: u64,
        rows: Vec<HexRowData>,
        window_start: u64,
        selection: HexSelection,
    },
    DisasmOnlyLoaded {
        generation: u64,
        cursor_va: u64,
        disasm_rows: Vec<DisasmRowData>,
    },
    IrOnlyLoaded {
        generation: u64,
        ir_rows: Vec<IrRowData>,
        ir_stats_badge: String,
        conv_badge: String,
        stack: StackFrameInfo,
    },
    EditApplied {
        generation: u64,
        functions: Option<Vec<FunctionRowData>>,
        loaded: Option<FunctionLoadedInfo>,
        edit_state: EditStateInfo,
        diagnostic_report: Option<Box<DiagnosticReport>>,
    },
    ProjectSaved {
        generation: u64,
        edit_state: EditStateInfo,
    },
    StatusError {
        generation: u64,
        message: String,
    },
}

/// Commands accepted by the explicit-action network worker.
#[derive(Debug)]
pub enum NetCmd {
    SearchOpenVsx {
        query: String,
    },
    InstallOpenVsx {
        entry: OpenVsxEntry,
    },
    SendDiagnostics {
        endpoint: String,
        payload_json: String,
    },
}

/// Events emitted by the network worker.
#[derive(Debug)]
pub enum NetEvent {
    StoreSearchDone(Result<Vec<OpenVsxEntry>, String>),
    StoreInstallDone(Result<Vec<Theme>, String>),
    DiagnosticsSent(Result<(), String>),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct IrCacheKey {
    entry: u64,
    tier: Tier,
    ssa: bool,
    fold: bool,
}

#[derive(Clone, Debug)]
struct BlockSpanInfo {
    name: String,
    start: u64,
    end: u64,
    entry_sp: String,
}

#[derive(Clone)]
struct CachedIr {
    rows: Vec<IrRowData>,
    stats_badge: String,
    conv_badge: String,
    stack: StackFrameInfo,
    uses_fp: bool,
    block_spans: Vec<BlockSpanInfo>,
}

struct IrLruCache {
    entries: VecDeque<(IrCacheKey, CachedIr)>,
}

impl IrLruCache {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_IR_CACHE),
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn get(&mut self, key: IrCacheKey) -> Option<CachedIr> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        let item = self.entries.remove(pos)?;
        let val = item.1.clone();
        self.entries.push_front(item);
        Some(val)
    }

    fn insert(&mut self, key: IrCacheKey, val: CachedIr) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            self.entries.remove(pos);
        }
        if self.entries.len() >= MAX_IR_CACHE {
            self.entries.pop_back();
        }
        self.entries.push_front((key, val));
    }
}

/// Shared handle to the active `Session` and a monotonic revision counter
/// (bumped on binary open and live edits) so `GraphWorker` runs layouts in
/// parallel without blocking `AnalysisWorker`.
#[derive(Clone)]
pub struct SharedSessionHandle {
    session: Arc<Mutex<Option<Arc<Session>>>>,
    rev: Arc<AtomicU64>,
}

impl SharedSessionHandle {
    fn new() -> Self {
        Self {
            session: Arc::new(Mutex::new(None)),
            rev: Arc::new(AtomicU64::new(0)),
        }
    }

    fn set(&self, sess: Option<Arc<Session>>) {
        if let Ok(mut g) = self.session.lock() {
            *g = sess;
        }
        self.rev.fetch_add(1, Ordering::AcqRel);
    }

    fn bump_rev(&self) {
        self.rev.fetch_add(1, Ordering::AcqRel);
    }

    fn get(&self) -> (Option<Arc<Session>>, u64) {
        let rev = self.rev.load(Ordering::Acquire);
        let sess = self.session.lock().ok().and_then(|g| g.clone());
        (sess, rev)
    }
}

/// Handle to the background analysis worker thread.
pub struct AnalysisWorker {
    tx: Sender<WorkerCmd>,
    generation: Arc<AtomicU64>,
    inspect_generation: Arc<AtomicU64>,
    shared: SharedSessionHandle,
}

impl AnalysisWorker {
    /// Spawns the analysis worker thread, delivering events to `on_event`.
    pub fn spawn<F>(on_event: F) -> Self
    where
        F: Fn(WorkerEvent) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<WorkerCmd>();
        let generation = Arc::new(AtomicU64::new(0));
        let inspect_generation = Arc::new(AtomicU64::new(0));
        let shared = SharedSessionHandle::new();
        let gen_ref = Arc::clone(&generation);
        let insp_ref = Arc::clone(&inspect_generation);
        let shared_ref = shared.clone();

        let _ = thread::Builder::new()
            .name("fulg-analysis".into())
            .spawn(move || {
                let mut session: Option<Arc<Session>> = None;
                let mut func_ranges: Vec<(u64, u64, String)> = Vec::new();
                let mut ir_cache = IrLruCache::new();
                let mut diag_meta: Option<(String, Format, fg_service::core::ArchId, bool, u64)> =
                    None;

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WorkerCmd::OpenBinary {
                            path,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            string_min_len,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            ir_cache.clear();
                            func_ranges.clear();
                            diag_meta = None;
                            let t0 = Instant::now();
                            match Session::open(&path) {
                                Ok(sess) => {
                                    let sess = Arc::new(sess);
                                    let ov = sess.overview();
                                    let overview_snap = Box::new(build_overview_snapshot(&ov));
                                    let symbols = build_symbol_rows(sess.binary());
                                    let binary_name = path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("binary")
                                        .to_string();
                                    let format_tag = match ov.format {
                                        Format::Elf => "ELF",
                                        Format::Pe => "PE",
                                        _ => "BIN",
                                    }
                                    .to_string();
                                    let bits = match ov.bitness {
                                        Bitness::Bits32 => "32",
                                        Bitness::Bits64 => "64",
                                    };
                                    let arch_chip = format!("{format_tag}{bits} {}", ov.arch);
                                    let relro_label = match ov.mitigations.relro.verdict {
                                        MitVerdict::Enabled => "FULL RELRO",
                                        MitVerdict::Partial => "PARTIAL RELRO",
                                        _ => "NO RELRO",
                                    };
                                    on_event(WorkerEvent::BinaryOpened(BinaryOpenedInfo {
                                        generation,
                                        full_path: path.to_string_lossy().into_owned(),
                                        binary_name: binary_name.clone(),
                                        format_tag,
                                        arch_chip: arch_chip.clone(),
                                        file_size: ov.file_size,
                                        pie_level: mit_level(&ov.mitigations.pie),
                                        nx_level: mit_level(&ov.mitigations.nx),
                                        relro_label,
                                        relro_level: mit_level(&ov.mitigations.relro),
                                        canary_level: mit_level(&ov.mitigations.canary),
                                        overview: overview_snap,
                                        symbols,
                                    }));

                                    let (persistence_status, cache_note) =
                                        match sess.load_project(None) {
                                            Ok(st) => {
                                                let edits = st.user_names
                                                    + st.user_comments
                                                    + st.user_rejections;
                                                if st.cache_hit && edits > 0 {
                                                    (
                                                        format!(
                                                            "SQLite cache hit · {edits} user edits restored"
                                                        ),
                                                        format!(
                                                            "Restored SQLite cache and {edits} JSONL edits"
                                                        ),
                                                    )
                                                } else if st.cache_hit {
                                                    (
                                                        "SQLite cache hit · JSONL user layer ready"
                                                            .into(),
                                                        "Restored SQLite analysis cache".into(),
                                                    )
                                                } else if edits > 0 {
                                                    (
                                                        format!(
                                                            "JSONL user layer loaded ({edits} edits)"
                                                        ),
                                                        format!(
                                                            "Restored {edits} user edits from JSONL"
                                                        ),
                                                    )
                                                } else {
                                                    (
                                                        "SQLite cache ready · JSONL user layer ready"
                                                            .into(),
                                                        String::new(),
                                                    )
                                                }
                                            }
                                            Err(_) => (
                                                "SQLite cache ready · JSONL user layer ready"
                                                    .into(),
                                                String::new(),
                                            ),
                                        };

                                    match build_function_rows(&sess) {
                                        Ok((rows, ranges, total_blocks, total_code_bytes, raw)) => {
                                            let elapsed_ms = t0.elapsed().as_millis() as u64;
                                            func_ranges = ranges;
                                            let meta = (
                                                sess.sha256().to_hex(),
                                                ov.format,
                                                ov.arch,
                                                ov.is_stripped,
                                                elapsed_ms,
                                            );
                                            let report = build_diagnostic_report(&sess, &meta, &raw);
                                            diag_meta = Some(meta);
                                            let initial_entry =
                                                pick_initial_function(&rows, ov.entry.map(|v| v.0));
                                            let console_msg = if cache_note.is_empty() {
                                                format!(
                                                    "Opened {binary_name} ({arch_chip}) · {} functions in {:.2}s",
                                                    rows.len(),
                                                    elapsed_ms as f64 / 1000.0
                                                )
                                            } else {
                                                format!(
                                                    "Opened {binary_name} ({arch_chip}) · {} functions in {:.2}s · {cache_note}",
                                                    rows.len(),
                                                    elapsed_ms as f64 / 1000.0
                                                )
                                            };
                                            session = Some(Arc::clone(&sess));
                                            shared_ref.set(Some(Arc::clone(&sess)));
                                            if gen_ref.load(Ordering::Acquire) != generation {
                                                continue;
                                            }
                                            on_event(WorkerEvent::AnalysisReady(
                                                AnalysisReadyInfo {
                                                    generation,
                                                    functions: rows,
                                                    total_blocks,
                                                    total_code_bytes,
                                                    elapsed_ms,
                                                    diagnostic_report: report,
                                                    persistence_status,
                                                    console_msg,
                                                },
                                            ));
                                            if let Some((entry, name)) = initial_entry {
                                                let loaded = load_function(
                                                    &sess,
                                                    &mut ir_cache,
                                                    &func_ranges,
                                                    entry,
                                                    &name,
                                                    entry,
                                                    syntax,
                                                    ir_cfg,
                                                    xref_scope_cursor,
                                                    generation,
                                                    insp_ref.load(Ordering::Acquire),
                                                );
                                                on_event(WorkerEvent::FunctionLoaded(loaded));
                                            }
                                            if gen_ref.load(Ordering::Acquire) == generation {
                                                let st0 = Instant::now();
                                                let min_len = string_min_len.clamp(2, 64);
                                                let opts = StringScanOptions {
                                                    min_len,
                                                    include_executable: false,
                                                    ..StringScanOptions::default()
                                                };
                                                let strings = build_string_rows(sess.strings(&opts));
                                                on_event(WorkerEvent::StringsReady {
                                                    generation,
                                                    strings,
                                                    min_len,
                                                    include_executable: false,
                                                    elapsed_ms: st0.elapsed().as_millis() as u64,
                                                });
                                            }
                                        }
                                        Err(e) => {
                                            session = Some(Arc::clone(&sess));
                                            shared_ref.set(Some(sess));
                                            on_event(WorkerEvent::StatusError {
                                                generation,
                                                message: format!("Analysis failed: {e}"),
                                            });
                                        }
                                    }
                                }
                                Err(e) => {
                                    on_event(WorkerEvent::StatusError {
                                        generation,
                                        message: explain_open_failure(&path, &e),
                                    });
                                }
                            }
                        }
                        WorkerCmd::SelectFunction {
                            entry,
                            cursor_va,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            let name = func_ranges
                                .iter()
                                .find(|(e, _, _)| *e == entry)
                                .map(|(_, _, n)| n.clone())
                                .unwrap_or_else(|| format!("sub_{entry:x}"));
                            let loaded = load_function(
                                sess,
                                &mut ir_cache,
                                &func_ranges,
                                entry,
                                &name,
                                cursor_va,
                                syntax,
                                ir_cfg,
                                xref_scope_cursor,
                                generation,
                                insp_ref.load(Ordering::Acquire),
                            );
                            on_event(WorkerEvent::FunctionLoaded(loaded));
                        }
                        WorkerCmd::NavigateVa {
                            va,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            let insp_gen = insp_ref.load(Ordering::Acquire);
                            if let Some((entry, name)) = find_owner_function(&func_ranges, va) {
                                let loaded = load_function(
                                    sess,
                                    &mut ir_cache,
                                    &func_ranges,
                                    entry,
                                    &name,
                                    va,
                                    syntax,
                                    ir_cfg,
                                    xref_scope_cursor,
                                    generation,
                                    insp_gen,
                                );
                                on_event(WorkerEvent::FunctionLoaded(loaded));
                            } else {
                                let opts = DisasmOptions::with_syntax(syntax);
                                match sess.disasm_window(Va(va), 48, 256, opts) {
                                    Ok(win) => {
                                        let disasm_rows: Vec<DisasmRowData> = win
                                            .lines
                                            .iter()
                                            .map(|l| disasm_row_with_comment(sess, l))
                                            .collect();
                                        let insn_len = disasm_byte_len_at(&disasm_rows, va);
                                        let inspect = build_cursor_inspection(
                                            sess,
                                            &func_ranges,
                                            va,
                                            0,
                                            insn_len,
                                            xref_scope_cursor,
                                            None,
                                            insp_gen,
                                        );
                                        on_event(WorkerEvent::FunctionLoaded(FunctionLoadedInfo {
                                            generation,
                                            function_entry: 0,
                                            function_name: format!("0x{va:x}"),
                                            cursor_va: va,
                                            disasm_rows,
                                            ir_rows: Vec::new(),
                                            ir_stats_badge: "No function at address".into(),
                                            conv_badge: String::new(),
                                            stack: StackFrameInfo::default(),
                                            inspect,
                                        }));
                                    }
                                    Err(e) => {
                                        on_event(WorkerEvent::StatusError {
                                            generation,
                                            message: format!("Cannot navigate to 0x{va:x}: {e}"),
                                        });
                                    }
                                }
                            }
                        }
                        WorkerCmd::ReloadSyntax {
                            entry,
                            cursor_va,
                            syntax,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            let disasm_rows = disassemble_for_view(sess, entry, cursor_va, syntax);
                            on_event(WorkerEvent::DisasmOnlyLoaded {
                                generation,
                                cursor_va,
                                disasm_rows,
                            });
                        }
                        WorkerCmd::ReloadIr {
                            entry,
                            ir_cfg,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            if entry == 0 {
                                continue;
                            }
                            let cached = lift_or_cached(sess, &mut ir_cache, entry, ir_cfg);
                            on_event(WorkerEvent::IrOnlyLoaded {
                                generation,
                                ir_rows: cached.rows,
                                ir_stats_badge: cached.stats_badge,
                                conv_badge: cached.conv_badge,
                                stack: cached.stack,
                            });
                        }
                        WorkerCmd::LookupGoTo {
                            query,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            let Some(ref sess) = session else {
                                on_event(WorkerEvent::StatusError {
                                    generation,
                                    message: "Open a binary first".into(),
                                });
                                continue;
                            };
                            let insp_gen = insp_ref.load(Ordering::Acquire);
                            match resolve_goto_query(sess, &func_ranges, &query) {
                                Some(target_va) => {
                                    if let Some((entry, name)) =
                                        find_owner_function(&func_ranges, target_va)
                                    {
                                        let loaded = load_function(
                                            sess,
                                            &mut ir_cache,
                                            &func_ranges,
                                            entry,
                                            &name,
                                            target_va,
                                            syntax,
                                            ir_cfg,
                                            xref_scope_cursor,
                                            generation,
                                            insp_gen,
                                        );
                                        on_event(WorkerEvent::FunctionLoaded(loaded));
                                    } else {
                                        let opts = DisasmOptions::with_syntax(syntax);
                                        match sess.disasm_window(Va(target_va), 48, 256, opts) {
                                            Ok(win) => {
                                                let disasm_rows: Vec<DisasmRowData> = win
                                                    .lines
                                                    .iter()
                                                    .map(|l| disasm_row_with_comment(sess, l))
                                                    .collect();
                                                let insn_len =
                                                    disasm_byte_len_at(&disasm_rows, target_va);
                                                let inspect = build_cursor_inspection(
                                                    sess,
                                                    &func_ranges,
                                                    target_va,
                                                    0,
                                                    insn_len,
                                                    xref_scope_cursor,
                                                    None,
                                                    insp_gen,
                                                );
                                                on_event(WorkerEvent::FunctionLoaded(
                                                    FunctionLoadedInfo {
                                                        generation,
                                                        function_entry: 0,
                                                        function_name: format!("0x{target_va:x}"),
                                                        cursor_va: target_va,
                                                        disasm_rows,
                                                        ir_rows: Vec::new(),
                                                        ir_stats_badge: "No function at address"
                                                            .into(),
                                                        conv_badge: String::new(),
                                                        stack: StackFrameInfo::default(),
                                                        inspect,
                                                    },
                                                ));
                                            }
                                            Err(e) => on_event(WorkerEvent::StatusError {
                                                generation,
                                                message: format!("0x{target_va:x}: {e}"),
                                            }),
                                        }
                                    }
                                }
                                None => {
                                    on_event(WorkerEvent::StatusError {
                                        generation,
                                        message: format!("No address or symbol matching {query:?}"),
                                    });
                                }
                            }
                        }
                        WorkerCmd::InspectCursor {
                            va,
                            function_entry,
                            insn_len,
                            xref_scope_cursor,
                            ir_cfg,
                            inspect_gen,
                        } => {
                            if insp_ref.load(Ordering::Acquire) != inspect_gen {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            let cached_ir = if function_entry != 0 {
                                let key = IrCacheKey {
                                    entry: function_entry,
                                    tier: ir_cfg.tier,
                                    ssa: ir_cfg.ssa,
                                    fold: ir_cfg.fold,
                                };
                                ir_cache.get(key)
                            } else {
                                None
                            };
                            let info = build_cursor_inspection(
                                sess,
                                &func_ranges,
                                va,
                                function_entry,
                                insn_len,
                                xref_scope_cursor,
                                cached_ir.as_ref(),
                                inspect_gen,
                            );
                            on_event(WorkerEvent::CursorInspected(info));
                        }
                        WorkerCmd::ShiftHexWindow {
                            start_va,
                            sel_start,
                            sel_len,
                            inspect_gen,
                        } => {
                            if insp_ref.load(Ordering::Acquire) != inspect_gen {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            let aligned = start_va & !0xf;
                            let rows = build_hex_rows(sess, aligned);
                            on_event(WorkerEvent::HexWindowLoaded {
                                inspect_gen,
                                rows,
                                window_start: aligned,
                                selection: HexSelection {
                                    start: sel_start,
                                    len: sel_len,
                                },
                            });
                        }
                        WorkerCmd::HexGoto {
                            query,
                            sel_start,
                            sel_len,
                            inspect_gen,
                        } => {
                            if insp_ref.load(Ordering::Acquire) != inspect_gen {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            if let Some(target_va) = resolve_hex_goto(sess, &query) {
                                let aligned = target_va & !0xf;
                                let rows = build_hex_rows(sess, aligned);
                                on_event(WorkerEvent::HexWindowLoaded {
                                    inspect_gen,
                                    rows,
                                    window_start: aligned,
                                    selection: HexSelection {
                                        start: target_va,
                                        len: if sel_start == target_va && sel_len > 0 {
                                            sel_len
                                        } else {
                                            1
                                        },
                                    },
                                });
                            } else {
                                on_event(WorkerEvent::StatusError {
                                    generation: gen_ref.load(Ordering::Acquire),
                                    message: format!("Invalid hex VA or file offset: {query:?}"),
                                });
                            }
                        }
                        WorkerCmd::RenameAt {
                            va,
                            name,
                            entry,
                            cursor_va,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            let Some(ref sess) = session else { continue };
                            match sess.rename(Va(va), name.clone()) {
                                Ok(()) => {
                                    shared_ref.bump_rev();
                                    ir_cache.clear();
                                    let (rows, ranges, diag_report) = match build_function_rows(sess)
                                    {
                                        Ok((r, rg, _, _, raw)) => (
                                            Some(r),
                                            rg,
                                            diag_meta
                                                .as_ref()
                                                .map(|m| Box::new(build_diagnostic_report(sess, m, &raw))),
                                        ),
                                        Err(_) => (None, func_ranges.clone(), None),
                                    };
                                    func_ranges = ranges;
                                    let target_entry = if entry != 0 {
                                        entry
                                    } else {
                                        find_owner_function(&func_ranges, cursor_va)
                                            .map_or(0, |(e, _)| e)
                                    };
                                    let loaded = reload_after_edit(
                                        sess,
                                        &mut ir_cache,
                                        &func_ranges,
                                        target_entry,
                                        cursor_va,
                                        syntax,
                                        ir_cfg,
                                        xref_scope_cursor,
                                        generation,
                                        insp_ref.load(Ordering::Acquire),
                                    );
                                    on_event(WorkerEvent::EditApplied {
                                        generation,
                                        functions: rows,
                                        loaded,
                                        edit_state: make_edit_state(
                                            sess,
                                            "ok",
                                            format!("Renamed 0x{va:x} -> {name}"),
                                        ),
                                        diagnostic_report: diag_report,
                                    });
                                }
                                Err(e) => on_event(WorkerEvent::StatusError {
                                    generation,
                                    message: format!("Rename failed: {e}"),
                                }),
                            }
                        }
                        WorkerCmd::CommentAt {
                            va,
                            text,
                            entry,
                            cursor_va,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            let Some(ref sess) = session else { continue };
                            let cleared = text.trim().is_empty();
                            match sess.set_comment(Va(va), text) {
                                Ok(()) => {
                                    shared_ref.bump_rev();
                                    let loaded = reload_after_edit(
                                        sess,
                                        &mut ir_cache,
                                        &func_ranges,
                                        entry,
                                        cursor_va,
                                        syntax,
                                        ir_cfg,
                                        xref_scope_cursor,
                                        generation,
                                        insp_ref.load(Ordering::Acquire),
                                    );
                                    let msg = if cleared {
                                        format!("Cleared comment at 0x{va:x}")
                                    } else {
                                        format!("Updated comment at 0x{va:x}")
                                    };
                                    on_event(WorkerEvent::EditApplied {
                                        generation,
                                        functions: None,
                                        loaded,
                                        edit_state: make_edit_state(sess, "ok", msg),
                                        diagnostic_report: None,
                                    });
                                }
                                Err(e) => on_event(WorkerEvent::StatusError {
                                    generation,
                                    message: format!("Comment update failed: {e}"),
                                }),
                            }
                        }
                        WorkerCmd::RejectFunction {
                            entry,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            let Some(ref sess) = session else { continue };
                            match sess.reject_function(Va(entry)) {
                                Ok(()) => {
                                    shared_ref.bump_rev();
                                    ir_cache.clear();
                                    let (rows, ranges, diag_report) = match build_function_rows(sess)
                                    {
                                        Ok((r, rg, _, _, raw)) => (
                                            r,
                                            rg,
                                            diag_meta
                                                .as_ref()
                                                .map(|m| Box::new(build_diagnostic_report(sess, m, &raw))),
                                        ),
                                        Err(_) => (Vec::new(), Vec::new(), None),
                                    };
                                    func_ranges = ranges;
                                    let next_entry = pick_initial_function(
                                        &rows,
                                        sess.binary().entry.as_ref().map(|e| e.value.0),
                                    )
                                    .map_or(0, |(e, _)| e);
                                    let loaded = reload_after_edit(
                                        sess,
                                        &mut ir_cache,
                                        &func_ranges,
                                        next_entry,
                                        if next_entry != 0 { next_entry } else { entry },
                                        syntax,
                                        ir_cfg,
                                        xref_scope_cursor,
                                        generation,
                                        insp_ref.load(Ordering::Acquire),
                                    );
                                    on_event(WorkerEvent::EditApplied {
                                        generation,
                                        functions: Some(rows),
                                        loaded,
                                        edit_state: make_edit_state(
                                            sess,
                                            "warn",
                                            format!(
                                                "Rejected IsFunction(0x{entry:x}) and re-projected CFG"
                                            ),
                                        ),
                                        diagnostic_report: diag_report,
                                    });
                                }
                                Err(e) => on_event(WorkerEvent::StatusError {
                                    generation,
                                    message: format!("Reject failed: {e}"),
                                }),
                            }
                        }
                        WorkerCmd::UndoEdit {
                            entry,
                            cursor_va,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            let Some(ref sess) = session else { continue };
                            match sess.undo() {
                                Ok(true) => {
                                    shared_ref.bump_rev();
                                    ir_cache.clear();
                                    let (rows, ranges, diag_report) = match build_function_rows(sess)
                                    {
                                        Ok((r, rg, _, _, raw)) => (
                                            Some(r),
                                            rg,
                                            diag_meta
                                                .as_ref()
                                                .map(|m| Box::new(build_diagnostic_report(sess, m, &raw))),
                                        ),
                                        Err(_) => (None, func_ranges.clone(), None),
                                    };
                                    func_ranges = ranges;
                                    let target_entry =
                                        if func_ranges.iter().any(|(e, _, _)| *e == entry) {
                                            entry
                                        } else {
                                            func_ranges.first().map_or(0, |(e, _, _)| *e)
                                        };
                                    let target_cursor = if target_entry == entry {
                                        cursor_va
                                    } else {
                                        target_entry
                                    };
                                    let loaded = reload_after_edit(
                                        sess,
                                        &mut ir_cache,
                                        &func_ranges,
                                        target_entry,
                                        target_cursor,
                                        syntax,
                                        ir_cfg,
                                        xref_scope_cursor,
                                        generation,
                                        insp_ref.load(Ordering::Acquire),
                                    );
                                    on_event(WorkerEvent::EditApplied {
                                        generation,
                                        functions: rows,
                                        loaded,
                                        edit_state: make_edit_state(
                                            sess,
                                            "info",
                                            "Undid last edit".into(),
                                        ),
                                        diagnostic_report: diag_report,
                                    });
                                }
                                Ok(false) => {}
                                Err(e) => on_event(WorkerEvent::StatusError {
                                    generation,
                                    message: format!("Undo failed: {e}"),
                                }),
                            }
                        }
                        WorkerCmd::RedoEdit {
                            entry,
                            cursor_va,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            let Some(ref sess) = session else { continue };
                            match sess.redo() {
                                Ok(true) => {
                                    shared_ref.bump_rev();
                                    ir_cache.clear();
                                    let (rows, ranges, diag_report) = match build_function_rows(sess)
                                    {
                                        Ok((r, rg, _, _, raw)) => (
                                            Some(r),
                                            rg,
                                            diag_meta
                                                .as_ref()
                                                .map(|m| Box::new(build_diagnostic_report(sess, m, &raw))),
                                        ),
                                        Err(_) => (None, func_ranges.clone(), None),
                                    };
                                    func_ranges = ranges;
                                    let target_entry =
                                        if func_ranges.iter().any(|(e, _, _)| *e == entry) {
                                            entry
                                        } else {
                                            func_ranges.first().map_or(0, |(e, _, _)| *e)
                                        };
                                    let target_cursor = if target_entry == entry {
                                        cursor_va
                                    } else {
                                        target_entry
                                    };
                                    let loaded = reload_after_edit(
                                        sess,
                                        &mut ir_cache,
                                        &func_ranges,
                                        target_entry,
                                        target_cursor,
                                        syntax,
                                        ir_cfg,
                                        xref_scope_cursor,
                                        generation,
                                        insp_ref.load(Ordering::Acquire),
                                    );
                                    on_event(WorkerEvent::EditApplied {
                                        generation,
                                        functions: rows,
                                        loaded,
                                        edit_state: make_edit_state(
                                            sess,
                                            "info",
                                            "Redid edit".into(),
                                        ),
                                        diagnostic_report: diag_report,
                                    });
                                }
                                Ok(false) => {}
                                Err(e) => on_event(WorkerEvent::StatusError {
                                    generation,
                                    message: format!("Redo failed: {e}"),
                                }),
                            }
                        }
                        WorkerCmd::SaveProject { generation } => {
                            let Some(ref sess) = session else { continue };
                            match sess.save_project(None) {
                                Ok(dir) => {
                                    on_event(WorkerEvent::ProjectSaved {
                                        generation,
                                        edit_state: EditStateInfo {
                                            can_undo: sess.can_undo(),
                                            can_redo: sess.can_redo(),
                                            unsaved_edits: sess.unsaved_edit_count() as i32,
                                            persistence_status:
                                                "SQLite cache synced · JSONL user layer saved"
                                                    .into(),
                                            console_level: "ok",
                                            console_msg: format!(
                                                "Saved SQLite cache & JSONL user layer to {}",
                                                dir.display()
                                            ),
                                        },
                                    });
                                }
                                Err(e) => on_event(WorkerEvent::StatusError {
                                    generation,
                                    message: format!("Save project failed: {e}"),
                                }),
                            }
                        }
                        WorkerCmd::ScanStrings {
                            min_len,
                            include_executable,
                            generation,
                        } => {
                            let Some(ref sess) = session else { continue };
                            let st0 = Instant::now();
                            let clamped = min_len.clamp(2, 64);
                            let opts = StringScanOptions {
                                min_len: clamped,
                                include_executable,
                                ..StringScanOptions::default()
                            };
                            let strings = build_string_rows(sess.strings(&opts));
                            on_event(WorkerEvent::StringsReady {
                                generation,
                                strings,
                                min_len: clamped,
                                include_executable,
                                elapsed_ms: st0.elapsed().as_millis() as u64,
                            });
                        }
                    }
                }
            });

        Self {
            tx,
            generation,
            inspect_generation,
            shared,
        }
    }

    /// Returns a cloneable handle to the active `Session` for parallel workers.
    pub fn shared_session(&self) -> SharedSessionHandle {
        self.shared.clone()
    }

    /// Bumps and returns a new request generation ID.
    pub fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns the latest generation ID.
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Bumps and returns a new cursor-inspection generation ID.
    pub fn next_inspect_generation(&self) -> u64 {
        self.inspect_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns the latest cursor-inspection generation ID.
    pub fn current_inspect_generation(&self) -> u64 {
        self.inspect_generation.load(Ordering::Acquire)
    }

    /// Sends a command to the worker thread.
    pub fn send(&self, cmd: WorkerCmd) {
        let _ = self.tx.send(cmd);
    }
}

/// Handle to the explicit-action Open VSX / diagnostics network worker.
pub struct NetWorker {
    tx: Sender<NetCmd>,
}

impl NetWorker {
    /// Spawns the network worker thread (performs zero I/O until a command is sent).
    pub fn spawn<F>(on_event: F) -> Self
    where
        F: Fn(NetEvent) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<NetCmd>();
        let _ = thread::Builder::new()
            .name("fulg-net".into())
            .spawn(move || {
                let mut transport: Option<NativeHttpTransport> = None;
                while let Ok(cmd) = rx.recv() {
                    let http = transport.get_or_insert_with(NativeHttpTransport::new);
                    match cmd {
                        NetCmd::SearchOpenVsx { query } => {
                            let params = OpenVsxSearchParams {
                                query,
                                size: 24,
                                offset: 0,
                            };
                            let res = search(http, &params)
                                .map(|r| r.extensions)
                                .map_err(|e| e.to_string());
                            on_event(NetEvent::StoreSearchDone(res));
                        }
                        NetCmd::InstallOpenVsx { entry } => {
                            let dir = default_themes_dir();
                            let res =
                                install_from_entry(http, &entry, &dir).map_err(|e| e.to_string());
                            on_event(NetEvent::StoreInstallDone(res));
                        }
                        NetCmd::SendDiagnostics {
                            endpoint,
                            payload_json,
                        } => {
                            let res =
                                http.post_diagnostics_json(&endpoint, payload_json.as_bytes());
                            on_event(NetEvent::DiagnosticsSent(res));
                        }
                    }
                }
            });
        Self { tx }
    }

    /// Enqueues a network command.
    pub fn send(&self, cmd: NetCmd) {
        let _ = self.tx.send(cmd);
    }
}

#[allow(clippy::type_complexity)]
fn build_function_rows(
    sess: &Session,
) -> Result<
    (
        Vec<FunctionRowData>,
        Vec<(u64, u64, String)>,
        usize,
        u64,
        Vec<fg_service::functions::FunctionInfo>,
    ),
    fg_service::functions::FunctionsError,
> {
    let funcs = sess.functions()?;
    let mut total_blocks = 0usize;
    let mut total_code_bytes = 0u64;
    let mut rows = Vec::with_capacity(funcs.functions.len());
    let mut ranges = Vec::with_capacity(funcs.functions.len());

    for f in &funcs.functions {
        total_blocks = total_blocks.saturating_add(f.blocks);
        total_code_bytes = total_code_bytes.saturating_add(f.code_bytes);
        let display_name = f
            .name
            .clone()
            .unwrap_or_else(|| format!("sub_{:x}", f.entry.0));
        let (conf_text, conf_tier) = if f.status == Status::User {
            ("USER".to_string(), "user")
        } else {
            let tier = match f.bucket {
                Bucket::Certain => "certain",
                Bucket::Strong => "strong",
                Bucket::Weak => "weak",
                Bucket::Guess => "guess",
            };
            (format!("{:.2}", f.confidence), tier)
        };
        ranges.push((
            f.entry.0,
            f.entry.0.saturating_add(f.code_bytes.max(1)),
            display_name.clone(),
        ));
        rows.push(FunctionRowData {
            entry: f.entry.0,
            entry_hex: format!("0x{:x}", f.entry.0),
            display_name,
            size_bytes: f.code_bytes,
            size_text: format_bytes(f.code_bytes),
            blocks_text: format!("{} blk", f.blocks),
            confidence: f.confidence,
            confidence_text: conf_text,
            confidence_tier: conf_tier,
            is_no_return: !f.no_return.is_empty(),
            is_unresolved: f.unresolved_jumps,
            found_by: f.found_by.clone(),
        });
    }
    Ok((
        rows,
        ranges,
        total_blocks,
        total_code_bytes,
        funcs.functions,
    ))
}

fn build_diagnostic_report(
    sess: &Session,
    meta: &(String, Format, fg_service::core::ArchId, bool, u64),
    raw: &[fg_service::functions::FunctionInfo],
) -> DiagnosticReport {
    DiagnosticReport::from_analysis(
        meta.0.clone(),
        meta.1,
        meta.2,
        meta.3,
        raw,
        meta.4,
        sess.human_edit_summary().into(),
    )
}

fn make_edit_state(sess: &Session, level: &'static str, msg: String) -> EditStateInfo {
    let unsaved = sess.unsaved_edit_count() as i32;
    let persistence_status = if unsaved == 0 {
        "SQLite cache synced · JSONL user layer saved".into()
    } else {
        format!(
            "{unsaved} unsaved edit{} · Ctrl+S to save",
            if unsaved == 1 { "" } else { "s" }
        )
    };
    EditStateInfo {
        can_undo: sess.can_undo(),
        can_redo: sess.can_redo(),
        unsaved_edits: unsaved,
        persistence_status,
        console_level: level,
        console_msg: msg,
    }
}

#[allow(clippy::too_many_arguments)]
fn reload_after_edit(
    sess: &Session,
    ir_cache: &mut IrLruCache,
    func_ranges: &[(u64, u64, String)],
    entry: u64,
    cursor_va: u64,
    syntax: Syntax,
    ir_cfg: GuiIrConfig,
    xref_scope_cursor: bool,
    generation: u64,
    inspect_gen: u64,
) -> Option<FunctionLoadedInfo> {
    if entry != 0 {
        let name = func_ranges
            .iter()
            .find(|(e, _, _)| *e == entry)
            .map(|(_, _, n)| n.clone())
            .unwrap_or_else(|| format!("sub_{entry:x}"));
        Some(load_function(
            sess,
            ir_cache,
            func_ranges,
            entry,
            &name,
            cursor_va,
            syntax,
            ir_cfg,
            xref_scope_cursor,
            generation,
            inspect_gen,
        ))
    } else if cursor_va != 0 {
        let disasm_rows = disassemble_for_view(sess, 0, cursor_va, syntax);
        let insn_len = disasm_byte_len_at(&disasm_rows, cursor_va);
        let inspect = build_cursor_inspection(
            sess,
            func_ranges,
            cursor_va,
            0,
            insn_len,
            xref_scope_cursor,
            None,
            inspect_gen,
        );
        Some(FunctionLoadedInfo {
            generation,
            function_entry: 0,
            function_name: format!("0x{cursor_va:x}"),
            cursor_va,
            disasm_rows,
            ir_rows: Vec::new(),
            ir_stats_badge: "No function at address".into(),
            conv_badge: String::new(),
            stack: StackFrameInfo::default(),
            inspect,
        })
    } else {
        None
    }
}

fn mit_level(m: &Mitigation) -> &'static str {
    match m.verdict {
        MitVerdict::Enabled => "good",
        MitVerdict::Partial => "warn",
        MitVerdict::Disabled => "bad",
        _ => "muted",
    }
}

fn pick_initial_function(rows: &[FunctionRowData], entry_va: Option<u64>) -> Option<(u64, String)> {
    if let Some(f) = rows.iter().find(|r| r.display_name == "main") {
        return Some((f.entry, f.display_name.clone()));
    }
    if let Some(ev) = entry_va
        && let Some(f) = rows.iter().find(|r| r.entry == ev)
    {
        return Some((f.entry, f.display_name.clone()));
    }
    rows.first().map(|r| (r.entry, r.display_name.clone()))
}

fn find_owner_function(ranges: &[(u64, u64, String)], va: u64) -> Option<(u64, String)> {
    if let Some((e, _, n)) = ranges.iter().find(|(e, _, _)| *e == va) {
        return Some((*e, n.clone()));
    }
    ranges
        .iter()
        .find(|(s, e, _)| va >= *s && va < *e)
        .map(|(s, _, n)| (*s, n.clone()))
}

fn resolve_goto_query(sess: &Session, ranges: &[(u64, u64, String)], raw: &str) -> Option<u64> {
    let q = raw.trim();
    if q.is_empty() {
        return None;
    }
    if q.eq_ignore_ascii_case("entry") {
        return sess.binary().entry.as_ref().map(|e| e.value.0);
    }
    if let Some(hex) = q
        .strip_prefix("0x")
        .or_else(|| q.strip_prefix("0X"))
        .or_else(|| q.strip_prefix("sub_"))
        .or_else(|| q.strip_prefix("fn_"))
        && let Ok(va) = u64::from_str_radix(hex, 16)
    {
        return Some(va);
    }
    if let Some((e, _, _)) = ranges.iter().find(|(_, _, n)| n == q) {
        return Some(*e);
    }
    let q_lower = q.to_ascii_lowercase();
    if let Some((e, _, _)) = ranges
        .iter()
        .find(|(_, _, n)| n.to_ascii_lowercase().contains(&q_lower))
    {
        return Some(*e);
    }
    if let Some(sym) = sess
        .binary()
        .symbols
        .iter()
        .find(|s| s.defined && s.va.0 != 0 && (s.name == q || s.display_name() == q))
    {
        return Some(sym.va.0);
    }
    if q.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(va) = u64::from_str_radix(q, 16)
    {
        return Some(va);
    }
    None
}

fn resolve_hex_goto(sess: &Session, raw: &str) -> Option<u64> {
    let q = raw.trim();
    if q.is_empty() {
        return None;
    }
    if let Some(off_str) = q
        .strip_prefix("off:")
        .or_else(|| q.strip_prefix("file:"))
        .or_else(|| q.strip_prefix('@'))
    {
        let off = parse_hex_or_dec(off_str)?;
        return sess.file_offset_to_va(FileOffset(off)).map(|v| v.0);
    }
    parse_hex_or_dec(q)
}

fn parse_hex_or_dec(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if t.bytes().all(|b| b.is_ascii_hexdigit()) {
        u64::from_str_radix(t, 16).ok()
    } else {
        None
    }
}

fn disasm_row_with_comment(sess: &Session, line: &fg_service::disasm::Line) -> DisasmRowData {
    let mut row = DisasmRowData::from_line(line);
    if (row.row_kind == "insn" || row.row_kind == "bad") && row.va != 0 {
        row.comment = sess.comment_at(Va(row.va));
    }
    row
}

fn disasm_byte_len_at(rows: &[DisasmRowData], va: u64) -> u64 {
    rows.iter()
        .find(|r| r.va == va && r.byte_len > 0)
        .map_or(1, |r| r.byte_len as u64)
}

fn disassemble_for_view(
    sess: &Session,
    entry: u64,
    cursor_va: u64,
    syntax: Syntax,
) -> Vec<DisasmRowData> {
    let opts = DisasmOptions::with_syntax(syntax);
    let lines = if entry != 0 {
        sess.disassemble_function(Va(entry), opts).or_else(|_| {
            sess.disasm_window(Va(cursor_va), 48, 256, opts)
                .map(|w| w.lines)
        })
    } else {
        sess.disasm_window(Va(cursor_va), 48, 256, opts)
            .map(|w| w.lines)
    };
    match lines {
        Ok(ls) => ls
            .iter()
            .map(|l| disasm_row_with_comment(sess, l))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn build_hex_rows(sess: &Session, start_va: u64) -> Vec<HexRowData> {
    let slice = sess.hex_slice(Va(start_va), HEX_WINDOW_ROWS, HEX_BYTES_PER_ROW);
    slice
        .rows
        .into_iter()
        .map(|r| HexRowData {
            va: r.va.0,
            va_hex: format!("0x{:08x}", r.va.0),
            file_off_hex: r
                .file_offset
                .map_or_else(|| "--------".into(), |off| format!("0x{:08x}", off.0)),
            bytes: r.bytes,
            states: r.states,
        })
        .collect()
}

fn xref_kind_display(kind: XrefKind) -> (&'static str, &'static str) {
    match kind {
        XrefKind::Call => ("CALL", "call"),
        XrefKind::TailCall => ("TAIL", "call"),
        XrefKind::Jump => ("JMP", "branch"),
        XrefKind::Branch => ("BRANCH", "branch"),
        XrefKind::Table => ("TABLE", "branch"),
        XrefKind::Read => ("READ", "data"),
        XrefKind::Write => ("WRITE", "data"),
        XrefKind::ReadWrite => ("R/W", "data"),
        XrefKind::Address => ("ADDR", "data"),
        XrefKind::Pointer => ("DATA PTR", "ptr"),
        _ => ("XREF", "data"),
    }
}

fn to_xref_row(line: &XrefLine, direction: &'static str) -> XrefRowData {
    let (jump_va, site) = if direction == "IN" {
        (
            line.from.0,
            line.from_name
                .clone()
                .unwrap_or_else(|| format!("0x{:x}", line.from.0)),
        )
    } else {
        (
            line.to.0,
            line.to_name
                .clone()
                .unwrap_or_else(|| format!("0x{:x}", line.to.0)),
        )
    };
    let (kind_label, kind_tier) = xref_kind_display(line.kind);
    XrefRowData {
        direction,
        jump_va_hex: format!("0x{jump_va:x}"),
        site,
        kind_label: kind_label.to_string(),
        kind_tier,
        via: line.via.clone(),
        certain: line.certain,
    }
}

fn bucket_tier(status: Status, bucket: Bucket) -> &'static str {
    if status == Status::User {
        return "user";
    }
    match bucket {
        Bucket::Certain => "certain",
        Bucket::Strong => "strong",
        Bucket::Weak => "weak",
        Bucket::Guess => "guess",
    }
}

fn bucket_badge_label(status: Status, bucket: Bucket, conf: f32) -> String {
    if status == Status::User {
        return "USER · 1.00".into();
    }
    if status == Status::Rejected {
        return "REJECTED".into();
    }
    let tag = match bucket {
        Bucket::Certain => "CERTAIN",
        Bucket::Strong => "STRONG",
        Bucket::Weak => "WEAK",
        Bucket::Guess => "GUESS",
    };
    format!("{tag} · {conf:.2}")
}

fn status_label(status: Status) -> &'static str {
    match status {
        Status::Declared => "Declared",
        Status::Inferred => "Inferred",
        Status::Observed => "Observed",
        Status::User => "User",
        Status::Rejected => "Rejected",
    }
}

fn convert_slot_view(sv: &SlotFactsView) -> FactSlotRowData {
    let primary = sv.winner.as_ref().or_else(|| sv.facts.first());
    let (claim, pass, status, conf_text, conf_tier, evidence_lines) = match primary {
        Some(f) => {
            let ev = if f.evidence.is_empty() {
                "No additional evidence recorded".into()
            } else {
                f.evidence
                    .iter()
                    .map(|e| format!("• {e}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            (
                f.claim.clone(),
                f.pass.clone(),
                status_label(f.status).to_string(),
                bucket_badge_label(f.status, f.bucket, f.confidence),
                bucket_tier(f.status, f.bucket),
                ev,
            )
        }
        None => (
            sv.slot_kind.clone(),
            "—".into(),
            "Unknown".into(),
            "—".into(),
            "guess",
            String::new(),
        ),
    };
    FactSlotRowData {
        slot_kind: sv.slot_kind.clone(),
        verdict: sv.verdict.clone(),
        claim,
        pass,
        status,
        confidence_text: conf_text,
        confidence_tier: conf_tier,
        evidence_lines,
        competing_count: sv.facts.len() as i32,
    }
}

fn build_stack_frame_info(report: Option<&IrStackReport>) -> StackFrameInfo {
    let Some(st) = report else {
        return StackFrameInfo {
            summary_text: "No stack frame analyzed".into(),
            cfa_status: "—".into(),
            balanced: true,
            slots: Vec::new(),
        };
    };
    let cfa_status = match st.cfa_status {
        CfaStatus::Verified => "CFA verified",
        CfaStatus::Mismatch => "CFA mismatch",
        CfaStatus::Unavailable => "No unwind CFA",
    }
    .to_string();
    let fp_tag = if st.uses_fp { "FP frame" } else { "SP frame" };
    let bal_tag = if st.balanced {
        "balanced"
    } else {
        "imbalanced"
    };
    let summary_text = format!("Frame 0x{:x} B · {fp_tag} · {bal_tag}", st.frame_size);

    let slots = st
        .slots
        .iter()
        .map(|s| {
            let role = match s.role {
                StackSlotKind::ReturnAddr => "ret_addr",
                StackSlotKind::SavedReg => "saved_reg",
                StackSlotKind::IncomingArg => "arg_in",
                StackSlotKind::OutgoingArg => "arg_out",
                StackSlotKind::ShadowSpace => "shadow",
                StackSlotKind::Local => "local",
            };
            let label = if let Some(ref reg) = s.saved_reg {
                format!("saved_{reg}")
            } else if let Some(ref prom) = s.promoted_to {
                prom.clone()
            } else if s.role == StackSlotKind::ReturnAddr {
                "ret_addr".into()
            } else {
                format!("{role}_{:x}", s.offset.unsigned_abs())
            };
            let base = if st.uses_fp { "fp" } else { "sp" };
            let offset_hex = if s.offset >= 0 {
                format!("{base}+0x{:x}", s.offset)
            } else {
                format!("{base}-0x{:x}", s.offset.unsigned_abs())
            };
            StackSlotRowData {
                label,
                offset_hex,
                size_text: format!("{} B", s.size),
                role: role.to_string(),
                promoted_to: s.promoted_to.clone().unwrap_or_default(),
                is_promoted: s.promoted_to.is_some(),
                escaped: s.escaped,
                overlapping: s.overlapping,
                access_summary: format!("{}r / {}w", s.read_count, s.write_count),
                first_va_hex: s
                    .first_va
                    .map_or_else(String::new, |v| format!("0x{:x}", v.0)),
            }
        })
        .collect();

    StackFrameInfo {
        summary_text,
        cfa_status,
        balanced: st.balanced,
        slots,
    }
}

fn section_and_location(sess: &Session, va: u64) -> (String, String) {
    let bin = sess.binary();
    let perms_str = |r: bool, w: bool, x: bool| {
        format!(
            "{}{}{}",
            if r { 'R' } else { '-' },
            if w { 'W' } else { '-' },
            if x { 'X' } else { '-' }
        )
    };
    for sec in &bin.sections {
        if let Some(sva) = sec.va
            && va >= sva.0
            && va < sva.0.saturating_add(sec.size)
        {
            let off = va - sva.0;
            let p = perms_str(sec.perms.read, sec.perms.write, sec.perms.execute);
            let name = if sec.name.is_empty() {
                "<unnamed>"
            } else {
                sec.name.as_str()
            };
            return (
                format!("{name} ({p})"),
                format!("0x{va:x} ({name} +0x{off:x})"),
            );
        }
    }
    for (idx, seg) in bin.segments.iter().enumerate() {
        if seg.contains(Va(va)) {
            let off = va - seg.va.0;
            let p = perms_str(seg.perms.read, seg.perms.write, seg.perms.execute);
            return (
                format!("seg{idx} ({p})"),
                format!("0x{va:x} (seg{idx} +0x{off:x})"),
            );
        }
    }
    ("unmapped".into(), format!("0x{va:x} (unmapped)"))
}

fn summarize_reads_writes(sess: &Session, va: u64) -> (String, String) {
    let Some(arch) = sess.arch() else {
        return ("—".into(), "—".into());
    };
    let Some(off) = sess.va_to_file_offset(Va(va)) else {
        return ("—".into(), "—".into());
    };
    let Ok(idx) = usize::try_from(off.0) else {
        return ("—".into(), "—".into());
    };
    let Some(slice) = sess.bytes().get(idx..) else {
        return ("—".into(), "—".into());
    };
    let Ok(insn) = arch.decode(slice, Va(va), fg_service::ir::Mode::Native) else {
        return ("—".into(), "—".into());
    };
    let eff = arch.effect(&insn);
    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();

    match eff {
        fg_service::ir::Effect::Move { dst, src } => {
            writes.insert(format!("r{}", dst.reg.0));
            collect_value_reads(&src, &mut reads);
        }
        fg_service::ir::Effect::Store { addr, bytes, src } => {
            if let Some(base) = addr.base {
                writes.insert(format!("mem{}[r{}]", bytes * 8, base.0));
                reads.insert(format!("r{}", base.0));
            } else {
                writes.insert(format!("mem{}[0x{:x}]", bytes * 8, addr.disp));
            }
            collect_value_reads(&src, &mut reads);
        }
        fg_service::ir::Effect::Binary { dst, a, b, .. } => {
            writes.insert(format!("r{}", dst.reg.0));
            collect_value_reads(&a, &mut reads);
            collect_value_reads(&b, &mut reads);
        }
        fg_service::ir::Effect::Compare { a, b } => {
            writes.insert("flags".into());
            collect_value_reads(&a, &mut reads);
            collect_value_reads(&b, &mut reads);
        }
        _ => {}
    }

    let r_str = if reads.is_empty() {
        "—".into()
    } else {
        reads.into_iter().collect::<Vec<_>>().join(", ")
    };
    let w_str = if writes.is_empty() {
        "—".into()
    } else {
        writes.into_iter().collect::<Vec<_>>().join(", ")
    };
    (r_str, w_str)
}

fn collect_value_reads(v: &fg_service::ir::Value, out: &mut BTreeSet<String>) {
    match v {
        fg_service::ir::Value::Reg { part, .. } => {
            out.insert(format!("r{}", part.reg.0));
        }
        fg_service::ir::Value::Load { addr, bytes, .. } => {
            if let Some(base) = addr.base {
                out.insert(format!("mem{}[r{}]", bytes * 8, base.0));
                out.insert(format!("r{}", base.0));
            } else {
                out.insert(format!("mem{}[0x{:x}]", bytes * 8, addr.disp));
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn build_cursor_inspection(
    sess: &Session,
    func_ranges: &[(u64, u64, String)],
    va: u64,
    function_entry: u64,
    insn_len: u64,
    xref_scope_cursor: bool,
    cached_ir: Option<&CachedIr>,
    inspect_gen: u64,
) -> CursorInspectInfo {
    let sel_len = insn_len.max(1);
    let hex_window_start = (va & !0xf).saturating_sub(16 * 16);
    let hex_rows = build_hex_rows(sess, hex_window_start);
    let hex_selection = HexSelection {
        start: va,
        len: sel_len,
    };

    let xref_in_target = if xref_scope_cursor || function_entry == 0 {
        va
    } else {
        function_entry
    };
    let xrefs_in = sess
        .xrefs(&XrefTarget::Address(Va(xref_in_target)))
        .map(|list| list.refs.iter().map(|r| to_xref_row(r, "IN")).collect())
        .unwrap_or_default();
    let xrefs_out = if !xref_scope_cursor && function_entry != 0 {
        sess.xrefs_from_function(Va(function_entry))
            .map(|refs| refs.iter().map(|r| to_xref_row(r, "OUT")).collect())
            .unwrap_or_default()
    } else {
        sess.xrefs_from(Va(va))
            .map(|refs| refs.iter().map(|r| to_xref_row(r, "OUT")).collect())
            .unwrap_or_default()
    };
    let xref_target_label = if !xref_scope_cursor && function_entry != 0 {
        format!("fn 0x{function_entry:x}")
    } else {
        format!("at 0x{va:x}")
    };

    let mut slot_views = sess.facts_at(Va(va)).unwrap_or_default();
    if function_entry != 0 && function_entry != va {
        let fn_slots = sess.facts_at(Va(function_entry)).unwrap_or_default();
        for sv in fn_slots {
            if !slot_views
                .iter()
                .any(|existing| existing.slot_kind == sv.slot_kind)
            {
                slot_views.push(sv);
            }
        }
    }
    let fact_slots: Vec<FactSlotRowData> = slot_views.iter().map(convert_slot_view).collect();
    let winning_slot_row = fact_slots
        .iter()
        .find(|s| s.slot_kind == "IsFunction")
        .or_else(|| fact_slots.iter().find(|s| s.slot_kind == "Name"))
        .or_else(|| fact_slots.first());
    let winning_fact = match winning_slot_row {
        Some(row) => WinningFactInfo {
            slot: row.slot_kind.clone(),
            claim: row.claim.clone(),
            pass: row.pass.clone(),
            status: row.status.clone(),
            conf_text: row.confidence_text.clone(),
            conf_tier: row.confidence_tier,
            evidence: row.evidence_lines.clone(),
            can_reject: function_entry != 0,
        },
        None => WinningFactInfo {
            slot: "No facts".into(),
            claim: format!("0x{va:x}"),
            pass: "—".into(),
            status: "Unknown".into(),
            conf_text: "—".into(),
            conf_tier: "guess",
            evidence: "Select a recovered function or instruction to inspect FactStore provenance."
                .into(),
            can_reject: function_entry != 0,
        },
    };

    let (section_text, cursor_location_label) = section_and_location(sess, va);
    let file_offset_text = match sess.va_to_file_offset(Va(va)) {
        Some(off) => format!("0x{:08x} ({sel_len} B)", off.0),
        None => "unmapped".into(),
    };

    let (block_text, sp_delta_text, mir_ops_text) = match cached_ir {
        Some(ir) => {
            let blk = ir
                .block_spans
                .iter()
                .find(|b| va >= b.start && va <= b.end)
                .or_else(|| ir.block_spans.iter().find(|b| b.start == va));
            let b_txt = blk.map_or_else(
                || "—".into(),
                |b| format!("{} (0x{:x}..0x{:x})", b.name, b.start, b.end),
            );
            let sp_txt = blk.map_or_else(
                || "—".into(),
                |b| {
                    if ir.uses_fp {
                        format!("{} (fp frame)", b.entry_sp)
                    } else {
                        b.entry_sp.clone()
                    }
                },
            );
            let mut ops = Vec::new();
            for row in &ir.rows {
                if row.row_kind == "inst" && row.origin_vas.contains(&va) {
                    let head = row
                        .code_text
                        .split_whitespace()
                        .next()
                        .unwrap_or(&row.code_text);
                    ops.push(head.to_string());
                    if ops.len() >= 6 {
                        break;
                    }
                }
            }
            let m_txt = if ops.is_empty() {
                "—".into()
            } else {
                ops.join(", ")
            };
            (b_txt, sp_txt, m_txt)
        }
        None => ("—".into(), "—".into(), "—".into()),
    };

    let (reads_text, writes_text) = summarize_reads_writes(sess, va);
    let current_name = func_ranges
        .iter()
        .find(|(e, _, _)| *e == va || (*e == function_entry && va == function_entry))
        .map(|(_, _, n)| n.clone())
        .or_else(|| {
            sess.binary()
                .symbols
                .iter()
                .find(|s| s.defined && s.va.0 == va)
                .map(|s| s.display_name().to_string())
        })
        .unwrap_or_else(|| format!("sub_{va:x}"));
    let current_comment = sess.comment_at(Va(va)).unwrap_or_default();

    CursorInspectInfo {
        inspect_gen,
        hex_rows,
        hex_window_start,
        hex_selection,
        xrefs_in,
        xrefs_out,
        xref_target_label,
        fact_slots,
        winning_fact,
        provenance: ProvenanceInfo {
            va_hex: format!("0x{va:x}"),
            cursor_location_label,
            section_text,
            file_offset_text,
            block_text,
            sp_delta_text,
            mir_ops_text,
            reads_text,
            writes_text,
            current_name,
            current_comment,
        },
    }
}

fn lift_or_cached(
    sess: &Session,
    cache: &mut IrLruCache,
    entry: u64,
    ir_cfg: GuiIrConfig,
) -> CachedIr {
    let key = IrCacheKey {
        entry,
        tier: ir_cfg.tier,
        ssa: ir_cfg.ssa,
        fold: ir_cfg.fold,
    };
    if let Some(hit) = cache.get(key) {
        return hit;
    }
    let opts = IrOptions {
        tier: ir_cfg.tier,
        ssa: Some(ir_cfg.ssa),
        fold_expressions: ir_cfg.fold,
        // Always include origins internally so synced cursor highlighting is exact.
        show_origins: true,
        include_stack: true,
        ..IrOptions::default()
    };
    let result = match sess.ir(&IrTarget::Address(Va(entry)), &opts) {
        Ok(rep) => {
            if let Some(func_rep) = rep.functions.into_iter().next() {
                let rows = parse_ir_rows(&func_rep);
                let total = func_rep.lift_stats.insns_lifted.max(1);
                let exact = total.saturating_sub(func_rep.lift_stats.intrinsics);
                let exact_pct = (exact as f64 / total as f64) * 100.0;
                let slots_info = func_rep
                    .mir_stats
                    .map(|m| format!("{} slots · ", m.slots_promoted))
                    .unwrap_or_default();
                let stats_badge = format!("{slots_info}{exact_pct:.1}% exact");
                let conv_badge = func_rep.calling_conv.map(|c| c.name).unwrap_or_default();
                let stack = build_stack_frame_info(func_rep.stack.as_ref());
                let uses_fp = func_rep.stack.as_ref().is_some_and(|s| s.uses_fp);

                let mut block_spans = Vec::new();
                for blk in &func_rep.ir.blocks {
                    let start = blk.entry_va.map_or(0, |v| v.0);
                    let mut end = start;
                    for &vid in &blk.insts {
                        if let Some(orig) = func_rep.ir.arena.origin(vid) {
                            for &ova in func_rep.ir.arena.va_slice(&orig.insns) {
                                end = end.max(ova.0);
                            }
                        }
                    }
                    let entry_sp = func_rep
                        .stack
                        .as_ref()
                        .and_then(|s| s.block_sp.iter().find(|b| b.block == blk.id))
                        .map(|b| b.entry_sp.clone())
                        .unwrap_or_else(|| "—".into());
                    if start != 0 {
                        block_spans.push(BlockSpanInfo {
                            name: format!("bb{}", blk.id.0),
                            start,
                            end,
                            entry_sp,
                        });
                    }
                }

                CachedIr {
                    rows,
                    stats_badge,
                    conv_badge,
                    stack,
                    uses_fp,
                    block_spans,
                }
            } else {
                CachedIr {
                    rows: Vec::new(),
                    stats_badge: "No IR emitted".into(),
                    conv_badge: String::new(),
                    stack: StackFrameInfo::default(),
                    uses_fp: false,
                    block_spans: Vec::new(),
                }
            }
        }
        Err(e) => CachedIr {
            rows: Vec::new(),
            stats_badge: format!("IR error: {e}"),
            conv_badge: String::new(),
            stack: StackFrameInfo::default(),
            uses_fp: false,
            block_spans: Vec::new(),
        },
    };
    cache.insert(key, result.clone());
    result
}

#[allow(clippy::too_many_arguments)]
fn load_function(
    sess: &Session,
    cache: &mut IrLruCache,
    func_ranges: &[(u64, u64, String)],
    entry: u64,
    name: &str,
    cursor_va: u64,
    syntax: Syntax,
    ir_cfg: GuiIrConfig,
    xref_scope_cursor: bool,
    generation: u64,
    inspect_gen: u64,
) -> FunctionLoadedInfo {
    let disasm_rows = disassemble_for_view(sess, entry, cursor_va, syntax);
    let ir = lift_or_cached(sess, cache, entry, ir_cfg);
    let insn_len = disasm_byte_len_at(&disasm_rows, cursor_va);
    let inspect = build_cursor_inspection(
        sess,
        func_ranges,
        cursor_va,
        entry,
        insn_len,
        xref_scope_cursor,
        Some(&ir),
        inspect_gen,
    );
    FunctionLoadedInfo {
        generation,
        function_entry: entry,
        function_name: name.to_string(),
        cursor_va,
        disasm_rows,
        ir_rows: ir.rows,
        ir_stats_badge: ir.stats_badge,
        conv_badge: ir.conv_badge,
        stack: ir.stack,
        inspect,
    }
}

// ============================================================================
// Dedicated Cancellable CFG Graph Worker
// ============================================================================

const MAX_GRAPH_MIR_CACHE: usize = 8;

/// Requested layout strategy from the GUI for CFG rendering.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GraphModeRequest {
    Auto,
    Neighborhood { center: u64, max_hops: usize },
    Fast,
    Full,
}

/// Content rendered inside CFG basic block cards.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GraphContentMode {
    Asm,
    Mir,
}

/// Commands accepted by the dedicated cancellable CFG graph worker.
#[derive(Debug)]
pub enum GraphCmd {
    BuildGraph {
        entry: u64,
        cursor_va: u64,
        mode: GraphModeRequest,
        content: GraphContentMode,
        syntax: Syntax,
        ir_fold: bool,
        show_origins: bool,
        generation: u64,
        cancel: Arc<AtomicBool>,
    },
}

/// Events emitted by the dedicated CFG graph worker.
#[derive(Debug)]
pub enum GraphEvent {
    Ready {
        generation: u64,
        snapshot: Box<GraphSnapshot>,
    },
    Cancelled {
        generation: u64,
    },
    Error {
        generation: u64,
        message: String,
    },
}

/// Dedicated background worker for CFG Sugiyama layout with cooperative
/// `AtomicBool` cancellation so heavy full-graph layouts never block
/// `AnalysisWorker`.
pub struct GraphWorker {
    tx: Sender<GraphCmd>,
    generation: Arc<AtomicU64>,
    active_cancel: Arc<Mutex<Arc<AtomicBool>>>,
}

impl GraphWorker {
    /// Spawns the dedicated graph layout thread sharing `shared` session state.
    pub fn spawn<F>(shared: SharedSessionHandle, on_event: F) -> Self
    where
        F: Fn(GraphEvent) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<GraphCmd>();
        let generation = Arc::new(AtomicU64::new(0));
        let active_cancel = Arc::new(Mutex::new(Arc::new(AtomicBool::new(false))));
        let gen_ref = Arc::clone(&generation);

        let _ = thread::Builder::new()
            .name("fulg-graph".into())
            .spawn(move || {
                let mut cached_rev: u64 = 0;
                let mut mir_cache: VecDeque<((u64, bool), Vec<IrRowData>)> =
                    VecDeque::with_capacity(MAX_GRAPH_MIR_CACHE);

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        GraphCmd::BuildGraph {
                            entry,
                            cursor_va,
                            mode,
                            content,
                            syntax,
                            ir_fold,
                            show_origins,
                            generation,
                            cancel,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation
                                || cancel.load(Ordering::Relaxed)
                            {
                                on_event(GraphEvent::Cancelled { generation });
                                continue;
                            }
                            let (maybe_sess, rev) = shared.get();
                            let Some(sess) = maybe_sess else {
                                continue;
                            };
                            if rev != cached_rev {
                                mir_cache.clear();
                                cached_rev = rev;
                            }

                            match build_graph_snapshot(
                                &sess,
                                &mut mir_cache,
                                entry,
                                cursor_va,
                                mode,
                                content,
                                syntax,
                                ir_fold,
                                show_origins,
                                &cancel,
                            ) {
                                Ok(snapshot) => {
                                    if gen_ref.load(Ordering::Acquire) != generation
                                        || cancel.load(Ordering::Relaxed)
                                    {
                                        on_event(GraphEvent::Cancelled { generation });
                                    } else {
                                        on_event(GraphEvent::Ready {
                                            generation,
                                            snapshot: Box::new(snapshot),
                                        });
                                    }
                                }
                                Err(GraphError::Cancelled) => {
                                    on_event(GraphEvent::Cancelled { generation });
                                }
                                Err(e) => {
                                    on_event(GraphEvent::Error {
                                        generation,
                                        message: format!("CFG layout failed: {e}"),
                                    });
                                }
                            }
                        }
                    }
                }
            });

        Self {
            tx,
            generation,
            active_cancel,
        }
    }

    /// Returns the latest graph request generation ID.
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Cancels any in-flight layout immediately and advances the generation.
    pub fn cancel_active(&self) -> u64 {
        if let Ok(guard) = self.active_cancel.lock() {
            guard.store(true, Ordering::Relaxed);
        }
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Cancels any in-flight layout and queues a fresh graph layout request.
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &self,
        entry: u64,
        cursor_va: u64,
        mode: GraphModeRequest,
        content: GraphContentMode,
        syntax: Syntax,
        ir_fold: bool,
        show_origins: bool,
    ) -> u64 {
        let cancel = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = self.active_cancel.lock() {
            guard.store(true, Ordering::Relaxed);
            *guard = Arc::clone(&cancel);
        }
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.tx.send(GraphCmd::BuildGraph {
            entry,
            cursor_va,
            mode,
            content,
            syntax,
            ir_fold,
            show_origins,
            generation,
            cancel,
        });
        generation
    }
}

fn default_graph_metrics() -> GraphMetrics {
    GraphMetrics {
        char_width: 7.0,
        line_height: 18.0,
        header_height: 28.0,
        pad_x: 10.0,
        pad_y: 6.0,
        node_gap_x: 44.0,
        layer_gap_y: 48.0,
        min_node_width: 260.0,
        max_node_width: 520.0,
    }
}

fn flow_target_hex(flow: Option<Flow>) -> String {
    match flow {
        Some(Flow::Call { target } | Flow::Jump { target } | Flow::Branch { target }) => {
            format!("0x{:x}", target.0)
        }
        _ => String::new(),
    }
}

fn mir_cached_rows(
    sess: &Session,
    cache: &mut VecDeque<((u64, bool), Vec<IrRowData>)>,
    entry: u64,
    ir_fold: bool,
) -> Option<Vec<IrRowData>> {
    let key = (entry, ir_fold);
    if let Some(pos) = cache.iter().position(|(k, _)| *k == key)
        && let Some(item) = cache.remove(pos)
    {
        let rows = item.1.clone();
        cache.push_front(item);
        return Some(rows);
    }
    let opts = IrOptions {
        tier: Tier::Mir,
        ssa: Some(true),
        fold_expressions: ir_fold,
        show_origins: true,
        explain: false,
        include_stack: false,
        ..IrOptions::default()
    };
    let report = sess.ir(&IrTarget::Address(Va(entry)), &opts).ok()?;
    let fn_rep = report.functions.first()?;
    let rows = parse_ir_rows(fn_rep);
    if cache.len() >= MAX_GRAPH_MIR_CACHE {
        cache.pop_back();
    }
    cache.push_front((key, rows.clone()));
    Some(rows)
}

fn measure_mir_block_size(lines: &[IrRowData], show_origins: bool, m: &GraphMetrics) -> (f32, f32) {
    let max_chars = lines
        .iter()
        .map(|r| {
            let extra = if show_origins && !r.origin_badge.is_empty() {
                r.origin_badge.len() + 2
            } else {
                0
            };
            r.code_text.len() + extra
        })
        .max()
        .unwrap_or(24);
    let w =
        (max_chars as f32 * m.char_width + m.pad_x * 2.0).clamp(m.min_node_width, m.max_node_width);
    let h = m.header_height + m.pad_y * 2.0 + (lines.len().max(1) as f32) * m.line_height;
    (w, h)
}

#[allow(clippy::too_many_arguments)]
fn build_graph_snapshot(
    sess: &Session,
    mir_cache: &mut VecDeque<((u64, bool), Vec<IrRowData>)>,
    entry: u64,
    cursor_va: u64,
    mode: GraphModeRequest,
    content: GraphContentMode,
    syntax: Syntax,
    ir_fold: bool,
    show_origins: bool,
    cancel: &AtomicBool,
) -> Result<GraphSnapshot, GraphError> {
    let t0 = Instant::now();
    let metrics = default_graph_metrics();
    let (layout_mode, req_hops, req_center) = match mode {
        GraphModeRequest::Auto => (LayoutMode::Auto, DEFAULT_NEIGHBORHOOD_HOPS, entry),
        GraphModeRequest::Neighborhood { center, max_hops } => {
            let hops = max_hops.clamp(1, 4);
            let c = if center != 0 { center } else { entry };
            (
                LayoutMode::Neighborhood {
                    center: Va(c),
                    max_hops: hops,
                },
                hops,
                c,
            )
        }
        GraphModeRequest::Fast => (LayoutMode::Fast, DEFAULT_NEIGHBORHOOD_HOPS, entry),
        GraphModeRequest::Full => (LayoutMode::Full, DEFAULT_NEIGHBORHOOD_HOPS, entry),
    };

    let mut effective_content = content;
    let mut fallback_note = String::new();
    let mut mir_by_block: BTreeMap<u64, Vec<IrRowData>> = BTreeMap::new();

    let fg: FunctionGraph = if content == GraphContentMode::Mir {
        if let Some(ir_rows) = mir_cached_rows(sess, mir_cache, entry, ir_fold) {
            if cancel.load(Ordering::Relaxed) {
                return Err(GraphError::Cancelled);
            }
            // First obtain block ranges via a lightweight no-decode pass only if needed,
            // or extract directly from a Fast-free skeleton. Calling `function_graph_with_block_sizes`
            // with `decode_asm = false` and `None` gives exact visible block ranges cleanly,
            // then we group MIR rows and lay out once with exact MIR card sizes.
            let probe = sess.function_graph_with_block_sizes(
                Va(entry),
                layout_mode,
                syntax,
                &metrics,
                cancel,
                None,
                false,
            )?;
            let mut ranges: Vec<(u64, u64)> =
                probe.blocks.iter().map(|b| (b.start.0, b.end.0)).collect();
            ranges.sort_by_key(|&(s, _)| s);
            mir_by_block = group_ir_rows_by_block(&ir_rows, &ranges);

            let mut custom_sizes: BTreeMap<Va, (f32, f32)> = BTreeMap::new();
            for &(start, _) in &ranges {
                let dims = mir_by_block
                    .get(&start)
                    .map(|rows| measure_mir_block_size(rows, show_origins, &metrics))
                    .unwrap_or((
                        metrics.min_node_width,
                        metrics.header_height + metrics.pad_y * 2.0 + metrics.line_height,
                    ));
                custom_sizes.insert(Va(start), dims);
            }
            sess.function_graph_with_block_sizes(
                Va(entry),
                layout_mode,
                syntax,
                &metrics,
                cancel,
                Some(&custom_sizes),
                false,
            )?
        } else {
            effective_content = GraphContentMode::Asm;
            fallback_note = "MIR unavailable for this function — showing Assembly".into();
            sess.function_graph(Va(entry), layout_mode, syntax, &metrics, cancel)?
        }
    } else {
        sess.function_graph(Va(entry), layout_mode, syntax, &metrics, cancel)?
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let palette = hub()
        .palette
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| fg_theme::default_theme().palette);

    let mut blocks = Vec::with_capacity(fg.blocks.len());
    for blk in &fg.blocks {
        let mut lines = Vec::new();
        let mut html_parts = Vec::new();

        if effective_content == GraphContentMode::Mir {
            if let Some(ir_lines) = mir_by_block.get(&blk.start.0)
                && !ir_lines.is_empty()
            {
                for row in ir_lines {
                    let va = row.primary_va.unwrap_or(blk.start.0);
                    let styled = render_graph_ir_line_styled(row, &palette, show_origins);
                    html_parts.push(styled.clone());
                    lines.push(GraphLineData {
                        va,
                        va_hex: format!("0x{va:x}"),
                        target_va_hex: String::new(),
                        styled_html: styled,
                        raw_tokens: Vec::new(),
                        flow: None,
                        plain_text: row.code_text.clone(),
                        comment: None,
                        ir_row: Some(row.clone()),
                    });
                }
            } else {
                let placeholder = format!(
                    "<i><font color=\"{}\">; (folded / empty MIR block)</font></i>",
                    palette.text_muted.to_hex_rgb()
                );
                html_parts.push(placeholder.clone());
                lines.push(GraphLineData {
                    va: blk.start.0,
                    va_hex: format!("0x{:x}", blk.start.0),
                    target_va_hex: String::new(),
                    styled_html: placeholder,
                    raw_tokens: Vec::new(),
                    flow: None,
                    plain_text: "; (folded / empty MIR block)".into(),
                    comment: None,
                    ir_row: None,
                });
            }
        } else {
            for line in &blk.lines {
                let raw_tokens: Vec<_> = line
                    .tokens
                    .iter()
                    .map(|t| (t.kind, t.text.clone()))
                    .collect();
                let styled = render_graph_asm_line_styled(
                    line.va.0,
                    &raw_tokens,
                    line.flow,
                    &line.text,
                    line.comment.as_deref(),
                    &palette,
                );
                html_parts.push(styled.clone());
                lines.push(GraphLineData {
                    va: line.va.0,
                    va_hex: format!("0x{:x}", line.va.0),
                    target_va_hex: flow_target_hex(line.flow),
                    styled_html: styled,
                    raw_tokens,
                    flow: line.flow,
                    plain_text: line.text.clone(),
                    comment: line.comment.clone(),
                    ir_row: None,
                });
            }
        }

        let label = format!("bb{}", blk.id);
        blocks.push(GraphBlockData {
            id: blk.id,
            label,
            start_va: blk.start.0,
            end_va: blk.end.0,
            start_hex: format!("0x{:x}", blk.start.0),
            x: blk.x,
            y: blk.y,
            width: blk.width,
            height: blk.height,
            is_entry: blk.is_entry,
            no_return_call: blk.no_return_call,
            bad_decode: blk.bad_decode,
            unresolved_indirect: blk.unresolved_indirect,
            hidden_preds: blk.hidden_preds,
            hidden_succs: blk.hidden_succs,
            lines,
            body_styled_html: html_parts.join("<br>"),
        });
    }

    let edges = fg
        .layout
        .edges
        .iter()
        .map(|e| GraphEdgeData {
            from: e.from,
            to: e.to,
            kind: e.kind,
            p0: (e.p0.x, e.p0.y),
            c1: (e.c1.x, e.c1.y),
            c2: (e.c2.x, e.c2.y),
            p3: (e.p3.x, e.p3.y),
        })
        .collect();

    let stubs = fg
        .layout
        .indirect_stubs
        .iter()
        .map(|s| {
            let label = if s.resolved {
                format!(
                    "switch table · {} resolved target{}",
                    s.target_count,
                    if s.target_count == 1 { "" } else { "s" }
                )
            } else {
                "indirect jump · unresolved target".into()
            };
            GraphStubData {
                from_hex: format!("0x{:x}", s.from_va.0),
                label,
                resolved: s.resolved,
                target_count: s.target_count,
                x: s.x,
                y: s.y,
                width: s.width,
                height: s.height,
                p0: (s.p0.x, s.p0.y),
                c1: (s.c1.x, s.c1.y),
                c2: (s.c2.x, s.c2.y),
                p3: (s.p3.x, s.p3.y),
            }
        })
        .collect();

    let mode_used = match fg.layout.mode_used {
        LayoutModeKind::Full => "full",
        LayoutModeKind::Fast => "fast",
        LayoutModeKind::Neighborhood => "neighborhood",
    }
    .to_string();

    let content_mode = match effective_content {
        GraphContentMode::Asm => "asm",
        GraphContentMode::Mir => "mir",
    }
    .to_string();

    let center_va = if req_center != 0 {
        req_center
    } else if cursor_va != 0 {
        cursor_va
    } else {
        entry
    };

    Ok(GraphSnapshot {
        function_entry: entry,
        function_name: fg.name.unwrap_or_else(|| format!("sub_{entry:x}")),
        content_mode,
        mode_used,
        total_blocks: fg.layout.total_blocks,
        shown_blocks: fg.layout.shown_blocks,
        is_large_function: fg.layout.is_large_function,
        neighborhood_hops: req_hops,
        neighborhood_center_hex: format!("0x{center_va:x}"),
        layout_elapsed_ms: elapsed_ms,
        bounds_width: fg.layout.bounds_width,
        bounds_height: fg.layout.bounds_height,
        fallback_note,
        blocks,
        edges,
        stubs,
    })
}

fn explain_open_failure(path: &std::path::Path, err: &dyn std::fmt::Display) -> String {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut head = [0u8; 8];
    let n = std::fs::File::open(path)
        .ok()
        .and_then(|mut f| std::io::Read::read(&mut f, &mut head).ok())
        .unwrap_or(0);
    if n >= 2 && &head[..2] == b"#!" {
        return format!(
            "Cannot open {name}: this file is a shell/interpreter script, not a compiled ELF or PE binary (open the underlying binary it invokes instead)."
        );
    }
    if n >= 4
        && matches!(
            &head[..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        )
    {
        return format!(
            "Cannot open {name}: Mach-O binaries are not supported yet (Fulgurite currently supports ELF and PE)."
        );
    }
    if n >= 4 && &head[..4] == b"PK\x03\x04" {
        return format!(
            "Cannot open {name}: this is a ZIP archive (to import a VS Code .vsix theme, open Themes -> Import .vsix)."
        );
    }
    if n >= 8 && &head[..8] == b"!<arch>\n" {
        return format!(
            "Cannot open {name}: static archive (.a) detected; extract an ELF/COFF object or open a linked ELF/PE binary."
        );
    }
    format!("Failed to open {name}: {err}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_snapshot_builds_asm_mir_and_honors_cancel() {
        let path = std::path::Path::new("/bin/true");
        if !path.exists() {
            return;
        }
        let sess = Session::open(path).expect("open /bin/true");
        let (rows, _, _, _, _) = build_function_rows(&sess).expect("recover functions");
        assert!(!rows.is_empty());
        let entry = rows[0].entry;
        let mut mir_cache = VecDeque::new();
        let cancel = AtomicBool::new(false);

        let asm_snap = build_graph_snapshot(
            &sess,
            &mut mir_cache,
            entry,
            entry,
            GraphModeRequest::Auto,
            GraphContentMode::Asm,
            Syntax::Intel,
            false,
            false,
            &cancel,
        )
        .expect("build asm graph");
        assert_eq!(asm_snap.content_mode, "asm");
        assert!(!asm_snap.blocks.is_empty());
        assert!(asm_snap.bounds_width > 0.0);
        assert!(asm_snap.bounds_height > 0.0);

        let mir_snap = build_graph_snapshot(
            &sess,
            &mut mir_cache,
            entry,
            entry,
            GraphModeRequest::Auto,
            GraphContentMode::Mir,
            Syntax::Intel,
            false,
            false,
            &cancel,
        )
        .expect("build mir graph");
        assert!(!mir_snap.blocks.is_empty());

        cancel.store(true, Ordering::Relaxed);
        let cancelled = build_graph_snapshot(
            &sess,
            &mut mir_cache,
            entry,
            entry,
            GraphModeRequest::Full,
            GraphContentMode::Asm,
            Syntax::Intel,
            false,
            false,
            &cancel,
        );
        assert!(matches!(cancelled, Err(GraphError::Cancelled)));
    }

    #[test]
    fn cursor_inspection_and_live_edit_roundtrip_on_system_binary() {
        let path = std::path::Path::new("/bin/true");
        if !path.exists() {
            return;
        }
        let sess = Session::open(path).expect("open /bin/true");
        let (rows, ranges, _, _, _) = build_function_rows(&sess).expect("recover functions");
        assert!(!rows.is_empty());
        let first = &rows[0];
        let mut ir_cache = IrLruCache::new();
        let loaded = load_function(
            &sess,
            &mut ir_cache,
            &ranges,
            first.entry,
            &first.display_name,
            first.entry,
            Syntax::Intel,
            GuiIrConfig::default(),
            false,
            1,
            1,
        );
        assert!(!loaded.inspect.hex_rows.is_empty());
        assert!(!loaded.inspect.fact_slots.is_empty());

        // Rename, comment, undo, redo, and save into a scratch project dir.
        sess.rename(Va(first.entry), "custom_entry_fn")
            .expect("rename");
        sess.set_comment(Va(first.entry), "entry check")
            .expect("comment");
        assert_eq!(
            sess.comment_at(Va(first.entry)).as_deref(),
            Some("entry check")
        );
        assert!(sess.can_undo());
        assert_eq!(sess.unsaved_edit_count(), 2);

        assert!(sess.undo().expect("undo comment"));
        assert!(sess.comment_at(Va(first.entry)).is_none());
        assert!(sess.can_redo());
        assert!(sess.redo().expect("redo comment"));
        assert_eq!(
            sess.comment_at(Va(first.entry)).as_deref(),
            Some("entry check")
        );

        let tmp_dir =
            std::env::temp_dir().join(format!("fulg-gui-step4-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        sess.save_project(Some(&tmp_dir)).expect("save project");
        assert_eq!(sess.unsaved_edit_count(), 0);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn explain_open_failure_detects_scripts_macho_zip_and_archives() {
        let dir = std::env::temp_dir().join(format!("fulg-gui-open-err-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        let sh = dir.join("7z");
        std::fs::write(&sh, b"#!/bin/sh\nexec /usr/lib/7zip/7z \"$@\"\n").expect("write script");
        let msg = explain_open_failure(&sh, &"unrecognized format");
        assert!(msg.contains("shell/interpreter script"), "got: {msg}");

        let macho = dir.join("macho_bin");
        std::fs::write(&macho, [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).expect("write macho");
        let msg = explain_open_failure(&macho, &"unrecognized format");
        assert!(msg.contains("Mach-O"), "got: {msg}");

        let zip = dir.join("theme.vsix");
        std::fs::write(&zip, b"PK\x03\x04\x14\x00\x00\x00").expect("write zip");
        let msg = explain_open_failure(&zip, &"unrecognized format");
        assert!(msg.contains("ZIP archive"), "got: {msg}");

        let ar = dir.join("libfoo.a");
        std::fs::write(&ar, b"!<arch>\n").expect("write ar");
        let msg = explain_open_failure(&ar, &"unrecognized format");
        assert!(msg.contains("static archive"), "got: {msg}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
