// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Background analysis worker (with bounded LRU IR cache, cursor inspection,
//! and live user edits) plus explicit-action Open VSX / diagnostics network worker.

use crate::diagnostics::DiagnosticReport;
use crate::highlight::{DisasmRowData, IrRowData, parse_ir_rows};
use crate::http::NativeHttpTransport;
use crate::hub::{
    FactSlotRowData, FunctionRowData, HexRowData, HexSelection, StackSlotRowData, XrefRowData,
    format_bytes,
};
use fg_service::Session;
use fg_service::core::{Bitness, FileOffset, Va};
use fg_service::disasm::Options as DisasmOptions;
use fg_service::edits::SlotFactsView;
use fg_service::facts::{Bucket, CfaStatus, StackSlotKind, Status};
use fg_service::ir::{IrOptions, IrStackReport, IrTarget, Syntax, Tier};
use fg_service::loader::{Format, Mitigation, Verdict as MitVerdict};
use fg_service::xrefs::{XrefKind, XrefLine, XrefTarget};
use fg_theme::Theme;
use fg_theme::openvsx::{OpenVsxEntry, OpenVsxSearchParams, install_from_entry, search};
use fg_theme::store::default_themes_dir;
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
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
    pub binary_name: String,
    pub format_tag: String,
    pub arch_chip: String,
    pub file_size: u64,
    pub pie_level: &'static str,
    pub nx_level: &'static str,
    pub relro_label: &'static str,
    pub relro_level: &'static str,
    pub canary_level: &'static str,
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
}

/// Events emitted by the background analysis worker.
#[derive(Debug)]
pub enum WorkerEvent {
    BinaryOpened(BinaryOpenedInfo),
    AnalysisReady(AnalysisReadyInfo),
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

/// Handle to the background analysis worker thread.
pub struct AnalysisWorker {
    tx: Sender<WorkerCmd>,
    generation: Arc<AtomicU64>,
    inspect_generation: Arc<AtomicU64>,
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
        let gen_ref = Arc::clone(&generation);
        let insp_ref = Arc::clone(&inspect_generation);

        let _ = thread::Builder::new()
            .name("fulg-analysis".into())
            .spawn(move || {
                let mut session: Option<Arc<Session>> = None;
                let mut func_ranges: Vec<(u64, u64, String)> = Vec::new();
                let mut ir_cache = IrLruCache::new();

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WorkerCmd::OpenBinary {
                            path,
                            syntax,
                            ir_cfg,
                            xref_scope_cursor,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            ir_cache.clear();
                            func_ranges.clear();
                            let t0 = Instant::now();
                            match Session::open(&path) {
                                Ok(sess) => {
                                    let sess = Arc::new(sess);
                                    let ov = sess.overview();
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
                                        binary_name: binary_name.clone(),
                                        format_tag,
                                        arch_chip: arch_chip.clone(),
                                        file_size: ov.file_size,
                                        pie_level: mit_level(&ov.mitigations.pie),
                                        nx_level: mit_level(&ov.mitigations.nx),
                                        relro_label,
                                        relro_level: mit_level(&ov.mitigations.relro),
                                        canary_level: mit_level(&ov.mitigations.canary),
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
                                            let report = DiagnosticReport::from_analysis(
                                                ov.format,
                                                ov.arch,
                                                ov.is_stripped,
                                                &raw,
                                                elapsed_ms,
                                            );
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
                                        }
                                        Err(e) => {
                                            session = Some(sess);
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
                                        message: format!("Failed to open binary: {e}"),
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
                                    ir_cache.clear();
                                    let (rows, ranges) = match build_function_rows(sess) {
                                        Ok((r, rg, _, _, _)) => (Some(r), rg),
                                        Err(_) => (None, func_ranges.clone()),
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
                                    ir_cache.clear();
                                    let (rows, ranges) = match build_function_rows(sess) {
                                        Ok((r, rg, _, _, _)) => (r, rg),
                                        Err(_) => (Vec::new(), Vec::new()),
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
                                    ir_cache.clear();
                                    let (rows, ranges) = match build_function_rows(sess) {
                                        Ok((r, rg, _, _, _)) => (Some(r), rg),
                                        Err(_) => (None, func_ranges.clone()),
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
                                    ir_cache.clear();
                                    let (rows, ranges) = match build_function_rows(sess) {
                                        Ok((r, rg, _, _, _)) => (Some(r), rg),
                                        Err(_) => (None, func_ranges.clone()),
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
                    }
                }
            });

        Self {
            tx,
            generation,
            inspect_generation,
        }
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
