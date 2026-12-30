// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Background analysis worker (with bounded LRU IR cache) and explicit-action
//! Open VSX / diagnostics network worker.

use crate::diagnostics::DiagnosticReport;
use crate::highlight::{DisasmRowData, IrRowData, parse_ir_rows};
use crate::http::NativeHttpTransport;
use crate::hub::{FunctionRowData, format_bytes};
use fg_service::Session;
use fg_service::core::{Bitness, Va};
use fg_service::disasm::Options as DisasmOptions;
use fg_service::facts::{Bucket, Status};
use fg_service::ir::{IrOptions, IrTarget, Syntax, Tier};
use fg_service::loader::{Format, Mitigation, Verdict as MitVerdict};
use fg_theme::Theme;
use fg_theme::openvsx::{OpenVsxEntry, OpenVsxSearchParams, install_from_entry, search};
use fg_theme::store::default_themes_dir;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Instant;

const MAX_IR_CACHE: usize = 32;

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
}

/// Loaded disassembly + IR payload for one selected function or address window.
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
}

/// Commands accepted by the background analysis worker.
#[derive(Debug)]
pub enum WorkerCmd {
    OpenBinary {
        path: PathBuf,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        generation: u64,
    },
    SelectFunction {
        entry: u64,
        cursor_va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
        generation: u64,
    },
    NavigateVa {
        va: u64,
        syntax: Syntax,
        ir_cfg: GuiIrConfig,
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
        generation: u64,
    },
}

/// Events emitted by the background analysis worker.
#[derive(Debug)]
pub enum WorkerEvent {
    BinaryOpened(BinaryOpenedInfo),
    AnalysisReady(AnalysisReadyInfo),
    FunctionLoaded(FunctionLoadedInfo),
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

#[derive(Clone)]
struct CachedIr {
    rows: Vec<IrRowData>,
    stats_badge: String,
    conv_badge: String,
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
}

impl AnalysisWorker {
    /// Spawns the analysis worker thread, delivering events to `on_event`.
    pub fn spawn<F>(on_event: F) -> Self
    where
        F: Fn(WorkerEvent) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<WorkerCmd>();
        let generation = Arc::new(AtomicU64::new(0));
        let gen_ref = Arc::clone(&generation);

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
                                        binary_name,
                                        format_tag,
                                        arch_chip,
                                        file_size: ov.file_size,
                                        pie_level: mit_level(&ov.mitigations.pie),
                                        nx_level: mit_level(&ov.mitigations.nx),
                                        relro_label,
                                        relro_level: mit_level(&ov.mitigations.relro),
                                        canary_level: mit_level(&ov.mitigations.canary),
                                    }));

                                    // Best-effort load of cached project state if present.
                                    let _ = sess.load_project(None);

                                    match sess.functions() {
                                        Ok(funcs) => {
                                            let elapsed_ms = t0.elapsed().as_millis() as u64;
                                            let mut total_blocks = 0usize;
                                            let mut total_code_bytes = 0u64;
                                            let mut rows =
                                                Vec::with_capacity(funcs.functions.len());
                                            for f in &funcs.functions {
                                                total_blocks =
                                                    total_blocks.saturating_add(f.blocks);
                                                total_code_bytes =
                                                    total_code_bytes.saturating_add(f.code_bytes);
                                                let display_name =
                                                    f.name.clone().unwrap_or_else(|| {
                                                        format!("sub_{:x}", f.entry.0)
                                                    });
                                                let (conf_text, conf_tier) =
                                                    if f.status == Status::User {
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
                                                func_ranges.push((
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
                                            let report = DiagnosticReport::from_analysis(
                                                ov.format,
                                                ov.arch,
                                                ov.is_stripped,
                                                &funcs.functions,
                                                elapsed_ms,
                                            );
                                            let initial_entry =
                                                pick_initial_function(&rows, ov.entry.map(|v| v.0));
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
                                                },
                                            ));
                                            if let Some((entry, name)) = initial_entry {
                                                let loaded = load_function(
                                                    &sess,
                                                    &mut ir_cache,
                                                    entry,
                                                    &name,
                                                    entry,
                                                    syntax,
                                                    ir_cfg,
                                                    generation,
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
                                entry,
                                &name,
                                cursor_va,
                                syntax,
                                ir_cfg,
                                generation,
                            );
                            on_event(WorkerEvent::FunctionLoaded(loaded));
                        }
                        WorkerCmd::NavigateVa {
                            va,
                            syntax,
                            ir_cfg,
                            generation,
                        } => {
                            if gen_ref.load(Ordering::Acquire) != generation {
                                continue;
                            }
                            let Some(ref sess) = session else { continue };
                            if let Some((entry, name)) = find_owner_function(&func_ranges, va) {
                                let loaded = load_function(
                                    sess,
                                    &mut ir_cache,
                                    entry,
                                    &name,
                                    va,
                                    syntax,
                                    ir_cfg,
                                    generation,
                                );
                                on_event(WorkerEvent::FunctionLoaded(loaded));
                            } else {
                                let opts = DisasmOptions::with_syntax(syntax);
                                match sess.disasm_window(Va(va), 48, 256, opts) {
                                    Ok(win) => {
                                        let disasm_rows: Vec<DisasmRowData> = win
                                            .lines
                                            .iter()
                                            .map(DisasmRowData::from_line)
                                            .collect();
                                        on_event(WorkerEvent::FunctionLoaded(FunctionLoadedInfo {
                                            generation,
                                            function_entry: 0,
                                            function_name: format!("0x{va:x}"),
                                            cursor_va: va,
                                            disasm_rows,
                                            ir_rows: Vec::new(),
                                            ir_stats_badge: "No function at address".into(),
                                            conv_badge: String::new(),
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
                            });
                        }
                        WorkerCmd::LookupGoTo {
                            query,
                            syntax,
                            ir_cfg,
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
                            match resolve_goto_query(sess, &func_ranges, &query) {
                                Some(target_va) => {
                                    if let Some((entry, name)) =
                                        find_owner_function(&func_ranges, target_va)
                                    {
                                        let loaded = load_function(
                                            sess,
                                            &mut ir_cache,
                                            entry,
                                            &name,
                                            target_va,
                                            syntax,
                                            ir_cfg,
                                            generation,
                                        );
                                        on_event(WorkerEvent::FunctionLoaded(loaded));
                                    } else {
                                        let opts = DisasmOptions::with_syntax(syntax);
                                        match sess.disasm_window(Va(target_va), 48, 256, opts) {
                                            Ok(win) => {
                                                let disasm_rows = win
                                                    .lines
                                                    .iter()
                                                    .map(DisasmRowData::from_line)
                                                    .collect();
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
                    }
                }
            });

        Self { tx, generation }
    }

    /// Bumps and returns a new request generation ID.
    pub fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns the latest generation ID.
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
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
        Ok(ls) => ls.iter().map(DisasmRowData::from_line).collect(),
        Err(_) => Vec::new(),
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
                CachedIr {
                    rows,
                    stats_badge,
                    conv_badge,
                }
            } else {
                CachedIr {
                    rows: Vec::new(),
                    stats_badge: "No IR emitted".into(),
                    conv_badge: String::new(),
                }
            }
        }
        Err(e) => CachedIr {
            rows: Vec::new(),
            stats_badge: format!("IR error: {e}"),
            conv_badge: String::new(),
        },
    };
    cache.insert(key, result.clone());
    result
}

#[allow(clippy::too_many_arguments)]
fn load_function(
    sess: &Session,
    cache: &mut IrLruCache,
    entry: u64,
    name: &str,
    cursor_va: u64,
    syntax: Syntax,
    ir_cfg: GuiIrConfig,
    generation: u64,
) -> FunctionLoadedInfo {
    let disasm_rows = disassemble_for_view(sess, entry, cursor_va, syntax);
    let ir = lift_or_cached(sess, cache, entry, ir_cfg);
    FunctionLoadedInfo {
        generation,
        function_entry: entry,
        function_name: name.to_string(),
        cursor_va,
        disasm_rows,
        ir_rows: ir.rows,
        ir_stats_badge: ir.stats_badge,
        conv_badge: ir.conv_badge,
    }
}
