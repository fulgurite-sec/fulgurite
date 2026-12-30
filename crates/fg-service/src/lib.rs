// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! The service layer.
//!
//! Every front end (the `fulg` CLI today; the GUI, Python bindings and the
//! `fulgurited` daemon later) talks to Fulgurite through this crate only. Lower
//! crates can change shape freely as long as this API stays stable, which is what
//! lets new milestones land without rewriting the front ends.
//!
//! Today a [`Session`] holds one loaded binary. Later milestones add the
//! incremental analysis database behind the same type.

pub mod disasm;
pub mod edits;
pub mod functions;
pub mod graph;
pub mod hex;
pub mod ir;
pub mod overview;
pub mod strings;
pub mod xrefs;

use fg_core::{FileOffset, Sha256, Va};
use fg_loader::{LoadError, LoadOptions, LoadedBinary};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Re-exported lower layers, so front ends depend on `fg-service` alone.
pub use fg_core as core;
/// Re-exported fact model.
pub use fg_facts as facts;
/// Re-exported loader types.
pub use fg_loader as loader;
/// Re-exported persistence layer (SQLite cache and JSONL user layer).
pub use fg_store as store;

/// Largest file a session will read into memory (4 GiB).
pub const MAX_FILE_SIZE: u64 = 4 << 30;

/// Mutable MVCC state behind [`Session`].
#[derive(Debug, Default)]
pub(crate) struct SessionState {
    pub(crate) analysis: Option<Result<Arc<(fg_facts::FactStore, fg_analysis::cfg::Cfg)>, String>>,
    pub(crate) xrefs: Option<Arc<fg_analysis::xrefs::Xrefs>>,
    pub(crate) user_layer: fg_store::UserLayer,
    pub(crate) undo_stack: Vec<edits::EditOp>,
    pub(crate) redo_stack: Vec<edits::EditOp>,
    pub(crate) unsaved_edits: usize,
    pub(crate) project_dir: Option<PathBuf>,
}

/// An open analysis session for one binary.
#[derive(Debug)]
pub struct Session {
    path: PathBuf,
    bytes: Arc<[u8]>,
    binary: LoadedBinary,
    sha256: OnceLock<Sha256>,
    state: RwLock<SessionState>,
}

impl Session {
    /// Reads and loads the file at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Session, ServiceError> {
        Session::open_with(path, &LoadOptions::default())
    }

    /// Reads and loads the file at `path` with custom loader options.
    pub fn open_with(
        path: impl AsRef<Path>,
        options: &LoadOptions,
    ) -> Result<Session, ServiceError> {
        let path = path.as_ref().to_path_buf();
        let io_err = |source| ServiceError::Io {
            path: path.clone(),
            source,
        };
        let len = std::fs::metadata(&path).map_err(io_err)?.len();
        if len > MAX_FILE_SIZE {
            return Err(ServiceError::TooLarge { path, size: len });
        }
        let bytes: Arc<[u8]> = std::fs::read(&path).map_err(io_err)?.into();
        Session::from_bytes(path, bytes, options)
    }

    /// Loads bytes that are already in memory. `path` is used for display only.
    pub fn from_bytes(
        path: impl Into<PathBuf>,
        bytes: Arc<[u8]>,
        options: &LoadOptions,
    ) -> Result<Session, ServiceError> {
        let path = path.into();
        let binary = fg_loader::load(&bytes, options).map_err(|source| ServiceError::Load {
            path: path.clone(),
            source,
        })?;
        Ok(Session {
            path,
            bytes,
            binary,
            sha256: OnceLock::new(),
            state: RwLock::new(SessionState::default()),
        })
    }

    pub(crate) fn state_read(&self) -> RwLockReadGuard<'_, SessionState> {
        self.state.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn state_write(&self) -> RwLockWriteGuard<'_, SessionState> {
        self.state.write().unwrap_or_else(|e| e.into_inner())
    }

    /// User-assigned names currently active in this session.
    pub(crate) fn user_names(&self) -> BTreeMap<Va, String> {
        let state = self.state_read();
        state
            .user_layer
            .names
            .iter()
            .filter_map(|(&va, rec)| match &rec.kind {
                fg_store::UserRecordKind::Rename { name } => Some((va, name.clone())),
                _ => None,
            })
            .collect()
    }

    /// Cached `(function_count, block_count)` if CFG analysis has already run.
    pub(crate) fn cached_cfg_counts(&self) -> (Option<usize>, Option<usize>) {
        let state = self.state_read();
        match state.analysis.as_ref() {
            Some(Ok(arc)) => {
                let funcs = arc.1.functions.len();
                let blocks = arc.1.functions.values().map(|f| f.blocks.len()).sum();
                (Some(funcs), Some(blocks))
            }
            _ => (None, None),
        }
    }

    /// Path the session was opened from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The raw file bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Everything the loader learned.
    pub fn binary(&self) -> &LoadedBinary {
        &self.binary
    }

    /// Content SHA-256 digest of the loaded binary bytes (computed lazily and cached).
    pub fn sha256(&self) -> Sha256 {
        *self.sha256.get_or_init(|| Sha256::digest(&self.bytes))
    }

    /// The decoder for this binary's architecture, if Fulgurite has one.
    pub fn arch(&self) -> Option<&'static dyn fg_ir::Arch> {
        disasm::arch_for(self.binary.arch)
    }

    /// Every function: declared ones and those CFG recovery finds, with
    /// their confidence and evidence.
    pub fn functions(&self) -> Result<functions::Functions, functions::FunctionsError> {
        functions::recover(self)
    }

    /// The references to `target` (or every reference): which instructions
    /// and data words refer to it, and how.
    pub fn xrefs(&self, target: &xrefs::XrefTarget) -> Result<xrefs::XrefList, xrefs::XrefsError> {
        xrefs::list(self, target)
    }

    /// Outgoing references made by the instruction or data word at `va`.
    pub fn xrefs_from(&self, va: Va) -> Result<Vec<xrefs::XrefLine>, xrefs::XrefsError> {
        xrefs::list_from(self, va)
    }

    /// Outgoing references made by every basic block of the recovered function at `entry`.
    pub fn xrefs_from_function(
        &self,
        entry: Va,
    ) -> Result<Vec<xrefs::XrefLine>, xrefs::XrefsError> {
        xrefs::list_from_function(self, entry)
    }

    /// A disassembly listing of `target`.
    pub fn disassemble(
        &self,
        target: &disasm::Target,
        options: disasm::Options,
    ) -> Result<Vec<disasm::Line>, disasm::DisasmError> {
        disasm::disassemble(self, target, options)
    }

    /// The listing of `target`, one line at a time (see [`disasm::for_each_line`]).
    pub fn disassemble_each(
        &self,
        target: &disasm::Target,
        options: disasm::Options,
        sink: &mut dyn FnMut(disasm::Line) -> std::ops::ControlFlow<()>,
    ) -> Result<(), disasm::DisasmError> {
        disasm::for_each_line(self, target, options, sink)
    }

    /// Disassembles only the recovered CFG blocks of the function at `entry`.
    pub fn disassemble_function(
        &self,
        entry: Va,
        options: disasm::Options,
    ) -> Result<Vec<disasm::Line>, disasm::DisasmError> {
        disasm::disassemble_function(self, entry, options)
    }

    /// Virtualized disassembly window around `anchor` (`O(window)` time and RAM).
    pub fn disasm_window(
        &self,
        anchor: Va,
        before_lines: usize,
        after_lines: usize,
        options: disasm::Options,
    ) -> Result<disasm::DisasmWindow, disasm::DisasmError> {
        disasm::window(self, anchor, before_lines, after_lines, options)
    }

    /// Virtualized hex slice starting at `start`.
    pub fn hex_slice(&self, start: Va, row_count: usize, bytes_per_row: usize) -> hex::HexSlice {
        hex::hex_slice(self, start, row_count, bytes_per_row)
    }

    /// Translates a virtual address to its file offset using loader-truth segments.
    pub fn va_to_file_offset(&self, va: Va) -> Option<FileOffset> {
        hex::va_to_file_offset(self, va)
    }

    /// Translates a file offset to the virtual address of the first mapped segment containing it.
    pub fn file_offset_to_va(&self, off: FileOffset) -> Option<Va> {
        hex::file_offset_to_va(self, off)
    }

    /// Extracts ASCII and UTF-16 strings with incoming cross-reference counts.
    pub fn strings(&self, opts: &strings::StringScanOptions) -> Vec<strings::StringEntry> {
        strings::list(self, opts)
    }

    /// Builds a laid-out CFG graph for the recovered function at `entry`.
    pub fn function_graph(
        &self,
        entry: Va,
        mode: graph::LayoutMode,
        syntax: fg_ir::Syntax,
        metrics: &graph::GraphMetrics,
        cancel: &AtomicBool,
    ) -> Result<graph::FunctionGraph, graph::GraphError> {
        graph::build(self, entry, mode, syntax, metrics, cancel)
    }

    /// Builds a laid-out CFG graph with optional per-block `(width, height)`
    /// overrides and optional assembly decoding (used by MIR graph mode).
    #[allow(clippy::too_many_arguments)]
    pub fn function_graph_with_block_sizes(
        &self,
        entry: Va,
        mode: graph::LayoutMode,
        syntax: fg_ir::Syntax,
        metrics: &graph::GraphMetrics,
        cancel: &AtomicBool,
        custom_sizes: Option<&std::collections::BTreeMap<Va, (f32, f32)>>,
        decode_asm: bool,
    ) -> Result<graph::FunctionGraph, graph::GraphError> {
        graph::build_with_block_sizes(
            self,
            entry,
            mode,
            syntax,
            metrics,
            cancel,
            custom_sizes,
            decode_asm,
        )
    }

    /// Binary overview: format headers with spans, segments/sections, checksec,
    /// and loader anomalies.
    pub fn overview(&self) -> overview::OverviewReport {
        overview::build(self)
    }

    /// All fact slots touching `va` with their resolutions and evidence.
    pub fn facts_at(&self, va: Va) -> Result<Vec<edits::SlotFactsView>, functions::FunctionsError> {
        edits::facts_at(self, va)
    }

    /// Assigns a human name to `va`, updating the fact store and undo history.
    pub fn rename(&self, va: Va, name: impl Into<String>) -> Result<(), edits::EditError> {
        edits::rename(self, va, name.into())
    }

    /// Sets (or clears when empty) a human comment at `va`.
    pub fn set_comment(&self, va: Va, text: impl Into<String>) -> Result<(), edits::EditError> {
        edits::set_comment(self, va, text.into())
    }

    /// Returns the human comment attached to `va`, if any.
    pub fn comment_at(&self, va: Va) -> Option<String> {
        let state = self.state_read();
        state
            .user_layer
            .comments
            .get(&va)
            .and_then(|r| match &r.kind {
                fg_store::UserRecordKind::Comment { text } => Some(text.clone()),
                _ => None,
            })
    }

    /// Rejects `IsFunction(entry)` stickily and re-projects the CFG immediately.
    pub fn reject_function(&self, entry: Va) -> Result<(), edits::EditError> {
        edits::reject_function(self, entry)
    }

    /// Undoes the most recent edit.
    pub fn undo(&self) -> Result<bool, edits::EditError> {
        edits::undo(self)
    }

    /// Redoes the most recently undone edit.
    pub fn redo(&self) -> Result<bool, edits::EditError> {
        edits::redo(self)
    }

    /// True if at least one edit can be undone.
    pub fn can_undo(&self) -> bool {
        !self.state_read().undo_stack.is_empty()
    }

    /// True if at least one edit can be redone.
    pub fn can_redo(&self) -> bool {
        !self.state_read().redo_stack.is_empty()
    }

    /// Number of edits made since the last save/load.
    pub fn unsaved_edit_count(&self) -> usize {
        self.state_read().unsaved_edits
    }

    /// Aggregate human function rejection and rename counts grouped by originating pass and bucket.
    #[must_use]
    pub fn human_edit_summary(&self) -> edits::HumanEditSummary {
        edits::human_edit_summary(self)
    }

    /// Default XDG project directory for this binary (`.../fulgurite/projects/<sha256>`).
    pub fn default_project_dir(&self) -> PathBuf {
        edits::default_dir(self)
    }

    /// Saves SQLite analysis cache and sorted JSONL user edits under `dir` (or the default XDG directory).
    pub fn save_project(&self, dir: Option<&Path>) -> Result<PathBuf, edits::ProjectError> {
        edits::save_project(self, dir)
    }

    /// Loads SQLite analysis cache (if present) and sorted JSONL user edits from `dir` (or the default XDG directory).
    pub fn load_project(
        &self,
        dir: Option<&Path>,
    ) -> Result<edits::LoadedProjectStatus, edits::ProjectError> {
        edits::load_project(self, dir)
    }

    /// Lifts `target` through the requested LIR/MIR pipeline and returns the
    /// collected report.
    pub fn ir(
        &self,
        target: &ir::IrTarget,
        options: &ir::IrOptions,
    ) -> Result<ir::IrReport, ir::IrError> {
        ir::build(self, target, options)
    }

    /// Lifts `target` one function at a time, streaming each
    /// [`ir::IrFunctionReport`] into `sink` to keep peak IR memory `O(1)` per
    /// function.
    pub fn ir_each(
        &self,
        target: &ir::IrTarget,
        options: &ir::IrOptions,
        sink: &mut dyn FnMut(ir::IrFunctionReport) -> std::ops::ControlFlow<()>,
    ) -> Result<(), ir::IrError> {
        ir::for_each(self, target, options, sink)
    }
}

/// Errors returned by the service layer.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServiceError {
    /// The file could not be read.
    Io {
        /// File involved.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The file is larger than [`MAX_FILE_SIZE`].
    TooLarge {
        /// File involved.
        path: PathBuf,
        /// Its size in bytes.
        size: u64,
    },
    /// The loader rejected the file.
    Load {
        /// File involved.
        path: PathBuf,
        /// Why.
        source: LoadError,
    },
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            ServiceError::TooLarge { path, size } => {
                write!(
                    f,
                    "{}: file is {size} bytes, larger than the {MAX_FILE_SIZE}-byte limit",
                    path.display()
                )
            }
            ServiceError::Load { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for ServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ServiceError::Io { source, .. } => Some(source),
            ServiceError::Load { source, .. } => Some(source),
            ServiceError::TooLarge { .. } => None,
        }
    }
}
