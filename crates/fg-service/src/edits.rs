// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Live user edits (renames, comments, sticky function rejections), undo/redo
//! op-log, Facts & Evidence inspection, and SQLite/JSONL project persistence.

use crate::Session;
use crate::functions::FunctionsError;
use fg_core::{Evidence, Va};
use fg_facts::{
    Bucket, Claim, Confidence, EvidenceKind, Fact, FactId, FactStore, Provenance, Slot, Status,
    Support, Verdict,
};
use fg_ir::Mode;
use fg_store::{
    Anchor, Cache, CacheError, UserLayer, UserLayerError, UserRecord, UserRecordKind,
    default_project_dir, short_byte_hash,
};
use serde::Serialize;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Pass name for user-assigned names in the [`FactStore`].
pub const PASS_USER_NAME: &str = "user.name";
/// Pass name for sticky user rejections in the [`FactStore`].
pub const PASS_USER_REJECT: &str = "user.reject";

/// One fact presented in the Facts & Evidence inspector.
#[derive(Clone, Debug, Serialize)]
pub struct FactView {
    /// Fact identifier hex.
    pub id: String,
    /// Human-readable claim summary.
    pub claim: String,
    /// Status (`Declared`, `Inferred`, `Observed`, `User`, `Rejected`).
    pub status: Status,
    /// Confidence value in `[0.0, 1.0]`.
    pub confidence: f32,
    /// Display bucket.
    pub bucket: Bucket,
    /// Producing pass name.
    pub pass: String,
    /// Evidence strings, strongest first.
    pub evidence: Vec<String>,
}

/// Resolution verdict for one [`Slot`] touching an address.
#[derive(Clone, Debug, Serialize)]
pub struct SlotFactsView {
    /// Slot kind label (`IsFunction`, `Name`, `NoReturn`, `CallingConv`, `StackFrame`, `StackSlot`).
    pub slot_kind: String,
    /// Verdict label (`accepted`, `rejected`, `conflict`, `unknown`).
    pub verdict: String,
    /// Winning fact, if accepted or rejected.
    pub winner: Option<FactView>,
    /// All competing facts in this slot.
    pub facts: Vec<FactView>,
}

/// Result of [`Session::load_project`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LoadedProjectStatus {
    /// Project directory that was loaded.
    pub project_dir: PathBuf,
    /// True if the SQLite analysis cache was loaded without re-running discovery.
    pub cache_hit: bool,
    /// Number of user renames restored from JSONL.
    pub user_names: usize,
    /// Number of user comments restored from JSONL.
    pub user_comments: usize,
    /// Number of sticky function rejections restored from JSONL.
    pub user_rejections: usize,
}

/// Why an interactive edit failed.
#[derive(Debug)]
pub enum EditError {
    /// The supplied name was empty or contained control characters.
    InvalidName(String),
    /// Underlying analysis failed.
    Functions(FunctionsError),
    /// The fact store rejected the mutation.
    Store(fg_facts::StoreError),
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EditError::InvalidName(n) => write!(f, "invalid symbol name: {n:?}"),
            EditError::Functions(e) => e.fmt(f),
            EditError::Store(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for EditError {}

/// Why saving or loading a project directory failed.
#[derive(Debug)]
pub enum ProjectError {
    /// Filesystem error.
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// SQLite analysis cache error.
    Cache(CacheError),
    /// Plain-text JSONL user-layer error.
    UserLayer(UserLayerError),
    /// Analysis/fact-store error while applying user edits.
    Edit(EditError),
}

impl fmt::Display for ProjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProjectError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            ProjectError::Cache(e) => e.fmt(f),
            ProjectError::UserLayer(e) => e.fmt(f),
            ProjectError::Edit(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ProjectError {}

/// Reversible edit operation stored in the session's undo/redo stacks.
#[derive(Clone, Debug)]
pub(crate) enum EditOp {
    Rename {
        va: Va,
        prev: Option<UserRecord>,
        next: Option<UserRecord>,
    },
    Comment {
        va: Va,
        prev: Option<UserRecord>,
        next: Option<UserRecord>,
    },
    RejectFunction {
        entry: Va,
        prev: Option<UserRecord>,
        next: Option<UserRecord>,
    },
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn make_anchor(session: &Session, va: Va) -> Anchor {
    let byte_hash = session
        .binary()
        .file_offset_of(va)
        .and_then(|off| usize::try_from(off.0).ok())
        .and_then(|idx| session.bytes().get(idx..))
        .map(short_byte_hash)
        .unwrap_or_default();
    Anchor {
        binary: session.sha256().to_hex(),
        va,
        byte_hash,
    }
}

fn make_user_name_fact(va: Va, name: String) -> Fact {
    Fact::new(
        Claim::Name { entity: va, name },
        Status::User,
        Confidence::CERTAIN,
        Provenance::new(PASS_USER_NAME, 1),
        vec![Support::new(
            EvidenceKind::User,
            Evidence::new("renamed by analyst"),
            Confidence::CERTAIN,
        )],
    )
    .expect("valid user name fact")
}

fn make_user_reject_fact(entry: Va) -> Fact {
    Fact::new(
        Claim::IsFunction { entry },
        Status::Rejected,
        Confidence::CERTAIN,
        Provenance::new(PASS_USER_REJECT, 1),
        vec![Support::new(
            EvidenceKind::User,
            Evidence::new("rejected by analyst"),
            Confidence::CERTAIN,
        )],
    )
    .expect("valid user reject fact")
}

/// Applies all records in `user_layer` onto `store` (`user.name` and `user.reject` facts).
pub(crate) fn apply_user_layer_to_store(
    store: &mut FactStore,
    layer: &UserLayer,
) -> Result<(), fg_facts::StoreError> {
    for (&va, rec) in &layer.names {
        if let UserRecordKind::Rename { name } = &rec.kind {
            remove_pass_facts(store, &Slot::Name { entity: va }, PASS_USER_NAME)?;
            store.insert(make_user_name_fact(va, name.clone()))?;
        }
    }
    for &entry in layer.rejected_functions.keys() {
        remove_pass_facts(store, &Slot::IsFunction { entry }, PASS_USER_REJECT)?;
        store.insert(make_user_reject_fact(entry))?;
    }
    Ok(())
}

fn remove_pass_facts(
    store: &mut FactStore,
    slot: &Slot,
    pass: &str,
) -> Result<(), fg_facts::StoreError> {
    let ids: Vec<FactId> = store
        .facts_in(slot)
        .filter(|f| f.provenance().pass == pass)
        .map(Fact::id)
        .collect();
    for id in ids {
        store.retract(id)?;
    }
    Ok(())
}

/// Lists all fact slots touching `va` with their resolutions and evidence.
pub fn facts_at(session: &Session, va: Va) -> Result<Vec<SlotFactsView>, FunctionsError> {
    let analysis = crate::functions::analyse(session)?;
    let (store, _) = analysis.as_ref();

    let mut matching_slots: Vec<Slot> = store
        .slots()
        .copied()
        .filter(|slot| match *slot {
            Slot::IsFunction { entry } | Slot::NoReturn { entry } => entry == va,
            Slot::Name { entity } => entity == va,
            Slot::CallingConv { func }
            | Slot::StackFrame { func }
            | Slot::StackSlot { func, .. } => func == va,
            Slot::FunctionEnd { entry, .. } => entry == va,
            Slot::Edge { from, .. } => from == va,
            Slot::IsCode { start, end } | Slot::IsData { start, end } => va >= start && va < end,
        })
        .collect();
    matching_slots.sort();

    let mut out = Vec::with_capacity(matching_slots.len());
    for slot in matching_slots {
        let res = store.resolve(&slot);
        let (verdict_str, winner_id) = match res.verdict {
            Verdict::Accepted(id) => ("accepted", Some(id)),
            Verdict::Rejected(id) => ("rejected", Some(id)),
            Verdict::Conflict(_) => ("conflict", None),
            Verdict::Unknown => ("unknown", None),
        };
        let winner = winner_id.and_then(|id| store.get(id)).map(to_fact_view);
        let facts = store.facts_in(&slot).map(to_fact_view).collect();
        out.push(SlotFactsView {
            slot_kind: slot_label(&slot),
            verdict: verdict_str.to_string(),
            winner,
            facts,
        });
    }
    Ok(out)
}

fn slot_label(slot: &Slot) -> String {
    match slot {
        Slot::IsFunction { .. } => "IsFunction".into(),
        Slot::Name { .. } => "Name".into(),
        Slot::NoReturn { .. } => "NoReturn".into(),
        Slot::CallingConv { .. } => "CallingConv".into(),
        Slot::StackFrame { .. } => "StackFrame".into(),
        Slot::StackSlot { offset, .. } => format!("StackSlot({offset:+#x})"),
        Slot::FunctionEnd { .. } => "FunctionEnd".into(),
        Slot::Edge { .. } => "Edge".into(),
        Slot::IsCode { .. } => "IsCode".into(),
        Slot::IsData { .. } => "IsData".into(),
    }
}

fn to_fact_view(f: &Fact) -> FactView {
    let mut ev: Vec<_> = f.evidence().iter().collect();
    ev.sort_by_key(|e| std::cmp::Reverse(e.weight));
    FactView {
        id: f.id().to_string(),
        claim: format!("{:?}", f.claim()),
        status: f.status(),
        confidence: f.confidence().value(),
        bucket: f.confidence().bucket(),
        pass: f.provenance().pass.clone(),
        evidence: ev.into_iter().map(|e| e.evidence.text.clone()).collect(),
    }
}

/// Assigns a human name to `va`, updating `FactStore`, undo history, and the
/// user layer.
pub fn rename(session: &Session, va: Va, name: String) -> Result<(), EditError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(EditError::InvalidName(name));
    }
    let next = UserRecord {
        anchor: make_anchor(session, va),
        kind: UserRecordKind::Rename {
            name: trimmed.to_string(),
        },
        updated_epoch_s: now_epoch_s(),
    };
    let prev = {
        let state = session.state_read();
        state.user_layer.names.get(&va).cloned()
    };
    apply_rename_record(session, va, Some(next.clone()))?;
    let mut state = session.state_write();
    state.undo_stack.push(EditOp::Rename {
        va,
        prev,
        next: Some(next),
    });
    state.redo_stack.clear();
    state.unsaved_edits = state.unsaved_edits.saturating_add(1);
    Ok(())
}

/// Sets or clears (when `text` is empty) a human comment at `va`.
pub fn set_comment(session: &Session, va: Va, text: String) -> Result<(), EditError> {
    let next = if text.trim().is_empty() {
        None
    } else {
        Some(UserRecord {
            anchor: make_anchor(session, va),
            kind: UserRecordKind::Comment { text },
            updated_epoch_s: now_epoch_s(),
        })
    };
    let mut state = session.state_write();
    let prev = state.user_layer.comments.get(&va).cloned();
    match &next {
        Some(rec) => {
            state.user_layer.comments.insert(va, rec.clone());
        }
        None => {
            state.user_layer.comments.remove(&va);
        }
    }
    state.undo_stack.push(EditOp::Comment { va, prev, next });
    state.redo_stack.clear();
    state.unsaved_edits = state.unsaved_edits.saturating_add(1);
    Ok(())
}

/// Rejects `IsFunction(entry)` with `Status::Rejected` and re-projects the CFG
/// immediately.
pub fn reject_function(session: &Session, entry: Va) -> Result<(), EditError> {
    // Ensure analysis has run before mutating FactStore + CFG.
    let _ = crate::functions::analyse(session).map_err(EditError::Functions)?;
    let next = UserRecord {
        anchor: make_anchor(session, entry),
        kind: UserRecordKind::RejectFunction,
        updated_epoch_s: now_epoch_s(),
    };
    let prev = {
        let state = session.state_read();
        state.user_layer.rejected_functions.get(&entry).cloned()
    };
    apply_reject_record(session, entry, Some(next.clone()))?;
    let mut state = session.state_write();
    state.undo_stack.push(EditOp::RejectFunction {
        entry,
        prev,
        next: Some(next),
    });
    state.redo_stack.clear();
    state.unsaved_edits = state.unsaved_edits.saturating_add(1);
    Ok(())
}

/// Undoes the most recent edit. Returns `true` if an edit was undone.
pub fn undo(session: &Session) -> Result<bool, EditError> {
    let op = {
        let mut state = session.state_write();
        state.undo_stack.pop()
    };
    let Some(op) = op else {
        return Ok(false);
    };
    match &op {
        EditOp::Rename { va, prev, .. } => apply_rename_record(session, *va, prev.clone())?,
        EditOp::Comment { va, prev, .. } => {
            let mut state = session.state_write();
            match prev {
                Some(rec) => {
                    state.user_layer.comments.insert(*va, rec.clone());
                }
                None => {
                    state.user_layer.comments.remove(va);
                }
            }
        }
        EditOp::RejectFunction { entry, prev, .. } => {
            apply_reject_record(session, *entry, prev.clone())?;
        }
    }
    let mut state = session.state_write();
    state.redo_stack.push(op);
    state.unsaved_edits = state.unsaved_edits.saturating_add(1);
    Ok(true)
}

/// Redoes the most recently undone edit. Returns `true` if an edit was redone.
pub fn redo(session: &Session) -> Result<bool, EditError> {
    let op = {
        let mut state = session.state_write();
        state.redo_stack.pop()
    };
    let Some(op) = op else {
        return Ok(false);
    };
    match &op {
        EditOp::Rename { va, next, .. } => apply_rename_record(session, *va, next.clone())?,
        EditOp::Comment { va, next, .. } => {
            let mut state = session.state_write();
            match next {
                Some(rec) => {
                    state.user_layer.comments.insert(*va, rec.clone());
                }
                None => {
                    state.user_layer.comments.remove(va);
                }
            }
        }
        EditOp::RejectFunction { entry, next, .. } => {
            apply_reject_record(session, *entry, next.clone())?;
        }
    }
    let mut state = session.state_write();
    state.undo_stack.push(op);
    state.unsaved_edits = state.unsaved_edits.saturating_add(1);
    Ok(true)
}

fn apply_rename_record(
    session: &Session,
    va: Va,
    rec: Option<UserRecord>,
) -> Result<(), EditError> {
    let mut state = session.state_write();
    match &rec {
        Some(r) => {
            state.user_layer.names.insert(va, r.clone());
        }
        None => {
            state.user_layer.names.remove(&va);
        }
    }
    if let Some(Ok(arc)) = state.analysis.as_ref() {
        let (mut store, cfg) = (arc.0.clone(), arc.1.clone());
        remove_pass_facts(&mut store, &Slot::Name { entity: va }, PASS_USER_NAME)
            .map_err(EditError::Store)?;
        if let Some(UserRecord {
            kind: UserRecordKind::Rename { name },
            ..
        }) = rec
        {
            store
                .insert(make_user_name_fact(va, name))
                .map_err(EditError::Store)?;
        }
        state.analysis = Some(Ok(Arc::new((store, cfg))));
    }
    Ok(())
}

fn apply_reject_record(
    session: &Session,
    entry: Va,
    rec: Option<UserRecord>,
) -> Result<(), EditError> {
    let arch = session
        .arch()
        .ok_or(EditError::Functions(FunctionsError::NoDecoder))?;
    let mut state = session.state_write();
    match &rec {
        Some(r) => {
            state.user_layer.rejected_functions.insert(entry, r.clone());
        }
        None => {
            state.user_layer.rejected_functions.remove(&entry);
        }
    }
    if let Some(Ok(arc)) = state.analysis.as_ref() {
        let mut store = arc.0.clone();
        remove_pass_facts(&mut store, &Slot::IsFunction { entry }, PASS_USER_REJECT)
            .map_err(EditError::Store)?;
        if rec.is_some() {
            store
                .insert(make_user_reject_fact(entry))
                .map_err(EditError::Store)?;
        }
        let cfg = fg_analysis::cfg::project(
            session.binary(),
            session.bytes(),
            arch,
            Mode::Native,
            &store,
        );
        state.analysis = Some(Ok(Arc::new((store, cfg))));
        state.xrefs = None;
    }
    Ok(())
}

/// Default project directory for `session` (`$XDG_DATA_HOME/fulgurite/projects/<sha256>`).
pub fn default_dir(session: &Session) -> PathBuf {
    default_project_dir(&session.sha256().to_hex())
}

/// Saves the SQLite analysis cache (if analysis has run) and plain-text sorted
/// JSONL user edits under `dir` (or [`default_dir`] when `dir` is `None`).
pub fn save_project(session: &Session, dir: Option<&Path>) -> Result<PathBuf, ProjectError> {
    let root = match dir {
        Some(p) => p.to_path_buf(),
        None => {
            let state = session.state_read();
            state
                .project_dir
                .clone()
                .unwrap_or_else(|| default_dir(session))
        }
    };
    let cache_dir = root.join("cache");
    let user_dir = root.join("user");
    std::fs::create_dir_all(&cache_dir).map_err(|source| ProjectError::Io {
        path: cache_dir.clone(),
        source,
    })?;

    let (analysis_opt, user_layer) = {
        let state = session.state_read();
        let a = state
            .analysis
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .cloned();
        (a, state.user_layer.clone())
    };

    if let Some(arc) = analysis_opt {
        let mut cache =
            Cache::open(&cache_dir.join("analysis.sqlite")).map_err(ProjectError::Cache)?;
        cache
            .save(&session.sha256().to_hex(), &arc.0)
            .map_err(ProjectError::Cache)?;
    }
    user_layer
        .save_dir(&user_dir)
        .map_err(ProjectError::UserLayer)?;

    let mut state = session.state_write();
    state.unsaved_edits = 0;
    state.project_dir = Some(root.clone());
    Ok(root)
}

/// Loads the SQLite analysis cache (if present and valid) and plain-text JSONL
/// user edits from `dir` (or [`default_dir`] when `dir` is `None`).
pub fn load_project(
    session: &Session,
    dir: Option<&Path>,
) -> Result<LoadedProjectStatus, ProjectError> {
    let root = dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_dir(session));
    let sha = session.sha256().to_hex();
    let user_layer =
        UserLayer::load_dir(&root.join("user"), &sha).map_err(ProjectError::UserLayer)?;

    let cache_path = root.join("cache").join("analysis.sqlite");
    let mut cache_hit = false;
    let mut restored_store: Option<FactStore> = None;
    if cache_path.exists()
        && let Ok(cache) = Cache::open(&cache_path)
        && let Ok(Some(store)) = cache.load(&sha)
    {
        cache_hit = true;
        restored_store = Some(store);
    }

    let user_names = user_layer.names.len();
    let user_comments = user_layer.comments.len();
    let user_rejections = user_layer.rejected_functions.len();

    if let Some(mut store) = restored_store
        && let Some(arch) = session.arch()
    {
        apply_user_layer_to_store(&mut store, &user_layer)
            .map_err(|e| ProjectError::Edit(EditError::Store(e)))?;
        let cfg = fg_analysis::cfg::project(
            session.binary(),
            session.bytes(),
            arch,
            Mode::Native,
            &store,
        );
        let mut state = session.state_write();
        state.analysis = Some(Ok(Arc::new((store, cfg))));
        state.xrefs = None;
        state.user_layer = user_layer;
        state.undo_stack.clear();
        state.redo_stack.clear();
        state.unsaved_edits = 0;
        state.project_dir = Some(root.clone());
    } else {
        let mut state = session.state_write();
        state.user_layer = user_layer;
        state.analysis = None;
        state.xrefs = None;
        state.undo_stack.clear();
        state.redo_stack.clear();
        state.unsaved_edits = 0;
        state.project_dir = Some(root.clone());
    }

    Ok(LoadedProjectStatus {
        project_dir: root,
        cache_hit,
        user_names,
        user_comments,
        user_rejections,
    })
}

/// Aggregate per-pass counts of human edits (rejections or renames) on engine-discovered functions.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PassEditCounts {
    /// Functions originally proposed by the `seeds` pass.
    pub seeds: u32,
    /// Functions originally proposed by the `cfg.calls` pass.
    pub cfg_calls: u32,
    /// Functions originally proposed by the `cfg.unwind` pass.
    pub cfg_unwind: u32,
    /// Functions originally proposed by the `cfg.prologue` pass.
    pub cfg_prologue: u32,
    /// Functions originally proposed by the `cfg.jump_table` pass.
    pub cfg_jump_table: u32,
    /// Functions originally proposed by any other pass.
    pub other: u32,
}

impl PassEditCounts {
    fn bump(&mut self, pass: &str) {
        match pass {
            "seeds" => self.seeds = self.seeds.saturating_add(1),
            "cfg.calls" => self.cfg_calls = self.cfg_calls.saturating_add(1),
            "cfg.unwind" => self.cfg_unwind = self.cfg_unwind.saturating_add(1),
            "cfg.prologue" => self.cfg_prologue = self.cfg_prologue.saturating_add(1),
            "cfg.jump_table" => self.cfg_jump_table = self.cfg_jump_table.saturating_add(1),
            _ => self.other = self.other.saturating_add(1),
        }
    }
}

/// Aggregate per-confidence-bucket counts of human edits on engine-discovered functions.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BucketEditCounts {
    /// Functions originally in the `Certain` confidence bucket.
    pub certain: u32,
    /// Functions originally in the `Strong` confidence bucket.
    pub strong: u32,
    /// Functions originally in the `Weak` confidence bucket.
    pub weak: u32,
    /// Functions originally in the `Guess` confidence bucket.
    pub guess: u32,
}

impl BucketEditCounts {
    fn bump(&mut self, bucket: Bucket) {
        match bucket {
            Bucket::Certain => self.certain = self.certain.saturating_add(1),
            Bucket::Strong => self.strong = self.strong.saturating_add(1),
            Bucket::Weak => self.weak = self.weak.saturating_add(1),
            Bucket::Guess => self.guess = self.guess.saturating_add(1),
        }
    }
}

/// Aggregate counts of human function rejections and renames grouped by the
/// originating analysis pass and confidence bucket (zero symbol names or addresses).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HumanEditSummary {
    /// Rejected functions grouped by originating pass.
    pub rejected_by_pass: PassEditCounts,
    /// Renamed functions grouped by originating pass.
    pub renamed_by_pass: PassEditCounts,
    /// Rejected functions grouped by originating confidence bucket.
    pub rejected_by_bucket: BucketEditCounts,
    /// Renamed functions grouped by originating confidence bucket.
    pub renamed_by_bucket: BucketEditCounts,
}

fn engine_is_function_origin(store: &FactStore, entry: Va) -> Option<(&str, Bucket)> {
    store
        .facts_in(&Slot::IsFunction { entry })
        .filter(|f| {
            f.provenance().pass != PASS_USER_REJECT
                && f.provenance().pass != PASS_USER_NAME
                && f.status() != Status::Rejected
        })
        .max_by(|a, b| a.confidence().value().total_cmp(&b.confidence().value()))
        .map(|f| (f.provenance().pass.as_str(), f.confidence().bucket()))
}

/// Summarizes active human rejections and renames against the originating engine facts.
#[must_use]
pub fn human_edit_summary(session: &Session) -> HumanEditSummary {
    let state = session.state_read();
    let Some(store) = state
        .analysis
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|arc| &arc.0)
    else {
        return HumanEditSummary::default();
    };

    let mut summary = HumanEditSummary::default();
    for &entry in state.user_layer.rejected_functions.keys() {
        if let Some((pass, bucket)) = engine_is_function_origin(store, entry) {
            summary.rejected_by_pass.bump(pass);
            summary.rejected_by_bucket.bump(bucket);
        }
    }
    for &va in state.user_layer.names.keys() {
        if state.user_layer.rejected_functions.contains_key(&va) {
            continue;
        }
        if let Some((pass, bucket)) = engine_is_function_origin(store, va) {
            summary.renamed_by_pass.bump(pass);
            summary.renamed_by_bucket.bump(bucket);
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum_pass(p: PassEditCounts) -> u32 {
        p.seeds + p.cfg_calls + p.cfg_unwind + p.cfg_prologue + p.cfg_jump_table + p.other
    }

    fn sum_bucket(b: BucketEditCounts) -> u32 {
        b.certain + b.strong + b.weak + b.guess
    }

    #[test]
    fn human_edit_summary_tracks_rename_reject_undo_and_override() {
        let Ok(sess) = Session::open("/bin/true") else {
            return;
        };
        let funcs = sess.functions().expect("recover functions");
        if funcs.functions.len() < 2 {
            return;
        }
        let f0 = funcs.functions[0].entry;
        let f1 = funcs.functions[1].entry;

        assert_eq!(sess.human_edit_summary(), HumanEditSummary::default());

        sess.rename(f0, "custom_fn_0").expect("rename f0");
        let s1 = sess.human_edit_summary();
        assert_eq!(sum_pass(s1.renamed_by_pass), 1);
        assert_eq!(sum_bucket(s1.renamed_by_bucket), 1);
        assert_eq!(sum_pass(s1.rejected_by_pass), 0);

        // Rejecting a previously renamed function counts it purely as rejected.
        sess.reject_function(f0).expect("reject f0");
        let s2 = sess.human_edit_summary();
        assert_eq!(sum_pass(s2.rejected_by_pass), 1);
        assert_eq!(sum_bucket(s2.rejected_by_bucket), 1);
        assert_eq!(sum_pass(s2.renamed_by_pass), 0);
        assert_eq!(sum_bucket(s2.renamed_by_bucket), 0);

        // Rename a second function and verify both counts coexist.
        sess.rename(f1, "custom_fn_1").expect("rename f1");
        let s3 = sess.human_edit_summary();
        assert_eq!(sum_pass(s3.rejected_by_pass), 1);
        assert_eq!(sum_pass(s3.renamed_by_pass), 1);

        // Undo removes the second rename cleanly.
        assert!(sess.undo().expect("undo"));
        let s4 = sess.human_edit_summary();
        assert_eq!(sum_pass(s4.rejected_by_pass), 1);
        assert_eq!(sum_pass(s4.renamed_by_pass), 0);
    }
}
