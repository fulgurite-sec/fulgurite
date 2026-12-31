// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! GUI configuration persistence and strict zero-user-PII confidence diagnostics.
//!
//! Diagnostic payloads contain only the binary's SHA-256 (for cross-user
//! deduplication), fixed enum tags, quantized/aggregate numeric calibration
//! counts, and aggregate human Reject/Rename counts by pass and confidence
//! bucket. They never include hostnames, usernames, OS/hardware/resource
//! details, machine IDs, locale/timezone, usage time, IP/location, file paths,
//! symbol names, strings, virtual addresses, or raw binary bytes.

use fg_service::core::ArchId;
use fg_service::edits::HumanEditSummary;
use fg_service::facts::Bucket;
use fg_service::functions::FunctionInfo;
use fg_service::loader::Format;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Default HTTPS collector endpoint used when a project opts in to anonymous diagnostics.
pub const DEFAULT_DIAGNOSTICS_ENDPOINT: &str = "https://stats.navedkhan.dev/report";

/// Persistent user preferences for `fulgurite`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiConfig {
    /// Active theme slug identifier (defaults to `"fulgurite-obsidian"`).
    #[serde(default = "default_theme_id")]
    pub active_theme_id: String,
    /// Disassembly syntax (`"intel"` or `"att"`).
    #[serde(default = "default_syntax_mode")]
    pub syntax_mode: String,
    /// When `false` (default), the startup diagnostics prompt is shown on every launch.
    #[serde(default)]
    pub diagnostics_prompt_suppressed: bool,
    /// Legacy global opt-in flag kept only for backward-compatible
    /// deserialization of pre-v0.3.0 `gui.json` files. Per-project opt-in is
    /// persisted in `diagnostics_opted_in_projects`.
    #[serde(default, skip_serializing)]
    pub diagnostics_opt_in: bool,
    /// Optional HTTPS collector endpoint URL (`None` = local preview only).
    #[serde(default)]
    pub diagnostics_endpoint: Option<String>,
    /// Active keybinding preset (`"fulgurite"`, `"ida"`, `"binja"`, `"ghidra"`).
    #[serde(default = "default_keybind_preset")]
    pub keybind_preset: String,
    /// Default IR inspector tier on startup (`"mir"` or `"lir"`).
    #[serde(default = "default_ir_tier")]
    pub default_ir_tier: String,
    /// Default minimum character length for string scanning (`2..=64`).
    #[serde(default = "default_string_min_len")]
    pub default_string_min_len: usize,
    /// Recently opened binary file paths (most recent first, capped at 10).
    #[serde(default)]
    pub recent_files: Vec<String>,
    /// Last directory used to open a binary.
    #[serde(default)]
    pub last_open_dir: Option<String>,
    /// Local-only list of project binary SHA-256 digests opted in to anonymous diagnostics.
    #[serde(default)]
    pub diagnostics_opted_in_projects: Vec<String>,
    /// User-selected monospace font family for disassembly, IR, hex, and graph views.
    #[serde(default = "default_mono_font")]
    pub mono_font_family: String,
}

fn default_mono_font() -> String {
    "JetBrains Mono".to_string()
}

fn default_theme_id() -> String {
    "fulgurite-obsidian".to_string()
}

fn default_syntax_mode() -> String {
    "intel".to_string()
}

fn default_keybind_preset() -> String {
    "fulgurite".to_string()
}

fn default_ir_tier() -> String {
    "mir".to_string()
}

const fn default_string_min_len() -> usize {
    4
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            active_theme_id: default_theme_id(),
            syntax_mode: default_syntax_mode(),
            diagnostics_prompt_suppressed: false,
            diagnostics_opt_in: false,
            diagnostics_endpoint: None,
            keybind_preset: default_keybind_preset(),
            default_ir_tier: default_ir_tier(),
            default_string_min_len: default_string_min_len(),
            recent_files: Vec::new(),
            last_open_dir: None,
            diagnostics_opted_in_projects: Vec::new(),
            mono_font_family: default_mono_font(),
        }
    }
}

impl GuiConfig {
    /// Default config path (`$XDG_CONFIG_HOME/fulgurite/gui.json`,
    /// `%APPDATA%\fulgurite\gui.json` on Windows, or
    /// `$HOME/.config/fulgurite/gui.json` on Unix).
    #[must_use]
    pub fn default_path() -> PathBuf {
        let base = Self::resolve_config_base(
            cfg!(target_os = "windows"),
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("APPDATA"),
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
        );
        base.join("fulgurite").join("gui.json")
    }

    fn resolve_config_base(
        is_windows: bool,
        xdg: Option<std::ffi::OsString>,
        appdata: Option<std::ffi::OsString>,
        home: Option<std::ffi::OsString>,
        userprofile: Option<std::ffi::OsString>,
    ) -> PathBuf {
        let non_empty =
            |v: Option<std::ffi::OsString>| v.filter(|s| !s.is_empty()).map(PathBuf::from);
        if let Some(dir) = non_empty(xdg) {
            return dir;
        }
        if is_windows {
            if let Some(dir) = non_empty(appdata) {
                return dir;
            }
            if let Some(dir) = non_empty(userprofile) {
                return dir.join(".config");
            }
            if let Some(dir) = non_empty(home) {
                return dir.join(".config");
            }
        } else {
            if let Some(dir) = non_empty(home) {
                return dir.join(".config");
            }
            if let Some(dir) = non_empty(appdata) {
                return dir;
            }
            if let Some(dir) = non_empty(userprofile) {
                return dir.join(".config");
            }
        }
        std::env::temp_dir()
    }

    /// Loads config from `path`, returning [`GuiConfig::default`] if missing or corrupt.
    #[must_use]
    pub fn load_or_default(path: &Path) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        let mut cfg = serde_json::from_slice::<Self>(&bytes).unwrap_or_default();
        cfg.default_string_min_len = cfg.default_string_min_len.clamp(2, 64);
        if cfg.default_ir_tier != "lir" {
            cfg.default_ir_tier = "mir".to_string();
        }
        cfg
    }

    /// Atomically persists config to `path` via temp file + `sync_all` + rename.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create config dir {}: {e}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        let payload =
            serde_json::to_vec_pretty(self).map_err(|e| format!("serialize GUI config: {e}"))?;
        let mut file = fs::File::create(&tmp)
            .map_err(|e| format!("create temp config {}: {e}", tmp.display()))?;
        file.write_all(&payload)
            .map_err(|e| format!("write temp config {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync temp config {}: {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, path).map_err(|e| format!("rename config {}: {e}", path.display()))?;
        Ok(())
    }

    /// Effective HTTPS diagnostics endpoint (prefers `FULGURITE_DIAGNOSTICS_ENDPOINT`
    /// env override, then configured endpoint, then [`DEFAULT_DIAGNOSTICS_ENDPOINT`]).
    /// Setting `FULGURITE_DIAGNOSTICS_ENDPOINT=off` (or `none`) disables network sends.
    #[must_use]
    pub fn effective_endpoint(&self) -> Option<String> {
        self.effective_endpoint_with_env(std::env::var("FULGURITE_DIAGNOSTICS_ENDPOINT").ok())
    }

    fn effective_endpoint_with_env(&self, env_url: Option<String>) -> Option<String> {
        if let Some(env_url) = env_url {
            let trimmed = env_url.trim();
            if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none") {
                return None;
            }
            if trimmed.starts_with("https://") {
                return Some(trimmed.to_string());
            }
        }
        if let Some(url) = self
            .diagnostics_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|u| u.starts_with("https://"))
        {
            return Some(url.to_string());
        }
        Some(DEFAULT_DIAGNOSTICS_ENDPOINT.to_string())
    }

    /// Records a successfully opened binary path in `recent_files` (deduplicated,
    /// capped at 10) and remembers its parent directory in `last_open_dir`.
    pub fn record_recent_file(&mut self, path: &str) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return;
        }
        self.recent_files.retain(|p| p != trimmed);
        self.recent_files.insert(0, trimmed.to_string());
        self.recent_files.truncate(10);
        if let Some(parent) = Path::new(trimmed).parent() {
            let dir = parent.to_string_lossy();
            if !dir.is_empty() {
                self.last_open_dir = Some(dir.into_owned());
            }
        }
    }

    /// Returns true if the project identified by `sha256` has opted in to anonymous diagnostics.
    #[must_use]
    pub fn is_project_diagnostics_opted_in(&self, sha256: &str) -> bool {
        let trimmed = sha256.trim();
        !trimmed.is_empty()
            && self
                .diagnostics_opted_in_projects
                .iter()
                .any(|s| s == trimmed)
    }

    /// Persists per-project anonymous diagnostics opt-in for `sha256` (capped at 512 projects).
    pub fn set_project_diagnostics_opt_in(&mut self, sha256: &str, opt_in: bool) {
        let trimmed = sha256.trim();
        if trimmed.is_empty() {
            return;
        }
        self.diagnostics_opted_in_projects.retain(|s| s != trimmed);
        if opt_in {
            self.diagnostics_opted_in_projects
                .insert(0, trimmed.to_string());
            self.diagnostics_opted_in_projects.truncate(512);
        }
    }
}

/// Fixed binary container format enum (zero free-form strings).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatTag {
    Elf,
    Pe,
    Unknown,
}

impl From<Format> for FormatTag {
    fn from(fmt: Format) -> Self {
        match fmt {
            Format::Elf => FormatTag::Elf,
            Format::Pe => FormatTag::Pe,
            _ => FormatTag::Unknown,
        }
    }
}

/// Fixed target architecture enum.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchTag {
    X86,
    X86_64,
    Aarch64,
    Unknown,
}

impl From<ArchId> for ArchTag {
    fn from(arch: ArchId) -> Self {
        match arch {
            ArchId::X86 => ArchTag::X86,
            ArchId::X86_64 => ArchTag::X86_64,
            ArchId::Aarch64 => ArchTag::Aarch64,
            _ => ArchTag::Unknown,
        }
    }
}

/// Quantized function-count bucket so exact counts cannot fingerprint rare binaries.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeBucket {
    B0,
    B1_10,
    B11_100,
    B101_1000,
    B1001_10000,
    B10001Plus,
}

impl SizeBucket {
    #[must_use]
    pub fn from_count(n: usize) -> Self {
        match n {
            0 => Self::B0,
            1..=10 => Self::B1_10,
            11..=100 => Self::B11_100,
            101..=1000 => Self::B101_1000,
            1001..=10000 => Self::B1001_10000,
            _ => Self::B10001Plus,
        }
    }
}

/// Quantized analysis latency bucket.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyBucket {
    Lt50ms,
    Ms50_250,
    Ms250_1000,
    S1_5,
    S5_30,
    Gt30s,
}

impl LatencyBucket {
    #[must_use]
    pub fn from_millis(ms: u64) -> Self {
        match ms {
            0..=49 => Self::Lt50ms,
            50..=249 => Self::Ms50_250,
            250..=999 => Self::Ms250_1000,
            1000..=4999 => Self::S1_5,
            5000..=29999 => Self::S5_30,
            _ => Self::Gt30s,
        }
    }
}

/// Aggregate confidence bucket counts across recovered functions.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidenceHistogram {
    pub certain: u32,
    pub strong: u32,
    pub weak: u32,
    pub guess: u32,
}

/// Aggregate pass provenance counts across recovered functions.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceCounts {
    pub seeds: u32,
    pub cfg_calls: u32,
    pub cfg_unwind: u32,
    pub cfg_prologue: u32,
    pub cfg_jump_table: u32,
    pub other: u32,
}

/// Aggregate human function rejection and rename counts by pass and bucket.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanEdits {
    pub rejected_by_pass: ProvenanceCounts,
    pub renamed_by_pass: ProvenanceCounts,
    pub rejected_by_bucket: ConfidenceHistogram,
    pub renamed_by_bucket: ConfidenceHistogram,
}

impl From<HumanEditSummary> for HumanEdits {
    fn from(s: HumanEditSummary) -> Self {
        Self {
            rejected_by_pass: ProvenanceCounts {
                seeds: s.rejected_by_pass.seeds,
                cfg_calls: s.rejected_by_pass.cfg_calls,
                cfg_unwind: s.rejected_by_pass.cfg_unwind,
                cfg_prologue: s.rejected_by_pass.cfg_prologue,
                cfg_jump_table: s.rejected_by_pass.cfg_jump_table,
                other: s.rejected_by_pass.other,
            },
            renamed_by_pass: ProvenanceCounts {
                seeds: s.renamed_by_pass.seeds,
                cfg_calls: s.renamed_by_pass.cfg_calls,
                cfg_unwind: s.renamed_by_pass.cfg_unwind,
                cfg_prologue: s.renamed_by_pass.cfg_prologue,
                cfg_jump_table: s.renamed_by_pass.cfg_jump_table,
                other: s.renamed_by_pass.other,
            },
            rejected_by_bucket: ConfidenceHistogram {
                certain: s.rejected_by_bucket.certain,
                strong: s.rejected_by_bucket.strong,
                weak: s.rejected_by_bucket.weak,
                guess: s.rejected_by_bucket.guess,
            },
            renamed_by_bucket: ConfidenceHistogram {
                certain: s.renamed_by_bucket.certain,
                strong: s.renamed_by_bucket.strong,
                weak: s.renamed_by_bucket.weak,
                guess: s.renamed_by_bucket.guess,
            },
        }
    }
}

/// Strict zero-user-PII confidence calibration report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub schema_version: u32,
    pub fulgurite_version: String,
    pub binary_sha256: String,
    pub target_format: FormatTag,
    pub target_arch: ArchTag,
    pub is_stripped: bool,
    pub function_count_bucket: SizeBucket,
    pub confidence_histogram: ConfidenceHistogram,
    pub provenance_counts: ProvenanceCounts,
    pub unresolved_indirect_jumps: u32,
    pub no_return_functions: u32,
    pub analysis_ms_bucket: LatencyBucket,
    pub human_edits: HumanEdits,
}

impl DiagnosticReport {
    /// Sample payload shown in the startup prompt before any binary is opened.
    #[must_use]
    pub fn empty_preview() -> Self {
        Self {
            schema_version: 1,
            fulgurite_version: env!("CARGO_PKG_VERSION").to_string(),
            binary_sha256: "0".repeat(64),
            target_format: FormatTag::Unknown,
            target_arch: ArchTag::Unknown,
            is_stripped: false,
            function_count_bucket: SizeBucket::B0,
            confidence_histogram: ConfidenceHistogram::default(),
            provenance_counts: ProvenanceCounts::default(),
            unresolved_indirect_jumps: 0,
            no_return_functions: 0,
            analysis_ms_bucket: LatencyBucket::Lt50ms,
            human_edits: HumanEdits::default(),
        }
    }

    /// Aggregates anonymous confidence calibration metrics from one analysis run.
    #[must_use]
    pub fn from_analysis(
        binary_sha256: String,
        format: Format,
        arch: ArchId,
        is_stripped: bool,
        functions: &[FunctionInfo],
        elapsed_ms: u64,
        human_edits: HumanEdits,
    ) -> Self {
        let mut hist = ConfidenceHistogram::default();
        let mut prov = ProvenanceCounts::default();
        let mut unresolved = 0u32;
        let mut noret = 0u32;

        for f in functions {
            match f.bucket {
                Bucket::Certain => hist.certain = hist.certain.saturating_add(1),
                Bucket::Strong => hist.strong = hist.strong.saturating_add(1),
                Bucket::Weak => hist.weak = hist.weak.saturating_add(1),
                Bucket::Guess => hist.guess = hist.guess.saturating_add(1),
            }
            match f.found_by.as_str() {
                "seeds" => prov.seeds = prov.seeds.saturating_add(1),
                "cfg.calls" => prov.cfg_calls = prov.cfg_calls.saturating_add(1),
                "cfg.unwind" => prov.cfg_unwind = prov.cfg_unwind.saturating_add(1),
                "cfg.prologue" => prov.cfg_prologue = prov.cfg_prologue.saturating_add(1),
                "cfg.jump_table" => prov.cfg_jump_table = prov.cfg_jump_table.saturating_add(1),
                _ => prov.other = prov.other.saturating_add(1),
            }
            if f.unresolved_jumps {
                unresolved = unresolved.saturating_add(1);
            }
            if !f.no_return.is_empty() {
                noret = noret.saturating_add(1);
            }
        }

        Self {
            schema_version: 1,
            fulgurite_version: env!("CARGO_PKG_VERSION").to_string(),
            binary_sha256,
            target_format: FormatTag::from(format),
            target_arch: ArchTag::from(arch),
            is_stripped,
            function_count_bucket: SizeBucket::from_count(functions.len()),
            confidence_histogram: hist,
            provenance_counts: prov,
            unresolved_indirect_jumps: unresolved,
            no_return_functions: noret,
            analysis_ms_bucket: LatencyBucket::from_millis(elapsed_ms),
            human_edits,
        }
    }

    /// Pretty-printed JSON shown verbatim in the Diagnostics Prompt preview box.
    #[must_use]
    pub fn to_pretty_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_service::core::Va;
    use fg_service::facts::Status;

    #[test]
    fn config_defaults_and_atomic_roundtrip() {
        let def = GuiConfig::default();
        assert!(!def.diagnostics_prompt_suppressed);
        assert!(!def.diagnostics_opt_in);
        assert_eq!(def.active_theme_id, "fulgurite-obsidian");
        assert_eq!(def.syntax_mode, "intel");
        assert!(def.diagnostics_endpoint.is_none());
        assert_eq!(def.keybind_preset, "fulgurite");
        assert_eq!(def.default_ir_tier, "mir");
        assert_eq!(def.default_string_min_len, 4);
        assert_eq!(def.mono_font_family, "JetBrains Mono");

        let dir = std::env::temp_dir().join(format!("fg-gui-cfg-test-{}", std::process::id()));
        let path = dir.join("gui.json");
        let cfg = GuiConfig {
            active_theme_id: "catppuccin-mocha".into(),
            syntax_mode: "att".into(),
            diagnostics_prompt_suppressed: true,
            diagnostics_opt_in: false,
            diagnostics_endpoint: Some("https://telemetry.example/v1/report".into()),
            keybind_preset: "ida".into(),
            default_ir_tier: "lir".into(),
            default_string_min_len: 6,
            recent_files: vec!["/bin/true".into()],
            last_open_dir: Some("/bin".into()),
            diagnostics_opted_in_projects: vec!["deadbeef".into()],
            mono_font_family: "Maple Mono".into(),
        };
        cfg.save(&path).expect("save config");
        let raw = fs::read_to_string(&path).expect("read saved config");
        assert!(
            !raw.contains("\"diagnostics_opt_in\""),
            "stale global diagnostics_opt_in should not be serialized"
        );
        let loaded = GuiConfig::load_or_default(&path);
        assert_eq!(loaded, cfg);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_config_prefers_appdata_over_home() {
        let base = GuiConfig::resolve_config_base(
            true,
            None,
            Some("C:\\Users\\nk\\AppData\\Roaming".into()),
            Some("C:\\Users\\nk".into()),
            Some("C:\\Users\\nk".into()),
        );
        assert_eq!(base, PathBuf::from("C:\\Users\\nk\\AppData\\Roaming"));

        let xdg_override = GuiConfig::resolve_config_base(
            true,
            Some("D:\\custom-cfg".into()),
            Some("C:\\Users\\nk\\AppData\\Roaming".into()),
            Some("C:\\Users\\nk".into()),
            Some("C:\\Users\\nk".into()),
        );
        assert_eq!(xdg_override, PathBuf::from("D:\\custom-cfg"));
    }

    #[test]
    fn per_project_diagnostics_opt_in_is_isolated_per_binary() {
        let mut cfg = GuiConfig::default();
        assert!(!cfg.is_project_diagnostics_opted_in("aaa"));
        cfg.set_project_diagnostics_opt_in("aaa", true);
        assert!(cfg.is_project_diagnostics_opted_in("aaa"));
        assert!(!cfg.is_project_diagnostics_opted_in("bbb"));
        cfg.set_project_diagnostics_opt_in("aaa", false);
        assert!(!cfg.is_project_diagnostics_opted_in("aaa"));
    }

    #[test]
    fn recent_files_deduplicates_caps_at_ten_and_tracks_last_dir() {
        let mut cfg = GuiConfig::default();
        for i in 0..12 {
            cfg.record_recent_file(&format!("/tmp/dir{i}/bin{i}"));
        }
        assert_eq!(cfg.recent_files.len(), 10);
        assert_eq!(cfg.recent_files[0], "/tmp/dir11/bin11");
        assert_eq!(cfg.last_open_dir.as_deref(), Some("/tmp/dir11"));

        cfg.record_recent_file("/tmp/dir5/bin5");
        assert_eq!(cfg.recent_files.len(), 10);
        assert_eq!(cfg.recent_files[0], "/tmp/dir5/bin5");
        assert_eq!(cfg.last_open_dir.as_deref(), Some("/tmp/dir5"));
    }

    #[test]
    fn legacy_config_without_step6_fields_deserializes_with_defaults() {
        let legacy = r#"{
            "active_theme_id": "nord",
            "syntax_mode": "att",
            "diagnostics_prompt_suppressed": true,
            "diagnostics_opt_in": false,
            "diagnostics_endpoint": null
        }"#;
        let parsed: GuiConfig = serde_json::from_str(legacy).expect("parse legacy gui.json");
        assert_eq!(parsed.active_theme_id, "nord");
        assert_eq!(parsed.syntax_mode, "att");
        assert_eq!(parsed.keybind_preset, "fulgurite");
        assert_eq!(parsed.default_ir_tier, "mir");
        assert_eq!(parsed.default_string_min_len, 4);
        assert_eq!(parsed.mono_font_family, "JetBrains Mono");
    }

    #[test]
    fn diagnostic_payload_contains_zero_pii_keys() {
        let funcs = vec![
            FunctionInfo {
                entry: Va(0x401000),
                name: Some("secret_proprietary_name".into()),
                blocks: 4,
                code_bytes: 96,
                status: Status::Declared,
                confidence: 1.0,
                bucket: Bucket::Certain,
                found_by: "seeds".into(),
                evidence: vec!["/home/user/secret.bin".into()],
                unresolved_jumps: false,
                no_return: Vec::new(),
            },
            FunctionInfo {
                entry: Va(0x401100),
                name: None,
                blocks: 2,
                code_bytes: 32,
                status: Status::Inferred,
                confidence: 0.85,
                bucket: Bucket::Strong,
                found_by: "cfg.calls".into(),
                evidence: Vec::new(),
                unresolved_jumps: true,
                no_return: vec!["calls exit".into()],
            },
        ];

        let sha = "a".repeat(64);
        let edits = HumanEdits {
            rejected_by_pass: ProvenanceCounts {
                cfg_prologue: 2,
                ..Default::default()
            },
            renamed_by_pass: ProvenanceCounts {
                cfg_calls: 1,
                ..Default::default()
            },
            rejected_by_bucket: ConfidenceHistogram {
                weak: 1,
                guess: 1,
                ..Default::default()
            },
            renamed_by_bucket: ConfidenceHistogram {
                strong: 1,
                ..Default::default()
            },
        };
        let report = DiagnosticReport::from_analysis(
            sha.clone(),
            Format::Elf,
            ArchId::X86_64,
            true,
            &funcs,
            120,
            edits,
        );
        let json = report.to_pretty_json();

        // Must never leak symbol names, paths, addresses, hostnames, usernames, or locale.
        for forbidden in [
            "secret_proprietary_name",
            "/home/user",
            "401000",
            "401100",
            "hostname",
            "username",
            "path",
            "locale",
            "timezone",
        ] {
            assert!(
                !json.contains(forbidden),
                "diagnostic payload leaked forbidden token {forbidden:?}: {json}"
            );
        }

        assert_eq!(report.binary_sha256, sha);
        assert_eq!(report.function_count_bucket, SizeBucket::B1_10);
        assert_eq!(report.confidence_histogram.certain, 1);
        assert_eq!(report.confidence_histogram.strong, 1);
        assert_eq!(report.provenance_counts.seeds, 1);
        assert_eq!(report.provenance_counts.cfg_calls, 1);
        assert_eq!(report.unresolved_indirect_jumps, 1);
        assert_eq!(report.no_return_functions, 1);
        assert_eq!(report.analysis_ms_bucket, LatencyBucket::Ms50_250);
        assert_eq!(report.human_edits, edits);
    }

    #[test]
    fn effective_endpoint_uses_default_custom_and_env_override() {
        let mut cfg = GuiConfig::default();
        assert_eq!(
            cfg.effective_endpoint_with_env(None).as_deref(),
            Some(DEFAULT_DIAGNOSTICS_ENDPOINT)
        );
        cfg.diagnostics_endpoint = Some("https://custom.example/report".into());
        assert_eq!(
            cfg.effective_endpoint_with_env(None).as_deref(),
            Some("https://custom.example/report")
        );
        assert_eq!(
            cfg.effective_endpoint_with_env(Some("https://env.example/report".into()))
                .as_deref(),
            Some("https://env.example/report")
        );
        assert_eq!(cfg.effective_endpoint_with_env(Some("off".into())), None);
        assert_eq!(cfg.effective_endpoint_with_env(Some("NONE".into())), None);
    }
}
