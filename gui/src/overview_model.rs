// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust `QAbstractListModel`s for the Binary Overview & Checksec tab:
//! - `MitigationListModel` (exploit mitigations with verbatim evidence & byte spans)
//! - `RegionListModel` (loader-truth segments vs advisory sections, highlighting RWX)
//! - `HeaderFieldListModel` (format header fields with exact file-byte spans)
//! - `AnomalyListModel` (malformed/suspicious format anomalies with OS loader behavior)

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!(<QtCore/QAbstractListModel>);
        type QAbstractListModel;

        include!("cxx-qt-lib/qbytearray.h");
        type QByteArray = cxx_qt_lib::QByteArray;

        include!("cxx-qt-lib/qhash.h");
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;

        include!("cxx-qt-lib/qmodelindex.h");
        type QModelIndex = cxx_qt_lib::QModelIndex;

        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;

        include!("cxx-qt-lib/qvariant.h");
        type QVariant = cxx_qt_lib::QVariant;
    }

    #[auto_cxx_name]
    unsafe extern "RustQt" {
        // ==================== MitigationListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type MitigationListModel = super::MitigationListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut MitigationListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut MitigationListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &MitigationListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &MitigationListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &MitigationListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut MitigationListModel>);

        // ==================== RegionListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(QString, active_kind)]
        #[qproperty(i32, segment_count)]
        #[qproperty(i32, section_count)]
        #[qproperty(i32, rwx_count)]
        type RegionListModel = super::RegionListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut RegionListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut RegionListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &RegionListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &RegionListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &RegionListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut RegionListModel>);

        /// Switches between `"segments"` (loader truth) and `"sections"` (advisory).
        #[qinvokable]
        fn set_region_kind(self: Pin<&mut RegionListModel>, kind: QString);

        // ==================== HeaderFieldListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type HeaderFieldListModel = super::HeaderFieldListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut HeaderFieldListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut HeaderFieldListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &HeaderFieldListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &HeaderFieldListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &HeaderFieldListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut HeaderFieldListModel>);

        // ==================== AnomalyListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type AnomalyListModel = super::AnomalyListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut AnomalyListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut AnomalyListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &AnomalyListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &AnomalyListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &AnomalyListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut AnomalyListModel>);
    }
}

use crate::hub::{
    AnomalyRowData, HeaderFieldRowData, MitigationRowData, OverviewSnapshot, OverviewSummaryData,
    RegionRowData, SymbolRowData, format_bytes, hub,
};
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use fg_service::core::{Bitness, Endian, Perms, Severity, Span};
use fg_service::loader::{
    Format, LoadedBinary, SymbolBinding, SymbolKind, SymbolTable, Verdict as MitVerdict,
};
use fg_service::overview::{OverviewReport, RegionOverview};
use std::pin::Pin;

const USER_ROLE: i32 = 256;

fn qvar_str(s: &str) -> QVariant {
    QVariant::from(&QString::from(s))
}

fn qvar_bool(b: bool) -> QVariant {
    QVariant::from(&b)
}

fn format_span(span: Option<Span>) -> (String, String) {
    match span {
        Some(s) if s.len > 0 => (
            format!("0x{:x} (+{} B)", s.offset.0, s.len),
            format!("off:0x{:x}", s.offset.0),
        ),
        Some(s) => (
            format!("0x{:x}", s.offset.0),
            format!("off:0x{:x}", s.offset.0),
        ),
        None => (String::new(), String::new()),
    }
}

fn format_perms(perms: Perms) -> String {
    format!(
        "{}{}{}",
        if perms.read { 'R' } else { '-' },
        if perms.write { 'W' } else { '-' },
        if perms.execute { 'X' } else { '-' }
    )
}

fn build_region_row(r: &RegionOverview) -> RegionRowData {
    let (defined_by_label, defined_by_query) = format_span(Some(r.defined_by));
    RegionRowData {
        name: if r.name.is_empty() {
            "(unnamed)".to_string()
        } else {
            r.name.clone()
        },
        va_hex: match r.va {
            Some(va) => format!("0x{:x}", va.0),
            None => "unmapped".to_string(),
        },
        mem_size_text: format_bytes(r.mem_size),
        file_offset_hex: format!("0x{:x}", r.file_offset.0),
        file_offset_query: format!("off:0x{:x}", r.file_offset.0),
        file_size_text: format_bytes(r.file_size),
        perms_text: format_perms(r.perms),
        is_rwx: r.rwx,
        defined_by_label,
        defined_by_query,
    }
}

/// Converts an `fg_service::overview::OverviewReport` into a ready-to-render
/// [`OverviewSnapshot`] for `AppHub`.
#[must_use]
pub fn build_overview_snapshot(report: &OverviewReport) -> OverviewSnapshot {
    let format_name = match report.format {
        Format::Elf => "ELF",
        Format::Pe => "PE",
        _ => "Binary",
    };
    let bit_str = match report.bitness {
        Bitness::Bits32 => "32-bit",
        Bitness::Bits64 => "64-bit",
    };
    let endian_str = match report.endian {
        Endian::Little => "LE",
        Endian::Big => "BE",
    };

    let segments: Vec<RegionRowData> = report.segments.iter().map(build_region_row).collect();
    let sections: Vec<RegionRowData> = report.sections.iter().map(build_region_row).collect();
    let rwx_count = segments
        .iter()
        .filter(|r| r.is_rwx)
        .count()
        .max(sections.iter().filter(|r| r.is_rwx).count());

    let mitigations: Vec<MitigationRowData> = report
        .mitigations
        .all()
        .into_iter()
        .map(|m| {
            let (verdict_label, verdict_tier) = match m.verdict {
                MitVerdict::Enabled => ("ENABLED", "good"),
                MitVerdict::Partial => ("PARTIAL", "warn"),
                MitVerdict::Disabled => ("DISABLED", "bad"),
                MitVerdict::NotApplicable => ("N/A", "muted"),
                MitVerdict::Unknown => ("UNKNOWN", "muted"),
                _ => ("UNKNOWN", "muted"),
            };
            let mut primary_span: Option<Span> = None;
            let evidence_lines: Vec<String> = m
                .evidence
                .iter()
                .map(|ev| {
                    if primary_span.is_none() && ev.span.is_some() {
                        primary_span = ev.span;
                    }
                    match ev.span {
                        Some(sp) => {
                            format!("• {}  [file 0x{:x}, {} B]", ev.text, sp.offset.0, sp.len)
                        }
                        None => format!("• {}", ev.text),
                    }
                })
                .collect();
            let (span_label, span_query) = format_span(primary_span);
            MitigationRowData {
                name: m.name.to_string(),
                verdict_label,
                verdict_tier,
                summary: m.summary.clone(),
                why_it_matters: m.why_it_matters.to_string(),
                evidence_text: if evidence_lines.is_empty() {
                    "No header byte evidence recorded.".to_string()
                } else {
                    evidence_lines.join("\n")
                },
                span_query,
                span_label,
            }
        })
        .collect();

    let headers: Vec<HeaderFieldRowData> = report
        .header_fields
        .iter()
        .map(|h| {
            let (span_label, span_query) = format_span(h.span);
            HeaderFieldRowData {
                group: h.group.clone(),
                name: h.name.clone(),
                value: h.value.clone(),
                span_label,
                span_query,
            }
        })
        .collect();

    let anomalies: Vec<AnomalyRowData> = report
        .anomalies
        .iter()
        .map(|a| {
            let (severity_label, severity_tier) = match a.severity {
                Severity::Error => ("ERROR", "bad"),
                Severity::Warning => ("WARN", "warn"),
                Severity::Info => ("INFO", "info"),
            };
            let (span_label, span_query) = format_span(a.span);
            AnomalyRowData {
                severity_label,
                severity_tier,
                code: a.code.to_string(),
                message: a.message.clone(),
                os_behaviour: a.os_behaviour.clone().unwrap_or_default(),
                span_label,
                span_query,
            }
        })
        .collect();

    let summary = OverviewSummaryData {
        format_name: format_name.to_string(),
        arch_text: format!("{} · {} {}", report.arch, bit_str, endian_str),
        binary_kind: report.binary_kind.name().to_string(),
        entry_hex: report
            .entry
            .map(|va| format!("0x{:x}", va.0))
            .unwrap_or_default(),
        file_size_text: format!(
            "{} ({} B)",
            format_bytes(report.file_size),
            report.file_size
        ),
        sha256_hex: report.sha256.to_string(),
        build_id: report.build_id.clone().unwrap_or_default(),
        is_stripped: report.is_stripped,
        libraries_text: if report.libraries.is_empty() {
            "None (static or no dynamic dependencies)".to_string()
        } else {
            report.libraries.join("  ·  ")
        },
        library_count: report.libraries.len() as i32,
        symbol_count: report.symbol_count as i32,
        import_count: report.import_count as i32,
        export_count: report.export_count as i32,
        rwx_count: rwx_count as i32,
        anomaly_count: anomalies.len() as i32,
        function_count_text: report
            .function_count
            .map_or_else(|| "…".to_string(), |n| n.to_string()),
        block_count_text: report
            .block_count
            .map_or_else(|| "…".to_string(), |n| n.to_string()),
    };

    OverviewSnapshot {
        summary,
        mitigations,
        segments,
        sections,
        headers,
        anomalies,
    }
}

/// Extracts compact searchable symbol/import/export rows from a loaded binary.
#[must_use]
pub fn build_symbol_rows(bin: &LoadedBinary) -> Vec<SymbolRowData> {
    bin.symbols
        .iter()
        .map(|s| {
            let is_import = s.is_import();
            let is_export = s.is_export();
            let is_func = matches!(s.kind, SymbolKind::Function | SymbolKind::IndirectFunction);
            let is_static = matches!(
                s.table,
                SymbolTable::Static | SymbolTable::Coff | SymbolTable::GoPclntab
            );
            let is_dynamic = matches!(
                s.table,
                SymbolTable::Dynamic
                    | SymbolTable::Imports
                    | SymbolTable::DelayImports
                    | SymbolTable::Exports
            );
            let table_label = match s.table {
                SymbolTable::Dynamic => "dynsym",
                SymbolTable::Static => "symtab",
                SymbolTable::Imports => "Imports",
                SymbolTable::DelayImports => "DelayImp",
                SymbolTable::Exports => "Exports",
                SymbolTable::Coff => "COFF",
                SymbolTable::GoPclntab => "GoPclntab",
                _ => "other",
            };
            let kind_label = match s.kind {
                SymbolKind::Function => "FUNC",
                SymbolKind::IndirectFunction => "IFUNC",
                SymbolKind::Object => "OBJ",
                SymbolKind::Section => "SECT",
                SymbolKind::File => "FILE",
                SymbolKind::Common => "COMMON",
                SymbolKind::Tls => "TLS",
                SymbolKind::NoType => "NOTYPE",
                _ => "OTHER",
            };
            let binding_label = match s.binding {
                SymbolBinding::Global => "GLOBAL",
                SymbolBinding::Local => "LOCAL",
                SymbolBinding::Weak => "WEAK",
                SymbolBinding::Unique => "UNIQUE",
                _ => "OTHER",
            };
            let category = if is_import {
                "import"
            } else if is_export {
                "export"
            } else if is_func {
                "func"
            } else {
                "data"
            };
            let mut detail_parts = Vec::new();
            if let Some(lib) = &s.library {
                detail_parts.push(lib.clone());
            } else if let Some(ver) = &s.version
                && let Some(lib) = &ver.library
            {
                detail_parts.push(lib.clone());
            }
            if let Some(ord) = s.ordinal {
                detail_parts.push(format!("#{ord}"));
            }
            if let Some(fwd) = &s.forwarder {
                detail_parts.push(format!("-> {fwd}"));
            }
            if !s.defined && detail_parts.is_empty() {
                detail_parts.push("UND".to_string());
            }
            let va = s.va.0;
            let va_hex = if va != 0 {
                format!("0x{va:x}")
            } else {
                String::new()
            };
            let size_text = if s.size > 0 {
                format_bytes(s.size)
            } else {
                "—".to_string()
            };

            SymbolRowData {
                name: s.display_name(),
                va,
                va_hex,
                size: s.size,
                size_text,
                table_label,
                category,
                is_import,
                is_export,
                is_func,
                is_static,
                is_dynamic,
                kind_label,
                binding_label,
                detail: detail_parts.join(" · "),
            }
        })
        .collect()
}

// ==================== MitigationListModel ====================

#[derive(Default)]
pub struct MitigationListModelRust {
    row_total: i32,
    rows: Vec<MitigationRowData>,
}

impl qobject::MitigationListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row_idx) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(r) = self.rust().rows.get(row_idx) else {
            return QVariant::default();
        };
        match role - USER_ROLE {
            0 => qvar_str(&r.name),
            1 => qvar_str(r.verdict_label),
            2 => qvar_str(r.verdict_tier),
            3 => qvar_str(&r.summary),
            4 => qvar_str(&r.why_it_matters),
            5 => qvar_str(&r.evidence_text),
            6 => qvar_str(&r.span_query),
            7 => qvar_str(&r.span_label),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("name"));
        roles.insert(USER_ROLE + 1, QByteArray::from("verdictLabel"));
        roles.insert(USER_ROLE + 2, QByteArray::from("verdictTier"));
        roles.insert(USER_ROLE + 3, QByteArray::from("summary"));
        roles.insert(USER_ROLE + 4, QByteArray::from("whyItMatters"));
        roles.insert(USER_ROLE + 5, QByteArray::from("evidenceText"));
        roles.insert(USER_ROLE + 6, QByteArray::from("spanQuery"));
        roles.insert(USER_ROLE + 7, QByteArray::from("spanLabel"));
        roles
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let rows = hub()
            .overview
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|o| o.mitigations.clone()))
            .unwrap_or_default();
        let total = rows.len() as i32;
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rows = rows;
        self.as_mut().end_reset_model();
        self.as_mut().set_row_total(total);
    }
}

// ==================== RegionListModel ====================

pub struct RegionListModelRust {
    active_kind: QString,
    segment_count: i32,
    section_count: i32,
    rwx_count: i32,
    segments: Vec<RegionRowData>,
    sections: Vec<RegionRowData>,
}

impl Default for RegionListModelRust {
    fn default() -> Self {
        Self {
            active_kind: QString::from("segments"),
            segment_count: 0,
            section_count: 0,
            rwx_count: 0,
            segments: Vec::new(),
            sections: Vec::new(),
        }
    }
}

impl RegionListModelRust {
    fn active_slice(&self) -> &[RegionRowData] {
        if self.active_kind.to_string() == "sections" {
            &self.sections
        } else {
            &self.segments
        }
    }
}

impl qobject::RegionListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().active_slice().len() as i32
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row_idx) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(r) = self.rust().active_slice().get(row_idx) else {
            return QVariant::default();
        };
        match role - USER_ROLE {
            0 => qvar_str(&r.name),
            1 => qvar_str(&r.va_hex),
            2 => qvar_str(&r.mem_size_text),
            3 => qvar_str(&r.file_offset_hex),
            4 => qvar_str(&r.file_offset_query),
            5 => qvar_str(&r.file_size_text),
            6 => qvar_str(&r.perms_text),
            7 => qvar_bool(r.is_rwx),
            8 => qvar_str(&r.defined_by_label),
            9 => qvar_str(&r.defined_by_query),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("name"));
        roles.insert(USER_ROLE + 1, QByteArray::from("vaHex"));
        roles.insert(USER_ROLE + 2, QByteArray::from("memSizeText"));
        roles.insert(USER_ROLE + 3, QByteArray::from("fileOffsetHex"));
        roles.insert(USER_ROLE + 4, QByteArray::from("fileOffsetQuery"));
        roles.insert(USER_ROLE + 5, QByteArray::from("fileSizeText"));
        roles.insert(USER_ROLE + 6, QByteArray::from("permsText"));
        roles.insert(USER_ROLE + 7, QByteArray::from("isRwx"));
        roles.insert(USER_ROLE + 8, QByteArray::from("definedByLabel"));
        roles.insert(USER_ROLE + 9, QByteArray::from("definedByQuery"));
        roles
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let (segments, sections, rwx) = hub()
            .overview
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .map(|o| (o.segments.clone(), o.sections.clone(), o.summary.rwx_count))
            })
            .unwrap_or_default();
        let seg_count = segments.len() as i32;
        let sec_count = sections.len() as i32;
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.segments = segments;
            r.sections = sections;
        }
        self.as_mut().end_reset_model();
        self.as_mut().set_segment_count(seg_count);
        self.as_mut().set_section_count(sec_count);
        self.as_mut().set_rwx_count(rwx);
    }

    pub fn set_region_kind(mut self: Pin<&mut Self>, kind: QString) {
        let next = if kind.to_string() == "sections" {
            "sections"
        } else {
            "segments"
        };
        if self.active_kind().to_string() == next {
            return;
        }
        self.as_mut().begin_reset_model();
        self.as_mut().set_active_kind(QString::from(next));
        self.as_mut().end_reset_model();
    }
}

// ==================== HeaderFieldListModel ====================

#[derive(Default)]
pub struct HeaderFieldListModelRust {
    row_total: i32,
    rows: Vec<HeaderFieldRowData>,
}

impl qobject::HeaderFieldListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row_idx) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(r) = self.rust().rows.get(row_idx) else {
            return QVariant::default();
        };
        match role - USER_ROLE {
            0 => qvar_str(&r.group),
            1 => qvar_str(&r.name),
            2 => qvar_str(&r.value),
            3 => qvar_str(&r.span_label),
            4 => qvar_str(&r.span_query),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("group"));
        roles.insert(USER_ROLE + 1, QByteArray::from("name"));
        roles.insert(USER_ROLE + 2, QByteArray::from("value"));
        roles.insert(USER_ROLE + 3, QByteArray::from("spanLabel"));
        roles.insert(USER_ROLE + 4, QByteArray::from("spanQuery"));
        roles
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let rows = hub()
            .overview
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|o| o.headers.clone()))
            .unwrap_or_default();
        let total = rows.len() as i32;
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rows = rows;
        self.as_mut().end_reset_model();
        self.as_mut().set_row_total(total);
    }
}

// ==================== AnomalyListModel ====================

#[derive(Default)]
pub struct AnomalyListModelRust {
    row_total: i32,
    rows: Vec<AnomalyRowData>,
}

impl qobject::AnomalyListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row_idx) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(r) = self.rust().rows.get(row_idx) else {
            return QVariant::default();
        };
        match role - USER_ROLE {
            0 => qvar_str(r.severity_label),
            1 => qvar_str(r.severity_tier),
            2 => qvar_str(&r.code),
            3 => qvar_str(&r.message),
            4 => qvar_str(&r.os_behaviour),
            5 => qvar_str(&r.span_label),
            6 => qvar_str(&r.span_query),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("severityLabel"));
        roles.insert(USER_ROLE + 1, QByteArray::from("severityTier"));
        roles.insert(USER_ROLE + 2, QByteArray::from("code"));
        roles.insert(USER_ROLE + 3, QByteArray::from("message"));
        roles.insert(USER_ROLE + 4, QByteArray::from("osBehaviour"));
        roles.insert(USER_ROLE + 5, QByteArray::from("spanLabel"));
        roles.insert(USER_ROLE + 6, QByteArray::from("spanQuery"));
        roles
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let rows = hub()
            .overview
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|o| o.anomalies.clone()))
            .unwrap_or_default();
        let total = rows.len() as i32;
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rows = rows;
        self.as_mut().end_reset_model();
        self.as_mut().set_row_total(total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_service::Session;
    use fg_service::core::{Anomaly, ArchId, Evidence, FileOffset, Sha256, Va};
    use fg_service::loader::{BinaryKind, Mitigation, MitigationReport};
    use fg_service::overview::HeaderField;

    #[test]
    fn overview_snapshot_formats_mitigations_rwx_and_anomalies() {
        let pie = Mitigation::new(
            "PIE",
            MitVerdict::Enabled,
            "ET_DYN with DF_1_PIE",
            vec![Evidence::at("e_type = ET_DYN", Span::new(16, 2))],
            "ASLR for code",
        );
        let nx = Mitigation::new(
            "NX",
            MitVerdict::Disabled,
            "PT_GNU_STACK is RWX",
            vec![Evidence::at("p_flags = RWX", Span::new(0x120, 4))],
            "Non-executable stack",
        );
        let relro = Mitigation::new(
            "RELRO",
            MitVerdict::Partial,
            "PT_GNU_RELRO without BIND_NOW",
            Vec::new(),
            "GOT protection",
        );
        let canary = Mitigation::new("Canary", MitVerdict::Enabled, "found", Vec::new(), "stack");
        let fortify = Mitigation::new(
            "FORTIFY",
            MitVerdict::NotApplicable,
            "none",
            Vec::new(),
            "bounds",
        );
        let report = OverviewReport {
            format: Format::Elf,
            arch: ArchId::X86_64,
            bitness: Bitness::Bits64,
            endian: Endian::Little,
            binary_kind: BinaryKind::PieExecutable,
            entry: Some(Va(0x1040)),
            file_size: 4096,
            sha256: Sha256::digest(b"test"),
            build_id: Some("deadbeef".into()),
            is_stripped: true,
            libraries: vec!["libc.so.6".into()],
            segments: vec![RegionOverview {
                name: "LOAD #0".into(),
                va: Some(Va(0x1000)),
                mem_size: 0x1000,
                file_offset: FileOffset(0),
                file_size: 0x800,
                perms: Perms {
                    read: true,
                    write: true,
                    execute: true,
                },
                rwx: true,
                defined_by: Span::new(0x40, 56),
            }],
            sections: Vec::new(),
            mitigations: MitigationReport::new(pie, nx, relro, canary, fortify),
            anomalies: vec![
                Anomaly::new(Severity::Warning, "elf.rwx", "RWX segment detected")
                    .at(Span::new(0x40, 56))
                    .os("Linux maps segment RWX"),
            ],
            header_fields: vec![HeaderField {
                group: "ELF Header".into(),
                name: "e_entry".into(),
                value: "0x1040".into(),
                span: Some(Span::new(24, 8)),
            }],
            symbol_count: 10,
            import_count: 3,
            export_count: 1,
            function_count: Some(12),
            block_count: Some(48),
        };

        let snap = build_overview_snapshot(&report);
        assert_eq!(snap.summary.format_name, "ELF");
        assert_eq!(snap.summary.entry_hex, "0x1040");
        assert_eq!(snap.summary.rwx_count, 1);
        assert_eq!(snap.summary.anomaly_count, 1);
        assert_eq!(snap.summary.function_count_text, "12");
        assert_eq!(snap.mitigations[0].verdict_label, "ENABLED");
        assert_eq!(snap.mitigations[0].span_query, "off:0x10");
        assert_eq!(snap.mitigations[1].verdict_tier, "bad");
        assert_eq!(snap.mitigations[1].span_query, "off:0x120");
        assert_eq!(snap.mitigations[2].verdict_tier, "warn");
        assert_eq!(snap.segments[0].perms_text, "RWX");
        assert!(snap.segments[0].is_rwx);
        assert_eq!(snap.anomalies[0].severity_label, "WARN");
        assert_eq!(snap.anomalies[0].span_query, "off:0x40");
        assert_eq!(snap.headers[0].span_query, "off:0x18");
    }

    #[test]
    fn overview_and_symbols_populate_from_real_elf_binary() {
        let path = std::path::Path::new("/bin/true");
        if !path.exists() {
            return;
        }
        let session = Session::open(path).expect("open /bin/true");
        let snap = build_overview_snapshot(&session.overview());
        assert!(!snap.mitigations.is_empty());
        assert!(!snap.segments.is_empty());
        assert!(!snap.headers.is_empty());
        let syms = build_symbol_rows(session.binary());
        assert!(!syms.is_empty());
    }
}
