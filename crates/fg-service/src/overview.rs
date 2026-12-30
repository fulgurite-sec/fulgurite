// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Binary overview, header fields with file-offset spans, loader-truth segments
//! vs advisory sections, mitigations (checksec), and anomalies.

use crate::Session;
use fg_core::{Anomaly, ArchId, Bitness, Endian, FileOffset, Perms, Sha256, Span, Va};
use fg_loader::{BinaryKind, Format, FormatMetadata, MitigationReport};
use serde::Serialize;

/// One structured header field with its exact file-byte provenance span.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HeaderField {
    /// Logical header group (e.g. `"ELF Header"`, `"DOS Header"`, `"COFF"`, `"Optional"`).
    pub group: String,
    /// Field name (e.g. `"e_entry"`, `"e_lfanew"`, `"DllCharacteristics"`).
    pub name: String,
    /// Formatted display value.
    pub value: String,
    /// File-byte span where this field was read from, if known.
    pub span: Option<Span>,
}

/// Summary of a mapped segment (loader truth) or advisory section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegionOverview {
    /// Segment or section name.
    pub name: String,
    /// Virtual address (`None` for non-allocated sections).
    pub va: Option<Va>,
    /// Size in memory.
    pub mem_size: u64,
    /// File offset.
    pub file_offset: FileOffset,
    /// Bytes taken from the file.
    pub file_size: u64,
    /// Memory permissions.
    pub perms: Perms,
    /// True when both writable and executable (security warning highlight).
    pub rwx: bool,
    /// Header bytes that defined this entry.
    pub defined_by: Span,
}

/// Complete binary overview for the GUI Overview tab and headless reports.
#[derive(Clone, Debug, Serialize)]
pub struct OverviewReport {
    /// Container format (`Elf` or `Pe`).
    pub format: Format,
    /// Architecture.
    pub arch: ArchId,
    /// Pointer width.
    pub bitness: Bitness,
    /// Byte order.
    pub endian: Endian,
    /// File kind (PIE, fixed executable, shared object, etc.).
    pub binary_kind: BinaryKind,
    /// Entry point VA and its header span, if present.
    pub entry: Option<Va>,
    /// Total file size in bytes.
    pub file_size: u64,
    /// Content SHA-256 digest of the raw file bytes.
    pub sha256: Sha256,
    /// Build ID (GNU build-id or PDB GUID+age), if present.
    pub build_id: Option<String>,
    /// True if no static/COFF symbol table is present.
    pub is_stripped: bool,
    /// Imported shared libraries in load order.
    pub libraries: Vec<String>,
    /// Loader-truth mapped segments.
    pub segments: Vec<RegionOverview>,
    /// Advisory section headers.
    pub sections: Vec<RegionOverview>,
    /// Exploit-mitigation report (checksec) with evidence.
    pub mitigations: MitigationReport,
    /// Malformed/unusual format anomalies.
    pub anomalies: Vec<Anomaly>,
    /// Key format header fields with file offsets.
    pub header_fields: Vec<HeaderField>,
    /// Total defined/imported symbols.
    pub symbol_count: usize,
    /// Imported symbol count.
    pub import_count: usize,
    /// Exported symbol count.
    pub export_count: usize,
    /// Recovered function count, if analysis has already run.
    pub function_count: Option<usize>,
    /// Total recovered basic block count, if analysis has already run.
    pub block_count: Option<usize>,
}

/// Builds an [`OverviewReport`] without forcing full CFG analysis if it has not
/// run yet (so opening a binary shows Overview immediately).
pub fn build(session: &Session) -> OverviewReport {
    let bin = session.binary();
    let segments = bin
        .segments
        .iter()
        .map(|s| RegionOverview {
            name: s.name.clone(),
            va: Some(s.va),
            mem_size: s.mem_size,
            file_offset: s.file_offset,
            file_size: s.file_size,
            perms: s.perms,
            rwx: s.perms.write && s.perms.execute,
            defined_by: s.defined_by,
        })
        .collect();
    let sections = bin
        .sections
        .iter()
        .map(|s| RegionOverview {
            name: s.name.clone(),
            va: s.va,
            mem_size: s.size,
            file_offset: s.file_offset,
            file_size: s.file_size,
            perms: s.perms,
            rwx: s.perms.write && s.perms.execute,
            defined_by: s.defined_by,
        })
        .collect();

    let header_fields = extract_header_fields(&bin.metadata);
    let (function_count, block_count) = session.cached_cfg_counts();

    OverviewReport {
        format: bin.format,
        arch: bin.arch,
        bitness: bin.bitness,
        endian: bin.endian,
        binary_kind: bin.kind,
        entry: bin.entry.as_ref().map(|e| e.value),
        file_size: bin.file_size,
        sha256: session.sha256(),
        build_id: bin.build_id.as_ref().map(|b| b.value.clone()),
        is_stripped: bin.is_stripped(),
        libraries: bin.libraries.iter().map(|l| l.value.clone()).collect(),
        segments,
        sections,
        mitigations: bin.mitigations.clone(),
        anomalies: bin.anomalies.clone(),
        header_fields,
        symbol_count: bin.symbols.len(),
        import_count: bin.imports().count(),
        export_count: bin.exports().count(),
        function_count,
        block_count,
    }
}

fn field(group: &str, name: &str, value: String, span: Option<Span>) -> HeaderField {
    HeaderField {
        group: group.to_string(),
        name: name.to_string(),
        value,
        span,
    }
}

fn extract_header_fields(meta: &FormatMetadata) -> Vec<HeaderField> {
    let mut out = Vec::new();
    match meta {
        FormatMetadata::Elf(elf) => {
            let h = &elf.header;
            out.push(field(
                "ELF Header",
                "EI_CLASS",
                format!("{}", h.ident.class.value),
                Some(h.ident.class.span),
            ));
            out.push(field(
                "ELF Header",
                "EI_DATA",
                format!("{}", h.ident.data.value),
                Some(h.ident.data.span),
            ));
            out.push(field(
                "ELF Header",
                "e_type",
                format!("{:#x}", h.e_type.value),
                Some(h.e_type.span),
            ));
            out.push(field(
                "ELF Header",
                "e_machine",
                format!("{:#x}", h.e_machine.value),
                Some(h.e_machine.span),
            ));
            out.push(field(
                "ELF Header",
                "e_entry",
                format!("{:#x}", h.e_entry.value),
                Some(h.e_entry.span),
            ));
            out.push(field(
                "ELF Header",
                "e_phoff",
                format!("{:#x}", h.e_phoff.value),
                Some(h.e_phoff.span),
            ));
            out.push(field(
                "ELF Header",
                "e_shoff",
                format!("{:#x}", h.e_shoff.value),
                Some(h.e_shoff.span),
            ));
            out.push(field(
                "ELF Header",
                "e_phnum",
                format!("{}", elf.phnum),
                Some(h.e_phnum.span),
            ));
            out.push(field(
                "ELF Header",
                "e_shnum",
                format!("{}", elf.shnum),
                Some(h.e_shnum.span),
            ));
            if let Some(interp) = &elf.interpreter {
                out.push(field(
                    "ELF Program",
                    "PT_INTERP",
                    interp.value.clone(),
                    Some(interp.span),
                ));
            }
        }
        FormatMetadata::Pe(pe) => {
            out.push(field(
                "DOS Header",
                "e_magic",
                format!("{:#06x}", pe.dos.e_magic.value),
                Some(pe.dos.e_magic.span),
            ));
            out.push(field(
                "DOS Header",
                "e_lfanew",
                format!("{:#x}", pe.dos.e_lfanew.value),
                Some(pe.dos.e_lfanew.span),
            ));
            out.push(field(
                "COFF Header",
                "Machine",
                format!("{:#06x}", pe.file_header.machine.value),
                Some(pe.file_header.machine.span),
            ));
            out.push(field(
                "COFF Header",
                "NumberOfSections",
                format!("{}", pe.file_header.number_of_sections.value),
                Some(pe.file_header.number_of_sections.span),
            ));
            out.push(field(
                "COFF Header",
                "Characteristics",
                format!("{:#06x}", pe.file_header.characteristics.value),
                Some(pe.file_header.characteristics.span),
            ));
            out.push(field(
                "Optional Header",
                "Magic",
                format!("{:#06x}", pe.optional.magic.value),
                Some(pe.optional.magic.span),
            ));
            out.push(field(
                "Optional Header",
                "ImageBase",
                format!("{:#x}", pe.optional.image_base.value),
                Some(pe.optional.image_base.span),
            ));
            out.push(field(
                "Optional Header",
                "AddressOfEntryPoint",
                format!("{:#x}", pe.optional.address_of_entry_point.value),
                Some(pe.optional.address_of_entry_point.span),
            ));
            out.push(field(
                "Optional Header",
                "DllCharacteristics",
                format!("{:#06x}", pe.optional.dll_characteristics.value),
                Some(pe.optional.dll_characteristics.span),
            ));
            out.push(field(
                "Optional Header",
                "Subsystem",
                format!("{:#x}", pe.optional.subsystem.value),
                Some(pe.optional.subsystem.span),
            ));
        }
        _ => {}
    }
    out
}
