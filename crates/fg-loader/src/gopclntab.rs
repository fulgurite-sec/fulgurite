// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Go runtime PC/line function table (`pclntab`) parser.
//!
//! Go binaries embed a read-only `pclntab` (`runtime.pcHeader`, `functab`,
//! `_func` records and `funcnametab`) so the Go runtime can symbolize stack
//! traces and scan stacks at run time. Because the runtime depends on it,
//! `strip` leaves it intact even when `.symtab` or COFF symbols are removed.
//!
//! Supports Go 1.2–1.15 (`0xfffffffb`), Go 1.16–1.17 (`0xfffffffa`),
//! Go 1.18–1.19 (`0xfffffff0`), and Go 1.20+ including Go 1.26+/1.27+
//! (`0xfffffff1`, where `pcHeader.textStart` is zero and `runtime.text` comes
//! from `moduledata`). Works on both ELF and PE images, with or without
//! section headers.

use crate::model::{
    Limits, RelocKind, Relocation, Section, Seed, SeedKind, Segment, Symbol, SymbolBinding,
    SymbolKind, SymbolTable,
};
use fg_core::{Anomaly, Bitness, ByteView, Endian, Severity, Span, Va};
use std::collections::{BTreeMap, HashMap};

const MAGIC_GO12: u32 = 0xffff_fffb;
const MAGIC_GO116: u32 = 0xffff_fffa;
const MAGIC_GO118: u32 = 0xffff_fff0;
const MAGIC_GO120: u32 = 0xffff_fff1;

/// Function seeds and symbols recovered from a Go `pclntab`.
pub(crate) struct GoPclntab {
    pub seeds: Vec<Seed>,
    pub symbols: Vec<Symbol>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    Go12,
    Go116,
    Go118,
    Go120,
}

impl Version {
    fn from_magic(magic: u32) -> Option<Version> {
        match magic {
            MAGIC_GO12 => Some(Version::Go12),
            MAGIC_GO116 => Some(Version::Go116),
            MAGIC_GO118 => Some(Version::Go118),
            MAGIC_GO120 => Some(Version::Go120),
            _ => None,
        }
    }

    fn is_118_plus(self) -> bool {
        matches!(self, Version::Go118 | Version::Go120)
    }

    fn field_size(self, word: u8) -> u8 {
        if self.is_118_plus() { 4 } else { word }
    }
}

/// Counts problems per code so a damaged table emits one anomaly per kind of
/// problem, with the first location and the count.
#[derive(Default)]
struct Report {
    seen: BTreeMap<&'static str, (Severity, String, Option<Span>, u64)>,
}

impl Report {
    fn add(&mut self, sev: Severity, code: &'static str, msg: String, at: Option<Span>) {
        self.seen.entry(code).or_insert((sev, msg, at, 0)).3 += 1;
    }

    fn finish(self, out: &mut Vec<Anomaly>) {
        for (code, (sev, msg, at, n)) in self.seen {
            let msg = if n > 1 {
                format!("{msg} (and {} more like it)", n - 1)
            } else {
                msg
            };
            let a = Anomaly::new(sev, code, msg);
            out.push(match at {
                Some(s) => a.at(s),
                None => a,
            });
        }
    }
}

struct TableSlice<'a> {
    va: u64,
    file_off: u64,
    data: &'a [u8],
    explicit: bool,
}

struct Header {
    version: Version,
    nfunc: u64,
    hdr_text_start: u64,
    funcname_off: u64,
    functab_off: u64,
    funcdata_off: u64,
}

struct TextSect {
    vaddr: u64,
    end: u64,
    baseaddr: u64,
}

struct TextMap {
    text_start: u64,
    sects: Vec<TextSect>,
}

impl TextMap {
    fn resolve(&self, off: u64, mask: u64) -> u64 {
        if self.sects.len() > 1 {
            let last = self.sects.len() - 1;
            for (i, s) in self.sects.iter().enumerate() {
                if (off >= s.vaddr && off < s.end) || (i == last && off == s.end) {
                    return s.baseaddr.wrapping_add(off.wrapping_sub(s.vaddr)) & mask;
                }
            }
        }
        self.text_start.wrapping_add(off) & mask
    }
}

/// Reads the Go `pclntab` of a loaded (non-relocatable) binary, if present.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read(
    view: &ByteView<'_>,
    bitness: Bitness,
    entry: Option<Va>,
    segments: &[Segment],
    sections: &[Section],
    symbols: &[Symbol],
    relocations: &[Relocation],
    limits: &Limits,
    anomalies: &mut Vec<Anomaly>,
) -> GoPclntab {
    let mut rep = Report::default();
    let word = bitness.word_size();
    let mask = if word == 8 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    let endian = view.endian();
    let relocs = relative_reloc_map(relocations, mask);

    let Some(table) = locate(
        view, segments, sections, symbols, word, mask, endian, &relocs, &mut rep,
    ) else {
        rep.finish(anomalies);
        return GoPclntab {
            seeds: Vec::new(),
            symbols: Vec::new(),
        };
    };

    let Some(hdr) = parse_header(&table, word, mask, endian, &relocs, &mut rep) else {
        rep.finish(anomalies);
        return GoPclntab {
            seeds: Vec::new(),
            symbols: Vec::new(),
        };
    };

    if hdr.nfunc == 0 {
        rep.finish(anomalies);
        return GoPclntab {
            seeds: Vec::new(),
            symbols: Vec::new(),
        };
    }

    let field_size = hdr.version.field_size(word);
    let fsz = u64::from(field_size);
    let max_syms = u64::from(limits.max_symbols);
    let count = if hdr.nfunc > max_syms {
        rep.add(
            Severity::Warning,
            "go.pclntab.limit",
            format!(
                "Go pclntab declares {} functions, exceeding the limit of {}; reading the first {}",
                hdr.nfunc, limits.max_symbols, limits.max_symbols
            ),
            Some(Span::new(table.file_off + 8, u64::from(word))),
        );
        max_syms
    } else {
        hdr.nfunc
    };

    // We need `count` (entry, func_off) pairs plus the following entry's PC
    // (or the trailing sentinel PC when `count == hdr.nfunc`).
    let needed_entries = count.checked_mul(2).and_then(|n| n.checked_add(1));
    let needed_bytes = needed_entries.and_then(|n| n.checked_mul(fsz));
    let functab_end = needed_bytes.and_then(|n| hdr.functab_off.checked_add(n));
    let Some(functab_end) = functab_end.filter(|&e| e <= table.data.len() as u64) else {
        rep.add(
            Severity::Warning,
            "go.pclntab.truncated",
            format!(
                "Go pclntab functab for {count} functions extends past the end of the table ({} bytes)",
                table.data.len()
            ),
            Some(Span::new(table.file_off, table.data.len() as u64)),
        );
        rep.finish(anomalies);
        return GoPclntab {
            seeds: Vec::new(),
            symbols: Vec::new(),
        };
    };
    let _ = functab_end;

    let read_ftab = |idx_field: u64| -> Option<u64> {
        let off = hdr.functab_off.checked_add(idx_field.checked_mul(fsz)?)?;
        let off_usize = usize::try_from(off).ok()?;
        let va = table.va.wrapping_add(off) & mask;
        read_uint_reloc(table.data, off_usize, va, field_size, mask, endian, &relocs)
    };

    let text_map = if hdr.version.is_118_plus() {
        let Some(first_off) = read_ftab(0) else {
            rep.add(
                Severity::Warning,
                "go.pclntab.truncated",
                "Go pclntab functab is too short for its first entry".into(),
                Some(Span::new(table.file_off, table.data.len() as u64)),
            );
            rep.finish(anomalies);
            return GoPclntab {
                seeds: Vec::new(),
                symbols: Vec::new(),
            };
        };
        // Full end offset if the sentinel fits inside the table.
        let full_end_off = hdr
            .nfunc
            .checked_mul(2)
            .and_then(&read_ftab)
            .or_else(|| read_ftab(count * 2));
        match resolve_text_map(
            view,
            &table,
            &hdr,
            first_off,
            full_end_off,
            entry,
            segments,
            sections,
            symbols,
            word,
            mask,
            endian,
            &relocs,
        ) {
            Some(m) => Some(m),
            None => {
                rep.add(
                    Severity::Warning,
                    "go.pclntab.truncated",
                    "Go pclntab textStart could not be resolved from moduledata, header or .text"
                        .into(),
                    Some(Span::new(table.file_off, 8 + 8 * u64::from(word))),
                );
                rep.finish(anomalies);
                return GoPclntab {
                    seeds: Vec::new(),
                    symbols: Vec::new(),
                };
            }
        }
    } else {
        None
    };

    let resolve_pc = |raw: u64| -> u64 {
        match &text_map {
            Some(m) => m.resolve(raw, mask),
            None => raw & mask,
        }
    };

    let mut out_seeds = Vec::new();
    let mut out_symbols = Vec::new();
    let mut sym_index = 0u32;

    for i in 0..count {
        let entry_field_off = hdr.functab_off + i * 2 * fsz;
        let entry_span = Span::new(table.file_off + entry_field_off, 2 * fsz);
        let (Some(raw_pc), Some(func_off), Some(raw_next)) = (
            read_ftab(i * 2),
            read_ftab(i * 2 + 1),
            read_ftab((i + 1) * 2),
        ) else {
            rep.add(
                Severity::Warning,
                "go.pclntab.truncated",
                format!("Go pclntab functab entry #{i} is cut off"),
                Some(entry_span),
            );
            break;
        };

        let entry_va = resolve_pc(raw_pc);
        let end_va = resolve_pc(raw_next);

        if entry_va > end_va {
            rep.add(
                Severity::Warning,
                "go.pclntab.unsorted",
                format!(
                    "Go pclntab functab is not sorted: entry #{i} ({entry_va:#x}) > next ({end_va:#x})"
                ),
                Some(entry_span),
            );
            continue;
        }

        let in_code = segments.iter().any(|s| {
            s.perms.execute
                && entry_va >= s.va.0
                && s.va.0.checked_add(s.mem_size).is_some_and(|e| end_va <= e)
        });
        if !in_code {
            rep.add(
                Severity::Info,
                "go.pclntab.outside_code",
                format!(
                    "Go pclntab function {entry_va:#x}..{end_va:#x} does not lie inside one executable segment"
                ),
                Some(entry_span),
            );
            continue;
        }

        let func_rec_off = hdr.funcdata_off.checked_add(func_off);
        let name_field_off = func_rec_off.and_then(|o| o.checked_add(fsz));
        let func_rec_len = fsz + 4;
        let name = match (func_rec_off, name_field_off) {
            (Some(rec_off), Some(nf_off))
                if nf_off
                    .checked_add(4)
                    .is_some_and(|e| e <= table.data.len() as u64) =>
            {
                let nf_usize = nf_off as usize;
                let raw_name_off = read_u32(table.data, nf_usize, endian).unwrap_or(0) as i32;
                let func_span = Span::new(table.file_off + rec_off, func_rec_len);
                if raw_name_off < 0 {
                    rep.add(
                        Severity::Warning,
                        "go.pclntab.truncated",
                        format!("Go pclntab function #{i} has negative name offset {raw_name_off}"),
                        Some(func_span),
                    );
                    (None, func_span)
                } else {
                    let abs_name = hdr.funcname_off.checked_add(raw_name_off as u64);
                    match abs_name.and_then(|o| read_cstr(table.data, o, limits.max_name_len)) {
                        Some(s) => (Some(s), func_span),
                        None => {
                            rep.add(
                                Severity::Warning,
                                "go.pclntab.truncated",
                                format!("Go pclntab function #{i} name extends past funcnametab"),
                                Some(func_span),
                            );
                            (None, func_span)
                        }
                    }
                }
            }
            _ => {
                rep.add(
                    Severity::Warning,
                    "go.pclntab.truncated",
                    format!("Go pclntab _func record for entry #{i} extends past the table"),
                    Some(entry_span),
                );
                (None, entry_span)
            }
        };

        let (name_opt, sym_span) = name;
        let is_buildid = name_opt.as_deref().is_some_and(|n| {
            matches!(
                n,
                "go:buildid" | "go.buildid" | "_go:buildid" | "_go.buildid"
            )
        });

        if is_buildid {
            if let Some(n) = name_opt {
                out_symbols.push(Symbol::new(
                    SymbolTable::GoPclntab,
                    sym_index,
                    n,
                    None,
                    Va(entry_va),
                    end_va - entry_va,
                    SymbolKind::Object,
                    SymbolBinding::Local,
                    true,
                    sym_span,
                ));
                sym_index = sym_index.saturating_add(1);
            }
            continue;
        }

        out_seeds.push(Seed::new(
            Va(entry_va),
            (end_va > entry_va).then_some(Va(end_va)),
            SeedKind::GoPclntab,
            entry_span,
        ));

        if let Some(n) = name_opt
            && !n.is_empty()
            && n != "runtime.etext"
        {
            out_symbols.push(Symbol::new(
                SymbolTable::GoPclntab,
                sym_index,
                n,
                None,
                Va(entry_va),
                end_va - entry_va,
                SymbolKind::Function,
                SymbolBinding::Local,
                true,
                sym_span,
            ));
            sym_index = sym_index.saturating_add(1);
        }
    }

    rep.finish(anomalies);
    GoPclntab {
        seeds: out_seeds,
        symbols: out_symbols,
    }
}

fn relative_reloc_map(relocations: &[Relocation], mask: u64) -> HashMap<u64, u64> {
    let mut map = HashMap::new();
    for r in relocations {
        if !r.applied_at_load || r.kind != RelocKind::Relative {
            continue;
        }
        let Some(va) = r.va else { continue };
        let target = r
            .addend
            .map(|a| a as u64)
            .or_else(|| r.stored_value.as_ref().map(|v| v.value));
        if let Some(t) = target {
            map.insert(va.0 & mask, t & mask);
        }
    }
    map
}

#[allow(clippy::too_many_arguments)]
fn locate<'a>(
    view: &ByteView<'a>,
    segments: &[Segment],
    sections: &[Section],
    symbols: &[Symbol],
    word: u8,
    mask: u64,
    endian: Endian,
    relocs: &HashMap<u64, u64>,
    rep: &mut Report,
) -> Option<TableSlice<'a>> {
    // 1. Named section: `.gopclntab` or `.data.rel.ro.gopclntab` (PIE).
    if let Some(sec) = sections
        .iter()
        .find(|s| matches!(s.name.as_str(), ".gopclntab" | ".data.rel.ro.gopclntab"))
        .filter(|s| s.file_size > 0)
    {
        if let Some(va) = sec.va
            && let Some((off, data)) = slice_in_segments(view, segments, va.0, Some(sec.file_size))
        {
            return Some(TableSlice {
                va: va.0,
                file_off: off,
                data,
                explicit: true,
            });
        }
        if let Ok(data) = view.bytes(sec.file_offset.0, sec.file_size) {
            return Some(TableSlice {
                va: sec.va.map_or(0, |v| v.0),
                file_off: sec.file_offset.0,
                data,
                explicit: true,
            });
        }
        rep.add(
            Severity::Warning,
            "go.pclntab.truncated",
            format!("section {} points outside the file", sec.name),
            Some(sec.defined_by),
        );
        return None;
    }

    // 2. Symbol-based lookup (e.g. unstripped Windows PE Go binaries).
    let start_sym = symbols.iter().find(|s| {
        s.defined && s.va.0 != 0 && matches!(s.name.as_str(), "runtime.pclntab" | "pclntab")
    });
    if let Some(sym) = start_sym {
        let end_sym = symbols.iter().find(|s| {
            s.defined
                && s.va.0 > sym.va.0
                && matches!(s.name.as_str(), "runtime.epclntab" | "epclntab")
        });
        let size = end_sym.map(|e| e.va.0 - sym.va.0);
        if let Some((off, data)) = slice_in_segments(view, segments, sym.va.0, size) {
            return Some(TableSlice {
                va: sym.va.0,
                file_off: off,
                data,
                explicit: true,
            });
        }
        rep.add(
            Severity::Warning,
            "go.pclntab.truncated",
            format!(
                "symbol {} at {:#x} is not backed by file bytes",
                sym.name, sym.va.0
            ),
            Some(sym.defined_by),
        );
        return None;
    }

    // 3. Aligned magic scan across non-executable file-backed segments (stripped
    //    PE Go binaries and sectionless ELF Go binaries).
    for seg in segments
        .iter()
        .filter(|s| !s.perms.execute && s.file_size >= 16)
    {
        let Ok(bytes) = view.bytes(seg.file_offset.0, seg.file_size.min(seg.mem_size)) else {
            continue;
        };
        let mut pos = 0usize;
        while pos + 16 <= bytes.len() {
            if bytes[pos + 4] == 0
                && bytes[pos + 5] == 0
                && matches!(bytes[pos + 6], 1 | 2 | 4)
                && bytes[pos + 7] == word
                && let Some(magic) = read_u32(bytes, pos, endian)
                && let Some(ver) = Version::from_magic(magic)
            {
                let cand = TableSlice {
                    va: seg.va.0.wrapping_add(pos as u64) & mask,
                    file_off: seg.file_offset.0 + pos as u64,
                    data: &bytes[pos..],
                    explicit: false,
                };
                if looks_like_pclntab(&cand, ver, word, mask, endian, relocs, segments) {
                    return Some(cand);
                }
            }
            pos += 4;
        }
    }
    None
}

/// Structural pre-check for magic-scan candidates so random data bytes in
/// non-Go binaries never trigger spurious `go.pclntab.*` anomalies.
fn looks_like_pclntab(
    cand: &TableSlice<'_>,
    ver: Version,
    word: u8,
    mask: u64,
    endian: Endian,
    relocs: &HashMap<u64, u64>,
    segments: &[Segment],
) -> bool {
    let w = u64::from(word);
    let read_w = |k: u64| -> Option<u64> {
        let off = 8 + k * w;
        let off_usize = usize::try_from(off).ok()?;
        let va = cand.va.wrapping_add(off) & mask;
        read_uint_reloc(cand.data, off_usize, va, word, mask, endian, relocs)
    };
    let len = cand.data.len() as u64;
    let Some(nfunc) = read_w(0).filter(|&n| n > 0) else {
        return false;
    };
    match ver {
        Version::Go12 => {
            let ftab_off = 8 + w;
            if ftab_off + 2 * w > len {
                return false;
            }
            let Some(first_pc) = read_uint_reloc(
                cand.data,
                ftab_off as usize,
                cand.va.wrapping_add(ftab_off) & mask,
                word,
                mask,
                endian,
                relocs,
            ) else {
                return false;
            };
            segments.iter().any(|s| {
                s.perms.execute
                    && first_pc >= s.va.0
                    && s.va.0.checked_add(s.mem_size).is_some_and(|e| first_pc < e)
            })
        }
        Version::Go116 => {
            let hdr_len = 8 + 7 * w;
            let (Some(fn_off), Some(cu_off), Some(ft_off), Some(pc_off), Some(pcln_off)) =
                (read_w(2), read_w(3), read_w(4), read_w(5), read_w(6))
            else {
                return false;
            };
            let _ = nfunc;
            fn_off >= hdr_len
                && fn_off <= cu_off
                && cu_off <= ft_off
                && ft_off <= pc_off
                && pc_off <= pcln_off
                && pcln_off < len
        }
        Version::Go118 | Version::Go120 => {
            let hdr_len = 8 + 8 * w;
            let (Some(fn_off), Some(cu_off), Some(ft_off), Some(pc_off), Some(pcln_off)) =
                (read_w(3), read_w(4), read_w(5), read_w(6), read_w(7))
            else {
                return false;
            };
            let _ = nfunc;
            fn_off >= hdr_len
                && fn_off <= cu_off
                && cu_off <= ft_off
                && ft_off <= pc_off
                && pc_off <= pcln_off
                && pcln_off < len
        }
    }
}

fn parse_header(
    table: &TableSlice<'_>,
    word: u8,
    mask: u64,
    endian: Endian,
    relocs: &HashMap<u64, u64>,
    rep: &mut Report,
) -> Option<Header> {
    let hdr_span = Span::new(table.file_off, (table.data.len() as u64).min(8));
    if table.data.len() < 8 {
        if table.explicit {
            rep.add(
                Severity::Warning,
                "go.pclntab.header_invalid",
                format!(
                    "Go pclntab is {} bytes, shorter than its 8-byte header prefix",
                    table.data.len()
                ),
                Some(hdr_span),
            );
        }
        return None;
    }
    let magic = read_u32(table.data, 0, endian)?;
    let Some(version) = Version::from_magic(magic) else {
        if table.explicit {
            rep.add(
                Severity::Warning,
                "go.pclntab.header_invalid",
                format!("unrecognised Go pclntab magic {magic:#010x}"),
                Some(Span::new(table.file_off, 4)),
            );
        }
        return None;
    };
    let (pad1, pad2, min_lc, ptr_size) =
        (table.data[4], table.data[5], table.data[6], table.data[7]);
    if pad1 != 0 || pad2 != 0 || !matches!(min_lc, 1 | 2 | 4) || ptr_size != word {
        if table.explicit {
            rep.add(
                Severity::Warning,
                "go.pclntab.header_invalid",
                format!(
                    "invalid Go pclntab header fields: pad=[{pad1}, {pad2}], minLC={min_lc}, ptrSize={ptr_size} (expected word size {word})"
                ),
                Some(hdr_span),
            );
        }
        return None;
    }

    let w = u64::from(word);
    let read_w = |k: u64| -> Option<u64> {
        let off = 8 + k * w;
        let off_usize = usize::try_from(off).ok()?;
        let va = table.va.wrapping_add(off) & mask;
        read_uint_reloc(table.data, off_usize, va, word, mask, endian, relocs)
    };

    let len = table.data.len() as u64;
    match version {
        Version::Go12 => {
            let Some(nfunc) = read_w(0) else {
                rep.add(
                    Severity::Warning,
                    "go.pclntab.truncated",
                    "Go 1.2 pclntab header ends before nfunc".into(),
                    Some(Span::new(table.file_off, len)),
                );
                return None;
            };
            Some(Header {
                version,
                nfunc,
                hdr_text_start: 0,
                funcname_off: 0,
                functab_off: 8 + w,
                funcdata_off: 0,
            })
        }
        Version::Go116 => {
            let hdr_len = 8 + 7 * w;
            let (Some(nfunc), Some(funcname_off), Some(pcln_off)) =
                (read_w(0), read_w(2), read_w(6))
            else {
                rep.add(
                    Severity::Warning,
                    "go.pclntab.truncated",
                    format!("Go 1.16 pclntab header needs {hdr_len} bytes, table has {len}"),
                    Some(Span::new(table.file_off, len)),
                );
                return None;
            };
            if funcname_off < hdr_len || pcln_off < hdr_len || funcname_off > len || pcln_off > len
            {
                rep.add(
                    Severity::Warning,
                    "go.pclntab.header_invalid",
                    format!(
                        "Go 1.16 pclntab sub-table offsets (funcname={funcname_off:#x}, pcln={pcln_off:#x}) are outside the {len:#x}-byte table"
                    ),
                    Some(Span::new(table.file_off, hdr_len)),
                );
                return None;
            }
            Some(Header {
                version,
                nfunc,
                hdr_text_start: 0,
                funcname_off,
                functab_off: pcln_off,
                funcdata_off: pcln_off,
            })
        }
        Version::Go118 | Version::Go120 => {
            let hdr_len = 8 + 8 * w;
            let (Some(nfunc), Some(hdr_text_start), Some(funcname_off), Some(pcln_off)) =
                (read_w(0), read_w(2), read_w(3), read_w(7))
            else {
                rep.add(
                    Severity::Warning,
                    "go.pclntab.truncated",
                    format!("Go 1.18+ pclntab header needs {hdr_len} bytes, table has {len}"),
                    Some(Span::new(table.file_off, len)),
                );
                return None;
            };
            if funcname_off < hdr_len || pcln_off < hdr_len || funcname_off > len || pcln_off > len
            {
                rep.add(
                    Severity::Warning,
                    "go.pclntab.header_invalid",
                    format!(
                        "Go 1.18+ pclntab sub-table offsets (funcname={funcname_off:#x}, pcln={pcln_off:#x}) are outside the {len:#x}-byte table"
                    ),
                    Some(Span::new(table.file_off, hdr_len)),
                );
                return None;
            }
            Some(Header {
                version,
                nfunc,
                hdr_text_start,
                funcname_off,
                functab_off: pcln_off,
                funcdata_off: pcln_off,
            })
        }
    }
}

/// Resolves `runtime.text` (`textStart`, plus optional multi-section
/// `textsectmap`) for Go 1.18–1.27+ `pclntab` tables.
#[allow(clippy::too_many_arguments)]
fn resolve_text_map(
    view: &ByteView<'_>,
    table: &TableSlice<'_>,
    hdr: &Header,
    first_off: u64,
    end_off: Option<u64>,
    entry: Option<Va>,
    segments: &[Segment],
    sections: &[Section],
    symbols: &[Symbol],
    word: u8,
    mask: u64,
    endian: Endian,
    relocs: &HashMap<u64, u64>,
) -> Option<TextMap> {
    // 1. Authoritative at run time: `runtime.firstmoduledata` in mapped memory.
    if let Some(map) = find_moduledata(
        view, table, hdr, first_off, end_off, segments, word, mask, endian, relocs,
    ) {
        return Some(map);
    }

    // 2. `pcHeader.textStart` (populated in Go 1.18–1.25; zero in Go 1.26+).
    if hdr.hdr_text_start != 0 {
        return Some(TextMap {
            text_start: hdr.hdr_text_start,
            sects: Vec::new(),
        });
    }

    // 3. `runtime.text` symbol or `.text` section header.
    if let Some(sym) = symbols
        .iter()
        .find(|s| s.defined && s.va.0 != 0 && s.name == "runtime.text")
    {
        return Some(TextMap {
            text_start: sym.va.0 & mask,
            sects: Vec::new(),
        });
    }
    if let Some(sec) = sections
        .iter()
        .find(|s| s.name == ".text" && s.perms.execute)
        && let Some(va) = sec.va
    {
        return Some(TextMap {
            text_start: va.0 & mask,
            sects: Vec::new(),
        });
    }

    // 4. Sectionless fallback when no `moduledata` is present (e.g. minimal
    //    synthetic fixtures): prefer an executable segment containing `entry`.
    let fits = |seg: &Segment| {
        let start = seg.va.0.wrapping_add(first_off) & mask;
        let end = end_off.map_or(start, |e| seg.va.0.wrapping_add(e) & mask);
        start >= seg.va.0
            && end >= start
            && seg.va.0.checked_add(seg.mem_size).is_some_and(|e| end <= e)
    };
    if let Some(e) = entry
        && let Some(seg) = segments
            .iter()
            .find(|s| s.perms.execute && s.contains(e) && fits(s))
    {
        return Some(TextMap {
            text_start: seg.va.0 & mask,
            sects: Vec::new(),
        });
    }
    segments
        .iter()
        .find(|s| s.perms.execute && fits(s))
        .map(|s| TextMap {
            text_start: s.va.0 & mask,
            sects: Vec::new(),
        })
}

/// Scans mapped non-executable segments for `runtime.moduledata` referencing
/// `table.va` (`pcHeader`), returning its `text` (`runtime.text`) and any
/// multi-section `textsectmap`.
#[allow(clippy::too_many_arguments)]
fn find_moduledata(
    view: &ByteView<'_>,
    table: &TableSlice<'_>,
    hdr: &Header,
    first_off: u64,
    end_off: Option<u64>,
    segments: &[Segment],
    word: u8,
    mask: u64,
    endian: Endian,
    relocs: &HashMap<u64, u64>,
) -> Option<TextMap> {
    let w = usize::from(word);
    let funcname_va = table.va.wrapping_add(hdr.funcname_off) & mask;
    let pcln_va = table.va.wrapping_add(hdr.functab_off) & mask;
    let ftab_len = hdr.nfunc.checked_add(1)?;

    // moduledata prefix (words 0..24):
    //   0: pcHeader, 1..4: funcnametab slice, 4..7: cutab, 7..10: filetab,
    //   10..13: pctab, 13..16: pclntable, 16..19: ftab (len = nfunc + 1),
    //   19: findfunctab, 20: minpc, 21: maxpc, 22: text, 23: etext.
    const MIN_WORDS: usize = 24;

    for seg in segments.iter().filter(|s| !s.perms.execute) {
        let Ok(bytes) = view.bytes(seg.file_offset.0, seg.file_size.min(seg.mem_size)) else {
            continue;
        };
        if bytes.len() < MIN_WORDS * w {
            continue;
        }
        let read_at = |base: usize, idx: usize| -> Option<u64> {
            let off = base.checked_add(idx.checked_mul(w)?)?;
            let va = seg.va.0.wrapping_add(off as u64) & mask;
            read_uint_reloc(bytes, off, va, word, mask, endian, relocs)
        };
        let limit = bytes.len() - MIN_WORDS * w;
        let mut pos = 0usize;
        while pos <= limit {
            if read_at(pos, 0) == Some(table.va)
                && read_at(pos, 1) == Some(funcname_va)
                && read_at(pos, 13) == Some(pcln_va)
                && read_at(pos, 16) == Some(pcln_va)
                && read_at(pos, 17) == Some(ftab_len)
                && read_at(pos, 18) == Some(ftab_len)
            {
                let (minpc, maxpc, text) =
                    match (read_at(pos, 20), read_at(pos, 21), read_at(pos, 22)) {
                        (Some(mn), Some(mx), Some(tx))
                            if tx != 0 && mn == (tx.wrapping_add(first_off) & mask) && mx >= mn =>
                        {
                            (mn, mx, tx)
                        }
                        _ => {
                            // Scan nearby words in case a future Go version adds
                            // fields before `minpc`.
                            let mut found = None;
                            for k in 19..=27 {
                                if let (Some(mn), Some(mx), Some(tx)) =
                                    (read_at(pos, k), read_at(pos, k + 1), read_at(pos, k + 2))
                                    && tx != 0
                                    && mn == (tx.wrapping_add(first_off) & mask)
                                    && mx >= mn
                                {
                                    found = Some((mn, mx, tx));
                                    break;
                                }
                            }
                            let Some(triple) = found else {
                                pos += w;
                                continue;
                            };
                            triple
                        }
                    };
                let _ = minpc;
                // Only look for `textsectmap` when `maxpc != text + end_off`
                // (multiple `.text` sections).
                let sects = if end_off.is_some_and(|e| (text.wrapping_add(e) & mask) != maxpc) {
                    read_textsectmap(
                        view, segments, bytes, seg.va.0, pos, text, word, mask, endian, relocs,
                    )
                } else {
                    Vec::new()
                };
                return Some(TextMap {
                    text_start: text,
                    sects,
                });
            }
            pos += w;
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn read_textsectmap(
    view: &ByteView<'_>,
    segments: &[Segment],
    mod_bytes: &[u8],
    mod_seg_va: u64,
    mod_pos: usize,
    text_start: u64,
    word: u8,
    mask: u64,
    endian: Endian,
    relocs: &HashMap<u64, u64>,
) -> Vec<TextSect> {
    let w = usize::from(word);
    let read_at = |idx: usize| -> Option<u64> {
        let off = mod_pos.checked_add(idx.checked_mul(w)?)?;
        let va = mod_seg_va.wrapping_add(off as u64) & mask;
        read_uint_reloc(mod_bytes, off, va, word, mask, endian, relocs)
    };
    for idx in 35..=55 {
        let (Some(ptr), Some(len), Some(cap)) = (read_at(idx), read_at(idx + 1), read_at(idx + 2))
        else {
            break;
        };
        if !(2..=64).contains(&len) || len != cap || ptr == 0 {
            continue;
        }
        let byte_len = len * 3 * u64::from(word);
        let Some((_, data)) = slice_in_segments(view, segments, ptr, Some(byte_len)) else {
            continue;
        };
        if data.len() < byte_len as usize {
            continue;
        }
        let mut sects = Vec::with_capacity(len as usize);
        let mut ok = true;
        for i in 0..len as usize {
            let base = i * 3 * w;
            let (Some(vaddr), Some(end), Some(baseaddr)) = (
                read_uint_reloc(
                    data,
                    base,
                    ptr.wrapping_add(base as u64) & mask,
                    word,
                    mask,
                    endian,
                    relocs,
                ),
                read_uint_reloc(
                    data,
                    base + w,
                    ptr.wrapping_add((base + w) as u64) & mask,
                    word,
                    mask,
                    endian,
                    relocs,
                ),
                read_uint_reloc(
                    data,
                    base + 2 * w,
                    ptr.wrapping_add((base + 2 * w) as u64) & mask,
                    word,
                    mask,
                    endian,
                    relocs,
                ),
            ) else {
                ok = false;
                break;
            };
            if i == 0 && (vaddr != 0 || baseaddr != text_start) {
                ok = false;
                break;
            }
            if end < vaddr {
                ok = false;
                break;
            }
            sects.push(TextSect {
                vaddr,
                end,
                baseaddr,
            });
        }
        if ok {
            return sects;
        }
    }
    Vec::new()
}

fn slice_in_segments<'a>(
    view: &ByteView<'a>,
    segments: &[Segment],
    va: u64,
    size: Option<u64>,
) -> Option<(u64, &'a [u8])> {
    let seg = segments
        .iter()
        .find(|s| va.checked_sub(s.va.0).is_some_and(|d| d < s.file_size))?;
    let delta = va - seg.va.0;
    let off = seg.file_offset.0.checked_add(delta)?;
    let avail = seg.file_size - delta;
    let len = size.map_or(avail, |s| s.min(avail));
    Some((off, view.bytes(off, len).ok()?))
}

fn read_u32(data: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(b),
        Endian::Big => u32::from_be_bytes(b),
    })
}

fn read_uint_reloc(
    data: &[u8],
    off: usize,
    va: u64,
    bytes: u8,
    mask: u64,
    endian: Endian,
    relocs: &HashMap<u64, u64>,
) -> Option<u64> {
    let n = usize::from(bytes);
    let slice = data.get(off..off.checked_add(n)?)?;
    if let Some(&v) = relocs.get(&va) {
        return Some(if bytes == 4 {
            v & u64::from(u32::MAX)
        } else {
            v & mask
        });
    }
    let mut v = 0u64;
    for (i, &x) in slice.iter().enumerate() {
        let shift = match endian {
            Endian::Little => 8 * i,
            Endian::Big => 8 * (n - 1 - i),
        };
        v |= u64::from(x) << shift;
    }
    Some(v)
}

fn read_cstr(data: &[u8], off: u64, max_len: u64) -> Option<String> {
    let start = usize::try_from(off).ok()?;
    let rest = data.get(start..)?;
    let limit = usize::try_from(max_len)
        .unwrap_or(usize::MAX)
        .min(rest.len());
    let window = &rest[..limit];
    let nul = window.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&window[..nul]).into_owned())
}
