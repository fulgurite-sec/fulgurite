// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Bounds-checked ASCII and UTF-16 string extraction over mapped binary
//! segments (loader truth).

use fg_core::{FileOffset, Va};
use fg_loader::LoadedBinary;
use serde::Serialize;
use std::collections::BTreeSet;

/// Character encoding of an extracted string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    /// Printable ASCII / single-byte text.
    Ascii,
    /// Little-endian UTF-16 printable ASCII code units (common in PE binaries).
    Utf16Le,
    /// Big-endian UTF-16 printable ASCII code units.
    Utf16Be,
}

/// Options controlling [`scan_strings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringScanOptions {
    /// Minimum number of characters required for a run to be reported.
    pub min_len: usize,
    /// Maximum characters stored per string (longer runs are truncated safely).
    pub max_string_len: usize,
    /// Hard cap on total extracted strings (hostile-input safety).
    pub max_strings: usize,
    /// Whether to scan executable segments in addition to non-executable data.
    pub include_executable: bool,
    /// Whether to scan for UTF-16LE and UTF-16BE strings.
    pub include_utf16: bool,
}

impl Default for StringScanOptions {
    fn default() -> StringScanOptions {
        StringScanOptions {
            min_len: 4,
            max_string_len: 4096,
            max_strings: 200_000,
            include_executable: false,
            include_utf16: true,
        }
    }
}

/// One string literal discovered in a mapped segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExtractedString {
    /// Virtual address of the first byte.
    pub va: Va,
    /// File offset of the first byte.
    pub file_offset: FileOffset,
    /// Byte length of the encoded string in the file (excluding trailing NUL).
    pub byte_len: u32,
    /// Detected encoding.
    pub encoding: StringEncoding,
    /// Containing section name, if any advisory section covers `va`.
    pub section: Option<String>,
    /// Decoded display text.
    pub text: String,
}

/// Scans mapped file-backed segments of `bin` for ASCII and UTF-16 strings.
pub fn scan_strings(
    bin: &LoadedBinary,
    bytes: &[u8],
    opts: &StringScanOptions,
) -> Vec<ExtractedString> {
    let min_len = opts.min_len.max(1);
    let max_len = opts.max_string_len.max(min_len);
    let mut out = Vec::new();
    let mut seen_va = BTreeSet::new();

    for seg in &bin.segments {
        if seg.perms.execute && !opts.include_executable {
            continue;
        }
        let mapped_file_size = seg.file_size.min(seg.mem_size);
        let Ok(file_start) = usize::try_from(seg.file_offset.0) else {
            continue;
        };
        if file_start >= bytes.len() || mapped_file_size == 0 {
            continue;
        }
        let avail = bytes.len() - file_start;
        let len = usize::try_from(mapped_file_size)
            .unwrap_or(avail)
            .min(avail);
        let slice = &bytes[file_start..file_start + len];

        // Pass 1: ASCII runs
        let mut i = 0usize;
        while i < slice.len() {
            if out.len() >= opts.max_strings {
                return out;
            }
            if is_printable_ascii(slice[i]) {
                let start = i;
                while i < slice.len() && is_printable_ascii(slice[i]) {
                    i += 1;
                }
                let run_len = i - start;
                if run_len >= min_len {
                    let va = Va(seg.va.0.saturating_add(start as u64));
                    if seen_va.insert(va) {
                        let capped = run_len.min(max_len);
                        let text =
                            String::from_utf8_lossy(&slice[start..start + capped]).into_owned();
                        out.push(ExtractedString {
                            va,
                            file_offset: FileOffset(seg.file_offset.0.saturating_add(start as u64)),
                            byte_len: u32::try_from(run_len).unwrap_or(u32::MAX),
                            encoding: StringEncoding::Ascii,
                            section: section_name_at(bin, va),
                            text,
                        });
                    }
                }
            } else {
                i += 1;
            }
        }

        // Pass 2: UTF-16LE and UTF-16BE runs (2-byte aligned offsets)
        if opts.include_utf16 && slice.len() >= min_len * 2 {
            scan_utf16(
                bin,
                seg.va,
                seg.file_offset,
                slice,
                StringEncoding::Utf16Le,
                min_len,
                max_len,
                opts.max_strings,
                &mut seen_va,
                &mut out,
            );
            scan_utf16(
                bin,
                seg.va,
                seg.file_offset,
                slice,
                StringEncoding::Utf16Be,
                min_len,
                max_len,
                opts.max_strings,
                &mut seen_va,
                &mut out,
            );
        }
    }

    out.sort_by_key(|s| (s.va, s.encoding));
    out
}

#[allow(clippy::too_many_arguments)]
fn scan_utf16(
    bin: &LoadedBinary,
    seg_va: Va,
    seg_off: FileOffset,
    slice: &[u8],
    encoding: StringEncoding,
    min_len: usize,
    max_len: usize,
    max_strings: usize,
    seen_va: &mut BTreeSet<Va>,
    out: &mut Vec<ExtractedString>,
) {
    let mut i = 0usize;
    while i + 1 < slice.len() {
        if out.len() >= max_strings {
            return;
        }
        if let Some(ch) = decode_utf16_ascii(slice[i], slice[i + 1], encoding) {
            let start = i;
            let mut text = String::new();
            let mut chars = 0usize;
            while i + 1 < slice.len() {
                let Some(c) = decode_utf16_ascii(slice[i], slice[i + 1], encoding) else {
                    break;
                };
                if chars < max_len {
                    text.push(c);
                }
                chars += 1;
                i += 2;
            }
            if chars >= min_len {
                let va = Va(seg_va.0.saturating_add(start as u64));
                if seen_va.insert(va) {
                    out.push(ExtractedString {
                        va,
                        file_offset: FileOffset(seg_off.0.saturating_add(start as u64)),
                        byte_len: u32::try_from(chars * 2).unwrap_or(u32::MAX),
                        encoding,
                        section: section_name_at(bin, va),
                        text,
                    });
                }
            }
            let _ = ch;
        } else {
            i += 2;
        }
    }
}

#[inline]
fn is_printable_ascii(b: u8) -> bool {
    matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r')
}

#[inline]
fn decode_utf16_ascii(b0: u8, b1: u8, encoding: StringEncoding) -> Option<char> {
    let (lo, hi) = match encoding {
        StringEncoding::Utf16Le => (b0, b1),
        StringEncoding::Utf16Be => (b1, b0),
        StringEncoding::Ascii => return None,
    };
    if hi == 0 && is_printable_ascii(lo) {
        Some(lo as char)
    } else {
        None
    }
}

fn section_name_at(bin: &LoadedBinary, va: Va) -> Option<String> {
    bin.sections.iter().find_map(|s| {
        let start = s.va?.0;
        let end = start.saturating_add(s.size);
        (va.0 >= start && va.0 < end).then(|| s.name.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid ELF64 binary with one R-- PT_LOAD segment at
    /// `va = 0x404000` containing `payload` (and `mem_size = payload.len() + extra_bss`).
    fn minimal_elf_with_data(
        payload: &[u8],
        extra_bss: u64,
        file_size_override: Option<u64>,
    ) -> (LoadedBinary, Vec<u8>) {
        let phoff: u64 = 64;
        let data_off: u64 = 128;
        let mut file = vec![0u8; data_off as usize + payload.len()];
        // ELF64 header
        file[0..4].copy_from_slice(b"\x7fELF");
        file[4] = 2; // ELFCLASS64
        file[5] = 1; // ELFDATA2LSB
        file[6] = 1; // EV_CURRENT
        file[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        file[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        file[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        file[32..40].copy_from_slice(&phoff.to_le_bytes());
        file[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        file[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        file[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // One PT_LOAD program header (56 bytes at offset 64)
        let fsz = file_size_override.unwrap_or(payload.len() as u64);
        let msz = fsz + extra_bss;
        let p = phoff as usize;
        file[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        file[p + 4..p + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        file[p + 8..p + 16].copy_from_slice(&data_off.to_le_bytes());
        file[p + 16..p + 24].copy_from_slice(&0x404000u64.to_le_bytes());
        file[p + 24..p + 32].copy_from_slice(&0x404000u64.to_le_bytes());
        file[p + 32..p + 40].copy_from_slice(&fsz.to_le_bytes());
        file[p + 40..p + 48].copy_from_slice(&msz.to_le_bytes());
        file[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        file[data_off as usize..].copy_from_slice(payload);
        let bin = fg_loader::load(&file, &fg_loader::LoadOptions::default()).expect("valid ELF");
        (bin, file)
    }

    #[test]
    fn extracts_ascii_and_utf16_safely() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x00\x00Hello, Fulgurite!\x00\x00");
        if buf.len() % 2 != 0 {
            buf.push(0);
        }
        for &b in b"WideText" {
            buf.push(b);
            buf.push(0);
        }
        buf.extend_from_slice(&[0, 0]);
        for &b in b"BigEnd" {
            buf.push(0);
            buf.push(b);
        }
        buf.extend_from_slice(&[0, 0]);

        let (bin, file) = minimal_elf_with_data(&buf, 0x1000, None);
        let found = scan_strings(&bin, &file, &StringScanOptions::default());
        assert!(
            found
                .iter()
                .any(|s| s.encoding == StringEncoding::Ascii && s.text == "Hello, Fulgurite!")
        );
        assert!(
            found
                .iter()
                .any(|s| s.encoding == StringEncoding::Utf16Le && s.text == "WideText")
        );
        assert!(
            found
                .iter()
                .any(|s| s.encoding == StringEncoding::Utf16Be && s.text == "BigEnd")
        );
    }

    #[test]
    fn respects_max_strings_and_truncated_file() {
        let buf = b"aaaa\0bbbb\0cccc\0dddd\0";
        let (bin, file) = minimal_elf_with_data(buf, 2000, Some(1000));
        let opts = StringScanOptions {
            max_strings: 2,
            ..StringScanOptions::default()
        };
        let found = scan_strings(&bin, &file, &opts);
        assert_eq!(found.len(), 2);
    }
}
