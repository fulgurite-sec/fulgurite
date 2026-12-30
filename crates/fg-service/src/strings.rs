// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! String extraction with cross-reference linkage.

pub use fg_analysis::strings::{ExtractedString, StringEncoding, StringScanOptions};

use crate::Session;
use fg_core::{FileOffset, Va};
use serde::Serialize;

/// One extracted string enriched with incoming cross-reference counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StringEntry {
    /// Virtual address of the first byte.
    pub va: Va,
    /// File offset of the first byte.
    pub file_offset: FileOffset,
    /// Encoded byte length in the file.
    pub byte_len: u32,
    /// Character encoding.
    pub encoding: StringEncoding,
    /// Containing section name, if any.
    pub section: Option<String>,
    /// Decoded string text.
    pub text: String,
    /// Number of incoming cross-references to this string's start VA.
    pub xref_count: usize,
    /// First referring address, if any.
    pub first_xref: Option<Va>,
}

/// Extracts strings from `session` and links incoming xref counts when an
/// architecture decoder is available.
pub fn list(session: &Session, opts: &StringScanOptions) -> Vec<StringEntry> {
    let raw = fg_analysis::strings::scan_strings(session.binary(), session.bytes(), opts);
    let xrefs = crate::xrefs::cached_xrefs(session).ok();
    raw.into_iter()
        .map(|s| {
            let (xref_count, first_xref) = match &xrefs {
                Some(x) => {
                    let hits = x.to(s.va);
                    (hits.len(), hits.first().map(|r| r.from))
                }
                None => (0, None),
            };
            StringEntry {
                va: s.va,
                file_offset: s.file_offset,
                byte_len: s.byte_len,
                encoding: s.encoding,
                section: s.section,
                text: s.text,
                xref_count,
                first_xref,
            }
        })
        .collect()
}
