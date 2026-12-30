// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Virtualized hex byte slices and bidirectional VA ↔ file-offset translation
//! following loader-truth segment mappings.

use crate::Session;
use fg_core::{FileOffset, Va};
use serde::Serialize;

/// Maximum rows returned in a single [`hex_slice`] call.
pub const MAX_HEX_ROWS: usize = 4096;

/// Backing state of one byte in a [`HexRow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HexByteState {
    /// Byte comes directly from the binary file.
    Mapped,
    /// Byte lies inside a mapped segment's zero-filled tail (`mem_size > file_size`, e.g. `.bss`).
    BssZero,
    /// Address is not covered by any mapped segment.
    Unmapped,
}

/// One row of a virtualized hex view (typically 16 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HexRow {
    /// Virtual address of the first byte in this row.
    pub va: Va,
    /// File offset of the first byte, if it is file-backed.
    pub file_offset: Option<FileOffset>,
    /// Byte values (`0x00` for [`HexByteState::BssZero`] and [`HexByteState::Unmapped`]).
    pub bytes: Vec<u8>,
    /// Per-byte backing state.
    pub states: Vec<HexByteState>,
    /// Printable ASCII preview (`.` for non-printable or unmapped bytes).
    pub ascii: String,
}

/// A virtualized slice of rows for the Hex View.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HexSlice {
    /// Requested starting virtual address.
    pub start: Va,
    /// Number of bytes per row.
    pub bytes_per_row: usize,
    /// Rows starting at `start`.
    pub rows: Vec<HexRow>,
    /// Sum of `mem_size` across all mapped segments.
    pub total_mapped_bytes: u64,
}

/// Translates `va` to its file offset using loader-truth segments.
pub fn va_to_file_offset(session: &Session, va: Va) -> Option<FileOffset> {
    session.binary().file_offset_of(va)
}

/// Translates a file offset to the virtual address of the first mapped segment
/// containing it.
pub fn file_offset_to_va(session: &Session, off: FileOffset) -> Option<Va> {
    for seg in &session.binary().segments {
        let backed = seg.file_size.min(seg.mem_size);
        if let Some(delta) = off.0.checked_sub(seg.file_offset.0)
            && delta < backed
        {
            return Some(Va(seg.va.0.saturating_add(delta)));
        }
    }
    None
}

/// Reads `row_count` rows of `bytes_per_row` bytes starting at `start` in
/// `O(row_count * bytes_per_row)` time and memory.
pub fn hex_slice(session: &Session, start: Va, row_count: usize, bytes_per_row: usize) -> HexSlice {
    let bpr = bytes_per_row.clamp(1, 64);
    let count = row_count.min(MAX_HEX_ROWS);
    let bin = session.binary();
    let file = session.bytes();
    let total_mapped_bytes: u64 = bin.segments.iter().map(|s| s.mem_size).sum();

    let mut rows = Vec::with_capacity(count);
    for r in 0..count {
        let row_va = Va(start.0.saturating_add((r * bpr) as u64));
        let row_off = bin.file_offset_of(row_va);
        let mut bytes = Vec::with_capacity(bpr);
        let mut states = Vec::with_capacity(bpr);
        let mut ascii = String::with_capacity(bpr);

        for c in 0..bpr {
            let va = Va(row_va.0.saturating_add(c as u64));
            let (byte, state) = read_byte(bin, file, va);
            bytes.push(byte);
            states.push(state);
            let ch = if state == HexByteState::Mapped && matches!(byte, 0x20..=0x7e) {
                byte as char
            } else {
                '.'
            };
            ascii.push(ch);
        }

        rows.push(HexRow {
            va: row_va,
            file_offset: row_off,
            bytes,
            states,
            ascii,
        });
    }

    HexSlice {
        start,
        bytes_per_row: bpr,
        rows,
        total_mapped_bytes,
    }
}

fn read_byte(bin: &fg_loader::LoadedBinary, file: &[u8], va: Va) -> (u8, HexByteState) {
    for seg in &bin.segments {
        if !seg.contains(va) {
            continue;
        }
        let delta = va.0 - seg.va.0;
        if delta < seg.file_size {
            if let Some(off) = seg.file_offset.checked_add(delta)
                && let Ok(idx) = usize::try_from(off.0)
                && let Some(&b) = file.get(idx)
            {
                return (b, HexByteState::Mapped);
            }
            return (0, HexByteState::Unmapped);
        }
        return (0, HexByteState::BssZero);
    }
    (0, HexByteState::Unmapped)
}
